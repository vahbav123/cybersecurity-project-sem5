from __future__ import annotations

import ipaddress
import socket
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from collections import defaultdict
from urllib.parse import urljoin, urlparse

import requests
from flask import Flask, render_template_string, request

app = Flask(__name__)

TIMEOUT = (5, 8)                 # (connect, read) seconds
MAX_URL_LENGTH = 2048
MAX_REDIRECTS = 3
ALLOWED_PORTS = {None, 80, 443}
SITE_CHECK_TIMEOUT = 5.0        # seconds to wait for the existence probe
USER_AGENT = "SecurityMisconfigurationAnalyzer/1.0 (authorized testing only)"

# Simple in-process throttle: per client IP, N scans per window.
RATE_LIMIT_MAX = 10
RATE_LIMIT_WINDOW = 60
_rate_hits: dict[str, list[float]] = defaultdict(list)
_rate_lock = threading.Lock()

# Extra ranges that ipaddress.is_global does not always exclude on older
# interpreters (CGNAT, 0.0.0.0/8, benchmark nets).
_EXTRA_BLOCKED = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "100.64.0.0/10",
        "192.0.0.0/24",
        "198.18.0.0/15",
        "240.0.0.0/4",
        "::/128",
        "64:ff9b::/96",
        "2001:db8::/32",
    )
]

PAGE = """
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Web Security Misconfiguration Analyzer</title>
    <style>
        body { font-family: Arial, sans-serif; background:#101827; color:#e8eef7;
               max-width:950px; margin:35px auto; padding:0 18px; }
        .panel { background:#1b2638; padding:22px; border-radius:12px; margin:18px 0; }
        input { width:70%; padding:12px; border-radius:6px; border:1px solid #65738a;
                background:#0f1725; color:#e8eef7; }
        button { padding:12px 18px; border:0; border-radius:6px; cursor:pointer;
                 background:#4da3ff; color:#07111f; font-weight:bold; }
        .item { border-left:5px solid #64748b; padding:12px; margin:12px 0;
                background:#263449; border-radius:5px; }
        .HIGH { border-color:#ff5d6c; } .MEDIUM { border-color:#ffbf4a; }
        .LOW { border-color:#4da3ff; } .INFO { border-color:#7cdb9a; }
        .PASS { border-color:#2e7d5b; }
        .error { color:#ff8a95; }
        .found { background:#14301f; border-left:5px solid #2e7d5b; padding:10px 14px;
                 border-radius:5px; color:#9fe3bd; }
        .score { font-size:1.4em; font-weight:bold; }
        small { color:#bdc9da; }
        code { background:#0f1725; padding:1px 5px; border-radius:4px; }
        ul { margin:6px 0 0 18px; padding:0; }
    </style>
</head>
<body>
    <h1>Web Security Misconfiguration Analyzer</h1>
    <p>Basic checks of common HTTP security headers and cookie flags.</p>
    <div class="panel">
        <form method="post">
            <input name="url" type="text" placeholder="https://example.com"
                   value="{{ target }}" required>
            <button type="submit">Analyze</button>
        </form>
        <p><small>Only scan websites you own or have permission to test.
        This tool performs basic checks and cannot prove a website is secure.</small></p>
        {% if error %}<p class="error">{{ error }}</p>{% endif %}
    </div>
    {% if report %}
    <div class="panel">
        <h2>Results for {{ report.url }}</h2>
        {% if report.site_status %}
        <p class="found">&#10004; {{ report.site_status }}</p>
        {% endif %}
        <p>HTTP status: {{ report.status }} &nbsp;|&nbsp;
           <span class="score">Score: {{ report.score }}/100 &nbsp;({{ report.grade }})</span></p>
        {% if report.hops|length > 1 %}
        <p><small>Redirect chain:
            {% for hop in report.hops %}{{ hop }}{% if not loop.last %} &rarr; {% endif %}{% endfor %}
        </small></p>
        {% endif %}
        <p><small>Checks passed: {{ report.passed }}</small></p>
        {% for item in report.findings %}
        <div class="item {{ item.severity }}">
            <strong>{{ item.severity }} — {{ item.title }}</strong>
            <p>{{ item.detail }}</p>
            <small>Recommendation: {{ item.fix }}</small>
        </div>
        {% endfor %}
        {% if not report.findings %}
        <div class="item PASS"><strong>No issues found in the checks below.</strong></div>
        {% endif %}
    </div>
    {% endif %}
</body>
</html>
"""


# --------------------------------------------------------------------------
# Target validation (SSRF guard)
# --------------------------------------------------------------------------
def _resolve(host: str, timeout: float = 5.0) -> list[str]:
    """Resolve a hostname to IP strings with a hard timeout."""
    box: dict = {}

    def work() -> None:
        try:
            box["records"] = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError) as exc:  # pragma: no cover
            box["error"] = exc

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise ValueError(
            f"Please enter a valid URL. Looking up \u201c{host}\u201d took too long."
        )
    if "error" in box:
        raise ValueError(
            f"Please enter a valid URL. The domain \u201c{host}\u201d does not exist."
        )
    return list({record[4][0] for record in box.get("records", [])})


def _is_public_ip(ip: ipaddress._BaseAddress) -> bool:
    """True only for global unicast addresses we are willing to contact."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped  # ::ffff:127.0.0.1 style bypass
    if any(ip in net for net in _EXTRA_BLOCKED if net.version == ip.version):
        return False
    return bool(
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def validate_target(raw_url: str) -> str:
    """Normalise and validate a target URL. Returns the URL to request.

    Raises ValueError with a user-facing message when the target is not
    acceptable.
    """
    raw_url = (raw_url or "").strip()
    if not raw_url:
        raise ValueError("Enter a URL.")
    if len(raw_url) > MAX_URL_LENGTH:
        raise ValueError("That URL is too long.")
    if any(ch in raw_url for ch in "\r\n\t "):
        raise ValueError("The URL contains whitespace or control characters.")

    if "://" not in raw_url:
        raw_url = "https://" + raw_url

    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// URLs are supported.")
    if not parsed.hostname:
        raise ValueError("The URL does not contain a valid hostname.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing usernames or passwords are not allowed.")

    try:
        port = parsed.port
    except ValueError:
        raise ValueError("The URL contains an invalid port.")
    if port not in ALLOWED_PORTS:
        raise ValueError("Only ports 80 and 443 are allowed.")

    host = parsed.hostname
    if host.endswith("."):
        host = host[:-1]
    if not host:
        raise ValueError("The URL does not contain a valid hostname.")

    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        addresses = []
        for candidate in _resolve(host):
            try:
                addresses.append(ipaddress.ip_address(candidate))
            except ValueError:
                continue
        if not addresses:
            raise ValueError("The hostname did not resolve to an IP address.")

    for address in addresses:
        if not _is_public_ip(address):
            raise ValueError(
                "That host resolves to a private, loopback, link-local or "
                "otherwise non-public address, so it is not scanned."
            )

    return parsed.geturl()


# --------------------------------------------------------------------------
# Existence check
# --------------------------------------------------------------------------
def check_site(url: str) -> str:
    """Confirm that the target exists before any analysis is attempted.

    A site is treated as existing when its name resolves and one of its
    addresses accepts a TCP connection on the port in the URL. Any HTTP
    status - 200, 403 or even 404 - counts as "the site exists"; only a
    name that does not resolve, or a port that refuses every connection,
    means the URL is not usable.

    Returns a short sentence for the results page. Raises ValueError with
    a message beginning "Please enter a valid URL" when the site is not
    reachable.
    """
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    try:
        ipaddress.ip_address(host)
        candidates = [host]
    except ValueError:
        try:
            candidates = _resolve(host)
        except ValueError:
            raise ValueError(
                f"Please enter a valid URL. The domain \u201c{host}\u201d does not exist."
            )
        if not candidates:
            raise ValueError(
                f"Please enter a valid URL. The domain \u201c{host}\u201d does not exist."
            )

    refused = False
    for candidate in candidates:
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if not _is_public_ip(address):
            continue        # never probe an address the guard would refuse
        try:
            with socket.create_connection((candidate, port), timeout=SITE_CHECK_TIMEOUT):
                return (f"Site found: {host} answered on port {port}. "
                        f"Analysis continued below.")
        except OSError:
            refused = True

    if refused:
        raise ValueError(
            f"Please enter a valid URL. {host} exists but nothing is listening on "
            f"port {port}."
        )
    raise ValueError(
        f"Please enter a valid URL. {host} does not resolve to a public address."
    )


# --------------------------------------------------------------------------
# Fetching
# --------------------------------------------------------------------------
def fetch(url: str) -> tuple[int, dict, list[str], list[str], list[str]]:
    """GET the URL, following redirects only after re-validating each hop.

    Returns (status, headers, set_cookie_headers, hops, raw_header_names).
    """
    session = requests.Session()
    session.trust_env = False  # ignore HTTP(S)_PROXY: no silent re-routing

    current = url
    hops: list[str] = []
    try:
        for _ in range(MAX_REDIRECTS + 1):
            current = validate_target(current)
            hops.append(current)
            response = session.get(
                current,
                allow_redirects=False,
                stream=True,
                timeout=TIMEOUT,
                verify=True,
                headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
            )
            location = response.headers.get("Location")
            if response.is_redirect and location:
                response.close()
                current = urljoin(current, location)
                continue

            # Header-only analysis: close without downloading the body.
            headers = dict(response.headers)
            cookies = response.raw.headers.getlist("Set-Cookie")
            status = response.status_code
            response.close()
            return status, headers, cookies, hops, list(headers.keys())
    except requests.exceptions.SSLError:
        raise ValueError("TLS certificate verification failed for that host.")
    except requests.exceptions.Timeout:
        raise ValueError("The request timed out.")
    except requests.exceptions.TooManyRedirects:
        raise ValueError("Too many redirects.")
    except requests.exceptions.RequestException as exc:
        raise ValueError(f"Could not fetch that URL ({type(exc).__name__}).")
    finally:
        session.close()

    raise ValueError("Too many redirects.")


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------
SEVERITY_PENALTY = {"HIGH": 20, "MEDIUM": 10, "LOW": 5, "INFO": 0}


def parse_set_cookie(raw_headers: list[str]) -> list[dict]:
    parsed = []
    for raw in raw_headers:
        parts = [part.strip() for part in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs = {}
        for part in parts[1:]:
            key, _, value = part.partition("=")
            # Attribute names and values are case-insensitive (SameSite=Lax).
            attrs[key.strip().lower()] = value.strip().lower()
        parsed.append(
            {
                "name": name,
                "secure": "secure" in attrs,
                "httponly": "httponly" in attrs,
                "samesite": attrs.get("samesite", ""),
            }
        )
    return parsed


def analyze(
    url: str,
    status: int,
    headers: dict,
    set_cookies: list[str],
    hops: list[str],
) -> dict:
    """Pure function: turn response headers into findings and a score."""
    lower = {k.lower(): v for k, v in headers.items()}
    findings: list[dict] = []
    passed = 0

    def add(severity, title, detail, fix):
        findings.append(
            {"severity": severity, "title": title, "detail": detail, "fix": fix}
        )

    def ok():
        nonlocal passed
        passed += 1

    is_https = urlparse(url).scheme == "https"

    # 1. Transport
    if not is_https:
        add(
            "HIGH",
            "Served over plain HTTP",
            "The final URL uses http://, so headers, cookies and page content "
            "travel in clear text and can be read or modified on the path.",
            "Serve the site over HTTPS only and redirect all HTTP traffic to HTTPS.",
        )
    else:
        ok()

    # 2. HSTS
    hsts = lower.get("strict-transport-security")
    if not is_https:
        pass
    elif not hsts:
        add(
            "MEDIUM",
            "Missing Strict-Transport-Security (HSTS)",
            "Without HSTS a browser will still try http:// on the next visit, "
            "leaving room for SSL-stripping downgrade attacks.",
            "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        )
    else:
        max_age = 0
        for token in hsts.split(";"):
            key, _, value = token.strip().partition("=")
            if key.strip().lower() == "max-age":
                try:
                    max_age = int(value.strip().strip('"'))
                except ValueError:
                    max_age = 0
        if max_age < 15552000:  # < 180 days
            add(
                "LOW",
                "HSTS max-age is short",
                f"max-age is {max_age} seconds; browsers forget the policy quickly.",
                "Use max-age of at least 15552000 (180 days), ideally 31536000.",
            )
        else:
            ok()

    # 3. Content-Security-Policy
    csp = lower.get("content-security-policy")
    if not csp:
        add(
            "MEDIUM",
            "Missing Content-Security-Policy",
            "No CSP is set, so the browser has no allowlist to block injected "
            "scripts, styles or frames if an XSS bug exists.",
            "Start with a restrictive policy, e.g. "
            "Content-Security-Policy: default-src 'self'; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'",
        )
    elif "unsafe-inline" in csp or "unsafe-eval" in csp:
        add(
            "LOW",
            "Content-Security-Policy allows unsafe sources",
            "The policy contains 'unsafe-inline' or 'unsafe-eval', which "
            "weakens much of the XSS protection a CSP provides.",
            "Remove 'unsafe-inline'/'unsafe-eval' and use nonces or hashes instead.",
        )
    else:
        ok()

    # 4. MIME sniffing
    if lower.get("x-content-type-options", "").strip().lower() == "nosniff":
        ok()
    else:
        add(
            "LOW",
            "Missing X-Content-Type-Options: nosniff",
            "Browsers may sniff a response as a different type than declared, "
            "which can turn an upload into executable script.",
            "Add: X-Content-Type-Options: nosniff",
        )

    # 5. Framing
    xfo = lower.get("x-frame-options", "").strip().lower()
    frame_ancestors = "frame-ancestors" in (csp or "").lower()
    if frame_ancestors or xfo in ("deny", "sameorigin"):
        ok()
    else:
        add(
            "MEDIUM",
            "Clickjacking protection is missing or weak",
            "Neither a strict X-Frame-Options nor a CSP frame-ancestors "
            "directive is present, so the page can be framed by other sites.",
            "Add: X-Frame-Options: DENY (or SAMEORIGIN), or "
            "Content-Security-Policy: frame-ancestors 'none'",
        )

    # 6. Referrer leakage
    if lower.get("referrer-policy"):
        ok()
    else:
        add(
            "LOW",
            "Missing Referrer-Policy",
            "Full URLs (which can contain tokens or ids) may leak to third "
            "parties through the Referer header.",
            "Add: Referrer-Policy: strict-origin-when-cross-origin",
        )

    # 7. Feature permissions
    if lower.get("permissions-policy") or lower.get("feature-policy"):
        ok()
    else:
        add(
            "INFO",
            "Missing Permissions-Policy",
            "Powerful browser features (camera, microphone, geolocation) are "
            "not explicitly restricted for the page and its frames.",
            "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
        )

    # 8. Version disclosure
    disclosed = [h for h in ("server", "x-powered-by", "x-aspnet-version") if h in lower]
    if disclosed:
        detail = "; ".join(f"{h}: {lower[h]}" for h in disclosed)
        add(
            "INFO",
            "Technology and version disclosure",
            f"Response advertises: {detail}. This helps an attacker pick "
            "matching exploits.",
            "Suppress or genericise these headers at the server or proxy.",
        )
    else:
        ok()

    # 9. CORS
    acao = lower.get("access-control-allow-origin", "").strip()
    acac = lower.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        add(
            "HIGH",
            "CORS allows any origin with credentials",
            "Access-Control-Allow-Origin: * together with "
            "Access-Control-Allow-Credentials: true lets any site read "
            "authenticated responses.",
            "Echo only an explicit allowlist of trusted origins and drop the "
            "wildcard whenever credentials are allowed.",
        )
    elif acao == "*":
        add(
            "LOW",
            "CORS allows any origin",
            "Access-Control-Allow-Origin: * lets any website read this "
            "response. Acceptable for truly public data, risky otherwise.",
            "Restrict to known origins if the response is not public data.",
        )
    else:
        ok()

    # 10. Cookie flags
    cookies = parse_set_cookie(set_cookies)
    if not cookies:
        ok()
    for cookie in cookies:
        name = cookie["name"]
        if not cookie["secure"]:
            add(
                "HIGH" if is_https else "MEDIUM",
                f"Cookie '{name}' is missing the Secure flag",
                "The cookie can be sent over plain HTTP, where it can be "
                "captured on the network.",
                f"Set the Secure attribute on cookie '{name}'.",
            )
        if not cookie["httponly"]:
            add(
                "MEDIUM",
                f"Cookie '{name}' is missing HttpOnly",
                "JavaScript can read this cookie, so any XSS bug can steal the "
                "session.",
                f"Set the HttpOnly attribute on cookie '{name}'.",
            )
        if cookie["samesite"] not in ("lax", "strict"):
            add(
                "LOW",
                f"Cookie '{name}' has no strict SameSite value",
                "Without SameSite=Lax or Strict the cookie is sent on "
                "cross-site requests, enabling CSRF.",
                f"Set SameSite=Lax (or Strict) on cookie '{name}'.",
            )
        if cookie["secure"] and cookie["httponly"] and cookie["samesite"] in ("lax", "strict"):
            ok()

    # Score
    score = 100
    for finding in findings:
        score -= SEVERITY_PENALTY.get(finding["severity"], 0)
    score = max(0, min(100, score))
    grade = (
        "A" if score >= 90 else
        "B" if score >= 80 else
        "C" if score >= 70 else
        "D" if score >= 60 else
        "E" if score >= 50 else "F"
    )

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    findings.sort(key=lambda f: order.get(f["severity"], 9))

    return {
        "url": url,
        "status": status,
        "hops": hops,
        "findings": findings,
        "passed": passed,
        "score": score,
        "grade": grade,
    }


# --------------------------------------------------------------------------
# Web layer
# --------------------------------------------------------------------------
def rate_limited(key: str) -> bool:
    now = time.monotonic()
    with _rate_lock:
        hits = [t for t in _rate_hits[key] if now - t < RATE_LIMIT_WINDOW]
        if len(hits) >= RATE_LIMIT_MAX:
            _rate_hits[key] = hits
            return True
        hits.append(now)
        _rate_hits[key] = hits
        if len(_rate_hits) > 5000:  # crude bound on memory use
            for stale in [k for k, v in _rate_hits.items() if not v]:
                _rate_hits.pop(stale, None)
        return False


@app.route("/", methods=["GET", "POST"])
def index():
    target = ""
    error = None
    report = None

    if request.method == "POST":
        target = (request.form.get("url") or "").strip()
        if rate_limited(request.remote_addr or "unknown"):
            error = "Too many scans from this address. Wait a minute and retry."
        else:
            try:
                validated = validate_target(target)
                site_status = check_site(validated)
                status, headers, cookies, hops, _ = fetch(validated)
                report = analyze(hops[-1], status, headers, cookies, hops)
                report["site_status"] = site_status
            except ValueError as exc:
                error = str(exc)
            except Exception:  # never leak a traceback to the browser
                error = "Something went wrong while analysing that URL."

    # render_template_string autoescapes, so echoed input is safe.
    return render_template_string(PAGE, target=target, error=error, report=report)


# --------------------------------------------------------------------------
# Launcher: pick a free port, confirm the server answers, then open the browser
# --------------------------------------------------------------------------
def _port_is_free(port: int) -> bool:
    """True if nothing else on this machine is holding the port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def _wait_until_answering(url: str, timeout: float = 20.0):
    """Poll the URL until it returns a status code, or give up."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as response:
                return response.status
        except urllib.error.HTTPError as exc:
            return exc.code
        except Exception:
            time.sleep(0.25)
    return None


def main() -> None:
    port = next(
        (p for p in (5000, 8000, 8080, 5001, 3000) if _port_is_free(p)), None
    )
    if port is None:
        print("Ports 5000, 8000, 8080, 5001 and 3000 are all in use.")
        print("Close the other programs, or the old server window, and run again.")
        return
    if port != 5000:
        print(f"Port 5000 is busy, so using {port} instead.")

    url = f"http://127.0.0.1:{port}/"

    from werkzeug.serving import make_server

    server = make_server("127.0.0.1", port, app)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    print("Starting the server ...")
    status = _wait_until_answering(url)
    if status is None:
        print("\nThe server did not answer on localhost.")
        print("An antivirus web shield or a system proxy is probably blocking it.")
        print("Turn that off briefly and run this file again.")
        server.shutdown()
        return

    print(f"\nServer is up and answering with HTTP {status}.")
    print(f"OPEN THIS:  {url}")
    print("\nOpening your browser now. Keep this window open; CTRL+C stops it.\n")

    try:
        webbrowser.open(url)
    except Exception:
        print(f"Copy this into the address bar instead: {url}")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping server.")
        server.shutdown()


if __name__ == "__main__":
    # debug=True would expose the Werkzeug console; keep it off.
    main()

