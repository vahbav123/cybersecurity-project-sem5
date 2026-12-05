import os, sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import app as flask_app

def app(environ, start_response):
    environ["PATH_INFO"] = "/"
    return flask_app(environ, start_response)
