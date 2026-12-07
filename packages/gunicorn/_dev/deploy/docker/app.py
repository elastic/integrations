"""Tiny WSGI app used to generate Gunicorn access logs for every worker type."""
import time

from flask import Flask, abort, request

app = Flask(__name__)


@app.get("/")
def index():
    return "ok\n"


@app.get("/hello")
def hello():
    return f"hello {request.args.get('name', 'world')}\n"


@app.get("/slow")
def slow():
    time.sleep(float(request.args.get("s", "0.2")))
    return "slow\n"


@app.get("/boom")
def boom():
    abort(500)


@app.post("/echo")
def echo():
    return request.get_data() or b"empty\n"
