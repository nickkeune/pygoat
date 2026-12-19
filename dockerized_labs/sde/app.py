import os
import secrets

from flask import Flask, render_template

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
for _name in ("DATABASE_URI", "API_KEY", "PRIVATE_KEY", "TOKEN", "SIGNATURE", "PASS"):
    if os.environ.get(_name):
        app.config[_name] = os.environ[_name]

SENSITIVE_DATA = os.environ.get("SENSITIVE_DATA", "")


def _debug_enabled():
    return os.environ.get("FLASK_DEBUG", "").strip().lower() in ("1", "true", "yes")


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/lab")
def lab():
    return render_template("lab.html")


@app.route("/500error")
def trigger_error():
    # Intentional crash
    undefined_variable = some_undefined_variable  # noqa: F821
    return "This won't be reached"


@app.errorhandler(404)
def handle_404(e):
    return "Not Found", 404


@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5100, debug=_debug_enabled())
