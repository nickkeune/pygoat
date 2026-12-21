from flask import Flask, abort, render_template, request, session
from urllib.parse import urlparse
from dataclasses import dataclass
import os

app = Flask(__name__)
app.secret_key = os.urandom(24)
app.config["SESSION_COOKIE_NAME"] = "broken_access_lab_session"


@dataclass
class User:
    username: str
    password: str
    is_admin: bool = False


# Hardcoded users for demonstration
users = {
    "jack": User("jack", "jacktheripper", False),
    "admin": User("admin", "admin_pass", True),
}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/lab")
def lab():
    return render_template("lab.html")


@app.route("/lab/login", methods=["GET", "POST"])
def lab_login():
    if request.method == "POST":
        origin = request.headers.get("Origin")
        if origin:
            try:
                origin_host = urlparse(origin).netloc
            except ValueError:
                abort(403)
            if origin_host != request.host:
                abort(403)
        username = request.form.get("username")
        password = request.form.get("password")
        user = users.get(username)
        if user is None or user.password != password:
            session.pop("username", None)
            return render_template("result.html", message="Invalid credentials")
        session.clear()
        session["username"] = user.username

    user = users.get(session.get("username"))
    if user is None:
        return render_template("result.html", message="Invalid credentials")

    return render_template(
        "result.html",
        username=user.username,
        message=(
            "Welcome Admin! Secret key: ADMIN_KEY_123"
            if user.is_admin
            else "Welcome back!"
        ),
    )

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080, debug=True) 
