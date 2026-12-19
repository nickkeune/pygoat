from flask import Flask, render_template, request, make_response, redirect, url_for
from dataclasses import dataclass
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHash
import os
import secrets

app = Flask(__name__)
app.secret_key = os.urandom(24)


@dataclass
class User:
    username: str
    password_hash: str
    is_admin: bool = False


password_hasher = PasswordHasher()

# The admin password is never stored in source: it comes from the environment
# or is generated at startup, and only its Argon2 hash is kept in memory.
admin_password = os.environ.get("BROKEN_ACCESS_ADMIN_PASSWORD") or secrets.token_urlsafe(24)

users = {
    "jack": User("jack", password_hasher.hash("jacktheripper"), False),
    "admin": User("admin", password_hasher.hash(admin_password), True),
}
del admin_password


def verify_password(user, password):
    if not password:
        return False
    try:
        return password_hasher.verify(user.password_hash, password)
    except (VerificationError, InvalidHash):
        return False


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/lab")
def lab():
    return render_template("lab.html")


@app.route("/lab/login", methods=["GET", "POST"])
def lab_login():
    if request.cookies.get("admin") == "1":
        return render_template(
            "result.html",
            username="admin",
            message="Welcome Admin! Secret key: ADMIN_KEY_123",
        )

    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

    if username in users and verify_password(users[username], password):
        user = users[username]
        response = make_response(
            render_template(
                "result.html",
                username=username,
                message=(
                    "Welcome back!"
                    if not user.is_admin
                    else "Welcome Admin! Secret key: ADMIN_KEY_123"
                ),
            )
        )
        # Set admin cookie - intentionally vulnerable
        response.set_cookie("admin", "0" if not user.is_admin else "1", max_age=200)
        return response

    return render_template("result.html", message="Invalid credentials")

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080, debug=True) 
