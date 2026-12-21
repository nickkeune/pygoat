from flask import Flask, render_template, request, make_response, redirect, url_for
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHash
from collections import defaultdict, deque
import datetime
import base64
import os
import secrets
import threading
import time

app = Flask(__name__)
app.secret_key = "crypto_failure_lab_secret_key"

password_hasher = PasswordHasher()

MIN_PASSWORD_LENGTH = 12
MAX_LOGIN_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 300

SEED_USER_ENV = {
    "user1": "CRYPTO_LAB_USER1_PASSWORD",
    "admin": "CRYPTO_LAB_ADMIN_PASSWORD",
    "user2": "CRYPTO_LAB_USER2_PASSWORD",
}


def seed_password(env_var):
    password = os.environ.get(env_var, "")
    if len(password) >= MIN_PASSWORD_LENGTH:
        return password
    if password:
        print(
            f"{env_var} is shorter than {MIN_PASSWORD_LENGTH} characters; "
            "using a random password instead"
        )
    return secrets.token_urlsafe(32)


def build_user_table(user_env):
    return {
        username: password_hasher.hash(seed_password(env_var))
        for username, env_var in user_env.items()
    }


# Lab 1 and Lab 2 user data with salted argon2id hashes
LAB1_USERS = build_user_table(SEED_USER_ENV)
LAB2_USERS = build_user_table(SEED_USER_ENV)

LAB3_USERNAME = os.environ.get("CRYPTO_LAB3_USERNAME", "User")
LAB3_USERS = build_user_table({LAB3_USERNAME: "CRYPTO_LAB3_PASSWORD"})

DUMMY_HASH = password_hasher.hash(secrets.token_urlsafe(32))

login_failures = defaultdict(deque)
login_failures_lock = threading.Lock()


def verify_user(users, username, password):
    stored_hash = users.get(username or "")
    try:
        password_hasher.verify(stored_hash or DUMMY_HASH, password or "")
    except (VerificationError, InvalidHash):
        return False
    return stored_hash is not None


def _recent_attempts(client_ip, now):
    attempts = login_failures[client_ip]
    while attempts and now - attempts[0][0] > LOGIN_WINDOW_SECONDS:
        attempts.popleft()
    return attempts


def reserve_login_attempt(client_ip):
    with login_failures_lock:
        now = time.monotonic()
        attempts = _recent_attempts(client_ip, now)
        if len(attempts) >= MAX_LOGIN_ATTEMPTS:
            return None
        attempt = (now, object())
        attempts.append(attempt)
        return attempt


def release_login_attempt(client_ip, attempt):
    with login_failures_lock:
        try:
            login_failures[client_ip].remove(attempt)
        except ValueError:
            pass


def login_allowed(users, username, password):
    client_ip = request.remote_addr or "unknown"
    attempt = reserve_login_attempt(client_ip)
    if attempt is None:
        return None
    if verify_user(users, username, password):
        release_login_attempt(client_ip, attempt)
        return True
    return False


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/lab1", methods=["GET", "POST"])
def lab1():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        allowed = login_allowed(LAB1_USERS, username, password)
        if allowed is None:
            return render_template("lab1.html", rate_limited=True), 429
        if allowed:
            return render_template("lab1.html", user=username, success=True)
        else:
            return render_template("lab1.html", success=False, failure=True)
    return render_template("lab1.html")


@app.route("/lab2", methods=["GET", "POST"])
def lab2():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        allowed = login_allowed(LAB2_USERS, username, password)
        if allowed is None:
            return render_template("lab2.html", rate_limited=True), 429
        if allowed:
            return render_template("lab2.html", user=username, success=True)
        else:
            return render_template("lab2.html", success=False, failure=True)
    return render_template("lab2.html")


@app.route("/lab3", methods=["GET", "POST"])
def lab3():
    if request.method == "GET":
        try:
            cookie = request.cookies.get("cookie")
            if cookie:
                decoded_cookie = base64.b64decode(cookie).decode()
                username, expire = decoded_cookie.split("|")
                expire = datetime.datetime.fromisoformat(expire)
                now = datetime.datetime.now()
                if now > expire:
                    return render_template("lab3.html", success=False, failure=False)
                elif username == "admin":
                    return render_template(
                        "lab3.html", success=True, failure=False, admin=True
                    )
                else:
                    return render_template(
                        "lab3.html", success=True, failure=False, admin=False
                    )
        except Exception as e:
            print(e)
            pass
        return render_template("lab3.html")

    elif request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        allowed = login_allowed(LAB3_USERS, username, password)
        if allowed is None:
            return render_template("lab3.html", rate_limited=True), 429
        if allowed:
            expire = datetime.datetime.now() + datetime.timedelta(minutes=60)
            cookie_data = f"{username}|{expire}"
            encoded_cookie = base64.b64encode(cookie_data.encode()).decode()
            response = make_response(
                render_template(
                    "lab3.html",
                    success=True,
                    failure=False,
                    admin=False,
                    logged_in=True,
                )
            )
            response.set_cookie("cookie", encoded_cookie)
            return response
        else:
            response = make_response(
                render_template("lab3.html", success=False, failure=True)
            )
            response.delete_cookie("cookie")
            return response


@app.route("/health")
def health_check():
    return "OK", 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
