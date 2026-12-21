from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    make_response,
    flash,
)
import hashlib
import json
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
import base64

from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = "your-secret-key-here"  # Vulnerable: Hardcoded secret key

MIN_PASSWORD_LENGTH = 12

LOGIN_WINDOW_SECONDS = 15 * 60
MAX_FAILED_LOGINS_PER_ACCOUNT = 5
MAX_FAILED_LOGINS_PER_IP = 20

_failed_logins = defaultdict(deque)
_failed_logins_lock = threading.Lock()
_last_sweep = 0.0


def _seed_password(env_var, username):
    password = os.environ.get(env_var)
    if password:
        if len(password) < MIN_PASSWORD_LENGTH:
            raise RuntimeError(
                f"{env_var} must be at least {MIN_PASSWORD_LENGTH} characters long"
            )
        return password
    password = secrets.token_urlsafe(16)
    os.environ[env_var] = password
    print(
        f"[broken_auth_lab] Generated password for '{username}': {password} "
        f"(set {env_var} to choose one)",
        flush=True,
    )
    return password


users = {
    "admin": {
        "password_hash": generate_password_hash(
            _seed_password("BROKEN_AUTH_ADMIN_PASSWORD", "admin")
        ),
        "email": "admin@example.com",
        "role": "admin",
    },
    "user": {
        "password_hash": generate_password_hash(
            _seed_password("BROKEN_AUTH_USER_PASSWORD", "user")
        ),
        "email": "user@example.com",
        "role": "user",
    },
}

_DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(16))


def _prune(attempts, now):
    while attempts and now - attempts[0] > LOGIN_WINDOW_SECONDS:
        attempts.popleft()


def _recent_failures(key, now):
    attempts = _failed_logins.get(key)
    if attempts is None:
        return 0
    _prune(attempts, now)
    if not attempts:
        del _failed_logins[key]
    return len(attempts)


def _sweep_expired(now):
    global _last_sweep
    if now - _last_sweep < 60:
        return
    _last_sweep = now
    for key in list(_failed_logins):
        _recent_failures(key, now)


def _login_rate_limited(ip_key, account_key):
    now = time.monotonic()
    with _failed_logins_lock:
        return (
            _recent_failures(ip_key, now) >= MAX_FAILED_LOGINS_PER_IP
            or _recent_failures(account_key, now) >= MAX_FAILED_LOGINS_PER_ACCOUNT
        )


def _record_failed_login(ip_key, account_key):
    now = time.monotonic()
    with _failed_logins_lock:
        _sweep_expired(now)
        _failed_logins[ip_key].append(now)
        _failed_logins[account_key].append(now)


def _clear_failed_logins(account_key):
    with _failed_logins_lock:
        _failed_logins.pop(account_key, None)


def _verify_credentials(username, password):
    user = users.get(username)
    if not user or not password:
        check_password_hash(_DUMMY_PASSWORD_HASH, password or "")
        return False
    return check_password_hash(user["password_hash"], password)


# Vulnerable: Storing reset tokens in memory
password_reset_tokens = {}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/lab")
def lab():
    return render_template("lab.html")


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")
    remember_me = request.form.get("remember_me")

    ip_key = f"ip:{request.remote_addr}"
    account_key = f"user:{username}"
    if _login_rate_limited(ip_key, account_key):
        flash("Too many failed login attempts. Please try again later.")
        return render_template("lab.html"), 429

    if _verify_credentials(username, password):
        _clear_failed_logins(account_key)
        response = make_response(redirect(url_for("dashboard")))

        # Vulnerable: Insecure session management
        session_token = base64.b64encode(
            f"{username}:{datetime.now()}".encode()
        ).decode()

        if remember_me:
            # Vulnerable: Insecure "Remember Me" implementation
            response.set_cookie("session", session_token, max_age=30 * 24 * 60 * 60)
        else:
            response.set_cookie("session", session_token)

        return response

    _record_failed_login(ip_key, account_key)
    flash("Invalid username or password")
    return redirect(url_for("lab"))


@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username")
    password = request.form.get("password")
    email = request.form.get("email")

    if password and len(password) < MIN_PASSWORD_LENGTH:
        flash(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long")
        return redirect(url_for("lab"))

    if username and password and email:
        if username not in users:
            users[username] = {
                "password_hash": generate_password_hash(password),
                "email": email,
                "role": "user",
            }
            flash("Registration successful")
            return redirect(url_for("lab"))

    flash("Registration failed")
    return redirect(url_for("lab"))


@app.route("/reset-password", methods=["POST"])
def reset_password():
    email = request.form.get("email")

    # Vulnerable: Password reset token generation
    for username, user_data in users.items():
        if user_data["email"] == email:
            # Vulnerable: Predictable token generation
            token = hashlib.md5(f"{email}:{datetime.now()}".encode()).hexdigest()
            password_reset_tokens[token] = username

            # In a real application, this would send an email
            # Vulnerable: Token exposed in response
            flash(f"Password reset link: /reset/{token}")
            return redirect(url_for("lab"))

    flash("Email not found")
    return redirect(url_for("lab"))


@app.route("/reset/<token>")
def reset_form(token):
    if token in password_reset_tokens:
        return render_template("reset.html", token=token)
    return "Invalid token"


@app.route("/dashboard")
def dashboard():
    session_token = request.cookies.get("session")
    if not session_token:
        return redirect(url_for("lab"))

    try:
        # Vulnerable: Insecure session validation
        username = base64.b64decode(session_token).decode().split(":")[0]
        if username in users:
            return render_template(
                "dashboard.html",
                username=username,
                role=users[username]["role"],
                email=users[username]["email"],
            )
    except:
        pass
    return redirect(url_for("lab"))

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)  # Vulnerable: Debug mode enabled in production 
