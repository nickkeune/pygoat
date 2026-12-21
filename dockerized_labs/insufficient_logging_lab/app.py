from flask import Flask, render_template, request, redirect, url_for, flash, session
import logging
import secrets
from datetime import datetime
from functools import wraps
import os

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

ALLOWED_ROLES = {"user", "admin"}

# Set up basic logging (intentionally insufficient)
logging.basicConfig(
    filename="app.log", level=logging.INFO, format="%(asctime)s - %(message)s"
)

# User database (in memory for demonstration)
users = {
    "admin": {
        "password": os.environ.get("LAB_ADMIN_PASSWORD", "secretpass123"),
        "role": "admin",
        "failed_attempts": 0,
    }
}


def current_user():
    username = session.get("username")
    if username in users:
        return username
    return None


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_user() is None:
            return render_template("lab1.html", error="Please log in first"), 401
        return view(*args, **kwargs)

    return wrapper


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*args, **kwargs):
        if users[current_user()]["role"] != "admin":
            return render_template("lab2.html", message="Admin role required"), 403
        return view(*args, **kwargs)

    return wrapper


def log_to_file(message):
    """Basic logging function (intentionally insufficient)"""
    with open("app.log", "a") as f:
        f.write(f"{datetime.now()} - {message}\n")


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/lab1")
def lab1():
    return render_template("lab1.html")


@app.route("/lab1/login", methods=["POST"])
def lab1_login():
    username = request.form.get("username")
    password = request.form.get("password")

    # Vulnerable implementation - insufficient logging
    if username in users and users[username]["password"] == password:
        # Success case - no logging at all
        session.clear()
        session["username"] = username
        return redirect(url_for("lab2"))
    else:
        # Failed case - minimal logging
        log_to_file(f"Login failed for username: {username}")
        return render_template("lab1.html", error="Invalid credentials")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("lab1"))


@app.route("/lab2")
@login_required
def lab2():
    return render_template("lab2.html")


@app.route("/lab2/change_password", methods=["POST"])
@login_required
def change_password():
    username = current_user()
    current_password = request.form.get("current_password")
    new_password = request.form.get("new_password")

    if users[username]["password"] != current_password:
        return render_template("lab2.html", message="Current password is incorrect"), 403
    if not new_password:
        return render_template("lab2.html", message="New password is required"), 400

    # Vulnerable - no logging of password changes
    users[username]["password"] = new_password
    return render_template("lab2.html", message=f"Password changed for {username}")


@app.route("/lab2/change_role", methods=["POST"])
@admin_required
def change_role():
    username = request.form.get("username")
    new_role = request.form.get("new_role")

    if new_role not in ALLOWED_ROLES:
        return render_template("lab2.html", message="Invalid role"), 400
    admins = [name for name, user in users.items() if user["role"] == "admin"]
    if new_role != "admin" and admins == [username]:
        return render_template("lab2.html", message="Cannot remove the last admin"), 400
    if username in users:
        # Vulnerable - no logging of role changes
        old_role = users[username]["role"]
        users[username]["role"] = new_role
        return render_template(
            "lab2.html",
            message=f"Role changed for {username} from {old_role} to {new_role}",
        )
    return render_template("lab2.html", message="User not found")


@app.route("/toggle-theme")
def toggle_theme():
    """Toggle between light and dark theme."""
    return "", 204

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    # Create log file if it doesn't exist
    if not os.path.exists("app.log"):
        open("app.log", "a").close()

    app.run(host="0.0.0.0", port=5014, debug=True)
