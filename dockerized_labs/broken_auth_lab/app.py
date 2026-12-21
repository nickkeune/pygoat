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
import smtplib
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from email.message import EmailMessage
import base64

app = Flask(__name__)
app.secret_key = "your-secret-key-here"  # Vulnerable: Hardcoded secret key

# Vulnerable: Storing user data in memory
users = {
    "admin": {
        "password": "admin123",  # Vulnerable: Weak password
        "email": "admin@example.com",
        "role": "admin",
    },
    "user": {
        "password": "password123",  # Vulnerable: Weak password
        "email": "user@example.com",
        "role": "user",
    },
}

# Maps sha256(token) -> {"username": ..., "expires": datetime}
password_reset_tokens = {}
RESET_TOKEN_TTL = timedelta(minutes=15)
reset_mail_executor = ThreadPoolExecutor(max_workers=2)
RESET_REQUESTED_MESSAGE = (
    "If an account exists for that email, a password reset link has been sent."
)


def _hash_reset_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _get_valid_reset_entry(token):
    token_hash = _hash_reset_token(token)
    entry = password_reset_tokens.get(token_hash)
    if not entry:
        return None, token_hash
    if entry["expires"] < datetime.utcnow():
        password_reset_tokens.pop(token_hash, None)
        return None, token_hash
    return entry, token_hash


def send_reset_email(email, reset_link):
    mail_server = os.environ.get("MAIL_SERVER")
    if not mail_server:
        app.logger.warning(
            "Password reset requested but MAIL_SERVER is not configured; "
            "no email was sent."
        )
        return
    message = EmailMessage()
    message["Subject"] = "Password reset"
    message["From"] = os.environ.get("MAIL_FROM", "no-reply@example.com")
    message["To"] = email
    message.set_content(
        f"Use this link within 15 minutes to reset your password: {reset_link}"
    )
    try:
        with smtplib.SMTP(
            mail_server, int(os.environ.get("MAIL_PORT", "587")), timeout=10
        ) as smtp:
            if os.environ.get("MAIL_USE_TLS", "1") != "0":
                smtp.starttls(context=ssl.create_default_context())
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException):
        app.logger.exception("Failed to send password reset email")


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

    if (
        username in users and users[username]["password"] == password
    ):  # Vulnerable: Plain text password comparison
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

    flash("Invalid username or password")
    return redirect(url_for("lab"))


@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username")
    password = request.form.get("password")
    email = request.form.get("email")

    # Vulnerable: No password complexity requirements
    if username and password and email:
        if username not in users:
            users[username] = {
                "password": password,  # Vulnerable: Storing plain text passwords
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

    for username, user_data in users.items():
        if email and user_data["email"] == email:
            for token_hash, entry in list(password_reset_tokens.items()):
                if entry["username"] == username:
                    del password_reset_tokens[token_hash]
            token = secrets.token_urlsafe(32)
            password_reset_tokens[_hash_reset_token(token)] = {
                "username": username,
                "expires": datetime.utcnow() + RESET_TOKEN_TTL,
            }
            base_url = os.environ.get("APP_BASE_URL", "http://localhost:5000")
            reset_link = base_url.rstrip("/") + url_for("reset_form", token=token)
            reset_mail_executor.submit(send_reset_email, email, reset_link)
            break

    flash(RESET_REQUESTED_MESSAGE)
    return redirect(url_for("lab"))


@app.route("/reset/<token>")
def reset_form(token):
    entry, _ = _get_valid_reset_entry(token)
    if entry:
        return render_template("reset.html", token=token)
    return "Invalid or expired token", 400


@app.route("/reset/<token>/confirm", methods=["POST"])
def reset_confirm(token):
    entry, token_hash = _get_valid_reset_entry(token)
    if not entry:
        return "Invalid or expired token", 400

    new_password = request.form.get("new_password")
    if not new_password or new_password != request.form.get("confirm_password"):
        flash("Passwords do not match")
        return redirect(url_for("reset_form", token=token))

    if password_reset_tokens.pop(token_hash, None) is None:
        return "Invalid or expired token", 400
    username = entry["username"]
    if username not in users:
        return "Invalid or expired token", 400
    users[username]["password"] = new_password
    flash("Password has been reset")
    return redirect(url_for("lab"))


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
