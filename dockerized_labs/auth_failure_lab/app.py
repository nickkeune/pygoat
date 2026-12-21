from flask import (
    Flask,
    render_template,
    request,
    make_response,
    redirect,
    url_for,
    session,
)
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timedelta
from argon2 import PasswordHasher
import hashlib
import uuid
import base64
import hmac
import json
import os
import secrets
import threading
import time

app = Flask("app")
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///auth.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)


# Models
class Admin(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    is_locked = db.Column(db.Boolean, default=False)
    is_active = db.Column(db.Boolean, default=True)
    fail_attempts = db.Column(db.Integer, default=0)
    last_login = db.Column(db.DateTime)
    lockout_cooldown = db.Column(db.DateTime)


class Session(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(36), unique=True, nullable=False)
    user = db.Column(db.String(80), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.now)


# Lab 1: OTP login. One challenge per email is kept server side; the signed
# Flask session only holds the email and a random login id for it.
OTP_DIGITS = 6
OTP_TTL_SECONDS = 300
OTP_MAX_ATTEMPTS = 5
OTP_MAX_PENDING = 10000
otp_challenges = {}
otp_lock = threading.Lock()

# Lab 2: Default admin credentials - same as in the original lab
ADMIN_USERNAME = "admin_pygoat@pygoat.com"
ADMIN_PASSWORD = "2022_in_pygoat@pygoat.com"  # This will be hashed with Argon2

# Lab 3: Predefined users with SHA256 hashed passwords
# Passwords are: "password1", "password2", "password3", "password4"
USERS = {
    "User1": {
        "userid": "1",
        "username": "User1",
        "role": "user",
        "password": "0b14d501a594442a01c6859541bcb3e8164d183d32937b851835442f69d5c94e",
    },
    "User2": {
        "userid": "2",
        "username": "User2",
        "role": "user",
        "password": "6cf615d5bcaac778352a8f1f3360d23f02f34ec182e259897fd6ce485d7870d4",
    },
    "User3": {
        "userid": "3",
        "username": "User3",
        "role": "user",
        "password": "5906ac361a137e2d286465cd6588ebb5ac3f5ae955001100bc41577c3d751764",
    },
    "Admin": {
        "userid": "0",
        "username": "Admin",
        "role": "admin",
        "password": "b60d121b438a380c343d5ec3c2037564b82ffef3819eb9434d832d36dc948054",
    },
}


def init_db():
    with app.app_context():
        db.create_all()
        # Add admin user for Lab 2 if not exists
        if not Admin.query.filter_by(username=ADMIN_USERNAME).first():
            ph = PasswordHasher()
            admin = Admin(username=ADMIN_USERNAME, password=ph.hash(ADMIN_PASSWORD))
            db.session.add(admin)
            db.session.commit()


@app.route("/")
def index():
    return render_template("index.html")


# Lab 1: OTP Login Routes
def generate_otp():
    return f"{secrets.randbelow(10 ** OTP_DIGITS):0{OTP_DIGITS}d}"


def deliver_otp(email, otp):
    """Out-of-band delivery hook (e.g. email). The code is never put in a response.

    The lab has no mail transport; set OTP_LOG_DELIVERY=1 to write codes to the
    server log (visible only to whoever runs the container) for local use.
    """
    if os.environ.get("OTP_LOG_DELIVERY") == "1":
        app.logger.warning("One-time code for %s: %s", email, otp)
    else:
        app.logger.warning("One-time code issued for %s (delivery not configured)", email)


def _purge_expired_otp_challenges(now):
    for email in [k for k, v in otp_challenges.items() if v["expires_at"] <= now]:
        del otp_challenges[email]


@app.route("/lab1", methods=["GET", "POST"])
def lab1():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        if email:
            now = time.time()
            with otp_lock:
                challenge = otp_challenges.get(email)
                if challenge and challenge["expires_at"] <= now:
                    del otp_challenges[email]
                    challenge = None
                # Failed attempts carry over to a reissued code, so requesting
                # a new code does not grant more guesses.
                if challenge and challenge["attempts"] >= OTP_MAX_ATTEMPTS:
                    return render_template(
                        "lab1.html", error="Too many failed attempts. Please try again later."
                    )
                if challenge is None and len(otp_challenges) >= OTP_MAX_PENDING:
                    _purge_expired_otp_challenges(now)
                    if len(otp_challenges) >= OTP_MAX_PENDING:
                        return render_template(
                            "lab1.html", error="Too many pending logins. Please try again later."
                        )
                otp = generate_otp()
                login_id = secrets.token_urlsafe(32)
                otp_challenges[email] = {
                    "login_id": login_id,
                    "otp": otp,
                    "expires_at": now + OTP_TTL_SECONDS,
                    "attempts": challenge["attempts"] if challenge else 0,
                }
            session["otp_login"] = {"email": email, "login_id": login_id}
            deliver_otp(email, otp)
            return render_template("lab1.html", otp_form=True)
    return render_template("lab1.html")


@app.route("/lab1/verify", methods=["POST"])
def verify_otp():
    otp = (request.form.get("otp") or "").strip()
    pending_login = session.get("otp_login")
    if not isinstance(pending_login, dict):
        return render_template("lab1.html", error="Please request a new code.")
    email = pending_login.get("email")
    login_id = pending_login.get("login_id")
    if not isinstance(email, str) or not isinstance(login_id, str):
        session.pop("otp_login", None)
        return render_template("lab1.html", error="Please request a new code.")

    now = time.time()
    with otp_lock:
        challenge = otp_challenges.get(email)
        if (
            challenge is None
            or challenge["expires_at"] <= now
            or not hmac.compare_digest(login_id.encode(), challenge["login_id"].encode())
        ):
            if challenge is not None and challenge["expires_at"] <= now:
                del otp_challenges[email]
            session.pop("otp_login", None)
            return render_template("lab1.html", error="Code expired. Please request a new code.")

        if challenge["attempts"] >= OTP_MAX_ATTEMPTS:
            session.pop("otp_login", None)
            return render_template(
                "lab1.html", error="Too many failed attempts. Please try again later."
            )

        if not otp or not otp.isdigit() or len(otp) != OTP_DIGITS:
            return render_template("lab1.html", otp_form=True, error="Invalid OTP")

        challenge["attempts"] += 1
        if hmac.compare_digest(otp.encode(), challenge["otp"].encode()):
            del otp_challenges[email]
            session.pop("otp_login", None)
            return render_template("lab1.html", email=email)

        if challenge["attempts"] >= OTP_MAX_ATTEMPTS:
            # Keep the locked challenge so the email stays locked for a full TTL.
            challenge["expires_at"] = now + OTP_TTL_SECONDS
            session.pop("otp_login", None)
            return render_template(
                "lab1.html", error="Too many failed attempts. Please try again later."
            )

    return render_template("lab1.html", otp_form=True, error="Invalid OTP")


# Lab 2: Admin Panel with Account Lockout
@app.route("/lab2", methods=["GET", "POST"])
def lab2():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        try:
            user = Admin.query.filter_by(username=username).first()
            if not user:
                # Vulnerable: Username enumeration through different error message
                return render_template(
                    "lab2.html", success=False, failure=True, error="Invalid username"
                )

            if user.is_locked and user.lockout_cooldown > datetime.now():
                # Vulnerable: Confirms account exists through lockout message
                return render_template("lab2.html", is_locked=True)

            try:
                ph = PasswordHasher()
                ph.verify(user.password, password)
                if user.is_locked and user.lockout_cooldown < datetime.now():
                    user.is_locked = False
                    user.last_login = datetime.now()
                    user.fail_attempts = 0
                    db.session.commit()
                return render_template("lab2.html", user=user, success=True)
            except:
                fail_attempts = user.fail_attempts + 1
                if fail_attempts == 5:
                    user.is_active = False
                    user.fail_attempts = 0
                    user.is_locked = True
                    user.lockout_cooldown = datetime.now() + timedelta(minutes=1440)
                    db.session.commit()
                    return render_template(
                        "lab2.html", success=False, failure=True, is_locked=True
                    )
                user.fail_attempts = fail_attempts
                db.session.commit()
                # Vulnerable: Password-specific error message
                return render_template(
                    "lab2.html", success=False, failure=True, error="Invalid password"
                )
        except Exception as e:
            return render_template("lab2.html", success=False, failure=True)
    return render_template("lab2.html")


# Lab 3: Session Management
@app.route("/lab3", methods=["GET", "POST"])
def lab3():
    if request.method == "GET":
        try:
            session_id = request.cookies.get("session_id")
            if session_id:
                try:
                    # Vulnerable: Predictable session format and no signature verification
                    session_data = base64.b64decode(session_id).decode()
                    session_info = json.loads(session_data)
                    if (
                        session_info.get("valid_until")
                        and datetime.fromisoformat(session_info["valid_until"])
                        > datetime.now()
                    ):
                        return render_template(
                            "lab3.html", username=session_info["username"], success=True
                        )
                except:
                    pass
            return render_template("lab3.html")
        except:
            pass
        return render_template("lab3.html")

    elif request.method == "POST":
        if "username" not in request.form:
            response = make_response(render_template("lab3.html"))
            response.set_cookie("session_id", "", expires=0)
            return response

        username = request.form.get("username")
        password = request.form.get("password")
        password_hash = hashlib.sha256(password.encode()).hexdigest()

        if username in USERS and USERS[username]["password"] == password_hash:
            # Vulnerable: Session information stored in cookie without signature
            session_data = {
                "username": username,
                "role": USERS[username]["role"],
                "valid_until": (datetime.now() + timedelta(hours=1)).isoformat(),
            }
            session_id = base64.b64encode(json.dumps(session_data).encode()).decode()

            response = make_response(
                render_template("lab3.html", success=True, username=username)
            )
            response.set_cookie("session_id", session_id)
            return response

        return render_template("lab3.html", failure=True)

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    init_db()
    app.run(host="0.0.0.0", port=5007, debug=True)
