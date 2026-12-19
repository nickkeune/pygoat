from flask import Flask, render_template, request
import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass

app = Flask(__name__)

SECRET_KEY = (os.environ.get("LAB_SECRET_KEY") or secrets.token_hex(32)).encode()


@dataclass
class User:
    username: str
    is_admin: bool = False


def _sign(payload: bytes) -> str:
    return hmac.new(SECRET_KEY, payload, hashlib.sha256).hexdigest()


def serialize_user(user: User) -> str:
    payload = json.dumps(
        {"username": user.username, "is_admin": user.is_admin}, sort_keys=True
    )
    token = {"data": payload, "signature": _sign(payload.encode())}
    return base64.b64encode(json.dumps(token).encode()).decode()


def deserialize_user(token: str) -> User:
    try:
        decoded = json.loads(base64.b64decode(token, validate=True).decode())
        payload = decoded["data"]
        signature = decoded["signature"]
    except (binascii.Error, UnicodeDecodeError, ValueError, KeyError, TypeError):
        raise ValueError("Invalid token")
    if not isinstance(payload, str) or not isinstance(signature, str):
        raise ValueError("Invalid token")
    if not hmac.compare_digest(_sign(payload.encode()), signature):
        raise ValueError("Invalid token")
    data = json.loads(payload)
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("username"), str)
        or not isinstance(data.get("is_admin"), bool)
    ):
        raise ValueError("Invalid token")
    return User(username=data["username"], is_admin=data["is_admin"])


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/serialize", methods=["POST"])
def serialize_data():
    username = request.form.get("username", "guest")
    # Create regular user with admin=False
    user = User(username=username, is_admin=False)
    serialized = serialize_user(user)
    return render_template("result.html", serialized=serialized)


@app.route("/deserialize", methods=["POST"])
def deserialize_data():
    serialized_data = request.form.get("serialized_data", "")
    try:
        user = deserialize_user(serialized_data)
    except ValueError:
        return render_template("result.html", message="Invalid token")

    if user.is_admin:
        message = f"Welcome Admin {user.username}! Here's the secret admin content: ADMIN_KEY_123"
    else:
        message = f"Welcome {user.username}. Only admins can see the secret content."
    return render_template("result.html", message=message)

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)