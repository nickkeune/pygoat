from flask import Flask, render_template, request, jsonify
import os
import secrets
import traceback
import jwt
from datetime import datetime, timedelta

app = Flask(__name__)
app.debug = os.environ.get("FLASK_DEBUG", "").lower() in ("1", "true", "yes")

SENSITIVE_DATA = {
    "database_url": os.environ.get("DATABASE_URL", ""),
    "api_key": os.environ.get("API_KEY", ""),
    "secret_key": os.environ.get("SECRET_KEY") or secrets.token_hex(16),
}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/lab1")
def lab1():
    return render_template("lab1.html")


@app.route("/lab1/get-secret")
def get_secret():
    if request.headers.get("X-Host") == "admin.localhost:8000":
        secret = SENSITIVE_DATA["secret_key"]
        return jsonify({"secret": secret})
    else:
        return jsonify({"secret": None})


@app.route("/lab1/check-auth")
def check_auth():
    auth_header = request.headers.get("X-Custom-Auth")
    if auth_header == "SecretKey123":
        return jsonify({"success": True, "message": "Authentication successful!"})
    return jsonify({"success": False, "message": "Authentication failed."})


@app.route("/lab2")
def lab2():
    return render_template("lab2.html")


@app.errorhandler(404)
def page_not_found(e):
    return "Not Found", 404


@app.route("/lab3")
def lab3():
    return render_template("lab3.html")


@app.route("/lab3/get-token", methods=["POST"])
def get_token():
    data = request.get_json()
    username = data.get("username", "")
    role = data.get("role", "user")

    # Using a weak secret key (misconfiguration)
    secret = "secret123"

    token = jwt.encode(
        {
            "username": username,
            "role": role,
            "exp": datetime.utcnow() + timedelta(hours=1),
        },
        secret,
        algorithm="HS256",
    )
    return jsonify({"token": token})


@app.route("/lab3/verify-token", methods=["POST"])
def verify_token():
    token = request.get_json().get("token", "")
    secret = "secret123"
    try:
        payload = jwt.decode(token, secret, algorithms=["HS256"])
        if payload["role"] == "admin":
            return jsonify(
                {"message": "Success! You gained admin access.", "payload": payload}
            )
        return jsonify(
            {"message": "Token verified but user is not admin", "payload": payload}
        )
    except jwt.ExpiredSignatureError:
        return jsonify({"error": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"error": "Invalid token"}), 401

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    app.run(debug=app.debug, host='0.0.0.0', port=5009)
