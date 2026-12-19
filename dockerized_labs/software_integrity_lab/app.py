from flask import Flask, render_template, request, make_response, send_from_directory
from itsdangerous import BadSignature, URLSafeSerializer
import os
from pathlib import Path

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or os.urandom(32).hex()

token_serializer = URLSafeSerializer(app.config["SECRET_KEY"], salt="lab1-token")


@app.route("/")
def index():
    """Description page explaining Software and Data Integrity Failures"""
    return render_template("index.html")


@app.route("/lab1")
def lab1():
    """Lab 1: Insecure Deserialization"""
    response = render_template("lab1.html", message="Only Admins can see this page")
    token = request.cookies.get("token")

    if token is None:
        response = make_response(
            render_template("lab1.html", message="Only Admins can see this page")
        )
        response.set_cookie(
            key="token",
            value=token_serializer.dumps({"admin": 0}),
            httponly=True,
            samesite="Lax",
        )
    else:
        try:
            user = token_serializer.loads(token)
        except BadSignature:
            response = render_template("lab1.html", error="Invalid token")
        else:
            if isinstance(user, dict) and user.get("admin") == 1:
                response = render_template(
                    "lab1.html", message="Welcome Admin, SECRETKEY:ADMIN123"
                )

    return response


@app.route("/lab2")
def lab2():
    """Lab 2: Software Supply Chain Attack"""
    username = request.args.get("username", "")
    if username:
        # Intentionally vulnerable to XSS that can modify download link
        return render_template("lab2.html", username=username, success=True)
    return render_template("lab2.html")


@app.route("/download/<path:filename>")
def serve_file(filename):
    """Serve static files with forced download"""
    return send_from_directory(
        "static", filename, as_attachment=True, download_name=filename
    )

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    # Ensure static files exist
    static_dir = Path("./static")
    static_dir.mkdir(exist_ok=True)

    # Create sample files for lab2
    with open(static_dir / "real.txt", "w") as f:
        f.write("Congratulations! You downloaded the real file.")

    with open(static_dir / "fake.txt", "w") as f:
        f.write("This is a fake file that could contain malicious code.")

    app.run(
        host="0.0.0.0",
        port=5011,
        debug=os.environ.get("FLASK_DEBUG", "").lower() in ("1", "true"),
    )
