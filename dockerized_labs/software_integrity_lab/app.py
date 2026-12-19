from flask import Flask, render_template, request, session, send_from_directory
import os
import secrets
from pathlib import Path

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_NAME"] = "software_integrity_session"


@app.route("/")
def index():
    """Description page explaining Software and Data Integrity Failures"""
    return render_template("index.html")


@app.route("/lab1")
def lab1():
    """Lab 1: Insecure Deserialization"""
    session.setdefault("admin", 0)
    if session["admin"] == 1:
        return render_template("lab1.html", message="Welcome Admin, SECRETKEY:ADMIN123")
    return render_template("lab1.html", message="Only Admins can see this page")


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


if __name__ == "__main__":
    # Ensure static files exist
    static_dir = Path("./static")
    static_dir.mkdir(exist_ok=True)

    # Create sample files for lab2
    with open(static_dir / "real.txt", "w") as f:
        f.write("Congratulations! You downloaded the real file.")

    with open(static_dir / "fake.txt", "w") as f:
        f.write("This is a fake file that could contain malicious code.")

    app.run(host="0.0.0.0", port=5011)
