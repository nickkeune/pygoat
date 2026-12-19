from flask import Flask, render_template, request
import subprocess
import os
import re

app = Flask(__name__)
app.config["SECRET_KEY"] = "your-secret-key-here"

HOSTNAME_RE = re.compile(
    r"(?=.{1,253}\Z)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
)


@app.route("/")
def index():
    """Main page with command injection lab description"""
    return render_template("index.html")


@app.route("/lab1", methods=["GET", "POST"])
def lab1():
    """Lab 1: Name Server Lookup with Command Injection"""
    if request.method == "POST":
        domain = request.form.get("domain", "").strip()
        os_type = request.form.get("os", "")

        if not HOSTNAME_RE.fullmatch(domain):
            return render_template("lab1.html", output="Invalid domain name"), 400

        # argv list, no shell: the domain is only ever a single argument
        argv = ["nslookup", domain] if os_type == "win" else ["dig", domain]
        try:
            result = subprocess.run(
                argv, capture_output=True, text=True, timeout=10, check=False
            )
            output = result.stdout + result.stderr
        except (OSError, subprocess.TimeoutExpired) as e:
            output = str(e)

        return render_template("lab1.html", output=output)

    return render_template("lab1.html")


@app.route("/lab2", methods=["GET", "POST"])
def lab2():
    """Lab 2: Python eval() Code Execution"""
    if request.method == "POST":
        try:
            # Intentionally vulnerable eval
            expression = request.form.get("val", "")
            output = eval(expression)
            return render_template("lab2.html", output=str(output))
        except Exception as e:
            return render_template("lab2.html", output=str(e))
    return render_template("lab2.html")

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5013, debug=True)
