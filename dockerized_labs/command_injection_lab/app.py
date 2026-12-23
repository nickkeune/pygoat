from flask import Flask, render_template, request
import os
import re
import subprocess

app = Flask(__name__)
app.config["SECRET_KEY"] = "your-secret-key-here"

DOMAIN_RE = re.compile(
    r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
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

        if not DOMAIN_RE.fullmatch(domain):
            return render_template("lab1.html", output="Invalid domain name.")

        tool = "nslookup" if os_type == "win" else "dig"
        try:
            # Argument list without a shell, so the domain can't add commands
            result = subprocess.run(
                [tool, domain], capture_output=True, text=True, timeout=10, check=False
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
