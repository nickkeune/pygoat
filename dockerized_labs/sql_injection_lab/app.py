from flask import Flask, render_template, request
import sqlite3
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = "your-secret-key-here"
app.config.setdefault("DATABASE", "database.db")

ADMIN_PASSWORD = "65079b006e85a7e798abecb99e47c154"  # Original lab's admin password
HASH_PREFIX = "pbkdf2:"
_DUMMY_HASH = generate_password_hash("dummy-password-for-timing")


def get_db():
    return sqlite3.connect(app.config["DATABASE"])


def init_db():
    conn = get_db()
    try:
        c = conn.cursor()
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password TEXT NOT NULL
            )
        """
        )
        c.execute(
            "INSERT OR IGNORE INTO users (username, password) VALUES (?, ?)",
            ("admin", generate_password_hash(ADMIN_PASSWORD)),
        )
        # Upgrade any legacy plaintext passwords to salted hashes
        rows = c.execute("SELECT username, password FROM users").fetchall()
        for username, stored in rows:
            if not stored.startswith(HASH_PREFIX):
                c.execute(
                    "UPDATE users SET password = ? WHERE username = ?",
                    (generate_password_hash(stored), username),
                )
        conn.commit()
    finally:
        conn.close()


def authenticate(username, password):
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT username, password FROM users WHERE username = ?", (username,)
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        check_password_hash(_DUMMY_HASH, password)
        return None
    if check_password_hash(row[1], password):
        return row[0]
    return None


@app.route("/")
def index():
    """Main page with SQL injection lab description"""
    return render_template("index.html")

@app.route("/health")
def health_check():
    return "OK", 200

@app.route('/lab', methods=['GET', 'POST'])
def lab():
    """Lab page with the login form"""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        try:
            user = authenticate(username, password)
        except sqlite3.Error:
            app.logger.exception("Database error during login")
            return render_template("lab.html", error="An error occurred. Please try again.")

        if user:
            return render_template("lab.html", logged_in_user=user)
        return render_template("lab.html", error="Invalid username or password")

    return render_template("lab.html")


if __name__ == "__main__":
    # Initialize database
    init_db()

    app.run(host="0.0.0.0", port=5012, debug=True)
