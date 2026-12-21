from flask import Flask, render_template, request, jsonify, redirect, url_for
import os
import json

app = Flask(__name__)
app.secret_key = os.urandom(24)

projects_data = {
    1: {
        "id": 1,
        "name": "Website Redesign",
        "description": "Update company website with modern design",
        "budget": "₹50,000",
        "client_credentials": "ABC-001",
        "internal_notes": "Client is very particular about colors",
        "team_members": ["john@company.com", "sarah@company.com"],
    },
    2: {
        "id": 2,
        "name": "Mobile App Development",
        "description": "Create mobile app for customer service",
        "budget": "₹2,50,000",
        "client_credentials": "DEF-456",
        "internal_notes": "Requires biometric authentication",
        "team_members": ["mike@company.com", "lisa@company.com"],
    },
    12: {
        "id": 12,
        "name": "Secret Launch",
        "description": "Top secret work",
        "budget": "₹2,00,00,000",
        "client_credentials": "XYZ-12345",
        "internal_notes": "NDA signed - highest confidentiality required",
        "team_members": ["ceo@company.com", "cto@company.com"],
    },
    15: {
        "id": 15,
        "name": "Database Migration",
        "description": "Migrate legacy database to new system",
        "budget": "₹75,000",
        "client_credentials": "GHI-789",
        "internal_notes": "Contains sensitive customer data",
        "team_members": ["admin@company.com", "db_admin@company.com"],
    },
}

users = {
    "user1": {"password": "password123", "role": "developer", "projects": {1, 2}},
    "user2": {"password": "pass456", "role": "manager", "projects": {1, 2, 15}},
    "admin": {"password": "admin123", "role": "admin", "projects": set()},
}

PUBLIC_PROJECT_FIELDS = ("id", "name", "description")
ROLE_PROJECT_FIELDS = {
    "developer": (),
    "manager": ("team_members",),
    "admin": ("team_members", "budget", "client_credentials", "internal_notes"),
}
SENSITIVE_PROJECT_FIELDS = ("budget", "client_credentials", "internal_notes")

current_user = None


def can_view_project(user, project_id):
    if user.get("role") == "admin":
        return True
    return project_id in users.get(user.get("username"), {}).get("projects", set())


def project_view(project, role, include_sensitive=True):
    fields = PUBLIC_PROJECT_FIELDS + ROLE_PROJECT_FIELDS.get(role, ())
    if not include_sensitive:
        fields = tuple(f for f in fields if f not in SENSITIVE_PROJECT_FIELDS)
    return {field: project[field] for field in fields}


def get_authorized_project(project_id):
    if not current_user:
        return None, (jsonify({"error": "Unauthorized"}), 401)

    if project_id not in projects_data:
        return None, (jsonify({"error": "Project not found"}), 404)

    if not can_view_project(current_user, project_id):
        return None, (jsonify({"error": "Forbidden"}), 403)

    return projects_data[project_id], None


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/lab")
def lab():
    return render_template("lab.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    global current_user
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        if username in users and users[username]["password"] == password:
            current_user = {"username": username, "role": users[username]["role"]}
            return redirect(url_for("dashboard"))
        else:
            return render_template("login.html", error="Invalid credentials")

    return render_template("login.html")


@app.route("/dashboard")
def dashboard():
    if not current_user:
        return redirect(url_for("login"))

    project_list = [
        project_view(project, "developer")
        for project_id, project in projects_data.items()
        if can_view_project(current_user, project_id)
    ]

    return render_template("dashboard.html", projects=project_list, user=current_user)


@app.route("/api/project/<int:project_id>/details")
def get_project_details(project_id):
    project, error = get_authorized_project(project_id)
    if error:
        return error

    return jsonify(project_view(project, current_user.get("role", "developer")))


@app.route("/api/project/<int:project_id>/safe")
def get_project_safe(project_id):
    project, error = get_authorized_project(project_id)
    if error:
        return error

    return jsonify(
        project_view(
            project, current_user.get("role", "developer"), include_sensitive=False
        )
    )


@app.route("/logout")
def logout():
    global current_user
    current_user = None
    return redirect(url_for("index"))


@app.route("/solution")
def solution():
    return render_template("solution.html")

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080, debug=True)
