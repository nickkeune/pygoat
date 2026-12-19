# Broken Access Control Lab

A vulnerable web application demonstrating broken access control vulnerabilities in a Flask application.

## Description

This lab demonstrates broken access control vulnerabilities by implementing a vulnerable authentication system. The application allows users to:

1. Log in as a regular user (jack:jacktheripper)
2. Attempt to access admin content
3. Exploit the broken access control to gain admin privileges

## Features

- Vulnerable cookie-based access control
- User role system (regular user vs admin)
- Docker containerization
- Light/Dark theme support

## Security Warning

⚠️ This lab contains intentionally vulnerable code for educational purposes. Do not use this code in production environments.

## Installation

### Using Docker (Recommended)

1. Build and run using Docker Compose:
```bash
docker-compose up --build
```

2. Access the lab at http://localhost:8080

### Manual Setup

1. Create a virtual environment:
```bash
python -m venv venv
source venv/bin/activate  # Linux/Mac
# or
venv\Scripts\activate     # Windows
```

2. Install requirements:
```bash
pip install -r requirements.txt
```

3. Run the application:
```bash
python main.py
```

## Access Control Design

The lab previously trusted a client-set `admin` cookie to decide admin status. It now:

1. Stores only the logged-in username in Flask's signed session
2. Looks up the user's `is_admin` role server-side on every request
3. Sets no client-controlled role cookie

## Mitigation Strategies

To prevent broken access control vulnerabilities:

1. Implement proper session management
2. Use secure tokens (like JWT) for authorization
3. Implement proper access control checks
4. Never trust client-side data
5. Use the principle of least privilege
6. Log and monitor access control failures 