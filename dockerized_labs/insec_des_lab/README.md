# Insecure Deserialization Lab

A web application explaining insecure deserialization vulnerabilities in Python's pickle module.

## Description

This lab explains the dangers of insecure deserialization with Python's pickle module. Its user token is HMAC-signed JSON, so it is not exploitable via pickle. The application allows users to:

1. Create a regular user account
2. Receive a serialized token
3. Submit the token for deserialization
4. See that tampering with the token is rejected

## Features

- HMAC-signed JSON user token (set `LAB_SECRET_KEY` to keep tokens valid across restarts)
- Base64 encoded token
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

## Lab Structure

```
insec_des_lab/
├── docker-compose.yml    # Docker Compose configuration
├── Dockerfile           # Docker container definition
├── main.py             # Flask application
├── requirements.txt    # Python dependencies
├── static/            # Static assets
│   └── style.css     # Theme and styling
└── templates/        # HTML templates
    ├── base.html    # Base template with theme support
    ├── index.html   # Main page
    └── result.html  # Results display
```

## Vulnerability Details

The original lab sent a pickled `User` token to the client and passed it back to `pickle.loads()`. That let anyone flip `is_admin`, or send a pickle whose `__reduce__` runs arbitrary commands in the container.

The lab now issues a base64 JSON token signed with HMAC-SHA256 (`LAB_SECRET_KEY`). `/deserialize` verifies the signature before parsing the JSON, so tampered or pickled tokens are rejected as invalid.

## Mitigation Strategies

To prevent insecure deserialization vulnerabilities:

1. Never use pickle for user-controlled data
2. Use secure serialization formats like JSON
3. Implement digital signatures for serialized data
4. Validate and sanitize all user input
5. Use principle of least privilege

