# Identification and Authentication Failures Lab

This lab demonstrates OWASP Top 10 vulnerability Security Misconfiguration. 

## Vulnerabilities Demonstrated

1. Lab 1: Header-based Authentication
   - Shows why client-controlled headers such as X-Host must not grant admin access
   - The secret key is only returned to a server-side admin session (`POST /lab1/login`)
   - Configure via environment: `LAB1_ADMIN_PASSWORD`, `LAB1_SECRET_KEY`, `LAB1_AUTH_KEY`,
     `FLASK_SECRET_KEY` (admin login and `X-Custom-Auth` checks are disabled when unset)
   
2. Lab 2: Debug Mode Exploitation
   - Debug=True setting exposes stack traces
   - Goal is to trigger a 500 error to access sensitive data

3. Lab 3: JWT Cookie Authentication
   - Uses JWT tokens for authentication
   - Cookie-based admin access

## Setup Instructions

### Prerequisites
- Docker
- Docker Compose

### Running the Lab

1. Build and run the containers:
```bash
docker-compose up --build
```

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
python app.py
```

4. Access the lab at http://localhost:5009

## Warning

This application contains intentional vulnerabilities for educational purposes. DO NOT deploy this in a production environment.
