# Identification and Authentication Failures Lab

This lab demonstrates OWASP Top 10 vulnerability Identification and Authentication Failures. 

## Vulnerabilities Demonstrated

1. Lab 1 - OTP Login:
   - 6-digit codes generated with `secrets`, delivered out of band (never shown on the page)
   - One challenge per email kept server side and referenced from the signed Flask session
   - Codes expire after 5 minutes and are single use
   - After 5 failed attempts the email is locked for 5 minutes; requesting a new code does not reset the count
   - Missing or empty codes are rejected; codes are compared with `hmac.compare_digest`
   - The lab has no mail transport: with `OTP_LOG_DELIVERY=1` (set in `docker-compose.yml`) the code is written to the container log
   - Set the `SECRET_KEY` environment variable to keep sessions valid across restarts

2. Lab 2 - Admin Panel:
   - Uses Argon2 for password hashing
   - Implements account lockout after 5 failed attempts
   - 24-hour lockout period
   - Tracks failed login attempts
   - Vulnerable to denial of service by locking out admin

3. Lab 3 - Session Management:
   - Uses UUID-based session tokens
   - Demonstrates session handling with database storage
   - Pre-configured users with SHA256 hashed passwords
   - Allows session invalidation/logout
   - Vulnerable to session fixation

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

4. Access the lab at http://localhost:5007

## Warning

This application contains intentional vulnerabilities for educational purposes. DO NOT deploy this in a production environment.
