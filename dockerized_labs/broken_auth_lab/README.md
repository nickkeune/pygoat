# Broken Authentication Lab

This is a deliberately vulnerable web application that demonstrates common authentication vulnerabilities. It is designed for educational purposes to help understand various authentication security issues and their prevention.

## Vulnerabilities Included

1. Insecure Session Management
2. Vulnerable "Remember Me" Functionality
3. Predictable Password Reset Tokens
4. Debug Mode Enabled in Production

## Setup Instructions

### Prerequisites
- Docker
- Docker Compose

### Running the Lab

1. Clone the repository
2. Navigate to the broken_auth_lab directory
3. Build and run the container:
   ```bash
   docker-compose up --build
   ```
4. Access the lab at http://localhost:5000

### Seeded Accounts

The lab seeds two accounts, `admin` (admin@example.com) and `user` (user@example.com).
Their passwords are not hardcoded: set `BROKEN_AUTH_ADMIN_PASSWORD` and
`BROKEN_AUTH_USER_PASSWORD` (at least 12 characters) to choose them, or leave them unset
and a random password is generated and printed to the container logs at startup.

Passwords are stored as salted hashes, registration requires at least 12 characters, and
`/login` is rate limited per IP and per account after repeated failures.

## Lab Exercises

1. **Session Token Analysis**
   - Login with remember me enabled
   - Analyze the session cookie structure
   - Try to manipulate the session token

2. **Password Reset Exploitation**
   - Request a password reset
   - Analyze the reset token generation
   - Try to predict or manipulate reset tokens

3. **Role Escalation**
   - Login as a regular user
   - Try to escalate privileges to admin

## Security Notice

This application contains intentional security vulnerabilities for educational purposes. DO NOT deploy this in a production environment or expose it to the public internet.

## Prevention Tips

1. Implement strong password policies
2. Use secure password hashing (bcrypt, Argon2)
3. Implement proper session management
4. Use secure token generation
5. Implement rate limiting and brute force protection
6. Use HTTPS
7. Implement proper access controls
8. Enable security headers
9. Use secure configuration in production 