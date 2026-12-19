# Software and Data Integrity Failures Lab

This lab demonstrates common software and data integrity failures through two practical examples:

1. **Lab 1: Insecure Deserialization**
   - Explains why unpickling client-supplied data leads to code execution
   - The role is kept in Flask's signed session instead of a pickled cookie

2. **Lab 2: Software Supply Chain Attack**
   - Shows how download links can be manipulated
   - Demonstrates client-side injection vulnerabilities
   - Learn about supply chain integrity issues

## Running the Lab

1. Build and start the container:
   ```bash
   export FLASK_SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")
   docker-compose up --build
   ```

2. Access the lab at http://localhost:5011

## Lab Solutions

### Lab 1
The role used to be a base64-encoded pickle in an unsigned `token` cookie, which
let anyone run code in the container by sending a crafted pickle. The role now
lives in Flask's signed session (keyed by `FLASK_SECRET_KEY`, or a random key per
process when unset), so a tampered cookie is rejected and nothing is unpickled.

### Lab 2 Solution
To solve Lab 2:
1. Input a username with XSS payload that modifies the download link
2. The download link can be changed to fetch fake.txt instead of real.txt

## Security Notes
This is a deliberately vulnerable application for educational purposes. Do not use any of these practices in production code.
