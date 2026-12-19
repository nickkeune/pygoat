# Software and Data Integrity Failures Lab

This lab demonstrates common software and data integrity failures through two practical examples:

1. **Lab 1: Insecure Deserialization**
   - Explains pickle deserialization vulnerabilities in Python
   - Shows the safe pattern: a signed JSON token (`itsdangerous`) instead of a pickled cookie

2. **Lab 2: Software Supply Chain Attack**
   - Shows how download links can be manipulated
   - Demonstrates client-side injection vulnerabilities
   - Learn about supply chain integrity issues

## Running the Lab

1. Build and start the container:
   ```bash
   docker-compose up --build
   ```

2. Access the lab at http://localhost:5011

## Lab Solutions

### Lab 1
The `token` cookie used to be a base64-encoded pickle, which let anyone run code in
the container by sending a crafted cookie. It is now a JSON payload signed with
`SECRET_KEY` (set it via the `SECRET_KEY` environment variable; a random key is used
otherwise), so a modified cookie is rejected instead of deserialized.

### Lab 2 Solution
To solve Lab 2:
1. Input a username with XSS payload that modifies the download link
2. The download link can be changed to fetch fake.txt instead of real.txt

## Security Notes
This is a deliberately vulnerable application for educational purposes. Do not use any of these practices in production code.
