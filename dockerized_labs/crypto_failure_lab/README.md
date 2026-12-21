# Cryptographic Failure Lab

This is a deliberately vulnerable Flask application demonstrating Cryptographic Failure vulnerabilities. This lab is part of the PyGoat project and contains three different scenarios.

## Vulnerabilities Demonstrated

1. Weak Hashing (e.g., MD5)
   - Uses weak, fast, and outdated hashing algorithms (MD5).
   - Hashes are easily crackable using precomputed hash tables (rainbow tables).
   - Demonstrates poor password protection practices.

2. Improved Hashing (But Still Crackable)
   - Uses slightly better but still fast hashing algorithm (SHA1).
   - Still vulnerable to brute-force attacks due to lack of salting or key stretching.
   - Emphasizes that even better hash algorithms without proper usage are weak.
   - Highlights importance of adaptive hashing.

1. Hardcoded Credentials 
   - Non-admin credentials are provided through environment variables.
   - Challenge is to escalate privileges or bypass auth to access admin-only data.

## Seed Accounts

Seed account passwords are hashed with argon2id at startup and are never committed to the repository. Set them through environment variables (at least 12 characters); any account without a valid password gets a random one and cannot be used to log in.

| Variable | Account |
| --- | --- |
| `CRYPTO_LAB_USER1_PASSWORD` | Labs 1 and 2 `user1` |
| `CRYPTO_LAB_ADMIN_PASSWORD` | Labs 1 and 2 `admin` |
| `CRYPTO_LAB_USER2_PASSWORD` | Labs 1 and 2 `user2` |
| `CRYPTO_LAB3_USERNAME` | Lab 3 username (default `User`) |
| `CRYPTO_LAB3_PASSWORD` | Lab 3 password |

When the lab is launched from the PyGoat UI, set these variables on the `web` service (the root `docker-compose.yml` passes them through); PyGoat forwards them only to crypto failure lab containers.

Each client IP is limited to 5 failed login attempts per 5 minutes.

## Running the Lab

1. Build and run with Docker:
```bash
docker-compose up --build
```

2. Access the lab at http://localhost:5000

## Security Notice

This application contains intentional security vulnerabilities for educational purposes. DO NOT deploy this in a production environment or expose it to the public internet.
