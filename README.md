# Secure Authentication Lab

A small local authentication service built with Node.js and no third-party runtime dependencies.

## Features

- Passwords are hashed with Node's `scrypt` KDF and a unique random salt.
- Server-side username and password policy validation.
- HttpOnly, Secure, SameSite=Strict session cookie.
- 30-minute server-managed session expiry.
- Logout deletes the server session and expires the cookie.
- Authentication endpoints use generic login errors.
- Per-IP login rate limiting: five failed or successful attempts per 15 minutes.
- Optional automated tests for hashing, login, brute-force control, and invalid sessions.

## Run locally

```bash
npm test
npm start
```

Open `http://localhost:3000`.

Create an account with a username of 3-32 letters, numbers, `_`, or `-`, and a password of 12-128 characters containing at least three character types (lowercase, uppercase, digit, and symbol).

## Test coverage

```text
node --test
```

The tests cover password hashing, secure login cookies, brute-force limits, and invalid/expired sessions.

## Security notes

This beginner lab uses in-memory users and sessions, so restarting the server clears accounts and sessions. It is intended for local learning, not as a production credential store. For production, use HTTPS, durable storage, a CSRF strategy, secure secret configuration, account lockout/monitoring, and a threat-reviewed framework.
