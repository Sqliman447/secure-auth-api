# Secure Authentication API

A backend authentication service built with **Python** and **FastAPI**, designed around security first. It covers the full account lifecycle: registration, login, sessions, password reset and role-based access control, with automated tests that prove each security rule.

## Features

- Registration with **Argon2id** password hashing
- Login with **account lockout** after 5 failed attempts (15 minutes)
- Short-lived **JWT access tokens** (15 minutes)
- **Refresh tokens** with rotation, reuse detection and logout
- **Password reset** with one-time, expiring, hashed tokens
- **Role-based access control** (user and admin) with admin endpoints
- 17 automated tests with pytest

## Security design

The three questions this project was built to answer:

| Question | What happens |
|---|---|
| What if someone enters a wrong password more than 5 times? | The account locks for 15 minutes. Even the correct password is refused (HTTP 429) until the lock ends. |
| What happens when a disabled user reaches a protected endpoint? | They get HTTP 403. The account status is checked in the database on every request, and disabling an account revokes its refresh tokens. |
| Can someone reuse an expired refresh token? | No (HTTP 401). Each refresh token also works only once. If a used token is shown again, the whole session is revoked. |

Other design decisions:

- Passwords are hashed with Argon2id and never stored or logged in plain text.
- Login returns the same error for a wrong password and an unknown email, and a dummy hash keeps timing similar, so attackers cannot discover which emails exist.
- Password reset gives the same response whether or not the email exists.
- Refresh tokens and reset tokens are stored only as SHA-256 hashes.
- All SQL uses parameterized queries to prevent SQL injection.
- A user's role is read from the database on every request. Registration ignores any `role` field, and admins cannot disable their own account.
- Secrets live in a `.env` file that is never committed.

## Tech stack

Python, FastAPI, SQLite, argon2-cffi, PyJWT, pytest.

## Getting started

Clone the project and install the dependencies:

    git clone https://github.com/Sqliman447/secure-auth-api.git
    cd secure-auth-api
    python -m venv venv
    source venv/Scripts/activate
    pip install -r requirements.txt

Create a `.env` file with a random secret (see `.env.example`):

    python -c "import secrets; print('SECRET_KEY=' + secrets.token_hex(32))" > .env

Run the API and open the interactive docs at http://127.0.0.1:8000/docs :

    uvicorn main:app --reload

Run the tests:

    python -m pytest -v

## API endpoints

| Method | Path | Access | Description |
|---|---|---|---|
| GET | /health | Public | Health check |
| POST | /register | Public | Create an account |
| POST | /login | Public | Get an access token and a refresh token |
| POST | /refresh | Refresh token | Exchange a refresh token for new tokens |
| POST | /logout | Refresh token | Revoke the session |
| POST | /forgot-password | Public | Request a password reset |
| POST | /reset-password | Reset token | Set a new password |
| GET | /me | Logged in | Current user |
| GET | /admin/users | Admin | List users |
| POST | /admin/users/{id}/disable | Admin | Disable an account |
| POST | /admin/users/{id}/enable | Admin | Enable an account |

## Known limitations

This is a learning project. Honest notes on what a production system would need:

- Reset tokens are printed to the server console in development mode instead of being emailed. A real deployment needs an email service and `APP_ENV=production`.
- SQLite is used for simplicity. Production should use PostgreSQL.
- There is no HTTPS in local development. Production must sit behind TLS.
- Lockout is per account only. There is no per-IP rate limiting or CAPTCHA, and per-account lockout can be abused to temporarily lock someone out.
- Access tokens already issued stay valid until they expire (up to 15 minutes) after a password reset or account disable. Refresh tokens are revoked immediately.
- The first admin is created with a database script, not through the API.

## Future improvements

Email verification, multi-factor authentication, per-IP rate limiting, PostgreSQL, Docker and CI with GitHub Actions.

## Author

Built by [Sqliman447](https://github.com/Sqliman447) as a first cybersecurity portfolio project.
