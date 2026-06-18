# Secure Login System

A secure login web app built with Node.js, SQLite, bcrypt password hashing, signed server-side sessions, validation, CSRF checks, and optional authenticator-style 2FA.

## Features

- User registration and login
- Password hashing with bcrypt
- Input validation for username, email, and password strength
- Prepared SQL statements to protect against SQL injection
- Session management with secure logout
- CSRF token checks on form submissions
- Optional TOTP-style 2FA setup and verification
- Basic security headers

## Setup

```bash
npm start
```

Open:

```text
http://localhost:3000
```

## Demo Flow

1. Register a new account.
2. Log in with your username and password.
3. Open the dashboard.
4. Optionally enable 2FA and use the generated code.
5. Logout safely.

## Project Structure

```text
secure-login-system/
├── public/
│   └── styles.css
├── src/
│   ├── auth.js
│   ├── db.js
│   ├── security.js
│   ├── sqlite_bridge.py
│   ├── templates.js
│   ├── totp.js
│   └── validation.js
├── vendor/
│   └── bcrypt.js
├── .env.example
├── package.json
└── server.js
```

No package installation is required because bcrypt is vendored and SQLite is accessed through Python's built-in `sqlite3` module.
