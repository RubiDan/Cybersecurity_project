# Comunication_LTD - Web Security Project

This project was developed as part of a network security course to demonstrate the practical differences between vulnerable and secure software development. It features a user and customer management system for a fictional telecommunications company, focusing on common web vulnerabilities (SQLi, Stored XSS) and the implementation of appropriate security measures to prevent them.

## 🛠️ Technologies

* **Back-End:** Python 3.13, Flask
* **Database:** PostgreSQL (Local Installation)
* **Database Driver:** `psycopg2`
* **Email:** Flask-Mail (SMTP / Gmail)
* **Front-End:** Pure HTML, CSS, JavaScript

## Running the Applications

Each app runs independently against its own database.

**Vulnerable app** (port 5000):
```bash
cd vulnerable_app
python app.py
```

**Secure app** (port 5001):
```bash
cd secure_app
python app.py
```

Before running either app, create the databases (uses psql-only `\gexec`/`\c` meta-commands, so it must be run with `psql`):
```bash
psql -U postgres -f database_setup.sql
```

## Database Password (Windows environment variable)

The PostgreSQL password is **not** stored in `config.json` — it is read from the `DB_PASSWORD` environment variable so the secret stays out of source control, the same way the mail credentials are handled. `get_db()` reads `DB_PASSWORD` and only falls back to the (empty) `config.json` value if the variable is unset. Both apps connect as the `postgres` user, so the single `DB_PASSWORD` variable serves both.

Set it once for your user account (PowerShell). `setx` persists across reboots but only affects **new** terminals, so close and reopen your terminal (or VS Code) afterward:
```powershell
setx DB_PASSWORD "your-postgres-password"
```
For the current session only, use `$env:DB_PASSWORD = "your-postgres-password"` instead. Verify in a fresh terminal with `echo $env:DB_PASSWORD`.

If `DB_PASSWORD` is unset (and `config.json` keeps its empty default), the apps will only connect on a PostgreSQL install configured for `trust` authentication; otherwise the connection fails with an authentication error.

> Note: the one-time `psql -U postgres -f database_setup.sql` setup command prompts for the password interactively — that is separate from the app and does not read `DB_PASSWORD`.

## Email Configuration (Gmail)

The Forgot Password flow sends the SHA-1 reset token by email via Flask-Mail. The non-secret transport settings (`smtp.gmail.com`, port `587`, TLS) live in each app's `config.json` and are already set up for Gmail — **no code changes are needed**. The credentials themselves are **not** stored in `config.json`; they are read from environment variables so secrets are never committed to the repository:

- `MAIL_USERNAME` — your Gmail address (also used as the From address)
- `MAIL_PASSWORD` — a Gmail **App Password** (not your normal account password)

### 1. Create a Gmail App Password
Gmail blocks normal-password SMTP logins, so you need an App Password:
1. Enable **2-Step Verification** at <https://myaccount.google.com/security> (required before App Passwords are available).
2. Go to <https://myaccount.google.com/apppasswords>, create a password (e.g. named "Comunication LTD"), and copy the 16-character value. **Remove the spaces** when using it.

### 2. Set the environment variables (Windows / PowerShell)
Persist them for your user account (survives new terminals and reboots):
```powershell
setx MAIL_USERNAME "youraddress@gmail.com"
setx MAIL_PASSWORD "abcdefghijklmnop"
```
`setx` only affects **new** terminals — close and reopen your terminal afterward. To set them for the current session only, use `$env:MAIL_USERNAME = "..."` instead.

### 3. Verify
After reopening the terminal, confirm the variables are loaded:
```powershell
echo $env:MAIL_USERNAME
```
Then run an app and use the **Forgot Password** screen — the reset token is emailed to the address the target user registered with. If the variables are not set, the apps still start normally; only the reset-email send will fail.

## Security Requirements

### Vulnerable Application
- SQL Injection in Login (string concatenation — full authentication bypass)
- SQL Injection in Register (string concatenation in INSERT)
- SQL Injection in Add Customer (string concatenation in INSERT)
- Stored XSS in Customer Names (`app.jinja_env.autoescape = False`)
- Username enumeration in Login — distinct "Username does not exist." vs. "Incorrect password." messages, so an attacker can confirm which usernames exist

### Secure Application
- Parameterized queries via `psycopg2` (`%s` placeholders) in all three locations above
- Special-character encoding on the Register screen — `username` run through `html.escape` (`encode_special_chars()`) as a second, encoding-based defense layered on the parameterized INSERT
- Jinja2 autoescaping left at its default (enabled for `.html` templates)
- Login password check done in Python — no second SQL query
- Login always returns the same generic "Invalid username or password." message, whether the username doesn't exist or the password is wrong, preventing username enumeration

### Secret Management (both apps)
- Mail credentials (`MAIL_USERNAME`, `MAIL_PASSWORD`) and the database password (`DB_PASSWORD`) are read from environment variables, never stored in `config.json` — secrets stay out of source control. Only the non-secret settings (DB host/port/user/name, mail server/port/TLS, password policy, lockout) live in `config.json`. See **Database Password** and **Email Configuration (Gmail)** above.

## Password Policy

- Minimum length: 10 characters
- Uppercase letter required
- Lowercase letter required
- Digit required
- Special character required
- Dictionary check against `dictionary.txt`
- Password history: last 3 passwords cannot be reused

## Password Storage

- Unique random salt generated per user (`secrets.token_hex(32)`)
- Salt stored separately in the `users` table
- Passwords hashed with HMAC-SHA256 (key = salt, message = password)
- Plain-text passwords never stored

## Login Security

- Maximum login attempts: 3
- After 3 failed login attempts, the account must be locked
- Lock duration: 30 minutes
- Failed attempts counter resets after successful login

## Password Reset Flow

- User submits their username on the Forgot Password page
- A SHA-1 reset token (`hashlib.sha1`) is generated and stored with a 1-hour expiry
- The token is sent to the user's registered email via Flask-Mail (email body contains the token only)
- On submit, the user is redirected to the Verify Reset Token page, which asks for the token only
- If the token is valid, it's remembered in the session and the user is taken to the Reset Password page to choose a new password (no need to re-enter the token there)
- If the token is invalid or expired, the user is redirected straight to the Login page
- Token is cleared from the database (and from the session) on successful reset

## Routes

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/` | No | Redirect to `/system` or `/login` |
| GET, POST | `/login` | No | Login |
| GET, POST | `/register` | No | Register new account |
| POST | `/logout` | Yes | Clear session, redirect to login |
| GET, POST | `/forgot-password` | No | Request a password reset token |
| GET, POST | `/verify-reset-token` | No | Submit the reset token; on success, continue to Reset Password |
| GET, POST | `/reset-password` | No | Set a new password (requires a verified token in the session) |
| GET, POST | `/change-password` | Yes | Change password while logged in |
| GET | `/system` | Yes | Main dashboard — customer list |
| POST | `/add-customer` | Yes | Add a new customer record — flashes "Customer {first_name} {last_name} added successfully." and shows the new record at the top of the list |

## Pages

- Login
- Register
- Forgot Password
- Verify Reset Token
- Reset Password
- Change Password
- System Screen

## Database Tables

| Table | Purpose |
|-------|---------|
| `users` | Application accounts (username, email, password hash, salt, reset token) |
| `password_history` | Last N password hashes per user for reuse prevention |
| `sectors` | Market segments a customer belongs to (seeded reference data: Residential, Business, Enterprise, Government) |
| `packages` | Internet browsing plans a customer subscribes to (seeded reference data: Basic, Standard, Premium, Ultra) |
| `customers` | Customer records managed by logged-in users; references `sectors` and `packages` via `sector_id`/`package_id` |

Two separate databases are used:
- `comunication_vuln_db` — vulnerable application
- `comunication_sec_db` — secure application

## 📂 Project Structure

The project is divided into two separate environments, each operating against its own dedicated database. This ensures that destructive attacks performed on the vulnerable version do not affect the data in the secure version. The graphical user interface (GUI) remains 100% identical across both versions.

```text
Cyber_Project/
├── database_setup.sql          # Creates both PostgreSQL databases and all tables (run via psql)
├── vulnerable_app/
│   ├── app.py                  # Flask server — intentionally vulnerable
│   ├── config.json             # DB connection, password policy, mail transport (no secrets)
│   ├── dictionary.txt          # Common passwords for dictionary check
│   └── templates/
│       ├── base.html
│       ├── login.html
│       ├── register.html
│       ├── forgot_password.html
│       ├── verify_reset_token.html
│       ├── reset_password.html
│       ├── change_password.html
│       └── system.html
└── secure_app/
    ├── app.py                  # Flask server — parameterized queries, autoescaping
    ├── config.json
    ├── dictionary.txt
    └── templates/              # Byte-for-byte identical to vulnerable_app/templates/
        ├── base.html
        ├── login.html
        ├── register.html
        ├── forgot_password.html
        ├── verify_reset_token.html
        ├── reset_password.html
        ├── change_password.html
        └── system.html
```
