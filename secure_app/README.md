# Secure App — Comunication LTD

The secure version of the Comunication LTD web application. Runs on port **5001** against `comunication_sec_db`. All vulnerabilities present in `vulnerable_app` are fixed here through parameterized queries, special-character encoding (Register), and Jinja2 autoescaping.

## How to Run

This app can be run locally or with Docker Compose. Either way, it is served at <http://localhost:5001>. See [Running the Applications](../README.md#running-the-applications) in the root README for the full steps of both.

**Locally:** from the project root, create the databases (once), then start the app:

```bash
psql -U postgres -f database_setup.sql
cd secure_app
python app.py
```

**Docker Compose:** run from the project root. It starts this app, the vulnerable app and PostgreSQL together, and creates the databases automatically:

```bash
docker compose up --build -d
```

The image is built from [Dockerfile](Dockerfile).

## Configuration

All settings are read from [config.json](config.json) — nothing is hardcoded in `app.py`. The exceptions are the **secrets** (the database password and the mail credentials), which are read from environment variables (see below) so they are never committed to the repository.

| Key | Value |
|-----|-------|
| Database | `comunication_sec_db` |
| Port | `5001` |
| Max login attempts | `3` |
| Lockout duration | `30 minutes` |
| Reset token expiry | `60 minutes` |
| Password history limit | `3` |

**Database password** is *not* stored in `config.json`. `get_db()` reads it from the `DB_PASSWORD` environment variable and only falls back to the empty `config.json` value if the variable is unset. Set it on Windows with `setx DB_PASSWORD "your-postgres-password"` (reopen the terminal afterward) — see the **Database Password** section in the [root README](../README.md).

**Database host** comes from `config.json` (`localhost`) unless the `DB_HOST` environment variable is set. Docker Compose sets it to `db` inside the container so the app reaches the PostgreSQL container. Leave it unset for local runs.

**Mail credentials** are *not* stored in `config.json`. `MAIL_USERNAME` and `MAIL_PASSWORD` are read from the `MAIL_USERNAME` / `MAIL_PASSWORD` environment variables; `config.json` keeps only the non-secret transport settings (`MAIL_SERVER`, `MAIL_PORT`, `MAIL_USE_TLS`, `MAIL_DEFAULT_SENDER`). Set the variables before running so the password-reset email works — see the **Email Configuration (Gmail)** section in the [root README](../README.md).

## Security Fixes vs. Vulnerable App

### SQL Injection — Fixed in three places

All three routes that previously built SQL strings by concatenation now use `%s` parameterized queries. The database driver sends user input as a data value, so injected operators (`OR`, `--`, `'`) cannot alter the query structure.

| Route | Vulnerable pattern | Secure pattern |
|-------|--------------------|----------------|
| `POST /login` | `"... WHERE username = '" + username + "'"` | `"... WHERE username = %s", (username,)` |
| `POST /register` | `"INSERT INTO users ... VALUES ('" + username + "', ...)"` | `"INSERT INTO users ... VALUES (%s, %s, %s, %s)"` |
| `POST /add-customer` | `"INSERT INTO customers ... VALUES ('" + first_name + "', ...)"` | `"INSERT INTO customers ... VALUES (%s, %s, %s, %s, %s, %s, %s)"` |

Additionally, the login route no longer runs a second SQL query to check the password hash — comparison is done in Python. This eliminates the second injectable query that existed in the vulnerable app.

### Special-character encoding — Second defense for the Register screen

The assignment requires *two distinct* mitigation techniques: parameterized queries (above) and special-character encoding for section 1 (Register). To satisfy the second, `POST /register` runs the submitted `username` through `encode_special_chars()` before storing it:

```python
def encode_special_chars(value):
    return html.escape(value, quote=True)   # ' " < > &  ->  HTML entities

username = encode_special_chars(username)
```

Encoding the metacharacters an attacker relies on (`'`, `"`, `<`, `>`, `&`) into their HTML-entity forms means a payload such as `Robert'); DROP TABLE users; --` no longer contains a real quote to break out of a string literal, and any `<script>` tag is neutralized too. This is **defense in depth** — the parameterized `INSERT` is the primary protection; the encoding is the additional, encoding-based technique the brief asks for.

Scope notes:
- Only `username` is encoded. `email` is left byte-accurate so the password-reset message reaches the real address (it is already SQLi-safe via the parameterized query).
- The password is never encoded — it is hashed, never stored or rendered as text.
- `encode_special_chars()` exists only in the secure app; it has no counterpart in `vulnerable_app`.

### Stored XSS — Fixed by autoescaping

The vulnerable app sets `app.jinja_env.autoescape = False`, causing `{{ customer.first_name }}` to render raw HTML. This app leaves autoescaping at its Flask default (enabled for all `.html` templates), so any stored `<script>` tag is rendered as `&lt;script&gt;` — harmless text.

The HTML templates are byte-for-byte identical between both apps. The XSS difference is controlled entirely in `app.py`.

### Secret management — Credentials kept out of source control

Mail credentials (`MAIL_USERNAME`, `MAIL_PASSWORD`) and the database password (`DB_PASSWORD`) are read from environment variables via `os.environ.get(...)`, never stored in `config.json`. This keeps secrets out of the repository, so a leaked or committed config file cannot expose the mailbox used to send password-reset tokens or the database. The database password in particular is read in `get_db()` via `os.environ.get('DB_PASSWORD')`, falling back to the empty `config.json` value only when the variable is unset. Only the non-secret settings (DB host/port/user/name, mail server/port/TLS) live in `config.json`. The same handling is applied identically in the vulnerable app — it is a configuration practice, not a SQLi/XSS fix.

## Password Security

- **Hashing:** HMAC-SHA256 — salt is the key, password is the message
- **Salt:** `secrets.token_hex(32)` — 64-char hex string, unique per user, stored in `users.salt`
- **History:** last 3 password hashes are kept in `password_history`; reuse is blocked by re-hashing candidates with each stored salt
- **Reset token:** `hashlib.sha1(secrets.token_hex(32))` — 40-char hex digest, stored with a 1-hour expiry

## Password Policy

Enforced by `validate_password()` in `app.py`:

- Minimum 10 characters
- At least one uppercase letter
- At least one lowercase letter
- At least one digit
- At least one special character (`!@#$%^&*()_+-=[]{}|;:,.<>?`)
- Not in `dictionary.txt` (case-insensitive)
- Not matching any of the last 3 passwords (checked at change/reset time)

## Login Security

- Failed attempts are tracked per user in `users.failed_attempts`
- After 3 consecutive failures the account is locked for 30 minutes (`users.locked_until`)
- A successful login resets the counter and clears the lock

## Routes

| Method | Path | Auth required | Description |
|--------|------|---------------|-------------|
| GET | `/` | No | Redirect to `/system` or `/login` |
| GET, POST | `/login` | No | Authenticate user |
| GET, POST | `/register` | No | Create new account |
| POST | `/logout` | Yes | Clear session |
| GET, POST | `/forgot-password` | No | Request a reset token by email |
| GET, POST | `/verify-reset-token` | No | Submit the reset token; on success, continue to Reset Password |
| GET, POST | `/reset-password` | No | Set a new password (requires a verified token in the session) |
| GET, POST | `/change-password` | Yes | Change password while logged in |
| GET | `/system` | Yes | Dashboard — customer list |
| POST | `/add-customer` | Yes | Add a customer record |

## File Structure

```
secure_app/
├── Dockerfile          # Image definition used by docker-compose.yml (port 5001)
├── app.py              # Flask server — parameterized queries, special-char encoding, autoescaping on
├── config.json         # DB, mail transport, password policy, login security settings (no secrets)
├── dictionary.txt      # Common passwords rejected by the password policy
└── templates/
    ├── base.html           # Shared layout, navbar, flash messages, CSS
    ├── login.html
    ├── register.html
    ├── forgot_password.html
    ├── verify_reset_token.html
    ├── reset_password.html
    ├── change_password.html
    └── system.html         # Dashboard with add-customer form and customer table
```
