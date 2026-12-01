# Vulnerable App — Comunication LTD

The intentionally vulnerable version of the Comunication LTD web application. Runs on port **5000** against `comunication_vuln_db`. Used for demonstrating SQL Injection and Stored XSS in a controlled educational environment.

> **Warning:** This app contains real, working vulnerabilities. Run it only in an isolated local environment — never expose it to a network.

## How to Run

This app can be run locally or with Docker Compose. Either way, it is served at <http://localhost:5000>. See [Running the Applications](../README.md#running-the-applications) in the root README for the full steps of both.

**Locally:** from the project root, create the databases (once), then start the app:

```bash
psql -U postgres -f database_setup.sql
cd vulnerable_app
python app.py
```

**Docker Compose:** run from the project root. It starts this app, the secure app and PostgreSQL together, and creates the databases automatically:

```bash
docker compose up --build -d
```

The image is built from [Dockerfile](Dockerfile).

## Configuration

All settings are read from [config.json](config.json) — nothing is hardcoded in `app.py`. The exceptions are the **secrets** (the database password and the mail credentials), which are read from environment variables (see below) so they are never committed to the repository.

| Key | Value |
|-----|-------|
| Database | `comunication_vuln_db` |
| Port | `5000` |
| Max login attempts | `3` |
| Lockout duration | `30 minutes` |
| Reset token expiry | `60 minutes` |
| Password history limit | `3` |

**Database password** is *not* stored in `config.json`. `get_db()` reads it from the `DB_PASSWORD` environment variable and only falls back to the empty `config.json` value if the variable is unset. Set it on Windows with `setx DB_PASSWORD "your-postgres-password"` (reopen the terminal afterward) — see the **Database Password** section in the [root README](../README.md).

**Database host** comes from `config.json` (`localhost`) unless the `DB_HOST` environment variable is set. Docker Compose sets it to `db` inside the container so the app reaches the PostgreSQL container. Leave it unset for local runs.

**Mail credentials** are *not* stored in `config.json`. `MAIL_USERNAME` and `MAIL_PASSWORD` are read from the `MAIL_USERNAME` / `MAIL_PASSWORD` environment variables; `config.json` keeps only the non-secret transport settings (`MAIL_SERVER`, `MAIL_PORT`, `MAIL_USE_TLS`, `MAIL_DEFAULT_SENDER`). Set the variables before running so the password-reset email works — see the **Email Configuration (Gmail)** section in the [root README](../README.md).

## Vulnerabilities

### 1. SQL Injection — `POST /login` (authentication bypass)

The username is concatenated directly into the SQL string. Two queries are injectable:

**Query 1** — user lookup:
```sql
SELECT ... FROM users WHERE username = '<input>'
```
Payload: `' OR '1'='1' --`
Result: returns the first row in the table, bypassing the username check entirely.

**Query 2** — password check:
```sql
SELECT ... FROM users WHERE username = '<input>' AND password_hash = '<hash>'
```
Same payload on the username field comments out the `AND password_hash` clause — full authentication bypass with no valid password needed.

**Code location:** [app.py](app.py) lines 185–189 (query 1) and 216–220 (query 2).

---

### 2. SQL Injection — `POST /register`

All four user-supplied fields (`username`, `email`, `password_hash`, `salt`) are concatenated into the INSERT string:

```sql
INSERT INTO users (username, email, password_hash, salt) VALUES ('<username>', '<email>', ...)
```

Injecting a single quote into `username` or `email` breaks the string literal boundary, allowing an attacker to close the VALUES list early and append arbitrary SQL.

**Code location:** [app.py](app.py) lines 289–297.

---

### 3. SQL Injection — `POST /add-customer`

The four free-text customer fields are concatenated into the INSERT string:

```sql
INSERT INTO customers (first_name, last_name, id_number, phone_number, package_id, sector_id, created_by)
VALUES ('<first_name>', '<last_name>', '<id_number>', '<phone_number>', <package_id>, <sector_id>, <user_id>)
```

Example payload in `first_name`: `test'); DROP TABLE customers; --`
This closes the INSERT early and executes a destructive second statement.

`package_id` and `sector_id` come from `<select>` dropdowns and are cast with `int()` before concatenation, so those two columns are not injectable — only `first_name`, `last_name`, `id_number`, and `phone_number` are.

**Code location:** [app.py](app.py) lines 541–553.

---

### 4. Stored XSS — `GET /system` (customer table)

`app.jinja_env.autoescape = False` is set at startup (line 30). This disables HTML escaping for all `{{ }}` template expressions. A customer name stored as:

```html
<script>alert('XSS')</script>
```

is written to the database via the injectable `/add-customer` route and then rendered as raw HTML on the `/system` page for every logged-in user who visits it.

The templates are identical to the secure app — the XSS is caused entirely by the single line in `app.py`, not by the templates.

**Code location:** [app.py](app.py) line 30.

---

## What Is NOT Vulnerable

The following routes use parameterized queries even in this app:

- `POST /forgot-password` — username lookup uses `%s`
- `POST /verify-reset-token` — token lookup uses `%s`
- `POST /reset-password` — token lookup uses `%s`
- `POST /change-password` — user lookup uses `%s`
- `UPDATE` statements for failed attempts, lockout, and token clearing all use `%s`

Password hashing, salt generation, and the reset token flow are identical to the secure app.

## Routes

| Method | Path | Auth required | Description |
|--------|------|---------------|-------------|
| GET | `/` | No | Redirect to `/system` or `/login` |
| GET, POST | `/login` | No | Authenticate user — **SQLi in both queries** |
| GET, POST | `/register` | No | Create new account — **SQLi in INSERT** |
| POST | `/logout` | Yes | Clear session |
| GET, POST | `/forgot-password` | No | Request a reset token by email |
| GET, POST | `/verify-reset-token` | No | Submit the reset token; on success, continue to Reset Password |
| GET, POST | `/reset-password` | No | Set a new password (requires a verified token in the session) |
| GET, POST | `/change-password` | Yes | Change password while logged in |
| GET | `/system` | Yes | Dashboard — customer list — **Stored XSS render point** |
| POST | `/add-customer` | Yes | Add a customer record — **SQLi + XSS injection point** |

## File Structure

```
vulnerable_app/
├── Dockerfile          # Image definition used by docker-compose.yml (port 5000)
├── app.py              # Flask server — string-concatenated queries, autoescape disabled
├── config.json         # DB, mail transport, password policy, login security settings (no secrets)
├── dictionary.txt      # Common passwords rejected by the password policy
└── templates/          # Byte-for-byte identical to secure_app/templates/
    ├── base.html           # Shared layout, navbar, flash messages, CSS
    ├── login.html
    ├── register.html
    ├── forgot_password.html
    ├── verify_reset_token.html
    ├── reset_password.html
    ├── change_password.html
    └── system.html         # Dashboard — XSS payloads execute here
```
