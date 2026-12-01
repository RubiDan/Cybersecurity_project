# Comunication_LTD - Web Security Project

This project was developed as part of a network security course to demonstrate the practical differences between vulnerable and secure software development. It features a user and customer management system for a fictional telecommunications company, focusing on common web vulnerabilities (SQLi, Stored XSS) and the implementation of appropriate security measures to prevent them.

## 🛠️ Technologies

* **Back-End:** Python 3.13, Flask
* **Database:** PostgreSQL (local installation, or the `postgres:18` container via Docker Compose)
* **Database Driver:** `psycopg2`
* **Email:** Flask-Mail (SMTP / Gmail)
* **Front-End:** Pure HTML, CSS, JavaScript

## Running the Applications

The project can be run in either of two ways. Both run the same code and the same `database_setup.sql`, and both serve the apps at the same addresses:

| | [Locally](#running-locally) | [Docker Compose](#running-with-docker-compose) |
|---|---|---|
| Requires | Python 3.13 + a local PostgreSQL install | Docker Desktop only |
| Database | Your local PostgreSQL, created manually with `psql` | A `postgres:18` container, created automatically on first start |
| `DB_PASSWORD` means | The password of your local `postgres` user | Any password you choose; it becomes the container's `postgres` password on first start |
| Start command | `python app.py` in each app folder | `docker compose up --build -d` from the project root |
| Vulnerable app | <http://localhost:5000> | <http://localhost:5000> |
| Secure app | <http://localhost:5001> | <http://localhost:5001> |

Pick one way at a time. Both use ports 5000 and 5001 on your machine, so they cannot run simultaneously. The two setups keep separate data: users registered in one do not appear in the other.

### Running Locally

1. **Install the dependencies** (run from the project root):
   ```bash
   pip install -r requirements.txt
   ```
2. **Set `DB_PASSWORD`** to your local PostgreSQL password (see [Database Password](#database-password-windows-environment-variable)). *(Optional)* Set the mail variables (see [Email Configuration](#email-configuration-gmail)).
3. **Create the databases** once. Run this from the project root. It uses the psql-only `\gexec`/`\c` meta-commands, so it must be run with `psql`:
   ```bash
   psql -U postgres -f database_setup.sql
   ```
4. **Run the apps.** Each one runs independently against its own database, so use a separate terminal for each:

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

## Running with Docker Compose

`docker-compose.yml` defines three services: `db` (the `postgres:18` image), `vulnerable` (port 5000) and `secure` (port 5001). Each app is built from its own `Dockerfile`. Your local PostgreSQL install is not used, and Python does not need to be installed.

### Prerequisites
1. **Docker Desktop** must be installed and running.
2. **`DB_PASSWORD`** must be set (see [Database Password](#database-password-windows-environment-variable) below). On first start it becomes the password of the containerized PostgreSQL, so any value works and it does not need to match a local install. If it is unset, Compose refuses to start with `DB_PASSWORD is not set`. As an alternative to an environment variable, put `DB_PASSWORD=...` in a `.env` file next to `docker-compose.yml`. That file is git-ignored and excluded from the images, and a variable already set in your shell takes precedence over it.
3. *(Optional)* **`MAIL_USERNAME` / `MAIL_PASSWORD`** (see [Email Configuration](#email-configuration-gmail)). They are passed into both app containers if set. Without them, everything works except sending the reset email.
4. **Ports 5000 and 5001** on your machine must be free. Stop any locally running `python app.py` first.

### Start
Run from the project root:
```powershell
docker compose up --build -d
```
- Vulnerable app: <http://localhost:5000>
- Secure app: <http://localhost:5001>

On the first start, the `db` container runs `database_setup.sql` automatically, so no manual `psql` step is needed. The apps start only after `db` passes its healthcheck. Check the status with `docker compose ps`. `db` should show `(healthy)`.

### Useful commands
| Task | Command |
|------|---------|
| Rebuild after a code change | `docker compose up --build -d` |
| Show status | `docker compose ps` |
| Follow one service's logs | `docker compose logs -f vulnerable` |
| Open psql in a database | `docker compose exec db psql -U postgres -d comunication_vuln_db` |
| Stop (**data is kept**) | `docker compose down` |
| Stop and **delete all data** | `docker compose down -v` |

### Notes
- **Data persistence:** database data lives in the `pgdata` volume, which survives `docker compose down`. Only `down -v` deletes it. On the next start, the database is recreated from `database_setup.sql`.
- **Changing `DB_PASSWORD` later has no effect on an existing volume.** The PostgreSQL password is set only when the volume is first initialized. Run `docker compose down -v` to reinitialize (this deletes all data).
- **Database host:** the apps reach PostgreSQL by its service name, `db`. Compose sets the `DB_HOST` environment variable to `db` inside the app containers only, and `get_db()` uses it instead of the `localhost` in `config.json`. When `DB_HOST` is unset, as in local runs, `config.json` is used unchanged. **Do not set `DB_HOST` in your Windows environment**, or local runs will try to connect to a host named `db` and fail.
- **Network exposure:** both apps are published on `127.0.0.1` only, so other machines on your network cannot reach them. This matters because the vulnerable app is intentionally exploitable. The database port is not published at all and is reachable only from the two app containers.
- **Database privileges:** both apps connect as the PostgreSQL superuser `postgres`. In the vulnerable app, SQL injection therefore runs with superuser rights, which can extend to running commands inside the `db` container. Run the project only on your own machine.
- Inside the containers, the apps run with `flask run`, so Flask debug mode is off and the Werkzeug debugger is not exposed.

## Database Password (Windows environment variable)

The PostgreSQL password is **not** stored in `config.json` — it is read from the `DB_PASSWORD` environment variable so the secret stays out of source control, the same way the mail credentials are handled. `get_db()` reads `DB_PASSWORD` and only falls back to the (empty) `config.json` value if the variable is unset. Both apps connect as the `postgres` user, so the single `DB_PASSWORD` variable serves both.

The same variable is used by both run modes:
- **Locally:** it must match the password of your local PostgreSQL `postgres` user.
- **Docker Compose:** it sets the password of the containerized PostgreSQL on its first start, and is passed into both app containers. Any value works. Reusing your local password is fine.

Set it once for your user account (PowerShell). `setx` persists across reboots but only affects **new** terminals, so close and reopen your terminal (or VS Code) afterward:
```powershell
setx DB_PASSWORD "your-postgres-password"
```
For the current session only, use `$env:DB_PASSWORD = "your-postgres-password"` instead. Verify in a fresh terminal with `echo $env:DB_PASSWORD`.

If `DB_PASSWORD` is unset (and `config.json` keeps its empty default), the apps will only connect on a PostgreSQL install configured for `trust` authentication; otherwise the connection fails with an authentication error.

> Note (local runs only): the one-time `psql -U postgres -f database_setup.sql` setup command prompts for the password interactively — that is separate from the app and does not read `DB_PASSWORD`. Under Docker Compose this step runs automatically inside the `db` container.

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

Under Docker Compose the variables are read when the containers are created. If you set them after the containers are already running, run `docker compose up -d` from a new terminal so the app containers are recreated with the new values.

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
- Mail credentials (`MAIL_USERNAME`, `MAIL_PASSWORD`) and the database password (`DB_PASSWORD`) are read from environment variables, never stored in `config.json` — secrets stay out of source control. Only the non-secret settings (DB host/port/user/name, mail server/port/TLS, password policy, lockout) live in `config.json`. The DB host can be overridden by the non-secret `DB_HOST` environment variable, which Docker Compose uses to point both apps at the `db` container. See **Database Password**, **Email Configuration (Gmail)** and **Running with Docker Compose** above.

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
├── requirements.txt            # Python dependencies (shared by both apps)
├── docker-compose.yml          # Runs db + both apps in containers
├── .dockerignore               # Keeps .venv, .git, caches and secrets out of the images
├── vulnerable_app/
│   ├── Dockerfile              # Image for the vulnerable app (port 5000)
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
    ├── Dockerfile              # Image for the secure app (port 5001)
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
