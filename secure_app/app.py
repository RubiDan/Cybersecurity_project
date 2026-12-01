import json
import html
import hashlib
import hmac
import secrets
import functools
from os import environ
from os.path import abspath, dirname, join
from datetime import datetime, timedelta

import psycopg2
import psycopg2.extras
from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_mail import Mail, Message

# ── Configuration ─────────────────────────────────────────────────────────────
BASE_DIR = dirname(abspath(__file__))

with open(join(BASE_DIR, 'config.json')) as f:
    config = json.load(f)

# ── Application ───────────────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = config['flask']['secret_key']

# FIX (XSS): The vulnerable app sets app.jinja_env.autoescape = False, which
# causes {{ }} to render raw HTML and allows Stored XSS.
# Here we leave the default untouched: Flask enables autoescaping for all
# .html templates, so {{ customer.first_name }} outputs &lt;script&gt; instead
# of executing it. The templates themselves are identical between both apps.

# ── Mail ──────────────────────────────────────────────────────────────────────
# SECURITY: mail credentials are read from environment variables, never from
# config.json — secrets must not be committed to the repository. Only the
# non-secret transport settings (server, port, TLS) live in config.json.
# Set these in your shell before running, e.g. (PowerShell):
#   $env:MAIL_USERNAME = "you@gmail.com"
#   $env:MAIL_PASSWORD = "your-app-password"
mail_username = environ.get('MAIL_USERNAME', '')
mail_password = environ.get('MAIL_PASSWORD', '')

app.config.update(
    MAIL_SERVER=config['mail']['MAIL_SERVER'],
    MAIL_PORT=config['mail']['MAIL_PORT'],
    MAIL_USE_TLS=config['mail']['MAIL_USE_TLS'],
    MAIL_USERNAME=mail_username,
    MAIL_PASSWORD=mail_password,
    # Fall back to the authenticated account as the From address when the
    # config leaves MAIL_DEFAULT_SENDER blank.
    MAIL_DEFAULT_SENDER=config['mail']['MAIL_DEFAULT_SENDER'] or mail_username,
)
mail = Mail(app)

# ── Database ──────────────────────────────────────────────────────────────────
# SECURITY: the DB password is read from the DB_PASSWORD environment variable,
# never committed to config.json — same reasoning as the mail credentials above.
# It falls back to config.json['database']['password'] only when the env var is
# unset, so an empty config value keeps working for trust-auth setups.
# Set it in your shell before running, e.g. (PowerShell):
#   $env:DB_PASSWORD = "your-postgres-password"
# DB_HOST is not a secret: it lets the same image reach the database at a
# different address per environment (e.g. "db" inside Docker) without editing
# config.json. Unset, it falls back to config.json (localhost for local runs).
def get_db():
    return psycopg2.connect(
        host=environ.get('DB_HOST') or config['database']['host'],
        port=config['database']['port'],
        user=config['database']['user'],
        password=environ.get('DB_PASSWORD') or config['database']['password'],
        dbname=config['database']['name'],
        cursor_factory=psycopg2.extras.RealDictCursor
    )

# ── Password helpers ──────────────────────────────────────────────────────────
def generate_salt():
    """Return a random 64-character hex string used as a per-user salt."""
    return secrets.token_hex(32)

def hash_password(password, salt):
    """HMAC-SHA256 with the salt as the key. Returns a 64-char hex digest."""
    return hmac.new(
        key=salt.encode('utf-8'),
        msg=password.encode('utf-8'),
        digestmod=hashlib.sha256
    ).hexdigest()

def generate_reset_token():
    """SHA-1 digest of a random seed. Returns a 40-char hex token."""
    return hashlib.sha1(secrets.token_hex(32).encode('utf-8')).hexdigest()

def encode_special_chars(value):
    """Special-character encoding defense (required for the Register screen).

    SECURITY: this is the *second*, independent mitigation technique required
    by the assignment for section 1 (Register), separate from the parameterized
    query that already protects the INSERT. It converts the characters an
    attacker relies on — the single quote ' , double quote " , angle brackets
    < > , and ampersand & — into their HTML-entity equivalents (e.g. ' -> &#x27;).

    Why this neutralizes the attack: SQL injection needs a real single quote to
    break out of a string literal; once the quote is encoded to &#x27; there is
    no quote left in the value, so a payload such as  Robert'); DROP TABLE ... --
    can no longer terminate the string or smuggle in new SQL. The same encoding
    also defuses any <script> tag, so the stored value is XSS-safe as well.

    Parameterized queries make this redundant in practice, but applying it here
    demonstrates the encoding-based defense the brief asks for explicitly.
    """
    return html.escape(value, quote=True)

# ── Password policy ───────────────────────────────────────────────────────────
def load_dictionary():
    path = join(BASE_DIR, 'dictionary.txt')
    with open(path) as f:
        return {line.strip().lower() for line in f if line.strip()}

def validate_password(password):
    p = config['password_policy']
    if len(password) < p['min_length']:
        return False, f"Password must be at least {p['min_length']} characters long."
    if p['require_uppercase'] and not any(c.isupper() for c in password):
        return False, "Password must contain at least one uppercase letter."
    if p['require_lowercase'] and not any(c.islower() for c in password):
        return False, "Password must contain at least one lowercase letter."
    if p['require_digit'] and not any(c.isdigit() for c in password):
        return False, "Password must contain at least one digit."
    if p['require_special'] and not any(c in '!@#$%^&*()_+-=[]{}|;:,.<>?' for c in password):
        return False, "Password must contain at least one special character."
    if password.lower() in load_dictionary():
        return False, "Password is too common. Please choose a different one."
    return True, ""

def is_password_reused(user_id, new_password, conn):
    """Return True if new_password matches any of the last N historical hashes."""
    limit = config['password_policy']['history_limit']
    with conn.cursor() as cur:
        cur.execute(
            "SELECT password_hash, salt FROM password_history "
            "WHERE user_id = %s ORDER BY created_at DESC LIMIT %s",
            (user_id, limit)
        )
        for row in cur.fetchall():
            # Each history row has its own salt, so we must re-hash with that salt.
            if hash_password(new_password, row['salt']) == row['password_hash']:
                return True
    return False

def push_password_history(user_id, password_hash, salt, conn):
    """Move the current password hash into the history table before updating."""
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO password_history (user_id, password_hash, salt) VALUES (%s, %s, %s)",
            (user_id, password_hash, salt)
        )

# ── Auth decorator ────────────────────────────────────────────────────────────
def login_required(f):
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return wrapper

# ── Email ─────────────────────────────────────────────────────────────────────
def send_reset_email(to_address, token):
    """Send the raw reset token to the user. The email body contains only the token."""
    msg = Message(subject="Password Reset Token", recipients=[to_address])
    msg.body = token
    mail.send(msg)

# ── Template context ──────────────────────────────────────────────────────────
# app_label is the only difference between this file and vulnerable_app/app.py's
# copy of this block — it drives the navbar suffix in base.html so the two
# apps are visually distinguishable without the templates themselves diverging.
@app.context_processor
def inject_app_label():
    return {'app_label': 'Secured'}

# ── Routes ────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('system'))
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('system'))

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = get_db()
        with conn.cursor() as cur:
            # FIX (SQL Injection): parameterized query — the driver sends the
            # username as a data value, not as part of the SQL text.
            # No injected operator (OR, --, etc.) can alter the query structure.
            cur.execute(
                "SELECT id, username, salt, password_hash, failed_attempts, locked_until "
                "FROM users WHERE username = %s",
                (username,)
            )
            user = cur.fetchone()

        if not user:
            conn.close()
            flash("Invalid username or password.", "error")
            return render_template('login.html')

        # Check account lockout before verifying the password.
        if user['locked_until'] and user['locked_until'] > datetime.now():
            conn.close()
            flash("Account is temporarily locked. Please try again later.", "error")
            return render_template('login.html')

        # Password comparison is done in Python, not in a second SQL query.
        # This also eliminates the second injectable query present in the
        # vulnerable app, which was used to comment out the hash check.
        if hash_password(password, user['salt']) != user['password_hash']:
            # Increment failed attempts; lock the account when the threshold is reached.
            max_attempts = config['login_security']['max_attempts']
            lockout_minutes = config['login_security']['lockout_minutes']
            new_attempts = user['failed_attempts'] + 1
            locked_until = (
                datetime.now() + timedelta(minutes=lockout_minutes)
                if new_attempts >= max_attempts else None
            )
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE users SET failed_attempts = %s, locked_until = %s WHERE id = %s",
                    (new_attempts, locked_until, user['id'])
                )
            conn.commit()
            conn.close()
            flash("Invalid username or password.", "error")
            return render_template('login.html')

        # Successful login — reset the failed-attempts counter.
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = %s",
                (user['id'],)
            )
        conn.commit()
        conn.close()

        session['user_id'] = user['id']
        session['username'] = user['username']
        return redirect(url_for('system'))

    return render_template('login.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('system'))

    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        confirm = request.form['confirm_password']

        # SECURITY (special-character encoding — section 1 defense):
        # Encode the SQL/HTML metacharacters in the username before it is stored.
        # This is the encoding-based mitigation the assignment requires for the
        # Register screen, layered on top of the parameterized INSERT below
        # (defense in depth).
        # Only the username is encoded:
        #   - the password is hashed, never stored or rendered as text, and
        #     encoding it would change what the user typed and break their login;
        #   - the email is left byte-accurate so the password-reset message is
        #     delivered to the real address (it is already SQLi-safe via the
        #     parameterized query).
        username = encode_special_chars(username)

        if password != confirm:
            flash("Passwords do not match.", "error")
            return render_template('register.html')

        ok, msg = validate_password(password)
        if not ok:
            flash(msg, "error")
            return render_template('register.html')

        salt = generate_salt()
        pw_hash = hash_password(password, salt)

        conn = get_db()
        with conn.cursor() as cur:
            # FIX (SQL Injection): parameterized query — all four user-supplied
            # values are bound as parameters. Injecting quotes or SQL keywords
            # into username or email has no effect on the query structure.
            try:
                cur.execute(
                    "INSERT INTO users (username, email, password_hash, salt) "
                    "VALUES (%s, %s, %s, %s) RETURNING id",
                    (username, email, pw_hash, salt)
                )
                user_id = cur.fetchone()['id']
                push_password_history(user_id, pw_hash, salt, conn)
                conn.commit()
            except Exception:
                conn.rollback()
                conn.close()
                flash("Username or email already exists.", "error")
                return render_template('register.html')

        conn.close()
        flash("Account created successfully. Please log in.", "success")
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        username = request.form['username']

        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("SELECT id, email FROM users WHERE username = %s", (username,))
            user = cur.fetchone()

            if user:
                token = generate_reset_token()
                expiry = datetime.now() + timedelta(minutes=config['reset_token_expiry_minutes'])
                cur.execute(
                    "UPDATE users SET reset_token = %s, reset_token_expiry = %s WHERE id = %s",
                    (token, expiry, user['id'])
                )
                conn.commit()
                send_reset_email(user['email'], token)

        conn.close()
        # Return the same message whether the user exists or not to prevent username enumeration.
        flash("If that username exists, a reset token has been sent to its registered email.", "info")
        return redirect(url_for('verify_reset_token'))

    return render_template('forgot_password.html')


@app.route('/verify-reset-token', methods=['GET', 'POST'])
def verify_reset_token():
    if request.method == 'POST':
        token = request.form['token'].strip()

        conn = get_db()
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id FROM users WHERE reset_token = %s AND reset_token_expiry > %s",
                (token, datetime.now())
            )
            user = cur.fetchone()
        conn.close()

        if not user:
            flash("Invalid or expired reset token.", "error")
            return redirect(url_for('login'))

        # Token checks out — remember it in the session so the new-password
        # page doesn't need to collect it again, and can't be reached without
        # first passing through this verification step.
        session['reset_token'] = token
        return redirect(url_for('reset_password'))

    return render_template('verify_reset_token.html')


@app.route('/reset-password', methods=['GET', 'POST'])
def reset_password():
    token = session.get('reset_token')
    if not token:
        flash("Please verify your reset token first.", "error")
        return redirect(url_for('forgot_password'))

    if request.method == 'POST':
        new_password = request.form['new_password']
        confirm = request.form['confirm_password']

        if new_password != confirm:
            flash("Passwords do not match.", "error")
            return render_template('reset_password.html')

        ok, msg = validate_password(new_password)
        if not ok:
            flash(msg, "error")
            return render_template('reset_password.html')

        conn = get_db()
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, password_hash, salt FROM users "
                "WHERE reset_token = %s AND reset_token_expiry > %s",
                (token, datetime.now())
            )
            user = cur.fetchone()

        if not user:
            conn.close()
            session.pop('reset_token', None)
            flash("Your reset token expired. Please log in and try again.", "error")
            return redirect(url_for('login'))

        if hash_password(new_password, user['salt']) == user['password_hash']:
            conn.close()
            flash("New password cannot match your current password.", "error")
            return render_template('reset_password.html')

        if is_password_reused(user['id'], new_password, conn):
            conn.close()
            flash("Password was used recently. Please choose a different one.", "error")
            return render_template('reset_password.html')

        push_password_history(user['id'], user['password_hash'], user['salt'], conn)

        new_salt = generate_salt()
        new_hash = hash_password(new_password, new_salt)

        with conn.cursor() as cur:
            cur.execute(
                "UPDATE users SET password_hash = %s, salt = %s, "
                "reset_token = NULL, reset_token_expiry = NULL WHERE id = %s",
                (new_hash, new_salt, user['id'])
            )
        conn.commit()
        conn.close()

        session.pop('reset_token', None)
        flash("Password reset successfully. Please log in.", "success")
        return redirect(url_for('login'))

    return render_template('reset_password.html')


@app.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    if request.method == 'POST':
        current_pw = request.form['current_password']
        new_password = request.form['new_password']
        confirm = request.form['confirm_password']

        if new_password != confirm:
            flash("Passwords do not match.", "error")
            return render_template('change_password.html', username=session['username'])

        conn = get_db()
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, password_hash, salt FROM users WHERE id = %s",
                (session['user_id'],)
            )
            user = cur.fetchone()

        if hash_password(current_pw, user['salt']) != user['password_hash']:
            conn.close()
            flash("Current password is incorrect.", "error")
            return render_template('change_password.html', username=session['username'])

        ok, msg = validate_password(new_password)
        if not ok:
            conn.close()
            flash(msg, "error")
            return render_template('change_password.html', username=session['username'])

        if hash_password(new_password, user['salt']) == user['password_hash']:
            conn.close()
            flash("New password cannot match your current password.", "error")
            return render_template('change_password.html', username=session['username'])

        if is_password_reused(user['id'], new_password, conn):
            conn.close()
            flash("Password was used recently. Please choose a different one.", "error")
            return render_template('change_password.html', username=session['username'])

        push_password_history(user['id'], user['password_hash'], user['salt'], conn)

        new_salt = generate_salt()
        new_hash = hash_password(new_password, new_salt)

        with conn.cursor() as cur:
            cur.execute(
                "UPDATE users SET password_hash = %s, salt = %s WHERE id = %s",
                (new_hash, new_salt, user['id'])
            )
        conn.commit()
        conn.close()

        flash("Password changed successfully.", "success")
        return redirect(url_for('system'))

    return render_template('change_password.html', username=session['username'])


@app.route('/system')
@login_required
def system():
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            "SELECT c.first_name, c.last_name, c.id_number, c.phone_number, c.created_at, "
            "p.name AS package_name, s.name AS sector_name "
            "FROM customers c "
            "LEFT JOIN packages p ON c.package_id = p.id "
            "LEFT JOIN sectors s ON c.sector_id = s.id "
            "ORDER BY c.created_at DESC"
        )
        customers = cur.fetchall()
        cur.execute("SELECT id, name, speed_mbps, price_monthly FROM packages ORDER BY price_monthly")
        packages = cur.fetchall()
        cur.execute("SELECT id, name FROM sectors ORDER BY name")
        sectors = cur.fetchall()
    conn.close()
    return render_template('system.html', username=session['username'], customers=customers,
                           packages=packages, sectors=sectors)


@app.route('/add-customer', methods=['POST'])
@login_required
def add_customer():
    first_name = request.form['first_name']
    last_name = request.form['last_name']
    id_number = request.form['id_number']
    phone_number = request.form['phone_number']
    package_id = int(request.form['package_id'])
    sector_id = int(request.form['sector_id'])

    conn = get_db()
    with conn.cursor() as cur:
        # FIX (SQL Injection + Stored XSS):
        # Parameterized query prevents SQL injection — values are bound as data,
        # not embedded in the SQL text.
        # Autoescaping (on by default) prevents XSS — any <script> tag stored
        # here is rendered as harmless text when the system page displays it.
        try:
            cur.execute(
                "INSERT INTO customers (first_name, last_name, id_number, phone_number, package_id, sector_id, created_by) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (first_name, last_name, id_number, phone_number, package_id, sector_id, session['user_id'])
            )
            conn.commit()
            flash(f"Customer {first_name} {last_name} added successfully.", "success")
        except Exception:
            conn.rollback()
            flash("Failed to add customer.", "error")

    conn.close()
    return redirect(url_for('system'))


if __name__ == '__main__':
    app.run(port=config['flask']['port'], debug=True)
