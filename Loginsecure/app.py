"""
SecureAuth - Secure Login System
Flask backend with bcrypt hashing, session management, input validation, and 2FA
"""

import os
import re
import io
import base64
import secrets
import sqlite3
from datetime import datetime, timedelta
from functools import wraps

import bcrypt
import pyotp
import qrcode
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, jsonify, g
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from markupsafe import escape

# ────────────────────────────────────────────────────────────
# App Configuration
# ────────────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

DATABASE = 'secureauth.db'

# Rate limiting
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

# ────────────────────────────────────────────────────────────
# Database Helpers
# ────────────────────────────────────────────────────────────
def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA foreign_keys=ON")
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

def init_db():
    """Initialize the database schema."""
    with app.app_context():
        db = get_db()
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT    NOT NULL UNIQUE,
                email         TEXT    NOT NULL UNIQUE,
                password_hash TEXT    NOT NULL,
                totp_secret   TEXT,
                totp_enabled  INTEGER DEFAULT 0,
                created_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
                last_login    DATETIME,
                is_active     INTEGER DEFAULT 1,
                failed_attempts INTEGER DEFAULT 0,
                locked_until  DATETIME
            );

            CREATE TABLE IF NOT EXISTS sessions (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id    INTEGER NOT NULL,
                token      TEXT    NOT NULL UNIQUE,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                expires_at DATETIME NOT NULL,
                ip_address TEXT,
                user_agent TEXT,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id    INTEGER,
                action     TEXT    NOT NULL,
                ip_address TEXT,
                details    TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );
        """)
        db.commit()

# ────────────────────────────────────────────────────────────
# Validation Helpers
# ────────────────────────────────────────────────────────────
USERNAME_RE = re.compile(r'^[a-zA-Z0-9_]{3,20}$')
EMAIL_RE    = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
# Minimum 8 chars, at least one uppercase, one lowercase, one digit, one special char
PASSWORD_RE = re.compile(r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&_\-#])[A-Za-z\d@$!%*?&_\-#]{8,64}$')

def validate_username(username: str):
    username = username.strip()
    if not USERNAME_RE.match(username):
        return None, "Username must be 3–20 characters (letters, numbers, underscores only)."
    return username, None

def validate_email(email: str):
    email = email.strip().lower()
    if not EMAIL_RE.match(email):
        return None, "Please enter a valid email address."
    return email, None

def validate_password(password: str):
    if not PASSWORD_RE.match(password):
        return None, (
            "Password must be 8–64 characters and include uppercase, "
            "lowercase, a digit, and a special character (@$!%*?&_-#)."
        )
    return password, None

# ────────────────────────────────────────────────────────────
# Audit Logging
# ────────────────────────────────────────────────────────────
def audit(action: str, user_id=None, details: str = ""):
    try:
        db = get_db()
        db.execute(
            "INSERT INTO audit_log (user_id, action, ip_address, details) VALUES (?, ?, ?, ?)",
            (user_id, action, request.remote_addr, details)
        )
        db.commit()
    except Exception:
        pass

# ────────────────────────────────────────────────────────────
# Auth Decorators
# ────────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash("Please log in to access that page.", "warning")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def totp_verified_required(f):
    """Ensures 2FA step is completed when enabled."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get('pending_2fa'):
            return redirect(url_for('verify_2fa'))
        return f(*args, **kwargs)
    return decorated

# ────────────────────────────────────────────────────────────
# Routes – Public
# ────────────────────────────────────────────────────────────
@app.route('/')
def index():
    if 'user_id' in session and not session.get('pending_2fa'):
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("10 per hour")
def register():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username_raw = request.form.get('username', '')
        email_raw    = request.form.get('email', '')
        password_raw = request.form.get('password', '')
        confirm_raw  = request.form.get('confirm_password', '')

        # Validate inputs
        username, err = validate_username(username_raw)
        if err:
            flash(err, 'error')
            return render_template('register.html', username=username_raw, email=email_raw)

        email, err = validate_email(email_raw)
        if err:
            flash(err, 'error')
            return render_template('register.html', username=username_raw, email=email_raw)

        password, err = validate_password(password_raw)
        if err:
            flash(err, 'error')
            return render_template('register.html', username=username_raw, email=email_raw)

        if password != confirm_raw:
            flash("Passwords do not match.", 'error')
            return render_template('register.html', username=username_raw, email=email_raw)

        db = get_db()

        # Check uniqueness (parameterized – safe from SQL injection)
        existing = db.execute(
            "SELECT id FROM users WHERE username = ? OR email = ?",
            (username, email)
        ).fetchone()
        if existing:
            flash("Username or email already taken.", 'error')
            return render_template('register.html', username=username_raw, email=email_raw)

        # Hash password with bcrypt (cost factor 12)
        pw_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12))

        db.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (username, email, pw_hash.decode('utf-8'))
        )
        db.commit()

        user = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        audit("REGISTER", user_id=user['id'], details=f"New account: {username}")
        flash("Account created! Please log in.", 'success')
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("20 per hour")
def login():
    if 'user_id' in session and not session.get('pending_2fa'):
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        identifier = request.form.get('identifier', '').strip()
        password   = request.form.get('password', '')

        if not identifier or not password:
            flash("Please fill in all fields.", 'error')
            return render_template('login.html', identifier=identifier)

        db = get_db()
        # Look up by username OR email
        user = db.execute(
            "SELECT * FROM users WHERE (username = ? OR email = ?) AND is_active = 1",
            (identifier, identifier)
        ).fetchone()

        # Account lockout check
        if user and user['locked_until']:
            locked_until = datetime.fromisoformat(user['locked_until'])
            if datetime.utcnow() < locked_until:
                remaining = int((locked_until - datetime.utcnow()).total_seconds() // 60) + 1
                flash(f"Account locked. Try again in {remaining} minute(s).", 'error')
                audit("LOGIN_BLOCKED", user_id=user['id'])
                return render_template('login.html', identifier=identifier)
            else:
                # Clear lock
                db.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                    (user['id'],)
                )
                db.commit()

        # Verify password (constant-time)
        password_correct = (
            user is not None and
            bcrypt.checkpw(password.encode('utf-8'), user['password_hash'].encode('utf-8'))
        )

        if not password_correct:
            if user:
                attempts = user['failed_attempts'] + 1
                lock_until = None
                if attempts >= 5:
                    lock_until = (datetime.utcnow() + timedelta(minutes=15)).isoformat()
                db.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                    (attempts, lock_until, user['id'])
                )
                db.commit()
                audit("LOGIN_FAILED", user_id=user['id'])
            flash("Invalid username/email or password.", 'error')
            return render_template('login.html', identifier=identifier)

        # Successful credential check
        # Reset failed attempts
        db.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login = ? WHERE id = ?",
            (datetime.utcnow().isoformat(), user['id'])
        )
        db.commit()

        if user['totp_enabled']:
            # Put user in pending-2FA state
            session.clear()
            session['pending_2fa'] = True
            session['pending_user_id'] = user['id']
            session['pending_username'] = user['username']
            return redirect(url_for('verify_2fa'))

        # Full login
        session.clear()
        session.permanent = True
        session['user_id']   = user['id']
        session['username']  = user['username']
        audit("LOGIN_SUCCESS", user_id=user['id'])
        flash(f"Welcome back, {user['username']}!", 'success')
        return redirect(url_for('dashboard'))

    return render_template('login.html')


@app.route('/verify-2fa', methods=['GET', 'POST'])
def verify_2fa():
    if not session.get('pending_2fa'):
        return redirect(url_for('login'))

    if request.method == 'POST':
        totp_code = request.form.get('totp_code', '').replace(' ', '')
        user_id   = session.get('pending_user_id')

        db   = get_db()
        user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

        if user and pyotp.TOTP(user['totp_secret']).verify(totp_code, valid_window=1):
            session.clear()
            session.permanent = True
            session['user_id']  = user['id']
            session['username'] = user['username']
            audit("LOGIN_2FA_SUCCESS", user_id=user['id'])
            flash(f"Welcome back, {user['username']}!", 'success')
            return redirect(url_for('dashboard'))
        else:
            audit("LOGIN_2FA_FAILED", user_id=user_id)
            flash("Invalid 2FA code. Please try again.", 'error')

    return render_template('verify_2fa.html', username=session.get('pending_username'))


@app.route('/logout')
@login_required
def logout():
    uid = session.get('user_id')
    audit("LOGOUT", user_id=uid)
    session.clear()
    flash("You have been securely logged out.", 'info')
    return redirect(url_for('login'))


# ────────────────────────────────────────────────────────────
# Routes – Protected (Dashboard)
# ────────────────────────────────────────────────────────────
@app.route('/dashboard')
@login_required
@totp_verified_required
def dashboard():
    db   = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (session['user_id'],)).fetchone()
    logs = db.execute(
        "SELECT action, ip_address, details, created_at FROM audit_log "
        "WHERE user_id = ? ORDER BY created_at DESC LIMIT 10",
        (session['user_id'],)
    ).fetchall()
    return render_template('dashboard.html', user=user, logs=logs)


# ────────────────────────────────────────────────────────────
# Routes – 2FA Setup
# ────────────────────────────────────────────────────────────
@app.route('/setup-2fa')
@login_required
@totp_verified_required
def setup_2fa():
    db   = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (session['user_id'],)).fetchone()
    return render_template('setup_2fa.html', user=user)


@app.route('/generate-2fa-secret')
@login_required
def generate_2fa_secret():
    """Generate a new TOTP secret and return QR code as base64."""
    secret = pyotp.random_base32()
    totp   = pyotp.TOTP(secret)
    uri    = totp.provisioning_uri(
        name=session['username'],
        issuer_name='SecureAuth'
    )

    # Generate QR code
    qr  = qrcode.QRCode(box_size=6, border=2)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color='black', back_color='white')
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    qr_b64 = base64.b64encode(buf.getvalue()).decode('utf-8')

    # Store secret temporarily in session for confirmation step
    session['temp_totp_secret'] = secret

    return jsonify({'qr_code': qr_b64, 'secret': secret})


@app.route('/confirm-2fa', methods=['POST'])
@login_required
def confirm_2fa():
    """Verify user's TOTP code then persist the secret."""
    code   = request.form.get('totp_code', '').replace(' ', '')
    secret = session.get('temp_totp_secret')

    if not secret:
        flash("Session expired. Please restart 2FA setup.", 'error')
        return redirect(url_for('setup_2fa'))

    if pyotp.TOTP(secret).verify(code, valid_window=1):
        db = get_db()
        db.execute(
            "UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE id = ?",
            (secret, session['user_id'])
        )
        db.commit()
        session.pop('temp_totp_secret', None)
        audit("2FA_ENABLED", user_id=session['user_id'])
        flash("Two-Factor Authentication enabled successfully!", 'success')
    else:
        flash("Incorrect code. Please try again.", 'error')
        return redirect(url_for('setup_2fa'))

    return redirect(url_for('dashboard'))


@app.route('/disable-2fa', methods=['POST'])
@login_required
def disable_2fa():
    db = get_db()
    db.execute(
        "UPDATE users SET totp_secret = NULL, totp_enabled = 0 WHERE id = ?",
        (session['user_id'],)
    )
    db.commit()
    audit("2FA_DISABLED", user_id=session['user_id'])
    flash("Two-Factor Authentication has been disabled.", 'info')
    return redirect(url_for('dashboard'))


# ────────────────────────────────────────────────────────────
# API – Activity log
# ────────────────────────────────────────────────────────────
@app.route('/api/activity')
@login_required
def api_activity():
    db   = get_db()
    logs = db.execute(
        "SELECT action, ip_address, details, created_at FROM audit_log "
        "WHERE user_id = ? ORDER BY created_at DESC LIMIT 20",
        (session['user_id'],)
    ).fetchall()
    return jsonify([dict(r) for r in logs])


# ────────────────────────────────────────────────────────────
# Entry Point
# ────────────────────────────────────────────────────────────
if __name__ == '__main__':
    init_db()
    app.run(debug=False, port=5001, host='0.0.0.0')
