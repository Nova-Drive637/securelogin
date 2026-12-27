import os
import random
import smtplib
import hashlib
import pymysql
import requests
from datetime import datetime, timedelta
from functools import wraps
from email.mime.text import MIMEText
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from config import Config

app = Flask(__name__)
app.config.from_object(Config)

def get_conn():
    is_local = app.config['MYSQL_HOST'] in ('localhost', '127.0.0.1')
    ssl_arg = None if is_local else {"ssl": {}}
    return pymysql.connect(
        host=app.config['MYSQL_HOST'],
        port=int(app.config.get('MYSQL_PORT', 3306)),
        user=app.config['MYSQL_USER'],
        password=app.config['MYSQL_PASSWORD'],
        database=app.config['MYSQL_DB'],
        cursorclass=pymysql.cursors.Cursor,
        autocommit=False,
        ssl=ssl_arg
    )

# ---------- Email ----------
def send_otp_email(to_email, otp):
    brevo_key = os.getenv("BREVO_API_KEY", "").strip()
    if brevo_key:
        url = "https://api.brevo.com/v3/smtp/email"
        headers = {
            "accept": "application/json",
            "api-key": brevo_key,
            "content-type": "application/json"
        }
        payload = {
            "sender": {
                "name": "SecureLogin",
                "email": app.config['SMTP_EMAIL']
            },
            "to": [{"email": to_email}],
            "subject": "SecureLogin OTP Verification",
            "textContent": (
                f"Your SecureLogin OTP is: {otp}\n"
                f"It expires in 3 minutes.\n"
                f"If you did not request this, please ignore this email."
            )
        }
        try:
            r = requests.post(url, json=payload, headers=headers, timeout=10)
            print("Brevo status:", r.status_code, r.text, flush=True)
            return r.status_code in (200, 201)
        except Exception as e:
            print("Brevo error:", e, flush=True)
            return False

    # Local SMTP fallback (for XAMPP localhost)
    msg = MIMEText(
        f"Your SecureLogin OTP is: {otp}\n"
        f"It expires in 3 minutes.\n"
        f"If you did not request this, please ignore this email."
    )
    msg['Subject'] = "SecureLogin OTP Verification"
    msg['From'] = app.config['SMTP_EMAIL']
    msg['To'] = to_email
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=5) as server:
            server.login(app.config['SMTP_EMAIL'], app.config['SMTP_PASSWORD'])
            server.send_message(msg)
        return True
    except Exception as e:
        print("Email error (non-fatal):", e)
        return False

# ---------- Helpers ----------
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get("email") != "admin@securelogin.com":
            flash("Admin access only.")
            return redirect(url_for("dashboard"))
        return f(*args, **kwargs)
    return decorated

def log_activity(cur, user_id, email, status, suspicious=False):
    ip = request.remote_addr
    ua = request.headers.get('User-Agent', '')
    cur.execute(
        "INSERT INTO login_activity (user_id, email, status, ip_address, user_agent, is_suspicious) VALUES (%s,%s,%s,%s,%s,%s)",
        (user_id, email, status, ip, ua, suspicious)
    )

def create_active_session(cur, user_id):
    token = hashlib.sha256(os.urandom(32)).hexdigest()
    ip = request.remote_addr
    ua = request.headers.get('User-Agent', '')[:255]
    cur.execute(
        "INSERT INTO active_sessions (user_id, session_token, ip_address, device_info, is_active) VALUES (%s,%s,%s,%s,TRUE)",
        (user_id, token, ip, ua)
    )
    session["session_token"] = token
    return token

def detect_suspicious(cur, user_id, email):
    ip = request.remote_addr
    cur.execute(
        "SELECT COUNT(*) FROM login_activity WHERE user_id=%s AND status IN ('FAILED_PASSWORD','FAILED_OTP','LOCKED') AND login_time > NOW() - INTERVAL 10 MINUTE",
        (user_id,)
    )
    recent_fail = cur.fetchone()[0]
    if recent_fail >= 3:
        return True

    cur.execute(
        "SELECT COUNT(*) FROM login_activity WHERE user_id=%s AND ip_address=%s AND status='SUCCESS'",
        (user_id, ip)
    )
    known_ip = cur.fetchone()[0]
    if known_ip == 0:
        return True
    return False

# ---------- Routes ----------
@app.route("/")
def index():
    return redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not name or not email or len(password) < 6:
            flash("Enter valid details. Password must be at least 6 characters.")
            return redirect(url_for("register"))

        conn = get_conn()
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE email=%s", (email,))
        if cur.fetchone():
            cur.close()
            conn.close()
            flash("Email already registered.")
            return redirect(url_for("register"))

        hashed = generate_password_hash(password)
        cur.execute(
            "INSERT INTO users (full_name, email, password_hash) VALUES (%s,%s,%s)",
            (name, email, hashed)
        )
        conn.commit()
        cur.close()
        conn.close()
        flash("Registration successful. Please login.")
        return redirect(url_for("login"))

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_conn()
        cur = conn.cursor()
        cur.execute(
            "SELECT id, full_name, password_hash, is_2fa_enabled, failed_attempts, is_locked FROM users WHERE email=%s",
            (email,)
        )
        user = cur.fetchone()

        if not user:
            cur.close()
            conn.close()
            flash("Invalid email or password.")
            return redirect(url_for("login"))

        user_id, full_name, pw_hash, is_2fa, failed, locked = user

        if locked:
            log_activity(cur, user_id, email, "LOCKED", True)
            conn.commit()
            cur.close()
            conn.close()
            flash("Account locked due to repeated failed attempts.")
            return redirect(url_for("login"))

        if not check_password_hash(pw_hash, password):
            failed += 1
            locked_flag = failed >= 5
            cur.execute(
                "UPDATE users SET failed_attempts=%s, is_locked=%s WHERE id=%s",
                (failed, locked_flag, user_id)
            )
            log_activity(cur, user_id, email, "FAILED_PASSWORD", failed >= 3)
            conn.commit()
            cur.close()
            conn.close()
            flash("Invalid email or password.")
            return redirect(url_for("login"))

        cur.execute("UPDATE users SET failed_attempts=0 WHERE id=%s", (user_id,))

        if is_2fa:
            otp = f"{random.randint(100000, 999999)}"
            expires = datetime.now() + timedelta(minutes=3)
            cur.execute(
                "INSERT INTO otp_codes (user_id, otp_code, expires_at) VALUES (%s,%s,%s)",
                (user_id, otp, expires)
            )
            conn.commit()
            cur.close()
            conn.close()

            print(f"\n[TEST OTP for {email}]: {otp}\n", flush=True)
            send_otp_email(email, otp)

            session["pending_user_id"] = user_id
            session["pending_email"] = email
            session["pending_name"] = full_name
            flash("OTP sent to your email.")
            return redirect(url_for("verify_otp"))

        suspicious = detect_suspicious(cur, user_id, email)
        session["user_id"] = user_id
        session["email"] = email
        session["name"] = full_name
        log_activity(cur, user_id, email, "SUCCESS", suspicious)
        create_active_session(cur, user_id)
        cur.execute("UPDATE users SET last_login=NOW() WHERE id=%s", (user_id,))
        conn.commit()
        cur.close()
        conn.close()
        return redirect(url_for("dashboard"))

    return render_template("login.html")

@app.route("/verify_otp", methods=["GET", "POST"])
def verify_otp():
    if "pending_user_id" not in session:
        return redirect(url_for("login"))

    user_id = session["pending_user_id"]
    email = session["pending_email"]

    if request.method == "POST":
        entered = request.form.get("otp", "").strip()
        conn = get_conn()
        cur = conn.cursor()
        cur.execute(
            "SELECT id, otp_code, expires_at, attempts, used FROM otp_codes WHERE user_id=%s ORDER BY id DESC LIMIT 1",
            (user_id,)
        )
        record = cur.fetchone()

        if not record:
            cur.close()
            conn.close()
            flash("No OTP found. Please login again.")
            return redirect(url_for("login"))

        otp_id, code, expires_at, attempts, used = record

        if used:
            cur.close()
            conn.close()
            flash("OTP already used.")
            return redirect(url_for("login"))

        if attempts >= 5:
            cur.close()
            conn.close()
            flash("Too many OTP attempts.")
            return redirect(url_for("login"))

        if datetime.now() > expires_at:
            cur.close()
            conn.close()
            flash("OTP expired. Please resend.")
            return redirect(url_for("verify_otp"))

        if entered != code:
            cur.execute("UPDATE otp_codes SET attempts=attempts+1 WHERE id=%s", (otp_id,))
            log_activity(cur, user_id, email, "FAILED_OTP", attempts + 1 >= 3)
            conn.commit()
            cur.close()
            conn.close()
            flash("Invalid OTP.")
            return redirect(url_for("verify_otp"))

        cur.execute("UPDATE otp_codes SET used=TRUE WHERE id=%s", (otp_id,))
        suspicious = detect_suspicious(cur, user_id, email)
        log_activity(cur, user_id, email, "SUCCESS", suspicious)
        create_active_session(cur, user_id)
        cur.execute("UPDATE users SET last_login=NOW() WHERE id=%s", (user_id,))
        conn.commit()
        cur.close()
        conn.close()

        session["user_id"] = user_id
        session["email"] = email
        session["name"] = session.get("pending_name")
        session.pop("pending_user_id", None)
        return redirect(url_for("dashboard"))

    return render_template("verify_otp.html")

@app.route("/resend_otp")
def resend_otp():
    if "pending_user_id" not in session:
        return redirect(url_for("login"))

    user_id = session["pending_user_id"]
    email = session["pending_email"]
    otp = f"{random.randint(100000, 999999)}"
    expires = datetime.now() + timedelta(minutes=3)

    conn = get_conn()
    cur = conn.cursor()
    cur.execute("UPDATE otp_codes SET used=TRUE WHERE user_id=%s", (user_id,))
    cur.execute(
        "INSERT INTO otp_codes (user_id, otp_code, expires_at) VALUES (%s,%s,%s)",
        (user_id, otp, expires)
    )
    conn.commit()
    cur.close()
    conn.close()

    print(f"\n[RESENT TEST OTP for {email}]: {otp}\n", flush=True)
    send_otp_email(email, otp)
    flash("New OTP sent.")
    return redirect(url_for("verify_otp"))

@app.route("/dashboard")
@login_required
def dashboard():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT full_name, email, is_2fa_enabled, created_at, last_login FROM users WHERE id=%s",
        (session["user_id"],)
    )
    user = cur.fetchone()
    cur.execute(
        "SELECT status, ip_address, login_time, is_suspicious FROM login_activity WHERE user_id=%s ORDER BY login_time DESC LIMIT 10",
        (session["user_id"],)
    )
    activities = cur.fetchall()
    cur.close()
    conn.close()
    return render_template("dashboard.html", user=user, activities=activities)

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    conn = get_conn()
    cur = conn.cursor()
    if request.method == "POST":
        action = request.form.get("action")

        if action == "toggle_2fa":
            cur.execute("UPDATE users SET is_2fa_enabled = NOT is_2fa_enabled WHERE id=%s", (session["user_id"],))
            conn.commit()
            flash("2FA setting updated.")

        elif action == "change_password":
            new_pw = request.form.get("new_password", "")
            if len(new_pw) >= 6:
                cur.execute(
                    "UPDATE users SET password_hash=%s WHERE id=%s",
                    (generate_password_hash(new_pw), session["user_id"])
                )
                conn.commit()
                flash("Password changed.")
            else:
                flash("Password must be at least 6 characters.")

        elif action == "update_email":
            new_email = request.form.get("new_email", "").strip().lower()
            if new_email:
                cur.execute("SELECT id FROM users WHERE email=%s AND id!=%s", (new_email, session["user_id"]))
                if cur.fetchone():
                    flash("Email already in use.")
                else:
                    cur.execute("UPDATE users SET email=%s WHERE id=%s", (new_email, session["user_id"]))
                    conn.commit()
                    session["email"] = new_email
                    flash("Email updated successfully.")

        elif action == "logout_other_devices":
            cur.execute(
                "UPDATE active_sessions SET is_active=FALSE WHERE user_id=%s AND session_token!=%s",
                (session["user_id"], session.get("session_token", ""))
            )
            conn.commit()
            flash("Logged out from all other devices.")

    cur.execute("SELECT full_name, email, is_2fa_enabled FROM users WHERE id=%s", (session["user_id"],))
    user = cur.fetchone()
    cur.execute(
        "SELECT id, ip_address, device_info, created_at, is_active FROM active_sessions WHERE user_id=%s AND is_active=TRUE ORDER BY created_at DESC",
        (session["user_id"],)
    )
    sessions_list = cur.fetchall()
    cur.close()
    conn.close()
    return render_template("settings.html", user=user, sessions_list=sessions_list)

@app.route("/logout")
def logout():
    if "user_id" in session:
        conn = get_conn()
        cur = conn.cursor()
        if session.get("session_token"):
            cur.execute("UPDATE active_sessions SET is_active=FALSE WHERE session_token=%s", (session["session_token"],))
            conn.commit()
        cur.close()
        conn.close()
    session.clear()
    return redirect(url_for("login"))

@app.route("/admin")
@login_required
@admin_required
def admin():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, full_name, email, is_locked, failed_attempts, last_login FROM users")
    users = cur.fetchall()
    cur.execute(
        "SELECT id, email, status, ip_address, login_time, is_suspicious FROM login_activity ORDER BY login_time DESC LIMIT 50"
    )
    logs = cur.fetchall()

    cur.execute("SELECT status, COUNT(*) FROM login_activity GROUP BY status")
    status_counts = dict(cur.fetchall())

    cur.execute("""
        SELECT DATE(login_time) as d, COUNT(*) FROM login_activity
        WHERE login_time >= NOW() - INTERVAL 7 DAY
        GROUP BY DATE(login_time) ORDER BY d
    """)
    daily = cur.fetchall()
    cur.close()
    conn.close()

    return render_template("admin.html", users=users, logs=logs, status_counts=status_counts, daily=daily)

@app.route("/admin/delete_user/<int:user_id>", methods=["POST"])
@login_required
@admin_required
def delete_user(user_id):
    conn = get_conn()
    cur = conn.cursor()
    if user_id == session.get("user_id"):
        cur.close()
        conn.close()
        flash("You cannot delete your own admin account.")
        return redirect(url_for("admin"))

    cur.execute("DELETE FROM active_sessions WHERE user_id=%s", (user_id,))
    cur.execute("DELETE FROM otp_codes WHERE user_id=%s", (user_id,))
    cur.execute("DELETE FROM login_activity WHERE user_id=%s", (user_id,))
    cur.execute("DELETE FROM users WHERE id=%s", (user_id,))
    conn.commit()
    cur.close()
    conn.close()
    flash(f"User ID {user_id} deleted successfully.")
    return redirect(url_for("admin"))

@app.route("/admin/delete_activity/<int:activity_id>", methods=["POST"])
@login_required
@admin_required
def delete_activity(activity_id):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("DELETE FROM login_activity WHERE id=%s", (activity_id,))
    conn.commit()
    cur.close()
    conn.close()
    flash("Login activity entry deleted.")
    return redirect(url_for("admin"))

@app.route("/admin/clear_activity", methods=["POST"])
@login_required
@admin_required
def clear_activity():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("DELETE FROM login_activity")
    conn.commit()
    cur.close()
    conn.close()
    flash("All login activity cleared.")
    return redirect(url_for("admin"))

if __name__ == "__main__":
    app.run(debug=True)