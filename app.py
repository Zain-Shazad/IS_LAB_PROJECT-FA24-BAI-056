
import secrets
from pathlib import Path
from flask import (
    Flask, render_template, request,
    redirect, url_for, session, abort
)
from database import get_connection, initialize_database
from auth import authenticate, generate_totp_secret, verify_totp, save_totp_secret
from encryption import encrypt_data
from integrity import calculate_hash

BASE = Path(__file__).resolve().parent
KEY_FILE = BASE / "flask_secret.key"

if not KEY_FILE.exists():
    KEY_FILE.write_text(secrets.token_hex(32))

app = Flask(__name__)
app.secret_key = KEY_FILE.read_text()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(24)
    return session["csrf"]


@app.context_processor
def inject_csrf():
    return {"csrf_token": csrf_token}


@app.before_request
def protect_forms():
    if request.method == "POST":
        token = request.form.get("csrf_token", "")
        if not secrets.compare_digest(token, session.get("csrf", "")):
            abort(400)


def add_audit(username, action, details):
    data = {
        "username": username,
        "action": action,
        "details": details
    }

    with get_connection() as conn:
        previous = conn.execute(
            "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
        ).fetchone()

        previous_hash = previous["entry_hash"] if previous else ""

        entry_hash = calculate_hash(data, previous_hash)

        conn.execute(
            """INSERT INTO audit_logs
            (username, action, details, previous_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?)""",
            (username, action, details, previous_hash, entry_hash)
        )
        conn.commit()


def ensure_customer(user_id):
    with get_connection() as conn:
        customer = conn.execute(
            "SELECT id FROM customers WHERE user_id = ?",
            (user_id,)
        ).fetchone()

        if not customer:
            conn.execute(
                """INSERT INTO customers
                (user_id, full_name, encrypted_cnic, encrypted_income)
                VALUES (?, ?, ?, ?)""",
                (
                    user_id,
                    "Demo Customer",
                    encrypt_data("00000-0000000-0"),
                    encrypt_data("50000")
                )
            )
            conn.commit()


@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = authenticate(username, password)

        if not user:
            return render_template(
                "login.html",
                error="Invalid username or password."
            )

        session.clear()
        session["pending_user"] = username

        if not user["totp_secret"]:
            secret = generate_totp_secret()
            save_totp_secret(username, secret)
            session["enrollment_secret"] = secret

        return redirect(url_for("verify_mfa"))

    return render_template("login.html")


@app.route("/verify-mfa", methods=["GET", "POST"])
def verify_mfa():
    username = session.get("pending_user")

    if not username:
        return redirect(url_for("login"))

    with get_connection() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

    if not user:
        session.clear()
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form.get("otp", "")

        if verify_totp(user["totp_secret"], code):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = username
            session["role"] = user["role"]

            if user["role"] == "customer":
                ensure_customer(user["id"])

            add_audit(username, "LOGIN", "MFA verified")
            return redirect(url_for("dashboard"))

        return render_template(
            "verify_mfa.html",
            error="Invalid or expired verification code.",
            secret=session.get("enrollment_secret")
        )

    return render_template(
        "verify_mfa.html",
        secret=session.get("enrollment_secret")
    )


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    role = session["role"]
    username = session["username"]

    loans = []
    users = []
    logs = []

    with get_connection() as conn:

        if role == "customer":
            ensure_customer(session["user_id"])

            loans = conn.execute(
                """SELECT * FROM loans
                WHERE customer_id = (
                    SELECT id FROM customers WHERE user_id = ?
                ) ORDER BY id DESC""",
                (session["user_id"],)
            ).fetchall()

        elif role in ("officer", "auditor"):
            loans = conn.execute(
                """SELECT loans.*, customers.full_name
                FROM loans JOIN customers
                ON loans.customer_id = customers.id
                ORDER BY loans.id DESC"""
            ).fetchall()

        if role == "admin":
            users = conn.execute(
                "SELECT id, username, role FROM users"
            ).fetchall()

        if role == "auditor":
            logs = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC"
            ).fetchall()

    return render_template(
        "dashboard.html",
        role=role,
        username=username,
        loans=loans,
        users=users,
        logs=logs
    )


@app.route("/apply-loan", methods=["POST"])
def apply_loan():
    if session.get("role") != "customer":
        abort(403)

    try:
        amount = int(request.form.get("amount", "0"))
        purpose = request.form.get("purpose", "").strip()

        if not 1 <= amount <= 1000000 or not purpose or len(purpose) > 100:
            abort(400)

    except ValueError:
        abort(400)

    with get_connection() as conn:
        customer = conn.execute(
            "SELECT id FROM customers WHERE user_id = ?",
            (session["user_id"],)
        ).fetchone()

        conn.execute(
            """INSERT INTO loans (customer_id, amount, purpose)
            VALUES (?, ?, ?)""",
            (customer["id"], amount, purpose)
        )
        conn.commit()

    add_audit(session["username"], "LOAN_SUBMITTED", str(amount))
    return redirect(url_for("dashboard"))


@app.route("/loan-action/<int:loan_id>/<action>", methods=["POST"])
def loan_action(loan_id, action):
    if session.get("role") != "officer":
        abort(403)

    if action not in ("approve", "reject"):
        abort(400)

    status = "Approved" if action == "approve" else "Rejected"

    with get_connection() as conn:
        result = conn.execute(
            """UPDATE loans
            SET status = ?, officer_id = ?
            WHERE id = ? AND status = 'Pending'""",
            (status, session["user_id"], loan_id)
        )
        conn.commit()

        if result.rowcount == 0:
            abort(404)

    add_audit(session["username"], status.upper(), f"Loan {loan_id}")
    return redirect(url_for("dashboard"))


@app.route("/logout", methods=["POST"])
def logout():
    username = session.get("username")

    if username:
        add_audit(username, "LOGOUT", "User logged out")

    session.clear()
    return redirect(url_for("login"))


@app.errorhandler(403)
def forbidden(error):
    return "403 - Access denied. Your role cannot perform this action.", 403


if __name__ == "__main__":
    initialize_database()
    app.run(host="127.0.0.1", port=5000, debug=False)
