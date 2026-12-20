
import pyotp
from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)
from database import get_user, get_connection

def hash_password(password):
    return generate_password_hash(password, method="scrypt")

def verify_password(password, stored_hash):
    return check_password_hash(stored_hash, password)

def generate_totp_secret():
    return pyotp.random_base32()

def get_totp_uri(username, secret):
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(
        name=username,
        issuer_name="SecureVault"
    )

def verify_totp(secret, code):
    if not secret or not code:
        return False

    return pyotp.TOTP(secret).verify(
        str(code).strip(),
        valid_window=1
    )

def authenticate(username, password):
    user = get_user(username)

    if user and verify_password(password, user["password_hash"]):
        return user

    return None

def save_totp_secret(username, secret):
    with get_connection() as conn:
        conn.execute(
            "UPDATE users SET totp_secret = ? WHERE username = ?",
            (secret, username)
        )
        conn.commit()