
import sqlite3
from pathlib import Path
from werkzeug.security import generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "securevault.db"

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def initialize_database():
    with get_connection() as conn:

        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (
                role IN ('customer', 'officer', 'auditor', 'admin')
            ),
            totp_secret TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS customers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            encrypted_cnic TEXT,
            encrypted_income TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS loans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer_id INTEGER NOT NULL,
            amount INTEGER NOT NULL CHECK(amount > 0),
            purpose TEXT NOT NULL,
            status TEXT DEFAULT 'Pending'
                CHECK(status IN ('Pending', 'Approved', 'Rejected')),
            officer_id INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(customer_id) REFERENCES customers(id),
            FOREIGN KEY(officer_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT,
            previous_hash TEXT,
            entry_hash TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)

        demo_users = [
            ("customer1", "Customer@123", "customer"),
            ("officer1", "Officer@123", "officer"),
            ("auditor1", "Auditor@123", "auditor"),
            ("admin1", "Admin@123", "admin")
        ]

        for username, password, role in demo_users:
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ?",
                (username,)
            ).fetchone()

            if not existing:
                password_hash = generate_password_hash(
                    password, method="scrypt"
                )

                conn.execute(
                    """INSERT INTO users (username, password_hash, role)
                       VALUES (?, ?, ?)""",
                    (username, password_hash, role)
                )

        conn.commit()

def get_user(username):
    with get_connection() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

if __name__ == "__main__":
    initialize_database()
    print("SecureVault database initialized successfully.")