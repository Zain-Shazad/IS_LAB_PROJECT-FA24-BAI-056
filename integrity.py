
import hashlib
import hmac
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
KEY_FILE = BASE_DIR / "audit.key"


def load_audit_key():
    if not KEY_FILE.exists():
        KEY_FILE.write_bytes(__import__("secrets").token_bytes(32))

    return KEY_FILE.read_bytes()


def calculate_hash(data, previous_hash=""):
    key = load_audit_key()

    message = previous_hash + json.dumps(
        data,
        sort_keys=True
    )

    return hmac.new(
        key,
        message.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def verify_record(data, stored_hash, previous_hash=""):
    expected_hash = calculate_hash(data, previous_hash)

    return hmac.compare_digest(
        expected_hash,
        stored_hash
    )


if __name__ == "__main__":
    record = {
        "loan_id": 101,
        "customer": "Customer 1",
        "amount": 50000,
        "status": "Approved"
    }

    original_hash = calculate_hash(record)

    print("Original record:", record)
    print("Original hash:", original_hash)

    print(
        "Integrity check:",
        verify_record(record, original_hash)
    )

    modified_record = record.copy()
    modified_record["amount"] = 90000

    print(
        "After tampering:",
        verify_record(modified_record, original_hash)
    )
