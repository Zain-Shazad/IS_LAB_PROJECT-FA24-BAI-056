
import sqlite3
from pathlib import Path
from integrity import verify_record, KEY_FILE

BASE_DIR = Path(__file__).resolve().parent
DB_FILE = BASE_DIR / "securevault.db"


def verify_audit_chain():
    if not DB_FILE.exists():
        print("ERROR: Database file not found.")
        return

    if not KEY_FILE.exists():
        print("ERROR: Audit key not found. Verification cannot continue.")
        return

    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row

    records = conn.execute(
        "SELECT * FROM audit_logs ORDER BY id ASC"
    ).fetchall()

    conn.close()

    if not records:
        print("No audit records found.")
        return

    previous_hash = ""
    all_valid = True

    print("SECUREVAULT AUDIT CHAIN VERIFICATION")
    print("-" * 45)

    for record in records:
        data = {
            "username": record["username"],
            "action": record["action"],
            "details": record["details"]
        }

        stored_previous = record["previous_hash"]
        stored_hash = record["entry_hash"]

        link_valid = stored_previous == previous_hash

        record_valid = verify_record(
            data,
            stored_hash,
            stored_previous
        )

        valid = link_valid and record_valid

        print(
            f"Record {record['id']}: "
            f"{'VALID' if valid else 'TAMPERED'}"
        )

        if not valid:
            all_valid = False

        previous_hash = stored_hash

    print("-" * 45)

    if all_valid:
        print("RESULT: ALL AUDIT RECORDS ARE VALID.")
    else:
        print("RESULT: AUDIT CHAIN INTEGRITY FAILURE DETECTED.")


if __name__ == "__main__":
    verify_audit_chain()
