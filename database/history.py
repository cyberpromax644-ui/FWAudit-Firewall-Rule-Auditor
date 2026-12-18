import sqlite3
import json
from pathlib import Path
from datetime import datetime

DATABASE_DIR = Path(__file__).resolve().parent
DATABASE_FILE = DATABASE_DIR / "fwaudit.db"


def get_connection():
    return sqlite3.connect(DATABASE_FILE)


def initialize_database():

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                platform TEXT NOT NULL,
                firewall_type TEXT NOT NULL,
                total_rules INTEGER DEFAULT 0,
                total_findings INTEGER DEFAULT 0,
                high_count INTEGER DEFAULT 0,
                medium_count INTEGER DEFAULT 0,
                low_count INTEGER DEFAULT 0,
                audit_date TEXT NOT NULL,
                status TEXT NOT NULL,
                findings_json TEXT DEFAULT '[]'
            )
        """)

        columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(audits)"
            )
        }

        if "findings_json" not in columns:
            connection.execute("""
                ALTER TABLE audits
                ADD COLUMN findings_json TEXT DEFAULT '[]'
            """)


def save_audit(
    platform,
    firewall_type,
    total_rules,
    findings,
    status="Completed"
):

    high = sum(
        1 for item in findings
        if item.get("severity") == "HIGH"
    )

    medium = sum(
        1 for item in findings
        if item.get("severity") == "MEDIUM"
    )

    low = sum(
        1 for item in findings
        if item.get("severity") == "LOW"
    )

    findings_json = json.dumps(findings)

    with get_connection() as connection:

        cursor = connection.execute("""
            INSERT INTO audits (
                platform,
                firewall_type,
                total_rules,
                total_findings,
                high_count,
                medium_count,
                low_count,
                audit_date,
                status,
                findings_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            platform,
            firewall_type,
            total_rules,
            len(findings),
            high,
            medium,
            low,
            datetime.now().isoformat(timespec="seconds"),
            status,
            findings_json
        ))

        return cursor.lastrowid


def get_audit_history():

    with get_connection() as connection:

        connection.row_factory = sqlite3.Row

        records = connection.execute("""
            SELECT * FROM audits
            ORDER BY id DESC
        """).fetchall()

        return [dict(record) for record in records]


def get_audit_by_id(audit_id):

    with get_connection() as connection:

        connection.row_factory = sqlite3.Row

        record = connection.execute("""
            SELECT * FROM audits
            WHERE id = ?
        """, (audit_id,)).fetchone()

        if record is None:
            return None

        audit = dict(record)
        audit["findings"] = json.loads(
            audit.pop("findings_json", "[]")
        )

        return audit
