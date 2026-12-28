import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def connect(database_path: str | Path) -> sqlite3.Connection:
    connection = sqlite3.connect(str(database_path))
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database(database_path: str | Path) -> None:
    Path(database_path).parent.mkdir(parents=True, exist_ok=True)
    with connect(database_path) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_type TEXT NOT NULL,
                target TEXT NOT NULL,
                created_at TEXT NOT NULL,
                status TEXT NOT NULL,
                summary TEXT NOT NULL,
                risk_score INTEGER,
                results_json TEXT NOT NULL
            )
            """
        )


def create_investigation(
    database_path: str | Path,
    investigation_type: str,
    target: str,
    status: str,
    summary: str,
    results: dict[str, Any],
    risk_score: int | None = None,
) -> int:
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with connect(database_path) as connection:
        cursor = connection.execute(
            """
            INSERT INTO investigations
                (investigation_type, target, created_at, status, summary, risk_score, results_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                investigation_type,
                target,
                created_at,
                status,
                summary,
                risk_score,
                json.dumps(results, ensure_ascii=True),
            ),
        )
        return int(cursor.lastrowid)


def get_investigation(database_path: str | Path, investigation_id: int) -> dict[str, Any] | None:
    with connect(database_path) as connection:
        row = connection.execute(
            "SELECT * FROM investigations WHERE id = ?", (investigation_id,)
        ).fetchone()
    return _decode_row(row)


def list_investigations(database_path: str | Path, limit: int = 100) -> list[dict[str, Any]]:
    with connect(database_path) as connection:
        rows = connection.execute(
            "SELECT * FROM investigations ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [_decode_row(row) for row in rows if row is not None]


def delete_investigation(database_path: str | Path, investigation_id: int) -> bool:
    with connect(database_path) as connection:
        cursor = connection.execute("DELETE FROM investigations WHERE id = ?", (investigation_id,))
        return cursor.rowcount == 1


def dashboard_stats(database_path: str) -> dict[str, Any]:
    with connect(database_path) as connection:
        counts = connection.execute(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN investigation_type = 'domain' THEN 1 ELSE 0 END) AS domains,
                   SUM(CASE WHEN investigation_type = 'username' THEN 1 ELSE 0 END) AS usernames,
                   SUM(CASE WHEN risk_score >= 60 THEN 1 ELSE 0 END) AS high_risk
            FROM investigations
            """
        ).fetchone()
        recent = connection.execute(
            "SELECT * FROM investigations ORDER BY id DESC LIMIT 8"
        ).fetchall()
        risk = connection.execute(
            """
            SELECT CASE
                     WHEN risk_score < 25 THEN 'Low'
                     WHEN risk_score < 50 THEN 'Medium'
                     WHEN risk_score < 75 THEN 'High'
                     ELSE 'Critical'
                   END AS level, COUNT(*) AS count
            FROM investigations WHERE risk_score IS NOT NULL GROUP BY level
            """
        ).fetchall()
        activity = connection.execute(
            """
            SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS count
            FROM investigations
            GROUP BY day ORDER BY day DESC LIMIT 14
            """
        ).fetchall()
    return {
        "total": counts["total"] or 0,
        "domains": counts["domains"] or 0,
        "usernames": counts["usernames"] or 0,
        "high_risk": counts["high_risk"] or 0,
        "recent": [_decode_row(row) for row in recent],
        "risk": {row["level"]: row["count"] for row in risk},
        "activity": list(reversed([dict(row) for row in activity])),
    }


def _decode_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    record = dict(row)
    record["results"] = json.loads(record.pop("results_json"))
    return record
