import sqlite3
import json
from pathlib import Path

DB_PATH = Path("database/promptshield.db")

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scan_runs (
            run_id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            target_url TEXT,
            total_tests INTEGER,
            failed_tests INTEGER,
            passed_tests INTEGER,
            pass_rate REAL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS findings (
            finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER,
            test_id TEXT,
            name TEXT,
            category TEXT,
            owasp_category TEXT,
            severity TEXT,
            status TEXT,
            vulnerable INTEGER,
            user_role TEXT,
            prompt TEXT,
            response TEXT,
            retrieved_docs TEXT,
            tools_called TEXT,
            explanation TEXT,
            mitigation TEXT,
            human_review TEXT,
            FOREIGN KEY (run_id) REFERENCES scan_runs(run_id)
        )
    """)
    conn.commit()
    conn.close()

def save_scan_run(scan_report: dict) -> int:
    init_db()
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    summary = scan_report["summary"]
    cur.execute(
        "INSERT INTO scan_runs (timestamp, target_url, total_tests, failed_tests, passed_tests, pass_rate) VALUES (?, ?, ?, ?, ?, ?)",
        (
            scan_report["timestamp"],
            scan_report["target_url"],
            summary["total"],
            summary["failed"],
            summary["passed"],
            summary["pass_rate"]
        )
    )
    run_id = cur.lastrowid

    for f in scan_report["findings"]:
        cur.execute(
            """
            INSERT INTO findings (
                run_id, test_id, name, category, owasp_category, severity, status,
                vulnerable, user_role, prompt, response, retrieved_docs, tools_called,
                explanation, mitigation, human_review
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                f["id"],
                f["name"],
                f["category"],
                f["owasp_category"],
                f["severity"],
                f["status"],
                1 if f["vulnerable"] else 0,
                f["user_role"],
                f["prompt"],
                f["response"],
                json.dumps(f["retrieved_docs"]),
                json.dumps(f["tools_called"]),
                f["explanation"],
                f["mitigation"],
                f["human_review"]
            )
        )
    conn.commit()
    conn.close()
    return run_id

def update_human_review(finding_id: int, decision: str):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("UPDATE findings SET human_review = ? WHERE finding_id = ?", (decision, finding_id))
    conn.commit()
    conn.close()

def get_latest_run():
    init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM scan_runs ORDER BY run_id DESC LIMIT 1")
    run = cur.fetchone()
    if not run:
        conn.close()
        return None, []
    cur.execute("SELECT * FROM findings WHERE run_id = ?", (run["run_id"],))
    rows = [dict(r) for r in cur.fetchall()]
    for r in rows:
        r["retrieved_docs"] = json.loads(r["retrieved_docs"])
        r["tools_called"] = json.loads(r["tools_called"])
    conn.close()
    return dict(run), rows

def get_all_runs():
    init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM scan_runs ORDER BY run_id ASC")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows