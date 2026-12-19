import hashlib
import secrets
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "app.db"


def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = _connect()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        salt TEXT NOT NULL,
        pw_hash TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions(
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        url TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        score REAL NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    """)
    conn.commit()
    conn.close()


def init_alerts():
    conn = _connect()
    conn.execute("""
    CREATE TABLE IF NOT EXISTS alerts(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        url TEXT NOT NULL,
        score REAL NOT NULL,
        status TEXT NOT NULL DEFAULT 'open',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    conn.commit()
    conn.close()


def _hash(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()


def create_user(name, email, password):
    salt = secrets.token_hex(16)
    conn = _connect()
    try:
        cur = conn.execute(
            "INSERT INTO users(name, email, salt, pw_hash) VALUES (?,?,?,?)",
            (name, email, salt, _hash(password, salt)))
        conn.commit()
        return cur.lastrowid
    except sqlite3.IntegrityError:
        return None
    finally:
        conn.close()


def check_login(email, password):
    conn = _connect()
    row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    conn.close()
    if row and secrets.compare_digest(row["pw_hash"], _hash(password, row["salt"])):
        return row
    return None


def create_session(user_id):
    token = secrets.token_urlsafe(32)
    conn = _connect()
    conn.execute("INSERT INTO sessions(token, user_id) VALUES (?,?)", (token, user_id))
    conn.commit()
    conn.close()
    return token


def user_from_token(token):
    conn = _connect()
    row = conn.execute(
        "SELECT u.id, u.name, u.email FROM sessions s "
        "JOIN users u ON u.id = s.user_id WHERE s.token=?", (token,)).fetchone()
    conn.close()
    return row


def add_scan(user_id, url, risk_level, score):
    conn = _connect()
    conn.execute(
        "INSERT INTO scans(user_id, url, risk_level, score) VALUES (?,?,?,?)",
        (user_id, url, risk_level, score))
    conn.commit()
    conn.close()


def list_scans(user_id, limit=50):
    conn = _connect()
    rows = conn.execute(
        "SELECT url, risk_level, score, created_at FROM scans "
        "WHERE user_id=? ORDER BY id DESC LIMIT ?", (user_id, limit)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def add_alert(user_id, url, score):
    conn = _connect()
    conn.execute("INSERT INTO alerts(user_id, url, score) VALUES (?,?,?)",
                 (user_id, url, score))
    conn.commit()
    conn.close()


def list_alerts(user_id, limit=50):
    conn = _connect()
    rows = conn.execute(
        "SELECT id, url, score, status, created_at FROM alerts "
        "WHERE user_id=? ORDER BY id DESC LIMIT ?", (user_id, limit)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def set_alert_status(user_id, alert_id, status):
    conn = _connect()
    conn.execute("UPDATE alerts SET status=? WHERE id=? AND user_id=?",
                 (status, alert_id, user_id))
    conn.commit()
    conn.close()


def analytics(user_id):
    conn = _connect()

    def one(sql, *args):
        return conn.execute(sql, args).fetchone()["c"]

    out = {
        "users": one("SELECT COUNT(*) AS c FROM users"),
        "total_scans": one("SELECT COUNT(*) AS c FROM scans"),
        "my_scans": one("SELECT COUNT(*) AS c FROM scans WHERE user_id=?", user_id),
        "my_open_alerts": one(
            "SELECT COUNT(*) AS c FROM alerts WHERE status='open' AND user_id=?", user_id),
        "by_risk": {r["risk_level"]: r["c"] for r in conn.execute(
            "SELECT risk_level, COUNT(*) AS c FROM scans GROUP BY risk_level")},
        "per_day": [dict(r) for r in conn.execute(
            "SELECT date(created_at) AS day, COUNT(*) AS c FROM scans "
            "GROUP BY day ORDER BY day DESC LIMIT 7")],
        "my_recent_high": [dict(r) for r in conn.execute(
            "SELECT url, score FROM scans WHERE user_id=? AND risk_level='High' "
            "ORDER BY id DESC LIMIT 5", (user_id,))],
    }
    conn.close()
    return out