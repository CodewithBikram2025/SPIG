"""
SPIG Web Authentication & User Management Service.
Provides secure user signup, login, session tokens, and role-based access control.
Roles: 'admin' (Enterprise SecOps) vs 'user' (Employee / Analyst).
"""
import os
import sqlite3
import hashlib
import hmac
import secrets
import time
from typing import Optional, Dict, Any
from pathlib import Path

DB_PATH = Path("D:/SPIG/web/spig_web.db")
SECRET_KEY = os.environ.get("SPIG_SECRET_KEY", "spig-ultra-secure-key-defense-2026")

def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        full_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user',
        created_at REAL NOT NULL
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS user_scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        uuid TEXT UNIQUE NOT NULL,
        user_id INTEGER,
        filename TEXT NOT NULL,
        file_size INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        verdict TEXT NOT NULL,
        anomaly_score REAL DEFAULT 0.0,
        detected_format TEXT,
        scan_time_ms INTEGER DEFAULT 0,
        quarantine_path TEXT,
        created_at REAL NOT NULL,
        scan_details TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS quarantine_queue (
        uuid TEXT PRIMARY KEY,
        filename TEXT NOT NULL,
        file_path TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        file_size INTEGER NOT NULL,
        reason TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'HOLD',
        intercepted_at REAL NOT NULL,
        reviewed_by TEXT,
        reviewed_at REAL
    )
    """)
    conn.commit()

    # Seed default accounts if empty
    cursor.execute("SELECT COUNT(*) FROM users")
    count = cursor.fetchone()[0]
    if count == 0:
        create_user(
            username="admin",
            email="admin@spig.io",
            full_name="Enterprise SecOps Lead",
            password="Admin@123",
            role="admin"
        )
        create_user(
            username="user",
            email="user@spig.io",
            full_name="Alex Rivera (Analyst)",
            password="User@123",
            role="user"
        )
    conn.close()

def _hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        100_000
    ).hex()

def create_user(username: str, email: str, full_name: str, password: str, role: str = "user") -> Dict[str, Any]:
    salt = secrets.token_hex(16)
    pw_hash = _hash_password(password, salt)
    now = time.time()
    conn = sqlite3.connect(str(DB_PATH))
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO users (username, email, full_name, password_hash, salt, role, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (username.strip().lower(), email.strip().lower(), full_name.strip(), pw_hash, salt, role, now)
        )
        user_id = cursor.lastrowid
        conn.commit()
        return {
            "id": user_id,
            "username": username.strip().lower(),
            "email": email.strip().lower(),
            "full_name": full_name.strip(),
            "role": role,
            "created_at": now
        }
    finally:
        conn.close()

def authenticate_user(email_or_username: str, password: str) -> Optional[Dict[str, Any]]:
    key = email_or_username.strip().lower()
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE email = ? OR username = ?", (key, key))
    user = cursor.fetchone()
    conn.close()

    if not user:
        return None

    expected_hash = _hash_password(password, user["salt"])
    if hmac.compare_digest(expected_hash, user["password_hash"]):
        return {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "full_name": user["full_name"],
            "role": user["role"],
            "created_at": user["created_at"]
        }
    return None

def create_session(user_id: int, duration_secs: int = 86400 * 7) -> str:
    token = secrets.token_urlsafe(32)
    now = time.time()
    expires_at = now + duration_secs
    conn = sqlite3.connect(str(DB_PATH))
    cursor = conn.cursor()
    cursor.execute("INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                   (token, user_id, now, expires_at))
    conn.commit()
    conn.close()
    return token

def get_user_from_token(token: str) -> Optional[Dict[str, Any]]:
    if not token:
        return None
    now = time.time()
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("""
        SELECT u.id, u.username, u.email, u.full_name, u.role, u.created_at, s.expires_at
        FROM sessions s
        JOIN users u ON s.user_id = u.id
        WHERE s.token = ? AND s.expires_at > ?
    """, (token, now))
    row = cursor.fetchone()
    conn.close()
    if row:
        return {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "full_name": row["full_name"],
            "role": row["role"],
            "created_at": row["created_at"]
        }
    return None

def delete_session(token: str):
    conn = sqlite3.connect(str(DB_PATH))
    cursor = conn.cursor()
    cursor.execute("DELETE FROM sessions WHERE token = ?", (token,))
    conn.commit()
    conn.close()
