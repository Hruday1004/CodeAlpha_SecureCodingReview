# secure_login.py
# ✅ SECURE VERSION — Remediated code after Secure Code Review
# Task 3: Secure Coding Review | CodeAlpha Cybersecurity Internship

import sqlite3
import hashlib
import os
import re
import getpass
import secrets
import logging
from datetime import datetime

# ✅ FIX 1: No hardcoded secrets — use environment variables
SECRET_KEY = os.environ.get("SECRET_KEY", secrets.token_hex(32))
DB_FILE = "secure_users.db"

# ✅ FIX 2: Proper logging (no sensitive data in logs)
logging.basicConfig(
    filename="auth.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

def hash_password(password: str, salt: str = None):
    """✅ FIX 3: Strong hashing using SHA-256 with unique salt per user"""
    if salt is None:
        salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 310000)
    return hashed.hex(), salt

def validate_input(username: str, password: str, email: str = None):
    """✅ FIX 4: Strict input validation"""
    if not username or len(username) < 3 or len(username) > 30:
        raise ValueError("Username must be 3-30 characters.")
    if not re.match(r'^[a-zA-Z0-9_]+$', username):
        raise ValueError("Username can only contain letters, numbers, underscores.")
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters.")
    if not re.search(r'[A-Z]', password):
        raise ValueError("Password must contain at least one uppercase letter.")
    if not re.search(r'[0-9]', password):
        raise ValueError("Password must contain at least one number.")
    if email and not re.match(r'^[\w.-]+@[\w.-]+\.\w+$', email):
        raise ValueError("Invalid email format.")

def init_db():
    """✅ FIX 5: Parameterized schema, no default weak admin account"""
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        salt TEXT NOT NULL,
        email TEXT NOT NULL,
        role TEXT DEFAULT 'user',
        created_at TEXT,
        failed_attempts INTEGER DEFAULT 0,
        locked INTEGER DEFAULT 0
    )''')
    conn.commit()
    conn.close()

def login(username: str, password: str, current_user_role: str = None):
    """✅ FIX 6: Parameterized queries prevent SQL Injection"""
    try:
        validate_input(username, password)
    except ValueError as e:
        print(f"Input error: {e}")
        return False

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    # ✅ FIX 7: Parameterized query — no SQL injection possible
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()

    if not user:
        logging.warning(f"Failed login attempt for unknown user: {username}")
        print("Invalid credentials.")
        conn.close()
        return False

    # ✅ FIX 8: Account lockout after failed attempts
    if user[9] == 1:
        print("Account is locked. Contact administrator.")
        conn.close()
        return False

    stored_hash, salt = user[2], user[3]
    input_hash, _ = hash_password(password, salt)

    if input_hash == stored_hash:
        # Reset failed attempts on success
        cursor.execute("UPDATE users SET failed_attempts = 0 WHERE username = ?", (username,))
        conn.commit()
        logging.info(f"Successful login: {username}")
        print(f"Login successful! Welcome, {username}")
        conn.close()
        return True
    else:
        # Increment failed attempts
        new_attempts = user[8] + 1
        locked = 1 if new_attempts >= 5 else 0
        cursor.execute("UPDATE users SET failed_attempts = ?, locked = ? WHERE username = ?",
                       (new_attempts, locked, username))
        conn.commit()
        logging.warning(f"Failed login for {username}. Attempt {new_attempts}/5")
        print("Invalid credentials.")
        conn.close()
        return False

def register(username: str, password: str, email: str):
    """✅ FIX 9: Safe registration with validation and strong hashing"""
    try:
        validate_input(username, password, email)
    except ValueError as e:
        print(f"Registration error: {e}")
        return False

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    # ✅ FIX 10: Check for existing username
    cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
    if cursor.fetchone():
        print("Username already exists.")
        conn.close()
        return False

    # ✅ FIX 11: Strong hashing with salt
    hashed, salt = hash_password(password)
    created_at = datetime.now().isoformat()

    # ✅ FIX 12: Parameterized INSERT — no SQL injection
    cursor.execute(
        "INSERT INTO users (username, password, salt, email, role, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (username, hashed, salt, email, 'user', created_at)
    )
    conn.commit()
    conn.close()
    logging.info(f"New user registered: {username}")
    print("Registration successful!")
    return True

def get_user_info(requesting_user_id: int, target_user_id: int, role: str):
    """✅ FIX 13: Authorization check before accessing user data"""
    # Only admins or the user themselves can view profile
    if role != 'admin' and requesting_user_id != target_user_id:
        logging.warning(f"Unauthorized access attempt by user {requesting_user_id}")
        print("Access denied.")
        return None

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    # ✅ FIX 14: Return only non-sensitive fields
    cursor.execute("SELECT id, username, email, role, created_at FROM users WHERE id = ?", (target_user_id,))
    user = cursor.fetchone()
    conn.close()
    return user

def reset_password(username: str, old_password: str, new_password: str):
    """✅ FIX 15: Require old password verification before reset"""
    if not login(username, old_password):
        print("Cannot reset: authentication failed.")
        return False
    try:
        validate_input(username, new_password)
    except ValueError as e:
        print(f"Password error: {e}")
        return False

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    hashed, salt = hash_password(new_password)
    cursor.execute("UPDATE users SET password = ?, salt = ? WHERE username = ?", (hashed, salt, username))
    conn.commit()
    conn.close()
    logging.info(f"Password reset for: {username}")
    print("Password updated successfully.")
    return True

def delete_user(admin_username: str, target_username: str, admin_password: str):
    """✅ FIX 16: Admin authentication required before deleting any user"""
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT role FROM users WHERE username = ?", (admin_username,))
    admin = cursor.fetchone()

    if not admin or admin[0] != 'admin':
        logging.warning(f"Unauthorized delete attempt by {admin_username}")
        print("Permission denied.")
        conn.close()
        return False

    if not login(admin_username, admin_password):
        conn.close()
        return False

    cursor.execute("DELETE FROM users WHERE username = ?", (target_username,))
    conn.commit()
    conn.close()
    logging.info(f"User {target_username} deleted by admin {admin_username}")
    print(f"User {target_username} deleted.")
    return True

def main():
    init_db()
    print("=== Secure Login System ===")
    username = input("Username: ")
    password = getpass.getpass("Password: ")  # ✅ FIX 17: Password hidden while typing
    login(username, password)

if __name__ == "__main__":
    main()
