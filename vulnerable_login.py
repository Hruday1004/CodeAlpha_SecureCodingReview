# vulnerable_login.py
# WARNING: This code is INTENTIONALLY INSECURE for educational purposes (Secure Code Review - Task 3)
# DO NOT use this in production!

import sqlite3
import hashlib
import os

# ❌ VULNERABILITY 1: Hardcoded credentials and secret key
SECRET_KEY = "admin123"
ADMIN_PASSWORD = "password"
DB_FILE = "users.db"

def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    # ❌ VULNERABILITY 2: Storing plain MD5 hashed passwords (weak hashing)
    cursor.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT,
        password TEXT,
        email TEXT,
        role TEXT
    )''')
    # ❌ VULNERABILITY 3: Default admin account with weak password
    cursor.execute("INSERT OR IGNORE INTO users VALUES (1, 'admin', '5f4dcc3b5aa765d61d8327deb882cf99', 'admin@site.com', 'admin')")
    conn.commit()
    conn.close()

def login(username, password):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    # ❌ VULNERABILITY 4: SQL Injection — user input directly in query
    query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()

    if user:
        print("Login successful! Welcome, " + username)
        return True
    else:
        print("Login failed.")
        return False

def register(username, password, email):
    # ❌ VULNERABILITY 5: No input validation (empty, special chars, length)
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    # ❌ VULNERABILITY 6: Weak MD5 hashing, no salt
    hashed = hashlib.md5(password.encode()).hexdigest()

    # ❌ VULNERABILITY 7: SQL Injection in register too
    query = "INSERT INTO users (username, password, email, role) VALUES ('" + username + "', '" + hashed + "', '" + email + "', 'user')"
    cursor.execute(query)
    conn.commit()
    conn.close()
    print("User registered: " + username)

def get_user_info(user_id):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    # ❌ VULNERABILITY 8: No authorization check — any user can view any user's data
    query = "SELECT * FROM users WHERE id = " + str(user_id)
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()

    if user:
        # ❌ VULNERABILITY 9: Exposing sensitive data (password hash, role) to output
        print("User Info:", user)
    return user

def reset_password(username, new_password):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    # ❌ VULNERABILITY 10: No authentication required to reset password
    # ❌ VULNERABILITY 11: No password strength check
    hashed = hashlib.md5(new_password.encode()).hexdigest()
    cursor.execute("UPDATE users SET password = ? WHERE username = ?", (hashed, username))
    conn.commit()
    conn.close()
    print("Password reset for:", username)

def delete_user(username):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    # ❌ VULNERABILITY 12: No admin privilege check before deleting user
    cursor.execute("DELETE FROM users WHERE username = '" + username + "'")
    conn.commit()
    conn.close()
    print("Deleted user:", username)

# ❌ VULNERABILITY 13: Debug mode / verbose error logging exposed to user
def main():
    init_db()
    print("=== Login System ===")
    username = input("Username: ")
    password = input("Password: ")  # ❌ VULNERABILITY 14: Password visible while typing (no getpass)
    login(username, password)

if __name__ == "__main__":
    main()
