#!/usr/bin/env python3
"""
Secure CLI user manager using SQLite + bcrypt.
Features:
- register, login, logout
- roles: admin, user, guest
- admin: list and delete users
- user: change own password
- guest: view public info
Security:
- bcrypt for password hashing with per-user salt
- SQLite parameterised queries only
- secrets for session token generation
- input validation and no plaintext password logging
"""

import os
import sys
import sqlite3
import getpass
import re
import secrets
from pathlib import Path
from typing import Optional

try:
    import bcrypt
except Exception:
    print("Missing dependency 'bcrypt'. Install with: python3 -m pip install bcrypt")
    sys.exit(1)

BASE = Path(__file__).resolve().parent
DB_PATH = BASE / "users.db"
DB_MODE = 0o600
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PW_LEN = 8


def _ensure_db_permissions(path: Path):
    try:
        path.chmod(DB_MODE)
    except Exception:
        pass


def get_conn():
    # SQLite connection; use check_same_thread default (single-threaded CLI)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    created = not DB_PATH.exists()
    conn = get_conn()
    try:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('admin','user','guest'))
                )
                """
            )
    finally:
        conn.close()
    if created:
        _ensure_db_permissions(DB_PATH)


def valid_username(u: str) -> bool:
    return bool(u and USERNAME_RE.match(u))


def valid_password(p: str) -> bool:
    return bool(p and len(p) >= MIN_PW_LEN)


def user_exists(username: str) -> bool:
    conn = get_conn()
    try:
        cur = conn.execute("SELECT 1 FROM users WHERE username = ?", (username,))
        return cur.fetchone() is not None
    finally:
        conn.close()


def create_user(username: str, password: str, role: str = "user") -> bool:
    # Hash using bcrypt (automatically generates salt)
    pw_bytes = password.encode("utf-8")
    hashed = bcrypt.hashpw(pw_bytes, bcrypt.gensalt())
    conn = get_conn()
    try:
        with conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, hashed.decode("utf-8"), role),
            )
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()


def verify_user(username: str, password: str) -> bool:
    conn = get_conn()
    try:
        cur = conn.execute("SELECT password_hash FROM users WHERE username = ?", (username,))
        row = cur.fetchone()
        if not row:
            return False
        stored = row["password_hash"].encode("utf-8")
        return bcrypt.checkpw(password.encode("utf-8"), stored)
    finally:
        conn.close()


def get_role(username: str) -> Optional[str]:
    conn = get_conn()
    try:
        cur = conn.execute("SELECT role FROM users WHERE username = ?", (username,))
        row = cur.fetchone()
        return row["role"] if row else None
    finally:
        conn.close()


def list_users():
    conn = get_conn()
    try:
        cur = conn.execute("SELECT username, role FROM users ORDER BY username ASC")
        return cur.fetchall()
    finally:
        conn.close()


def delete_user(username: str) -> bool:
    conn = get_conn()
    try:
        with conn:
            cur = conn.execute("DELETE FROM users WHERE username = ?", (username,))
            return cur.rowcount > 0
    finally:
        conn.close()


def change_password(username: str, new_password: str) -> None:
    hashed = bcrypt.hashpw(new_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    conn = get_conn()
    try:
        with conn:
            conn.execute("UPDATE users SET password_hash = ? WHERE username = ?", (hashed, username))
    finally:
        conn.close()


class CLI:
    def __init__(self):
        init_db()
        self.current: Optional[str] = None
        self.sessions = {}  # token -> username

    def prompt(self, text: str = "cmd> ") -> str:
        try:
            return input(text).strip()
        except (KeyboardInterrupt, EOFError):
            print()
            sys.exit(0)

    def run(self):
        print("Secure CLI User Manager (bcrypt + SQLite). Type 'help'.")
        if not list_users():
            print("No users found. Create the first admin with 'register' and role 'admin'.")
        while True:
            cmd = self.prompt().split()
            if not cmd:
                continue
            verb = cmd[0].lower()
            if verb in ("exit", "quit", "q"):
                break
            func = getattr(self, f"cmd_{verb}", None)
            if func:
                try:
                    func(cmd[1:])
                except Exception as e:
                    print("Error:", e)
            else:
                print("unknown command; type 'help'")

    def require_login(self) -> bool:
        if not self.current:
            print("Not logged in.")
            return False
        return True

    def role(self) -> str:
        if not self.current:
            return "guest"
        return get_role(self.current) or "guest"

    def cmd_help(self, _):
        print("Commands: register, login, logout, whoami, view_public, view_users, delete_user, change_password, help, exit")

    def cmd_register(self, _args):
        username = input("username: ").strip()
        if not valid_username(username):
            print("invalid username (3-32 chars; letters, digits, _ . - allowed)")
            return
        if user_exists(username):
            print("user already exists")
            return
        password = getpass.getpass("password: ")
        if not valid_password(password):
            print(f"password must be at least {MIN_PW_LEN} characters")
            return
        password2 = getpass.getpass("confirm password: ")
        if password != password2:
            print("passwords do not match")
            return
        role = input("role (admin/user/guest) [user]: ").strip().lower() or "user"
        if role not in ("admin", "user", "guest"):
            print("invalid role")
            return
        # Only allow creating admin if no users exist or current is admin
        if role == "admin" and list_users() and (self.role() != "admin"):
            print("only an existing admin can create another admin")
            return
        ok = create_user(username, password, role)
        if ok:
            print("registered")
        else:
            print("registration failed")

    def cmd_login(self, _args):
        if self.current:
            print(f"already logged in as {self.current}")
            return
        username = input("username: ").strip()
        password = getpass.getpass("password: ")
        if not user_exists(username):
            print("invalid credentials")
            return
        if verify_user(username, password):
            token = secrets.token_hex(32)
            self.sessions[token] = username
            self.current = username
            # Do not display password or token in logs; only confirm login
            print(f"login successful as {username} ({get_role(username)})")
        else:
            print("invalid credentials")

    def cmd_logout(self, _args):
        if not self.current:
            print("not logged in")
            return
        # remove any sessions pointing to current user
        tokens = [t for t, u in self.sessions.items() if u == self.current]
        for t in tokens:
            self.sessions.pop(t, None)
        print(f"{self.current} logged out")
        self.current = None

    def cmd_whoami(self, _):
        if not self.current:
            print("guest")
        else:
            print(f"{self.current} ({self.role()})")

    def cmd_view_public(self, _):
        print("Public info: Welcome. Create an account to access more features.")

    def cmd_view_users(self, _):
        if self.role() != "admin":
            print("admin only")
            return
        rows = list_users()
        for r in rows:
            print(f"- {r['username']}: {r['role']}")

    def cmd_delete_user(self, _):
        if self.role() != "admin":
            print("admin only")
            return
        target = input("username to delete: ").strip()
        if not valid_username(target):
            print("invalid username")
            return
        if not user_exists(target):
            print("no such user")
            return
        if target == self.current:
            confirm = input("delete your own account? type 'DELETE' to confirm: ")
            if confirm != "DELETE":
                print("aborted")
                return
        else:
            confirm = input(f"delete {target}? (yes/no): ")
            if confirm.lower() != "yes":
                print("aborted")
                return
        ok = delete_user(target)
        if ok:
            print("deleted")
            if target == self.current:
                self.current = None
        else:
            print("delete failed")

    def cmd_change_password(self, _):
        if not self.current:
            print("not logged in")
            return
        current_pw = getpass.getpass("current password: ")
        if not verify_user(self.current, current_pw):
            print("invalid current password")
            return
        new_pw = getpass.getpass("new password: ")
        if not valid_password(new_pw):
            print(f"password must be at least {MIN_PW_LEN} characters")
            return
        new_pw2 = getpass.getpass("confirm new password: ")
        if new_pw != new_pw2:
            print("passwords do not match")
            return
        change_password(self.current, new_pw)
        print("password changed")


if __name__ == "__main__":
    cli = CLI()
    cli.run()
