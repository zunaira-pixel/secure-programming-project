#!/usr/bin/env python3
"""
Secure CLI user manager (admin/user/guest) with local JSON storage.
Features:
- register, login, logout
- role system: admin, user, guest
- admin can view and delete users
- user can change own password
- guest can view public info
Security best practices applied:
- Passwords hashed with PBKDF2-HMAC-SHA256 + per-user salt and high iteration count
- Constant-time password verification
- Atomic writes to user file and file permissions set to 0o600
- Input validation for usernames and passwords
- No plaintext password logging
"""

import os
import sys
import json
import getpass
import hashlib
import hmac
import secrets
import tempfile
from typing import Dict
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
USERS_FILE = BASE_DIR / "users.json"
PBKDF2_ITER = 200_000
SALT_BYTES = 16
MIN_PW_LEN = 8
USERNAME_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")


def _atomic_write(path: Path, data: str, mode=0o600):
    # Write to temp file on same filesystem and replace atomically
    fd, tmp = tempfile.mkstemp(dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, str(path))
        try:
            path.chmod(mode)
        except Exception:
            # best-effort
            pass
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass


def load_users() -> Dict[str, dict]:
    if not USERS_FILE.exists():
        return {}
    try:
        with open(USERS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            if not isinstance(data, dict):
                return {}
            return data
    except (json.JSONDecodeError, OSError):
        return {}


def save_users(users: Dict[str, dict]):
    data = json.dumps(users, indent=2, ensure_ascii=False)
    _atomic_write(USERS_FILE, data)


def hash_password(password: str, salt: bytes = None):
    if salt is None:
        salt = secrets.token_bytes(SALT_BYTES)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITER)
    return {"salt": salt.hex(), "iter": PBKDF2_ITER, "hash": dk.hex()}


def verify_password(entry: dict, password: str) -> bool:
    try:
        salt = bytes.fromhex(entry.get("salt", ""))
        iter_count = int(entry.get("iter", PBKDF2_ITER))
        expected = entry.get("hash", "")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iter_count)
        return hmac.compare_digest(dk.hex(), expected)
    except Exception:
        return False


def valid_username(u: str) -> bool:
    if not isinstance(u, str):
        return False
    if not (3 <= len(u) <= 32):
        return False
    return all(c in USERNAME_CHARS for c in u)


def valid_password(p: str) -> bool:
    if not isinstance(p, str):
        return False
    if len(p) < MIN_PW_LEN:
        return False
    return True


class CLIApp:
    def __init__(self):
        self.users = load_users()
        self.current = None  # username

    def prompt(self, text="cmd> "):
        try:
            return input(text).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            sys.exit(0)

    def run(self):
        print("Secure CLI User Manager. Type 'help' for commands.")
        if not self.users:
            print("No users found. Create the first admin with 'register' and role 'admin'.")
        while True:
            cmd = self.prompt().split()
            if not cmd:
                continue
            verb = cmd[0].lower()
            if verb in ("q", "quit", "exit"):
                break
            handler = getattr(self, f"do_{verb}", None)
            if handler:
                try:
                    handler(cmd[1:])
                except Exception as e:
                    print("Error:", e)
            else:
                print("unknown command; type 'help'")

    def role(self) -> str:
        if not self.current:
            return "guest"
        return self.users.get(self.current, {}).get("role", "guest")

    def do_help(self, _):
        print("Commands: register, login, logout, whoami, view_public, view_users, delete_user, change_password, help, exit")

    def do_register(self, _args):
        username = input("username: ").strip()
        if not valid_username(username):
            print("invalid username (3-32 chars, letters, digits, _ . - allowed)")
            return
        if username in self.users:
            print("user exists")
            return
        password = getpass.getpass("password: ")
        if not valid_password(password):
            print(f"password must be at least {MIN_PW_LEN} characters")
            return
        password2 = getpass.getpass("confirm password: ")
        if not hmac.compare_digest(password, password2):
            print("passwords do not match")
            return
        role = input("role (admin/user/guest) [user]: ").strip().lower() or "user"
        if role not in ("admin", "user", "guest"):
            print("invalid role")
            return
        # Only allow creating admin if no users exist or current is admin
        if role == "admin" and self.users and self.role() != "admin":
            print("only an existing admin can create another admin")
            return
        entry = hash_password(password)
        entry["role"] = role
        # store minimal user metadata
        self.users[username] = entry
        save_users(self.users)
        print("registered")

    def do_login(self, _args):
        if self.current:
            print(f"already logged in as {self.current}")
            return
        username = input("username: ").strip()
        if username not in self.users:
            print("no such user")
            return
        password = getpass.getpass("password: ")
        entry = self.users[username]
        if verify_password(entry, password):
            self.current = username
            print(f"logged in as {username} ({entry.get('role')})")
        else:
            print("invalid credentials")

    def do_logout(self, _args):
        if not self.current:
            print("not logged in")
            return
        print(f"{self.current} logged out")
        self.current = None

    def do_whoami(self, _args):
        if not self.current:
            print("guest")
        else:
            print(f"{self.current} ({self.users[self.current].get('role')})")

    def do_view_public(self, _args):
        print("Public: Welcome. Create an account to get more privileges.")

    def do_view_users(self, _args):
        if self.role() != "admin":
            print("admin only")
            return
        for u, info in sorted(self.users.items()):
            print(f"- {u}: {info.get('role')}")

    def do_delete_user(self, _args):
        if self.role() != "admin":
            print("admin only")
            return
        target = input("username to delete: ").strip()
        if not target:
            print("username required")
            return
        if target not in self.users:
            print("no such user")
            return
        if target == self.current:
            confirm = input("delete your own account? this will logout and cannot be undone. type 'DELETE' to confirm: ")
            if confirm != "DELETE":
                print("aborted")
                return
        else:
            confirm = input(f"delete {target}? (yes/no): ")
            if confirm.lower() != "yes":
                print("aborted")
                return
        del self.users[target]
        save_users(self.users)
        print("deleted")
        if target == self.current:
            self.current = None

    def do_change_password(self, _args):
        if not self.current:
            print("not logged in")
            return
        current_pw = getpass.getpass("current password: ")
        entry = self.users[self.current]
        if not verify_password(entry, current_pw):
            print("invalid current password")
            return
        new_pw = getpass.getpass("new password: ")
        if not valid_password(new_pw):
            print(f"password must be at least {MIN_PW_LEN} characters")
            return
        new_pw2 = getpass.getpass("confirm new password: ")
        if not hmac.compare_digest(new_pw, new_pw2):
            print("passwords do not match")
            return
        entry2 = hash_password(new_pw)
        entry2["role"] = entry.get("role", "user")
        self.users[self.current] = entry2
        save_users(self.users)
        print("password changed")


if __name__ == "__main__":
    # Ensure the users file exists with secure permissions if created later
    app = CLIApp()
    app.run()
