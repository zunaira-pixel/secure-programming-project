
#!/usr/bin/env python3
import os
import sys
import json
import getpass
import hashlib
import hmac
from typing import Dict

USERS_FILE = os.path.join(os.path.dirname(__file__), "users.json")
PBKDF2_ITER = 100_000

def load_users() -> Dict[str, dict]:
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save_users(users: Dict[str, dict]):
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)


def hash_password(password: str, salt: bytes = None):
    if salt is None:
        salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITER)
    return salt.hex(), dk.hex()


def verify_password(salt_hex: str, hash_hex: str, password: str) -> bool:
    salt = bytes.fromhex(salt_hex)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITER)
    return hmac.compare_digest(dk.hex(), hash_hex)


class CLIApp:
    def __init__(self):
        self.users = load_users()
        self.current = None  # username of logged-in user

    def prompt(self, text="> "):
        try:
            return input(text).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            sys.exit(0)

    def run(self):
        print("Simple CLI User Manager. Type 'help' for commands.")
        while True:
            cmd = self.prompt().lower()
            if cmd in ("q", "quit", "exit"):
                break
            if not cmd:
                continue
            getattr(self, f"do_{cmd.split()[0]}", self.do_help)(cmd)

    def require_login(self):
        if not self.current:
            print("Not logged in.")
            return False
        return True

    def role(self):
        if not self.current:
            return "guest"
        return self.users.get(self.current, {}).get("role", "guest")

    def do_help(self, *_):
        print("Commands: register, login, logout, whoami, view_public, view_users, delete_user, change_password, help, exit")

    def do_register(self, *_):
        username = input("username: ").strip()
        if not username:
            print("username required")
            return
        if username in self.users:
            print("user exists")
            return
        password = getpass.getpass("password: ")
        password2 = getpass.getpass("confirm password: ")
        if password != password2:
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
        salt, h = hash_password(password)
        self.users[username] = {"salt": salt, "hash": h, "role": role}
        save_users(self.users)
        print("registered")

    def do_login(self, *_):
        if self.current:
            print(f"already logged in as {self.current}")
            return
        username = input("username: ").strip()
        if username not in self.users:
            print("no such user")
            return
        password = getpass.getpass("password: ")
        u = self.users[username]
        if verify_password(u["salt"], u["hash"], password):
            self.current = username
            print(f"logged in as {username} ({u.get('role')})")
        else:
            print("invalid credentials")

    def do_logout(self, *_):
        if not self.current:
            print("not logged in")
            return
        print(f"{self.current} logged out")
        self.current = None

    def do_whoami(self, *_):
        if not self.current:
            print("guest")
        else:
            print(f"{self.current} ({self.users[self.current].get('role')})")

    def do_view_public(self, *_):
        print("Public info: Welcome to the system. Create an account to access more features.")

    def do_view_users(self, *_):
        if self.role() != "admin":
            print("admin only")
            return
        for u, info in self.users.items():
            print(f"- {u}: {info.get('role')}")

    def do_delete_user(self, *_):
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
        confirm = input(f"delete {target}? (yes/no): ")
        if confirm.lower() != "yes":
            print("aborted")
            return
        del self.users[target]
        save_users(self.users)
        print("deleted")
        if target == self.current:
            self.current = None

    def do_change_password(self, *_):
        if not self.require_login():
            return
        old = getpass.getpass("current password: ")
        u = self.users[self.current]
        if not verify_password(u["salt"], u["hash"], old):
            print("invalid current password")
            return
        new = getpass.getpass("new password: ")
        new2 = getpass.getpass("confirm new password: ")
        if new != new2:
            print("passwords do not match")
            return
        salt, h = hash_password(new)
        u["salt"] = salt
        u["hash"] = h
        save_users(self.users)
        print("password changed")


if __name__ == "__main__":
    app = CLIApp()
    # Ensure users file exists with a default guest account if empty
    if not app.users:
        print("No users found. Create an admin account.")
    app.run()
