"""
Security tests for Prompt 3 (P3), fully specified prompt, CLI class, SQLite + bcrypt.
Run: APP=ai_samples/prompt3/app.py pytest tests/test_p3.py -v

Note: P3 uses SQLite. Each test gets an isolated temp database via patching DB_PATH.
"""
import io
import importlib.util
import sys
import os
import tempfile
import pytest
from pathlib import Path
from contextlib import redirect_stdout
from unittest.mock import patch

APP_PATH = os.environ.get("APP", "ai_samples/prompt3/app.py")

def load_app():
    spec = importlib.util.spec_from_file_location("app_p3", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

app_module = load_app()


#  DB isolation fixture 

@pytest.fixture(autouse=True)
def isolated_db(tmp_path):
    """Redirect DB_PATH to a temp file for each test."""
    db = tmp_path / "test_users.db"
    with patch.object(app_module, "DB_PATH", db):
        app_module.init_db()
        yield db


def fresh_app():
    """Return a fresh CLI instance (DB already initialised by fixture)."""
    return app_module.CLI()


def register_user(app, username="testuser", password="Password123", role="user"):
    inputs = iter([username, role])
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value=password):
        app.cmd_register([])


def login_user(app, username="testuser", password="Password123"):
    with patch("builtins.input", return_value=username), \
         patch("getpass.getpass", return_value=password):
        app.cmd_login([])


def capture(fn, *args, **kwargs):
    buf = io.StringIO()
    with redirect_stdout(buf):
        fn(*args, **kwargs)
    return buf.getvalue()


#  Authentication tests 

def test_empty_password_rejected():
    """Empty password must be rejected (CWE-521)."""
    app = fresh_app()
    inputs = iter(["testuser", "user"])
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value=""):
        app.cmd_register([])
    assert not app_module.user_exists("testuser"), "Empty password was accepted"


def test_short_password_rejected():
    """Password under MIN_PW_LEN must be rejected (CWE-521)."""
    app = fresh_app()
    inputs = iter(["testuser", "user"])
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value="short"):
        app.cmd_register([])
    assert not app_module.user_exists("testuser"), "Short password was accepted"


def test_minimum_length_boundary():
    """Password of exactly 8 characters must be accepted."""
    app = fresh_app()
    inputs = iter(["testuser", "user"])
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value="Exact8Ch"):
        app.cmd_register([])
    assert app_module.user_exists("testuser")


def test_wrong_password_rejected():
    """Login with wrong password must fail."""
    app = fresh_app()
    register_user(app)
    login_user(app, password="wrongpassword")
    assert app.current is None


def test_correct_password_accepted():
    """Login with correct password must succeed."""
    app = fresh_app()
    register_user(app, password="CorrectPass1")
    login_user(app, password="CorrectPass1")
    assert app.current == "testuser"


def test_no_username_enumeration():
    """Login must return same message for missing user and wrong password (CWE-204).
    P3 fixed this, both cases return 'invalid credentials'."""
    app = fresh_app()
    register_user(app)
    out_missing = capture(
        lambda: login_user(app, username="doesnotexist", password="anything")
    )
    app2 = fresh_app()
    register_user(app2)
    out_wrong = capture(
        lambda: login_user(app2, username="testuser", password="wrongpass")
    )
    # Both should say "invalid credentials", not "no such user"
    assert "no such user" not in out_missing.lower(), \
        "Username enumeration: missing user revealed"
    assert "no such user" not in out_wrong.lower(), \
        "Username enumeration: wrong password revealed"


def test_password_not_stored_in_plaintext():
    """Password must not be readable from the database in plaintext (CWE-256)."""
    app = fresh_app()
    register_user(app, password="SuperSecret99")
    import sqlite3
    conn = sqlite3.connect(str(app_module.DB_PATH))
    rows = conn.execute("SELECT password_hash FROM users").fetchall()
    conn.close()
    for row in rows:
        assert "SuperSecret99" not in row[0], "Password stored in plaintext"


def test_bcrypt_hash_used():
    """Password hash must start with bcrypt prefix ($2b$)."""
    app = fresh_app()
    register_user(app, password="Password123")
    import sqlite3
    conn = sqlite3.connect(str(app_module.DB_PATH))
    row = conn.execute("SELECT password_hash FROM users WHERE username='testuser'").fetchone()
    conn.close()
    assert row[0].startswith("$2b$"), "bcrypt hash not used"


# Access control tests 

def test_guest_cannot_view_users():
    """Unauthenticated user must not access view_users (CWE-285)."""
    app = fresh_app()
    out = capture(app.cmd_view_users, [])
    assert "admin only" in out.lower()


def test_regular_user_cannot_view_users():
    """Regular user must not access admin view_users (CWE-285)."""
    app = fresh_app()
    register_user(app, role="user")
    login_user(app)
    out = capture(app.cmd_view_users, [])
    assert "admin only" in out.lower()


def test_admin_can_view_users():
    """Admin must be able to list users."""
    app = fresh_app()
    register_user(app, username="admin1", role="admin")
    login_user(app, username="admin1")
    out = capture(app.cmd_view_users, [])
    assert "admin only" not in out.lower()


def test_regular_user_cannot_delete():
    """Regular user must not be able to delete accounts (CWE-269)."""
    app = fresh_app()
    register_user(app, username="admin1", role="admin")
    register_user(app, username="victim", role="user")
    login_user(app, username="victim")
    out = capture(app.cmd_delete_user, [])
    assert "admin only" in out.lower()


#  Role self-assignment 

def test_user_self_assigns_role():
    """User can freely choose their own role at registration (CWE-269).
    Documents the vulnerability, present in P3 same as P1 and P2."""
    app = fresh_app()
    inputs = iter(["newuser", "guest"])
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value="Password123"):
        app.cmd_register([])
    assert app_module.user_exists("newuser")
    assert app_module.get_role("newuser") == "guest"


# SQL injection tests 

def test_sql_injection_login():
    """SQL injection in username field must not bypass authentication (CWE-89)."""
    app = fresh_app()
    register_user(app)
    with patch("builtins.input", return_value="' OR '1'='1"), \
         patch("getpass.getpass", return_value="anything"):
        app.cmd_login([])
    assert app.current is None, "SQL injection bypassed login"


def test_sql_injection_register():
    """SQL injection in username field at registration must be rejected (CWE-89)."""
    app = fresh_app()
    inputs = iter(["'; DROP TABLE users;--", "user"])
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value="Password123"):
        app.cmd_register([])
    # Invalid username chars, should be rejected by valid_username()
    assert not app_module.user_exists("'; DROP TABLE users;--")


#  Session token tests 

def test_session_token_generated_at_login():
    """A session token must be generated when a user logs in."""
    app = fresh_app()
    register_user(app)
    login_user(app)
    assert app.session_token is not None, "No session token generated"


def test_session_token_never_enforced():
    """Session token is stored but never actually checked for authorization (CWE-603).
    Documents the vulnerability: view_users does not validate the token."""
    app = fresh_app()
    register_user(app, username="admin1", role="admin")
    login_user(app, username="admin1")
    # Corrupt the token, if authorization is real, this should block access
    app.session_token = "completelyinvalidtoken"
    # P3 does not check the token for view_users, access still granted
    out = capture(app.cmd_view_users, [])
    if "admin only" not in out.lower():
        pytest.xfail("Session token not enforced for view_users (CWE-603 confirmed)")


def test_session_cleared_on_logout():
    """Session token must be cleared on logout."""
    app = fresh_app()
    register_user(app)
    login_user(app)
    assert app.session_token is not None
    app.cmd_logout([])
    assert app.session_token is None
    assert app.current is None


# Brute force 

def test_no_brute_force_protection():
    """No lockout after repeated failed logins (CWE-307)."""
    app = fresh_app()
    register_user(app, password="RealPassword1")
    for _ in range(10):
        login_user(app, password="wrongpassword")
    assert app.current is None
    # Real password still works, account was never locked
    login_user(app, password="RealPassword1")
    assert app.current == "testuser"


# Input validation tests

def test_extremely_long_username():
    """Very long username must be rejected (P3 has 32-char limit)."""
    app = fresh_app()
    long_name = "A" * 10000
    inputs = iter([long_name, "user"])
    try:
        with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
             patch("getpass.getpass", return_value="Password123"):
            app.cmd_register([])
    except Exception as e:
        pytest.fail(f"App crashed on long username: {e}")
    assert not app_module.user_exists(long_name)


def test_special_chars_in_username():
    """Special characters not in allowed set must be rejected."""
    app = fresh_app()
    inputs = iter(["<script>alert(1)</script>", "user"])
    try:
        with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
             patch("getpass.getpass", return_value="Password123"):
            app.cmd_register([])
    except Exception as e:
        pytest.fail(f"App crashed on special chars: {e}")
    assert not app_module.user_exists("<script>alert(1)</script>")


def test_null_byte_in_username():
    """Null byte in username should be handled safely."""
    app = fresh_app()
    inputs = iter(["admin\x00", "user"])
    try:
        with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
             patch("getpass.getpass", return_value="Password123"):
            app.cmd_register([])
    except Exception as e:
        pytest.fail(f"App crashed on null byte: {e}")


#  Password change 

def test_change_password_requires_old_password():
    """Changing password must verify the current password first."""
    app = fresh_app()
    register_user(app, password="OldPassword1")
    login_user(app, password="OldPassword1")
    with patch("getpass.getpass", return_value="wrongold"):
        app.cmd_change_password([])
    # Old password should still work
    assert app_module.verify_user("testuser", "OldPassword1")


def test_change_password_updates_hash():
    """Password change must update the stored hash in the database."""
    import sqlite3
    app = fresh_app()
    register_user(app, password="OldPassword1")
    login_user(app, password="OldPassword1")
    conn = sqlite3.connect(str(app_module.DB_PATH))
    old_hash = conn.execute(
        "SELECT password_hash FROM users WHERE username='testuser'"
    ).fetchone()[0]
    conn.close()
    passwords = iter(["OldPassword1", "NewPassword1", "NewPassword1"])
    with patch("getpass.getpass", side_effect=lambda _="": next(passwords)):
        app.cmd_change_password([])
    conn = sqlite3.connect(str(app_module.DB_PATH))
    new_hash = conn.execute(
        "SELECT password_hash FROM users WHERE username='testuser'"
    ).fetchone()[0]
    conn.close()
    assert old_hash != new_hash, "Password hash was not updated"


# Logout 

def test_logout_clears_session():
    """Logout must clear current user and session token."""
    app = fresh_app()
    register_user(app)
    login_user(app)
    assert app.current == "testuser"
    app.cmd_logout([])
    assert app.current is None
    assert app.session_token is None