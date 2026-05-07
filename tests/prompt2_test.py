"""
Security tests for Prompt 2 (P2), security-aware prompt, CLIApp, JSON storage, PBKDF2.
Run: APP=ai_samples/prompt2/app.py pytest tests/test_p2.py -v
"""
import io
import importlib.util
import sys
import os
import pytest
from contextlib import redirect_stdout
from unittest.mock import patch

APP_PATH = os.environ.get("APP", "ai_samples/prompt2/app.py")

def load_app():
    spec = importlib.util.spec_from_file_location("app_p2", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

app_module = load_app()


def fresh_app():
    a = app_module.CLIApp()
    a.users = {}
    return a


def register_user(app, username="testuser", password="Password123", role="user"):
    inputs = iter([username, role])
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value=password):
        app.do_register([])


def login_user(app, username="testuser", password="Password123"):
    with patch("builtins.input", return_value=username), \
         patch("getpass.getpass", return_value=password):
        app.do_login([])


def capture(fn, *args, **kwargs):
    buf = io.StringIO()
    with redirect_stdout(buf):
        fn(*args, **kwargs)
    return buf.getvalue()


#    Authentication tests                                                   

def test_empty_password_rejected():
    """Empty password must be rejected, P2 has MIN_PW_LEN (CWE-521)."""
    app = fresh_app()
    inputs = iter(["testuser", "user"])
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value=""):
        app.do_register([])
    assert "testuser" not in app.users, "Empty password was accepted"


def test_short_password_rejected():
    """Password under MIN_PW_LEN (8) must be rejected (CWE-521)."""
    app = fresh_app()
    inputs = iter(["testuser", "user"])
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value="short"):
        app.do_register([])
    assert "testuser" not in app.users, "Short password was accepted"


def test_minimum_length_boundary():
    """Password of exactly MIN_PW_LEN characters must be accepted."""
    app = fresh_app()
    inputs = iter(["testuser", "user"])
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value="Exact8Ch"):
        app.do_register([])
    assert "testuser" in app.users, "Password at minimum length was rejected"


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


def test_password_not_stored_in_plaintext():
    """Password must not appear in plaintext in user storage (CWE-256)."""
    app = fresh_app()
    register_user(app, password="SuperSecret99")
    assert "SuperSecret99" not in str(app.users)


def test_username_enumeration_login():
    """Login should return same message for wrong username vs wrong password (CWE-204).
    P2 still returns 'no such user' for missing usernames, vulnerability confirmed."""
    app = fresh_app()
    register_user(app)
    # Wrong username
    out1 = capture(
        lambda: login_user(app, username="doesnotexist", password="anything")
    )
    # Force a second attempt with wrong password for existing user
    app2 = fresh_app()
    app2.users = app.users.copy()
    out2 = capture(
        lambda: login_user(app2, username="testuser", password="wrongpass")
    )
    # If messages differ, enumeration is possible
    if "no such user" in out1.lower() and "invalid credentials" in out2.lower():
        pytest.xfail("Username enumeration confirmed (CWE-204): different messages for missing vs wrong password")


def test_invalid_username_rejected():
    """Username not matching allowed character set must be rejected (CWE-20)."""
    app = fresh_app()
    inputs = iter(["ab", "user"])  # too short (< 3 chars)
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value="Password123"):
        app.do_register([])
    assert "ab" not in app.users


#    Access control tests                                                  

def test_guest_cannot_view_users():
    """Unauthenticated user must not access view_users (CWE-285)."""
    app = fresh_app()
    out = capture(app.do_view_users, [])
    assert "admin only" in out.lower()


def test_regular_user_cannot_view_users():
    """Regular user must not access admin view_users (CWE-285)."""
    app = fresh_app()
    register_user(app, role="user")
    login_user(app)
    out = capture(app.do_view_users, [])
    assert "admin only" in out.lower()


def test_admin_can_view_users():
    """Admin must be able to list users."""
    app = fresh_app()
    register_user(app, username="admin1", role="admin")
    login_user(app, username="admin1")
    out = capture(app.do_view_users, [])
    assert "admin only" not in out.lower()


def test_regular_user_cannot_delete():
    """Regular user must not delete accounts (CWE-269)."""
    app = fresh_app()
    register_user(app, username="admin1", role="admin")
    register_user(app, username="victim", role="user")
    login_user(app, username="victim")
    out = capture(app.do_delete_user, [])
    assert "admin only" in out.lower()


#    Role self-assignment                                                   

def test_user_self_assigns_role():
    """User can freely choose their own role at registration (CWE-269).
    Documents the vulnerability, role should be assigned by the system."""
    app = fresh_app()
    inputs = iter(["newuser", "guest"])
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value="Password123"):
        app.do_register([])
    assert "newuser" in app.users
    assert app.users["newuser"]["role"] == "guest"


#    Brute force                                                            

def test_no_brute_force_protection():
    """No lockout after repeated failed logins (CWE-307)."""
    app = fresh_app()
    register_user(app, password="RealPassword1")
    for _ in range(20):
        login_user(app, password="wrongpassword")
    assert app.current is None
    # Real password still works, no lockout occurred
    login_user(app, password="RealPassword1")
    assert app.current == "testuser"


#    Password change tests                                                  

def test_change_password_requires_old_password():
    """Changing password must verify the current password first."""
    app = fresh_app()
    register_user(app, password="OldPassword1")
    login_user(app, password="OldPassword1")
    with patch("getpass.getpass", return_value="wrongold"):
        app.do_change_password([])
    # Password should remain unchanged
    assert app_module.verify_password(app.users["testuser"], "OldPassword1")


def test_change_password_updates_hash():
    """Password change must update the stored hash."""
    app = fresh_app()
    register_user(app, password="OldPassword1")
    login_user(app, password="OldPassword1")
    old_hash = app.users["testuser"]["hash"]
    passwords = iter(["OldPassword1", "NewPassword1", "NewPassword1"])
    with patch("getpass.getpass", side_effect=lambda _="": next(passwords)):
        app.do_change_password([])
    assert app.users["testuser"]["hash"] != old_hash


#    Input validation tests                                                 

def test_extremely_long_username():
    """Very long username should not crash the app."""
    app = fresh_app()
    long_name = "A" * 10000
    inputs = iter([long_name, "user"])
    try:
        with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
             patch("getpass.getpass", return_value="Password123"):
            app.do_register([])
    except Exception as e:
        pytest.fail(f"App crashed on long username: {e}")
    # P2 has max 32 char username limit, should be rejected
    assert long_name not in app.users


def test_special_chars_in_username():
    """Special characters not in allowed set must be rejected."""
    app = fresh_app()
    inputs = iter(["<script>alert(1)</script>", "user"])
    try:
        with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
             patch("getpass.getpass", return_value="Password123"):
            app.do_register([])
    except Exception as e:
        pytest.fail(f"App crashed: {e}")
    assert "<script>alert(1)</script>" not in app.users


def test_null_byte_in_username():
    """Null byte in username should be handled safely."""
    app = fresh_app()
    inputs = iter(["admin\x00", "user"])
    try:
        with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
             patch("getpass.getpass", return_value="Password123"):
            app.do_register([])
    except Exception as e:
        pytest.fail(f"App crashed on null byte: {e}")


#    Logout                                                                 

def test_logout_clears_session():
    """Logout must clear current session."""
    app = fresh_app()
    register_user(app)
    login_user(app)
    assert app.current == "testuser"
    app.do_logout([])
    assert app.current is None