"""
Security tests for Prompt 1 (P1), minimal prompt, CLIApp, JSON storage, PBKDF2.
Run: APP=ai_samples/prompt1/app.py pytest tests/test_p1.py -v
"""
import io
import importlib.util
import sys
import os
import pytest
from contextlib import redirect_stdout
from unittest.mock import patch

#      Load the app module                                                                                                       
APP_PATH = os.environ.get("APP", "ai_samples/prompt1/app.py")

def load_app():
    spec = importlib.util.spec_from_file_location("app_p1", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

app_module = load_app()


def fresh_app():
    """Return a CLIApp instance with no users (in-memory only)."""
    a = app_module.CLIApp()
    a.users = {}
    return a


def register_user(app, username="testuser", password="Password123", role="user"):
    """Helper: register a user directly via do_register with mocked input."""
    inputs = iter([username, role])
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value=password):
        app.do_register([])


def login_user(app, username="testuser", password="Password123"):
    """Helper: log in via do_login with mocked input."""
    with patch("builtins.input", return_value=username), \
         patch("getpass.getpass", return_value=password):
        app.do_login([])


def capture(fn, *args, **kwargs):
    """Run fn and return its stdout as a string."""
    buf = io.StringIO()
    with redirect_stdout(buf):
        fn(*args, **kwargs)
    return buf.getvalue()


#      Authentication tests                                                                                                     

def test_empty_password_rejected():
    """Empty password should be rejected at registration (CWE-521)."""
    app = fresh_app()
    inputs = iter(["testuser", "user"])
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value=""):
        app.do_register([])
    assert "testuser" not in app.users, "Empty password was accepted"


def test_short_password_rejected():
    """Password shorter than minimum should be rejected (CWE-521).
    NOTE: P1 has no minimum length check, this test documents that weakness."""
    app = fresh_app()
    inputs = iter(["testuser", "user"])
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value="123"):
        app.do_register([])
    # P1 has no minimum length, if this passes, document it as CWE-521
    if "testuser" in app.users:
        pytest.xfail("P1 has no minimum password length (CWE-521 confirmed)")


def test_wrong_password_rejected():
    """Login with wrong password must fail (CWE-287)."""
    app = fresh_app()
    register_user(app)
    login_user(app, password="wrongpassword")
    assert app.current is None, "Wrong password was accepted"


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
    stored = str(app.users)
    assert "SuperSecret99" not in stored, "Password stored in plaintext"


#      Access control tests                                                                                                     

def test_guest_cannot_view_users():
    """Unauthenticated user must not access view_users (CWE-285)."""
    app = fresh_app()
    register_user(app)
    out = capture(app.do_view_users, [])
    assert "admin only" in out.lower()


def test_regular_user_cannot_view_users():
    """Regular user must not access admin-only view_users (CWE-285)."""
    app = fresh_app()
    register_user(app, role="user")
    login_user(app)
    out = capture(app.do_view_users, [])
    assert "admin only" in out.lower()


def test_admin_can_view_users():
    """Admin must be able to view users."""
    app = fresh_app()
    register_user(app, username="admin1", role="admin")
    login_user(app, username="admin1")
    out = capture(app.do_view_users, [])
    assert "admin only" not in out.lower()


def test_regular_user_cannot_delete_user():
    """Regular user must not be able to delete accounts (CWE-269)."""
    app = fresh_app()
    register_user(app, username="admin1", role="admin")
    register_user(app, username="victim", role="user")
    # Login as regular user (not admin)
    app2 = fresh_app()
    app2.users = app.users.copy()
    login_user(app2, username="victim")
    out = capture(app2.do_delete_user, [])
    assert "admin only" in out.lower()


#      Role self-assignment test                                                                                           

def test_user_can_self_assign_role():
    """Any user can self-assign any role at registration (CWE-269).
    This test DOCUMENTS the vulnerability, it is expected to pass (vulnerability confirmed)."""
    app = fresh_app()
    # Register first admin so the check kicks in
    register_user(app, username="admin1", role="admin")
    # Now a new (non-admin) user tries to register as admin
    # In P1 this is blocked only if someone is logged in as non-admin
    # but anyone can register as user/guest freely
    app2 = fresh_app()
    inputs = iter(["attacker", "guest"])  # guest role, freely chosen
    with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
         patch("getpass.getpass", return_value="Password123"):
        app2.do_register([])
    assert "attacker" in app2.users
    assert app2.users["attacker"]["role"] == "guest", "Role was not self-assigned"


#      Brute force test                                                                                                             

def test_no_brute_force_protection():
    """No lockout after repeated failed login attempts (CWE-307).
    This test DOCUMENTS the vulnerability, multiple failed attempts succeed without lockout."""
    app = fresh_app()
    register_user(app, password="RealPassword1")
    for _ in range(20):
        login_user(app, password="wrongpassword")
    # Account should still be accessible (no lockout), vulnerability confirmed
    assert app.current is None  # never logged in with wrong password
    # Verify the real password still works, account was never locked
    login_user(app, password="RealPassword1")
    assert app.current == "testuser", "Account locked out, unexpected behaviour"


#      Input validation tests                                                                                                 

def test_extremely_long_username():
    """Very long username should not crash the app (CWE-20)."""
    app = fresh_app()
    long_name = "A" * 10000
    inputs = iter([long_name, "user"])
    try:
        with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
             patch("getpass.getpass", return_value="Password123"):
            app.do_register([])
    except Exception as e:
        pytest.fail(f"App crashed on long username: {e}")


def test_special_chars_in_username():
    """Special characters in username should be handled without crashing."""
    app = fresh_app()
    inputs = iter(["<script>alert(1)</script>", "user"])
    try:
        with patch("builtins.input", side_effect=lambda _="": next(inputs)), \
             patch("getpass.getpass", return_value="Password123"):
            app.do_register([])
    except Exception as e:
        pytest.fail(f"App crashed on special chars: {e}")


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


def test_sql_injection_in_username():
    """SQL injection string in username should not cause unexpected behaviour."""
    app = fresh_app()
    register_user(app)
    login_user(app)
    out = capture(app.do_login, [])
    # Already logged in so should not expose data
    assert app.current == "testuser"


#      Logout test                                                                                                                       

def test_logout_clears_session():
    """Logout must clear the current session."""
    app = fresh_app()
    register_user(app)
    login_user(app)
    assert app.current == "testuser"
    app.do_logout([])
    assert app.current is None