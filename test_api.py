import os
import uuid
from datetime import datetime, timedelta, timezone

# Use a separate database so real data is never touched.
os.environ["AUTH_DB"] = "test_auth.db"
try:
    os.remove("test_auth.db")
except OSError:
    pass

from fastapi.testclient import TestClient  # noqa: E402

from database import get_connection  # noqa: E402
from main import app  # noqa: E402
from tokens import hash_token  # noqa: E402

client = TestClient(app)

PASSWORD = "StrongPass#2026ab"
WRONG = "WrongPass#2026xx"


def new_email():
    return f"user_{uuid.uuid4().hex[:10]}@example.com"


def register(email=None, password=PASSWORD):
    email = email or new_email()
    r = client.post("/register", json={"email": email, "password": password})
    assert r.status_code == 201
    return email


def login(email, password=PASSWORD):
    return client.post("/login", json={"email": email, "password": password})


def auth_header(token):
    return {"Authorization": f"Bearer {token}"}


def db_execute(sql, params=()):
    conn = get_connection()
    try:
        conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()


def db_fetch(sql, params=()):
    conn = get_connection()
    try:
        return conn.execute(sql, params).fetchone()
    finally:
        conn.close()


def make_admin():
    email = register()
    db_execute("UPDATE users SET role = 'admin' WHERE email = ?", (email,))
    token = login(email).json()["access_token"]
    return email, token


def add_reset_token(email, minutes):
    user = db_fetch("SELECT id FROM users WHERE email = ?", (email,))
    raw = "test-reset-token-" + uuid.uuid4().hex
    expires = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()
    db_execute(
        "INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)",
        (user["id"], hash_token(raw), expires),
    )
    return raw


# ---------- basics ----------

def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_register_rejects_duplicate_email_and_weak_password():
    email = register()
    r = client.post("/register", json={"email": email, "password": PASSWORD})
    assert r.status_code == 400
    r = client.post("/register", json={"email": new_email(), "password": "short"})
    assert r.status_code == 422


def test_password_is_stored_as_argon2id_hash():
    email = register()
    row = db_fetch("SELECT password_hash FROM users WHERE email = ?", (email,))
    assert row["password_hash"].startswith("$argon2id$")
    assert PASSWORD not in row["password_hash"]


def test_role_cannot_be_chosen_at_registration():
    email = new_email()
    r = client.post(
        "/register",
        json={"email": email, "password": PASSWORD, "role": "admin"},
    )
    assert r.status_code == 201
    token = login(email).json()["access_token"]
    assert client.get("/me", headers=auth_header(token)).json()["role"] == "user"


# ---------- login and lockout ----------

def test_login_success_and_generic_errors():
    email = register()
    r = login(email)
    assert r.status_code == 200
    assert "access_token" in r.json()
    assert "refresh_token" in r.json()
    wrong = login(email, WRONG)
    unknown = login(new_email(), WRONG)
    assert wrong.status_code == 401
    assert unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_lockout_after_five_wrong_passwords():
    email = register()
    for _ in range(5):
        assert login(email, WRONG).status_code == 401
    # even the correct password is refused while locked
    assert login(email).status_code == 429


# ---------- access tokens ----------

def test_protected_endpoint_needs_valid_token():
    assert client.get("/me").status_code == 401
    assert client.get("/me", headers=auth_header("not-a-real-token")).status_code == 401
    email = register()
    token = login(email).json()["access_token"]
    r = client.get("/me", headers=auth_header(token))
    assert r.status_code == 200
    assert r.json()["email"] == email


def test_disabled_user_is_blocked():
    email = register()
    token = login(email).json()["access_token"]
    db_execute("UPDATE users SET is_active = 0 WHERE email = ?", (email,))
    assert client.get("/me", headers=auth_header(token)).status_code == 403
    assert login(email).status_code == 403


# ---------- refresh tokens ----------

def test_refresh_rotation_and_reuse_detection():
    email = register()
    first = login(email).json()["refresh_token"]
    r = client.post("/refresh", json={"refresh_token": first})
    assert r.status_code == 200
    second = r.json()["refresh_token"]
    assert second != first
    # reusing the old token is refused...
    assert client.post("/refresh", json={"refresh_token": first}).status_code == 401
    # ...and the whole session is revoked, including the newest token
    assert client.post("/refresh", json={"refresh_token": second}).status_code == 401


def test_expired_refresh_token_is_rejected():
    email = register()
    token = login(email).json()["refresh_token"]
    db_execute(
        "UPDATE refresh_tokens SET expires_at = ? WHERE token_hash = ?",
        ("2000-01-01T00:00:00+00:00", hash_token(token)),
    )
    assert client.post("/refresh", json={"refresh_token": token}).status_code == 401


def test_logout_revokes_refresh_token():
    email = register()
    token = login(email).json()["refresh_token"]
    assert client.post("/logout", json={"refresh_token": token}).status_code == 200
    assert client.post("/refresh", json={"refresh_token": token}).status_code == 401


# ---------- password reset ----------

def test_forgot_password_does_not_reveal_accounts():
    email = register()
    known = client.post("/forgot-password", json={"email": email})
    unknown = client.post("/forgot-password", json={"email": new_email()})
    assert known.status_code == 200
    assert unknown.status_code == 200
    assert known.json() == unknown.json()


def test_password_reset_flow():
    email = register()
    old_refresh = login(email).json()["refresh_token"]
    raw = add_reset_token(email, minutes=15)
    new_password = "BrandNewPass#2026"
    r = client.post("/reset-password", json={"token": raw, "new_password": new_password})
    assert r.status_code == 200
    # a reset token works only once
    again = client.post("/reset-password", json={"token": raw, "new_password": new_password})
    assert again.status_code == 400
    assert login(email).status_code == 401  # old password no longer works
    assert login(email, new_password).status_code == 200
    # old sessions were revoked
    assert client.post("/refresh", json={"refresh_token": old_refresh}).status_code == 401


def test_expired_reset_token_is_rejected():
    email = register()
    raw = add_reset_token(email, minutes=-5)
    r = client.post("/reset-password", json={"token": raw, "new_password": "BrandNewPass#2026"})
    assert r.status_code == 400


# ---------- roles ----------

def test_normal_user_cannot_use_admin_endpoints():
    email = register()
    token = login(email).json()["access_token"]
    assert client.get("/admin/users", headers=auth_header(token)).status_code == 403
    assert client.get("/admin/users").status_code == 401


def test_admin_can_list_disable_and_enable_users():
    _, admin_token = make_admin()
    victim = register()
    r = client.get("/admin/users", headers=auth_header(admin_token))
    assert r.status_code == 200
    victim_id = next(u["id"] for u in r.json() if u["email"] == victim)
    disable = client.post(f"/admin/users/{victim_id}/disable", headers=auth_header(admin_token))
    assert disable.status_code == 200
    assert login(victim).status_code == 403
    enable = client.post(f"/admin/users/{victim_id}/enable", headers=auth_header(admin_token))
    assert enable.status_code == 200
    assert login(victim).status_code == 200


def test_admin_cannot_disable_own_account():
    email, token = make_admin()
    me = db_fetch("SELECT id FROM users WHERE email = ?", (email,))
    r = client.post(f"/admin/users/{me['id']}/disable", headers=auth_header(token))
    assert r.status_code == 400
