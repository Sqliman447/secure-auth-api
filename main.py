import sqlite3
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, EmailStr, Field

from database import init_db, get_connection
from security import hash_password, verify_password
from tokens import create_access_token, decode_access_token

app = FastAPI()
init_db()

bearer = HTTPBearer(auto_error=False)

MAX_ATTEMPTS = 5
LOCK_MINUTES = 1  # we'll change this to 15 before publishing


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)


def get_current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer)):
    unauthorized = HTTPException(status_code=401, detail="Not authenticated")
    if creds is None:
        raise unauthorized
    try:
        user_id = decode_access_token(creds.credentials)
    except jwt.PyJWTError:
        raise unauthorized
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT * FROM users WHERE id = ?", (user_id,)
        ).fetchone()
    finally:
        conn.close()
    if user is None:
        raise unauthorized
    if not user["is_active"]:
        raise HTTPException(status_code=403, detail="Account disabled")
    return user


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/register", status_code=201)
def register(data: RegisterRequest):
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO users (email, password_hash) VALUES (?, ?)",
            (data.email.lower(), hash_password(data.password)),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Registration failed")
    finally:
        conn.close()
    return {"message": "User registered"}


@app.post("/login")
def login(data: LoginRequest):
    invalid = HTTPException(status_code=401, detail="Invalid email or password")
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT * FROM users WHERE email = ?", (data.email.lower(),)
        ).fetchone()

        if user is None:
            hash_password(data.password)  # same work as a real check
            raise invalid

        now = datetime.now(timezone.utc)

        if user["locked_until"]:
            if now < datetime.fromisoformat(user["locked_until"]):
                raise HTTPException(
                    status_code=429,
                    detail="Account temporarily locked. Try again later.",
                )

        if not verify_password(user["password_hash"], data.password):
            attempts = user["failed_attempts"] + 1
            if attempts >= MAX_ATTEMPTS:
                locked = (now + timedelta(minutes=LOCK_MINUTES)).isoformat()
                conn.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?",
                    (locked, user["id"]),
                )
            else:
                conn.execute(
                    "UPDATE users SET failed_attempts = ? WHERE id = ?",
                    (attempts, user["id"]),
                )
            conn.commit()
            raise invalid

        if not user["is_active"]:
            raise HTTPException(status_code=403, detail="Account disabled")

        conn.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
            (user["id"],),
        )
        conn.commit()
        return {
            "access_token": create_access_token(user["id"]),
            "token_type": "bearer",
        }
    finally:
        conn.close()


@app.get("/me")
def me(user=Depends(get_current_user)):
    return {"email": user["email"], "role": user["role"]}
