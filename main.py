import sqlite3
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, EmailStr, Field
from database import init_db, get_connection
from security import hash_password

app = FastAPI()
init_db()


class RegisterRequeat(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/register", status_code=201)
def register(data: RegisterRequeat):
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


