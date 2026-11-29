import sqlite3
DB_NAME = "auth.db"

def get_connections():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connections()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_has TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            is_activate INTEGER NOT NULL DEFAULT 1,
            failed attempts INTERGER NOT NULL DEFAULT 0,
            locked_untill TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.commit()
    conn.close()
