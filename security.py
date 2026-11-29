from argon2 import PasswordHasher

ph = PasswordHasher() #uses Argon2id by default


def hash_password(password: str) -> str:
    return ph.hash(password)