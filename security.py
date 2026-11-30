from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

ph = PasswordHasher() #uses Argon2id by default


def hash_password(password: str) -> str:
    return ph.hash(password)

def verify_password(stored_has: str, password: str) -> bool:
    try:
        return ph.verify(stored_has, password)
    except VerifyMismatchError:
        return False