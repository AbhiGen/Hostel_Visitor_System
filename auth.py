import hashlib
import secrets

def hash_password(password):
    salt = secrets.token_hex(16)
    pwd_hash = hashlib.sha256((password + salt).encode()).hexdigest()
    return f"{salt}:{pwd_hash}"

def verify_password(stored_hash, password):
    if ":" not in stored_hash:
        return False
    salt, stored = stored_hash.split(":")
    return hashlib.sha256((password + salt).encode()).hexdigest() == stored