import hashlib
import secrets

def hash_password(password):
    salt = secrets.token_hex(16)
    pwd_hash = hashlib.sha256((password + salt).encode()).hexdigest()
    return f"{salt}:{pwd_hash}"

def verify_password(stored_hash, password):
    # FIX: Add robust error handling for malformed hash
    if not stored_hash or ":" not in stored_hash:
        return False
    try:
        salt, stored = stored_hash.split(":", 1)  # Limit split to prevent multiple colons issue
        return hashlib.sha256((password + salt).encode()).hexdigest() == stored
    except (ValueError, AttributeError):
        return False
