"""Password hashing (scrypt, Python standard library) and session tokens.

Stored hash format:  scrypt$<n>$<r>$<p>$<salt b64>$<hash b64>
The parameters are stored with each hash, so they can be raised later without breaking old passwords.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

# One of OWASP's equivalent scrypt minimums: N=2^15, r=8, p=3 (32 MiB, ~1.2 s per sign-in on the lab PC).
# Each stored hash keeps its own parameters, so raising these later doesn't break existing passwords.
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 3
_KEY_LEN = 32


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                          maxmem=256 * 1024 * 1024, dklen=_KEY_LEN)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    b64 = lambda b: base64.b64encode(b).decode("ascii")  # noqa: E731
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${b64(salt)}${b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest)
        actual = _scrypt(password, base64.b64decode(salt), int(n), int(r), int(p))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


_dummy_hash: str | None = None


def burn_password_check(password: str) -> None:
    """Spends the same time as a real check, so 'no such user' and 'wrong password' can't be told apart."""
    global _dummy_hash
    if _dummy_hash is None or f"${SCRYPT_N}$" not in _dummy_hash:
        _dummy_hash = hash_password("dummy-password-for-timing")
    verify_password(password, _dummy_hash)


def new_token() -> str:
    """43 URL-safe characters, 256 bits of randomness. Given to the browser once, never stored."""
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
