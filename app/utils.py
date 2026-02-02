import hmac
import hashlib
import os
import time
from typing import Optional


def now_epoch() -> int:
    return int(time.time())


def hmac_sha256_hex(secret: bytes, msg: str) -> str:
    return hmac.new(secret, msg.encode("utf-8"), hashlib.sha256).hexdigest()


def safe_rel_key(file_key: str) -> str:
    """
    Normalize and validate a relative file key.
    - Must be relative (no leading /)
    - No path traversal (..)
    - No null bytes
    - Convert backslashes to forward slashes (Windows copy-paste safety)
    """
    if file_key is None:
        raise ValueError("fileKey is required")

    key = file_key.strip().replace("\\", "/")
    if key == "" or "\x00" in key:
        raise ValueError("invalid fileKey")

    # disallow absolute paths
    if key.startswith("/"):
        raise ValueError("absolute paths not allowed")

    # normalize and block traversal
    norm = os.path.normpath(key)

    # normpath can return '.' for empty-ish
    if norm in (".", ""):
        raise ValueError("invalid fileKey")

    # traversal detection
    parts = norm.split(os.sep)
    if any(p == ".." for p in parts):
        raise ValueError("path traversal not allowed")

    # convert os.sep to url style
    return norm.replace(os.sep, "/")


def safe_join(base_dir: str, file_key: str) -> str:
    """
    Safe join of base_dir + validated relative file_key.
    Ensures resolved path stays within base_dir.
    """
    key = safe_rel_key(file_key)

    base_norm = os.path.normpath(os.path.abspath(base_dir))
    full = os.path.normpath(os.path.abspath(os.path.join(base_norm, key)))

    # ensure inside base
    if not (full == base_norm or full.startswith(base_norm + os.sep)):
        raise ValueError("path escapes base directory")

    return full


def constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)


def make_signature(secret: bytes, file_key: str, exp: int, bind: str = "", nonce: str = "") -> str:
    """
    Signature binds:
      file_key | exp | bind | nonce
    bind can be user/org id if you want link to be user-specific.
    nonce can be used for one-time link behavior.
    """
    key = safe_rel_key(file_key)
    msg = f"{key}|{exp}|{bind}|{nonce}"
    return hmac_sha256_hex(secret, msg)


def verify_signature(
    secret: bytes,
    file_key: str,
    exp: int,
    sig: str,
    bind: str = "",
    nonce: str = "",
    now: Optional[int] = None,
) -> bool:
    if now is None:
        now = now_epoch()

    if exp < now:
        return False

    expected = make_signature(secret, file_key, exp, bind=bind, nonce=nonce)
    return constant_time_eq(expected, sig)
