import os
import secrets
from flask import Flask, request, jsonify, abort, Response

from .utils import (
    safe_rel_key,
    safe_join,
    now_epoch,
    make_signature,
    verify_signature,
)

app = Flask(__name__)

# -----------------------------
# Config (ENV)
# -----------------------------
# Public base URL used in generated presigned links
BASE_URL = os.getenv("BASE_URL", "http://iams.bihar.gov.in/filestorage/").rstrip("/")

# Root folder where files exist (mounted volume in Docker)
FILE_ROOT = os.getenv("FILE_ROOT", os.path.expanduser("~/pdf-upload/iams-docs"))

# Secret for HMAC signing (MUST be same across all replicas)
HMAC_SECRET = os.getenv("HMAC_SECRET", "change-me").encode("utf-8")

# Default TTL in seconds for presigned URLs
DEFAULT_TTL_SECONDS = int(os.getenv("DEFAULT_TTL_SECONDS", "300"))

# Optional performance mode for Apache: return X-Sendfile header
USE_X_SENDFILE = os.getenv("USE_X_SENDFILE", "false").lower() == "true"

# Optional one-time URL mode:
# If enabled, we generate a nonce + store it in-memory for TTL. After first use, it becomes invalid.
# NOTE: In-memory cache works only per-process. For multi-container you should use Redis.
ENABLE_ONE_TIME = os.getenv("ENABLE_ONE_TIME", "false").lower() == "true"

# Optional binding: if you want link usable only for a specific user/org
# If set, client must pass header with same value as 'bind' query param
BIND_HEADER = os.getenv("BIND_HEADER", "X-USER")  # or X-ORG

# In-memory nonce store: {nonce: exp}
_NONCE_STORE = {}


# -----------------------------
# Helpers
# -----------------------------
def json_error(msg: str, code: int):
    return jsonify({"error": msg}), code


def cleanup_nonces(now: int):
    # cleanup expired nonces
    if not _NONCE_STORE:
        return
    expired = [k for k, exp in _NONCE_STORE.items() if exp < now]
    for k in expired:
        _NONCE_STORE.pop(k, None)


# -----------------------------
# Routes
# -----------------------------
@app.get("/health")
def health():
    return {"status": "ok", "file_root": FILE_ROOT}


@app.post("/api/presign")
def presign():
    """
    Input JSON:
      {
        "fileKey": "reports/jan/report1.pdf",
        "ttlSeconds": 120,
        "bindTo": "MSQ77513342"   (optional)
      }
    Output:
      { url, expiresAt, fileKey }
    """
    data = request.get_json(force=True, silent=True) or {}

    file_key = (data.get("fileKey") or "").strip()
    ttl = int(data.get("ttlSeconds") or DEFAULT_TTL_SECONDS)
    bind = str(data.get("bindTo") or "").strip()

    if not file_key:
        return json_error("fileKey is required", 400)
    if ttl <= 0 or ttl > 86400:
        return json_error("ttlSeconds must be 1..86400", 400)

    try:
        key = safe_rel_key(file_key)
        full_path = safe_join(FILE_ROOT, key)
    except ValueError as e:
        return json_error(str(e), 400)

    if not os.path.isfile(full_path):
        return json_error("file not found", 404)

    exp = now_epoch() + ttl

    nonce = ""
    if ENABLE_ONE_TIME:
        nonce = secrets.token_urlsafe(16)
        cleanup_nonces(now_epoch())
        _NONCE_STORE[nonce] = exp

    sig = make_signature(HMAC_SECRET, key, exp, bind=bind, nonce=nonce)

    url = f"{BASE_URL}/etl-download/{key}?exp={exp}&sig={sig}"
    if bind:
        url += f"&bind={bind}"
    if nonce:
        url += f"&nonce={nonce}"

    return jsonify({"fileKey": key, "expiresAt": exp, "url": url})


@app.get("/etl-download/<path:file_key>")
def download(file_key):
    """
    Query params:
      exp: int
      sig: str
      bind: str (optional)
      nonce: str (optional, when one-time enabled)
    """
    exp = request.args.get("exp", type=int)
    sig = request.args.get("sig", type=str)
    bind = request.args.get("bind", default="", type=str)
    nonce = request.args.get("nonce", default="", type=str)

    if not exp or not sig:
        abort(403)

    # If bind is used, enforce header match
    if bind:
        if request.headers.get(BIND_HEADER, "") != bind:
            abort(403)

    # One-time nonce check (in-memory)
    if ENABLE_ONE_TIME:
        cleanup_nonces(now_epoch())
        if not nonce or nonce not in _NONCE_STORE:
            abort(403)
        # nonce exists but must not be expired
        if _NONCE_STORE[nonce] < now_epoch():
            _NONCE_STORE.pop(nonce, None)
            abort(403)

    # Verify signature + expiry
    try:
        key = safe_rel_key(file_key)
    except ValueError:
        abort(400)

    if not verify_signature(HMAC_SECRET, key, exp, sig, bind=bind, nonce=nonce):
        abort(403)

    # Convert to full file path
    try:
        full_path = safe_join(FILE_ROOT, key)
    except ValueError:
        abort(400)

    if not os.path.isfile(full_path):
        abort(404)

    # One-time nonce invalidate on first successful use
    if ENABLE_ONE_TIME and nonce:
        _NONCE_STORE.pop(nonce, None)

    # Fast path for Apache X-Sendfile
    if USE_X_SENDFILE:
        resp = Response()
        resp.headers["X-Sendfile"] = full_path
        resp.headers["Content-Disposition"] = f'attachment; filename="{os.path.basename(full_path)}"'
        return resp

    # Portable streaming (works without Apache modules)
    def generate():
        with open(full_path, "rb") as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                yield chunk

    resp = Response(generate(), mimetype="application/octet-stream")
    resp.headers["Content-Disposition"] = f'attachment; filename="{os.path.basename(full_path)}"'
    return resp
