import os
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from functools import wraps
from threading import Lock
from urllib.parse import quote_plus

import jwt
from dotenv import load_dotenv
from flask import Flask, g, jsonify, request, send_from_directory
from flask_cors import CORS
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token as google_id_token
from pymongo import MongoClient
from pymongo.errors import PyMongoError
from pymongo.server_api import ServerApi

FRONTEND_DIST = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "frontend", "dist", "secure-vault", "browser")
)

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024

ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", "http://localhost:4200,http://127.0.0.1:4200").split(",")
    if origin.strip()
]
CORS(app, resources={r"/api/*": {"origins": ALLOWED_ORIGINS}})

mongo_uri = os.getenv("MONGO_URI", "mongodb://localhost:27017")
db_password = os.getenv("DB_PASSWORD", "")
if "<db_password>" in mongo_uri and db_password:
    mongo_uri = mongo_uri.replace("<db_password>", quote_plus(db_password))

client_kwargs = {"serverSelectionTimeoutMS": 5000}
if mongo_uri.startswith("mongodb+srv://"):
    client_kwargs["server_api"] = ServerApi("1")

client = MongoClient(mongo_uri, **client_kwargs)
db = client[os.getenv("MONGO_DB", "secure_vault")]
users = db.users
vaults = db.vaults
_indexes_ready = False

JWT_SECRET = os.getenv("JWT_SECRET", "development-only-change-me")
JWT_ALGORITHM = "HS256"
GOOGLE_ISSUERS = frozenset({"accounts.google.com", "https://accounts.google.com"})
REQUIRED_ENVELOPE_KEYS = frozenset(
    {"version", "kdf", "iterations", "salt", "wrapIv", "wrappedKey", "dataIv", "ciphertext"}
)
MIN_KDF_ITERATIONS = 600_000
MAX_KDF_ITERATIONS = 2_000_000

# Lightweight in-memory rate limiter for auth endpoints (use Redis in multi-worker production).
_rate_buckets: dict[str, deque[float]] = defaultdict(deque)
_rate_lock = Lock()
RATE_LIMIT_MAX = 15
RATE_LIMIT_WINDOW_SEC = 60


def get_google_client_id() -> str:
    return os.getenv("GOOGLE_CLIENT_ID", "").strip()


def is_rate_limited(key: str) -> int:
    """Return Retry-After seconds if rate limited, else 0."""
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SEC
    with _rate_lock:
        bucket = _rate_buckets[key]
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= RATE_LIMIT_MAX:
            return max(1, int(RATE_LIMIT_WINDOW_SEC - (now - bucket[0])))
        bucket.append(now)
    return 0


def ensure_indexes():
    """Create unique indexes once MongoDB is reachable."""
    global _indexes_ready
    if _indexes_ready:
        return
    users.create_index("email", unique=True)
    users.create_index("google_sub", unique=True, sparse=True)
    vaults.create_index("user_id", unique=True)
    _indexes_ready = True


try:
    if "<db_password>" not in mongo_uri:
        ensure_indexes()
except PyMongoError:
    pass


def token_for(user_id, mode="none"):
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": str(user_id),
            "mode": mode,
            "iat": now,
            "exp": now + timedelta(hours=12),
        },
        JWT_SECRET,
        algorithm=JWT_ALGORITHM,
    )


def auth_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return jsonify(error="Authentication required"), 401
        token = header[7:].strip()
        if not token:
            return jsonify(error="Authentication required"), 401
        try:
            payload = jwt.decode(
                token,
                JWT_SECRET,
                algorithms=[JWT_ALGORITHM],
                options={"require": ["sub", "exp"]},
            )
            sub = payload.get("sub")
            if not isinstance(sub, str) or not sub:
                raise jwt.InvalidSubjectError("Invalid subject")
            g.user_id = sub
            g.mode = payload.get("mode", "none")
        except jwt.PyJWTError:
            return jsonify(error="Invalid or expired session"), 401
        return fn(*args, **kwargs)

    return wrapper


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), geolocation=(), microphone=()"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin-allow-popups"
    if request.is_secure or request.headers.get("X-Forwarded-Proto", "") == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"
    return response


@app.get("/api/health")
def health():
    try:
        client.admin.command("ping")
        return jsonify(status="ok", database="connected")
    except Exception:
        return jsonify(status="error", database="unavailable"), 503


@app.get("/api/auth/config")
def auth_config():
    return jsonify(googleClientId=get_google_client_id())


@app.post("/api/auth/google")
def google_login():
    client_ip = request.remote_addr or "unknown"
    retry_after = is_rate_limited(f"google:{client_ip}")
    if retry_after:
        resp = jsonify(error="Too many sign-in attempts. Please wait a moment and try again.")
        resp.headers["Retry-After"] = str(retry_after)
        return resp, 429

    client_id = get_google_client_id()
    if not client_id:
        return jsonify(error="Google Sign-In is not configured. Set GOOGLE_CLIENT_ID in backend/.env."), 503

    data = request.get_json(silent=True) or {}
    credential = str(data.get("credential", "")).strip()
    if not credential:
        return jsonify(error="Missing Google credential token."), 400

    try:
        info = google_id_token.verify_oauth2_token(
            credential,
            google_requests.Request(),
            client_id,
        )
    except ValueError:
        return jsonify(error="Invalid or expired Google sign-in token."), 401

    if info.get("iss") not in GOOGLE_ISSUERS:
        return jsonify(error="Invalid Google token issuer."), 401
    if info.get("email_verified") is not True:
        return jsonify(error="Only verified Google accounts are allowed."), 403

    google_sub = str(info.get("sub", "")).strip()
    email = str(info.get("email", "")).strip().lower()
    name = str(info.get("name", "")).strip()
    picture = str(info.get("picture", "")).strip()
    if not google_sub or not email:
        return jsonify(error="Google account did not return a valid identity."), 401

    ensure_indexes()
    now = datetime.now(timezone.utc)
    user = users.find_one({"google_sub": google_sub}) or users.find_one({"email": email})
    if user:
        users.update_one(
            {"_id": user["_id"]},
            {
                "$set": {
                    "google_sub": google_sub,
                    "email": email,
                    "name": name,
                    "picture": picture,
                    "auth_provider": "google",
                    "last_login_at": now,
                }
            },
        )
        user_id = user["_id"]
    else:
        result = users.insert_one(
            {
                "google_sub": google_sub,
                "email": email,
                "name": name,
                "picture": picture,
                "auth_provider": "google",
                "created_at": now,
                "last_login_at": now,
            }
        )
        user_id = result.inserted_id

    return jsonify(
        token=token_for(user_id),
        email=email,
        name=name,
        picture=picture,
    )


@app.post("/api/session")
@auth_required
def create_session():
    data = request.get_json(silent=True) or {}
    mode = data.get("mode")
    if mode not in ("write", "read"):
        return jsonify(error="Invalid session mode"), 400
    return jsonify(token=token_for(g.user_id, mode=mode), mode=mode)


@app.get("/api/vault")
@auth_required
def get_vault():
    doc = vaults.find_one({"user_id": g.user_id}, {"_id": 0, "payload": 1, "updated_at": 1})
    if not doc:
        return jsonify(payload=None, updated_at=None)
    updated_at = doc.get("updated_at")
    if isinstance(updated_at, datetime):
        updated_at = updated_at.isoformat()
    return jsonify(payload=doc["payload"], updated_at=updated_at)


def validate_envelope(payload):
    """Validate that payload contains only the expected encrypted envelope fields."""
    if not isinstance(payload, dict) or frozenset(payload.keys()) != REQUIRED_ENVELOPE_KEYS:
        return "Invalid encrypted vault envelope"
    if payload.get("version") != 1 or payload.get("kdf") != "PBKDF2-SHA256":
        return "Unsupported encryption format"
    iterations = payload.get("iterations")
    if (
        not isinstance(iterations, int)
        or isinstance(iterations, bool)
        or not (MIN_KDF_ITERATIONS <= iterations <= MAX_KDF_ITERATIONS)
    ):
        return "Unsupported KDF iteration count"
    if not all(
        isinstance(payload.get(k), str) and 0 < len(payload[k]) < 20_000_000
        for k in ("salt", "wrapIv", "wrappedKey", "dataIv", "ciphertext")
    ):
        return "Invalid encrypted payload"
    return None


@app.post("/api/vault/init")
@auth_required
def init_vault():
    """Create the initial encrypted vault once right after Google sign-in."""
    ensure_indexes()
    if vaults.find_one({"user_id": g.user_id}, {"_id": 1}):
        return jsonify(error="Vault already initialized"), 409
    data = request.get_json(silent=True) or {}
    payload = data.get("payload")
    err = validate_envelope(payload)
    if err:
        return jsonify(error=err), 400
    now = datetime.now(timezone.utc)
    vaults.insert_one({"user_id": g.user_id, "payload": payload, "updated_at": now})
    return jsonify(created=True, updated_at=now.isoformat()), 201


@app.put("/api/vault")
@auth_required
def put_vault():
    ensure_indexes()
    if g.mode != "write":
        return jsonify(error="This session is read-only"), 403
    data = request.get_json(silent=True) or {}
    payload = data.get("payload")

    err = validate_envelope(payload)
    if err:
        return jsonify(error=err), 400

    now = datetime.now(timezone.utc)
    vaults.update_one(
        {"user_id": g.user_id},
        {"$set": {"payload": payload, "updated_at": now}},
        upsert=True,
    )
    return jsonify(saved=True, updated_at=now.isoformat())


@app.get("/", defaults={"path": ""})
@app.get("/<path:path>")
def serve_frontend(path: str):
    if path.startswith("api/"):
        return jsonify(error="Not found"), 404
    if os.path.isdir(FRONTEND_DIST):
        candidate = os.path.join(FRONTEND_DIST, path)
        if path and os.path.isfile(candidate):
            return send_from_directory(FRONTEND_DIST, path)
        index_path = os.path.join(FRONTEND_DIST, "index.html")
        if os.path.isfile(index_path):
            return send_from_directory(FRONTEND_DIST, "index.html")
    return jsonify(status="ok", message="Backend running. Build frontend to serve UI here.")


@app.errorhandler(PyMongoError)
def handle_mongo_error(_):
    return jsonify(error="Database unavailable. Check MongoDB connection and credentials."), 503


@app.errorhandler(413)
def too_large(_):
    return jsonify(error="Request too large"), 413


if __name__ == "__main__":
    app.run(
        host="0.0.0.0" if os.getenv("RENDER") else "127.0.0.1",
        port=int(os.getenv("PORT", "5001")),
        debug=os.getenv("FLASK_DEBUG", "false").lower() == "true",
    )
