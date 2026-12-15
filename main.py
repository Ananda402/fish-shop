import os
import re
import time
import random
import hashlib
import secrets
import sqlite3
import smtplib
import urllib.parse
from email.message import EmailMessage
from datetime import datetime
from typing import Optional, List
from collections import defaultdict
from fastapi import FastAPI, HTTPException, Request, Depends
from fastapi.middleware.cors import CORSMiddlewareimport os
import re
import time
import random
import hashlib
import secrets
import sqlite3
import smtplib
import urllib.parse
from email.message import EmailMessage
from datetime import datetime
from typing import Optional, List
from collections import defaultdict
from fastapi import FastAPI, HTTPException, Request, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

app = FastAPI(title="Ananda Fish Shop API")

ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "*").split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS if ALLOWED_ORIGINS else ["*"],
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.path.join(BASE_DIR, "fish_shop.db")
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
USE_POSTGRES = bool(DATABASE_URL)

OWNER_SECURITY_EMAIL = "anandajana8487@gmail.com"
OTP_EXPIRY_SECONDS = 300  # 5 minutes

# Brute-force & OTP Lockout Rules
MAX_PASSWORD_ATTEMPTS = 3
PASSWORD_LOCK_SECONDS = 120  # 2 minutes
MAX_OTP_ATTEMPTS = 2
OTP_LOCK_SECONDS = 180  # 3 minutes

# Owner Session Tokens
ACTIVE_TOKENS = {}
TOKEN_TTL_SECONDS = 86400  # 24 hours

# In-memory Rate Limiter & Lockout Store
RATE_LIMIT_STORE = defaultdict(list)
PASSWORD_ATTEMPT_TRACKER = {}
OTP_ATTEMPT_TRACKER = {}

if USE_POSTGRES:
    import psycopg2


class OrderRequest(BaseModel):
    customer_name: str = Field(default="Customer", min_length=1, max_length=100)
    customer_phone: str = Field(min_length=10, max_length=15)
    fish_name: str = Field(min_length=1, max_length=120)
    quantity: float = Field(gt=0, le=500)
    source: str = Field(default="Smartphone App", max_length=50)
    device_id: Optional[str] = ""


class FishUpdateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    price: float = Field(gt=0, le=100000)
    quantity: float = Field(ge=0, le=10000)
    image_url: Optional[str] = ""


class FishEditRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    price: float = Field(gt=0, le=100000)
    quantity: float = Field(ge=0, le=10000)
    image_url: Optional[str] = None


class FishToggleRequest(BaseModel):
    fish_id: int
    is_available: bool


class OwnerLoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=200)
    device_id: Optional[str] = ""


class SendOtpRequest(BaseModel):
    email: str = Field(min_length=5, max_length=200)
    device_id: Optional[str] = ""


class VerifyOtpLoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=200)
    otp_code: str = Field(min_length=6, max_length=6)
    device_id: Optional[str] = ""


class VerifyUpdateCredentialsRequest(BaseModel):
    email: str = Field(min_length=5, max_length=200)
    otp_code: str = Field(min_length=6, max_length=6)
    new_username: str = Field(min_length=1, max_length=100)
    new_password: str = Field(min_length=1, max_length=200)
    device_id: Optional[str] = ""


class BulkDeleteOrdersRequest(BaseModel):
    order_ids: List[int]


def hash_password(raw_password: str, salt: Optional[str] = None) -> str:
    if not salt:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        raw_password.encode("utf-8"),
        salt.encode("utf-8"),
        120_000,
    )
    return f"pbkdf2_sha256${salt}${dk.hex()}"


def verify_password(raw_password: str, stored_password: str) -> bool:
    if not stored_password:
        return False
    if stored_password.startswith("pbkdf2_sha256$"):
        parts = stored_password.split("$")
        if len(parts) != 3:
            return False
        _, salt, expected_hex = parts
        candidate = hash_password(raw_password, salt)
        return secrets.compare_digest(candidate, stored_password)
    return secrets.compare_digest(raw_password, stored_password)


def issue_auth_token(username: str) -> str:
    token = secrets.token_urlsafe(32)
    ACTIVE_TOKENS[token] = {
        "username": username,
        "expires_at": time.time() + TOKEN_TTL_SECONDS,
    }
    return token


def verify_owner_token(request: Request) -> str:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="অনুমতি নেই। দয়া করে Owner Login করুন।")
    token = auth_header.replace("Bearer ", "", 1).strip()
    session_data = ACTIVE_TOKENS.get(token)
    if not session_data or session_data["expires_at"] < time.time():
        ACTIVE_TOKENS.pop(token, None)
        raise HTTPException(status_code=401, detail="সেশনের মেয়াদ শেষ হয়েছে। আবার Login করুন।")
    return session_data["username"]


def enforce_rate_limit(bucket: str, max_requests: int, window_seconds: int, message: str):
    now = time.time()
    timestamps = [t for t in RATE_LIMIT_STORE[bucket] if now - t < window_seconds]
    if len(timestamps) >= max_requests:
        raise HTTPException(status_code=429, detail=message)
    timestamps.append(now)
    RATE_LIMIT_STORE[bucket] = timestamps


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    if forwarded:
        return forwarded
    return request.client.host if request.client else "unknown"


def get_device_lock_id(request: Request, device_id: Optional[str] = "") -> str:
    clean_dev = re.sub(r"[^a-zA-Z0-9_-]", "", (device_id or "").strip())[:64]
    ip = get_client_ip(request)
    if clean_dev:
        return f"dev:{clean_dev}"
    ua = request.headers.get("User-Agent", "")[:120]
    ua_hash = hashlib.sha256(ua.encode("utf-8")).hexdigest()[:16]
    return f"ip:{ip}|ua:{ua_hash}"


def format_wait_bangla(seconds: int) -> str:
    secs = max(1, int(seconds))
    mins, rem = divmod(secs, 60)
    if mins > 0 and rem > 0:
        return f"{mins} মিনিট {rem} সেকেন্ড"
    if mins > 0:
        return f"{mins} মিনিট"
    return f"{rem} সেকেন্ড"


def get_db_lock_record(device_key: str, lock_type: str) -> dict:
    now = time.time()
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        p = ph()
        cursor.execute(
            f"SELECT fails, locked_until FROM device_locks WHERE device_key = {p} AND lock_type = {p}",
            (device_key, lock_type),
        )
        row = cursor.fetchone()
        if not row:
            return {"fails": 0, "locked_until": 0.0}
        fails, locked_until = int(row[0] or 0), float(row[1] or 0.0)
        if locked_until > 0 and now >= locked_until:
            cursor.execute(
                f"DELETE FROM device_locks WHERE device_key = {p} AND lock_type = {p}",
                (device_key, lock_type),
            )
            conn.commit()
            return {"fails": 0, "locked_until": 0.0}
        return {"fails": fails, "locked_until": locked_until}
    except Exception:
        return {"fails": 0, "locked_until": 0.0}
    finally:
        conn.close()


def save_db_lock_record(device_key: str, lock_type: str, fails: int, locked_until: float):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        p = ph()
        cursor.execute(
            f"DELETE FROM device_locks WHERE device_key = {p} AND lock_type = {p}",
            (device_key, lock_type),
        )
        if fails > 0 or locked_until > 0:
            cursor.execute(
                f"INSERT INTO device_locks (device_key, lock_type, fails, locked_until) VALUES ({p}, {p}, {p}, {p})",
                (device_key, lock_type, fails, locked_until),
            )
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def clear_db_lock_record(device_key: str, lock_type: str):
    save_db_lock_record(device_key, lock_type, 0, 0.0)


def check_attempt_lock(tracker: dict, key: str, lock_type: str, action_label: str) -> int:
    now = time.time()
    rec = get_db_lock_record(key, lock_type)
    if rec["locked_until"] > now:
        tracker[key] = rec
        remaining = int(rec["locked_until"] - now) + 1
        raise HTTPException(
            status_code=429,
            detail={
                "message": f"🔒 নিরাপত্তা লক সক্রিয়! অনুগ্রহ করে {format_wait_bangla(remaining)} পর আবার {action_label} করুন।",
                "locked": True,
                "retry_after": remaining,
                "lock_type": lock_type,
            },
        )
    tracker[key] = rec
    return 0


def register_failed_attempt(
    tracker: dict,
    key: str,
    lock_type: str,
    max_attempts: int,
    lock_seconds: int,
    item_label: str,
) -> dict:
    now = time.time()
    rec = get_db_lock_record(key, lock_type)
    rec["fails"] = int(rec.get("fails", 0)) + 1

    if rec["fails"] >= max_attempts:
        rec["locked_until"] = now + lock_seconds
        tracker[key] = rec
        save_db_lock_record(key, lock_type, rec["fails"], rec["locked_until"])
        return {
            "locked": True,
            "retry_after": lock_seconds,
            "lock_type": lock_type,
            "message": f"🔒 {max_attempts} বার ভুল {item_label} দেওয়া হয়েছে! নিরাপত্তা রক্ষায় {format_wait_bangla(lock_seconds)} পর্যন্ত এন্ট্রি বন্ধ থাকবে।",
        }

    remaining_tries = max_attempts - rec["fails"]
    tracker[key] = rec
    save_db_lock_record(key, lock_type, rec["fails"], 0.0)
    return {
        "locked": False,
        "retry_after": 0,
        "lock_type": lock_type,
        "message": f"ভুল {item_label}! আর {remaining_tries} বার সুযোগ বাকি আছে।",
    }


def reset_attempt_tracker(tracker: dict, key: str, lock_type: str):
    tracker.pop(key, None)
    clear_db_lock_record(key, lock_type)


def mask_email(email: str) -> str:
    if "@" not in email:
        return email
    local, domain = email.split("@", 1)
    first_char = local[:1]
    last_char = local[-1:] if len(local) > 1 else ""
    stars = "*" * max(1, len(local) - 2)
    masked_local = f"{first_char}{stars}{last_char}"

    domain_parts = domain.split(".")
    d_name = domain_parts[0]
    d_ext = ".".join(domain_parts[1:])
    masked_d_name = d_name[:-1] if len(d_name) > 1 else d_name
    masked_domain = f"{masked_d_name}.{d_ext}" if d_ext else masked_d_name
    return f"{masked_local}@{masked_domain}"


def get_default_fish_photo(fish_name: str) -> str:
    name = fish_name.lower()
    if "katla" in name or "কাতলা" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Catla_catla.jpg?width=250"
    elif "hilsa" in name or "ilish" in name or "ইলিশ" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Tenualosa_ilisha.jpg?width=250"
    elif "prawn" in name or "chingri" in name or "চিংড়ি" in name or "চিংড়ি" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Penaeus_monodon.jpg?width=250"
    elif "pabda" in name or "পাবদা" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Ompok_bimaculatus.jpg?width=250"
    elif "vetki" in name or "bhetki" in name or "ভেটকি" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Lates_calcarifer.jpg?width=250"
    elif "tangra" in name or "টেংরা" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Mystus_tengara.jpg?width=250"
    elif "koi" in name or "কৈ" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Anabas_testudineus.jpg?width=250"
    elif "magur" in name or "মাগুর" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Clarias_batrachus.jpg?width=250"
    elif "shol" in name or "শোল" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Channa_striata.jpg?width=250"
    elif "boal" in name or "বোয়াল" in name or "বোয়াল" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Wallago_attu.jpg?width=250"
    elif "rupchanda" in name or "রূপচাঁদা" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Pampus_argenteus.jpg?width=250"
    elif "pomfret" in name or "পমফ্রেট" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Pampus_chinensis.jpg?width=250"
    elif "telapia" in name or "tilapia" in name or "তেলাপিয়া" in name or "তেলাপিয়া" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Oreochromis_mossambicus.jpg?width=250"
    elif "bata" in name or "বাটা" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Labeo_bata.jpg?width=250"
    elif "mrigel" in name or "মৃগেল" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Cirrhinus_mrigala.jpg?width=250"
    elif "parshe" in name or "পারশে" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Liza_parsia.jpg?width=250"
    elif "aar" in name or "আড়" in name or "আড়" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Sperata_aor.jpg?width=250"
    elif "chital" in name or "চিতল" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Chitala_chitala.jpg?width=250"
    elif "pangas" in name or "পাঙ্গাস" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Pangasius_pangasius.jpg?width=250"
    elif "rui" in name or "রুই" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Labeo_rohita.JPG?width=250"
    else:
        safe_label = urllib.parse.quote(fish_name[:18])
        return f"https://placehold.co/250x180/0284c7/ffffff?text={safe_label}"


def get_db_connection():
    if USE_POSTGRES:
        return psycopg2.connect(DATABASE_URL)
    return sqlite3.connect(DB_NAME, timeout=15, check_same_thread=False)


def ph():
    return "%s" if USE_POSTGRES else "?"


def fetch_all_dicts(cursor):
    columns = [desc[0] for desc in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def ensure_tables_and_seed(conn):
    cursor = conn.cursor()
    if USE_POSTGRES:
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS fishes (
                id SERIAL PRIMARY KEY,
                name TEXT UNIQUE,
                price REAL,
                quantity REAL,
                is_available INTEGER DEFAULT 1,
                image_url TEXT DEFAULT ''
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id SERIAL PRIMARY KEY,
                customer_name TEXT,
                customer_phone TEXT,
                fish_name TEXT,
                quantity REAL,
                total_price REAL,
                source TEXT,
                created_at TEXT,
                device_key TEXT DEFAULT ''
            )
        """)
        cursor.execute("ALTER TABLE orders ADD COLUMN IF NOT EXISTS device_key TEXT DEFAULT ''")
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS owner_settings (
                id INTEGER PRIMARY KEY,
                username TEXT,
                password TEXT,
                security_email TEXT DEFAULT 'anandajana8487@gmail.com',
                otp_code TEXT DEFAULT '',
                otp_expires_at REAL DEFAULT 0
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS device_locks (
                device_key TEXT NOT NULL,
                lock_type TEXT NOT NULL,
                fails INTEGER DEFAULT 0,
                locked_until REAL DEFAULT 0,
                PRIMARY KEY (device_key, lock_type)
            )
        """)
        cursor.execute("ALTER TABLE owner_settings ADD COLUMN IF NOT EXISTS security_email TEXT DEFAULT 'anandajana8487@gmail.com'")
        cursor.execute("ALTER TABLE owner_settings ADD COLUMN IF NOT EXISTS otp_code TEXT DEFAULT ''")
        cursor.execute("ALTER TABLE owner_settings ADD COLUMN IF NOT EXISTS otp_expires_at REAL DEFAULT 0")
    else:
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS fishes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE,
                price REAL,
                quantity REAL,
                is_available INTEGER DEFAULT 1,
                image_url TEXT DEFAULT ''
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                customer_name TEXT,
                customer_phone TEXT,
                fish_name TEXT,
                quantity REAL,
                total_price REAL,
                source TEXT,
                created_at TEXT,
                device_key TEXT DEFAULT ''
            )
        """)
        cursor.execute("PRAGMA table_info(orders)")
        order_cols = [col[1] for col in cursor.fetchall()]
        if "device_key" not in order_cols:
            cursor.execute("ALTER TABLE orders ADD COLUMN device_key TEXT DEFAULT ''")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS owner_settings (
                id INTEGER PRIMARY KEY,
                username TEXT,
                password TEXT,
                security_email TEXT DEFAULT 'anandajana8487@gmail.com',
                otp_code TEXT DEFAULT '',
                otp_expires_at REAL DEFAULT 0
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS device_locks (
                device_key TEXT NOT NULL,
                lock_type TEXT NOT NULL,
                fails INTEGER DEFAULT 0,
                locked_until REAL DEFAULT 0,
                PRIMARY KEY (device_key, lock_type)
            )
        """)
        cursor.execute("PRAGMA table_info(owner_settings)")
        cols = [col[1] for col in cursor.fetchall()]
        if "security_email" not in cols:
            cursor.execute("ALTER TABLE owner_settings ADD COLUMN security_email TEXT DEFAULT 'anandajana8487@gmail.com'")
        if "otp_code" not in cols:
            cursor.execute("ALTER TABLE owner_settings ADD COLUMN otp_code TEXT DEFAULT ''")
        if "otp_expires_at" not in cols:
            cursor.execute("ALTER TABLE owner_settings ADD COLUMN otp_expires_at REAL DEFAULT 0")

    p = ph()
    cursor.execute("SELECT COUNT(*) FROM owner_settings")
    if cursor.fetchone()[0] == 0:
        default_user = os.getenv("OWNER_USERNAME", "owner")
        default_pass = hash_password(os.getenv("OWNER_PASSWORD", "1234"))
        cursor.execute(
            f"INSERT INTO owner_settings (id, username, password, security_email, otp_code, otp_expires_at) VALUES (1, {p}, {p}, {p}, '', 0)",
            (default_user, default_pass, OWNER_SECURITY_EMAIL),
        )
    else:
        cursor.execute("SELECT id, password FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        if row and row[1] and not row[1].startswith("pbkdf2_sha256$"):
            hashed = hash_password(row[1])
            cursor.execute(f"UPDATE owner_settings SET password = {p} WHERE id = 1", (hashed,))
        cursor.execute(
            f"UPDATE owner_settings SET security_email = {p} WHERE id = 1",
            (OWNER_SECURITY_EMAIL,),
        )

    cursor.execute("SELECT COUNT(*) FROM fishes")
    if cursor.fetchone()[0] == 0:
        sample_fishes = [
            ("রুই (Rui)", 220, 25, 1, get_default_fish_photo("Rui")),
            ("কাতলা (Katla)", 260, 20, 1, get_default_fish_photo("Katla")),
            ("ইলিশ (Hilsa)", 1200, 10, 1, get_default_fish_photo("Hilsa")),
            ("চিংড়ি (Prawn)", 450, 15, 1, get_default_fish_photo("Prawn")),
            ("পাবদা (Pabda)", 380, 12, 1, get_default_fish_photo("Pabda")),
            ("ভেটকি (Vetki)", 550, 8, 1, get_default_fish_photo("Vetki")),
        ]
        for fish in sample_fishes:
            cursor.execute(
                f"INSERT INTO fishes (name, price, quantity, is_available, image_url) VALUES ({p}, {p}, {p}, {p}, {p})",
                fish,
            )
    conn.commit()


def send_otp_via_email(to_email: str, otp_code: str):
    smtp_host = os.getenv("SMTP_HOST", "smtp.gmail.com").strip()
    smtp_port = int(os.getenv("SMTP_PORT", "465").strip())
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_pass = os.getenv("SMTP_PASS", "").strip()

    if not smtp_user or not smtp_pass:
        raise HTTPException(
            status_code=500,
            detail="সার্ভারে SMTP_USER এবং SMTP_PASS সেট করা নেই! Render Environment-এ Gmail App Password সেট করুন।",
        )

    msg = EmailMessage()
    msg["Subject"] = f"Ananda Fish Shop - Security Verification Code: {otp_code}"
    msg["From"] = f"Ananda Fish Shop <{smtp_user}>"
    msg["To"] = to_email
    msg.set_content(
        f"নমস্কার,\n\n"
        f"Ananda Fish Shop-এর Owner Security Verification Code হলো:\n\n"
        f"      {otp_code}\n\n"
        f"এই ৬ সংখ্যার কোডটি আগামী ৫ মিনিট পর্যন্ত কার্যকর থাকবে।\n"
        f"আপনি যদি এই অনুরোধ না করে থাকেন, তবে এই ইমেইলটি উপেক্ষা করুন।"
    )

    try:
        if smtp_port == 465:
            with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=15) as server:
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
        else:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
                server.starttls()
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"ইমেইল পাঠানো ব্যর্থ হয়েছে: {str(e)}")


def init_db():
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
    finally:
        conn.close()


init_db()


@app.get("/", response_class=HTMLResponse)
def serve_home():
    index_path = os.path.join(BASE_DIR, "index.html")
    if os.path.exists(index_path):
        with open(index_path, "r", encoding="utf-8") as f:
            return HTMLResponse(
                content=f.read(),
                headers={
                    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                    "Pragma": "no-cache",
                },
            )
    return HTMLResponse("<h1>index.html not found</h1>")


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.get("/owner/lock-status")
def owner_lock_status(request: Request, device_id: str = ""):
    device_key = get_device_lock_id(request, device_id)
    now = time.time()

    pw_rec = get_db_lock_record(device_key, "password")
    otp_rec = get_db_lock_record(device_key, "otp")

    pw_rem = max(0, int(pw_rec["locked_until"] - now) + 1) if pw_rec["locked_until"] > now else 0
    otp_rem = max(0, int(otp_rec["locked_until"] - now) + 1) if otp_rec["locked_until"] > now else 0

    return {
        "password_locked": pw_rem > 0,
        "password_retry_after": pw_rem,
        "otp_locked": otp_rem > 0,
        "otp_retry_after": otp_rem,
    }


@app.post("/owner/login")
def owner_login(req: OwnerLoginRequest, request: Request):
    device_key = get_device_lock_id(request, req.device_id)
    check_attempt_lock(PASSWORD_ATTEMPT_TRACKER, device_key, "password", "Username ও Password দিয়ে Login")

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT username, password FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=500, detail="Owner credentials not configured")

        stored_user, stored_pass = row[0], row[1]
        if not (secrets.compare_digest(req.username.strip(), stored_user) and verify_password(req.password.strip(), stored_pass)):
            lock_info = register_failed_attempt(
                PASSWORD_ATTEMPT_TRACKER,
                device_key,
                "password",
                MAX_PASSWORD_ATTEMPTS,
                PASSWORD_LOCK_SECONDS,
                "Username বা Password",
            )
            raise HTTPException(
                status_code=429 if lock_info["locked"] else 401,
                detail=lock_info,
            )

        reset_attempt_tracker(PASSWORD_ATTEMPT_TRACKER, device_key, "password")
        token = issue_auth_token(stored_user)
        return {"status": "success", "message": "Login successful", "token": token}
    finally:
        conn.close()


@app.get("/owner/settings")
def get_owner_settings(current_user: str = Depends(verify_owner_token)):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT username, security_email FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        if not row:
            return {"username": "owner", "masked_email": mask_email(OWNER_SECURITY_EMAIL)}
        return {"username": row[0], "masked_email": mask_email(OWNER_SECURITY_EMAIL)}
    finally:
        conn.close()


@app.post("/owner/send-otp")
def send_owner_otp(req: SendOtpRequest, request: Request):
    device_key = get_device_lock_id(request, req.device_id)
    check_attempt_lock(OTP_ATTEMPT_TRACKER, device_key, "otp", "OTP কোড পাঠানো বা ভেরিফাই")

    entered_email = req.email.strip().lower()
    if entered_email != OWNER_SECURITY_EMAIL:
        raise HTTPException(
            status_code=403,
            detail="শুধুমাত্র অনুমোদিত Owner ইমেইলেই ভেরিফিকেশন কোড পাঠানো যাবে।",
        )

    otp_code = f"{random.randint(100000, 999999)}"
    expires_at = time.time() + OTP_EXPIRY_SECONDS
    hashed_otp = hash_password(otp_code)

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        p = ph()
        cursor.execute(
            f"UPDATE owner_settings SET security_email = {p}, otp_code = {p}, otp_expires_at = {p} WHERE id = 1",
            (OWNER_SECURITY_EMAIL, hashed_otp, expires_at),
        )
        conn.commit()
    finally:
        conn.close()

    send_otp_via_email(OWNER_SECURITY_EMAIL, otp_code)
    return {
        "status": "success",
        "message": f"✅ {mask_email(OWNER_SECURITY_EMAIL)} ইমেইলে ৬ সংখ্যার কোড পাঠানো হয়েছে (৫ মিনিট কার্যকর)।",
    }


@app.post("/owner/verify-otp-login")
def verify_otp_login(req: VerifyOtpLoginRequest, request: Request):
    device_key = get_device_lock_id(request, req.device_id)
    check_attempt_lock(OTP_ATTEMPT_TRACKER, device_key, "otp", "৬ সংখ্যার কোড দিয়ে Login")

    entered_email = req.email.strip().lower()
    entered_otp = req.otp_code.strip()

    if entered_email != OWNER_SECURITY_EMAIL:
        raise HTTPException(status_code=403, detail="ভুল ইমেইল ঠিকানা!")

    if not entered_otp.isdigit() or len(entered_otp) != 6:
        raise HTTPException(status_code=400, detail="৬ সংখ্যার সঠিক কোড দিন।")

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT username, otp_code, otp_expires_at FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=500, detail="Owner settings not found")

        stored_user, saved_otp, expires_at = row[0], row[1], float(row[2] or 0)
        if not saved_otp or time.time() > expires_at:
            raise HTTPException(status_code=400, detail="কোডের মেয়াদ শেষ হয়ে গেছে বা কোড পাঠানো হয়নি। আবার Send Code চাপুন।")

        if not verify_password(entered_otp, saved_otp):
            lock_info = register_failed_attempt(
                OTP_ATTEMPT_TRACKER,
                device_key,
                "otp",
                MAX_OTP_ATTEMPTS,
                OTP_LOCK_SECONDS,
                "৬ সংখ্যার OTP কোড",
            )
            if lock_info["locked"]:
                cursor.execute("UPDATE owner_settings SET otp_code = '', otp_expires_at = 0 WHERE id = 1")
                conn.commit()
            raise HTTPException(
                status_code=429 if lock_info["locked"] else 401,
                detail=lock_info,
            )

        reset_attempt_tracker(OTP_ATTEMPT_TRACKER, device_key, "otp")
        reset_attempt_tracker(PASSWORD_ATTEMPT_TRACKER, device_key, "password")
        cursor.execute("UPDATE owner_settings SET otp_code = '', otp_expires_at = 0 WHERE id = 1")
        conn.commit()
        token = issue_auth_token(stored_user)
        return {"status": "success", "message": "OTP verification successful", "token": token}
    finally:
        conn.close()


@app.post("/owner/verify-update-credentials")
def verify_and_update_credentials(
    req: VerifyUpdateCredentialsRequest,
    request: Request,
    current_user: str = Depends(verify_owner_token),
):
    device_key = get_device_lock_id(request, req.device_id)
    check_attempt_lock(OTP_ATTEMPT_TRACKER, device_key, "otp", "OTP কোড ভেরিফাই")

    entered_email = req.email.strip().lower()
    entered_otp = req.otp_code.strip()
    new_user = req.new_username.strip()
    new_pass = req.new_password.strip()

    if entered_email != OWNER_SECURITY_EMAIL:
        raise HTTPException(status_code=403, detail="ভুল ইমেইল ঠিকানা!")

    if not entered_otp.isdigit() or len(entered_otp) != 6:
        raise HTTPException(status_code=400, detail="৬ সংখ্যার সঠিক কোড দিন।")

    if len(new_user) < 2 or len(new_pass) < 4:
        raise HTTPException(status_code=400, detail="নতুন Username কমপক্ষে ২ অক্ষর এবং Password কমপক্ষে ৪ অক্ষরের হতে হবে।")

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        p = ph()
        cursor.execute("SELECT otp_code, otp_expires_at FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=500, detail="Owner settings not found")

        saved_otp, expires_at = row[0], float(row[1] or 0)
        if not saved_otp or time.time() > expires_at:
            raise HTTPException(status_code=400, detail="কোডের মেয়াদ শেষ হয়ে গেছে বা কোড পাঠানো হয়নি। আবার Send 6-Digit Code চাপুন।")

        if not verify_password(entered_otp, saved_otp):
            lock_info = register_failed_attempt(
                OTP_ATTEMPT_TRACKER,
                device_key,
                "otp",
                MAX_OTP_ATTEMPTS,
                OTP_LOCK_SECONDS,
                "৬ সংখ্যার OTP কোড",
            )
            if lock_info["locked"]:
                cursor.execute("UPDATE owner_settings SET otp_code = '', otp_expires_at = 0 WHERE id = 1")
                conn.commit()
            raise HTTPException(
                status_code=429 if lock_info["locked"] else 401,
                detail=lock_info,
            )

        reset_attempt_tracker(OTP_ATTEMPT_TRACKER, device_key, "otp")
        hashed_new_pass = hash_password(new_pass)
        cursor.execute(
            f"UPDATE owner_settings SET username = {p}, password = {p}, otp_code = '', otp_expires_at = 0 WHERE id = 1",
            (new_user, hashed_new_pass),
        )
        conn.commit()
        return {"status": "success", "message": "✅ ভেরিফিকেশন সফল! নতুন Username ও Password সেভ হয়েছে।"}
    finally:
        conn.close()


@app.get("/fishes")
def get_available_fishes():
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, name, price, quantity, is_available, image_url FROM fishes WHERE is_available = 1 AND quantity > 0 ORDER BY id ASC"
        )
        rows = fetch_all_dicts(cursor)
        for item in rows:
            if not item.get("image_url"):
                item["image_url"] = get_default_fish_photo(item["name"])
        return JSONResponse(
            content={"fishes": rows},
            headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"},
        )
    finally:
        conn.close()


@app.get("/admin/fishes")
def get_all_fishes(current_user: str = Depends(verify_owner_token)):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, name, price, quantity, is_available, image_url FROM fishes ORDER BY id ASC"
        )
        rows = fetch_all_dicts(cursor)
        for item in rows:
            if not item.get("image_url"):
                item["image_url"] = get_default_fish_photo(item["name"])
        return JSONResponse(
            content={"fishes": rows},
            headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"},
        )
    finally:
        conn.close()


@app.post("/order")
def place_order(order: OrderRequest, request: Request):
    enforce_rate_limit(
        "order_rl",
        max_requests=30,
        window_seconds=60,
        message="অনেকগুলো অর্ডার রিকোয়েস্ট পাঠানো হয়েছে। কিছুক্ষণ পর চেষ্টা করুন।",
    )

    clean_name = order.customer_name.strip()
    clean_phone = "".join(ch for ch in order.customer_phone if ch.isdigit())

    if not clean_name:
        raise HTTPException(status_code=400, detail="দয়া করে আপনার নাম দিন।")
    if len(clean_phone) != 10:
        raise HTTPException(status_code=400, detail="মোবাইল নম্বর অবশ্যই ঠিক ১০ সংখ্যার হতে হবে।")
    if order.quantity <= 0:
        raise HTTPException(status_code=400, detail="সঠিক পরিমাণ (কেজি) দিন।")

    safe_source = "Keypad Call" if "call" in (order.source or "").lower() else "Smartphone App"
    device_key = get_device_lock_id(request, order.device_id)

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        p = ph()
        like_pattern = f"%{order.fish_name.strip()}%"

        cursor.execute(
            f"SELECT id, name, price, quantity, is_available FROM fishes WHERE name LIKE {p}",
            (like_pattern,),
        )
        fish = cursor.fetchone()

        if not fish or fish[4] == 0 or (fish[3] or 0) <= 0:
            raise HTTPException(
                status_code=404,
                detail=f"{order.fish_name} মাছটি আজ দোকানে উপলব্ধ (Available) নেই।",
            )

        fish_id, matched_name, price_per_kg, available_qty, _ = fish
        if available_qty < order.quantity:
            raise HTTPException(
                status_code=400,
                detail=f"দুঃখিত, স্টকে মাত্র {available_qty} কেজি মাছ আছে।",
            )

        total_price = round(float(price_per_kg) * float(order.quantity), 2)
        new_qty = round(float(available_qty) - float(order.quantity), 2)
        new_available = 0 if new_qty <= 0 else 1

        cursor.execute(
            f"""
            UPDATE fishes
            SET quantity = {p}, is_available = {p}
            WHERE id = {p} AND quantity >= {p} AND is_available = 1
            """,
            (new_qty, new_available, fish_id, order.quantity),
        )
        if cursor.rowcount == 0:
            conn.rollback()
            raise HTTPException(status_code=409, detail="স্টক পরিবর্তন হয়েছে। আবার চেষ্টা করুন।")

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute(
            f"""
            INSERT INTO orders (customer_name, customer_phone, fish_name, quantity, total_price, source, created_at, device_key)
            VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, {p})
            """,
            (
                clean_name,
                clean_phone,
                matched_name,
                order.quantity,
                total_price,
                safe_source,
                now,
                device_key,
            ),
        )

        conn.commit()
        return {
            "status": "success",
            "message": f"{order.quantity} কেজি {matched_name} অর্ডার সফল হয়েছে। মোট দাম ₹{total_price} টাকা।",
            "total_price": total_price,
        }
    except HTTPException:
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"অর্ডার প্রসেস করা যায়নি: {str(e)}")
    finally:
        conn.close()


@app.get("/my-orders")
def get_my_device_orders(request: Request, device_id: str = ""):
    device_key = get_device_lock_id(request, device_id)
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        p = ph()
        cursor.execute(
            f"""
            SELECT id, customer_name, customer_phone, fish_name, quantity, total_price, source, created_at
            FROM orders
            WHERE device_key = {p}
            ORDER BY id DESC
            """,
            (device_key,),
        )
        rows = fetch_all_dicts(cursor)
        return JSONResponse(
            content={"orders": rows},
            headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"},
        )
    finally:
        conn.close()


@app.get("/admin/orders")
def get_orders(current_user: str = Depends(verify_owner_token)):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, customer_name, customer_phone, fish_name, quantity, total_price, source, created_at FROM orders ORDER BY id DESC"
        )
        rows = fetch_all_dicts(cursor)
        return JSONResponse(
            content={"orders": rows},
            headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"},
        )
    finally:
        conn.close()


@app.delete("/admin/orders/{order_id}")
def delete_single_order(order_id: int, current_user: str = Depends(verify_owner_token)):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        p = ph()
        cursor.execute(f"DELETE FROM orders WHERE id = {p}", (order_id,))
        deleted_count = cursor.rowcount
        conn.commit()
        if deleted_count == 0:
            raise HTTPException(status_code=404, detail="অর্ডারটি খুঁজে পাওয়া যায়নি।")
        return {"status": "success", "message": f"✅ অর্ডার #{order_id} সফলভাবে ডিলিট করা হয়েছে।"}
    except HTTPException:
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"ডিলিট এরর: {str(e)}")
    finally:
        conn.close()


@app.post("/admin/orders/bulk-delete")
def bulk_delete_orders(req: BulkDeleteOrdersRequest, current_user: str = Depends(verify_owner_token)):
    clean_ids = sorted(set(int(oid) for oid in req.order_ids if isinstance(oid, int) and oid > 0))
    if not clean_ids:
        raise HTTPException(status_code=400, detail="ডিলিট করার জন্য অন্তত একটি অর্ডার সিলেক্ট করুন।")

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        p = ph()
        placeholders = ", ".join([p] * len(clean_ids))
        cursor.execute(f"DELETE FROM orders WHERE id IN ({placeholders})", tuple(clean_ids))
        deleted_count = cursor.rowcount
        conn.commit()
        return {"status": "success", "message": f"✅ মোট {deleted_count}টি অর্ডার ডিলিট করা হয়েছে।", "deleted_count": deleted_count}
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"ডিলিট এরর: {str(e)}")
    finally:
        conn.close()


@app.post("/admin/update-fish")
def update_fish(fish: FishUpdateRequest, current_user: str = Depends(verify_owner_token)):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        p = ph()
        clean_name = fish.name.strip()
        avail = 1 if fish.quantity > 0 else 0
        final_img = fish.image_url.strip() if fish.image_url and fish.image_url.strip() else get_default_fish_photo(clean_name)

        cursor.execute(f"SELECT id FROM fishes WHERE LOWER(name) = LOWER({p})", (clean_name,))
        existing = cursor.fetchone()
        if existing:
            cursor.execute(
                f"UPDATE fishes SET name = {p}, price = {p}, quantity = {p}, is_available = {p}, image_url = {p} WHERE id = {p}",
                (clean_name, fish.price, fish.quantity, avail, final_img, existing[0]),
            )
        else:
            cursor.execute(
                f"INSERT INTO fishes (name, price, quantity, is_available, image_url) VALUES ({p}, {p}, {p}, {p}, {p})",
                (clean_name, fish.price, fish.quantity, avail, final_img),
            )
        conn.commit()
        return {"status": "success", "message": f"{clean_name} সফলভাবে যোগ/আপডেট হয়েছে।"}
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"ডাটাবেস এরর: {str(e)}")
    finally:
        conn.close()


@app.put("/admin/edit-fish/{fish_id}")
def edit_fish(fish_id: int, fish: FishEditRequest, current_user: str = Depends(verify_owner_token)):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        p = ph()
        clean_name = fish.name.strip()
        avail = 1 if fish.quantity > 0 else 0

        if fish.image_url is not None and fish.image_url.strip() != "":
            cursor.execute(
                f"UPDATE fishes SET name = {p}, price = {p}, quantity = {p}, is_available = {p}, image_url = {p} WHERE id = {p}",
                (clean_name, fish.price, fish.quantity, avail, fish.image_url.strip(), fish_id),
            )
        else:
            cursor.execute(
                f"UPDATE fishes SET name = {p}, price = {p}, quantity = {p}, is_available = {p} WHERE id = {p}",
                (clean_name, fish.price, fish.quantity, avail, fish_id),
            )
        conn.commit()
        return {"status": "success", "message": f"{clean_name} আপডেট হয়েছে।"}
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"ডাটাবেস এরর: {str(e)}")
    finally:
        conn.close()


@app.post("/admin/toggle-fish")
def toggle_fish(req: FishToggleRequest, current_user: str = Depends(verify_owner_token)):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        p = ph()
        cursor.execute(f"SELECT quantity FROM fishes WHERE id = {p}", (req.fish_id,))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Fish not found")

        current_qty = row[0] or 0
        if req.is_available and current_qty <= 0:
            raise HTTPException(status_code=400, detail="স্টক ০ কেজি! Available করতে আগে স্টক বাড়ান।")

        new_status = 1 if req.is_available else 0
        cursor.execute(f"UPDATE fishes SET is_available = {p} WHERE id = {p}", (new_status, req.fish_id))
        conn.commit()
        return {"status": "success", "is_available": new_status}
    except HTTPException:
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"ডাটাবেস এরর: {str(e)}")
    finally:
        conn.close()
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

app = FastAPI(title="Ananda Fish Shop API")

ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "*").split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS if ALLOWED_ORIGINS else ["*"],
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.path.join(BASE_DIR, "fish_shop.db")
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
USE_POSTGRES = bool(DATABASE_URL)

OWNER_SECURITY_EMAIL = "anandajana8487@gmail.com"
OTP_EXPIRY_SECONDS = 300  # 5 minutes

# Brute-force & OTP Lockout Rules
MAX_PASSWORD_ATTEMPTS = 3
PASSWORD_LOCK_SECONDS = 120  # 2 minutes
MAX_OTP_ATTEMPTS = 2
OTP_LOCK_SECONDS = 180  # 3 minutes

# Owner Session Tokens (in-memory + DB fallback)
ACTIVE_TOKENS = {}
TOKEN_TTL_SECONDS = 86400  # 24 hours

# In-memory Rate Limiter & Lockout Store (backed by DB persistence)
RATE_LIMIT_STORE = defaultdict(list)
PASSWORD_ATTEMPT_TRACKER = {}
OTP_ATTEMPT_TRACKER = {}

if USE_POSTGRES:
    import psycopg2
    from psycopg2.extras import RealDictCursor


class OrderRequest(BaseModel):
    customer_name: str = Field(default="Customer", min_length=1, max_length=100)
    customer_phone: str = Field(min_length=10, max_length=15)
    fish_name: str = Field(min_length=1, max_length=120)
    quantity: float = Field(gt=0, le=500)
    source: str = Field(default="Smartphone App", max_length=50)
    device_id: Optional[str] = ""


class FishUpdateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    price: float = Field(gt=0, le=100000)
    quantity: float = Field(ge=0, le=10000)
    image_url: Optional[str] = ""


class FishEditRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    price: float = Field(gt=0, le=100000)
    quantity: float = Field(ge=0, le=10000)
    image_url: Optional[str] = None


class FishToggleRequest(BaseModel):
    fish_id: int
    is_available: bool


class OwnerLoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=200)
    device_id: Optional[str] = ""


class SendOtpRequest(BaseModel):
    email: str = Field(min_length=5, max_length=200)
    device_id: Optional[str] = ""


class VerifyOtpLoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=200)
    otp_code: str = Field(min_length=6, max_length=6)
    device_id: Optional[str] = ""


class VerifyUpdateCredentialsRequest(BaseModel):
    email: str = Field(min_length=5, max_length=200)
    otp_code: str = Field(min_length=6, max_length=6)
    new_username: str = Field(min_length=1, max_length=100)
    new_password: str = Field(min_length=1, max_length=200)
    device_id: Optional[str] = ""


class BulkDeleteOrdersRequest(BaseModel):
    order_ids: List[int]


def hash_password(raw_password: str, salt: Optional[str] = None) -> str:
    if not salt:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        raw_password.encode("utf-8"),
        salt.encode("utf-8"),
        120_000,
    )
    return f"pbkdf2_sha256${salt}${dk.hex()}"


def verify_password(raw_password: str, stored_password: str) -> bool:
    if not stored_password:
        return False
    if stored_password.startswith("pbkdf2_sha256$"):
        parts = stored_password.split("$")
        if len(parts) != 3:
            return False
        _, salt, expected_hex = parts
        candidate = hash_password(raw_password, salt)
        return secrets.compare_digest(candidate, stored_password)
    return secrets.compare_digest(raw_password, stored_password)


def issue_auth_token(username: str) -> str:
    token = secrets.token_urlsafe(32)
    ACTIVE_TOKENS[token] = {
        "username": username,
        "expires_at": time.time() + TOKEN_TTL_SECONDS,
    }
    return token


def verify_owner_token(request: Request) -> str:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="অনুমতি নেই। দয়া করে Owner Login করুন।")
    token = auth_header.replace("Bearer ", "", 1).strip()
    session_data = ACTIVE_TOKENS.get(token)
    if not session_data or session_data["expires_at"] < time.time():
        ACTIVE_TOKENS.pop(token, None)
        raise HTTPException(status_code=401, detail="সেশনের মেয়াদ শেষ হয়েছে। আবার Login করুন।")
    return session_data["username"]


def enforce_rate_limit(bucket: str, max_requests: int, window_seconds: int, message: str):
    now = time.time()
    timestamps = [t for t in RATE_LIMIT_STORE[bucket] if now - t < window_seconds]
    if len(timestamps) >= max_requests:
        raise HTTPException(status_code=429, detail=message)
    timestamps.append(now)
    RATE_LIMIT_STORE[bucket] = timestamps


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    if forwarded:
        return forwarded
    return request.client.host if request.client else "unknown"


def get_device_lock_id(request: Request, device_id: Optional[str] = "") -> str:
    clean_dev = re.sub(r"[^a-zA-Z0-9_-]", "", (device_id or "").strip())[:64]
    ip = get_client_ip(request)
    if clean_dev:
        return f"dev:{clean_dev}|ip:{ip}"
    ua = request.headers.get("User-Agent", "")[:120]
    ua_hash = hashlib.sha256(ua.encode("utf-8")).hexdigest()[:16]
    return f"ip:{ip}|ua:{ua_hash}"


def format_wait_bangla(seconds: int) -> str:
    secs = max(1, int(seconds))
    mins, rem = divmod(secs, 60)
    if mins > 0 and rem > 0:
        return f"{mins} মিনিট {rem} সেকেন্ড"
    if mins > 0:
        return f"{mins} মিনিট"
    return f"{rem} সেকেন্ড"


def get_db_lock_record(device_key: str, lock_type: str) -> dict:
    now = time.time()
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        cursor.execute(
            f"SELECT fails, locked_until FROM device_locks WHERE device_key = {p} AND lock_type = {p}",
            (device_key, lock_type),
        )
        row = cursor.fetchone()
        if not row:
            return {"fails": 0, "locked_until": 0.0}
        fails, locked_until = int(row[0] or 0), float(row[1] or 0.0)
        if locked_until > 0 and now >= locked_until:
            cursor.execute(
                f"DELETE FROM device_locks WHERE device_key = {p} AND lock_type = {p}",
                (device_key, lock_type),
            )
            conn.commit()
            return {"fails": 0, "locked_until": 0.0}
        return {"fails": fails, "locked_until": locked_until}
    finally:
        conn.close()


def save_db_lock_record(device_key: str, lock_type: str, fails: int, locked_until: float):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        cursor.execute(
            f"DELETE FROM device_locks WHERE device_key = {p} AND lock_type = {p}",
            (device_key, lock_type),
        )
        if fails > 0 or locked_until > 0:
            cursor.execute(
                f"INSERT INTO device_locks (device_key, lock_type, fails, locked_until) VALUES ({p}, {p}, {p}, {p})",
                (device_key, lock_type, fails, locked_until),
            )
        conn.commit()
    finally:
        conn.close()


def clear_db_lock_record(device_key: str, lock_type: str):
    save_db_lock_record(device_key, lock_type, 0, 0.0)


def check_attempt_lock(tracker: dict, key: str, lock_type: str, action_label: str) -> int:
    now = time.time()
    rec = get_db_lock_record(key, lock_type)
    if rec["locked_until"] > now:
        tracker[key] = rec
        remaining = int(rec["locked_until"] - now) + 1
        raise HTTPException(
            status_code=429,
            detail={
                "message": f"🔒 নিরাপত্তা লক সক্রিয়! অনুগ্রহ করে {format_wait_bangla(remaining)} পর আবার {action_label} করুন।",
                "locked": True,
                "retry_after": remaining,
                "lock_type": lock_type,
            },
        )
    tracker[key] = rec
    return 0


def register_failed_attempt(
    tracker: dict,
    key: str,
    lock_type: str,
    max_attempts: int,
    lock_seconds: int,
    item_label: str,
) -> dict:
    now = time.time()
    rec = get_db_lock_record(key, lock_type)
    rec["fails"] = int(rec.get("fails", 0)) + 1

    if rec["fails"] >= max_attempts:
        rec["locked_until"] = now + lock_seconds
        tracker[key] = rec
        save_db_lock_record(key, lock_type, rec["fails"], rec["locked_until"])
        return {
            "locked": True,
            "retry_after": lock_seconds,
            "lock_type": lock_type,
            "message": f"🔒 {max_attempts} বার ভুল {item_label} দেওয়া হয়েছে! নিরাপত্তা রক্ষায় {format_wait_bangla(lock_seconds)} পর্যন্ত এন্ট্রি বন্ধ থাকবে।",
        }

    remaining_tries = max_attempts - rec["fails"]
    tracker[key] = rec
    save_db_lock_record(key, lock_type, rec["fails"], 0.0)
    return {
        "locked": False,
        "retry_after": 0,
        "lock_type": lock_type,
        "message": f"ভুল {item_label}! আর {remaining_tries} বার সুযোগ বাকি আছে।",
    }


def reset_attempt_tracker(tracker: dict, key: str, lock_type: str):
    tracker.pop(key, None)
    clear_db_lock_record(key, lock_type)


def mask_email(email: str) -> str:
    if "@" not in email:
        return email
    local, domain = email.split("@", 1)
    first_char = local[:1]
    last_char = local[-1:] if len(local) > 1 else ""
    stars = "*" * max(1, len(local) - 2)
    masked_local = f"{first_char}{stars}{last_char}"

    domain_parts = domain.split(".")
    d_name = domain_parts[0]
    d_ext = ".".join(domain_parts[1:])
    masked_d_name = d_name[:-1] if len(d_name) > 1 else d_name
    masked_domain = f"{masked_d_name}.{d_ext}" if d_ext else masked_d_name
    return f"{masked_local}@{masked_domain}"


def get_default_fish_photo(fish_name: str) -> str:
    name = fish_name.lower()
    if "katla" in name or "কাতলা" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Catla_catla.jpg?width=250"
    elif "hilsa" in name or "ilish" in name or "ইলিশ" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Tenualosa_ilisha.jpg?width=250"
    elif "prawn" in name or "chingri" in name or "চিংড়ি" in name or "চিংড়ি" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Penaeus_monodon.jpg?width=250"
    elif "pabda" in name or "পাবদা" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Ompok_bimaculatus.jpg?width=250"
    elif "vetki" in name or "bhetki" in name or "ভেটকি" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Lates_calcarifer.jpg?width=250"
    elif "tangra" in name or "টেংরা" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Mystus_tengara.jpg?width=250"
    elif "koi" in name or "কৈ" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Anabas_testudineus.jpg?width=250"
    elif "magur" in name or "মাগুর" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Clarias_batrachus.jpg?width=250"
    elif "shol" in name or "শোল" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Channa_striata.jpg?width=250"
    elif "boal" in name or "বোয়াল" in name or "বোয়াল" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Wallago_attu.jpg?width=250"
    elif "rupchanda" in name or "রূপচাঁদা" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Pampus_argenteus.jpg?width=250"
    elif "pomfret" in name or "পমফ্রেট" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Pampus_chinensis.jpg?width=250"
    elif "telapia" in name or "tilapia" in name or "তেলাপিয়া" in name or "তেলাপিয়া" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Oreochromis_mossambicus.jpg?width=250"
    elif "bata" in name or "বাটা" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Labeo_bata.jpg?width=250"
    elif "mrigel" in name or "মৃগেল" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Cirrhinus_mrigala.jpg?width=250"
    elif "parshe" in name or "পারশে" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Liza_parsia.jpg?width=250"
    elif "aar" in name or "আড়" in name or "আড়" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Sperata_aor.jpg?width=250"
    elif "chital" in name or "চিতল" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Chitala_chitala.jpg?width=250"
    elif "pangas" in name or "পাঙ্গাস" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Pangasius_pangasius.jpg?width=250"
    elif "rui" in name or "রুই" in name:
        return "https://commons.wikimedia.org/wiki/Special:FilePath/Labeo_rohita.JPG?width=250"
    else:
        safe_label = urllib.parse.quote(fish_name[:18])
        return f"https://placehold.co/250x180/0284c7/ffffff?text={safe_label}"


def get_db_connection():
    if USE_POSTGRES:
        return psycopg2.connect(DATABASE_URL)
    return sqlite3.connect(DB_NAME, check_same_thread=False)


def ph():
    return "%s" if USE_POSTGRES else "?"


def fetch_all_dicts(cursor):
    columns = [desc[0] for desc in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def ensure_tables_and_seed(conn):
    cursor = conn.cursor()
    if USE_POSTGRES:
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS fishes (
                id SERIAL PRIMARY KEY,
                name TEXT UNIQUE,
                price REAL,
                quantity REAL,
                is_available INTEGER DEFAULT 1,
                image_url TEXT DEFAULT ''
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id SERIAL PRIMARY KEY,
                customer_name TEXT,
                customer_phone TEXT,
                fish_name TEXT,
                quantity REAL,
                total_price REAL,
                source TEXT,
                created_at TEXT,
                device_key TEXT DEFAULT ''
            )
        """)
        cursor.execute("ALTER TABLE orders ADD COLUMN IF NOT EXISTS device_key TEXT DEFAULT ''")
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS owner_settings (
                id INTEGER PRIMARY KEY,
                username TEXT,
                password TEXT,
                security_email TEXT DEFAULT 'anandajana8487@gmail.com',
                otp_code TEXT DEFAULT '',
                otp_expires_at REAL DEFAULT 0
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS device_locks (
                device_key TEXT NOT NULL,
                lock_type TEXT NOT NULL,
                fails INTEGER DEFAULT 0,
                locked_until REAL DEFAULT 0,
                PRIMARY KEY (device_key, lock_type)
            )
        """)
        cursor.execute("ALTER TABLE owner_settings ADD COLUMN IF NOT EXISTS security_email TEXT DEFAULT 'anandajana8487@gmail.com'")
        cursor.execute("ALTER TABLE owner_settings ADD COLUMN IF NOT EXISTS otp_code TEXT DEFAULT ''")
        cursor.execute("ALTER TABLE owner_settings ADD COLUMN IF NOT EXISTS otp_expires_at REAL DEFAULT 0")
    else:
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS fishes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE,
                price REAL,
                quantity REAL,
                is_available INTEGER DEFAULT 1,
                image_url TEXT DEFAULT ''
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                customer_name TEXT,
                customer_phone TEXT,
                fish_name TEXT,
                quantity REAL,
                total_price REAL,
                source TEXT,
                created_at TEXT,
                device_key TEXT DEFAULT ''
            )
        """)
        cursor.execute("PRAGMA table_info(orders)")
        order_cols = [col[1] for col in cursor.fetchall()]
        if "device_key" not in order_cols:
            cursor.execute("ALTER TABLE orders ADD COLUMN device_key TEXT DEFAULT ''")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS owner_settings (
                id INTEGER PRIMARY KEY,
                username TEXT,
                password TEXT,
                security_email TEXT DEFAULT 'anandajana8487@gmail.com',
                otp_code TEXT DEFAULT '',
                otp_expires_at REAL DEFAULT 0
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS device_locks (
                device_key TEXT NOT NULL,
                lock_type TEXT NOT NULL,
                fails INTEGER DEFAULT 0,
                locked_until REAL DEFAULT 0,
                PRIMARY KEY (device_key, lock_type)
            )
        """)
        cursor.execute("PRAGMA table_info(owner_settings)")
        cols = [col[1] for col in cursor.fetchall()]
        if "security_email" not in cols:
            cursor.execute("ALTER TABLE owner_settings ADD COLUMN security_email TEXT DEFAULT 'anandajana8487@gmail.com'")
        if "otp_code" not in cols:
            cursor.execute("ALTER TABLE owner_settings ADD COLUMN otp_code TEXT DEFAULT ''")
        if "otp_expires_at" not in cols:
            cursor.execute("ALTER TABLE owner_settings ADD COLUMN otp_expires_at REAL DEFAULT 0")

    p = ph()
    cursor.execute("SELECT COUNT(*) FROM owner_settings")
    if cursor.fetchone()[0] == 0:
        default_user = os.getenv("OWNER_USERNAME", "owner")
        default_pass = hash_password(os.getenv("OWNER_PASSWORD", "1234"))
        cursor.execute(
            f"INSERT INTO owner_settings (id, username, password, security_email, otp_code, otp_expires_at) VALUES (1, {p}, {p}, {p}, '', 0)",
            (default_user, default_pass, OWNER_SECURITY_EMAIL),
        )
    else:
        cursor.execute("SELECT id, password FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        if row and row[1] and not row[1].startswith("pbkdf2_sha256$"):
            hashed = hash_password(row[1])
            cursor.execute(f"UPDATE owner_settings SET password = {p} WHERE id = 1", (hashed,))
        cursor.execute(
            f"UPDATE owner_settings SET security_email = {p} WHERE id = 1",
            (OWNER_SECURITY_EMAIL,),
        )

    cursor.execute("SELECT COUNT(*) FROM fishes")
    if cursor.fetchone()[0] == 0:
        sample_fishes = [
            ("রুই (Rui)", 220, 25, 1, get_default_fish_photo("Rui")),
            ("কাতলা (Katla)", 260, 20, 1, get_default_fish_photo("Katla")),
            ("ইলিশ (Hilsa)", 1200, 10, 1, get_default_fish_photo("Hilsa")),
            ("চিংড়ি (Prawn)", 450, 15, 1, get_default_fish_photo("Prawn")),
            ("পাবদা (Pabda)", 380, 12, 1, get_default_fish_photo("Pabda")),
            ("ভেটকি (Vetki)", 550, 8, 1, get_default_fish_photo("Vetki")),
        ]
        for fish in sample_fishes:
            cursor.execute(
                f"INSERT INTO fishes (name, price, quantity, is_available, image_url) VALUES ({p}, {p}, {p}, {p}, {p})",
                fish,
            )
    conn.commit()


def send_otp_via_email(to_email: str, otp_code: str):
    smtp_host = os.getenv("SMTP_HOST", "smtp.gmail.com").strip()
    smtp_port = int(os.getenv("SMTP_PORT", "465").strip())
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_pass = os.getenv("SMTP_PASS", "").strip()

    if not smtp_user or not smtp_pass:
        raise HTTPException(
            status_code=500,
            detail="সার্ভারে SMTP_USER এবং SMTP_PASS সেট করা নেই! Render Environment-এ Gmail App Password সেট করুন।",
        )

    msg = EmailMessage()
    msg["Subject"] = f"Ananda Fish Shop - Security Verification Code: {otp_code}"
    msg["From"] = f"Ananda Fish Shop <{smtp_user}>"
    msg["To"] = to_email
    msg.set_content(
        f"নমস্কার,\n\n"
        f"Ananda Fish Shop-এর Owner Security Verification Code হলো:\n\n"
        f"      {otp_code}\n\n"
        f"এই ৬ সংখ্যার কোডটি আগামী ৫ মিনিট পর্যন্ত কার্যকর থাকবে।\n"
        f"আপনি যদি এই অনুরোধ না করে থাকেন, তবে এই ইমেইলটি উপেক্ষা করুন।"
    )

    try:
        if smtp_port == 465:
            with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=15) as server:
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
        else:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
                server.starttls()
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"ইমেইল পাঠানো ব্যর্থ হয়েছে: {str(e)}")


def init_db():
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
    finally:
        conn.close()


init_db()


@app.get("/", response_class=HTMLResponse)
def serve_home():
    index_path = os.path.join(BASE_DIR, "index.html")
    if os.path.exists(index_path):
        with open(index_path, "r", encoding="utf-8") as f:
            return HTMLResponse(
                content=f.read(),
                headers={
                    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                    "Pragma": "no-cache",
                },
            )
    return HTMLResponse("<h1>index.html not found</h1>")


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.get("/owner/lock-status")
def owner_lock_status(request: Request, device_id: str = ""):
    device_key = get_device_lock_id(request, device_id)
    now = time.time()

    pw_rec = get_db_lock_record(device_key, "password")
    otp_rec = get_db_lock_record(device_key, "otp")

    pw_rem = max(0, int(pw_rec["locked_until"] - now) + 1) if pw_rec["locked_until"] > now else 0
    otp_rem = max(0, int(otp_rec["locked_until"] - now) + 1) if otp_rec["locked_until"] > now else 0

    return {
        "password_locked": pw_rem > 0,
        "password_retry_after": pw_rem,
        "otp_locked": otp_rem > 0,
        "otp_retry_after": otp_rem,
    }


@app.post("/owner/login")
def owner_login(req: OwnerLoginRequest, request: Request):
    device_key = get_device_lock_id(request, req.device_id)
    check_attempt_lock(PASSWORD_ATTEMPT_TRACKER, device_key, "password", "Username ও Password দিয়ে Login")

    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute("SELECT username, password FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=500, detail="Owner credentials not configured")

        stored_user, stored_pass = row[0], row[1]
        if not (secrets.compare_digest(req.username.strip(), stored_user) and verify_password(req.password.strip(), stored_pass)):
            lock_info = register_failed_attempt(
                PASSWORD_ATTEMPT_TRACKER,
                device_key,
                "password",
                MAX_PASSWORD_ATTEMPTS,
                PASSWORD_LOCK_SECONDS,
                "Username বা Password",
            )
            raise HTTPException(
                status_code=429 if lock_info["locked"] else 401,
                detail=lock_info,
            )

        reset_attempt_tracker(PASSWORD_ATTEMPT_TRACKER, device_key, "password")
        token = issue_auth_token(stored_user)
        return {"status": "success", "message": "Login successful", "token": token}
    finally:
        conn.close()


@app.get("/owner/settings")
def get_owner_settings(current_user: str = Depends(verify_owner_token)):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute("SELECT username, security_email FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        if not row:
            return {"username": "owner", "masked_email": mask_email(OWNER_SECURITY_EMAIL)}
        return {"username": row[0], "masked_email": mask_email(OWNER_SECURITY_EMAIL)}
    finally:
        conn.close()


@app.post("/owner/send-otp")
def send_owner_otp(req: SendOtpRequest, request: Request):
    device_key = get_device_lock_id(request, req.device_id)
    check_attempt_lock(OTP_ATTEMPT_TRACKER, device_key, "otp", "OTP কোড পাঠানো বা ভেরিফাই")

    entered_email = req.email.strip().lower()
    if entered_email != OWNER_SECURITY_EMAIL:
        raise HTTPException(
            status_code=403,
            detail="শুধুমাত্র অনুমোদিত Owner ইমেইলেই ভেরিফিকেশন কোড পাঠানো যাবে।",
        )

    otp_code = f"{random.randint(100000, 999999)}"
    expires_at = time.time() + OTP_EXPIRY_SECONDS
    hashed_otp = hash_password(otp_code)

    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        cursor.execute(
            f"UPDATE owner_settings SET security_email = {p}, otp_code = {p}, otp_expires_at = {p} WHERE id = 1",
            (OWNER_SECURITY_EMAIL, hashed_otp, expires_at),
        )
        conn.commit()
    finally:
        conn.close()

    send_otp_via_email(OWNER_SECURITY_EMAIL, otp_code)
    return {
        "status": "success",
        "message": f"✅ {mask_email(OWNER_SECURITY_EMAIL)} ইমেইলে ৬ সংখ্যার কোড পাঠানো হয়েছে (৫ মিনিট কার্যকর)।",
    }


@app.post("/owner/verify-otp-login")
def verify_otp_login(req: VerifyOtpLoginRequest, request: Request):
    device_key = get_device_lock_id(request, req.device_id)
    check_attempt_lock(OTP_ATTEMPT_TRACKER, device_key, "otp", "৬ সংখ্যার কোড দিয়ে Login")

    entered_email = req.email.strip().lower()
    entered_otp = req.otp_code.strip()

    if entered_email != OWNER_SECURITY_EMAIL:
        raise HTTPException(status_code=403, detail="ভুল ইমেইল ঠিকানা!")

    if not entered_otp.isdigit() or len(entered_otp) != 6:
        raise HTTPException(status_code=400, detail="৬ সংখ্যার সঠিক কোড দিন।")

    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute("SELECT username, otp_code, otp_expires_at FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=500, detail="Owner settings not found")

        stored_user, saved_otp, expires_at = row[0], row[1], float(row[2] or 0)
        if not saved_otp or time.time() > expires_at:
            raise HTTPException(status_code=400, detail="কোডের মেয়াদ শেষ হয়ে গেছে বা কোড পাঠানো হয়নি। আবার Send Code চাপুন।")

        if not verify_password(entered_otp, saved_otp):
            lock_info = register_failed_attempt(
                OTP_ATTEMPT_TRACKER,
                device_key,
                "otp",
                MAX_OTP_ATTEMPTS,
                OTP_LOCK_SECONDS,
                "৬ সংখ্যার OTP কোড",
            )
            if lock_info["locked"]:
                cursor.execute("UPDATE owner_settings SET otp_code = '', otp_expires_at = 0 WHERE id = 1")
                conn.commit()
            raise HTTPException(
                status_code=429 if lock_info["locked"] else 401,
                detail=lock_info,
            )

        reset_attempt_tracker(OTP_ATTEMPT_TRACKER, device_key, "otp")
        reset_attempt_tracker(PASSWORD_ATTEMPT_TRACKER, device_key, "password")
        cursor.execute("UPDATE owner_settings SET otp_code = '', otp_expires_at = 0 WHERE id = 1")
        conn.commit()
        token = issue_auth_token(stored_user)
        return {"status": "success", "message": "OTP verification successful", "token": token}
    finally:
        conn.close()


@app.post("/owner/verify-update-credentials")
def verify_and_update_credentials(
    req: VerifyUpdateCredentialsRequest,
    request: Request,
    current_user: str = Depends(verify_owner_token),
):
    device_key = get_device_lock_id(request, req.device_id)
    check_attempt_lock(OTP_ATTEMPT_TRACKER, device_key, "otp", "OTP কোড ভেরিফাই")

    entered_email = req.email.strip().lower()
    entered_otp = req.otp_code.strip()
    new_user = req.new_username.strip()
    new_pass = req.new_password.strip()

    if entered_email != OWNER_SECURITY_EMAIL:
        raise HTTPException(status_code=403, detail="ভুল ইমেইল ঠিকানা!")

    if not entered_otp.isdigit() or len(entered_otp) != 6:
        raise HTTPException(status_code=400, detail="৬ সংখ্যার সঠিক কোড দিন।")

    if len(new_user) < 2 or len(new_pass) < 4:
        raise HTTPException(status_code=400, detail="নতুন Username কমপক্ষে ২ অক্ষর এবং Password কমপক্ষে ৪ অক্ষরের হতে হবে।")

    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        cursor.execute("SELECT otp_code, otp_expires_at FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=500, detail="Owner settings not found")

        saved_otp, expires_at = row[0], float(row[1] or 0)
        if not saved_otp or time.time() > expires_at:
            raise HTTPException(status_code=400, detail="কোডের মেয়াদ শেষ হয়ে গেছে বা কোড পাঠানো হয়নি। আবার Send 6-Digit Code চাপুন।")

        if not verify_password(entered_otp, saved_otp):
            lock_info = register_failed_attempt(
                OTP_ATTEMPT_TRACKER,
                device_key,
                "otp",
                MAX_OTP_ATTEMPTS,
                OTP_LOCK_SECONDS,
                "৬ সংখ্যার OTP কোড",
            )
            if lock_info["locked"]:
                cursor.execute("UPDATE owner_settings SET otp_code = '', otp_expires_at = 0 WHERE id = 1")
                conn.commit()
            raise HTTPException(
                status_code=429 if lock_info["locked"] else 401,
                detail=lock_info,
            )

        reset_attempt_tracker(OTP_ATTEMPT_TRACKER, device_key, "otp")
        hashed_new_pass = hash_password(new_pass)
        cursor.execute(
            f"UPDATE owner_settings SET username = {p}, password = {p}, otp_code = '', otp_expires_at = 0 WHERE id = 1",
            (new_user, hashed_new_pass),
        )
        conn.commit()
        return {"status": "success", "message": "✅ ভেরিফিকেশন সফল! নতুন Username ও Password সেভ হয়েছে।"}
    finally:
        conn.close()


@app.get("/fishes")
def get_available_fishes():
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, name, price, quantity, is_available, image_url FROM fishes WHERE is_available = 1 AND quantity > 0 ORDER BY id ASC"
        )
        rows = fetch_all_dicts(cursor)
        for item in rows:
            if not item.get("image_url"):
                item["image_url"] = get_default_fish_photo(item["name"])
        return JSONResponse(
            content={"fishes": rows},
            headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"},
        )
    finally:
        conn.close()


@app.get("/admin/fishes")
def get_all_fishes(current_user: str = Depends(verify_owner_token)):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, name, price, quantity, is_available, image_url FROM fishes ORDER BY id ASC"
        )
        rows = fetch_all_dicts(cursor)
        for item in rows:
            if not item.get("image_url"):
                item["image_url"] = get_default_fish_photo(item["name"])
        return JSONResponse(
            content={"fishes": rows},
            headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"},
        )
    finally:
        conn.close()


@app.post("/order")
def place_order(order: OrderRequest, request: Request):
    enforce_rate_limit(
        "order_rl",
        max_requests=30,
        window_seconds=60,
        message="অনেকগুলো অর্ডার রিকোয়েস্ট পাঠানো হয়েছে। কিছুক্ষণ পর চেষ্টা করুন।",
    )

    clean_name = order.customer_name.strip()
    clean_phone = "".join(ch for ch in order.customer_phone if ch.isdigit())

    if not clean_name:
        raise HTTPException(status_code=400, detail="দয়া করে আপনার নাম দিন।")
    if len(clean_phone) != 10:
        raise HTTPException(status_code=400, detail="মোবাইল নম্বর অবশ্যই ঠিক ১০ সংখ্যার হতে হবে।")
    if order.quantity <= 0:
        raise HTTPException(status_code=400, detail="সঠিক পরিমাণ (কেজি) দিন।")

    safe_source = "Keypad Call" if "call" in (order.source or "").lower() else "Smartphone App"
    device_key = get_device_lock_id(request, order.device_id)

    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        like_pattern = f"%{order.fish_name.strip()}%"

        cursor.execute(
            f"SELECT id, name, price, quantity, is_available FROM fishes WHERE name LIKE {p}",
            (like_pattern,),
        )
        fish = cursor.fetchone()

        if not fish or fish[4] == 0 or (fish[3] or 0) <= 0:
            raise HTTPException(
                status_code=404,
                detail=f"{order.fish_name} মাছটি আজ দোকানে উপলব্ধ (Available) নেই।",
            )

        fish_id, matched_name, price_per_kg, available_qty, _ = fish
        if available_qty < order.quantity:
            raise HTTPException(
                status_code=400,
                detail=f"দুঃখিত, স্টকে মাত্র {available_qty} কেজি মাছ আছে।",
            )

        total_price = round(float(price_per_kg) * float(order.quantity), 2)
        new_qty = round(float(available_qty) - float(order.quantity), 2)
        new_available = 0 if new_qty <= 0 else 1

        cursor.execute(
            f"""
            UPDATE fishes
            SET quantity = {p}, is_available = {p}
            WHERE id = {p} AND quantity >= {p} AND is_available = 1
            """,
            (new_qty, new_available, fish_id, order.quantity),
        )
        if cursor.rowcount == 0:
            conn.rollback()
            raise HTTPException(status_code=409, detail="স্টক পরিবর্তন হয়েছে। আবার চেষ্টা করুন।")

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute(
            f"""
            INSERT INTO orders (customer_name, customer_phone, fish_name, quantity, total_price, source, created_at, device_key)
            VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, {p})
            """,
            (
                clean_name,
                clean_phone,
                matched_name,
                order.quantity,
                total_price,
                safe_source,
                now,
                device_key,
            ),
        )

        conn.commit()
        return {
            "status": "success",
            "message": f"{order.quantity} কেজি {matched_name} অর্ডার সফল হয়েছে। মোট দাম ₹{total_price} টাকা।",
            "total_price": total_price,
        }
    except HTTPException:
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"অর্ডার প্রসেস করা যায়নি: {str(e)}")
    finally:
        conn.close()


@app.get("/my-orders")
def get_my_device_orders(request: Request, device_id: str = ""):
    device_key = get_device_lock_id(request, device_id)
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        cursor.execute(
            f"""
            SELECT id, customer_name, customer_phone, fish_name, quantity, total_price, source, created_at
            FROM orders
            WHERE device_key = {p}
            ORDER BY id DESC
            """,
            (device_key,),
        )
        rows = fetch_all_dicts(cursor)
        return JSONResponse(
            content={"orders": rows},
            headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"},
        )
    finally:
        conn.close()


@app.get("/admin/orders")
def get_orders(current_user: str = Depends(verify_owner_token)):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, customer_name, customer_phone, fish_name, quantity, total_price, source, created_at FROM orders ORDER BY id DESC"
        )
        rows = fetch_all_dicts(cursor)
        return JSONResponse(
            content={"orders": rows},
            headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"},
        )
    finally:
        conn.close()


@app.delete("/admin/orders/{order_id}")
def delete_single_order(order_id: int, current_user: str = Depends(verify_owner_token)):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        cursor.execute(f"DELETE FROM orders WHERE id = {p}", (order_id,))
        deleted_count = cursor.rowcount
        conn.commit()
        if deleted_count == 0:
            raise HTTPException(status_code=404, detail="অর্ডারটি খুঁজে পাওয়া যায়নি।")
        return {"status": "success", "message": f"✅ অর্ডার #{order_id} সফলভাবে ডিলিট করা হয়েছে।"}
    except HTTPException:
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"ডিলিট এরর: {str(e)}")
    finally:
        conn.close()


@app.post("/admin/orders/bulk-delete")
def bulk_delete_orders(req: BulkDeleteOrdersRequest, current_user: str = Depends(verify_owner_token)):
    clean_ids = sorted(set(int(oid) for oid in req.order_ids if isinstance(oid, int) and oid > 0))
    if not clean_ids:
        raise HTTPException(status_code=400, detail="ডিলিট করার জন্য অন্তত একটি অর্ডার সিলেক্ট করুন।")

    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        placeholders = ", ".join([p] * len(clean_ids))
        cursor.execute(f"DELETE FROM orders WHERE id IN ({placeholders})", tuple(clean_ids))
        deleted_count = cursor.rowcount
        conn.commit()
        return {"status": "success", "message": f"✅ মোট {deleted_count}টি অর্ডার ডিলিট করা হয়েছে।", "deleted_count": deleted_count}
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"ডিলিট এরর: {str(e)}")
    finally:
        conn.close()


@app.post("/admin/update-fish")
def update_fish(fish: FishUpdateRequest, current_user: str = Depends(verify_owner_token)):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        clean_name = fish.name.strip()
        avail = 1 if fish.quantity > 0 else 0
        final_img = fish.image_url.strip() if fish.image_url and fish.image_url.strip() else get_default_fish_photo(clean_name)

        cursor.execute(f"SELECT id FROM fishes WHERE LOWER(name) = LOWER({p})", (clean_name,))
        existing = cursor.fetchone()
        if existing:
            cursor.execute(
                f"UPDATE fishes SET name = {p}, price = {p}, quantity = {p}, is_available = {p}, image_url = {p} WHERE id = {p}",
                (clean_name, fish.price, fish.quantity, avail, final_img, existing[0]),
            )
        else:
            cursor.execute(
                f"INSERT INTO fishes (name, price, quantity, is_available, image_url) VALUES ({p}, {p}, {p}, {p}, {p})",
                (clean_name, fish.price, fish.quantity, avail, final_img),
            )
        conn.commit()
        return {"status": "success", "message": f"{clean_name} সফলভাবে যোগ/আপডেট হয়েছে।"}
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"ডাটাবেস এরর: {str(e)}")
    finally:
        conn.close()


@app.put("/admin/edit-fish/{fish_id}")
def edit_fish(fish_id: int, fish: FishEditRequest, current_user: str = Depends(verify_owner_token)):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        clean_name = fish.name.strip()
        avail = 1 if fish.quantity > 0 else 0

        if fish.image_url is not None and fish.image_url.strip() != "":
            cursor.execute(
                f"UPDATE fishes SET name = {p}, price = {p}, quantity = {p}, is_available = {p}, image_url = {p} WHERE id = {p}",
                (clean_name, fish.price, fish.quantity, avail, fish.image_url.strip(), fish_id),
            )
        else:
            cursor.execute(
                f"UPDATE fishes SET name = {p}, price = {p}, quantity = {p}, is_available = {p} WHERE id = {p}",
                (clean_name, fish.price, fish.quantity, avail, fish_id),
            )
        conn.commit()
        return {"status": "success", "message": f"{clean_name} আপডেট হয়েছে।"}
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"ডাটাবেস এরর: {str(e)}")
    finally:
        conn.close()


@app.post("/admin/toggle-fish")
def toggle_fish(req: FishToggleRequest, current_user: str = Depends(verify_owner_token)):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        cursor.execute(f"SELECT quantity FROM fishes WHERE id = {p}", (req.fish_id,))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Fish not found")

        current_qty = row[0] or 0
        if req.is_available and current_qty <= 0:
            raise HTTPException(status_code=400, detail="স্টক ০ কেজি! Available করতে আগে স্টক বাড়ান।")

        new_status = 1 if req.is_available else 0
        cursor.execute(f"UPDATE fishes SET is_available = {p} WHERE id = {p}", (new_status, req.fish_id))
        conn.commit()
        return {"status": "success", "is_available": new_status}
    except HTTPException:
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"ডাটাবেস এরর: {str(e)}")
    finally:
        conn.close()
