import base64
import hashlib
import hmac
import json
import os
import random
import smtplib
import sqlite3
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime
from email.message import EmailMessage
from typing import List, Optional

import psycopg2
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

app = FastAPI(title="Smart & Keypad Fish Shop API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SQLITE_DB_NAME = os.path.join(BASE_DIR, "fish_shop_v3.db")
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
USE_POSTGRES = bool(DATABASE_URL)

OWNER_SECURITY_EMAIL = os.getenv("OWNER_SECURITY_EMAIL", "anandajana8487@gmail.com").strip()
BREVO_API_KEY = os.getenv("BREVO_API_KEY", "").strip()
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com").strip()
SMTP_EMAIL = os.getenv("SMTP_EMAIL", OWNER_SECURITY_EMAIL).strip()
SMTP_APP_PASSWORD = os.getenv("SMTP_APP_PASSWORD", "").replace(" ", "").strip()

AUTH_SECRET_KEY = os.getenv("AUTH_SECRET_KEY", "").strip() or os.urandom(32).hex()
TOKEN_TTL_SECONDS = 60 * 60 * 12  # ১২ ঘণ্টা

# সিকিউরিটি সীমা (শুধুমাত্র সংশ্লিষ্ট ডিভাইসের জন্য, রিফ্রেশের পরও DB-তে সংরক্ষিত)
MAX_PASSWORD_WRONG_ATTEMPTS = 3        # ৩ বার ভুল করলেই ওই ডিভাইস লক হবে
PASSWORD_LOCKOUT_SECONDS = 600          # ১০ মিনিট লক
MAX_OTP_WRONG_ATTEMPTS = 2            # ২ বার ভুল OTP দিলেই ওই ডিভাইস লক হবে
OTP_SEND_BLOCK_SECONDS = 900            # ১৫ মিনিট বন্ধ
OTP_TTL_SECONDS = 300                   # ৫ মিনিট

DEFAULT_IMAGE = "https://commons.wikimedia.org/wiki/Special:FilePath/Labeo_rohita.JPG?width=250"
MAX_IMAGE_CHARS = 1_500_000

SAMPLE_FISHES = [
    ("রুই (Rui)", 280.0, 20.0, "https://commons.wikimedia.org/wiki/Special:FilePath/Labeo_rohita.JPG?width=250", 1),
    ("কাতলা (Katla)", 340.0, 15.0, "https://commons.wikimedia.org/wiki/Special:FilePath/Catla_catla.JPG?width=250", 1),
    ("ইলিশ (Hilsa)", 1200.0, 10.0, "https://commons.wikimedia.org/wiki/Special:FilePath/Hilsa_(Tenualosa_ilisha).jpg?width=250", 1),
    ("চিংড়ি (Prawn)", 650.0, 12.0, "https://commons.wikimedia.org/wiki/Special:FilePath/Penaeus_vannamei_01.jpg?width=250", 1),
    ("পাবদা (Pabda)", 450.0, 8.0, "https://commons.wikimedia.org/wiki/Special:FilePath/Ompok_pabda_20020400.jpg?width=250", 1),
    ("ভেটকি (Bhetki)", 550.0, 14.0, "https://commons.wikimedia.org/wiki/Special:FilePath/Lates_calcarifer,_2014-09-19a.jpg?width=250", 1),
]

RATE_LIMIT_STORE = {}


def ph() -> str:
    return "%s" if USE_POSTGRES else "?"


def get_device_lock_id(request: Optional[Request], device_id: Optional[str] = None) -> str:
    clean_dev = (device_id or "").strip()[:80]
    if clean_dev:
        return hashlib.sha256(f"device:{clean_dev}".encode("utf-8")).hexdigest()[:24]

    ip = "unknown"
    ua = "unknown"
    if request is not None:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            ip = forwarded.split(",")[0].strip()
        elif request.client and request.client.host:
            ip = request.client.host
        ua = request.headers.get("user-agent", "unknown")[:120]
    return hashlib.sha256(f"fallback:{ip}|{ua}".encode("utf-8")).hexdigest()[:24]


def hash_password(plain_password: str) -> str:
    salt = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256${salt}${dk.hex()}"


def verify_password(plain_password: str, stored_password: str) -> bool:
    if not stored_password:
        return False
    if stored_password.startswith("pbkdf2_sha256$"):
        parts = stored_password.split("$", 2)
        if len(parts) != 3:
            return False
        _, salt, expected_hex = parts
        dk = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt.encode("utf-8"), 120_000)
        return hmac.compare_digest(dk.hex(), expected_hex)
    return hmac.compare_digest(plain_password, stored_password)


def create_owner_token(username: str) -> str:
    payload = {
        "u": username,
        "role": "owner",
        "exp": int(time.time()) + TOKEN_TTL_SECONDS,
    }
    raw_json = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(raw_json).decode("utf-8").rstrip("=")
    sig = hmac.new(AUTH_SECRET_KEY.encode("utf-8"), payload_b64.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig}"


def verify_owner_token(token: str) -> dict:
    if not token or "." not in token:
        raise HTTPException(status_code=401, detail="অথেনটিকেশন টোকেন অনুপস্থিত বা অবৈধ।")
    payload_b64, sig = token.split(".", 1)
    expected_sig = hmac.new(AUTH_SECRET_KEY.encode("utf-8"), payload_b64.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=401, detail="অবৈধ অথেনটিকেশন টোকেন।")

    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=401, detail="টোকেন ডিকোড করা যায়নি।")

    if payload.get("role") != "owner" or int(payload.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=401, detail="সেশনের মেয়াদ শেষ হয়ে গেছে। আবার লগইন করুন।")

    return payload


def require_owner_auth(authorization: Optional[str] = Header(default=None)) -> dict:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Owner লগইন প্রয়োজন।")
    token = authorization.split(" ", 1)[1].strip()
    return verify_owner_token(token)


def enforce_rate_limit(bucket_key: str, max_requests: int, window_seconds: int, message: str):
    now = time.time()
    timestamps = RATE_LIMIT_STORE.get(bucket_key, [])
    timestamps = [t for t in timestamps if now - t < window_seconds]
    if len(timestamps) >= max_requests:
        raise HTTPException(status_code=429, detail=message)
    timestamps.append(now)
    RATE_LIMIT_STORE[bucket_key] = timestamps


def format_remaining_time(seconds: int) -> str:
    seconds = max(1, int(seconds))
    mins = seconds // 60
    secs = seconds % 60
    if mins > 0:
        return f"{mins} মিনিট {secs} সেকেন্ড"
    return f"{secs} সেকেন্ড"


def get_db_connection():
    if USE_POSTGRES:
        return psycopg2.connect(DATABASE_URL, sslmode="require", connect_timeout=5)
    conn = sqlite3.connect(SQLITE_DB_NAME, check_same_thread=False, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def fetch_all_dicts(cursor):
    if USE_POSTGRES:
        columns = [desc[0] for desc in cursor.description]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]
    return [dict(row) for row in cursor.fetchall()]


def sanitize_image_url(raw_url: Optional[str]) -> str:
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return DEFAULT_IMAGE
    if len(cleaned) > MAX_IMAGE_CHARS:
        raise HTTPException(status_code=400, detail="ছবির সাইজ খুব বড়। ছোট সাইজের ছবি দিন।")
    if cleaned.startswith("data:image/"):
        allowed_prefixes = ("data:image/jpeg;base64,", "data:image/jpg;base64,", "data:image/png;base64,", "data:image/webp;base64,")
        if not cleaned.startswith(allowed_prefixes):
            raise HTTPException(status_code=400, detail="শুধুমাত্র JPG, PNG বা WEBP ছবি অনুমোদিত।")
        return cleaned
    if cleaned.startswith(("https://", "http://")):
        return cleaned
    raise HTTPException(status_code=400, detail="সঠিক ছবির লিংক বা ফাইল দিন।")


def ensure_tables_and_seed(conn):
    cursor = conn.cursor()
    default_pw_hash = hash_password("1234")
    if USE_POSTGRES:
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS fishes (
                id SERIAL PRIMARY KEY,
                name TEXT UNIQUE,
                price REAL,
                quantity REAL,
                image_url TEXT,
                is_available INTEGER DEFAULT 1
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
                created_at TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS owner_settings (
                id INTEGER PRIMARY KEY,
                username TEXT,
                password TEXT,
                owner_email TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_locks (
                device_key TEXT PRIMARY KEY,
                pw_fail_count INTEGER DEFAULT 0,
                pw_locked_until DOUBLE PRECISION DEFAULT 0,
                otp_blocked_until DOUBLE PRECISION DEFAULT 0
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_otps (
                otp_key TEXT PRIMARY KEY,
                code TEXT,
                expires_at DOUBLE PRECISION,
                wrong_attempts INTEGER DEFAULT 0,
                device_key TEXT
            )
        """)
        cursor.execute("SELECT COUNT(*) FROM fishes")
        if cursor.fetchone()[0] == 0:
            cursor.executemany(
                "INSERT INTO fishes (name, price, quantity, image_url, is_available) VALUES (%s, %s, %s, %s, %s) ON CONFLICT (name) DO NOTHING",
                SAMPLE_FISHES,
            )
        cursor.execute("SELECT COUNT(*) FROM owner_settings")
        if cursor.fetchone()[0] == 0:
            cursor.execute(
                "INSERT INTO owner_settings (id, username, password, owner_email) VALUES (1, %s, %s, %s)",
                ("owner", default_pw_hash, OWNER_SECURITY_EMAIL),
            )
    else:
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS fishes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE,
                price REAL,
                quantity REAL,
                image_url TEXT,
                is_available INTEGER DEFAULT 1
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
                created_at TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS owner_settings (
                id INTEGER PRIMARY KEY,
                username TEXT,
                password TEXT,
                owner_email TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_locks (
                device_key TEXT PRIMARY KEY,
                pw_fail_count INTEGER DEFAULT 0,
                pw_locked_until REAL DEFAULT 0,
                otp_blocked_until REAL DEFAULT 0
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_otps (
                otp_key TEXT PRIMARY KEY,
                code TEXT,
                expires_at REAL,
                wrong_attempts INTEGER DEFAULT 0,
                device_key TEXT
            )
        """)
        cursor.execute("SELECT COUNT(*) FROM fishes")
        if cursor.fetchone()[0] == 0:
            cursor.executemany(
                "INSERT INTO fishes (name, price, quantity, image_url, is_available) VALUES (?, ?, ?, ?, ?)",
                SAMPLE_FISHES,
            )
        cursor.execute("SELECT COUNT(*) FROM owner_settings")
        if cursor.fetchone()[0] == 0:
            cursor.execute(
                "INSERT INTO owner_settings (id, username, password, owner_email) VALUES (1, ?, ?, ?)",
                ("owner", default_pw_hash, OWNER_SECURITY_EMAIL),
            )
    conn.commit()


def get_lock_row(conn, device_key: str) -> dict:
    p = ph()
    cursor = conn.cursor()
    cursor.execute(
        f"SELECT device_key, pw_fail_count, pw_locked_until, otp_blocked_until FROM security_locks WHERE device_key = {p}",
        (device_key,),
    )
    row = cursor.fetchone()
    if not row:
        return {
            "device_key": device_key,
            "pw_fail_count": 0,
            "pw_locked_until": 0.0,
            "otp_blocked_until": 0.0,
        }
    return {
        "device_key": row[0],
        "pw_fail_count": int(row[1] or 0),
        "pw_locked_until": float(row[2] or 0.0),
        "otp_blocked_until": float(row[3] or 0.0),
    }


def upsert_lock_row(conn, device_key: str, pw_fail_count: int, pw_locked_until: float, otp_blocked_until: float):
    p = ph()
    cursor = conn.cursor()
    if USE_POSTGRES:
        cursor.execute(
            f"""
            INSERT INTO security_locks (device_key, pw_fail_count, pw_locked_until, otp_blocked_until)
            VALUES ({p}, {p}, {p}, {p})
            ON CONFLICT (device_key) DO UPDATE SET
                pw_fail_count = EXCLUDED.pw_fail_count,
                pw_locked_until = EXCLUDED.pw_locked_until,
                otp_blocked_until = EXCLUDED.otp_blocked_until
            """,
            (device_key, pw_fail_count, pw_locked_until, otp_blocked_until),
        )
    else:
        cursor.execute(
            f"""
            INSERT INTO security_locks (device_key, pw_fail_count, pw_locked_until, otp_blocked_until)
            VALUES ({p}, {p}, {p}, {p})
            ON CONFLICT(device_key) DO UPDATE SET
                pw_fail_count = excluded.pw_fail_count,
                pw_locked_until = excluded.pw_locked_until,
                otp_blocked_until = excluded.otp_blocked_until
            """,
            (device_key, pw_fail_count, pw_locked_until, otp_blocked_until),
        )
    conn.commit()


def get_device_lock_times(conn, device_key: str) -> tuple[int, int]:
    now = time.time()
    rec = get_lock_row(conn, device_key)
    pw_until = rec["pw_locked_until"]
    otp_until = rec["otp_blocked_until"]
    changed = False

    if pw_until > 0 and pw_until <= now:
        pw_until = 0.0
        rec["pw_fail_count"] = 0
        rec["pw_locked_until"] = 0.0
        changed = True

    if otp_until > 0 and otp_until <= now:
        otp_until = 0.0
        rec["otp_blocked_until"] = 0.0
        changed = True

    if changed:
        upsert_lock_row(conn, device_key, rec["pw_fail_count"], rec["pw_locked_until"], rec["otp_blocked_until"])

    pw_rem = int(pw_until - now) if pw_until > now else 0
    otp_rem = int(otp_until - now) if otp_until > now else 0
    return pw_rem, otp_rem


def check_password_lockout(conn, device_key: str):
    pw_rem, _ = get_device_lock_times(conn, device_key)
    if pw_rem > 0:
        rem_text = format_remaining_time(pw_rem)
        raise HTTPException(
            status_code=429,
            detail={
                "message": f"এই ডিভাইস থেকে ৩ বার ভুল Username/Password দেওয়া হয়েছে! {rem_text} পর আবার চেষ্টা করুন।",
                "locked": True,
                "retry_after": pw_rem,
            },
        )


def record_wrong_password_attempt(conn, device_key: str):
    now = time.time()
    rec = get_lock_row(conn, device_key)
    if rec["pw_locked_until"] > 0 and rec["pw_locked_until"] <= now:
        rec["pw_fail_count"] = 0
        rec["pw_locked_until"] = 0.0

    new_count = rec["pw_fail_count"] + 1
    if new_count >= MAX_PASSWORD_WRONG_ATTEMPTS:
        locked_until = now + PASSWORD_LOCKOUT_SECONDS
        upsert_lock_row(conn, device_key, new_count, locked_until, rec["otp_blocked_until"])
        rem_text = format_remaining_time(PASSWORD_LOCKOUT_SECONDS)
        raise HTTPException(
            status_code=429,
            detail={
                "message": f"এই ডিভাইস থেকে ৩ বার ভুল Username/Password দেওয়া হয়েছে! {rem_text} এই ডিভাইসে লগইন বন্ধ থাকবে।",
                "locked": True,
                "retry_after": PASSWORD_LOCKOUT_SECONDS,
            },
        )

    upsert_lock_row(conn, device_key, new_count, 0.0, rec["otp_blocked_until"])
    remaining_tries = MAX_PASSWORD_WRONG_ATTEMPTS - new_count
    raise HTTPException(
        status_code=401,
        detail={
            "message": f"ভুল Username বা Password! আর {remaining_tries} বার চেষ্টা করতে পারবেন (৩ বার ভুল হলে এই ডিভাইসে লগইন বন্ধ হয়ে যাবে)।",
            "locked": False,
            "remaining_tries": remaining_tries,
        },
    )


def clear_password_attempts(conn, device_key: str):
    rec = get_lock_row(conn, device_key)
    upsert_lock_row(conn, device_key, 0, 0.0, rec["otp_blocked_until"])


def check_otp_device_lockout(conn, device_key: str):
    _, otp_rem = get_device_lock_times(conn, device_key)
    if otp_rem > 0:
        rem_text = format_remaining_time(otp_rem)
        raise HTTPException(
            status_code=429,
            detail={
                "message": f"OTP ২ বার ভুল এন্ট্রি করায় এই ডিভাইস থেকে {rem_text} পর্যন্ত ইমেইলে OTP পাঠানো ও এন্ট্রি করা বন্ধ থাকবে।",
                "locked": True,
                "retry_after": otp_rem,
            },
        )


def block_otp_sending_for_device(conn, device_key: str):
    rec = get_lock_row(conn, device_key)
    blocked_until = time.time() + OTP_SEND_BLOCK_SECONDS
    upsert_lock_row(conn, device_key, rec["pw_fail_count"], rec["pw_locked_until"], blocked_until)


def clear_otp_device_lockout(conn, device_key: str):
    rec = get_lock_row(conn, device_key)
    upsert_lock_row(conn, device_key, rec["pw_fail_count"], rec["pw_locked_until"], 0.0)


def save_otp_record(conn, otp_key: str, code: str, expires_at: float, wrong_attempts: int, device_key: str):
    p = ph()
    cursor = conn.cursor()
    if USE_POSTGRES:
        cursor.execute(
            f"""
            INSERT INTO security_otps (otp_key, code, expires_at, wrong_attempts, device_key)
            VALUES ({p}, {p}, {p}, {p}, {p})
            ON CONFLICT (otp_key) DO UPDATE SET
                code = EXCLUDED.code,
                expires_at = EXCLUDED.expires_at,
                wrong_attempts = EXCLUDED.wrong_attempts,
                device_key = EXCLUDED.device_key
            """,
            (otp_key, code, expires_at, wrong_attempts, device_key),
        )
    else:
        cursor.execute(
            f"""
            INSERT INTO security_otps (otp_key, code, expires_at, wrong_attempts, device_key)
            VALUES ({p}, {p}, {p}, {p}, {p})
            ON CONFLICT(otp_key) DO UPDATE SET
                code = excluded.code,
                expires_at = excluded.expires_at,
                wrong_attempts = excluded.wrong_attempts,
                device_key = excluded.device_key
            """,
            (otp_key, code, expires_at, wrong_attempts, device_key),
        )
    conn.commit()


def get_otp_record(conn, otp_key: str) -> Optional[dict]:
    p = ph()
    cursor = conn.cursor()
    cursor.execute(
        f"SELECT otp_key, code, expires_at, wrong_attempts, device_key FROM security_otps WHERE otp_key = {p}",
        (otp_key,),
    )
    row = cursor.fetchone()
    if not row:
        return None
    return {
        "otp_key": row[0],
        "code": str(row[1]),
        "expires_at": float(row[2] or 0.0),
        "wrong_attempts": int(row[3] or 0),
        "device_key": row[4] or "",
    }


def delete_otp_record(conn, otp_key: str):
    p = ph()
    cursor = conn.cursor()
    cursor.execute(f"DELETE FROM security_otps WHERE otp_key = {p}", (otp_key,))
    conn.commit()


@app.on_event("startup")
def on_startup_init_db():
    # পোর্ট বাইন্ডিং আটকে না রাখার জন্য স্টার্টআপে ব্লকিং DB কল রাখা হয়নি;
    # প্রথম API কল বা রিকোয়েস্টেই ensure_tables_and_seed(conn) টেবিল তৈরি করে নেবে।
    pass


class OrderRequest(BaseModel):
    customer_name: str = Field(default="Customer", min_length=1, max_length=100)
    customer_phone: str = Field(min_length=10, max_length=15)
    fish_name: str = Field(min_length=1, max_length=120)
    quantity: float = Field(gt=0, le=500)
    source: str = Field(default="Smartphone App", max_length=50)


class FishUpdate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    price: float = Field(gt=0, le=100000)
    quantity: float = Field(ge=0, le=10000)
    image_url: Optional[str] = ""


class FishEditById(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    price: float = Field(gt=0, le=100000)
    quantity: float = Field(ge=0, le=10000)
    image_url: Optional[str] = None


class ToggleAvailability(BaseModel):
    fish_id: int = Field(gt=0)
    is_available: bool


class OwnerLoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=200)
    device_id: Optional[str] = ""


class SendOtpRequest(BaseModel):
    email: Optional[str] = OWNER_SECURITY_EMAIL
    device_id: Optional[str] = ""


class VerifyOtpLoginRequest(BaseModel):
    email: Optional[str] = OWNER_SECURITY_EMAIL
    otp_code: str = Field(min_length=1, max_length=6)
    device_id: Optional[str] = ""


class VerifyAndUpdateCredentialsRequest(BaseModel):
    email: Optional[str] = OWNER_SECURITY_EMAIL
    otp_code: str = Field(min_length=1, max_length=6)
    new_username: str = Field(min_length=2, max_length=80)
    new_password: str = Field(min_length=4, max_length=200)
    device_id: Optional[str] = ""


class BulkDeleteOrdersRequest(BaseModel):
    order_ids: List[int] = Field(min_length=1, max_length=200)


def send_otp_email(recipient_email: str, otp_code: str) -> bool:
    sender_email = os.getenv("SMTP_EMAIL", SMTP_EMAIL).strip() or OWNER_SECURITY_EMAIL
    brevo_key = os.getenv("BREVO_API_KEY", BREVO_API_KEY).strip()

    email_subject = f"🐟 Fish Shop Security Verification Code: {otp_code}"
    email_text = (
        f"আপনার তাজা মাছের দোকানের Owner লগইন / পাসওয়ার্ড পরিবর্তনের জন্য ৬ সংখ্যার সিকিউরিটি কোড হলো:\n\n"
        f"{otp_code}\n\n"
        f"এই কোডটি ৫ মিনিট পর্যন্ত কার্যকর থাকবে। আপনি এই অনুরোধ না করে থাকলে ইমেইলটি উপেক্ষা করুন।"
    )

    if brevo_key:
        payload = {
            "sender": {"name": "Ananda Fish Shop", "email": sender_email},
            "to": [{"email": recipient_email}],
            "subject": email_subject,
            "textContent": email_text,
        }
        req = urllib.request.Request(
            "https://api.brevo.com/v3/smtp/email",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "accept": "application/json",
                "api-key": brevo_key,
                "content-type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status in (200, 201, 202):
                    return True
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")
            raise RuntimeError(f"Brevo API Error ({e.code}): {err_body}")

    clean_pass = os.getenv("SMTP_APP_PASSWORD", SMTP_APP_PASSWORD).replace(" ", "").strip()
    if not sender_email or not clean_pass:
        print(f"\n[DEV MODE OTP] Email: {recipient_email} | 6-Digit OTP Code: {otp_code}\n")
        return False

    msg = EmailMessage()
    msg["Subject"] = email_subject
    msg["From"] = sender_email
    msg["To"] = recipient_email
    msg.set_content(email_text)

    try:
        context = ssl.create_default_context()
        with smtplib.SMTP_SSL(SMTP_HOST, 465, context=context, timeout=15) as server:
            server.login(sender_email, clean_pass)
            server.send_message(msg)
        return True
    except Exception:
        with smtplib.SMTP(SMTP_HOST, 587, timeout=15) as server:
            server.starttls()
            server.login(sender_email, clean_pass)
            server.send_message(msg)
        return True


def handle_otp_mismatch(conn, rec: dict, device_key: str, otp_key: str):
    wrong_count = rec["wrong_attempts"] + 1

    if wrong_count < MAX_OTP_WRONG_ATTEMPTS:
        save_otp_record(conn, otp_key, rec["code"], rec["expires_at"], wrong_count, device_key)
        remaining_otp_tries = MAX_OTP_WRONG_ATTEMPTS - wrong_count
        raise HTTPException(
            status_code=400,
            detail={
                "message": f"ভুল ৬ সংখ্যার কোড! আর {remaining_otp_tries} বার সঠিক কোড এন্ট্রি করতে পারবেন।",
                "locked": False,
            },
        )

    delete_otp_record(conn, otp_key)
    block_otp_sending_for_device(conn, device_key)
    rem_text = format_remaining_time(OTP_SEND_BLOCK_SECONDS)
    raise HTTPException(
        status_code=429,
        detail={
            "message": f"OTP ২ বার ভুল এন্ট্রি করা হয়েছে! শুধুমাত্র এই ডিভাইস থেকে {rem_text} পর্যন্ত ইমেইলে OTP পাঠানো ও এন্ট্রি করা বন্ধ থাকবে।",
            "locked": True,
            "retry_after": OTP_SEND_BLOCK_SECONDS,
        },
    )


@app.get("/")
def serve_index():
    index_path = os.path.join(BASE_DIR, "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return {"status": "running", "database_mode": "postgresql" if USE_POSTGRES else "sqlite"}


@app.get("/admin")
def serve_admin():
    admin_path = os.path.join(BASE_DIR, "admin.html")
    if os.path.exists(admin_path):
        return FileResponse(admin_path)
    raise HTTPException(status_code=404, detail="admin.html পাওয়া যায়নি")


@app.get("/index.html")
def serve_index_html():
    return serve_index()


@app.get("/admin.html")
def serve_admin_html():
    return serve_admin()


@app.get("/health")
def health_check():
    return {"status": "ok", "database_mode": "postgresql" if USE_POSTGRES else "sqlite"}


@app.get("/owner/lock-status")
def owner_lock_status(request: Request, device_id: str = ""):
    device_key = get_device_lock_id(request, device_id)
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        pw_rem, otp_rem = get_device_lock_times(conn, device_key)
        return {
            "password_locked": pw_rem > 0,
            "password_retry_after": pw_rem,
            "otp_locked": otp_rem > 0,
            "otp_retry_after": otp_rem,
        }
    finally:
        conn.close()


@app.post("/owner/login")
def owner_login(data: OwnerLoginRequest, request: Request):
    clean_user = data.username.strip()
    device_key = get_device_lock_id(request, data.device_id)

    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        check_password_lockout(conn, device_key)

        cursor = conn.cursor()
        p = ph()
        cursor.execute("SELECT username, password FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=500, detail="Owner settings পাওয়া যায়নি।")

        db_user, db_pass = row[0], row[1]
        if clean_user == db_user and verify_password(data.password.strip(), db_pass):
            if not db_pass.startswith("pbkdf2_sha256$"):
                new_hash = hash_password(data.password.strip())
                cursor.execute(f"UPDATE owner_settings SET password = {p} WHERE id = 1", (new_hash,))
                conn.commit()

            clear_password_attempts(conn, device_key)
            token = create_owner_token(db_user)
            return {
                "status": "success",
                "username": db_user,
                "owner_email": OWNER_SECURITY_EMAIL,
                "token": token,
            }

        record_wrong_password_attempt(conn, device_key)
    finally:
        conn.close()


@app.get("/owner/settings")
def get_owner_settings(_auth: dict = Depends(require_owner_auth)):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute("SELECT username FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        return {
            "username": row[0] if row else "owner",
            "owner_email": OWNER_SECURITY_EMAIL,
        }
    finally:
        conn.close()


@app.post("/owner/send-otp")
def send_owner_otp(data: SendOtpRequest, request: Request):
    device_key = get_device_lock_id(request, data.device_id)
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        check_otp_device_lockout(conn, device_key)

        enforce_rate_limit(
            f"send_otp_rl:{device_key}",
            max_requests=5,
            window_seconds=300,
            message="৫ মিনিটে সর্বোচ্চ ৫টি OTP পাঠানো যায়। কিছুক্ষণ পর আবার চেষ্টা করুন।",
        )

        target_email = OWNER_SECURITY_EMAIL
        otp_code = f"{random.randint(100000, 999999)}"
        otp_key = f"{target_email.lower()}:{device_key}"
        save_otp_record(
            conn=conn,
            otp_key=otp_key,
            code=otp_code,
            expires_at=time.time() + OTP_TTL_SECONDS,
            wrong_attempts=0,
            device_key=device_key,
        )
    finally:
        conn.close()

    try:
        sent_via_email = send_otp_email(target_email, otp_code)
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"ইমেইল পাঠানো যায়নি (Render-এ BREVO_API_KEY সেট করুন): {str(e)}",
        )

    if sent_via_email:
        return {
            "status": "sent",
            "message": "✅ আপনার নির্ধারিত ইমেইলে ৬ সংখ্যার কোড পাঠানো হয়েছে! Gmail ইনবক্স বা স্প্যাম ফোল্ডার দেখুন।",
        }
    return {
        "status": "dev_sent",
        "message": "✅ OTP তৈরি হয়েছে! Render-এ BREVO_API_KEY সেট করলে সরাসরি Gmail-এ যাবে।",
    }


@app.post("/owner/verify-otp-login")
def verify_otp_login(data: VerifyOtpLoginRequest, request: Request):
    target_email = OWNER_SECURITY_EMAIL
    code = data.otp_code.strip()
    device_key = get_device_lock_id(request, data.device_id)
    otp_key = f"{target_email.lower()}:{device_key}"

    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        check_otp_device_lockout(conn, device_key)

        record = get_otp_record(conn, otp_key)
        if not record:
            raise HTTPException(status_code=400, detail="আগে 'Send Code' চেপে আপনার ইমেইলে কোড পাঠান।")

        if time.time() > record["expires_at"]:
            delete_otp_record(conn, otp_key)
            raise HTTPException(status_code=400, detail="কোডের মেয়াদ শেষ হয়ে গেছে। আবার নতুন কোড পাঠান।")

        if not hmac.compare_digest(record["code"], code):
            handle_otp_mismatch(conn, record, device_key, otp_key)

        delete_otp_record(conn, otp_key)
        clear_otp_device_lockout(conn, device_key)

        cursor = conn.cursor()
        cursor.execute("SELECT username FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        owner_username = row[0] if row else "owner"

        token = create_owner_token(owner_username)
        return {
            "status": "success",
            "username": owner_username,
            "token": token,
            "message": "✅ ভেরিফিকেশন ও লগইন সফল হয়েছে!",
        }
    finally:
        conn.close()


@app.post("/owner/verify-update-credentials")
def verify_and_update_credentials(
    data: VerifyAndUpdateCredentialsRequest,
    request: Request,
    _auth: dict = Depends(require_owner_auth),
):
    target_email = OWNER_SECURITY_EMAIL
    code = data.otp_code.strip()
    new_user = data.new_username.strip()
    new_pass = data.new_password.strip()
    device_key = get_device_lock_id(request, data.device_id)
    otp_key = f"{target_email.lower()}:{device_key}"

    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        check_otp_device_lockout(conn, device_key)

        if not code or not new_user or not new_pass:
            raise HTTPException(status_code=400, detail="৬ সংখ্যার কোড, নতুন Username এবং Password সবগুলো পূরণ করুন।")

        record = get_otp_record(conn, otp_key)
        if not record:
            raise HTTPException(status_code=400, detail="আগে 'Send 6-Digit Code' চেপে আপনার ইমেইলে কোড পাঠান।")

        if time.time() > record["expires_at"]:
            delete_otp_record(conn, otp_key)
            raise HTTPException(status_code=400, detail="কোডের মেয়াদ শেষ হয়ে গেছে। আবার নতুন কোড পাঠান।")

        if not hmac.compare_digest(record["code"], code):
            handle_otp_mismatch(conn, record, device_key, otp_key)

        hashed_pass = hash_password(new_pass)
        cursor = conn.cursor()
        p = ph()
        cursor.execute(
            f"UPDATE owner_settings SET username = {p}, password = {p}, owner_email = {p} WHERE id = 1",
            (new_user, hashed_pass, target_email),
        )
        conn.commit()
        delete_otp_record(conn, otp_key)
        clear_otp_device_lockout(conn, device_key)
        return {
            "status": "updated",
            "message": "✅ ভেরিফিকেশন সফল হয়েছে এবং নতুন Username ও Password নিরাপদে সেভ হয়েছে!",
        }
    finally:
        conn.close()


@app.get("/fishes")
def get_fishes():
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute("SELECT id, name, price, quantity, image_url, is_available FROM fishes WHERE is_available = 1 AND quantity > 0 ORDER BY id ASC")
        rows = fetch_all_dicts(cursor)
        return {"fishes": rows}
    finally:
        conn.close()


@app.get("/admin/fishes")
def get_all_admin_fishes(_auth: dict = Depends(require_owner_auth)):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute("SELECT id, name, price, quantity, image_url, is_available FROM fishes ORDER BY id ASC")
        rows = fetch_all_dicts(cursor)
        return {"fishes": rows}
    finally:
        conn.close()


@app.post("/admin/toggle-fish")
def toggle_fish(data: ToggleAvailability, _auth: dict = Depends(require_owner_auth)):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        cursor.execute(f"SELECT quantity FROM fishes WHERE id = {p}", (data.fish_id,))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="মাছটি পাওয়া যায়নি।")
        current_qty = row[0] or 0

        if data.is_available and current_qty <= 0:
            raise HTTPException(
                status_code=400,
                detail="স্টক 0 কেজি থাকায় মাছটি Available করা যাচ্ছে না। আগে স্টক বাড়ান।",
            )

        status_val = 1 if data.is_available else 0
        cursor.execute(
            f"UPDATE fishes SET is_available = {p} WHERE id = {p}",
            (status_val, data.fish_id),
        )
        conn.commit()
        return {"status": "success", "is_available": data.is_available}
    finally:
        conn.close()


@app.put("/admin/edit-fish/{fish_id}")
def edit_fish_by_id(fish_id: int, fish: FishEditById, _auth: dict = Depends(require_owner_auth)):
    clean_name = fish.name.strip()
    if not clean_name:
        raise HTTPException(status_code=400, detail="মাছের নাম দিন।")

    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        auto_available = 0 if fish.quantity <= 0 else 1

        if fish.image_url is not None and fish.image_url.strip():
            safe_img = sanitize_image_url(fish.image_url)
            cursor.execute(
                f"UPDATE fishes SET name = {p}, price = {p}, quantity = {p}, image_url = {p}, is_available = {p} WHERE id = {p}",
                (clean_name, fish.price, fish.quantity, safe_img, auto_available, fish_id),
            )
        else:
            cursor.execute(
                f"UPDATE fishes SET name = {p}, price = {p}, quantity = {p}, is_available = {p} WHERE id = {p}",
                (clean_name, fish.price, fish.quantity, auto_available, fish_id),
            )
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="মাছটি পাওয়া যায়নি।")
        conn.commit()
        msg = (
            f"{clean_name} আপডেট হয়েছে (স্টক 0 থাকায় অটোমেটিক Unavailable হয়েছে)।"
            if auto_available == 0
            else f"{clean_name}-এর তথ্য সফলভাবে আপডেট হয়েছে!"
        )
        return {"status": "updated", "message": msg}
    finally:
        conn.close()


@app.post("/admin/update-fish")
def update_fish(fish: FishUpdate, _auth: dict = Depends(require_owner_auth)):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        clean_name = fish.name.strip()
        if not clean_name:
            raise HTTPException(status_code=400, detail="মাছের নাম দিন।")

        safe_img = sanitize_image_url(fish.image_url)
        avail_val = 0 if fish.quantity <= 0 else 1

        cursor.execute(
            f"""
            INSERT INTO fishes (name, price, quantity, image_url, is_available)
            VALUES ({p}, {p}, {p}, {p}, {p})
            ON CONFLICT(name) DO UPDATE SET
                price = EXCLUDED.price,
                quantity = EXCLUDED.quantity,
                image_url = EXCLUDED.image_url,
                is_available = EXCLUDED.is_available
            """,
            (clean_name, fish.price, fish.quantity, safe_img, avail_val),
        )

        conn.commit()
        return {"status": "updated", "message": f"{clean_name} যোগ/আপডেট করা হয়েছে।"}
    except HTTPException:
        raise
    except Exception as e:
        conn.rollback()
        return JSONResponse(status_code=500, content={"detail": str(e)})
    finally:
        conn.close()


@app.post("/order")
def place_order(order: OrderRequest):
    enforce_rate_limit("order_rl", max_requests=30, window_seconds=60, message="অনেকগুলো অর্ডার রিকোয়েস্ট পাঠানো হয়েছে। কিছুক্ষণ পর চেষ্টা করুন।")

    clean_name = order.customer_name.strip()
    clean_phone = "".join(ch for ch in order.customer_phone if ch.isdigit())

    if not clean_name:
        raise HTTPException(status_code=400, detail="দয়া করে আপনার নাম দিন।")
    if len(clean_phone) != 10:
        raise HTTPException(status_code=400, detail="মোবাইল নম্বর অবশ্যই ঠিক ১০ সংখ্যার হতে হবে।")
    if order.quantity <= 0:
        raise HTTPException(status_code=400, detail="সঠিক পরিমাণ (কেজি) দিন।")

    source_text = (order.source or "").lower()

if "voice" in source_text:
    safe_source = "AI Voice"
elif "call" in source_text:
    safe_source = "Keypad Call"
else:
    safe_source = "Smartphone App"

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
            INSERT INTO orders (customer_name, customer_phone, fish_name, quantity, total_price, source, created_at)
            VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p})
            """,
            (
                clean_name,
                clean_phone,
                matched_name,
                order.quantity,
                total_price,
                safe_source,
                now,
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


@app.get("/admin/orders")
def get_orders(_auth: dict = Depends(require_owner_auth)):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM orders ORDER BY id DESC")
        rows = fetch_all_dicts(cursor)
        return {"orders": rows}
    finally:
        conn.close()


@app.delete("/admin/orders/{order_id}")
def delete_single_order(order_id: int, _auth: dict = Depends(require_owner_auth)):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        cursor.execute(f"SELECT id FROM orders WHERE id = {p}", (order_id,))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="অর্ডারটি পাওয়া যায়নি।")

        cursor.execute(f"DELETE FROM orders WHERE id = {p}", (order_id,))
        conn.commit()
        return {
            "status": "deleted",
            "deleted_count": 1,
            "message": f"অর্ডার #{order_id} ডিলিট করা হয়েছে।",
        }
    finally:
        conn.close()


@app.post("/admin/orders/bulk-delete")
def bulk_delete_orders(payload: BulkDeleteOrdersRequest, _auth: dict = Depends(require_owner_auth)):
    clean_ids = [int(oid) for oid in (payload.order_ids or []) if int(oid) > 0]
    if not clean_ids:
        raise HTTPException(status_code=400, detail="ডিলিট করার জন্য অন্তত একটি অর্ডার সিলেক্ট করুন।")

    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = ph()
        placeholders = ", ".join([p] * len(clean_ids))
        cursor.execute(f"DELETE FROM orders WHERE id IN ({placeholders})", tuple(clean_ids))
        deleted_rows = cursor.rowcount
        conn.commit()
        return {
            "status": "deleted",
            "deleted_count": deleted_rows if deleted_rows is not None and deleted_rows >= 0 else len(clean_ids),
            "message": "নির্বাচিত অর্ডারগুলো ডিলিট করা হয়েছে।",
        }
    finally:
        conn.close()
