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
from typing import Optional

import psycopg2
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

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

OWNER_SECURITY_EMAIL = "anandajana8487@gmail.com"
BREVO_API_KEY = os.getenv("BREVO_API_KEY", "").strip()
BREVO_SENDER_EMAIL = os.getenv("BREVO_SENDER_EMAIL", OWNER_SECURITY_EMAIL).strip()
BREVO_SENDER_NAME = os.getenv("BREVO_SENDER_NAME", "Ananda Fish Shop").strip()

SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com").strip()
SMTP_EMAIL = os.getenv("SMTP_EMAIL", OWNER_SECURITY_EMAIL).strip()
SMTP_APP_PASSWORD = os.getenv("SMTP_APP_PASSWORD", "").replace(" ", "").strip()

DEFAULT_IMAGE = "https://commons.wikimedia.org/wiki/Special:FilePath/Labeo_rohita.JPG?width=250"

SAMPLE_FISHES = [
    ("রুই (Rui)", 280.0, 20.0, "https://commons.wikimedia.org/wiki/Special:FilePath/Labeo_rohita.JPG?width=250", 1),
    ("কাতলা (Katla)", 340.0, 15.0, "https://commons.wikimedia.org/wiki/Special:FilePath/Catla_catla.JPG?width=250", 1),
    ("ইলিশ (Hilsa)", 1200.0, 10.0, "https://commons.wikimedia.org/wiki/Special:FilePath/Hilsa_(Tenualosa_ilisha).jpg?width=250", 1),
    ("চিংড়ি (Prawn)", 650.0, 12.0, "https://commons.wikimedia.org/wiki/Special:FilePath/Penaeus_vannamei_01.jpg?width=250", 1),
    ("পাবদা (Pabda)", 450.0, 8.0, "https://commons.wikimedia.org/wiki/Special:FilePath/Ompok_pabda_20020400.jpg?width=250", 1),
    ("ভেটকি (Bhetki)", 550.0, 14.0, "https://commons.wikimedia.org/wiki/Special:FilePath/Lates_calcarifer,_2014-09-19a.jpg?width=250", 1),
]

OTP_STORE = {}


def get_db_connection():
    if USE_POSTGRES:
        return psycopg2.connect(DATABASE_URL, sslmode="require")
    conn = sqlite3.connect(SQLITE_DB_NAME, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def fetch_all_dicts(cursor):
    if USE_POSTGRES:
        columns = [desc[0] for desc in cursor.description]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]
    return [dict(row) for row in cursor.fetchall()]


def ensure_tables_and_seed(conn):
    cursor = conn.cursor()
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
                ("owner", "1234", OWNER_SECURITY_EMAIL),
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
                ("owner", "1234", OWNER_SECURITY_EMAIL),
            )
    conn.commit()


try:
    _init_conn = get_db_connection()
    ensure_tables_and_seed(_init_conn)
    _init_conn.close()
except Exception as e:
    print("Startup DB warning:", e)


class OrderRequest(BaseModel):
    customer_name: str = "Keypad Customer"
    customer_phone: str
    fish_name: str
    quantity: float
    source: str = "Smartphone App"


class FishUpdate(BaseModel):
    name: str
    price: float
    quantity: float
    image_url: Optional[str] = ""


class FishEditById(BaseModel):
    name: str
    price: float
    quantity: float
    image_url: Optional[str] = ""


class ToggleAvailability(BaseModel):
    fish_id: int
    is_available: bool


class OwnerLoginRequest(BaseModel):
    username: str
    password: str


class SendOtpRequest(BaseModel):
    email: Optional[str] = OWNER_SECURITY_EMAIL


class VerifyOtpLoginRequest(BaseModel):
    email: Optional[str] = OWNER_SECURITY_EMAIL
    otp_code: str


class VerifyAndUpdateCredentialsRequest(BaseModel):
    email: Optional[str] = OWNER_SECURITY_EMAIL
    otp_code: str
    new_username: str
    new_password: str


def send_via_brevo_api(recipient_email: str, otp_code: str) -> None:
    api_key = os.getenv("BREVO_API_KEY", BREVO_API_KEY).strip()
    sender_email = os.getenv("BREVO_SENDER_EMAIL", BREVO_SENDER_EMAIL).strip() or OWNER_SECURITY_EMAIL
    sender_name = os.getenv("BREVO_SENDER_NAME", BREVO_SENDER_NAME).strip() or "Ananda Fish Shop"

    text_body = (
        f"আপনার তাজা মাছের দোকানের Owner Login / Security ৬ সংখ্যার কোড হলো: {otp_code}\n"
        f"এই কোডটি ৫ মিনিট পর্যন্ত কার্যকর থাকবে। কোডটি কারও সাথে শেয়ার করবেন না।"
    )
    html_body = (
        f"<div style='font-family: Arial, sans-serif; line-height: 1.6;'>"
        f"<h3>🐟 Fish Shop Security Code</h3>"
        f"<p>আপনার Owner Login / Security ৬ সংখ্যার কোডটি হলো:</p>"
        f"<p style='font-size: 24px; font-weight: bold; letter-spacing: 4px;'>{otp_code}</p>"
        f"<p>এই কোডটি ৫ মিনিট পর্যন্ত কার্যকর থাকবে।</p>"
        f"</div>"
    )

    payload = {
        "sender": {"name": sender_name, "email": sender_email},
        "to": [{"email": recipient_email}],
        "subject": f"🐟 Fish Shop Security Code: {otp_code}",
        "textContent": text_body,
        "htmlContent": html_body,
    }

    req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "api-key": api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "FishShopAPI/1.0",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status not in (200, 201, 202):
                raise RuntimeError(f"Brevo API HTTP {resp.status}")
    except urllib.error.HTTPError as http_err:
        err_body = http_err.read().decode("utf-8", errors="ignore")
        raise RuntimeError(f"Brevo HTTP {http_err.code}: {err_body}")


def send_otp_email(recipient_email: str, otp_code: str) -> tuple[str, Optional[str]]:
    brevo_key = os.getenv("BREVO_API_KEY", BREVO_API_KEY).strip()
    if brevo_key:
        try:
            send_via_brevo_api(recipient_email, otp_code)
            return "brevo", None
        except Exception as exc:
            print(f"[BREVO API ERROR] {exc}")
            return "fallback", str(exc)

    clean_pass = os.getenv("SMTP_APP_PASSWORD", SMTP_APP_PASSWORD).replace(" ", "").strip()
    sender_email = os.getenv("SMTP_EMAIL", SMTP_EMAIL).strip() or OWNER_SECURITY_EMAIL

    if sender_email and clean_pass:
        msg = EmailMessage()
        msg["Subject"] = f"🐟 Fish Shop Security Verification Code: {otp_code}"
        msg["From"] = sender_email
        msg["To"] = recipient_email
        msg.set_content(
            f"আপনার তাজা মাছের দোকানের Owner Username ও Password পরিবর্তনের জন্য ৬ সংখ্যার সিকিউরিটি কোড হলো:\n\n"
            f"{otp_code}\n\n"
            f"এই কোডটি ৫ মিনিট পর্যন্ত কার্যকর থাকবে। আপনি এই অনুরোধ না করে থাকলে ইমেইলটি উপেক্ষা করুন।"
        )

        context = ssl.create_default_context()
        for port, use_ssl in [(587, False), (465, True)]:
            try:
                if use_ssl:
                    with smtplib.SMTP_SSL(SMTP_HOST, port, context=context, timeout=10) as server:
                        server.login(sender_email, clean_pass)
                        server.send_message(msg)
                else:
                    with smtplib.SMTP(SMTP_HOST, port, timeout=10) as server:
                        server.ehlo()
                        server.starttls(context=context)
                        server.ehlo()
                        server.login(sender_email, clean_pass)
                        server.send_message(msg)
                return "smtp", None
            except Exception as exc:
                print(f"[SMTP PORT {port} FAILED] {exc}")

    print(f"\n[FALLBACK OTP] Email: {recipient_email} | 6-Digit OTP Code: {otp_code}\n")
    return "fallback", "Brevo API key missing or network error"


def verify_and_consume_otp(otp_code: str) -> None:
    target_email = OWNER_SECURITY_EMAIL.lower()
    code = (otp_code or "").strip()

    if not code:
        raise HTTPException(status_code=400, detail="৬ সংখ্যার কোড দিন।")

    record = OTP_STORE.get(target_email)
    if not record:
        raise HTTPException(status_code=400, detail="আগে 'Send Code' চেপে কোড তৈরি করুন।")

    if time.time() > record["expires_at"]:
        OTP_STORE.pop(target_email, None)
        raise HTTPException(status_code=400, detail="কোডের মেয়াদ শেষ হয়ে গেছে। আবার নতুন কোড পাঠান।")

    if record["code"] != code:
        raise HTTPException(status_code=400, detail="❌ ভুল ৬ সংখ্যার কোড! সঠিক কোড দিন।")

    OTP_STORE.pop(target_email, None)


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


@app.post("/owner/login")
def owner_login(data: OwnerLoginRequest):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute("SELECT username, password FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=500, detail="Owner settings পাওয়া যায়নি।")

        db_user, db_pass = row[0], row[1]
        if data.username.strip() == db_user and data.password.strip() == db_pass:
            return {
                "status": "success",
                "username": db_user,
                "owner_email": OWNER_SECURITY_EMAIL,
            }
        raise HTTPException(status_code=401, detail="ভুল Username বা Password! আবার চেষ্টা করুন।")
    finally:
        conn.close()


@app.get("/owner/settings")
def get_owner_settings():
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
def send_owner_otp(data: SendOtpRequest):
    target_email = OWNER_SECURITY_EMAIL
    otp_code = f"{random.randint(100000, 999999)}"
    OTP_STORE[target_email.lower()] = {
        "code": otp_code,
        "expires_at": time.time() + 300,
    }

    delivery_mode, detail_err = send_otp_email(target_email, otp_code)

    if delivery_mode in ("brevo", "smtp"):
        return {
            "status": "sent",
            "message": f"✅ {target_email} ঠিকানায় Brevo-এর মাধ্যমে ৬ সংখ্যার কোড পাঠানো হয়েছে! Gmail ইনবক্স বা স্প্যাম ফোল্ডার দেখুন।",
        }

    return {
        "status": "fallback_sent",
        "otp_code": otp_code,
        "message": f"⚠️ ইমেইল ডেলিভারি সমস্যা ({detail_err or 'Check Brevo sender/API key'})। অস্থায়ী ৬ সংখ্যার কোড: {otp_code}",
    }


@app.post("/owner/verify-otp-login")
def verify_otp_login(data: VerifyOtpLoginRequest):
    verify_and_consume_otp(data.otp_code)
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute("SELECT username FROM owner_settings WHERE id = 1")
        row = cursor.fetchone()
        db_user = row[0] if row else "owner"
        return {
            "status": "success",
            "authenticated": True,
            "username": db_user,
            "owner_email": OWNER_SECURITY_EMAIL,
            "message": "✅ কোড ভেরিফাই সফল হয়েছে! Owner Dashboard-এ লগইন হচ্ছে...",
        }
    finally:
        conn.close()


@app.post("/owner/verify-update-credentials")
def verify_and_update_credentials(data: VerifyAndUpdateCredentialsRequest):
    target_email = OWNER_SECURITY_EMAIL
    new_user = data.new_username.strip()
    new_pass = data.new_password.strip()

    if not new_user or not new_pass:
        raise HTTPException(status_code=400, detail="৬ সংখ্যার কোড, নতুন Username এবং Password সবগুলো পূরণ করুন।")

    verify_and_consume_otp(data.otp_code)

    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = "%s" if USE_POSTGRES else "?"
        cursor.execute(
            f"UPDATE owner_settings SET username = {p}, password = {p}, owner_email = {p} WHERE id = 1",
            (new_user, new_pass, target_email),
        )
        conn.commit()
        return {
            "status": "updated",
            "message": "✅ ভেরিফিকেশন সফল হয়েছে এবং নতুন Username ও Password সেভ হয়েছে!",
        }
    finally:
        conn.close()


@app.get("/fishes")
def get_fishes():
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM fishes WHERE is_available = 1 AND quantity > 0 ORDER BY id ASC")
        rows = fetch_all_dicts(cursor)
        return {"fishes": rows}
    finally:
        conn.close()


@app.get("/admin/fishes")
def get_all_admin_fishes():
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM fishes ORDER BY id ASC")
        rows = fetch_all_dicts(cursor)
        return {"fishes": rows}
    finally:
        conn.close()


@app.post("/admin/toggle-fish")
def toggle_fish(data: ToggleAvailability):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = "%s" if USE_POSTGRES else "?"
        cursor.execute(f"SELECT quantity FROM fishes WHERE id = {p}", (data.fish_id,))
        row = cursor.fetchone()
        current_qty = row[0] if row else 0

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
def edit_fish_by_id(fish_id: int, fish: FishEditById):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = "%s" if USE_POSTGRES else "?"
        auto_available = 0 if fish.quantity <= 0 else 1

        if fish.image_url:
            cursor.execute(
                f"UPDATE fishes SET name = {p}, price = {p}, quantity = {p}, image_url = {p}, is_available = {p} WHERE id = {p}",
                (fish.name, fish.price, fish.quantity, fish.image_url, auto_available, fish_id),
            )
        else:
            cursor.execute(
                f"UPDATE fishes SET name = {p}, price = {p}, quantity = {p}, is_available = {p} WHERE id = {p}",
                (fish.name, fish.price, fish.quantity, auto_available, fish_id),
            )
        conn.commit()
        msg = (
            f"{fish.name} আপডেট হয়েছে (স্টক 0 থাকায় অটোমেটিক Unavailable হয়েছে)।"
            if auto_available == 0
            else f"{fish.name}-এর তথ্য সফলভাবে আপডেট হয়েছে!"
        )
        return {"status": "updated", "message": msg}
    finally:
        conn.close()


@app.post("/admin/update-fish")
def update_fish(fish: FishUpdate):
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = "%s" if USE_POSTGRES else "?"
        clean_name = fish.name.strip()
        if not clean_name:
            raise HTTPException(status_code=400, detail="মাছের নাম দিন।")

        img = fish.image_url.strip() if fish.image_url else DEFAULT_IMAGE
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
            (clean_name, fish.price, fish.quantity, img, avail_val),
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
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        p = "%s" if USE_POSTGRES else "?"
        like_pattern = f"%{order.fish_name}%"

        cursor.execute(
            f"SELECT name, price, quantity, is_available FROM fishes WHERE name LIKE {p}",
            (like_pattern,),
        )
        fish = cursor.fetchone()

        if not fish or fish[3] == 0 or fish[2] <= 0:
            raise HTTPException(
                status_code=404,
                detail=f"{order.fish_name} মাছটি আজ দোকানে উপলব্ধ (Available) নেই।",
            )

        matched_name, price_per_kg, available_qty, _ = fish
        if available_qty < order.quantity:
            raise HTTPException(
                status_code=400,
                detail=f"দুঃখিত, স্টকে মাত্র {available_qty} কেজি মাছ আছে।",
            )

        total_price = price_per_kg * order.quantity
        new_qty = available_qty - order.quantity
        new_available = 0 if new_qty <= 0 else 1

        cursor.execute(
            f"UPDATE fishes SET quantity = {p}, is_available = {p} WHERE name = {p}",
            (new_qty, new_available, matched_name),
        )
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute(
            f"""
            INSERT INTO orders (customer_name, customer_phone, fish_name, quantity, total_price, source, created_at)
            VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p})
            """,
            (
                order.customer_name,
                order.customer_phone,
                matched_name,
                order.quantity,
                total_price,
                order.source,
                now,
            ),
        )

        conn.commit()
        return {
            "status": "success",
            "message": f"{order.quantity} কেজি {matched_name} অর্ডার সফল হয়েছে। মোট দাম ₹{total_price} টাকা।",
            "total_price": total_price,
        }
    finally:
        conn.close()


@app.get("/admin/orders")
def get_orders():
    conn = get_db_connection()
    try:
        ensure_tables_and_seed(conn)
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM orders ORDER BY id DESC")
        rows = fetch_all_dicts(cursor)
        return {"orders": rows}
    finally:
        conn.close()
