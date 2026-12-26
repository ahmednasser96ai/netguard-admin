#!/usr/bin/env python3
"""
NetGuard (حارس الشبكة) — Sole-Admin Home Router Monitor & Control Server.

Zero-dependency Python 3.12 backend:
- Bilingual AR/EN support (persisted language preference + bilingual CSV export)
- SQLite persistence (netguard.db) including daily consumption trend history
- Sole-admin authentication using scrypt + random salt + HttpOnly session cookie
- Active sessions list & revoke-other-sessions control
- Brute-force lockout protection + idle auto-lock timeout + CSP/Origin checks
- Anti-self-lockout protection for admin-protected devices
- Manual device reservation, safe device deletion, Wake-on-LAN magic packet
- Group default speed/quota policies (bulk apply)
- Network diagnostics (Gateway / DNS / Internet latency test)
- Full transactional JSON backup & restore
- Modular router adapters (Demo, Read-only ARP scan, OpenWrt, MikroTik, WE/ZTE/TP-Link templates)
- Serves offline-capable bilingual web UI from ./web/
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import io
import json
import mimetypes
import random
import re
import secrets
import socket
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from adapters import build_adapter, normalize_mac, validate_ip, validate_mac


BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
DEFAULT_DB = BASE_DIR / "netguard.db"

SESSION_COOKIE = "netguard_session"
DB_LOCK = threading.RLock()

DNS_PROFILES: Dict[str, str] = {
    "isp": "Auto (ISP DNS)",
    "cloudflare": "1.1.1.1 / 1.0.0.1",
    "adguard": "94.140.14.14 / 94.140.15.15",
    "family": "1.1.1.3 / 1.0.0.3",
    "custom": "1.1.1.1 / 8.8.8.8",
}

DEFAULT_SETTINGS: Dict[str, Any] = {
    "language": "ar",
    "isp_name": "WE Space — 250 GB",
    "package_gb": 250.0,
    "contracted_down_mbps": 30.0,
    "contracted_up_mbps": 3.0,
    "days_elapsed_in_cycle": 25,
    "days_in_cycle": 30,
    "renewal_day": 1,
    "monthly_budget_alert_pct": 80,
    "quarantine_new_devices": True,
    "notify_quota_80": True,
    "notify_new_device": True,
    "notify_speed_drop": True,
    "active_scene": "normal",
    "router_adapter": "demo",
    "gateway_ip": "192.168.1.1",
    "wifi_ssid": "Home_Fiber_5G",
    "wifi_channel": "Auto (36 / 6)",
    "guest_wifi_enabled": True,
    "guest_ssid": "Home_Guests",
    "guest_wifi_password": "",
    "guest_wifi_expiry_hours": 24,
    "dns_profile": "adguard",
    "dns_server": "94.140.14.14 / 94.140.15.15",
    "auto_lock_minutes": 15,
}

SEED_DEVICES = [
    ("dev-1", "لابتوب الأدمن (جهازك)", "ADMIN-LAPTOP", "laptop", "admin", "192.168.1.2", "A4:83:E7:12:4C:01", "5GHz", -42, 1, "active", 1, 1, 4.5, 0.9, 0.0, 0.0, 1.4, 0.0, 24.6, 0.0, "notify", 0, "جهاز الأدمن الرئيسي — محمي من الفصل أو الحظر."),
    ("dev-2", "آيفون الأدمن", "iPhone-Admin", "phone", "admin", "192.168.1.10", "D8:BB:2C:71:9A:02", "5GHz", -48, 1, "active", 1, 1, 1.1, 0.25, 0.0, 0.0, 0.55, 0.0, 11.2, 0.0, "notify", 0, "موبايل الأدمن الشخصي."),
    ("dev-3", "تلفزيون الصالة (Smart TV)", "Samsung-QLED", "tv", "family", "192.168.1.15", "BC:14:85:33:E1:15", "LAN", -30, 1, "active", 0, 0, 8.8, 0.3, 12.0, 2.0, 4.3, 6.0, 67.8, 80.0, "throttle", 0, "مشاهدة فيديو بدقة عالية."),
    ("dev-4", "بلايستيشن 5", "PS5-LivingRoom", "console", "gaming", "192.168.1.40", "70:9E:29:AA:44:40", "LAN", -30, 1, "active", 0, 0, 5.9, 0.75, 20.0, 3.0, 5.4, 8.0, 42.5, 60.0, "notify", 0, "تحديثات ألعاب كبيرة."),
    ("dev-5", "موبايل سارة", "Galaxy-S24-Sara", "phone", "family", "192.168.1.22", "3C:5A:B4:19:08:22", "5GHz", -54, 1, "active", 0, 0, 1.9, 0.25, 10.0, 2.0, 1.35, 3.0, 16.4, 30.0, "throttle", 0, ""),
    ("dev-6", "تابلت يوسف", "iPad-Youssef", "tablet", "kids", "192.168.1.31", "90:FD:61:4B:12:31", "2.4GHz", -61, 1, "active", 0, 0, 1.6, 0.14, 5.0, 1.0, 2.65, 3.0, 19.3, 25.0, "disconnect", 0, "ينفصل تلقائياً وقت النوم."),
    ("dev-7", "موبايل كريم (ضيف)", "Redmi-Note13", "phone", "guest", "192.168.1.54", "54:78:1A:CD:90:54", "2.4GHz", -67, 1, "throttled", 0, 0, 0.45, 0.08, 3.0, 1.0, 1.54, 1.5, 6.8, 10.0, "throttle", 0, "تجاوز الحد اليومي وتم تخفيض سرعته تلقائياً."),
    ("dev-8", "كاميرا المدخل الذكية", "EZVIZ-Cam-01", "camera", "iot", "192.168.1.60", "E4:F0:42:55:21:60", "2.4GHz", -58, 1, "active", 0, 0, 0.12, 0.55, 2.0, 1.5, 0.42, 0.0, 8.9, 15.0, "notify", 0, "كاميرا مراقبة متصلة دائماً."),
    ("dev-9", "جهاز غير معروف (Android-9F2A)", "Android-9F2A", "unknown", "quarantine", "192.168.1.78", "2A:9F:3B:77:88:11", "2.4GHz", -74, 1, "pending", 0, 0, 0.0, 0.0, 0.0, 0.0, 0.03, 0.0, 0.03, 0.0, "disconnect", 0, "جهاز جديد محجوب مؤقتاً بانتظار موافقة الأدمن."),
    ("dev-10", "كمبيوتر المكتب", "WORK-PC-WIN11", "desktop", "family", "192.168.1.19", "00:1A:2B:3C:4D:19", "LAN", -30, 0, "offline", 0, 0, 0.0, 0.0, 15.0, 3.0, 0.8, 0.0, 12.1, 40.0, "notify", 0, ""),
]


# ---------------------------------------------------------------------------
# Security & Helper Utilities
# ---------------------------------------------------------------------------
def hash_password(password: str, salt_hex: Optional[str] = None) -> str:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        alg, salt_hex, _ = stored_hash.split("$")
        if alg != "scrypt":
            return False
        return hmac.compare_digest(hash_password(password, salt_hex), stored_hash)
    except Exception:
        return False


def now_hm() -> str:
    return datetime.now().strftime("%H:%M")


def now_label() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M")


def today_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d")


def time_in_window(current_hm: str, start_hm: str, end_hm: str) -> bool:
    if start_hm == end_hm:
        return False
    if start_hm < end_hm:
        return start_hm <= current_hm < end_hm
    return current_hm >= start_hm or current_hm < end_hm


def send_wake_on_lan(mac: str, broadcast: str = "255.255.255.255", port: int = 9) -> Tuple[bool, str]:
    """Send a legitimate Wake-on-LAN UDP magic packet to a validated LAN MAC address."""
    if not validate_mac(mac):
        return False, "Invalid MAC address"
    clean = normalize_mac(mac).replace(":", "")
    packet = bytes.fromhex("FF" * 6 + clean * 16)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.sendto(packet, (broadcast, port))
        return True, f"Magic packet sent to {normalize_mac(mac)}"
    except OSError as exc:
        return False, f"WoL failed: {exc}"


def tcp_probe(host: str, port: int, timeout: float = 1.5) -> Tuple[bool, Optional[int]]:
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            ms = int(round((time.monotonic() - t0) * 1000))
            return True, max(1, ms)
    except OSError:
        return False, None


# ---------------------------------------------------------------------------
# Database layer
# ---------------------------------------------------------------------------
class NetGuardStore:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.live_samples: List[Dict[str, Any]] = []
        self._init_schema()
        self._seed_if_empty()

    def _init_schema(self) -> None:
        with DB_LOCK:
            c = self.conn.cursor()
            c.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS admin_config (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    username TEXT NOT NULL DEFAULT 'admin',
                    password_hash TEXT NOT NULL,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    lock_until REAL NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    created_at REAL NOT NULL,
                    last_active REAL NOT NULL,
                    client_ip TEXT
                );
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    hostname TEXT DEFAULT '',
                    type TEXT DEFAULT 'phone',
                    grp TEXT DEFAULT 'family',
                    ip TEXT NOT NULL,
                    mac TEXT UNIQUE NOT NULL,
                    conn TEXT DEFAULT 'Wi-Fi',
                    signal INTEGER DEFAULT -55,
                    online INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'active',
                    protected INTEGER DEFAULT 0,
                    vip INTEGER DEFAULT 0,
                    down_mbps REAL DEFAULT 0,
                    up_mbps REAL DEFAULT 0,
                    down_limit REAL DEFAULT 0,
                    up_limit REAL DEFAULT 0,
                    daily_used_gb REAL DEFAULT 0,
                    daily_limit_gb REAL DEFAULT 0,
                    monthly_used_gb REAL DEFAULT 0,
                    monthly_limit_gb REAL DEFAULT 0,
                    auto_action TEXT DEFAULT 'notify',
                    paused_until REAL DEFAULT 0,
                    notes TEXT DEFAULT '',
                    last_seen TEXT DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS schedules (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    limit_mbps REAL DEFAULT 0,
                    start_hm TEXT NOT NULL,
                    end_hm TEXT NOT NULL,
                    days TEXT DEFAULT 'daily',
                    enabled INTEGER DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS usage_daily (
                    day TEXT PRIMARY KEY,
                    total_gb REAL NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS speed_tests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    time_label TEXT NOT NULL,
                    down_mbps REAL NOT NULL,
                    up_mbps REAL NOT NULL,
                    ping_ms INTEGER NOT NULL,
                    jitter_ms INTEGER NOT NULL,
                    simulated INTEGER DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    time_label TEXT NOT NULL,
                    read INTEGER DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    time_label TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    log_type TEXT NOT NULL
                );
            """)
            self.conn.commit()

    def _seed_if_empty(self) -> None:
        with DB_LOCK:
            cur = self.conn.cursor()
            for k, v in DEFAULT_SETTINGS.items():
                cur.execute(
                    "INSERT OR IGNORE INTO settings (key, value_json) VALUES (?, ?)",
                    (k, json.dumps(v, ensure_ascii=False)),
                )

            if cur.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0:
                ts = now_label()
                for row in SEED_DEVICES:
                    cur.execute("""
                        INSERT INTO devices (
                            id, name, hostname, type, grp, ip, mac, conn, signal, online,
                            status, protected, vip, down_mbps, up_mbps, down_limit, up_limit,
                            daily_used_gb, daily_limit_gb, monthly_used_gb, monthly_limit_gb,
                            auto_action, paused_until, notes, last_seen
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """, (*row, "متصل الآن" if row[9] else "منذ ساعتين"))

                cur.executemany("""
                    INSERT INTO schedules (id, name, target_type, target_id, action, limit_mbps, start_hm, end_hm, days, enabled)
                    VALUES (?,?,?,?,?,?,?,?,?,?)
                """, [
                    ("sch-1", "وقت نوم الأطفال / Kids Bedtime", "group", "kids", "disconnect", 0, "23:00", "07:00", "daily", 1),
                    ("sch-2", "وقت المذاكرة / Study Throttle", "group", "kids", "throttle", 2.0, "16:00", "19:00", "weekdays", 1),
                    ("sch-3", "تقييد التلفزيون ليلاً / Night TV Cap", "device", "dev-3", "throttle", 3.0, "01:00", "08:00", "daily", 0),
                ])

                cur.executemany("""
                    INSERT INTO speed_tests (time_label, down_mbps, up_mbps, ping_ms, jitter_ms, simulated)
                    VALUES (?,?,?,?,?,?)
                """, [
                    ("2026-12-25 22:10", 27.4, 2.6, 24, 3, 1),
                    ("2026-12-26 01:15", 28.9, 2.8, 19, 2, 1),
                    ("2026-12-26 06:00", 26.2, 2.5, 22, 3, 1),
                ])

                cur.executemany("""
                    INSERT INTO alerts (severity, title, detail, time_label, read) VALUES (?,?,?,?,?)
                """, [
                    ("error", "جهاز جديد بانتظار موافقتك / New Device Quarantined", "Android-9F2A (192.168.1.78) — awaiting admin approval.", ts, 0),
                    ("warning", "تلفزيون الصالة تجاوز 80% / TV Quota >80%", "Smart TV used 67.8 GB of 80 GB monthly cap.", ts, 0),
                    ("warning", "موبايل كريم تجاوز الحد اليومي / Guest Quota Reached", "Auto-throttled to 0.5 Mbps.", ts, 0),
                ])

                cur.executemany("""
                    INSERT INTO audit_log (time_label, actor, action, target, log_type) VALUES (?,?,?,?,?)
                """, [
                    (ts, "System", "Quarantined new device / عزل جهاز جديد", "Android-9F2A (192.168.1.78)", "security"),
                    (ts, "Quota Engine", "Auto-throttle 0.5 Mbps / تخفيض سرعة تلقائي", "موبايل كريم (ضيف)", "quota"),
                    (ts, "Admin", "Speed test (26.2 / 2.5 Mbps)", "WAN", "speed"),
                ])

            if cur.execute("SELECT COUNT(*) FROM usage_daily").fetchone()[0] == 0:
                sample_vals = [6.2, 8.5, 7.4, 11.2, 9.8, 6.9, 10.4, 12.1, 7.8, 8.9, 13.4, 11.6, 18.2]
                base = datetime.now()
                for idx, val in enumerate(sample_vals):
                    day = (base - timedelta(days=len(sample_vals) - 1 - idx)).strftime("%Y-%m-%d")
                    cur.execute("INSERT OR IGNORE INTO usage_daily (day, total_gb) VALUES (?, ?)", (day, val))

            self.conn.commit()

        for i in range(24):
            self.live_samples.append({
                "ts": time.time() - (24 - i) * 3,
                "down": round(19.0 + random.uniform(-3.0, 5.5), 1),
                "up": round(2.1 + random.uniform(-0.5, 0.8), 2),
                "ping": random.randint(17, 29),
            })

    # ---------- Settings ----------
    def get_settings(self) -> Dict[str, Any]:
        with DB_LOCK:
            rows = self.conn.execute("SELECT key, value_json FROM settings").fetchall()
            out = dict(DEFAULT_SETTINGS)
            for r in rows:
                try:
                    out[r["key"]] = json.loads(r["value_json"])
                except json.JSONDecodeError:
                    pass
            return out

    def update_settings(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        allowed = set(DEFAULT_SETTINGS.keys())
        cleaned = dict(updates)
        if "language" in cleaned and cleaned["language"] not in ("ar", "en"):
            cleaned.pop("language")
        if "dns_profile" in cleaned and cleaned["dns_profile"] in DNS_PROFILES:
            prof = cleaned["dns_profile"]
            if prof != "custom":
                cleaned["dns_server"] = DNS_PROFILES[prof]
        with DB_LOCK:
            for k, v in cleaned.items():
                if k not in allowed:
                    continue
                self.conn.execute(
                    "INSERT OR REPLACE INTO settings (key, value_json) VALUES (?, ?)",
                    (k, json.dumps(v, ensure_ascii=False)),
                )
            self.conn.commit()
        return self.get_settings()

    # ---------- Auth ----------
    def is_admin_configured(self) -> bool:
        with DB_LOCK:
            return self.conn.execute("SELECT id FROM admin_config WHERE id = 1").fetchone() is not None

    def get_admin_row(self) -> Optional[sqlite3.Row]:
        with DB_LOCK:
            return self.conn.execute("SELECT * FROM admin_config WHERE id = 1").fetchone()

    def setup_admin(self, password: str) -> Tuple[bool, str]:
        if len(password) < 6:
            return False, "كلمة المرور يجب أن تكون 6 أحرف على الأقل / Password must be at least 6 characters."
        with DB_LOCK:
            if self.is_admin_configured():
                return False, "تم إعداد حساب الأدمن الرئيسي مسبقاً / Sole admin already configured."
            self.conn.execute(
                "INSERT INTO admin_config (id, username, password_hash, failed_attempts, lock_until, updated_at) VALUES (1, 'admin', ?, 0, 0, ?)",
                (hash_password(password), now_label()),
            )
            self.conn.commit()
        self.add_log("Admin", "Created sole admin password / إنشاء كلمة مرور الأدمن الوحيد", "admin", "security")
        return True, "Admin account configured."

    def create_session(self, client_ip: str) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        with DB_LOCK:
            self.conn.execute(
                "INSERT INTO sessions (token, created_at, last_active, client_ip) VALUES (?,?,?,?)",
                (token, now, now, client_ip),
            )
            self.conn.commit()
        return token

    def validate_session(self, token: Optional[str]) -> bool:
        if not token:
            return False
        timeout_sec = max(60, int(self.get_settings().get("auto_lock_minutes", 15)) * 60)
        now = time.time()
        with DB_LOCK:
            row = self.conn.execute("SELECT * FROM sessions WHERE token = ?", (token,)).fetchone()
            if not row:
                return False
            if now - float(row["last_active"]) > timeout_sec:
                self.conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
                self.conn.commit()
                return False
            self.conn.execute("UPDATE sessions SET last_active = ? WHERE token = ?", (now, token))
            self.conn.commit()
            return True

    def list_sessions(self, current_token: Optional[str]) -> List[Dict[str, Any]]:
        with DB_LOCK:
            rows = self.conn.execute("SELECT token, created_at, last_active, client_ip FROM sessions ORDER BY last_active DESC").fetchall()
        out = []
        for r in rows:
            tok = r["token"]
            out.append({
                "id": hashlib.sha256(tok.encode()).hexdigest()[:10],
                "client_ip": r["client_ip"] or "unknown",
                "created_at": datetime.fromtimestamp(float(r["created_at"])).strftime("%Y-%m-%d %H:%M"),
                "last_active": datetime.fromtimestamp(float(r["last_active"])).strftime("%Y-%m-%d %H:%M"),
                "current": (tok == current_token),
            })
        return out

    def revoke_other_sessions(self, current_token: Optional[str]) -> int:
        with DB_LOCK:
            cur = self.conn.execute("DELETE FROM sessions WHERE token != ?", (current_token or "",))
            self.conn.commit()
            return cur.rowcount

    def delete_session(self, token: Optional[str]) -> None:
        if not token:
            return
        with DB_LOCK:
            self.conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            self.conn.commit()

    # ---------- Logs & Alerts ----------
    def add_log(self, actor: str, action: str, target: str, log_type: str = "admin") -> None:
        with DB_LOCK:
            self.conn.execute(
                "INSERT INTO audit_log (time_label, actor, action, target, log_type) VALUES (?,?,?,?,?)",
                (now_label(), actor, action, target, log_type),
            )
            self.conn.execute(
                "DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY id DESC LIMIT 200)"
            )
            self.conn.commit()

    def add_alert(self, severity: str, title: str, detail: str) -> None:
        with DB_LOCK:
            self.conn.execute(
                "INSERT INTO alerts (severity, title, detail, time_label, read) VALUES (?,?,?,?,0)",
                (severity, title, detail, now_label()),
            )
            self.conn.execute(
                "DELETE FROM alerts WHERE id NOT IN (SELECT id FROM alerts ORDER BY id DESC LIMIT 60)"
            )
            self.conn.commit()

    # ---------- Devices ----------
    @staticmethod
    def _row_to_device(r: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": r["id"],
            "name": r["name"],
            "hostname": r["hostname"],
            "type": r["type"],
            "group": r["grp"],
            "ip": r["ip"],
            "mac": r["mac"],
            "conn": r["conn"],
            "signal": r["signal"],
            "online": bool(r["online"]),
            "status": r["status"],
            "protected": bool(r["protected"]),
            "vip": bool(r["vip"]),
            "down_mbps": round(float(r["down_mbps"] or 0), 2),
            "up_mbps": round(float(r["up_mbps"] or 0), 2),
            "down_limit": float(r["down_limit"] or 0),
            "up_limit": float(r["up_limit"] or 0),
            "daily_used_gb": round(float(r["daily_used_gb"] or 0), 3),
            "daily_limit_gb": float(r["daily_limit_gb"] or 0),
            "monthly_used_gb": round(float(r["monthly_used_gb"] or 0), 3),
            "monthly_limit_gb": float(r["monthly_limit_gb"] or 0),
            "auto_action": r["auto_action"],
            "paused_until": float(r["paused_until"] or 0),
            "notes": r["notes"] or "",
            "last_seen": r["last_seen"] or "",
        }

    def list_devices(self) -> List[Dict[str, Any]]:
        with DB_LOCK:
            rows = self.conn.execute("SELECT * FROM devices ORDER BY protected DESC, online DESC, monthly_used_gb DESC").fetchall()
            return [self._row_to_device(r) for r in rows]

    def get_device(self, dev_id: str) -> Optional[Dict[str, Any]]:
        with DB_LOCK:
            row = self.conn.execute("SELECT * FROM devices WHERE id = ?", (dev_id,)).fetchone()
            return self._row_to_device(row) if row else None

    def get_daily_usage_history(self, limit: int = 14) -> List[Dict[str, Any]]:
        with DB_LOCK:
            rows = self.conn.execute(
                "SELECT day, total_gb FROM usage_daily ORDER BY day DESC LIMIT ?", (limit,)
            ).fetchall()
        out = [{"day": r["day"][-2:], "full_day": r["day"], "gb": round(float(r["total_gb"]), 2)} for r in reversed(rows)]
        return out

    def compute_overview(self) -> Dict[str, Any]:
        settings = self.get_settings()
        lang = settings.get("language", "ar")
        devices = self.list_devices()
        total_month = sum(d["monthly_used_gb"] for d in devices)
        total_today = sum(d["daily_used_gb"] for d in devices)
        online = [d for d in devices if d["online"] and d["status"] not in ("blocked", "paused", "pending")]
        blocked_count = sum(1 for d in devices if d["status"] in ("blocked", "paused"))
        pending_count = sum(1 for d in devices if d["status"] == "pending")
        throttled_count = sum(1 for d in devices if d["status"] == "throttled")

        pkg = max(1.0, float(settings.get("package_gb", 250.0)))
        days_elapsed = max(1, int(settings.get("days_elapsed_in_cycle", 25)))
        days_total = max(days_elapsed, int(settings.get("days_in_cycle", 30)))
        days_left = max(0, days_total - days_elapsed)
        daily_avg = total_month / days_elapsed
        projected_gb = daily_avg * days_total
        allowed_daily_gb = max(0.0, (pkg - total_month) / days_left) if days_left > 0 else 0.0

        latest = self.live_samples[-1] if self.live_samples else {"down": 0.0, "up": 0.0, "ping": 0}
        with DB_LOCK:
            unread_alerts = self.conn.execute("SELECT COUNT(*) FROM alerts WHERE read = 0").fetchone()[0]

        tips: List[Dict[str, str]] = []
        if pending_count > 0:
            tips.append({
                "kind": "error",
                "key": "pending",
                "text": (f"{pending_count} new device(s) quarantined awaiting approval."
                         if lang == "en"
                         else f"يوجد {pending_count} جهاز جديد في الحجر المؤقت بانتظار موافقتك."),
            })
        if projected_gb > pkg:
            over = projected_gb - pkg
            tips.append({
                "kind": "warning",
                "key": "projected_over",
                "text": (f"At {daily_avg:.1f} GB/day you may exceed your plan by ~{over:.1f} GB. Enable Quota Saver."
                         if lang == "en"
                         else f"بالمعدل الحالي ({daily_avg:.1f} GB/يوم)، الباقة ستعجز بحوالي {over:.1f} GB قبل التجديد."),
            })
        top = sorted(devices, key=lambda x: x["monthly_used_gb"], reverse=True)
        if top and total_month > 0 and (top[0]["monthly_used_gb"] / total_month) > 0.25 and not top[0]["protected"]:
            share = round((top[0]["monthly_used_gb"] / total_month) * 100)
            tips.append({
                "kind": "info",
                "key": "top_consumer",
                "device_id": top[0]["id"],
                "text": (f'"{top[0]["name"]}" uses {share}% of your monthly plan. Capping speed saves GB.'
                         if lang == "en"
                         else f'"{top[0]["name"]}" يستهلك {share}% من باقتك الشهرية؛ يُنصح بتقييد سرعته لتوفير الجيجابايت.'),
            })
        if not tips:
            tips.append({
                "kind": "ok",
                "key": "healthy",
                "text": ("Network usage is balanced with no critical alerts."
                         if lang == "en"
                         else "استهلاك الشبكة متوازن ولا توجد تنبيهات حرجة حالياً."),
            })

        adapter = build_adapter(settings.get("router_adapter", "demo"), settings)
        return {
            "totals": {
                "total_month_gb": round(total_month, 2),
                "total_today_gb": round(total_today, 2),
                "package_gb": pkg,
                "package_pct": round(min(100.0, (total_month / pkg) * 100), 1),
                "days_left": days_left,
                "daily_avg_gb": round(daily_avg, 2),
                "projected_gb": round(projected_gb, 1),
                "allowed_daily_gb": round(allowed_daily_gb, 2),
                "online_count": len(online),
                "total_devices": len(devices),
                "blocked_count": blocked_count,
                "pending_count": pending_count,
                "throttled_count": throttled_count,
                "unread_alerts": unread_alerts,
            },
            "live": latest,
            "samples": self.live_samples[-28:],
            "daily_usage": self.get_daily_usage_history(13),
            "top_consumers": top[:5],
            "tips": tips,
            "settings": settings,
            "adapter": {
                "name": adapter.name,
                "label": adapter.label,
                "supports_block": adapter.supports_block,
                "supports_limit": adapter.supports_limit,
                "supports_reboot": adapter.supports_reboot,
            },
        }


# ---------------------------------------------------------------------------
# Background Monitor Loop
# ---------------------------------------------------------------------------
def monitor_loop(store: NetGuardStore, stop_event: threading.Event, interval_sec: float = 3.0) -> None:
    while not stop_event.wait(interval_sec):
        try:
            settings = store.get_settings()
            devices = store.list_devices()
            adapter = build_adapter(settings.get("router_adapter", "demo"), settings)
            discovered = adapter.discover_devices(devices)
            disc_map = {normalize_mac(x.mac): x for x in discovered}
            current_hm = now_hm()
            now_ts = time.time()

            with DB_LOCK:
                schedules = [dict(r) for r in store.conn.execute("SELECT * FROM schedules WHERE enabled = 1").fetchall()]

            total_down = 0.0
            total_up = 0.0
            total_delta_gb = 0.0

            with DB_LOCK:
                for d in devices:
                    mac = normalize_mac(d["mac"])
                    disc = disc_map.pop(mac, None)
                    status = d["status"]
                    paused_until = d["paused_until"]

                    if status == "paused" and paused_until and now_ts > paused_until:
                        status = "active" if (disc and disc.online) else "offline"
                        paused_until = 0.0

                    if not d["protected"] and status not in ("blocked", "pending"):
                        for sch in schedules:
                            if not time_in_window(current_hm, sch["start_hm"], sch["end_hm"]):
                                continue
                            match = (sch["target_type"] == "group" and sch["target_id"] == d["group"]) or (
                                sch["target_type"] == "device" and sch["target_id"] == d["id"]
                            )
                            if match and sch["action"] == "disconnect" and status == "active":
                                status = "paused"
                                store.conn.execute(
                                    "INSERT INTO audit_log (time_label, actor, action, target, log_type) VALUES (?,?,?,?,?)",
                                    (now_label(), "Scheduler", f"Scheduled pause ({sch['name']})", d["name"], "schedule"),
                                )
                            elif match and sch["action"] == "throttle" and status == "active":
                                status = "throttled"

                    dn = disc.down_mbps if disc else 0.0
                    up = disc.up_mbps if disc else 0.0
                    online = 1 if (disc and disc.online) else 0
                    last_seen = "online" if online else (d["last_seen"] or now_label())

                    delta_gb = ((dn + up) / 8.0 / 1024.0) * interval_sec if (online and status in ("active", "throttled")) else 0.0
                    daily_used = round(d["daily_used_gb"] + delta_gb, 3)
                    monthly_used = round(d["monthly_used_gb"] + delta_gb, 3)
                    total_delta_gb += delta_gb

                    if not d["protected"] and status == "active":
                        over_daily = d["daily_limit_gb"] > 0 and daily_used >= d["daily_limit_gb"]
                        over_month = d["monthly_limit_gb"] > 0 and monthly_used >= d["monthly_limit_gb"]
                        if over_daily or over_month:
                            if d["auto_action"] == "disconnect":
                                status = "paused"
                                store.conn.execute(
                                    "INSERT INTO alerts (severity, title, detail, time_label, read) VALUES (?,?,?,?,0)",
                                    ("warning", f"Auto-paused: {d['name']}", "Quota reached / تجاوز السعة المحددة", now_label()),
                                )
                                store.conn.execute(
                                    "INSERT INTO audit_log (time_label, actor, action, target, log_type) VALUES (?,?,?,?,?)",
                                    (now_label(), "Quota Engine", "Auto-disconnect on quota", d["name"], "quota"),
                                )
                            elif d["auto_action"] == "throttle":
                                status = "throttled"
                                store.conn.execute(
                                    "INSERT INTO alerts (severity, title, detail, time_label, read) VALUES (?,?,?,?,0)",
                                    ("warning", f"Auto-throttled: {d['name']}", "Speed reduced to 0.5 Mbps / خُفّضت السرعة", now_label()),
                                )

                    if status in ("blocked", "paused", "pending"):
                        dn = 0.0
                        up = 0.0

                    store.conn.execute("""
                        UPDATE devices SET
                            online=?, status=?, paused_until=?, down_mbps=?, up_mbps=?,
                            daily_used_gb=?, monthly_used_gb=?, last_seen=?
                        WHERE id=?
                    """, (online, status, paused_until, dn, up, daily_used, monthly_used, last_seen, d["id"]))

                    if online and status in ("active", "throttled"):
                        total_down += dn
                        total_up += up

                if total_delta_gb > 0:
                    day_key = today_iso()
                    store.conn.execute(
                        "INSERT INTO usage_daily (day, total_gb) VALUES (?, ?) ON CONFLICT(day) DO UPDATE SET total_gb = total_gb + ?",
                        (day_key, round(total_delta_gb, 4), round(total_delta_gb, 4)),
                    )

                for mac, disc in disc_map.items():
                    new_id = "dev-" + secrets.token_hex(4)
                    quarantine = bool(settings.get("quarantine_new_devices", True))
                    st = "pending" if quarantine else "active"
                    grp = "quarantine" if quarantine else "guest"
                    store.conn.execute("""
                        INSERT OR IGNORE INTO devices (
                            id, name, hostname, type, grp, ip, mac, conn, signal, online,
                            status, protected, vip, last_seen, notes
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """, (
                        new_id, disc.hostname or f"New Device ({disc.ip})", disc.hostname,
                        "unknown", grp, disc.ip, mac, disc.conn, disc.signal, 1,
                        st, 0, 0, "online", "Auto-discovered on LAN."
                    ))
                    if settings.get("notify_new_device", True):
                        store.conn.execute(
                            "INSERT INTO alerts (severity, title, detail, time_label, read) VALUES (?,?,?,?,0)",
                            ("error", "New device detected / جهاز جديد", f"{disc.ip} ({mac})", now_label()),
                        )

                store.conn.commit()

            ping, _ = adapter.measure_gateway_ping(settings.get("gateway_ip", "192.168.1.1"))
            store.live_samples.append({
                "ts": time.time(),
                "down": round(total_down, 1),
                "up": round(total_up, 2),
                "ping": ping if ping is not None else 0,
            })
            if len(store.live_samples) > 40:
                store.live_samples = store.live_samples[-40:]
        except Exception:
            pass


# ---------------------------------------------------------------------------
# HTTP Request Handler
# ---------------------------------------------------------------------------
def make_handler(store: NetGuardStore):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _get_cookie(self, name: str) -> Optional[str]:
            raw = self.headers.get("Cookie", "")
            if not raw:
                return None
            jar = cookies.SimpleCookie()
            try:
                jar.load(raw)
                return jar[name].value if name in jar else None
            except Exception:
                return None

        def _check_origin(self) -> bool:
            """Basic CSRF protection: if Origin is sent, ensure host matches request Host."""
            origin = self.headers.get("Origin")
            if not origin:
                return True
            host = self.headers.get("Host", "")
            parsed = urlparse(origin)
            return (not parsed.netloc) or (parsed.netloc == host)

        def _security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'",
            )

        def _send_json(self, payload: Any, status: int = 200, extra_headers: Optional[Dict[str, str]] = None) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self._security_headers()
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0 or length > 2 * 1024 * 1024:
                return {}
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                return data if isinstance(data, dict) else {}
            except Exception:
                return {}

        def _require_auth(self) -> bool:
            token = self._get_cookie(SESSION_COOKIE)
            if not store.validate_session(token):
                self._send_json({"error": "Unauthorized — please sign in as sole admin."}, 401)
                return False
            return True

        def _serve_static(self, rel_path: str) -> None:
            target = "index.html" if rel_path in ("", "/") else rel_path.lstrip("/")
            full = (WEB_DIR / target).resolve()
            if not full.is_relative_to(WEB_DIR.resolve()) or not full.is_file():
                self._send_json({"error": "File not found."}, 404)
                return
            mime, _ = mimetypes.guess_type(str(full))
            data = full.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self._security_headers()
            self.end_headers()
            self.wfile.write(data)

        # ---------- GET ----------
        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if not path.startswith("/api/"):
                self._serve_static(path)
                return

            if path == "/api/auth/status":
                settings = store.get_settings()
                admin_row = store.get_admin_row()
                lock_left = int(max(0, float(admin_row["lock_until"]) - time.time())) if admin_row else 0
                self._send_json({
                    "configured": store.is_admin_configured(),
                    "authenticated": store.validate_session(self._get_cookie(SESSION_COOKIE)),
                    "username": "admin",
                    "lock_seconds_left": lock_left,
                    "adapter": settings.get("router_adapter", "demo"),
                    "language": settings.get("language", "ar"),
                })
                return

            if not self._require_auth():
                return

            if path == "/api/auth/sessions":
                self._send_json({"sessions": store.list_sessions(self._get_cookie(SESSION_COOKIE))})
                return

            if path == "/api/overview":
                self._send_json(store.compute_overview())
                return

            if path == "/api/devices":
                self._send_json({"devices": store.list_devices()})
                return

            if path == "/api/analytics":
                with DB_LOCK:
                    speed_rows = [dict(r) for r in store.conn.execute("SELECT * FROM speed_tests ORDER BY id DESC LIMIT 20").fetchall()]
                devices = store.list_devices()
                groups: Dict[str, float] = {}
                for d in devices:
                    groups[d["group"]] = round(groups.get(d["group"], 0.0) + d["monthly_used_gb"], 2)
                self._send_json({
                    "overview": store.compute_overview(),
                    "groups": groups,
                    "speed_tests": speed_rows,
                    "daily_usage": store.get_daily_usage_history(14),
                })
                return

            if path == "/api/diagnostics":
                settings = store.get_settings()
                gw = str(settings.get("gateway_ip", "192.168.1.1"))
                adapter = build_adapter(settings.get("router_adapter", "demo"), settings)
                if adapter.name == "demo":
                    results = [
                        {"target": gw, "role": "gateway", "reachable": True, "latency_ms": random.randint(2, 6), "simulated": True},
                        {"target": "1.1.1.1", "role": "dns", "reachable": True, "latency_ms": random.randint(18, 32), "simulated": True},
                        {"target": "8.8.8.8", "role": "internet", "reachable": True, "latency_ms": random.randint(22, 45), "simulated": True},
                    ]
                else:
                    gw_ms, gw_st = adapter.measure_gateway_ping(gw)
                    dns_ok, dns_ms = tcp_probe("1.1.1.1", 53, timeout=1.5)
                    net_ok, net_ms = tcp_probe("8.8.8.8", 53, timeout=1.5)
                    results = [
                        {"target": gw, "role": "gateway", "reachable": gw_ms is not None, "latency_ms": gw_ms, "note": gw_st, "simulated": False},
                        {"target": "1.1.1.1", "role": "dns", "reachable": dns_ok, "latency_ms": dns_ms, "simulated": False},
                        {"target": "8.8.8.8", "role": "internet", "reachable": net_ok, "latency_ms": net_ms, "simulated": False},
                    ]
                self._send_json({"checks": results, "checked_at": now_label()})
                return

            if path == "/api/schedules":
                with DB_LOCK:
                    rows = [dict(r) for r in store.conn.execute("SELECT * FROM schedules ORDER BY id DESC").fetchall()]
                for r in rows:
                    r["enabled"] = bool(r["enabled"])
                self._send_json({"schedules": rows})
                return

            if path == "/api/alerts":
                with DB_LOCK:
                    rows = [dict(r) for r in store.conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 60").fetchall()]
                for r in rows:
                    r["read"] = bool(r["read"])
                self._send_json({"alerts": rows})
                return

            if path == "/api/logs":
                log_type = (qs.get("type") or ["all"])[0]
                device_q = (qs.get("device") or [""])[0].strip()
                with DB_LOCK:
                    if device_q:
                        rows = [dict(r) for r in store.conn.execute(
                            "SELECT * FROM audit_log WHERE target LIKE ? ORDER BY id DESC LIMIT 60", (f"%{device_q}%",)
                        ).fetchall()]
                    elif log_type and log_type != "all":
                        rows = [dict(r) for r in store.conn.execute(
                            "SELECT * FROM audit_log WHERE log_type = ? ORDER BY id DESC LIMIT 100", (log_type,)
                        ).fetchall()]
                    else:
                        rows = [dict(r) for r in store.conn.execute(
                            "SELECT * FROM audit_log ORDER BY id DESC LIMIT 100"
                        ).fetchall()]
                self._send_json({"logs": rows})
                return

            if path == "/api/settings":
                self._send_json({"settings": store.get_settings(), "dns_profiles": DNS_PROFILES})
                return

            if path == "/api/export/csv":
                lang = (qs.get("lang") or [store.get_settings().get("language", "ar")])[0]
                devices = store.list_devices()
                buf = io.StringIO()
                writer = csv.writer(buf)
                if lang == "en":
                    writer.writerow(["Name", "Group", "Type", "IP", "MAC", "Connection", "Status", "Down Limit Mbps", "Daily Used GB", "Monthly Used GB", "Monthly Limit GB"])
                    unlim = "Unlimited"
                else:
                    writer.writerow(["الاسم", "المجموعة", "النوع", "IP", "MAC", "الاتصال", "الحالة", "حد التحميل Mbps", "استهلاك اليوم GB", "استهلاك الشهر GB", "الحد الشهري GB"])
                    unlim = "غير محدود"
                for d in devices:
                    writer.writerow([
                        d["name"], d["group"], d["type"], d["ip"], d["mac"], d["conn"], d["status"],
                        d["down_limit"] or unlim, d["daily_used_gb"], d["monthly_used_gb"], d["monthly_limit_gb"] or unlim
                    ])
                data = ("\ufeff" + buf.getvalue()).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="netguard-report.csv"')
                self.send_header("Content-Length", str(len(data)))
                self._security_headers()
                self.end_headers()
                self.wfile.write(data)
                return

            if path == "/api/backup":
                with DB_LOCK:
                    schedules = [dict(r) for r in store.conn.execute("SELECT * FROM schedules").fetchall()]
                    daily = [dict(r) for r in store.conn.execute("SELECT * FROM usage_daily ORDER BY day ASC").fetchall()]
                payload = {
                    "version": 2,
                    "exported_at": now_label(),
                    "settings": store.get_settings(),
                    "devices": store.list_devices(),
                    "schedules": schedules,
                    "usage_daily": daily,
                }
                body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="netguard-backup.json"')
                self.send_header("Content-Length", str(len(body)))
                self._security_headers()
                self.end_headers()
                self.wfile.write(body)
                return

            self._send_json({"error": "Endpoint not found."}, 404)

        # ---------- POST ----------
        def do_POST(self) -> None:
            if not self._check_origin():
                self._send_json({"error": "Invalid request origin."}, 403)
                return
            path = urlparse(self.path).path
            body = self._read_json()

            # Allow setting UI language even before login
            if path == "/api/lang":
                lang = str(body.get("language", "ar"))
                if lang in ("ar", "en"):
                    store.update_settings({"language": lang})
                self._send_json({"ok": True, "language": lang})
                return

            if path == "/api/auth/setup":
                ok, msg = store.setup_admin(str(body.get("password", "")))
                if not ok:
                    self._send_json({"error": msg}, 400)
                    return
                tok = store.create_session(self.client_address[0])
                self._send_json(
                    {"ok": True, "message": msg},
                    201,
                    {"Set-Cookie": f"{SESSION_COOKIE}={tok}; Path=/; HttpOnly; SameSite=Strict"},
                )
                return

            if path == "/api/auth/login":
                admin = store.get_admin_row()
                if not admin:
                    self._send_json({"error": "Setup admin password first."}, 400)
                    return
                now = time.time()
                if float(admin["lock_until"]) > now:
                    left = int(float(admin["lock_until"]) - now)
                    self._send_json({"error": f"Locked out. Retry in {left}s."}, 429)
                    return
                if verify_password(str(body.get("password", "")), admin["password_hash"]):
                    with DB_LOCK:
                        store.conn.execute("UPDATE admin_config SET failed_attempts = 0, lock_until = 0 WHERE id = 1")
                        store.conn.commit()
                    tok = store.create_session(self.client_address[0])
                    store.add_log("Admin", "Admin sign-in succeeded / دخول الأدمن", self.client_address[0], "security")
                    self._send_json(
                        {"ok": True, "username": "admin"},
                        200,
                        {"Set-Cookie": f"{SESSION_COOKIE}={tok}; Path=/; HttpOnly; SameSite=Strict"},
                    )
                    return
                attempts = int(admin["failed_attempts"]) + 1
                lock_until = 0.0
                if attempts >= 5:
                    lock_until = now + 120
                    attempts = 0
                    store.add_alert("error", "Admin account temporarily locked", f"5 failed attempts from {self.client_address[0]}")
                with DB_LOCK:
                    store.conn.execute("UPDATE admin_config SET failed_attempts = ?, lock_until = ? WHERE id = 1", (attempts, lock_until))
                    store.conn.commit()
                store.add_log("Unknown", f"Failed sign-in ({self.client_address[0]})", "admin", "security")
                self._send_json({"error": "Invalid password / كلمة المرور غير صحيحة."}, 401)
                return

            if path == "/api/auth/logout":
                store.delete_session(self._get_cookie(SESSION_COOKIE))
                self._send_json(
                    {"ok": True},
                    200,
                    {"Set-Cookie": f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"},
                )
                return

            if not self._require_auth():
                return

            if path == "/api/auth/sessions/revoke-others":
                removed = store.revoke_other_sessions(self._get_cookie(SESSION_COOKIE))
                store.add_log("Admin", f"Revoked {removed} other session(s)", "sessions", "security")
                self._send_json({"ok": True, "revoked": removed})
                return

            if path == "/api/auth/password":
                admin = store.get_admin_row()
                cur = str(body.get("current_password", ""))
                newp = str(body.get("new_password", ""))
                if not admin or not verify_password(cur, admin["password_hash"]):
                    self._send_json({"error": "Current password is incorrect."}, 400)
                    return
                if len(newp) < 6:
                    self._send_json({"error": "New password must be at least 6 characters."}, 400)
                    return
                with DB_LOCK:
                    store.conn.execute("UPDATE admin_config SET password_hash = ?, updated_at = ? WHERE id = 1", (hash_password(newp), now_label()))
                    store.conn.commit()
                store.add_log("Admin", "Updated sole admin password", "admin", "security")
                self._send_json({"ok": True})
                return

            # Add/reserve a device manually
            if path == "/api/devices":
                name = str(body.get("name", "")).strip()
                ip = str(body.get("ip", "")).strip()
                mac = normalize_mac(str(body.get("mac", "")))
                if not name or not validate_ip(ip) or not validate_mac(mac):
                    self._send_json({"error": "Valid name, IP, and MAC address are required."}, 400)
                    return
                dev_id = "dev-" + secrets.token_hex(4)
                try:
                    with DB_LOCK:
                        store.conn.execute("""
                            INSERT INTO devices (
                                id, name, hostname, type, grp, ip, mac, conn, signal, online,
                                status, protected, vip, down_limit, up_limit, daily_limit_gb,
                                monthly_limit_gb, auto_action, notes, last_seen
                            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                        """, (
                            dev_id, name, str(body.get("hostname", "")),
                            str(body.get("type", "phone")), str(body.get("group", "family")),
                            ip, mac, str(body.get("conn", "Wi-Fi")), -55, 0, "offline",
                            1 if body.get("protected") else 0, 1 if body.get("vip") else 0,
                            max(0.0, float(body.get("down_limit", 0) or 0)),
                            max(0.0, float(body.get("up_limit", 0) or 0)),
                            max(0.0, float(body.get("daily_limit_gb", 0) or 0)),
                            max(0.0, float(body.get("monthly_limit_gb", 0) or 0)),
                            str(body.get("auto_action", "notify")),
                            str(body.get("notes", "")),
                            now_label(),
                        ))
                        store.conn.commit()
                except sqlite3.IntegrityError:
                    self._send_json({"error": "MAC address already exists."}, 409)
                    return
                store.add_log("Admin", "Added device manually", f"{name} ({mac})", "device")
                self._send_json({"ok": True, "device": store.get_device(dev_id)}, 201)
                return

            # Group policy bulk apply
            gm = re.match(r"^/api/groups/([^/]+)/policy$", path)
            if gm:
                grp = gm.group(1)
                if grp not in ("family", "kids", "gaming", "guest", "iot", "quarantine"):
                    self._send_json({"error": "Invalid group."}, 400)
                    return
                dl = max(0.0, float(body.get("down_limit", 0) or 0))
                ul = max(0.0, float(body.get("up_limit", 0) or 0))
                daily_l = max(0.0, float(body.get("daily_limit_gb", 0) or 0))
                monthly_l = max(0.0, float(body.get("monthly_limit_gb", 0) or 0))
                with DB_LOCK:
                    cur = store.conn.execute("""
                        UPDATE devices SET down_limit=?, up_limit=?, daily_limit_gb=?, monthly_limit_gb=?
                        WHERE grp=? AND protected=0
                    """, (dl, ul, daily_l, monthly_l, grp))
                    affected = cur.rowcount
                    store.conn.commit()
                store.add_log("Admin", f"Group policy ({dl or '∞'}M / {daily_l or '∞'}G day)", f"{grp} ({affected})", "quota")
                self._send_json({"ok": True, "affected": affected})
                return

            if path == "/api/scenes":
                scene = str(body.get("scene", "normal"))
                if scene not in ("normal", "gaming", "saver", "guest", "pause_all"):
                    self._send_json({"error": "Unknown scene."}, 400)
                    return
                store.update_settings({"active_scene": scene})
                with DB_LOCK:
                    if scene == "pause_all":
                        store.conn.execute(
                            "UPDATE devices SET status = 'paused', down_mbps = 0, up_mbps = 0 WHERE protected = 0 AND vip = 0 AND online = 1 AND status != 'pending'"
                        )
                    elif scene == "normal":
                        store.conn.execute("UPDATE devices SET status = 'active' WHERE status = 'paused' AND online = 1")
                    elif scene == "guest":
                        store.conn.execute("UPDATE devices SET down_limit = 2.0 WHERE grp = 'guest' AND (down_limit = 0 OR down_limit > 2.0)")
                    store.conn.commit()
                store.add_log("Admin", f"Activated scene: {scene}", "network", "scene")
                self._send_json({"ok": True, "scene": scene})
                return

            if path == "/api/devices/reset-usage":
                with DB_LOCK:
                    store.conn.execute("UPDATE devices SET daily_used_gb = 0, monthly_used_gb = 0, status = CASE WHEN status = 'throttled' THEN 'active' ELSE status END")
                    store.conn.commit()
                store.update_settings({"days_elapsed_in_cycle": 1})
                store.add_log("Admin", "Reset all device usage counters", "all", "quota")
                self._send_json({"ok": True})
                return

            # Wake-on-LAN
            wm = re.match(r"^/api/devices/([^/]+)/wol$", path)
            if wm:
                dev = store.get_device(wm.group(1))
                if not dev:
                    self._send_json({"error": "Device not found."}, 404)
                    return
                ok, msg = send_wake_on_lan(dev["mac"])
                store.add_log("Admin", "Sent Wake-on-LAN packet", f"{dev['name']} ({dev['mac']})", "device")
                self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)
                return

            # Device action
            m = re.match(r"^/api/devices/([^/]+)/action$", path)
            if m:
                dev_id = m.group(1)
                action = str(body.get("action", ""))
                dev = store.get_device(dev_id)
                if not dev:
                    self._send_json({"error": "Device not found."}, 404)
                    return
                if dev["protected"] and action in ("block", "pause15m", "pause1h"):
                    self._send_json({"error": "Protected admin device cannot be blocked."}, 400)
                    return

                settings = store.get_settings()
                adapter = build_adapter(settings.get("router_adapter", "demo"), settings)
                with DB_LOCK:
                    if action == "block":
                        res = adapter.set_block(dev["mac"], dev["ip"], True)
                        store.conn.execute("UPDATE devices SET status='blocked', paused_until=0, down_mbps=0, up_mbps=0 WHERE id=?", (dev_id,))
                        store.add_log("Admin", "Blocked device", f"{dev['name']} ({dev['mac']})", "security")
                        msg = res.message
                    elif action in ("pause15m", "pause1h"):
                        dur = 900 if action == "pause15m" else 3600
                        res = adapter.set_block(dev["mac"], dev["ip"], True)
                        store.conn.execute("UPDATE devices SET status='paused', paused_until=?, down_mbps=0, up_mbps=0 WHERE id=?", (time.time() + dur, dev_id))
                        store.add_log("Admin", f"Paused device ({'15m' if dur == 900 else '1h'})", dev["name"], "device")
                        msg = res.message
                    elif action in ("unblock", "approve"):
                        res = adapter.set_block(dev["mac"], dev["ip"], False)
                        new_status = "active" if dev["online"] else "offline"
                        if action == "approve":
                            store.conn.execute(
                                "UPDATE devices SET status=?, grp='guest', down_limit=5.0, up_limit=1.0, daily_limit_gb=2.0, auto_action='throttle', paused_until=0 WHERE id=?",
                                (new_status, dev_id),
                            )
                            store.add_log("Admin", "Approved new device (5 Mbps cap)", dev["name"], "security")
                        else:
                            store.conn.execute("UPDATE devices SET status=?, paused_until=0 WHERE id=?", (new_status, dev_id))
                            store.add_log("Admin", "Reconnected / unblocked device", dev["name"], "device")
                        msg = res.message
                    elif action == "reset_usage":
                        store.conn.execute("UPDATE devices SET daily_used_gb=0, monthly_used_gb=0, status=CASE WHEN status='throttled' THEN 'active' ELSE status END WHERE id=?", (dev_id,))
                        store.add_log("Admin", "Reset device usage", dev["name"], "quota")
                        msg = "Usage reset."
                    else:
                        self._send_json({"error": "Unsupported action."}, 400)
                        return
                    store.conn.commit()
                self._send_json({"ok": True, "message": msg, "device": store.get_device(dev_id)})
                return

            if path == "/api/speedtest":
                settings = store.get_settings()
                adapter = build_adapter(settings.get("router_adapter", "demo"), settings)
                ping, ping_note = adapter.measure_gateway_ping(settings.get("gateway_ip", "192.168.1.1"))
                down = round(float(settings.get("contracted_down_mbps", 30)) * random.uniform(0.75, 0.96), 1)
                up = round(float(settings.get("contracted_up_mbps", 3)) * random.uniform(0.72, 0.95), 2)
                ping_val = ping if ping is not None else random.randint(18, 30)
                jitter = random.randint(2, 6)
                with DB_LOCK:
                    store.conn.execute(
                        "INSERT INTO speed_tests (time_label, down_mbps, up_mbps, ping_ms, jitter_ms, simulated) VALUES (?,?,?,?,?,1)",
                        (now_label(), down, up, ping_val, jitter),
                    )
                    store.conn.commit()
                store.add_log("Admin", f"Speed test ({down}↓ / {up}↑ Mbps • {ping_val}ms)", "WAN", "speed")
                self._send_json({"ok": True, "down_mbps": down, "up_mbps": up, "ping_ms": ping_val, "jitter_ms": jitter, "ping_source": ping_note})
                return

            if path == "/api/schedules":
                name = str(body.get("name", "")).strip()
                if not name:
                    self._send_json({"error": "Schedule name required."}, 400)
                    return
                sch_id = "sch-" + secrets.token_hex(4)
                with DB_LOCK:
                    store.conn.execute("""
                        INSERT INTO schedules (id, name, target_type, target_id, action, limit_mbps, start_hm, end_hm, days, enabled)
                        VALUES (?,?,?,?,?,?,?,?,?,1)
                    """, (
                        sch_id, name, str(body.get("target_type", "group")), str(body.get("target_id", "kids")),
                        str(body.get("action", "disconnect")), float(body.get("limit_mbps", 0) or 0),
                        str(body.get("start_hm", "23:00")), str(body.get("end_hm", "07:00")), str(body.get("days", "daily")),
                    ))
                    store.conn.commit()
                store.add_log("Admin", f"Added schedule: {name}", str(body.get("target_id", "")), "schedule")
                self._send_json({"ok": True, "id": sch_id}, 201)
                return

            if path == "/api/alerts/read-all":
                with DB_LOCK:
                    store.conn.execute("UPDATE alerts SET read = 1")
                    store.conn.commit()
                self._send_json({"ok": True})
                return

            if path == "/api/router/reboot":
                settings = store.get_settings()
                adapter = build_adapter(settings.get("router_adapter", "demo"), settings)
                res = adapter.reboot()
                store.add_log("Admin", "Router reboot requested", settings.get("gateway_ip", ""), "admin")
                self._send_json({"ok": res.ok, "message": res.message}, 200 if res.ok else 400)
                return

            if path == "/api/restore":
                if not isinstance(body, dict) or not any(k in body for k in ("settings", "devices", "schedules")):
                    self._send_json({"error": "Invalid backup JSON format."}, 400)
                    return
                if isinstance(body.get("settings"), dict):
                    store.update_settings(body["settings"])
                with DB_LOCK:
                    if isinstance(body.get("devices"), list) and body["devices"]:
                        for d in body["devices"]:
                            if not isinstance(d, dict) or not validate_ip(str(d.get("ip", ""))) or not validate_mac(str(d.get("mac", ""))):
                                continue
                            store.conn.execute("""
                                INSERT OR REPLACE INTO devices (
                                    id, name, hostname, type, grp, ip, mac, conn, signal, online,
                                    status, protected, vip, down_mbps, up_mbps, down_limit, up_limit,
                                    daily_used_gb, daily_limit_gb, monthly_used_gb, monthly_limit_gb,
                                    auto_action, paused_until, notes, last_seen
                                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                            """, (
                                str(d.get("id") or ("dev-" + secrets.token_hex(4))),
                                str(d.get("name", "Device")),
                                str(d.get("hostname", "")),
                                str(d.get("type", "phone")),
                                str(d.get("group", d.get("grp", "family"))),
                                str(d["ip"]),
                                normalize_mac(str(d["mac"])),
                                str(d.get("conn", "Wi-Fi")),
                                int(d.get("signal", -55)),
                                1 if d.get("online", False) else 0,
                                str(d.get("status", "offline")),
                                1 if d.get("protected", False) else 0,
                                1 if d.get("vip", False) else 0,
                                float(d.get("down_mbps", 0) or 0),
                                float(d.get("up_mbps", 0) or 0),
                                float(d.get("down_limit", 0) or 0),
                                float(d.get("up_limit", 0) or 0),
                                float(d.get("daily_used_gb", 0) or 0),
                                float(d.get("daily_limit_gb", 0) or 0),
                                float(d.get("monthly_used_gb", 0) or 0),
                                float(d.get("monthly_limit_gb", 0) or 0),
                                str(d.get("auto_action", "notify")),
                                float(d.get("paused_until", 0) or 0),
                                str(d.get("notes", "")),
                                str(d.get("last_seen", now_label())),
                            ))
                    if isinstance(body.get("schedules"), list):
                        store.conn.execute("DELETE FROM schedules")
                        for s in body["schedules"]:
                            if not isinstance(s, dict) or not s.get("name"):
                                continue
                            store.conn.execute("""
                                INSERT OR REPLACE INTO schedules (id, name, target_type, target_id, action, limit_mbps, start_hm, end_hm, days, enabled)
                                VALUES (?,?,?,?,?,?,?,?,?,?)
                            """, (
                                str(s.get("id") or ("sch-" + secrets.token_hex(4))),
                                str(s["name"]),
                                str(s.get("target_type", "group")),
                                str(s.get("target_id", "kids")),
                                str(s.get("action", "disconnect")),
                                float(s.get("limit_mbps", 0) or 0),
                                str(s.get("start_hm", "23:00")),
                                str(s.get("end_hm", "07:00")),
                                str(s.get("days", "daily")),
                                1 if s.get("enabled", True) else 0,
                            ))
                    store.conn.commit()
                store.add_log("Admin", "Restored JSON backup", "backup.json", "admin")
                self._send_json({"ok": True})
                return

            self._send_json({"error": "Endpoint not found."}, 404)

        # ---------- PUT ----------
        def do_PUT(self) -> None:
            if not self._check_origin():
                self._send_json({"error": "Invalid request origin."}, 403)
                return
            path = urlparse(self.path).path
            body = self._read_json()
            if not self._require_auth():
                return

            if path == "/api/settings":
                if "gateway_ip" in body and not validate_ip(str(body["gateway_ip"])):
                    self._send_json({"error": "Invalid gateway IP."}, 400)
                    return
                updated = store.update_settings(body)
                store.add_log("Admin", "Updated system settings", updated.get("router_adapter", ""), "admin")
                self._send_json({"ok": True, "settings": updated})
                return

            m = re.match(r"^/api/devices/([^/]+)$", path)
            if m:
                dev_id = m.group(1)
                dev = store.get_device(dev_id)
                if not dev:
                    self._send_json({"error": "Device not found."}, 404)
                    return
                dl = max(0.0, float(body.get("down_limit", dev["down_limit"]) or 0))
                ul = max(0.0, float(body.get("up_limit", dev["up_limit"]) or 0))
                with DB_LOCK:
                    store.conn.execute("""
                        UPDATE devices SET
                            name=?, grp=?, type=?, down_limit=?, up_limit=?,
                            daily_limit_gb=?, monthly_limit_gb=?, auto_action=?,
                            vip=?, protected=?, notes=?
                        WHERE id=?
                    """, (
                        str(body.get("name", dev["name"])).strip() or dev["name"],
                        str(body.get("group", dev["group"])),
                        str(body.get("type", dev["type"])),
                        dl, ul,
                        max(0.0, float(body.get("daily_limit_gb", dev["daily_limit_gb"]) or 0)),
                        max(0.0, float(body.get("monthly_limit_gb", dev["monthly_limit_gb"]) or 0)),
                        str(body.get("auto_action", dev["auto_action"])),
                        1 if body.get("vip", dev["vip"]) else 0,
                        1 if body.get("protected", dev["protected"]) else 0,
                        str(body.get("notes", dev["notes"])),
                        dev_id,
                    ))
                    store.conn.commit()
                settings = store.get_settings()
                adapter = build_adapter(settings.get("router_adapter", "demo"), settings)
                if adapter.supports_limit:
                    adapter.set_speed_limit(dev["mac"], dev["ip"], dl, ul)
                store.add_log("Admin", f"Updated limits ({dl or '∞'}M)", dev["name"], "quota")
                self._send_json({"ok": True, "device": store.get_device(dev_id)})
                return

            m = re.match(r"^/api/schedules/([^/]+)$", path)
            if m:
                with DB_LOCK:
                    store.conn.execute("UPDATE schedules SET enabled = ? WHERE id = ?", (1 if body.get("enabled", True) else 0, m.group(1)))
                    store.conn.commit()
                self._send_json({"ok": True})
                return

            self._send_json({"error": "Endpoint not found."}, 404)

        # ---------- DELETE ----------
        def do_DELETE(self) -> None:
            if not self._check_origin():
                self._send_json({"error": "Invalid request origin."}, 403)
                return
            path = urlparse(self.path).path
            if not self._require_auth():
                return

            m = re.match(r"^/api/schedules/([^/]+)$", path)
            if m:
                with DB_LOCK:
                    store.conn.execute("DELETE FROM schedules WHERE id = ?", (m.group(1),))
                    store.conn.commit()
                store.add_log("Admin", "Deleted schedule", m.group(1), "schedule")
                self._send_json({"ok": True})
                return

            dm = re.match(r"^/api/devices/([^/]+)$", path)
            if dm:
                dev = store.get_device(dm.group(1))
                if not dev:
                    self._send_json({"error": "Device not found."}, 404)
                    return
                if dev["protected"]:
                    self._send_json({"error": "Protected admin device cannot be deleted."}, 400)
                    return
                with DB_LOCK:
                    store.conn.execute("DELETE FROM devices WHERE id = ?", (dm.group(1),))
                    store.conn.commit()
                store.add_log("Admin", "Removed device record", f"{dev['name']} ({dev['mac']})", "device")
                self._send_json({"ok": True})
                return

            self._send_json({"error": "Endpoint not found."}, 404)

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="NetGuard Sole-Admin Router Monitor Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (use 0.0.0.0 to allow phone on same Wi-Fi)")
    parser.add_argument("--port", type=int, default=8787, help="Port to listen on (default: 8787)")
    parser.add_argument("--db", default=str(DEFAULT_DB), help="SQLite DB path")
    args = parser.parse_args()

    store = NetGuardStore(Path(args.db))
    stop_event = threading.Event()
    threading.Thread(target=monitor_loop, args=(store, stop_event, 3.0), daemon=True).start()

    server = ThreadingHTTPServer((args.host, args.port), make_handler(store))
    print(f"NetGuard Admin Server running at http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        server.server_close()


if __name__ == "__main__":
    main()
