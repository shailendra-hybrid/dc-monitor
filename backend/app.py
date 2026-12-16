"""
DC Monitor — SNMP monitoring for Delta UPS + Delta Ikool rack cooling
Backend: Flask + APScheduler + pysnmp + pywebpush
"""

import os
import json
import time
import hashlib
import secrets
import sqlite3
import logging
from datetime import datetime, timedelta, timezone
from functools import wraps

import requests as http_requests

from flask import Flask, request, jsonify, send_from_directory, make_response
from apscheduler.schedulers.background import BackgroundScheduler
import asyncio
from pysnmp.hlapi.asyncio import Slim, ObjectType, ObjectIdentity

try:
    from pywebpush import webpush, WebPushException
    WEBPUSH_AVAILABLE = True
except ImportError:
    WEBPUSH_AVAILABLE = False

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
SNMP_COMMUNITY = os.environ.get("SNMP_COMMUNITY", "public")
POLL_INTERVAL = int(os.environ.get("POLL_INTERVAL", "60"))  # seconds
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "changeme")
SECRET_KEY = os.environ.get("SECRET_KEY", secrets.token_hex(32))
VAPID_PRIVATE_KEY = os.environ.get("VAPID_PRIVATE_KEY", "")
VAPID_PUBLIC_KEY = os.environ.get("VAPID_PUBLIC_KEY", "")
VAPID_EMAIL = os.environ.get("VAPID_EMAIL", "mailto:admin@example.com")
SESSION_MAX_AGE = 30 * 24 * 3600  # 30 days in seconds
DB_PATH = os.environ.get("DB_PATH", "/data/dcmonitor.db")

IST = timezone(timedelta(hours=5, minutes=30))

# ---------------------------------------------------------------------------
# Device definitions
# ---------------------------------------------------------------------------
# Delta UPS OID bases
_V4_BASE = "1.3.6.1.4.1.2254.2.4"  # DeltaUPSv4-MIB (enums 0-indexed)
_V5_BASE = "1.3.6.1.4.1.2254.2.5"  # DeltaUPSv5-MIB (enums 1-indexed)

# V4 OIDs — enums are 0-indexed
# MIB path:  dupsIdent(.1) dupsInput(.4) dupsOutput(.5) dupsBattery(.7) dupsAlarm(.9)
# Battery:   .7.1=condition .7.2=status .7.3=charge .7.4=secondsOnBat
#            .7.5=estimatedTime .7.6=voltage .7.7=current .7.8=capacity .7.9=temperature
# Output:    .5.1=source .5.2=freq1 .5.3=freq12 .5.4=volt1 .5.5=volt12
#            .5.6=current1 .5.7=load1
UPS_OIDS_V4 = {
    "output_source":      f"{_V4_BASE}.5.1.0",
    "battery_capacity":   f"{_V4_BASE}.7.8.0",
    "battery_condition":  f"{_V4_BASE}.7.1.0",
    "battery_status":     f"{_V4_BASE}.7.2.0",
    "battery_charge":     f"{_V4_BASE}.7.3.0",
    "seconds_on_battery": f"{_V4_BASE}.7.4.0",
    "estimated_time":     f"{_V4_BASE}.7.5.0",
    "battery_voltage":    f"{_V4_BASE}.7.6.0",   # was .7.5 (estimatedTime) — FIXED
    "battery_current":    f"{_V4_BASE}.7.7.0",
    "battery_temperature":f"{_V4_BASE}.7.9.0",
    "input_voltage":      f"{_V4_BASE}.4.3.0",
    "input_frequency":    f"{_V4_BASE}.4.2.0",
    "output_voltage":     f"{_V4_BASE}.5.4.0",
    "output_current":     f"{_V4_BASE}.5.6.0",
    "output_load":        f"{_V4_BASE}.5.7.0",
    "alarm_power_fail":   f"{_V4_BASE}.9.2.0",
    "alarm_battery_low":  f"{_V4_BASE}.9.3.0",
}

# V5 OIDs — enums are 1-indexed, different sub-OID positions
# Battery:   .7.1=condition .7.2=status .7.3=charge .7.4=secondsOnBat
#            .7.5=estimatedTime .7.6=posVoltage .7.7=negVoltage .7.8=posCurrent
#            .7.9=negCurrent .7.10=posCapacity .7.11=negCapacity .7.12=temperature
# Output:    .5.1=source .5.2=freq1 .5.3=freq12 .5.4=volt1 .5.5=volt12
#            .5.6=current1 .5.7=power1 .5.8=load1
UPS_OIDS_V5 = {
    "output_source":      f"{_V5_BASE}.5.1.0",
    "battery_capacity":   f"{_V5_BASE}.7.10.0",   # posCapacity in v5
    "battery_condition":  f"{_V5_BASE}.7.1.0",
    "battery_status":     f"{_V5_BASE}.7.2.0",
    "battery_charge":     f"{_V5_BASE}.7.3.0",
    "seconds_on_battery": f"{_V5_BASE}.7.4.0",
    "estimated_time":     f"{_V5_BASE}.7.5.0",
    "battery_voltage":    f"{_V5_BASE}.7.6.0",    # posVoltage
    "battery_current":    f"{_V5_BASE}.7.8.0",    # posCurrent
    "battery_temperature":f"{_V5_BASE}.7.12.0",   # shifted in v5
    "input_voltage":      f"{_V5_BASE}.4.3.0",
    "input_frequency":    f"{_V5_BASE}.4.2.0",
    "output_voltage":     f"{_V5_BASE}.5.4.0",
    "output_current":     f"{_V5_BASE}.5.6.0",
    "output_power":       f"{_V5_BASE}.5.7.0",    # power1 in v5
    "output_load":        f"{_V5_BASE}.5.8.0",    # load1 shifted to .5.8 in v5
    "alarm_power_fail":   f"{_V5_BASE}.9.2.0",
    "alarm_battery_low":  f"{_V5_BASE}.9.3.0",
}

# Standard RFC1628 UPS-MIB OIDs (last-resort fallback)
UPS_OIDS_RFC1628 = {
    "battery_status":    "1.3.6.1.2.1.33.1.2.1.0",   # upsEstimatedChargeRemaining uses .4
    "battery_capacity":  "1.3.6.1.2.1.33.1.2.4.0",
    "battery_voltage":   "1.3.6.1.2.1.33.1.2.5.0",
    "battery_temperature":"1.3.6.1.2.1.33.1.2.7.0",
    "seconds_on_battery":"1.3.6.1.2.1.33.1.2.2.0",
    "estimated_time":    "1.3.6.1.2.1.33.1.2.3.0",
    "input_voltage":     "1.3.6.1.2.1.33.1.3.3.1.3.1",
    "input_frequency":   "1.3.6.1.2.1.33.1.3.3.1.2.1",
    "output_source":     "1.3.6.1.2.1.33.1.4.1.0",
    "output_voltage":    "1.3.6.1.2.1.33.1.4.4.1.2.1",
    "output_current":    "1.3.6.1.2.1.33.1.4.4.1.3.1",
    "output_power":      "1.3.6.1.2.1.33.1.4.4.1.4.1",
    "output_load":       "1.3.6.1.2.1.33.1.4.4.1.5.1",
}

# Placeholder — will be set per-device by auto-detect
UPS_OIDS = UPS_OIDS_V4  # default; overridden at runtime

# Delta Ikool / EMS2000 OIDs (enterprise MIB under .2.41)
# The EMS2000 controller uses TWO MIB subtrees:
#   .2.41 — controller identity, digital/analog inputs, sensor hub, relay outputs
#   .2.40 — environmental sensor readings (temperature, humidity, door status)
# Both are under the Delta enterprise OID 1.3.6.1.4.1.2254
# The .2.40 OIDs were confirmed from working Home Assistant SNMP integration.
_EMS_BASE = "1.3.6.1.4.1.2254.2.41"
_EMS_SENSOR_BASE = "1.3.6.1.4.1.2254.2.40"

COOLING_OIDS = {
    # --- .2.41 tree: Controller identity & alarms ---
    # Identity (useful for health check / reachability)
    "manufacturer":     f"{_EMS_BASE}.1.1.0",   # "Delta"
    "model":            f"{_EMS_BASE}.1.2.0",   # "EMS2000"
    "serial":           f"{_EMS_BASE}.1.3.0",
    "firmware":         f"{_EMS_BASE}.1.5.0",
    # Sensor HUB status — 1=normal/off, other=alarm
    "hub_smoke_detector": f"{_EMS_BASE}.2.3.0",  # Smoke Detector (HUB 1)
    "hub_beacon":       f"{_EMS_BASE}.2.4.0",    # Beacon (HUB 2)
    # Relay outputs — 1=normal, 2=alarm
    "relay1":           f"{_EMS_BASE}.2.11.0",
    "relay2":           f"{_EMS_BASE}.2.12.0",
    # Digital inputs — 0=off(normal), other=alarm
    "di_water_leak":    f"{_EMS_BASE}.2.13.0",   # DI1: Water Leakage
    "di2":              f"{_EMS_BASE}.2.14.0",   # DI2
    "di3":              f"{_EMS_BASE}.2.15.0",   # DI3
    "di_smoke":         f"{_EMS_BASE}.2.16.0",   # DI4: Smoke
    # Analog inputs
    "ai1_value":        f"{_EMS_BASE}.2.17.0",   # AI1
    "ai2_value":        f"{_EMS_BASE}.2.18.0",   # AI2
    "ai3_value":        f"{_EMS_BASE}.2.19.0",   # AI3 (shows -23.0 C on web)
    "ai4_leakage":      f"{_EMS_BASE}.2.20.0",   # AI4: Leakage (raw ADC, e.g. 1022)

    # --- .2.40 tree: Environmental sensor readings (confirmed via probe) ---
    # Col 1 = sensor index, Col 2 = name ("EMS1000"), Col 9 = status text
    # Temperature: raw ÷ 10 = °C (e.g. 247 = 24.7°C)
    "temperature":      f"{_EMS_SENSOR_BASE}.3.2.1.3.1",
    # Humidity: raw integer = %RH directly (e.g. 54 = 54%)
    "humidity":         f"{_EMS_SENSOR_BASE}.3.2.1.4.1",
    # Door status: 2=Open, 3=Closed, 7=lowerLayerDown
    "door_status":      f"{_EMS_SENSOR_BASE}.3.2.1.5.1",
}

# APC ATS OIDs — AP4421/AP4423A with ats5g firmware
# Confirmed via SNMP probe: phase tables (.5.3.3 and .5.4.3) are EMPTY on this
# 5G generation ATS. No voltage/current readings available via SNMP.
# Data comes from atsIdent (.1), atsStatus (.5.1), atsInputEntry (.5.3.2.1),
# and atsOutputEntry (.5.4.2.1).
_APC_ATS_BASE = "1.3.6.1.4.1.318.1.1.8"

ATS_OIDS = {
    # --- Identity (.1.X.0) ---
    "model":               f"{_APC_ATS_BASE}.1.5.0",    # "AP4423A"
    "serial":              f"{_APC_ATS_BASE}.1.6.0",    # serial number
    "nominal_voltage":     f"{_APC_ATS_BASE}.1.7.0",    # 230 (V)
    "nominal_frequency":   f"{_APC_ATS_BASE}.1.8.0",    # 50 (Hz)
    "nominal_current":     f"{_APC_ATS_BASE}.1.9.0",    # 16 (A)
    # --- Status scalars (.5.1.X.0) ---
    "redundancy_state":    f"{_APC_ATS_BASE}.5.1.1.0",  # 1=redundant, 2=notRedundant
    "selected_source":     f"{_APC_ATS_BASE}.5.1.2.0",  # 1=sourceA, 2=sourceB
    "comm_status":         f"{_APC_ATS_BASE}.5.1.3.0",  # 2=established
    "power_supply_5v12v":  f"{_APC_ATS_BASE}.5.1.4.0",  # 2=normal
    "overload":            f"{_APC_ATS_BASE}.5.1.6.0",  # 1=overload, 2=notOverload
    "switch_count":        f"{_APC_ATS_BASE}.5.1.18.0", # total source switch count
    # --- Input source table (.5.3.2.1.col.source) ---
    "source1_line_state":  f"{_APC_ATS_BASE}.5.3.2.1.2.1",  # 1=ok, 2=fail
    "source2_line_state":  f"{_APC_ATS_BASE}.5.3.2.1.2.2",
    "source1_frequency":   f"{_APC_ATS_BASE}.5.3.2.1.4.1",  # Hz (integer)
    "source2_frequency":   f"{_APC_ATS_BASE}.5.3.2.1.4.2",
    "source1_name":        f"{_APC_ATS_BASE}.5.3.2.1.6.1",  # "Source A"
    "source2_name":        f"{_APC_ATS_BASE}.5.3.2.1.6.2",  # "Source B"
    # --- Output table (.5.4.2.1.col.index) ---
    "output_frequency":    f"{_APC_ATS_BASE}.5.4.2.1.4.1",  # Hz (integer)
}

# Devices — update IPs in .env or here
DEVICES = []

# Tracks which MIB version each UPS device uses: device_id -> "v4" | "v5" | "rfc1628"
device_mib_version = {}

def detect_ups_mib_version(ip):
    """Auto-detect whether a Delta UPS speaks v4, v5, or RFC1628 MIB.

    Try the identity OID (.1.1.0 = manufacturer) on each base.
    Whichever returns data wins. Falls back to RFC1628.
    """
    # Try v5 first (newer devices)
    val = snmp_get(ip, f"{_V5_BASE}.1.1.0")
    if val is not None:
        logger.info(f"UPS {ip}: detected DeltaUPSv5-MIB")
        return "v5"
    # Try v4
    val = snmp_get(ip, f"{_V4_BASE}.1.1.0")
    if val is not None:
        logger.info(f"UPS {ip}: detected DeltaUPSv4-MIB")
        return "v4"
    # Try RFC1628 sysDescr
    val = snmp_get(ip, "1.3.6.1.2.1.33.1.1.1.0")
    if val is not None:
        logger.info(f"UPS {ip}: using RFC1628 UPS-MIB fallback")
        return "rfc1628"
    # Last resort — try sysDescr to confirm SNMP is alive at all
    val = snmp_get(ip, "1.3.6.1.2.1.1.1.0")
    if val is not None:
        logger.warning(f"UPS {ip}: SNMP alive (sysDescr={val}) but no Delta/RFC1628 OIDs — using v4 as default")
        return "v4"
    logger.error(f"UPS {ip}: no SNMP response at all")
    return "v4"

def get_ups_oids(mib_ver):
    """Return the correct OID map for a MIB version."""
    if mib_ver == "v5":
        return UPS_OIDS_V5
    elif mib_ver == "rfc1628":
        return UPS_OIDS_RFC1628
    return UPS_OIDS_V4

def _base_devices():
    """Return device list from env vars (no SNMP calls)."""
    return [
        {
            "id": "ups1",
            "name": os.environ.get("UPS1_NAME", "Delta UPS #1"),
            "ip": os.environ.get("UPS1_IP", "10.252.1.18"),
            "type": "ups",
            "oids": UPS_OIDS_V4,  # temporary default; replaced by auto-detect
            "mib_version": None,  # None = not yet detected
        },
        {
            "id": "ups2",
            "name": os.environ.get("UPS2_NAME", "Delta UPS #2"),
            "ip": os.environ.get("UPS2_IP", "10.252.1.19"),
            "type": "ups",
            "oids": UPS_OIDS_V4,
            "mib_version": None,
        },
        {
            "id": "ikool1",
            "name": os.environ.get("IKOOL_NAME", "Delta Ikool Rack"),
            "ip": os.environ.get("IKOOL_IP", "10.252.1.20"),
            "type": "cooling",
            "oids": COOLING_OIDS,
            "mib_version": "ems2000",
        },
        {
            "id": "ats1",
            "name": os.environ.get("ATS_NAME", "APC ATS"),
            "ip": os.environ.get("ATS_IP", "10.252.1.21"),
            "type": "ats",
            "oids": ATS_OIDS,
            "mib_version": "apc",
        },
    ]

def load_devices_deferred():
    """Load device list without SNMP calls. MIB detection happens on first poll."""
    global DEVICES
    DEVICES = _base_devices()
    logger.info(f"Loaded {len(DEVICES)} devices (MIB detection deferred to first poll)")

def load_devices():
    """Load devices AND run MIB auto-detection (blocks on SNMP). Used by __main__."""
    global DEVICES
    DEVICES = _base_devices()
    _detect_all_ups()

def _detect_all_ups():
    """Run MIB auto-detection for all UPS devices."""
    for device in DEVICES:
        if device["type"] == "ups" and device.get("mib_version") is None:
            mib_ver = detect_ups_mib_version(device["ip"])
            device_mib_version[device["id"]] = mib_ver
            device["oids"] = get_ups_oids(mib_ver)
            device["mib_version"] = mib_ver
            logger.info(f"Device {device['id']} ({device['ip']}): using {mib_ver} OIDs")

# ---------------------------------------------------------------------------
# Enums for human-readable values
# V4 is 0-indexed, V5 is 1-indexed — we store both so lookups work either way
# ---------------------------------------------------------------------------
OUTPUT_SOURCE_MAP_V4 = {
    0: "Normal (AC)", 1: "Battery", 2: "Bypass", 3: "Reducing",
    4: "Boosting", 5: "Manual Bypass", 6: "Other", 7: "None",
}
OUTPUT_SOURCE_MAP_V5 = {
    1: "Normal (AC)", 2: "Battery", 3: "Bypass", 4: "Reducing",
    5: "Boosting", 6: "Manual Bypass", 7: "Other", 8: "None", 9: "Eco",
}

BATTERY_CONDITION_MAP_V4 = {0: "Good", 1: "Weak", 2: "Replace"}
BATTERY_CONDITION_MAP_V5 = {1: "Good", 2: "Weak", 3: "Replace"}

BATTERY_STATUS_MAP_V4 = {0: "OK", 1: "Low", 2: "Depleted"}
BATTERY_STATUS_MAP_V5 = {1: "OK", 2: "Low", 3: "Depleted"}

BATTERY_CHARGE_MAP_V4 = {0: "Floating", 1: "Charging", 2: "Resting", 3: "Discharging"}
BATTERY_CHARGE_MAP_V5 = {1: "Floating", 2: "Charging", 3: "Resting", 4: "Discharging"}

# RFC1628 output source values
OUTPUT_SOURCE_MAP_RFC = {
    1: "Other", 2: "None", 3: "Normal (AC)", 4: "Bypass",
    5: "Battery", 6: "Booster", 7: "Reducer",
}

# Which enum value means "Normal/AC" for each MIB version
NORMAL_AC_VALUE = {"v4": 0, "v5": 1, "rfc1628": 3}
# Which enum value means "Good" battery condition
GOOD_BATTERY_VALUE = {"v4": 0, "v5": 1}

# Per-version enum map sets (selected at runtime)
ENUM_MAPS = {
    "v4": {
        "output_source": OUTPUT_SOURCE_MAP_V4,
        "battery_condition": BATTERY_CONDITION_MAP_V4,
        "battery_status": BATTERY_STATUS_MAP_V4,
        "battery_charge": BATTERY_CHARGE_MAP_V4,
    },
    "v5": {
        "output_source": OUTPUT_SOURCE_MAP_V5,
        "battery_condition": BATTERY_CONDITION_MAP_V5,
        "battery_status": BATTERY_STATUS_MAP_V5,
        "battery_charge": BATTERY_CHARGE_MAP_V5,
    },
    "rfc1628": {
        "output_source": OUTPUT_SOURCE_MAP_RFC,
        "battery_condition": BATTERY_CONDITION_MAP_V4,  # RFC has no condition enum
        "battery_status": BATTERY_STATUS_MAP_V4,
        "battery_charge": BATTERY_CHARGE_MAP_V4,
    },
}

ATS_SELECTED_SOURCE_MAP = {
    1: "Source A",
    2: "Source B",
}

ATS_REDUNDANCY_MAP = {
    1: "Redundant",
    2: "Not Redundant",
}

ATS_LINE_STATE_MAP = {
    1: "OK",
    2: "Failed",
}

ATS_COMM_STATUS_MAP = {
    1: "Not Discovered",
    2: "Established",
    3: "Lost",
}

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db

def init_db():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS push_subscriptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            endpoint TEXT UNIQUE NOT NULL,
            keys_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS poll_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            data_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS alert_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            message TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            notified INTEGER DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_poll_device_ts
            ON poll_history(device_id, timestamp);
        CREATE INDEX IF NOT EXISTS idx_alert_ts
            ON alert_log(timestamp);
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
    """)
    # Seed default settings if not present
    defaults = {
        "telegram_bot_token": "",
        "telegram_chat_ids": "[]",
        "battery_warn_pct": "50",
        "battery_critical_pct": "30",
        "telegram_enabled": "false",
    }
    for k, v in defaults.items():
        db.execute(
            "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v)
        )
    db.commit()
    db.close()

# ---------------------------------------------------------------------------
# Settings helpers
# ---------------------------------------------------------------------------
def get_setting(key, default=""):
    """Read a single setting from the DB."""
    db = get_db()
    row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    db.close()
    return row["value"] if row else default

def set_setting(key, value):
    """Write a single setting to the DB."""
    db = get_db()
    db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, str(value)))
    db.commit()
    db.close()

def get_telegram_config():
    """Return full Telegram config dict."""
    return {
        "bot_token": get_setting("telegram_bot_token", ""),
        "chat_ids": json.loads(get_setting("telegram_chat_ids", "[]")),
        "battery_warn_pct": int(get_setting("battery_warn_pct", "50")),
        "battery_critical_pct": int(get_setting("battery_critical_pct", "30")),
        "enabled": get_setting("telegram_enabled", "false") == "true",
    }

def get_battery_thresholds():
    """Return (warn_pct, critical_pct) from settings."""
    cfg = get_telegram_config()
    return cfg["battery_warn_pct"], cfg["battery_critical_pct"]

# ---------------------------------------------------------------------------
# Telegram
# ---------------------------------------------------------------------------
def send_telegram_alert(title, body):
    """Send alert message to all configured Telegram chat IDs."""
    cfg = get_telegram_config()
    if not cfg["enabled"] or not cfg["bot_token"] or not cfg["chat_ids"]:
        return
    text = f"*{_tg_escape(title)}*\n{_tg_escape(body)}"
    url = f"https://api.telegram.org/bot{cfg['bot_token']}/sendMessage"
    for chat_id in cfg["chat_ids"]:
        chat_id = str(chat_id).strip()
        if not chat_id:
            continue
        try:
            resp = http_requests.post(url, json={
                "chat_id": chat_id,
                "text": text,
                "parse_mode": "MarkdownV2",
                "disable_web_page_preview": True,
            }, timeout=10)
            if not resp.ok:
                logger.warning(f"Telegram send failed for chat {chat_id}: {resp.status_code} {resp.text}")
        except Exception as e:
            logger.warning(f"Telegram error for chat {chat_id}: {e}")

def _tg_escape(text):
    """Escape special characters for Telegram MarkdownV2."""
    special = r'_[]()~`>#+-=|{}.!'
    out = []
    for ch in text:
        if ch in special:
            out.append('\\')
        out.append(ch)
    return ''.join(out)

# ---------------------------------------------------------------------------
# SNMP Polling
# ---------------------------------------------------------------------------
latest_data = {}  # device_id -> { metric: value, ... , _timestamp, _reachable }
previous_alarms = {}  # device_id -> set of active alarm keys

logger = logging.getLogger("dcmonitor")


async def _snmp_get_async(ip, oid_str):
    """Async SNMP GET for a single OID using pysnmp Slim API."""
    slim = Slim(1)
    try:
        errorIndication, errorStatus, errorIndex, varBinds = await slim.get(
            SNMP_COMMUNITY,
            ip, 161,
            ObjectType(ObjectIdentity(oid_str)),
            timeout=5, retries=1,
        )
    finally:
        slim.close()
    if errorIndication or errorStatus:
        return None
    for varBind in varBinds:
        val = varBind[1]
        try:
            return int(val)
        except (ValueError, TypeError):
            return str(val)
    return None


async def _snmp_get_bulk_async(ip, oid_map):
    """Fetch multiple OIDs from one device in a single SNMP session.

    pysnmp Slim.get() accepts multiple ObjectType args in one call,
    so the agent returns all values in a single UDP round-trip.
    We chunk into groups of 10 to stay within typical agent limits.
    """
    result = {}
    keys = list(oid_map.keys())
    CHUNK = 10
    slim = Slim(1)
    try:
        for i in range(0, len(keys), CHUNK):
            chunk_keys = keys[i : i + CHUNK]
            obj_types = [ObjectType(ObjectIdentity(oid_map[k])) for k in chunk_keys]
            try:
                errorIndication, errorStatus, errorIndex, varBinds = await slim.get(
                    SNMP_COMMUNITY,
                    ip, 161,
                    *obj_types,
                    timeout=3, retries=1,
                )
            except Exception as e:
                logger.warning(f"SNMP bulk error for {ip}: {e}")
                for k in chunk_keys:
                    result[k] = None
                continue

            if errorIndication:
                logger.warning(f"SNMP indication {ip}: {errorIndication}")
                for k in chunk_keys:
                    result[k] = None
                continue
            if errorStatus:
                logger.warning(f"SNMP status {ip}: {errorStatus.prettyPrint()} at index {errorIndex}")
                for k in chunk_keys:
                    result[k] = None
                continue

            for idx, varBind in enumerate(varBinds):
                key = chunk_keys[idx]
                val = varBind[1]
                # noSuchObject / noSuchInstance / endOfMibView → None
                val_str = str(val)
                if "noSuch" in val_str or "endOfMibView" in val_str:
                    result[key] = None
                    continue
                try:
                    result[key] = int(val)
                except (ValueError, TypeError):
                    result[key] = val_str
    finally:
        slim.close()
    return result


def snmp_get(ip, oid_str):
    """Get a single SNMP OID value. Returns int/str or None on error."""
    try:
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(_snmp_get_async(ip, oid_str))
        finally:
            loop.close()
    except Exception as e:
        logger.warning(f"SNMP error for {ip} OID {oid_str}: {e}")
        return None


def snmp_get_bulk(ip, oid_map):
    """Get multiple OIDs in one shot. Returns {key: value_or_None}."""
    try:
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(_snmp_get_bulk_async(ip, oid_map))
        finally:
            loop.close()
    except Exception as e:
        logger.warning(f"SNMP bulk error for {ip}: {e}")
        return {k: None for k in oid_map}


def poll_device(device):
    """Poll all OIDs for a device using bulk get, return dict of values."""
    result = snmp_get_bulk(device["ip"], device["oids"])
    reachable = any(v is not None for v in result.values())

    # For cooling: convert raw sensor values to human-readable
    if device["type"] == "cooling":
        # Temperature: raw value ÷ 10 = °C
        if result.get("temperature") is not None:
            try:
                result["temperature_c"] = int(result["temperature"]) / 10.0
            except (ValueError, TypeError):
                result["temperature_c"] = None
        # Humidity: raw integer = %RH directly (e.g. 54 = 54%)
        if result.get("humidity") is not None:
            try:
                result["humidity_pct"] = float(int(result["humidity"]))
            except (ValueError, TypeError):
                result["humidity_pct"] = None
        # Door status: 2=Open, 3=Closed, 7=lowerLayerDown
        if result.get("door_status") is not None:
            try:
                dval = int(result["door_status"])
                result["door_label"] = {2: "Open", 3: "Closed", 7: "Link Down"}.get(dval, f"Unknown ({dval})")
                result["door_open"] = (dval == 2)
            except (ValueError, TypeError):
                result["door_label"] = None
                result["door_open"] = None

    result["_reachable"] = reachable
    result["_timestamp"] = datetime.now(IST).isoformat()
    return result

def enrich_ups_data(raw, mib_ver="v4"):
    """Add human-readable labels to UPS data using version-correct enum maps."""
    enriched = dict(raw)
    maps = ENUM_MAPS.get(mib_ver, ENUM_MAPS["v4"])
    normal_val = NORMAL_AC_VALUE.get(mib_ver, 0)

    if raw.get("output_source") is not None:
        enriched["output_source_label"] = maps["output_source"].get(
            raw["output_source"], f"Unknown ({raw['output_source']})"
        )
        enriched["ac_available"] = raw["output_source"] == normal_val
    if raw.get("battery_condition") is not None:
        enriched["battery_condition_label"] = maps["battery_condition"].get(
            raw["battery_condition"], "Unknown"
        )
    if raw.get("battery_status") is not None:
        enriched["battery_status_label"] = maps["battery_status"].get(
            raw["battery_status"], "Unknown"
        )
    if raw.get("battery_charge") is not None:
        enriched["battery_charge_label"] = maps["battery_charge"].get(
            raw["battery_charge"], "Unknown"
        )
    # Delta values are in 1/10 unit; RFC1628 values are already in volts/Hz
    if mib_ver in ("v4", "v5"):
        if raw.get("input_voltage") is not None:
            enriched["input_voltage_v"] = raw["input_voltage"] / 10.0
        if raw.get("input_frequency") is not None:
            enriched["input_frequency_hz"] = raw["input_frequency"] / 10.0
        if raw.get("output_voltage") is not None:
            enriched["output_voltage_v"] = raw["output_voltage"] / 10.0
        if raw.get("battery_voltage") is not None:
            enriched["battery_voltage_v"] = raw["battery_voltage"] / 10.0
        if raw.get("output_current") is not None:
            enriched["output_current_a"] = raw["output_current"] / 10.0
    else:
        # RFC1628 — values in native units
        if raw.get("input_voltage") is not None:
            enriched["input_voltage_v"] = float(raw["input_voltage"])
        if raw.get("input_frequency") is not None:
            enriched["input_frequency_hz"] = raw["input_frequency"] / 10.0
        if raw.get("output_voltage") is not None:
            enriched["output_voltage_v"] = float(raw["output_voltage"])
        if raw.get("battery_voltage") is not None:
            enriched["battery_voltage_v"] = float(raw["battery_voltage"])
    # Estimated time (minutes)
    if raw.get("estimated_time") is not None:
        enriched["estimated_time_min"] = raw["estimated_time"]
    # Store MIB version for frontend
    enriched["_mib_version"] = mib_ver
    return enriched

def enrich_ats_data(raw):
    """Add human-readable labels to ATS data.

    AP4421/AP4423A with ats5g firmware does NOT expose voltage/current via SNMP.
    Available: source selection, redundancy, overload, comm status, frequencies,
    source line states, switch count, identity/ratings.
    """
    enriched = dict(raw)
    if raw.get("selected_source") is not None:
        enriched["selected_source_label"] = ATS_SELECTED_SOURCE_MAP.get(
            raw["selected_source"], f"Unknown ({raw['selected_source']})"
        )
    if raw.get("redundancy_state") is not None:
        enriched["redundancy_label"] = ATS_REDUNDANCY_MAP.get(
            raw["redundancy_state"], "Unknown"
        )
    if raw.get("comm_status") is not None:
        enriched["comm_status_label"] = ATS_COMM_STATUS_MAP.get(
            raw["comm_status"], f"Unknown ({raw['comm_status']})"
        )
    # Source line states: 1=OK, 2=Failed
    if raw.get("source1_line_state") is not None:
        enriched["source1_line_label"] = ATS_LINE_STATE_MAP.get(
            raw["source1_line_state"], f"Unknown ({raw['source1_line_state']})"
        )
    if raw.get("source2_line_state") is not None:
        enriched["source2_line_label"] = ATS_LINE_STATE_MAP.get(
            raw["source2_line_state"], f"Unknown ({raw['source2_line_state']})"
        )
    # Overload: 1=overload, 2=notOverload
    if raw.get("overload") is not None:
        enriched["overload_label"] = "Overload" if raw["overload"] == 1 else "Normal"
    # Frequencies are integer Hz on this model (no division needed)
    # Switch count
    if raw.get("switch_count") is not None:
        enriched["switch_count_val"] = raw["switch_count"]
    return enriched

def check_alarms(device_id, data, device_type, mib_ver="v4"):
    """Check for alarm conditions and return list of new alerts."""
    alerts = []
    current_alarms = set()

    normal_val = NORMAL_AC_VALUE.get(mib_ver, 0)
    good_batt = GOOD_BATTERY_VALUE.get(mib_ver, 0)

    # Get configurable battery threshold
    warn_pct, _ = get_battery_thresholds()

    if device_type == "ups":
        if data.get("alarm_power_fail") == 1:
            current_alarms.add("power_fail")
        if data.get("alarm_battery_low") == 1:
            current_alarms.add("battery_low")
        if data.get("output_source") is not None and data["output_source"] != normal_val:
            current_alarms.add("not_on_ac")
        # Battery alerts based on charging state
        bat_cap = data.get("battery_capacity")
        on_ac = data.get("output_source") is not None and data["output_source"] == normal_val
        if bat_cap is not None:
            if not on_ac and bat_cap < warn_pct:
                # Discharging: alert at every 2% drop below threshold
                step_level = (bat_cap // 2) * 2
                current_alarms.add(f"battery_drop_{step_level}")
            elif on_ac and bat_cap < 100:
                # Charging: alert at every 10% step (10,20,30,...,90)
                step_level = (bat_cap // 10) * 10
                current_alarms.add(f"battery_charging_{step_level}")
        if data.get("battery_condition") is not None and data["battery_condition"] != good_batt:
            current_alarms.add("battery_weak")

    elif device_type == "cooling":
        # EMS2000 alarm checks based on discovered OID values
        # Smoke detector alarm (HUB slot 1): value != 1 means alarm
        if data.get("hub_smoke_detector") is not None and data["hub_smoke_detector"] != 1:
            current_alarms.add("smoke_alarm")
        # Water leak (DI1): value != 0 means leak detected
        if data.get("di_water_leak") is not None and data["di_water_leak"] != 0:
            current_alarms.add("water_leak")
        # Smoke DI (DI4): value != 0 means smoke
        if data.get("di_smoke") is not None and data["di_smoke"] != 0:
            current_alarms.add("smoke_di")
        # Temperature threshold alarm (over 35°C)
        if data.get("temperature_c") is not None and data["temperature_c"] > 35.0:
            current_alarms.add("over_temperature")
        # Temperature warning (over 30°C)
        if data.get("temperature_c") is not None and 30.0 < data["temperature_c"] <= 35.0:
            current_alarms.add("warn_temperature")
        # Humidity alarm (over 80%)
        if data.get("humidity_pct") is not None and data["humidity_pct"] > 80.0:
            current_alarms.add("over_humidity")
        # Humidity warning (over 65%)
        if data.get("humidity_pct") is not None and 65.0 < data["humidity_pct"] <= 80.0:
            current_alarms.add("warn_humidity")
        # Door open alarm
        if data.get("door_open") is True:
            current_alarms.add("door_open")

    elif device_type == "ats":
        # Source line state: 1=OK, 2=Failed
        if data.get("source1_line_state") is not None and data["source1_line_state"] != 1:
            current_alarms.add("source1_failed")
        if data.get("source2_line_state") is not None and data["source2_line_state"] != 1:
            current_alarms.add("source2_failed")
        # Overload: 1=overload, 2=notOverload
        if data.get("overload") == 1:
            current_alarms.add("ats_overload")
        # Comm status: 2=established, 3=lost
        if data.get("comm_status") is not None and data["comm_status"] not in (None, 2):
            current_alarms.add("ats_comm_lost")

    if not data.get("_reachable"):
        current_alarms.add("unreachable")

    # Find NEW alarms (not in previous poll)
    prev = previous_alarms.get(device_id, set())
    new_alarms = current_alarms - prev
    previous_alarms[device_id] = current_alarms

    ALARM_MESSAGES = {
        "power_fail":       "⚡ AC POWER FAILURE",
        "battery_low":      "🔋 Battery LOW",
        "not_on_ac":        "⚠️ Running on BATTERY",
        "battery_weak":     "🔋 Battery condition WEAK/REPLACE",
        "over_temperature": "🌡️ ALARM: Temperature over 35°C",
        "over_humidity":    "💧 ALARM: Humidity over 80%",
        "warn_temperature": "🌡️ WARNING: Temperature over 30°C",
        "warn_humidity":    "💧 WARNING: Humidity over 65%",
        "smoke_alarm":      "🔥 SMOKE DETECTOR ALARM",
        "water_leak":       "💧 WATER LEAK DETECTED",
        "smoke_di":         "🔥 SMOKE DETECTED (DI4)",
        "door_open":        "🚪 RACK DOOR OPEN",
        "source1_failed":   "⚡ ATS Source A FAILED",
        "source2_failed":   "⚡ ATS Source B FAILED",
        "ats_overload":     "🔥 ATS OVERLOADED",
        "ats_comm_lost":    "📡 ATS Communication LOST",
        "unreachable":      "❌ Device UNREACHABLE",
    }

    for alarm_key in new_alarms:
        # Handle battery_drop_XX and battery_charging_XX keys dynamically
        if alarm_key.startswith("battery_drop_"):
            level = alarm_key.split("_")[-1]
            msg = f"🔋 Battery at {level}%"
        elif alarm_key.startswith("battery_charging_"):
            level = alarm_key.split("_")[-1]
            msg = f"🔋 Charging {level}%"
        else:
            msg = ALARM_MESSAGES.get(alarm_key, alarm_key)
        alerts.append({
            "device_id": device_id,
            "alert_type": alarm_key,
            "message": msg,
        })
    return alerts, current_alarms

def send_push_notification(title, body):
    """Send push notification to all subscribed clients."""
    if not WEBPUSH_AVAILABLE or not VAPID_PRIVATE_KEY:
        return
    db = get_db()
    subs = db.execute("SELECT endpoint, keys_json FROM push_subscriptions").fetchall()
    db.close()
    for sub in subs:
        try:
            subscription_info = {
                "endpoint": sub["endpoint"],
                "keys": json.loads(sub["keys_json"]),
            }
            webpush(
                subscription_info=subscription_info,
                data=json.dumps({"title": title, "body": body, "timestamp": datetime.now(IST).isoformat()}),
                vapid_private_key=VAPID_PRIVATE_KEY,
                vapid_claims={"sub": VAPID_EMAIL},
            )
        except WebPushException as e:
            logger.warning(f"Push failed for {sub['endpoint'][:50]}...: {e}")
            # Remove invalid subscriptions (410 Gone)
            if e.response and e.response.status_code == 410:
                db2 = get_db()
                db2.execute("DELETE FROM push_subscriptions WHERE endpoint=?",
                            (sub["endpoint"],))
                db2.commit()
                db2.close()
        except Exception as e:
            logger.warning(f"Push error: {e}")

def poll_all():
    """Poll all devices, store results, check alarms."""
    # Deferred MIB detection: run once on first poll
    for device in DEVICES:
        if device["type"] == "ups" and device.get("mib_version") is None:
            mib_ver = detect_ups_mib_version(device["ip"])
            device_mib_version[device["id"]] = mib_ver
            device["oids"] = get_ups_oids(mib_ver)
            device["mib_version"] = mib_ver
            logger.info(f"Device {device['id']} ({device['ip']}): detected {mib_ver} OIDs")

    for device in DEVICES:
        try:
            mib_ver = device.get("mib_version", "v4")
            data = poll_device(device)
            if device["type"] == "ups":
                data = enrich_ups_data(data, mib_ver)
            elif device["type"] == "ats":
                data = enrich_ats_data(data)
            latest_data[device["id"]] = data

            # Store in history (keep last 24h worth, pruned periodically)
            db = get_db()
            db.execute(
                "INSERT INTO poll_history (device_id, timestamp, data_json) VALUES (?,?,?)",
                (device["id"], data["_timestamp"], json.dumps(data))
            )

            # Check alarms
            alerts, _ = check_alarms(device["id"], data, device["type"], mib_ver)
            for alert in alerts:
                db.execute(
                    "INSERT INTO alert_log (device_id, alert_type, message, timestamp) VALUES (?,?,?,?)",
                    (alert["device_id"], alert["alert_type"], alert["message"],
                     datetime.now(IST).isoformat())
                )
                device_name = device["name"]
                alert_title = f"DC Monitor: {device_name}"
                send_push_notification(alert_title, alert["message"])
                # Only send Telegram for battery alerts (drop + charging)
                atype = alert["alert_type"]
                if atype.startswith("battery_drop_") or atype.startswith("battery_charging_"):
                    send_telegram_alert(alert_title, alert["message"])
                logger.warning(f"ALERT [{device_name}]: {alert['message']}")

            db.commit()
            db.close()
        except Exception as e:
            logger.error(f"Poll error for {device['id']}: {e}")

def prune_history():
    """Remove poll history older than 7 days."""
    cutoff = (datetime.now(IST) - timedelta(days=30)).isoformat()
    db = get_db()
    db.execute("DELETE FROM poll_history WHERE timestamp < ?", (cutoff,))
    db.commit()
    db.close()

# ---------------------------------------------------------------------------
# Flask App
# ---------------------------------------------------------------------------
app = Flask(__name__, static_folder="../frontend/static")

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.cookies.get("session_token")
        if not token:
            return jsonify({"error": "Not authenticated"}), 401
        db = get_db()
        row = db.execute(
            "SELECT * FROM sessions WHERE token=? AND expires_at > ?",
            (token, datetime.now(timezone.utc).isoformat())
        ).fetchone()
        db.close()
        if not row:
            return jsonify({"error": "Session expired"}), 401
        return f(*args, **kwargs)
    return decorated

# --- Auth endpoints ---
@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    username = data.get("username", "")
    password = data.get("password", "")
    if username != ADMIN_USER or password != ADMIN_PASS:
        return jsonify({"error": "Invalid credentials"}), 401

    token = secrets.token_urlsafe(48)
    now = datetime.now(timezone.utc)
    expires = now + timedelta(seconds=SESSION_MAX_AGE)
    db = get_db()
    db.execute(
        "INSERT INTO sessions (token, user, created_at, expires_at) VALUES (?,?,?,?)",
        (token, username, now.isoformat(), expires.isoformat())
    )
    db.commit()
    db.close()

    resp = make_response(jsonify({"ok": True, "user": username}))
    resp.set_cookie(
        "session_token", token,
        max_age=SESSION_MAX_AGE,
        httponly=True,
        samesite="Lax",
        secure=request.is_secure,
    )
    return resp

@app.route("/api/logout", methods=["POST"])
def logout():
    token = request.cookies.get("session_token")
    if token:
        db = get_db()
        db.execute("DELETE FROM sessions WHERE token=?", (token,))
        db.commit()
        db.close()
    resp = make_response(jsonify({"ok": True}))
    resp.delete_cookie("session_token")
    return resp

@app.route("/api/me")
def me():
    token = request.cookies.get("session_token")
    if not token:
        return jsonify({"authenticated": False}), 200
    db = get_db()
    row = db.execute(
        "SELECT user, expires_at FROM sessions WHERE token=? AND expires_at > ?",
        (token, datetime.now(timezone.utc).isoformat())
    ).fetchone()
    db.close()
    if not row:
        return jsonify({"authenticated": False}), 200
    return jsonify({"authenticated": True, "user": row["user"]})

# --- Data endpoints ---
@app.route("/api/status")
@require_auth
def status():
    """Return latest data for all devices."""
    result = []
    for device in DEVICES:
        d = {
            "id": device["id"],
            "name": device["name"],
            "type": device["type"],
            "ip": device["ip"],
            "data": latest_data.get(device["id"], {}),
            "mib_version": device.get("mib_version"),
        }
        result.append(d)
    return jsonify(result)

@app.route("/api/redetect", methods=["POST"])
@require_auth
def redetect_mib():
    """Re-run MIB version auto-detection for all UPS devices."""
    results = {}
    for device in DEVICES:
        if device["type"] == "ups":
            mib_ver = detect_ups_mib_version(device["ip"])
            device_mib_version[device["id"]] = mib_ver
            device["oids"] = get_ups_oids(mib_ver)
            device["mib_version"] = mib_ver
            results[device["id"]] = mib_ver
    return jsonify({"ok": True, "detected": results})

@app.route("/api/device/<device_id>")
@require_auth
def device_detail(device_id):
    """Return latest + recent history for a device."""
    data = latest_data.get(device_id)
    if data is None:
        return jsonify({"error": "Device not found"}), 404

    db = get_db()
    # Last 2 hours of history
    since = (datetime.now(IST) - timedelta(hours=2)).isoformat()
    rows = db.execute(
        "SELECT timestamp, data_json FROM poll_history WHERE device_id=? AND timestamp > ? ORDER BY timestamp",
        (device_id, since)
    ).fetchall()
    db.close()
    history = [{"ts": r["timestamp"], "data": json.loads(r["data_json"])} for r in rows]

    device = next((d for d in DEVICES if d["id"] == device_id), None)
    return jsonify({
        "id": device_id,
        "name": device["name"] if device else device_id,
        "type": device["type"] if device else "unknown",
        "current": data,
        "history": history,
    })

@app.route("/api/device/<device_id>/chart")
@require_auth
def device_chart(device_id):
    """Return historical data for charting a specific field."""
    field = request.args.get("field", "battery_capacity")
    hours = request.args.get("hours", 24, type=int)
    hours = min(hours, 720)  # max 30 days

    since = (datetime.now(IST) - timedelta(hours=hours)).isoformat()
    db = get_db()
    rows = db.execute(
        "SELECT timestamp, data_json FROM poll_history WHERE device_id=? AND timestamp > ? ORDER BY timestamp",
        (device_id, since)
    ).fetchall()
    db.close()

    # Downsample: for large ranges keep ~300 points max
    max_points = 300
    step = max(1, len(rows) // max_points)
    points = []
    for i in range(0, len(rows), step):
        r = rows[i]
        data = json.loads(r["data_json"])
        val = data.get(field)
        if val is not None:
            points.append({"ts": r["timestamp"], "v": val})

    return jsonify({"device_id": device_id, "field": field, "hours": hours, "points": points})

@app.route("/api/alerts")
@require_auth
def alerts():
    """Return recent alerts."""
    limit = request.args.get("limit", 50, type=int)
    db = get_db()
    rows = db.execute(
        "SELECT * FROM alert_log ORDER BY timestamp DESC LIMIT ?", (limit,)
    ).fetchall()
    db.close()
    return jsonify([dict(r) for r in rows])

# --- Push subscription endpoints ---
@app.route("/api/push/vapid-public-key")
@require_auth
def vapid_public_key():
    return jsonify({"key": VAPID_PUBLIC_KEY})

@app.route("/api/push/subscribe", methods=["POST"])
@require_auth
def push_subscribe():
    data = request.get_json()
    endpoint = data.get("endpoint")
    keys = data.get("keys")
    if not endpoint or not keys:
        return jsonify({"error": "Invalid subscription"}), 400
    db = get_db()
    db.execute(
        "INSERT OR REPLACE INTO push_subscriptions (endpoint, keys_json, created_at) VALUES (?,?,?)",
        (endpoint, json.dumps(keys), datetime.now(IST).isoformat())
    )
    db.commit()
    db.close()
    return jsonify({"ok": True})

@app.route("/api/push/test", methods=["POST"])
@require_auth
def push_test():
    send_push_notification("DC Monitor Test", "Push notifications are working!")
    return jsonify({"ok": True})

# --- Telegram settings endpoints ---
@app.route("/api/settings/telegram", methods=["GET"])
@require_auth
def get_telegram_settings():
    cfg = get_telegram_config()
    # Don't expose the full bot token to the UI — mask it
    token = cfg["bot_token"]
    masked = ""
    if token:
        masked = token[:4] + "..." + token[-4:] if len(token) > 10 else "***"
    return jsonify({
        "bot_token_masked": masked,
        "bot_token_set": bool(token),
        "chat_ids": cfg["chat_ids"],
        "battery_warn_pct": cfg["battery_warn_pct"],
        "battery_critical_pct": cfg["battery_critical_pct"],
        "enabled": cfg["enabled"],
    })

@app.route("/api/settings/telegram", methods=["PUT"])
@require_auth
def update_telegram_settings():
    data = request.get_json() or {}
    # Bot token — only update if provided and not the masked placeholder
    if "bot_token" in data and data["bot_token"] and not data["bot_token"].startswith("***"):
        set_setting("telegram_bot_token", data["bot_token"].strip())
    # Chat IDs — expect a list of strings
    if "chat_ids" in data:
        ids = [str(cid).strip() for cid in data["chat_ids"] if str(cid).strip()]
        set_setting("telegram_chat_ids", json.dumps(ids))
    # Battery thresholds
    if "battery_warn_pct" in data:
        val = max(1, min(100, int(data["battery_warn_pct"])))
        set_setting("battery_warn_pct", str(val))
    if "battery_critical_pct" in data:
        val = max(1, min(100, int(data["battery_critical_pct"])))
        set_setting("battery_critical_pct", str(val))
    # Enable/disable
    if "enabled" in data:
        set_setting("telegram_enabled", "true" if data["enabled"] else "false")
    return jsonify({"ok": True})

@app.route("/api/settings/telegram/test", methods=["POST"])
@require_auth
def test_telegram():
    """Send a test message to all configured Telegram chats."""
    cfg = get_telegram_config()
    if not cfg["bot_token"]:
        return jsonify({"ok": False, "error": "Bot token not configured"}), 400
    if not cfg["chat_ids"]:
        return jsonify({"ok": False, "error": "No chat IDs configured"}), 400
    results = []
    url = f"https://api.telegram.org/bot{cfg['bot_token']}/sendMessage"
    for chat_id in cfg["chat_ids"]:
        chat_id = str(chat_id).strip()
        if not chat_id:
            continue
        try:
            text = _tg_escape(f"✅ DC Monitor test alert\nBattery alert below: {cfg['battery_warn_pct']}% (every 2% drop)")
            resp = http_requests.post(url, json={
                "chat_id": chat_id,
                "text": text,
                "parse_mode": "MarkdownV2",
                "disable_web_page_preview": True,
            }, timeout=10)
            if resp.ok:
                results.append({"chat_id": chat_id, "ok": True})
            else:
                err = resp.json().get("description", resp.text)
                results.append({"chat_id": chat_id, "ok": False, "error": err})
        except Exception as e:
            results.append({"chat_id": chat_id, "ok": False, "error": str(e)})
    all_ok = all(r["ok"] for r in results)
    return jsonify({"ok": all_ok, "results": results})

# --- Serve frontend ---
@app.route("/")
def index():
    return send_from_directory("../frontend", "index.html")

@app.route("/manifest.json")
def manifest():
    return send_from_directory("../frontend", "manifest.json")

@app.route("/sw.js")
def service_worker():
    return send_from_directory("../frontend", "sw.js")

@app.route("/static/<path:path>")
def static_files(path):
    return send_from_directory("../frontend/static", path)

@app.route("/icons/<path:path>")
def icon_files(path):
    return send_from_directory("../frontend/icons", path)

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    )
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    init_db()
    load_devices()

    scheduler = BackgroundScheduler(timezone="Asia/Kolkata")
    scheduler.add_job(poll_all, "interval", seconds=POLL_INTERVAL,
                      id="poll", max_instances=1, next_run_time=datetime.now())
    scheduler.add_job(prune_history, "interval", hours=6, id="prune")
    scheduler.start()

    port = int(os.environ.get("PORT", "3002"))
    logger.info(f"DC Monitor starting on port {port}")
    logger.info(f"Monitoring {len(DEVICES)} devices, polling every {POLL_INTERVAL}s")
    app.run(host="0.0.0.0", port=port, debug=False)

if __name__ == "__main__":
    main()
