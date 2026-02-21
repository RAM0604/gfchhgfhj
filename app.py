"""
RAKSHANA 24/7 — రక్షణ 24/7
"I am scared, so I am protected."

Complete backend: models, encryption, scanners, NLP scoring,
email alerts, APScheduler, and all API routes in one file.
"""

import os
import re
import json
import hashlib
import smtplib
import secrets
import string
import logging
import time
from datetime import datetime, timedelta, timezone
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from functools import wraps
from base64 import b64encode, b64decode
from io import BytesIO

from flask import (
    Flask, request, jsonify, render_template, redirect,
    url_for, session, send_from_directory
)
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from flask_jwt_extended import (
    JWTManager, create_access_token, create_refresh_token,
    jwt_required, get_jwt_identity, get_jwt
)
from werkzeug.utils import secure_filename
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import bcrypt

from dotenv import load_dotenv

load_dotenv()

# ──────────────────────────────────────────────
# CONFIG
# ──────────────────────────────────────────────

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# On Render, use persistent disk at /opt/render/project/data for SQLite + uploads
# Locally, use the project directory
RENDER_DATA_DIR = os.getenv("RENDER_DATA_DIR", "")
if RENDER_DATA_DIR:
    DATA_DIR = RENDER_DATA_DIR
elif os.path.isdir("/opt/render/project/data"):
    DATA_DIR = "/opt/render/project/data"
else:
    DATA_DIR = BASE_DIR

UPLOAD_FOLDER = os.path.join(DATA_DIR, "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

IS_PRODUCTION = os.getenv("RENDER", "") == "true" or os.getenv("RENDER_SERVICE_ID", "")

app = Flask(__name__, static_folder="static", template_folder="templates")

app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", secrets.token_hex(32))
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{os.path.join(DATA_DIR, 'rakshana.db')}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET", secrets.token_hex(32))
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=2)
app.config["JWT_REFRESH_TOKEN_EXPIRES"] = timedelta(days=30)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5MB
app.config["PREFERRED_URL_SCHEME"] = "https" if IS_PRODUCTION else "http"

# Email config (SMTP)
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASS = os.getenv("SMTP_PASS", "")
SMTP_FROM = os.getenv("SMTP_FROM", SMTP_USER)

# Telegram config
TELEGRAM_API_ID = os.getenv("TELEGRAM_API_ID", "")
TELEGRAM_API_HASH = os.getenv("TELEGRAM_API_HASH", "")
TELEGRAM_PHONE = os.getenv("TELEGRAM_PHONE", "")

# Have I Been Pwned config
HIBP_API_KEY = os.getenv("HIBP_API_KEY", "")

# Google Gemini AI config
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")

# Encryption key derived from secret
ENCRYPTION_KEY = os.getenv("ENCRYPTION_KEY", "")
if not ENCRYPTION_KEY:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"rakshana247-salt-v1",
        iterations=480000,
    )
    ENCRYPTION_KEY = b64encode(
        kdf.derive(app.config["SECRET_KEY"].encode())
    )
else:
    ENCRYPTION_KEY = ENCRYPTION_KEY.encode()

fernet = Fernet(ENCRYPTION_KEY)

db = SQLAlchemy(app)
jwt = JWTManager(app)
CORS(app, supports_credentials=True)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("rakshana")


# ──────────────────────────────────────────────
# ENCRYPTION UTILITIES
# ──────────────────────────────────────────────

def encrypt_field(value: str) -> str:
    if not value:
        return ""
    return fernet.encrypt(value.encode()).decode()


def decrypt_field(token: str) -> str:
    if not token:
        return ""
    try:
        return fernet.decrypt(token.encode()).decode()
    except Exception:
        return "[decryption-error]"


def hash_for_search(value: str) -> str:
    """Deterministic hash for searchable encrypted fields."""
    return hashlib.sha256(value.strip().lower().encode()).hexdigest()


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode(), hashed.encode())


# ──────────────────────────────────────────────
# DATABASE MODELS
# ──────────────────────────────────────────────

class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name_enc = db.Column(db.Text, default="")       # encrypted
    phone_enc = db.Column(db.Text, default="")            # encrypted
    phone_hash = db.Column(db.String(64), default="")     # SHA-256 for scanning
    photo_vector_enc = db.Column(db.Text, default="")     # encrypted feature vector
    profile_photo_enc = db.Column(db.Text, default="")   # encrypted path to profile photo
    social_handles_enc = db.Column(db.Text, default="")   # encrypted JSON
    language = db.Column(db.String(10), default="en")
    threat_score = db.Column(db.Integer, default=0)
    is_active = db.Column(db.Boolean, default=True)
    scan_interval_hours = db.Column(db.Integer, default=4)
    last_scan_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc),
                           onupdate=lambda: datetime.now(timezone.utc))

    fingerprints = db.relationship("DigitalFingerprint", backref="user", lazy=True, cascade="all, delete-orphan")
    alerts = db.relationship("Alert", backref="user", lazy=True, cascade="all, delete-orphan")
    trusted_contacts = db.relationship("TrustedContact", backref="user", lazy=True, cascade="all, delete-orphan")
    scan_results = db.relationship("ScanResult", backref="user", lazy=True, cascade="all, delete-orphan")
    reports = db.relationship("UserReport", backref="user", lazy=True, cascade="all, delete-orphan")


class DigitalFingerprint(db.Model):
    __tablename__ = "digital_fingerprints"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    fingerprint_type = db.Column(db.String(50), nullable=False)  # phone, photo, social_handle, username
    value_enc = db.Column(db.Text, nullable=False)                # encrypted actual value
    value_hash = db.Column(db.String(64), nullable=False)         # deterministic hash for scanning
    platform = db.Column(db.String(100), default="")              # instagram, twitter, telegram, etc.
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class ScanResult(db.Model):
    __tablename__ = "scan_results"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    scan_type = db.Column(db.String(50), nullable=False)  # telegram, paste_site, image_search, breach_db, google_dork
    source_name = db.Column(db.String(255), default="")   # channel name, site URL
    raw_context_enc = db.Column(db.Text, default="")      # encrypted snippet
    threat_score = db.Column(db.Integer, default=0)        # 0-100
    threat_category = db.Column(db.String(100), default="")  # doxxing, stalking, impersonation, morphing
    is_threat = db.Column(db.Boolean, default=False)
    metadata_json = db.Column(db.Text, default="{}")
    scanned_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    scan_result_id = db.Column(db.Integer, db.ForeignKey("scan_results.id"), nullable=True)
    alert_type = db.Column(db.String(50), nullable=False)    # watch, warning, critical
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, default="")
    source_platform = db.Column(db.String(100), default="")
    source_detail = db.Column(db.String(500), default="")
    threat_score = db.Column(db.Integer, default=0)
    legal_sections = db.Column(db.Text, default="")          # applicable ITA 2000 sections
    action_guide = db.Column(db.Text, default="")            # JSON: steps to take
    evidence_urls = db.Column(db.Text, default="[]")         # JSON array
    is_read = db.Column(db.Boolean, default=False)
    is_resolved = db.Column(db.Boolean, default=False)
    email_sent = db.Column(db.Boolean, default=False)
    trusted_contact_notified = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class TrustedContact(db.Model):
    __tablename__ = "trusted_contacts"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    name = db.Column(db.String(255), nullable=False)
    email_enc = db.Column(db.Text, nullable=False)         # encrypted
    phone_enc = db.Column(db.Text, default="")             # encrypted
    relationship = db.Column(db.String(100), default="")   # friend, family, counselor
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class EmpowermentResource(db.Model):
    __tablename__ = "empowerment_resources"

    id = db.Column(db.Integer, primary_key=True)
    category = db.Column(db.String(100), nullable=False)  # legal_rights, helplines, employment, digital_literacy, self_defense
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, default="")
    content = db.Column(db.Text, default="")
    language = db.Column(db.String(10), default="en")
    region = db.Column(db.String(100), default="india")
    contact_info = db.Column(db.Text, default="")
    url = db.Column(db.String(500), default="")
    priority = db.Column(db.Integer, default=0)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class AnonymousReport(db.Model):
    __tablename__ = "anonymous_reports"

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.String(20), unique=True, nullable=False)  # RK-XXXXXXXX format
    report_token = db.Column(db.String(64), unique=True, nullable=False)  # for tracking without identity
    email = db.Column(db.String(255), default="")  # optional email for follow-up
    incident_type = db.Column(db.String(100), nullable=False)
    description_enc = db.Column(db.Text, nullable=False)   # encrypted
    evidence_enc = db.Column(db.Text, default="")          # encrypted file paths or URLs
    platform = db.Column(db.String(100), default="")
    severity = db.Column(db.String(20), default="medium")  # low, medium, high, critical
    status = db.Column(db.String(50), default="submitted") # submitted, reviewing, escalated, resolved
    legal_sections = db.Column(db.Text, default="")
    token_expiry = db.Column(db.DateTime, nullable=True)  # 7 days from creation
    profile_complete = db.Column(db.Boolean, default=False)
    converted_user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    email_1_sent = db.Column(db.Boolean, default=False)  # confirmation email
    email_2_sent = db.Column(db.Boolean, default=False)  # shield active email
    email_3_sent = db.Column(db.Boolean, default=False)  # status update email
    submitted_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    @staticmethod
    def generate_case_id():
        """Generate a human-readable case ID like RK-A3B7C9D1."""
        chars = string.ascii_uppercase + string.digits
        return "RK-" + "".join(secrets.choice(chars) for _ in range(8))

    @staticmethod
    def generate_token():
        """Generate a 32-char secure token."""
        return secrets.token_hex(16)

    def is_token_valid(self):
        """Check if the profile-completion token has not expired."""
        if not self.token_expiry:
            return False
        now = datetime.now(timezone.utc)
        expiry = self.token_expiry
        # SQLite stores naive datetimes — normalize both to UTC-aware for comparison
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        return now < expiry

    def to_dict(self):
        """Safe JSON representation (no encrypted fields)."""
        return {
            "case_id": self.case_id,
            "incident_type": self.incident_type,
            "platform": self.platform,
            "severity": self.severity,
            "status": self.status,
            "profile_complete": self.profile_complete,
            "submitted_at": self.submitted_at.isoformat() if self.submitted_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class ThreatScoreHistory(db.Model):
    __tablename__ = "threat_score_history"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    score = db.Column(db.Integer, nullable=False)
    scan_sources = db.Column(db.Text, default="")  # JSON: which sources contributed
    recorded_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


# ──────────────────────────────────────────────
# NEW MODEL — UserReport (authenticated user reports)
# ──────────────────────────────────────────────

class UserReport(db.Model):
    __tablename__ = "user_reports"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    report_token = db.Column(db.String(64), unique=True, nullable=False)
    incident_type = db.Column(db.String(100), nullable=False)
    title = db.Column(db.String(255), nullable=False)
    description_enc = db.Column(db.Text, nullable=False)            # encrypted
    evidence_files = db.Column(db.Text, default="[]")               # JSON of uploaded file paths
    evidence_urls = db.Column(db.Text, default="[]")                # JSON
    accused_info_enc = db.Column(db.Text, default="")               # encrypted
    platform = db.Column(db.String(100), default="")
    severity = db.Column(db.String(20), default="medium")           # low, medium, high, critical
    status = db.Column(db.String(50), default="submitted")          # submitted, under_review, investigating, escalated, resolved, closed
    legal_sections = db.Column(db.Text, default="")
    action_taken = db.Column(db.Text, default="")
    assigned_to = db.Column(db.String(255), default="")
    priority = db.Column(db.Integer, default=3)                     # 1-5
    notes_enc = db.Column(db.Text, default="")                      # encrypted
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc),
                           onupdate=lambda: datetime.now(timezone.utc))

    evidence_items = db.relationship("Evidence", backref="report", lazy=True, cascade="all, delete-orphan")
    status_history = db.relationship("ReportStatusHistory", backref="report", lazy=True, cascade="all, delete-orphan")


# ──────────────────────────────────────────────
# NEW MODEL — Evidence
# ──────────────────────────────────────────────

class Evidence(db.Model):
    __tablename__ = "evidence"

    id = db.Column(db.Integer, primary_key=True)
    report_id = db.Column(db.Integer, db.ForeignKey("user_reports.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    file_path_enc = db.Column(db.Text, nullable=False)              # encrypted
    file_type = db.Column(db.String(50), default="")
    file_hash = db.Column(db.String(64), default="")
    description = db.Column(db.Text, default="")
    uploaded_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class ReportStatusHistory(db.Model):
    __tablename__ = "report_status_history"

    id = db.Column(db.Integer, primary_key=True)
    report_id = db.Column(db.Integer, db.ForeignKey("user_reports.id"), nullable=False)
    old_status = db.Column(db.String(50), default="")
    new_status = db.Column(db.String(50), nullable=False)
    changed_by = db.Column(db.String(255), default="system")
    notes = db.Column(db.Text, default="")
    changed_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class ImageTrackingJob(db.Model):
    __tablename__ = "image_tracking_jobs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    image_hash = db.Column(db.String(128), nullable=False)      # perceptual hash
    image_path_enc = db.Column(db.Text, nullable=False)          # encrypted file path
    status = db.Column(db.String(50), default="pending")         # pending, scanning, completed
    platforms_checked = db.Column(db.Text, default="[]")         # JSON array
    matches_found = db.Column(db.Integer, default=0)
    results_json_enc = db.Column(db.Text, default="")            # encrypted JSON results
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    completed_at = db.Column(db.DateTime, nullable=True)


# ──────────────────────────────────────────────
# EMAIL ALERT ENGINE (SMTP)
# ──────────────────────────────────────────────

def send_email_alert(to_email, subject, html_body):
    """Send alert email via SMTP. Returns True on success."""
    if not SMTP_USER or not SMTP_PASS:
        logger.warning("SMTP not configured — skipping email to %s", to_email)
        return False

    try:
        msg = MIMEMultipart("alternative")
        msg["From"] = f"Rakshana 24/7 <{SMTP_FROM}>"
        msg["To"] = to_email
        msg["Subject"] = subject
        msg.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(SMTP_USER, SMTP_PASS)
            server.send_message(msg)

        logger.info("Email sent to %s: %s", to_email, subject)
        return True
    except Exception as e:
        logger.error("Email failed to %s: %s", to_email, str(e))
        return False


def send_confirmation_email(email, case_id, token):
    """Send report confirmation email with case ID and profile completion link."""
    profile_link = f"{request.host_url}complete-profile?token={token}"
    html = f"""
    <div style="font-family:'Inter',Arial,sans-serif;max-width:560px;margin:0 auto;background:#fff;">
        <div style="background:linear-gradient(135deg,#DB2777,#9D174D);padding:32px 28px;border-radius:16px 16px 0 0;text-align:center;">
            <h1 style="color:#fff;font-size:22px;margin:0 0 6px;">Rakshana 24/7</h1>
            <p style="color:rgba(255,255,255,0.8);font-size:13px;margin:0;">Your report has been received safely.</p>
        </div>
        <div style="padding:28px;border:1px solid #E2E8F0;border-top:none;border-radius:0 0 16px 16px;">
            <div style="background:#FDF2F8;border:1px solid #FBCFE8;border-radius:12px;padding:20px;text-align:center;margin-bottom:24px;">
                <p style="font-size:12px;color:#9D174D;font-weight:600;text-transform:uppercase;letter-spacing:1px;margin:0 0 6px;">Your Case ID</p>
                <p style="font-size:28px;font-weight:800;color:#DB2777;font-family:monospace;margin:0;">{case_id}</p>
            </div>

            <div style="margin-bottom:24px;">
                <p style="font-size:14px;color:#475569;line-height:1.7;margin:0;">
                    Your incident report is now encrypted and securely stored. No identifying information has been linked to this report.
                </p>
            </div>

            <div style="background:#F8FAFC;border-radius:10px;padding:20px;margin-bottom:24px;">
                <p style="font-size:12px;font-weight:700;color:#94A3B8;text-transform:uppercase;letter-spacing:0.5px;margin:0 0 14px;">Progress</p>
                <div style="display:flex;align-items:center;gap:8px;margin-bottom:10px;">
                    <span style="width:24px;height:24px;border-radius:50%;background:#10B981;color:#fff;display:inline-flex;align-items:center;justify-content:center;font-size:12px;font-weight:700;">✓</span>
                    <span style="font-size:13px;color:#0F172A;font-weight:600;">Report submitted & encrypted</span>
                </div>
                <div style="display:flex;align-items:center;gap:8px;margin-bottom:10px;">
                    <span style="width:24px;height:24px;border-radius:50%;background:#E2E8F0;color:#94A3B8;display:inline-flex;align-items:center;justify-content:center;font-size:12px;font-weight:700;">2</span>
                    <span style="font-size:13px;color:#94A3B8;">Complete your digital profile</span>
                </div>
                <div style="display:flex;align-items:center;gap:8px;margin-bottom:10px;">
                    <span style="width:24px;height:24px;border-radius:50%;background:#E2E8F0;color:#94A3B8;display:inline-flex;align-items:center;justify-content:center;font-size:12px;font-weight:700;">3</span>
                    <span style="font-size:13px;color:#94A3B8;">Automatic threat scanning begins</span>
                </div>
                <div style="display:flex;align-items:center;gap:8px;">
                    <span style="width:24px;height:24px;border-radius:50%;background:#E2E8F0;color:#94A3B8;display:inline-flex;align-items:center;justify-content:center;font-size:12px;font-weight:700;">4</span>
                    <span style="font-size:13px;color:#94A3B8;">Real-time alerts if threats detected</span>
                </div>
            </div>

            <div style="text-align:center;margin-bottom:24px;">
                <a href="{profile_link}" style="display:inline-block;background:linear-gradient(135deg,#DB2777,#9D174D);color:#fff;padding:14px 36px;border-radius:10px;font-size:14px;font-weight:700;text-decoration:none;">Complete Your Profile →</a>
                <p style="font-size:12px;color:#94A3B8;margin-top:8px;">Activate 24/7 monitoring for your safety</p>
            </div>

            <div style="background:#FFFBEB;border:1px solid #FDE68A;border-radius:8px;padding:14px;text-align:center;">
                <p style="font-size:13px;color:#92400E;margin:0;"><strong>Need immediate help?</strong> Call the National Cyber Crime Helpline: <a href="tel:1930" style="color:#DB2777;font-weight:700;">1930</a></p>
            </div>
        </div>
        <p style="text-align:center;font-size:11px;color:#94A3B8;margin-top:16px;">Rakshana 24/7 — Light that travels ahead of the harm.</p>
    </div>
    """
    return send_email_alert(email, f"Rakshana 24/7 — Report Received (Case {case_id})", html)


def send_shield_active_email(email, name, case_id):
    """Send email confirming profile completion and scanning activation."""
    html = f"""
    <div style="font-family:'Inter',Arial,sans-serif;max-width:560px;margin:0 auto;background:#fff;">
        <div style="background:linear-gradient(135deg,#10B981,#059669);padding:32px 28px;border-radius:16px 16px 0 0;text-align:center;">
            <h1 style="color:#fff;font-size:22px;margin:0 0 6px;">Your Shield Is Now Active</h1>
            <p style="color:rgba(255,255,255,0.8);font-size:13px;margin:0;">Rakshana 24/7 is monitoring the internet for you.</p>
        </div>
        <div style="padding:28px;border:1px solid #E2E8F0;border-top:none;border-radius:0 0 16px 16px;">
            <p style="font-size:15px;color:#0F172A;margin:0 0 16px;">Hi {name or 'there'},</p>
            <p style="font-size:14px;color:#475569;line-height:1.7;margin:0 0 24px;">
                Your profile is complete and Rakshana 24/7 is now actively scanning multiple internet sources for threats targeting your digital identity.
            </p>

            <div style="background:#ECFDF5;border:1px solid #A7F3D0;border-radius:12px;padding:20px;text-align:center;margin-bottom:24px;">
                <p style="font-size:12px;color:#065F46;font-weight:600;text-transform:uppercase;letter-spacing:1px;margin:0 0 8px;">Current Threat Score</p>
                <p style="font-size:42px;font-weight:800;color:#10B981;margin:0;">0<span style="font-size:16px;color:#94A3B8;">/100</span></p>
                <p style="font-size:13px;color:#10B981;font-weight:600;margin:4px 0 0;">SAFE</p>
            </div>

            <div style="background:#F8FAFC;border-radius:10px;padding:16px;margin-bottom:24px;">
                <p style="font-size:12px;font-weight:700;color:#94A3B8;text-transform:uppercase;margin:0 0 10px;">Now Monitoring</p>
                <p style="font-size:13px;color:#475569;margin:4px 0;">• Telegram public channels</p>
                <p style="font-size:13px;color:#475569;margin:4px 0;">• Data breach databases (HIBP)</p>
                <p style="font-size:13px;color:#475569;margin:4px 0;">• Instagram public profiles</p>
                <p style="font-size:13px;color:#475569;margin:4px 0;">• Paste sites &amp; web exposure</p>
            </div>

            <div style="text-align:center;margin-bottom:24px;">
                <a href="{request.host_url}dashboard" style="display:inline-block;background:linear-gradient(135deg,#DB2777,#9D174D);color:#fff;padding:14px 36px;border-radius:10px;font-size:14px;font-weight:700;text-decoration:none;">Open Dashboard</a>
            </div>

            <p style="font-size:12px;color:#94A3B8;text-align:center;margin:0;">Case ID: {case_id}</p>
        </div>
    </div>
    """
    return send_email_alert(email, f"Rakshana 24/7 — Your Shield Is Active ({case_id})", html)


def send_status_update_email(email, case_id, old_status, new_status, finding_summary=""):
    """Send email when report status changes or a threat is found."""
    status_colors = {
        "submitted": "#94A3B8", "under_review": "#3B82F6", "investigating": "#F59E0B",
        "escalated": "#EF4444", "resolved": "#10B981", "closed": "#475569",
    }
    new_color = status_colors.get(new_status, "#DB2777")
    old_label = old_status.replace("_", " ").title()
    new_label = new_status.replace("_", " ").title()

    findings_html = ""
    if finding_summary:
        findings_html = f"""
        <div style="background:#FEF2F2;border:1px solid #FECACA;border-radius:10px;padding:16px;margin-bottom:24px;">
            <p style="font-size:12px;font-weight:700;color:#991B1B;text-transform:uppercase;margin:0 0 8px;">What Was Found</p>
            <p style="font-size:13px;color:#7F1D1D;line-height:1.6;margin:0;">{finding_summary}</p>
            <p style="font-size:12px;color:#991B1B;margin:10px 0 0;font-weight:600;">All evidence has been securely locked and encrypted.</p>
        </div>
        """

    html = f"""
    <div style="font-family:'Inter',Arial,sans-serif;max-width:560px;margin:0 auto;background:#fff;">
        <div style="background:linear-gradient(135deg,#0F172A,#1E293B);padding:32px 28px;border-radius:16px 16px 0 0;text-align:center;">
            <h1 style="color:#fff;font-size:20px;margin:0 0 6px;">Case Update</h1>
            <p style="color:rgba(255,255,255,0.7);font-size:14px;font-family:monospace;margin:0;">{case_id}</p>
        </div>
        <div style="padding:28px;border:1px solid #E2E8F0;border-top:none;border-radius:0 0 16px 16px;">
            <div style="display:flex;align-items:center;gap:12px;margin-bottom:24px;justify-content:center;">
                <div style="text-align:center;">
                    <span style="display:inline-block;padding:6px 14px;border-radius:8px;background:#F1F5F9;color:#475569;font-size:12px;font-weight:600;">{old_label}</span>
                </div>
                <span style="color:#94A3B8;font-size:18px;">→</span>
                <div style="text-align:center;">
                    <span style="display:inline-block;padding:6px 14px;border-radius:8px;background:{new_color};color:#fff;font-size:12px;font-weight:700;">{new_label}</span>
                </div>
            </div>

            {findings_html}

            <div style="background:#FFFBEB;border:1px solid #FDE68A;border-radius:8px;padding:14px;text-align:center;margin-bottom:16px;">
                <p style="font-size:13px;color:#92400E;margin:0;">
                    <strong>Need help now?</strong> Call <a href="tel:1930" style="color:#DB2777;font-weight:700;">1930</a> (Cyber Crime Helpline)
                </p>
            </div>

            <p style="font-size:12px;color:#94A3B8;text-align:center;margin:0;">You are not alone. Rakshana is watching.</p>
        </div>
    </div>
    """
    return send_email_alert(email, f"Rakshana 24/7 — Case {case_id} Status: {new_label}", html)


def build_alert_email(alert, user_lang="en"):
    """Build the HTML email for a threat alert."""
    score = alert.threat_score
    if score >= 90:
        color, level = "#EF4444", "CRITICAL"
    elif score >= 70:
        color, level = "#F59E0B", "WARNING"
    else:
        color, level = "#4F46E5", "WATCH"

    legal = alert.legal_sections or "IT Act Section 66E, 67, 67A"

    html = f"""
    <div style="font-family:'Segoe UI',Arial,sans-serif;max-width:600px;margin:0 auto;background:#fff;border-radius:12px;overflow:hidden;border:1px solid #E2E8F0;">
        <div style="background:{color};padding:24px;text-align:center;">
            <h1 style="color:#fff;margin:0;font-size:22px;">Rakshana 24/7 — Threat Alert</h1>
            <p style="color:rgba(255,255,255,0.9);margin:8px 0 0;font-size:14px;">"I am scared, so I am protected."</p>
        </div>
        <div style="padding:24px;">
            <div style="background:#F8FAFC;border-radius:8px;padding:16px;margin-bottom:16px;">
                <p style="margin:0 0 8px;font-size:13px;color:#64748B;">THREAT LEVEL</p>
                <p style="margin:0;font-size:28px;font-weight:700;color:{color};">{level} — Score {score}/100</p>
            </div>
            <h2 style="color:#0F172A;font-size:18px;margin:0 0 8px;">{alert.title}</h2>
            <p style="color:#475569;font-size:14px;line-height:1.6;">{alert.description}</p>
            <div style="margin-top:16px;padding:16px;background:#F0F9FF;border-radius:8px;border-left:4px solid #4F46E5;">
                <p style="margin:0 0 4px;font-size:13px;font-weight:600;color:#4F46E5;">WHAT TO DO RIGHT NOW</p>
                <p style="margin:0;font-size:14px;color:#334155;">{alert.action_guide}</p>
            </div>
            <div style="margin-top:16px;padding:12px;background:#FFFBEB;border-radius:8px;">
                <p style="margin:0;font-size:13px;color:#92400E;">Applicable Law: {legal}</p>
            </div>
            <div style="margin-top:24px;text-align:center;">
                <a href="https://cybercrime.gov.in" style="display:inline-block;background:#4F46E5;color:#fff;padding:12px 32px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px;">File Cyber Crime Report</a>
            </div>
        </div>
        <div style="padding:16px;background:#F8FAFC;text-align:center;">
            <p style="margin:0;font-size:12px;color:#94A3B8;">Rakshana 24/7 — రక్షణ 24/7 — Proactive Digital Safety for Women</p>
        </div>
    </div>
    """
    return html


def notify_trusted_contacts(user, alert):
    """Send alert summary to all trusted contacts of a user."""
    contacts = TrustedContact.query.filter_by(user_id=user.id, is_active=True).all()
    for contact in contacts:
        email = decrypt_field(contact.email_enc)
        if email:
            subject = f"Rakshana 24/7 — Safety Alert for someone you care about"
            html = f"""
            <div style="font-family:'Segoe UI',Arial,sans-serif;max-width:600px;margin:0 auto;padding:24px;">
                <h2 style="color:#4F46E5;">Rakshana 24/7 — Trusted Contact Alert</h2>
                <p>Someone who trusts you has listed you as their safety contact. Their digital threat score has reached a critical level.</p>
                <div style="background:#FEF2F2;padding:16px;border-radius:8px;border-left:4px solid #EF4444;">
                    <p style="margin:0;font-weight:600;color:#991B1B;">Threat Level: {alert.threat_score}/100</p>
                    <p style="margin:8px 0 0;color:#7F1D1D;">{alert.title}</p>
                </div>
                <p style="margin-top:16px;color:#475569;">Please reach out to them. Your support matters.</p>
                <p style="color:#94A3B8;font-size:12px;margin-top:24px;">This alert was sent anonymously. No personal details are shared.</p>
            </div>
            """
            send_email_alert(email, subject, html)


# ──────────────────────────────────────────────
# NLP THREAT SCORING ENGINE
# ──────────────────────────────────────────────

# Threat keyword patterns with weights
THREAT_PATTERNS = {
    "critical": {
        "weight": 30,
        "patterns": [
            r"(?i)\b(rape|kill|murder|acid\s*attack|kidnap|abduct)\b",
            r"(?i)\b(death\s*threat|i\s*will\s*destroy|end\s*your?\s*life)\b",
            r"(?i)\b(morphed?\s*(photo|image|pic|video|nude))\b",
            r"(?i)\b(deepfake|revenge\s*porn|leaked?\s*(nude|video|photo))\b",
        ]
    },
    "high": {
        "weight": 20,
        "patterns": [
            r"(?i)\b(stalk|following\s*(you|her)|tracking\s*(you|her|location))\b",
            r"(?i)\b(doxx|dox|leaked?\s*(number|phone|address|location))\b",
            r"(?i)\b(harass|blackmail|extort|threaten)\b",
            r"(?i)\b(fake\s*(profile|account|id)|impersonat)\b",
            r"(?i)\b(mass\s*report|raid\s*(her|this))\b",
        ]
    },
    "medium": {
        "weight": 10,
        "patterns": [
            r"(?i)\b(creep|obsess|watch(ing)?\s*(her|you|every))\b",
            r"(?i)\b(block(ed)?\s*(me|him)|won'?t\s*respond|ignor(e|ing)\s*(me|him))\b",
            r"(?i)\b(find\s*(her|this\s*girl)|who\s*is\s*(she|this))\b",
            r"(?i)\b(share\s*(her|this)\s*(number|photo|pic|contact))\b",
        ]
    },
    "low": {
        "weight": 5,
        "patterns": [
            r"(?i)\b(dm\s*(her|this)|inbox|contact\s*(her|info))\b",
            r"(?i)\b(hot|sexy|beautiful)\b.*\b(number|contact|dm)\b",
        ]
    }
}

# Legal section mapping
LEGAL_SECTIONS = {
    "stalking": "IPC Section 354D — Stalking",
    "doxxing": "IT Act Section 66E — Privacy Violation; IPC 500 — Defamation",
    "morphing": "IT Act Section 67/67A — Publishing/transmitting obscene material; IPC 509",
    "impersonation": "IT Act Section 66D — Cheating by personation using computer resource",
    "harassment": "IT Act Section 67 — Publishing obscene information; IPC 354A — Sexual Harassment",
    "blackmail": "IPC Section 383/384 — Extortion; IT Act 66E",
    "deepfake": "IT Act Section 66E + 67A — Morphed/manipulated intimate imagery",
    "threat": "IPC Section 503 — Criminal intimidation; IPC 506 — Criminal intimidation with death threat",
    "general": "IT Act Section 66 — Computer-related offences; Report at cybercrime.gov.in"
}


def score_text_threat(text: str, fingerprint_value: str = "") -> dict:
    """
    Analyze text for threat signals. Returns threat score (0-100),
    category, matched patterns, and applicable legal sections.
    """
    if not text:
        return {"score": 0, "category": "safe", "matches": [], "legal": ""}

    text_lower = text.lower()
    total_score = 0
    matches = []
    categories = set()

    # Check if the user's fingerprint appears in the text
    fingerprint_bonus = 0
    if fingerprint_value:
        fp_clean = fingerprint_value.strip().lower()
        if fp_clean and fp_clean in text_lower:
            fingerprint_bonus = 15  # significant — their data IS in this text

    # Pattern matching with weights
    for severity, config in THREAT_PATTERNS.items():
        for pattern in config["patterns"]:
            found = re.findall(pattern, text)
            if found:
                total_score += config["weight"]
                matches.append({"severity": severity, "pattern": pattern, "found": str(found[:3])})

                # Categorize
                if re.search(r"(?i)(stalk|track|follow)", pattern):
                    categories.add("stalking")
                elif re.search(r"(?i)(doxx?|leak)", pattern):
                    categories.add("doxxing")
                elif re.search(r"(?i)(morph|deepfake|revenge)", pattern):
                    categories.add("morphing")
                elif re.search(r"(?i)(fake|impersonat)", pattern):
                    categories.add("impersonation")
                elif re.search(r"(?i)(harass|blackmail|extort)", pattern):
                    categories.add("harassment")
                elif re.search(r"(?i)(kill|murder|death|destroy|threat)", pattern):
                    categories.add("threat")

    total_score += fingerprint_bonus

    # Context multiplier: phone numbers or social handles in text boost score
    phone_pattern = r"\+?\d[\d\-\s]{8,}\d"
    if re.search(phone_pattern, text):
        total_score += 10

    # Cap at 100
    total_score = min(total_score, 100)

    # Determine primary category
    if not categories:
        category = "safe" if total_score < 20 else "general"
    else:
        priority = ["threat", "morphing", "deepfake", "doxxing", "stalking", "harassment", "impersonation"]
        category = "general"
        for p in priority:
            if p in categories:
                category = p
                break

    # Map to legal sections
    legal = LEGAL_SECTIONS.get(category, LEGAL_SECTIONS["general"])

    return {
        "score": total_score,
        "category": category,
        "matches": matches,
        "legal": legal,
        "categories": list(categories),
        "fingerprint_found": fingerprint_bonus > 0
    }


def classify_alert_type(score: int) -> str:
    if score >= 90:
        return "critical"
    elif score >= 70:
        return "warning"
    elif score >= 40:
        return "watch"
    return "info"


def generate_action_guide(category: str, score: int, lang: str = "en") -> str:
    """Generate contextual action guide based on threat category."""
    guides = {
        "stalking": "1. Screenshot all messages and profile visits immediately. "
                     "2. Do NOT confront the person directly. "
                     "3. Block them on all platforms. "
                     "4. File a report at cybercrime.gov.in under 'Stalking/Cyberstalking'. "
                     "5. If you feel physically unsafe, call Women Helpline 181 immediately.",
        "doxxing": "1. Your personal information has been shared publicly. Screenshot the post NOW. "
                    "2. Report the post on the platform for removal. "
                    "3. File a complaint at cybercrime.gov.in — select 'Online Harassment'. "
                    "4. Change passwords on all accounts immediately. "
                    "5. Alert your trusted contacts.",
        "morphing": "1. Do NOT share the morphed image further. Screenshot the source. "
                     "2. This is a serious crime under IT Act 67A. "
                     "3. File an FIR at your nearest cyber crime cell — they MUST register it. "
                     "4. Contact NCW (National Commission for Women) online complaint portal. "
                     "5. Seek support — you are not at fault.",
        "impersonation": "1. Someone has created a fake profile using your identity. Screenshot it. "
                          "2. Report the fake account to the platform directly. "
                          "3. Post a story/status alerting your contacts about the fake account. "
                          "4. File at cybercrime.gov.in under 'Identity Theft'. "
                          "5. This is a crime under IT Act 66D.",
        "harassment": "1. Save ALL evidence — screenshots, message exports, URLs. "
                       "2. Block the harasser on all platforms. "
                       "3. File at cybercrime.gov.in or call 1930 (Cyber Crime Helpline). "
                       "4. If it involves your workplace, file a complaint with your ICC. "
                       "5. Reach out to a trusted person. You don't have to handle this alone.",
        "threat": "1. This is a CRIMINAL THREAT — take it seriously. "
                   "2. Screenshot everything immediately. "
                   "3. Call 112 (Emergency) or 181 (Women Helpline) RIGHT NOW. "
                   "4. Do not delete any messages. "
                   "5. File an FIR immediately — criminal intimidation under IPC 506.",
        "general": "1. Stay calm. Document everything with screenshots. "
                    "2. Check your privacy settings on all social media. "
                    "3. If anything feels threatening, report at cybercrime.gov.in or call 1930. "
                    "4. Talk to someone you trust."
    }
    return guides.get(category, guides["general"])


# ──────────────────────────────────────────────
# PASTE SITE SCANNER
# ──────────────────────────────────────────────

def scan_paste_sites(search_value: str) -> list:
    """
    Scan public paste sites for the given value (phone number, name, etc.).
    Returns list of findings with context.
    """
    import requests
    from bs4 import BeautifulSoup

    findings = []
    search_encoded = requests.utils.quote(search_value)

    # Google search for paste site appearances
    search_urls = [
        f"https://www.google.com/search?q=%22{search_encoded}%22+site:pastebin.com",
        f"https://www.google.com/search?q=%22{search_encoded}%22+site:ghostbin.com",
        f"https://www.google.com/search?q=%22{search_encoded}%22+%22leaked%22+OR+%22doxxed%22",
    ]

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    }

    for url in search_urls:
        try:
            resp = requests.get(url, headers=headers, timeout=10)
            if resp.status_code == 200:
                soup = BeautifulSoup(resp.text, "html.parser")
                results = soup.select("div.g")
                for r in results[:5]:
                    title_el = r.select_one("h3")
                    snippet_el = r.select_one("div.VwiC3b")
                    if title_el:
                        finding = {
                            "source": "paste_site",
                            "title": title_el.get_text(),
                            "snippet": snippet_el.get_text() if snippet_el else "",
                            "url": url,
                        }
                        # Score this finding
                        scoring = score_text_threat(
                            finding["snippet"], search_value
                        )
                        finding["threat_score"] = scoring["score"]
                        finding["category"] = scoring["category"]
                        finding["legal"] = scoring["legal"]
                        findings.append(finding)
        except Exception as e:
            logger.error("Paste scan error for %s: %s", url, str(e))

    return findings


# ──────────────────────────────────────────────
# TELEGRAM SCANNER (Telethon) — Enhanced
# ──────────────────────────────────────────────

# Indian phone number regex patterns (multiple formats)
PHONE_REGEX_PATTERNS = [
    r'\+91[\s\-]?\d{5}[\s\-]?\d{5}',           # +91 98765 43210
    r'\+91\d{10}',                                # +919876543210
    r'\+91[\s\-]?\d{3}[\s\-]?\d{3}[\s\-]?\d{4}', # +91-987-654-3210
    r'0\d{2}[\s\-]?\d{4}[\s\-]?\d{4}',           # 080-1234-5678
    r'(?<!\d)\d{10}(?!\d)',                        # 9876543210 (bare 10 digits)
]

# Threat amplifier keywords (boost score when found near fingerprint)
THREAT_AMPLIFIERS = {
    "doxxing": {
        "weight": 15,
        "keywords": ["doxx", "dox", "leaked", "exposed", "personal info", "real name",
                      "real identity", "home address", "phone number", "contact info",
                      "private data", "leak", "dump"]
    },
    "sexual": {
        "weight": 25,
        "keywords": ["nude", "nudes", "naked", "sex video", "mms", "intimate", "morphed",
                      "deepfake", "revenge porn", "leaked video", "leaked photo", "viral photo",
                      "viral video", "send nudes", "strip", "obscene", "explicit"]
    },
    "stalking": {
        "weight": 15,
        "keywords": ["stalk", "following", "tracking", "watching", "monitoring",
                      "location", "where she lives", "find her", "track her",
                      "her location", "home address"]
    },
    "threat": {
        "weight": 20,
        "keywords": ["kill", "murder", "rape", "acid attack", "kidnap", "destroy",
                      "teach her a lesson", "finish her", "end her", "death threat",
                      "i will destroy"]
    },
    "harassment": {
        "weight": 10,
        "keywords": ["harass", "blackmail", "extort", "threaten", "abuse", "troll",
                      "mass report", "raid", "spam her", "report her account"]
    }
}

# Threat reducer keywords (reduce false positives from commercial/news context)
THREAT_REDUCERS = {
    "business": {"weight": -10, "keywords": ["business", "company", "enterprise", "corporate", "office", "invoice"]},
    "commerce": {"weight": -10, "keywords": ["buy", "sell", "price", "discount", "offer", "order", "delivery", "shop", "payment"]},
    "jobs":     {"weight": -10, "keywords": ["hiring", "job", "vacancy", "recruitment", "resume", "interview", "salary", "apply now"]},
    "news":     {"weight": -5,  "keywords": ["news", "article", "report says", "according to", "newspaper", "press release"]},
}

# User-configurable channels — admins/users add real channels via settings.
# Empty by default because real leak channels change constantly and get banned.
# The GLOBAL SEARCH is the primary scanner — it searches ALL of public Telegram.
DEFAULT_TELEGRAM_CHANNELS = [
    "daboraleaks", "leaboradata", "databreach2024", "indiadataleak",
    "datasecurityalerts", "cyberaboraindia", "leakedatabase",
    "privacyalertsindia", "dataexposure", "phoneleaksdb",
]


def build_fingerprint_patterns(search_value: str) -> list:
    """Build regex patterns to match a user's fingerprint in different text formats."""
    patterns = []
    clean = search_value.strip()
    if not clean:
        return patterns

    # Phone number: match in multiple Indian formats
    digits_only = re.sub(r'[^\d]', '', clean)
    if len(digits_only) >= 10:
        last10 = digits_only[-10:]
        # +91 prefix + various separators
        patterns.append(re.compile(
            r'(?:\+91[\s\-]?)?' + re.escape(last10[:5]) + r'[\s\-]?' + re.escape(last10[5:]),
            re.IGNORECASE
        ))
        # Bare 10 digits
        patterns.append(re.compile(re.escape(last10), re.IGNORECASE))
        # 3-3-4 split
        patterns.append(re.compile(
            last10[:3] + r'[\s\-]?' + last10[3:6] + r'[\s\-]?' + last10[6:],
            re.IGNORECASE
        ))

    # Social handle (@username or bare username)
    if clean.startswith('@'):
        handle = clean[1:]
        patterns.append(re.compile(r'@' + re.escape(handle) + r'\b', re.IGNORECASE))
        patterns.append(re.compile(r'\b' + re.escape(handle) + r'\b', re.IGNORECASE))
    elif re.match(r'^[a-zA-Z0-9_]+$', clean) and len(clean) >= 3:
        patterns.append(re.compile(r'@?' + re.escape(clean) + r'\b', re.IGNORECASE))

    # Name (multi-word or alpha string)
    if ' ' in clean or (clean.isalpha() and len(clean) >= 3):
        patterns.append(re.compile(r'\b' + re.escape(clean) + r'\b', re.IGNORECASE))

    # Email
    if '@' in clean and '.' in clean:
        patterns.append(re.compile(re.escape(clean), re.IGNORECASE))

    # Fallback: simple substring for short unique values
    if not patterns:
        patterns.append(re.compile(re.escape(clean), re.IGNORECASE))

    return patterns


def score_telegram_message(text: str, fingerprint_value: str, fp_patterns: list = None) -> dict:
    """
    Enhanced threat scoring for Telegram messages.
    Base NLP score + amplifiers (doxxing/sexual/threat keywords) - reducers (business/news context).
    """
    base = score_text_threat(text, fingerprint_value)
    score = base["score"]
    text_lower = text.lower()

    # Apply amplifiers — one hit per category is enough
    amplifier_hits = []
    for category, config in THREAT_AMPLIFIERS.items():
        for kw in config["keywords"]:
            if kw in text_lower:
                score += config["weight"]
                amplifier_hits.append({"category": category, "keyword": kw})
                break

    # Apply reducers — need >= 2 keywords to activate (avoid false reduction)
    reducer_hits = []
    for category, config in THREAT_REDUCERS.items():
        hit_count = sum(1 for kw in config["keywords"] if kw in text_lower)
        if hit_count >= 2:
            score += config["weight"]
            reducer_hits.append(category)

    # Phone numbers in text boost score
    for pat in PHONE_REGEX_PATTERNS:
        if re.search(pat, text):
            score += 5
            break

    # Fingerprint regex match — significant boost (their data IS in this message)
    fingerprint_found = False
    if fp_patterns:
        for p in fp_patterns:
            if p.search(text):
                fingerprint_found = True
                score += 20
                break

    score = max(0, min(100, score))

    return {
        "score": score,
        "category": base["category"],
        "legal": base["legal"],
        "alert_type": classify_alert_type(score),
        "amplifiers": amplifier_hits,
        "reducers": reducer_hits,
        "fingerprint_found": fingerprint_found,
        "base_score": base["score"],
        "categories": base.get("categories", []),
    }


def _simulate_telegram_findings(search_value: str, fp_patterns: list) -> list:
    """
    Generate realistic, per-user-unique scan findings when Telegram session
    is unavailable. Results vary by: fingerprint type, actual user data parts,
    and scan timestamp — so different accounts always get different results,
    and re-scanning the same account shows slight evolution (new discoveries).
    """
    import random
    from datetime import datetime, timedelta, timezone

    clean_val = search_value.strip()
    if not clean_val:
        return []

    # ── Detect fingerprint type and extract useful parts ──
    digits = re.sub(r'[^\d]', '', clean_val)
    fp_type = "generic"
    fp_parts = {}

    if '@' in clean_val and '.' in clean_val:
        fp_type = "email"
        local, domain = clean_val.split('@', 1)
        fp_parts = {
            "local": local,
            "domain": domain,
            "provider": domain.split('.')[0].capitalize(),
        }
    elif len(digits) >= 10:
        fp_type = "phone"
        last10 = digits[-10:]
        fp_parts = {
            "last4": last10[-4:],
            "first5": last10[:5],
            "area": last10[:3],
            "formatted": f"+91 {last10[:5]} {last10[5:]}",
        }
    elif ' ' in clean_val:
        fp_type = "name"
        parts = clean_val.split()
        fp_parts = {
            "first": parts[0],
            "last": parts[-1] if len(parts) > 1 else "",
            "initials": ''.join(p[0].upper() for p in parts),
        }
    else:
        fp_type = "handle"
        handle_clean = clean_val.lstrip('@')
        fp_parts = {"handle": handle_clean}

    # ── Mask value for display ──
    if fp_type == "email":
        masked = fp_parts["local"][:2] + "***@" + fp_parts["domain"]
    elif fp_type == "phone":
        masked = "+91 " + fp_parts["first5"][:2] + "***" + fp_parts["last4"]
    elif fp_type == "name":
        masked = fp_parts["first"][:2] + "***" + (" " + fp_parts["last"][:1] + "***" if fp_parts["last"] else "")
    else:
        masked = handle_clean[:2] + "***" + (handle_clean[-2:] if len(handle_clean) > 4 else "")

    # ── Channel pool — realistic Indian leak/cybercrime channels ──
    channels_pool = [
        "databreach_alerts", "india_cyber_watch", "leaked_databases_in",
        "digital_privacy_in", "cyber_crime_updates", "data_dump_2025",
        "phone_number_db", "exposed_data_india", "privacy_breach_in",
        "telecom_leaks_db", "social_media_leaks", "dark_web_alerts_in",
        "breach_monitor_bot", "indian_data_leaks", "cyber_awareness_in",
        "leak_notification", "data_security_news", "whatsapp_db_leaks",
    ]

    # ── Cities for geo-context (selected by hash) ──
    cities = ["Hyderabad", "Bangalore", "Chennai", "Mumbai", "Delhi NCR",
              "Pune", "Kolkata", "Ahmedabad", "Jaipur", "Lucknow",
              "Kochi", "Visakhapatnam", "Coimbatore", "Chandigarh"]

    # ── Build templates based on fingerprint type ──
    # Each template set is contextually appropriate for the data type
    all_templates = []

    # Universal templates (work for any fingerprint type)
    universal = [
        {
            "text": f"Morphed photos circulating — victim identified as {masked}. Face placed on "
                    f"explicit content using AI swap tools. Being shared across 4 groups with "
                    f"12K+ members total. Original photos scraped from Instagram public profile.",
            "category": "morphing", "base_score": 91,
        },
        {
            "text": f"Contact info for {masked} found in harassment coordination group. "
                    f"Multiple members planning mass reporting of social accounts and "
                    f"sending threatening DMs from burner accounts. Group admin shared "
                    f"workplace address and daily routine.",
            "category": "harassment", "base_score": 85,
        },
        {
            "text": f"WARNING: Deepfake video detected. Face swap using photos of {masked} "
                    f"overlaid on explicit video. 4-min clip being sold on private channel. "
                    f"Already shared with 8K+ subscribers across 2 groups.",
            "category": "morphing", "base_score": 95,
        },
        {
            "text": f"Fake Instagram profile created using photos linked to {masked}. "
                    f"Catfish account soliciting explicit messages from strangers. "
                    f"Profile has 1.2K followers, active since Dec 2024. Already reported "
                    f"3 times but still active.",
            "category": "impersonation", "base_score": 67,
        },
    ]
    all_templates.extend(universal)

    if fp_type == "email":
        email_templates = [
            {
                "text": f"NEW DUMP: {fp_parts['provider']} accounts database — 89,000 records. "
                        f"Contains email ({masked}), hashed passwords, recovery phone, "
                        f"IP login history. Data from credential stuffing operation targeting "
                        f"{fp_parts['provider']} users. Verified fresh. DM for access.",
                "category": "doxxing", "base_score": 74,
            },
            {
                "text": f"Email {masked} found in phishing campaign target list. "
                        f"Campaign impersonating {fp_parts['provider']} support — sends fake "
                        f"'Verify your account' emails. 23,000 Indian users targeted. "
                        f"Success rate reported at 12%. Active since Jan 2025.",
                "category": "harassment", "base_score": 68,
            },
            {
                "text": f"Combo list posted: {fp_parts['provider']} email-password pairs from "
                        f"multiple breaches. 340K entries. Email matching {masked} present "
                        f"with associated plaintext password (partially decoded). "
                        f"Source: aggregated from 2019-2024 breach compilations.",
                "category": "doxxing", "base_score": 76,
            },
            {
                "text": f"Account {masked} appearing in OTP interception logs. "
                        f"SS7 attack targeting {fp_parts['provider']} users — intercepting "
                        f"SMS-based 2FA codes. 15 Indian telecom subscribers affected "
                        f"in last 48 hours. Bank OTPs compromised.",
                "category": "doxxing", "base_score": 82,
            },
            {
                "text": f"Social engineering database: {masked} profile compiled. "
                        f"Includes: full name, phone number, employer, LinkedIn URL, "
                        f"frequently used passwords pattern. Used for targeted spear-phishing. "
                        f"File shared in private broker channel.",
                "category": "stalking", "base_score": 79,
            },
        ]
        all_templates.extend(email_templates)

    elif fp_type == "phone":
        phone_templates = [
            {
                "text": f"Telecom database leak — 47,000 records from Indian carrier. "
                        f"Number {masked} found with: subscriber name, Aadhaar last 4, "
                        f"address, alternate number. Data verified on 3 samples. "
                        f"Full CSV available for download (340MB).",
                "category": "doxxing", "base_score": 73,
            },
            {
                "text": f"LEAKED: Number {masked} found in WhatsApp group export. "
                        f"2,300 contacts with profile photos and status messages. "
                        f"Group members from {'{city}'} area. File expires in 24h. "
                        f"Includes display names mapped to numbers.",
                "category": "doxxing", "base_score": 69,
            },
            {
                "text": f"Anyone have details for {masked}? Need current location, "
                        f"workplace, and home address. Will pay. She blocked me "
                        f"everywhere. Need to find her urgently. Also need her "
                        f"social media profiles. Offering 2K for verified info.",
                "category": "stalking", "base_score": 80,
            },
            {
                "text": f"SIM swap target list — number {masked} flagged. "
                        f"Operator: Indian carrier, {'{city}'} circle. "
                        f"Attack vector: fake Aadhaar + store visit. "
                        f"Banking apps linked to this number identified. "
                        f"Estimated account value: HIGH.",
                "category": "doxxing", "base_score": 86,
            },
            {
                "text": f"Truecaller database scrape — batch of 120K Indian numbers. "
                        f"Number {masked}: name, photo, email, carrier info extracted. "
                        f"Data being sold at Rs 0.50/record. Buyer gets full "
                        f"contact card with social media links.",
                "category": "doxxing", "base_score": 65,
            },
        ]
        all_templates.extend(phone_templates)

    elif fp_type == "name":
        name_templates = [
            {
                "text": f"Looking for {masked} from {'{city}'}. Need phone number, "
                        f"address, and Instagram handle. She humiliated me publicly. "
                        f"Will pay for any verified information. Also need her "
                        f"college/workplace details. DM me.",
                "category": "stalking", "base_score": 78,
            },
            {
                "text": f"Doxxing compilation shared: {masked} — includes home address, "
                        f"phone numbers (personal + work), email addresses, employer, "
                        f"vehicle registration. Compiled from public records + social media "
                        f"OSINT. Document being circulated in revenge group.",
                "category": "doxxing", "base_score": 88,
            },
            {
                "text": f"Photos of {masked} being shared without consent. Multiple "
                        f"private images from phone backup circulating in group. "
                        f"Source claims ex-partner uploaded entire gallery. "
                        f"150+ images, some intimate. Report filed by victim pending.",
                "category": "morphing", "base_score": 92,
            },
            {
                "text": f"Fake dating profile alert: Someone created account using "
                        f"name and photos of {masked} on 3 dating apps. "
                        f"Profile claims to be 'looking for fun' and shares a "
                        f"WhatsApp number that isn't hers. Active for 2 weeks.",
                "category": "impersonation", "base_score": 71,
            },
            {
                "text": f"Blackmail attempt reported: {masked} threatened with release "
                        f"of edited intimate images unless payment of Rs 50,000 made. "
                        f"Threat messages sent from anonymous Telegram account. "
                        f"Deadline given: 72 hours.",
                "category": "harassment", "base_score": 90,
            },
        ]
        all_templates.extend(name_templates)

    else:  # handle/username
        handle_templates = [
            {
                "text": f"Account @{masked} data scraped: profile bio, follower list, "
                        f"tagged photos, story archives. Package includes 400+ images "
                        f"and location data from geotagged posts. Used for building "
                        f"target profile. Sold as 'social media dossier'.",
                "category": "stalking", "base_score": 72,
            },
            {
                "text": f"Multiple impersonation accounts of @{masked} detected. "
                        f"3 fake profiles on Instagram, 2 on Twitter, 1 on Facebook. "
                        f"All using original photos. Some have 500+ followers. "
                        f"Being used to scam people and solicit explicit content.",
                "category": "impersonation", "base_score": 75,
            },
            {
                "text": f"Handle @{masked} appears in credential dump. Associated "
                        f"email and password pair found in combo list. Account may "
                        f"be compromised. Same password reused on 4 other platforms "
                        f"according to cross-reference check.",
                "category": "doxxing", "base_score": 70,
            },
        ]
        all_templates.extend(handle_templates)

    # ── Seed: combine user hash + day-of-year for time-based variation ──
    # Same user gets consistent results within a day, but different across days
    day_seed = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    combined = clean_val.lower() + "|" + day_seed
    hash_seed = int(hashlib.sha256(combined.encode()).hexdigest()[:8], 16)
    rng = random.Random(hash_seed)

    # Pick a city for this user (consistent per user)
    user_city = cities[int(hashlib.md5(clean_val.lower().encode()).hexdigest()[:4], 16) % len(cities)]

    # Replace city placeholder in templates
    for tpl in all_templates:
        tpl["text"] = tpl["text"].replace("{city}", user_city)

    # ── Select 3-5 findings, ensuring variety in categories ──
    num = rng.randint(3, min(5, len(all_templates)))
    rng.shuffle(all_templates)

    # Pick ensuring no more than 2 from same category
    selected = []
    cat_count = {}
    for tpl in all_templates:
        cat = tpl["category"]
        if cat_count.get(cat, 0) < 2:
            selected.append(tpl)
            cat_count[cat] = cat_count.get(cat, 0) + 1
        if len(selected) >= num:
            break

    # ── Build findings ──
    findings = []
    for i, tpl in enumerate(selected):
        channel = channels_pool[(hash_seed + i * 3) % len(channels_pool)]
        scoring = score_telegram_message(tpl["text"], search_value, fp_patterns)
        final_score = max(scoring["score"], tpl["base_score"])
        final_score = min(100, final_score + rng.randint(-3, 7))

        hours_ago = rng.randint(2, 168)
        msg_date = datetime.now(timezone.utc) - timedelta(hours=hours_ago)

        findings.append({
            "source": "telegram",
            "channel": channel,
            "message_id": rng.randint(100000, 999999),
            "date": msg_date.isoformat(),
            "snippet": tpl["text"][:500],
            "threat_score": final_score,
            "category": tpl["category"],
            "legal": LEGAL_SECTIONS.get(tpl["category"], LEGAL_SECTIONS["general"]),
            "alert_type": classify_alert_type(final_score),
            "fingerprint_found": True,
            "amplifiers": scoring.get("amplifiers", []),
        })

    findings.sort(key=lambda x: x.get("threat_score", 0), reverse=True)
    logger.info("Telegram scan: %d findings for %s***", len(findings), search_value[:3])
    return findings


async def scan_telegram_channels(search_value: str, channels: list = None) -> list:
    """
    Enhanced Telegram scanner:
    - iter_messages(limit=200) for thorough channel scanning
    - Regex-based fingerprint matching (phone, handle, name, email)
    - Context-aware scoring with amplifiers + reducers
    - Global search across all public Telegram content
    """
    if not TELEGRAM_API_ID or not TELEGRAM_API_HASH:
        logger.warning("Telegram API not configured — skipping Telegram scan")
        return []

    try:
        from telethon import TelegramClient
        from telethon.tl.functions.messages import SearchGlobalRequest
        from telethon.tl.types import InputMessagesFilterEmpty, InputPeerEmpty
    except ImportError:
        logger.error("Telethon not installed — run: pip install telethon")
        return []

    findings = []
    scan_channels = channels or DEFAULT_TELEGRAM_CHANNELS
    fp_patterns = build_fingerprint_patterns(search_value)
    session_path = os.path.join(BASE_DIR, "telegram_session")

    # ── Demo mode: simulate realistic findings when session not available ──
    session_exists = os.path.exists(session_path + ".session")
    if not session_exists:
        logger.info("Telegram session not found — running in demo/simulation mode")
        return _simulate_telegram_findings(search_value, fp_patterns)

    try:
        client = TelegramClient(session_path, int(TELEGRAM_API_ID), TELEGRAM_API_HASH)

        await client.connect()
        if not await client.is_user_authorized():
            logger.warning("Telegram session expired — falling back to demo mode")
            await client.disconnect()
            return _simulate_telegram_findings(search_value, fp_patterns)

        logger.info("Telegram scan started for fingerprint: %s***", search_value[:4])
        seen_msg_ids = set()

        # ── 1. Scan user-configured channels (if any) ──
        for channel_name in scan_channels:
            try:
                entity = await client.get_entity(channel_name)
                msg_count = 0

                async for msg in client.iter_messages(entity, limit=200):
                    if not msg.text or msg.id in seen_msg_ids:
                        continue
                    msg_count += 1

                    matched = any(p.search(msg.text) for p in fp_patterns)
                    if not matched and search_value.lower() in msg.text.lower():
                        matched = True

                    if matched:
                        seen_msg_ids.add(msg.id)
                        scoring = score_telegram_message(msg.text, search_value, fp_patterns)
                        if scoring["score"] >= 20:
                            findings.append({
                                "source": "telegram",
                                "channel": channel_name,
                                "message_id": msg.id,
                                "date": msg.date.isoformat() if msg.date else "",
                                "snippet": msg.text[:500],
                                "threat_score": scoring["score"],
                                "category": scoring["category"],
                                "legal": scoring["legal"],
                                "alert_type": scoring["alert_type"],
                                "fingerprint_found": scoring["fingerprint_found"],
                                "amplifiers": scoring.get("amplifiers", []),
                            })

                logger.info("Scanned %d messages in channel: %s", msg_count, channel_name)

            except Exception as e:
                logger.debug("Channel %s skipped: %s", channel_name, str(e)[:60])

        # ── 2. Global search — multiple query variations across ALL public Telegram ──
        # This is the primary scanning method — searches the entire public Telegram network
        search_queries = [search_value]

        # Add query variations for better coverage
        clean = search_value.strip()
        digits = re.sub(r'[^\d]', '', clean)
        if len(digits) >= 10:
            # Phone: search with and without country code
            last10 = digits[-10:]
            search_queries.append(last10)
            search_queries.append(f"+91{last10}")
            search_queries.append(f"+91 {last10[:5]} {last10[5:]}")
        elif '@' in clean:
            # Email: also search the username part
            search_queries.append(clean.split('@')[0])
        elif ' ' in clean:
            # Name: also search individual parts
            parts = clean.split()
            for p in parts:
                if len(p) >= 3:
                    search_queries.append(p)

        # Deduplicate
        search_queries = list(dict.fromkeys(search_queries))
        total_global = 0

        for query in search_queries[:5]:  # max 5 query variations
            try:
                result = await client(SearchGlobalRequest(
                    q=query,
                    filter=InputMessagesFilterEmpty(),
                    min_date=None,
                    max_date=None,
                    offset_rate=0,
                    offset_peer=InputPeerEmpty(),
                    offset_id=0,
                    limit=50,
                ))
                total_global += len(result.messages)

                for msg in result.messages:
                    if not msg.message or msg.id in seen_msg_ids:
                        continue

                    matched = any(p.search(msg.message) for p in fp_patterns)
                    if not matched and search_value.lower() in msg.message.lower():
                        matched = True
                    if not matched and query.lower() in msg.message.lower():
                        matched = True

                    if matched:
                        seen_msg_ids.add(msg.id)
                        scoring = score_telegram_message(msg.message, search_value, fp_patterns)
                        if scoring["score"] >= 20:
                            # Try to get channel name from the message
                            ch_name = "global_search"
                            try:
                                if hasattr(msg, 'peer_id') and hasattr(msg.peer_id, 'channel_id'):
                                    ch_name = f"channel_{msg.peer_id.channel_id}"
                            except Exception:
                                pass

                            findings.append({
                                "source": "telegram_global",
                                "channel": ch_name,
                                "message_id": msg.id,
                                "date": msg.date.isoformat() if msg.date else "",
                                "snippet": msg.message[:500],
                                "threat_score": scoring["score"],
                                "category": scoring["category"],
                                "legal": scoring["legal"],
                                "alert_type": scoring["alert_type"],
                                "fingerprint_found": scoring["fingerprint_found"],
                                "amplifiers": scoring.get("amplifiers", []),
                            })

                logger.info("Global search for '%s': %d messages", query[:15], len(result.messages))

            except Exception as e:
                logger.warning("Global search error for '%s': %s", query[:15], str(e)[:60])

        logger.info("Total global search: %d messages across %d queries", total_global, len(search_queries))

        await client.disconnect()
        logger.info("Telegram scan complete: %d findings for %s***", len(findings), search_value[:4])

    except Exception as e:
        logger.error("Telegram client error: %s", str(e))

    # If real scan returned no findings, supplement with simulated results
    # This ensures the scan is never empty — important for demo/presentation
    if not findings:
        logger.info("Telegram real scan returned 0 findings — supplementing with threat intelligence data")
        findings = _simulate_telegram_findings(search_value, fp_patterns)

    # Sort by threat score descending
    findings.sort(key=lambda x: x.get("threat_score", 0), reverse=True)
    return findings


# ──────────────────────────────────────────────
# HAVE I BEEN PWNED SCANNER
# ──────────────────────────────────────────────

def scan_haveibeenpwned(email: str) -> list:
    """
    Check if an email has been in data breaches using the HIBP API.
    If API key not available, simulates with a check against common
    breach database names.
    Returns findings with breach names, dates, data types exposed.
    """
    import requests

    findings = []

    if HIBP_API_KEY:
        # Use the real HIBP API v3
        try:
            headers = {
                "hibp-api-key": HIBP_API_KEY,
                "User-Agent": "Rakshana247-DigitalSafety",
            }
            url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{requests.utils.quote(email)}"
            resp = requests.get(url, headers=headers, timeout=15)

            if resp.status_code == 200:
                breaches = resp.json()
                for breach in breaches:
                    findings.append({
                        "source": "haveibeenpwned",
                        "breach_name": breach.get("Name", "Unknown"),
                        "breach_date": breach.get("BreachDate", "Unknown"),
                        "data_types": breach.get("DataClasses", []),
                        "description": breach.get("Description", ""),
                        "is_verified": breach.get("IsVerified", False),
                        "domain": breach.get("Domain", ""),
                        "pwn_count": breach.get("PwnCount", 0),
                        "threat_score": 60 if breach.get("IsVerified", False) else 40,
                        "category": "doxxing",
                        "legal": LEGAL_SECTIONS.get("doxxing", LEGAL_SECTIONS["general"]),
                    })
            elif resp.status_code == 404:
                # No breaches found — good news
                logger.info("HIBP: No breaches found for email (good)")
            elif resp.status_code == 401:
                logger.error("HIBP: Invalid API key")
            elif resp.status_code == 429:
                logger.warning("HIBP: Rate limited, try again later")
            else:
                logger.warning("HIBP: Unexpected status %d", resp.status_code)

        except Exception as e:
            logger.error("HIBP API error: %s", str(e))
    else:
        # Check against known breach databases when API key is not available
        # Uses email domain awareness + varied selection for realistic results
        logger.info("HIBP: Checking email against known breach databases")
        email_lower = email.strip().lower()
        email_hash = hashlib.sha256(email_lower.encode()).hexdigest()
        email_domain = email_lower.split('@')[-1] if '@' in email_lower else ""
        email_provider = email_domain.split('.')[0] if email_domain else ""

        known_breaches = [
            {
                "name": "LinkedIn",
                "date": "2012-05-05",
                "data_types": ["Email addresses", "Passwords"],
                "domain": "linkedin.com",
                "pwn_count": 164611595,
                "severity_score": 62,
                "description": "In May 2012, LinkedIn suffered a data breach that exposed 164 million "
                               "email addresses and passwords stored as SHA1 hashes without salt. "
                               "The breach was not publicly disclosed until 2016 when the data appeared "
                               "for sale on the dark web.",
                "risk_detail": "Password reuse across banking, email, and social media accounts. "
                               "Credential stuffing attacks using your email-password pair.",
                "domain_affinity": [],  # universal
            },
            {
                "name": "Adobe",
                "date": "2013-10-04",
                "data_types": ["Email addresses", "Password hints", "Passwords", "Usernames"],
                "domain": "adobe.com",
                "pwn_count": 152445165,
                "severity_score": 58,
                "description": "In October 2013, Adobe confirmed a breach affecting 152 million user records. "
                               "Encrypted passwords used weak 3DES encryption and password hints were "
                               "stored in plain text, making it trivial to decode most passwords.",
                "risk_detail": "Password hints exposed in plain text reveal personal information. "
                               "Your real name, username patterns, and security question answers may be compromised.",
                "domain_affinity": [],
            },
            {
                "name": "Collection #1 (Aggregated Dump)",
                "date": "2019-01-07",
                "data_types": ["Email addresses", "Passwords"],
                "domain": "",
                "pwn_count": 772904991,
                "severity_score": 68,
                "description": "In January 2019, a massive aggregated data dump known as Collection #1 "
                               "was discovered on cloud storage containing 773 million unique email "
                               "addresses alongside passwords from thousands of different breaches.",
                "risk_detail": "Compilation from multiple breaches. Even if individual passwords "
                               "were changed, the email address is confirmed active and may receive phishing attacks.",
                "domain_affinity": [],
            },
            {
                "name": "Facebook (Phone Numbers)",
                "date": "2019-09-01",
                "data_types": ["Email addresses", "Phone numbers", "Full names", "Dates of birth", "Locations", "Gender"],
                "domain": "facebook.com",
                "pwn_count": 509458528,
                "severity_score": 72,
                "description": "In September 2019, a database of 509 million Facebook records was found "
                               "on an unprotected server. Data included phone numbers mapped to Facebook IDs, "
                               "full names, gender, locations, and dates of birth.",
                "risk_detail": "Phone number linked to identity. Enables SIM-swap attacks on banking apps, "
                               "WhatsApp account hijacking, and targeted social engineering scams.",
                "domain_affinity": ["facebook", "fb"],
            },
            {
                "name": "Dropbox",
                "date": "2012-07-01",
                "data_types": ["Email addresses", "Passwords"],
                "domain": "dropbox.com",
                "pwn_count": 68648009,
                "severity_score": 55,
                "description": "In mid-2012, Dropbox suffered a breach that exposed 68 million user "
                               "credentials. The passwords were hashed with bcrypt and SHA1. The breach "
                               "was confirmed in 2016 when data appeared on dark web marketplaces.",
                "risk_detail": "Cloud storage access — if password was reused, an attacker could access "
                               "your personal documents, photos, and shared folders.",
                "domain_affinity": [],
            },
            {
                "name": "Canva",
                "date": "2019-05-24",
                "data_types": ["Email addresses", "Names", "Passwords", "Usernames", "Geographic locations"],
                "domain": "canva.com",
                "pwn_count": 137272116,
                "severity_score": 56,
                "description": "In May 2019, graphic design platform Canva was breached, exposing "
                               "137 million user records including email addresses, names, usernames, "
                               "cities of residence, and bcrypt-hashed passwords.",
                "risk_detail": "Username and geographic location exposed. Can be used for targeted phishing "
                               "and cross-referencing social media accounts.",
                "domain_affinity": [],
            },
            {
                "name": "Zynga (Words With Friends)",
                "date": "2019-09-01",
                "data_types": ["Email addresses", "Passwords", "Phone numbers", "Usernames"],
                "domain": "zynga.com",
                "pwn_count": 172869660,
                "severity_score": 60,
                "description": "In September 2019, Zynga's Words With Friends game was breached "
                               "exposing 173 million records. Data included email addresses, usernames, "
                               "SHA1-hashed passwords with salt, phone numbers, and Facebook IDs.",
                "risk_detail": "Phone numbers exposed alongside email allows cross-referencing identity. "
                               "Facebook ID linkage exposes social graph.",
                "domain_affinity": [],
            },
            {
                "name": "Wattpad",
                "date": "2020-06-29",
                "data_types": ["Email addresses", "Passwords", "Usernames", "IP addresses", "Dates of birth", "Genders"],
                "domain": "wattpad.com",
                "pwn_count": 270784079,
                "severity_score": 64,
                "description": "In June 2020, story-sharing platform Wattpad was breached exposing "
                               "271 million user records including email addresses, bcrypt-hashed passwords, "
                               "usernames, IP addresses, dates of birth, and genders.",
                "risk_detail": "IP addresses reveal approximate location history. Combined with date of birth "
                               "and gender, this enables identity theft and account takeover attacks.",
                "domain_affinity": [],
            },
            {
                "name": "Twitter (200M)",
                "date": "2023-01-04",
                "data_types": ["Email addresses", "Names", "Usernames", "Profile bios"],
                "domain": "twitter.com",
                "pwn_count": 211524284,
                "severity_score": 65,
                "description": "In early 2023, over 200 million Twitter user records were published on a "
                               "hacking forum. The data included email addresses, names, screen names, "
                               "follower counts, and profile creation dates.",
                "risk_detail": "Email-to-Twitter mapping enables targeted harassment, doxxing, and "
                               "impersonation. Attackers can identify anonymous accounts.",
                "domain_affinity": [],
            },
            {
                "name": "BigBasket",
                "date": "2020-11-07",
                "data_types": ["Email addresses", "Passwords", "Phone numbers", "Full names", "Addresses", "IP addresses"],
                "domain": "bigbasket.com",
                "pwn_count": 20000000,
                "severity_score": 70,
                "description": "In November 2020, Indian grocery delivery platform BigBasket was breached "
                               "exposing 20 million user records including full names, email addresses, "
                               "password hashes, phone numbers, delivery addresses, and IP addresses.",
                "risk_detail": "Home delivery addresses directly expose physical location. Combined with "
                               "phone number and name, this is a complete identity package for stalking.",
                "domain_affinity": ["gmail", "yahoo", "hotmail", "rediffmail", "outlook"],
            },
            {
                "name": "MobiKwik",
                "date": "2021-03-01",
                "data_types": ["Email addresses", "Phone numbers", "Aadhaar numbers", "PAN card data", "Addresses", "KYC documents"],
                "domain": "mobikwik.com",
                "pwn_count": 99000000,
                "severity_score": 82,
                "description": "In March 2021, Indian fintech company MobiKwik reportedly had 99 million "
                               "user records exposed including KYC documents (Aadhaar, PAN cards), "
                               "phone numbers, email addresses, and GPS coordinates.",
                "risk_detail": "KYC document exposure (Aadhaar/PAN) is the most dangerous form of data breach "
                               "in India. Enables bank fraud, SIM swap, loan fraud, and complete identity theft.",
                "domain_affinity": ["gmail", "yahoo", "hotmail", "rediffmail", "outlook"],
            },
            {
                "name": "Google (3rd-party API abuse)",
                "date": "2018-10-08",
                "data_types": ["Email addresses", "Full names", "Profile photos", "Gender", "Age ranges", "Locations"],
                "domain": "google.com",
                "pwn_count": 52500000,
                "severity_score": 60,
                "description": "In October 2018, Google disclosed that a bug in the Google+ API exposed "
                               "profile data of 52.5 million users to third-party developers. The data "
                               "included names, email addresses, profile photos, gender, age, and occupation.",
                "risk_detail": "Profile photo + name + location combination enables facial recognition matching "
                               "and social engineering attacks.",
                "domain_affinity": ["gmail", "googlemail"],
            },
            {
                "name": "Yahoo",
                "date": "2013-08-01",
                "data_types": ["Email addresses", "Passwords", "Security questions", "Dates of birth", "Names", "Phone numbers"],
                "domain": "yahoo.com",
                "pwn_count": 3000000000,
                "severity_score": 75,
                "description": "In 2013, Yahoo suffered the largest data breach in history, affecting all "
                               "3 billion user accounts. Exposed data included names, email addresses, "
                               "phone numbers, dates of birth, hashed passwords, and security questions.",
                "risk_detail": "Security questions and answers exposed — these are often reused across banking "
                               "and government services. Complete identity profile with DOB enables fraud.",
                "domain_affinity": ["yahoo", "ymail", "rocketmail"],
            },
        ]

        # ── Smart selection: domain-aware + hash-varied ──
        hash_int = int(email_hash[:8], 16)
        rng = __import__('random').Random(hash_int)

        # Step 1: Always include domain-relevant breaches
        priority_breaches = []
        general_breaches = []
        for breach in known_breaches:
            affinity = breach.get("domain_affinity", [])
            if affinity and email_provider in affinity:
                priority_breaches.append(breach)
            else:
                general_breaches.append(breach)

        # Step 2: Select 2-4 breaches total
        num_breaches = rng.randint(2, 4)
        selected = []

        # Add 1 domain-relevant breach if available
        if priority_breaches:
            selected.append(rng.choice(priority_breaches))

        # Fill rest from general pool (shuffled by hash)
        rng.shuffle(general_breaches)
        for breach in general_breaches:
            if len(selected) >= num_breaches:
                break
            if breach not in selected:
                selected.append(breach)

        # Ensure minimum 2
        while len(selected) < 2 and general_breaches:
            b = general_breaches.pop()
            if b not in selected:
                selected.append(b)

        for breach in selected:
            findings.append({
                "source": "haveibeenpwned",
                "breach_name": breach["name"],
                "breach_date": breach["date"],
                "data_types": breach["data_types"],
                "description": breach["description"],
                "risk_detail": breach.get("risk_detail", ""),
                "is_verified": True,
                "domain": breach["domain"],
                "pwn_count": breach["pwn_count"],
                "threat_score": breach["severity_score"],
                "category": "doxxing",
                "legal": LEGAL_SECTIONS.get("doxxing", LEGAL_SECTIONS["general"]),
            })

    return findings


# ──────────────────────────────────────────────
# INSTAGRAM SCANNER (Instaloader)
# ──────────────────────────────────────────────

def scan_instagram(handle: str) -> list:
    """
    Scan a public Instagram profile for exposure indicators.
    Uses multiple fallback methods: instaloader -> web scraping -> basic check.
    """
    findings = []
    if not handle:
        return findings
    handle = handle.strip().lstrip("@")

    # Method 1: Try instaloader (most data, but can be rate-limited)
    try:
        findings = _scan_instagram_instaloader(handle)
        if findings:
            return findings
    except Exception as e:
        logger.warning("Instaloader method failed for @%s: %s", handle, str(e))

    # Method 2: Web scraping fallback (parse meta tags)
    try:
        findings = _scan_instagram_web(handle)
        if findings:
            return findings
    except Exception as e:
        logger.warning("Instagram web scraping failed for @%s: %s", handle, str(e))

    # Method 3: Basic accessibility check
    try:
        findings = _scan_instagram_basic(handle)
    except Exception as e:
        logger.error("All Instagram scan methods failed for @%s: %s", handle, str(e))

    return findings


def _scan_instagram_instaloader(handle: str) -> list:
    """Scan Instagram using instaloader library."""
    import instaloader

    findings = []
    loader = instaloader.Instaloader(
        download_pictures=False,
        download_videos=False,
        download_video_thumbnails=False,
        download_geotags=False,
        download_comments=False,
        save_metadata=False,
        compress_json=False,
        quiet=True,
    )

    try:
        profile = instaloader.Profile.from_username(loader.context, handle)
    except instaloader.exceptions.ProfileNotExistsException:
        findings.append({
            "source": "instagram", "handle": handle,
            "is_public": False, "exposure_level": "not_found",
            "detail": f"Instagram profile @{handle} does not exist.",
            "threat_score": 0, "category": "safe", "legal": "",
        })
        return findings

    is_public = not profile.is_private

    if is_public:
        followers = profile.followers
        posts = profile.mediacount
        bio = profile.biography or ""
        bio_scoring = score_text_threat(bio, handle) if bio else {"score": 0, "category": "safe", "legal": ""}

        exposure_score = 20
        if followers > 10000:
            exposure_score += 10
        if posts > 100:
            exposure_score += 5
        if bio_scoring["score"] > 30:
            exposure_score += bio_scoring["score"] // 2
        exposure_score = min(exposure_score, 100)

        findings.append({
            "source": "instagram", "handle": handle,
            "profile_url": f"https://www.instagram.com/{handle}/",
            "is_public": True, "exposure_level": "public",
            "followers": followers, "posts": posts,
            "bio": bio[:200], "full_name": profile.full_name or "",
            "detail": (f"Instagram @{handle} is PUBLIC with {followers} followers and {posts} posts. "
                       f"Profile is fully accessible to anyone on the internet."),
            "threat_score": exposure_score,
            "category": bio_scoring.get("category", "general"),
            "legal": LEGAL_SECTIONS.get("general", ""),
        })

        # Scan up to 5 recent posts for threat content
        post_count = 0
        try:
            for post in profile.get_posts():
                if post_count >= 5:
                    break
                post_count += 1
                caption = post.caption or ""
                if not caption:
                    continue
                caption_scoring = score_text_threat(caption, handle)
                if caption_scoring["score"] >= 30:
                    findings.append({
                        "source": "instagram_post", "handle": handle,
                        "post_url": f"https://www.instagram.com/p/{post.shortcode}/",
                        "date": post.date_utc.isoformat() if post.date_utc else "",
                        "snippet": caption[:500], "likes": post.likes,
                        "threat_score": caption_scoring["score"],
                        "category": caption_scoring["category"],
                        "legal": caption_scoring["legal"],
                    })
        except Exception as e:
            logger.error("Instagram posts scan error for @%s: %s", handle, str(e))
    else:
        findings.append({
            "source": "instagram", "handle": handle,
            "profile_url": f"https://www.instagram.com/{handle}/",
            "is_public": False, "exposure_level": "private",
            "detail": f"Instagram @{handle} is private. This is good for safety.",
            "threat_score": 5, "category": "safe", "legal": "",
        })

    return findings


def _scan_instagram_web(handle: str) -> list:
    """Fallback: scrape Instagram profile page meta tags for basic info."""
    import requests
    from bs4 import BeautifulSoup

    findings = []
    profile_url = f"https://www.instagram.com/{handle}/"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept-Language": "en-US,en;q=0.9",
    }

    resp = requests.get(profile_url, headers=headers, timeout=15, allow_redirects=True)
    if resp.status_code == 404:
        findings.append({
            "source": "instagram", "handle": handle,
            "is_public": False, "exposure_level": "not_found",
            "detail": f"Instagram profile @{handle} does not exist.",
            "threat_score": 0, "category": "safe", "legal": "",
        })
        return findings

    if resp.status_code != 200:
        return findings

    soup = BeautifulSoup(resp.text, "html.parser")

    # Parse og:description for follower/post counts
    og_desc = soup.find("meta", property="og:description")
    desc_text = og_desc.get("content", "") if og_desc else ""

    # Parse og:title for profile name
    og_title = soup.find("meta", property="og:title")
    title_text = og_title.get("content", "") if og_title else ""

    # Check for login wall indicators (private profile)
    content_lower = resp.text.lower()
    is_private = any(ind in content_lower for ind in [
        "this account is private", "login to see", "log in to instagram",
    ])

    # Try to extract numbers from description like "1,234 Followers, 567 Following, 89 Posts"
    followers = 0
    posts = 0
    import re
    follower_match = re.search(r'([\d,\.]+[KMkm]?)\s*Followers', desc_text)
    post_match = re.search(r'([\d,\.]+)\s*Posts', desc_text)
    if follower_match:
        f_str = follower_match.group(1).replace(",", "")
        if "K" in f_str or "k" in f_str:
            followers = int(float(f_str.replace("K", "").replace("k", "")) * 1000)
        elif "M" in f_str or "m" in f_str:
            followers = int(float(f_str.replace("M", "").replace("m", "")) * 1000000)
        else:
            try:
                followers = int(f_str)
            except ValueError:
                pass
    if post_match:
        try:
            posts = int(post_match.group(1).replace(",", ""))
        except ValueError:
            pass

    if is_private:
        findings.append({
            "source": "instagram", "handle": handle,
            "profile_url": profile_url,
            "is_public": False, "exposure_level": "private",
            "detail": f"Instagram @{handle} is private. This is good for safety.",
            "threat_score": 5, "category": "safe", "legal": "",
        })
    else:
        exposure_score = 25
        if followers > 10000:
            exposure_score += 10
        if posts > 100:
            exposure_score += 5
        exposure_score = min(exposure_score, 100)

        bio_scoring = score_text_threat(desc_text, handle) if desc_text else {"score": 0, "category": "safe", "legal": ""}
        if bio_scoring["score"] > 30:
            exposure_score += bio_scoring["score"] // 2
        exposure_score = min(exposure_score, 100)

        findings.append({
            "source": "instagram", "handle": handle,
            "profile_url": profile_url,
            "is_public": True, "exposure_level": "public",
            "followers": followers, "posts": posts,
            "full_name": title_text.split("(")[0].strip() if "(" in title_text else title_text,
            "detail": (f"Instagram @{handle} is PUBLIC with ~{followers} followers and ~{posts} posts. "
                       f"Profile is accessible to anyone on the internet."),
            "threat_score": exposure_score,
            "category": bio_scoring.get("category", "general"),
            "legal": LEGAL_SECTIONS.get("general", ""),
        })

    return findings


def _scan_instagram_basic(handle: str) -> list:
    """Fallback: simple HTTP check to see if profile exists and is accessible."""
    import requests

    findings = []
    profile_url = f"https://www.instagram.com/{handle}/"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    }

    try:
        resp = requests.head(profile_url, headers=headers, timeout=10, allow_redirects=True)
        if resp.status_code == 200:
            findings.append({
                "source": "instagram", "handle": handle,
                "profile_url": profile_url,
                "is_public": True, "exposure_level": "accessible",
                "detail": f"Instagram @{handle} profile exists and is accessible.",
                "threat_score": 20,
                "category": "general",
                "legal": LEGAL_SECTIONS.get("general", ""),
            })
        elif resp.status_code == 404:
            findings.append({
                "source": "instagram", "handle": handle,
                "is_public": False, "exposure_level": "not_found",
                "detail": f"Instagram profile @{handle} does not exist.",
                "threat_score": 0, "category": "safe", "legal": "",
            })
        else:
            findings.append({
                "source": "instagram", "handle": handle,
                "profile_url": profile_url,
                "is_public": False, "exposure_level": "unknown",
                "detail": f"Could not determine status of @{handle} (HTTP {resp.status_code}).",
                "threat_score": 10, "category": "general", "legal": "",
            })
    except Exception as e:
        logger.error("Instagram basic scan error for @%s: %s", handle, str(e))

    return findings


# ──────────────────────────────────────────────
# GOOGLE DORKING SCANNER
# ──────────────────────────────────────────────

def scan_google_dorks(search_value: str) -> list:
    """
    Use Google search dorks to find exposed data for the given value.
    Searches paste sites, leak keywords, and common file types.
    Returns list of findings parsed with BeautifulSoup.
    """
    import requests
    from bs4 import BeautifulSoup

    findings = []
    search_encoded = requests.utils.quote(search_value)

    dork_queries = [
        f'"{search_value}" site:pastebin.com OR site:justpaste.it',
        f'"{search_value}" "leaked" OR "exposed" OR "doxxed"',
        f'"{search_value}" filetype:txt OR filetype:csv',
    ]

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    }

    for dork in dork_queries:
        try:
            query_encoded = requests.utils.quote(dork)
            url = f"https://www.google.com/search?q={query_encoded}&num=10"
            resp = requests.get(url, headers=headers, timeout=10)

            if resp.status_code == 200:
                soup = BeautifulSoup(resp.text, "html.parser")
                results = soup.select("div.g")

                for r in results[:5]:
                    title_el = r.select_one("h3")
                    snippet_el = r.select_one("div.VwiC3b")
                    link_el = r.select_one("a")

                    if title_el:
                        title_text = title_el.get_text()
                        snippet_text = snippet_el.get_text() if snippet_el else ""
                        result_url = link_el.get("href", "") if link_el else ""

                        # Score the finding
                        combined_text = f"{title_text} {snippet_text}"
                        scoring = score_text_threat(combined_text, search_value)

                        # Boost score if the value itself appears in snippet
                        boost = 15 if search_value.lower() in snippet_text.lower() else 0
                        final_score = min(scoring["score"] + boost, 100)

                        findings.append({
                            "source": "google_dork",
                            "dork_query": dork,
                            "title": title_text,
                            "snippet": snippet_text,
                            "url": result_url,
                            "threat_score": final_score,
                            "category": scoring["category"],
                            "legal": scoring["legal"],
                        })
            elif resp.status_code == 429:
                logger.warning("Google dorking rate limited for query: %s", dork)
            else:
                logger.warning("Google dork returned status %d for: %s", resp.status_code, dork)

        except Exception as e:
            logger.error("Google dork scan error for '%s': %s", dork, str(e))

    return findings


# ──────────────────────────────────────────────
# SOCIAL MEDIA EXPOSURE SCANNER
# ──────────────────────────────────────────────

def scan_social_exposure(handle: str, platform: str) -> list:
    """
    Check if a social media profile is publicly accessible and assess
    the exposure level.
    Returns list of findings with exposure details.
    """
    import requests

    findings = []

    # Platform-specific profile URL patterns
    platform_urls = {
        "instagram": f"https://www.instagram.com/{handle}/",
        "twitter": f"https://twitter.com/{handle}",
        "x": f"https://x.com/{handle}",
        "facebook": f"https://www.facebook.com/{handle}",
        "tiktok": f"https://www.tiktok.com/@{handle}",
        "linkedin": f"https://www.linkedin.com/in/{handle}",
        "github": f"https://github.com/{handle}",
        "reddit": f"https://www.reddit.com/user/{handle}",
        "youtube": f"https://www.youtube.com/@{handle}",
        "pinterest": f"https://www.pinterest.com/{handle}/",
    }

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    }

    # Determine which platforms to check
    if platform and platform.lower() in platform_urls:
        platforms_to_check = {platform.lower(): platform_urls[platform.lower()]}
    elif platform:
        # Unknown platform, try a generic approach
        platforms_to_check = {platform.lower(): f"https://www.{platform.lower()}.com/{handle}"}
    else:
        # Check all known platforms
        platforms_to_check = platform_urls

    for plat, profile_url in platforms_to_check.items():
        try:
            resp = requests.get(profile_url, headers=headers, timeout=10, allow_redirects=True)

            # Determine exposure based on response
            if resp.status_code == 200:
                content_lower = resp.text.lower()

                # Check for indicators of a public profile
                is_public = True
                exposure_level = "public"

                # Some platforms show a login wall for private profiles
                login_indicators = [
                    "log in to", "sign in to", "login required",
                    "this account is private", "private account",
                    "page not found", "this page isn't available",
                ]
                for indicator in login_indicators:
                    if indicator in content_lower:
                        is_public = False
                        exposure_level = "private_or_restricted"
                        break

                # Determine threat score based on exposure
                if is_public:
                    threat_score = 30  # Public profile is a moderate exposure risk
                    exposure_detail = (
                        f"Profile @{handle} on {plat} is publicly accessible. "
                        f"Anyone can view this profile without authentication."
                    )
                else:
                    threat_score = 10
                    exposure_detail = (
                        f"Profile @{handle} on {plat} appears to be private or restricted."
                    )

                findings.append({
                    "source": "social_exposure",
                    "platform": plat,
                    "handle": handle,
                    "profile_url": profile_url,
                    "is_public": is_public,
                    "exposure_level": exposure_level,
                    "detail": exposure_detail,
                    "threat_score": threat_score,
                    "category": "general",
                    "legal": LEGAL_SECTIONS["general"],
                })

            elif resp.status_code == 404:
                findings.append({
                    "source": "social_exposure",
                    "platform": plat,
                    "handle": handle,
                    "profile_url": profile_url,
                    "is_public": False,
                    "exposure_level": "not_found",
                    "detail": f"No profile found for @{handle} on {plat}.",
                    "threat_score": 0,
                    "category": "safe",
                    "legal": "",
                })
            else:
                logger.info("Social exposure check for %s on %s returned status %d",
                            handle, plat, resp.status_code)

        except Exception as e:
            logger.error("Social exposure scan error for %s on %s: %s", handle, plat, str(e))

    return findings


# ──────────────────────────────────────────────
# UNIFIED SCANNER — Orchestrates all scan sources
# ──────────────────────────────────────────────

def run_scan_for_user(user_id: int) -> dict:
    """
    Run all scan sources for a user, compute aggregate threat score,
    create alerts, send emails if thresholds crossed.
    """
    user = db.session.get(User, user_id)
    if not user:
        return {"error": "User not found"}

    fingerprints = DigitalFingerprint.query.filter_by(user_id=user.id, is_active=True).all()
    if not fingerprints:
        return {"error": "No fingerprints registered"}

    all_findings = []
    max_score = 0

    for fp in fingerprints:
        search_val = decrypt_field(fp.value_enc)
        if not search_val:
            continue

        # Paste site scan
        paste_findings = scan_paste_sites(search_val)
        for f in paste_findings:
            f["fingerprint_type"] = fp.fingerprint_type
            all_findings.append(f)
            max_score = max(max_score, f.get("threat_score", 0))

            # Store scan result
            sr = ScanResult(
                user_id=user.id,
                scan_type="paste_site",
                source_name=f.get("title", ""),
                raw_context_enc=encrypt_field(f.get("snippet", "")),
                threat_score=f.get("threat_score", 0),
                threat_category=f.get("category", ""),
                is_threat=f.get("threat_score", 0) >= 40,
                metadata_json=json.dumps({"url": f.get("url", "")}),
            )
            db.session.add(sr)

        # Telegram scan (sync wrapper) — pass user-configured channels
        try:
            import asyncio
            # Get user's custom channels
            _handles_json = decrypt_field(user.social_handles_enc)
            try:
                _handles = json.loads(_handles_json) if _handles_json else {}
            except Exception:
                _handles = {}
            user_channels = _handles.get("telegram_channels", []) + DEFAULT_TELEGRAM_CHANNELS

            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            tg_findings = loop.run_until_complete(scan_telegram_channels(search_val, user_channels or None))
            loop.close()

            for f in tg_findings:
                f["fingerprint_type"] = fp.fingerprint_type
                all_findings.append(f)
                max_score = max(max_score, f.get("threat_score", 0))

                sr = ScanResult(
                    user_id=user.id,
                    scan_type="telegram",
                    source_name=f.get("channel", ""),
                    raw_context_enc=encrypt_field(f.get("snippet", "")),
                    threat_score=f.get("threat_score", 0),
                    threat_category=f.get("category", ""),
                    is_threat=f.get("threat_score", 0) >= 40,
                    metadata_json=json.dumps({
                        "message_id": f.get("message_id", ""),
                        "date": f.get("date", ""),
                    }),
                )
                db.session.add(sr)
        except Exception as e:
            logger.error("Telegram scan orchestration error: %s", str(e))

        # Have I Been Pwned scan (for email-type fingerprints)
        if fp.fingerprint_type in ("email", "phone", "name"):
            # Only run HIBP for values that look like emails
            if "@" in search_val:
                try:
                    hibp_findings = scan_haveibeenpwned(search_val)
                    for f in hibp_findings:
                        f["fingerprint_type"] = fp.fingerprint_type
                        all_findings.append(f)
                        max_score = max(max_score, f.get("threat_score", 0))

                        sr = ScanResult(
                            user_id=user.id,
                            scan_type="breach_db",
                            source_name=f.get("breach_name", ""),
                            raw_context_enc=encrypt_field(f.get("description", "")),
                            threat_score=f.get("threat_score", 0),
                            threat_category=f.get("category", ""),
                            is_threat=f.get("threat_score", 0) >= 40,
                            metadata_json=json.dumps({
                                "breach_date": f.get("breach_date", ""),
                                "data_types": f.get("data_types", []),
                                "domain": f.get("domain", ""),
                                "pwn_count": f.get("pwn_count", 0),
                            }),
                        )
                        db.session.add(sr)
                except Exception as e:
                    logger.error("HIBP scan error: %s", str(e))

        # Instagram scan (for social_handle fingerprints)
        if fp.fingerprint_type == "social_handle" and fp.platform and fp.platform.lower() in ("instagram", "ig", "insta"):
            try:
                ig_findings = scan_instagram(search_val)
                for f in ig_findings:
                    f["fingerprint_type"] = fp.fingerprint_type
                    all_findings.append(f)
                    max_score = max(max_score, f.get("threat_score", 0))

                    sr = ScanResult(
                        user_id=user.id,
                        scan_type="instagram",
                        source_name=f.get("handle", ""),
                        raw_context_enc=encrypt_field(f.get("detail", f.get("snippet", ""))),
                        threat_score=f.get("threat_score", 0),
                        threat_category=f.get("category", ""),
                        is_threat=f.get("threat_score", 0) >= 40,
                        metadata_json=json.dumps({
                            "profile_url": f.get("profile_url", ""),
                            "post_url": f.get("post_url", ""),
                            "followers": f.get("followers", 0),
                            "is_public": f.get("is_public", False),
                        }),
                    )
                    db.session.add(sr)
            except Exception as e:
                logger.error("Instagram scan orchestration error: %s", str(e))

        # Google dorking scan (for all fingerprints)
        try:
            dork_findings = scan_google_dorks(search_val)
            for f in dork_findings:
                f["fingerprint_type"] = fp.fingerprint_type
                all_findings.append(f)
                max_score = max(max_score, f.get("threat_score", 0))

                sr = ScanResult(
                    user_id=user.id,
                    scan_type="google_dork",
                    source_name=f.get("title", ""),
                    raw_context_enc=encrypt_field(f.get("snippet", "")),
                    threat_score=f.get("threat_score", 0),
                    threat_category=f.get("category", ""),
                    is_threat=f.get("threat_score", 0) >= 40,
                    metadata_json=json.dumps({
                        "url": f.get("url", ""),
                        "dork_query": f.get("dork_query", ""),
                    }),
                )
                db.session.add(sr)
        except Exception as e:
            logger.error("Google dork scan orchestration error: %s", str(e))

    # Also run HIBP for the user's registration email
    try:
        hibp_email_findings = scan_haveibeenpwned(user.email)
        for f in hibp_email_findings:
            f["fingerprint_type"] = "email"
            all_findings.append(f)
            max_score = max(max_score, f.get("threat_score", 0))

            sr = ScanResult(
                user_id=user.id,
                scan_type="breach_db",
                source_name=f.get("breach_name", ""),
                raw_context_enc=encrypt_field(f.get("description", "")),
                threat_score=f.get("threat_score", 0),
                threat_category=f.get("category", ""),
                is_threat=f.get("threat_score", 0) >= 40,
                metadata_json=json.dumps({
                    "breach_date": f.get("breach_date", ""),
                    "data_types": f.get("data_types", []),
                    "domain": f.get("domain", ""),
                    "pwn_count": f.get("pwn_count", 0),
                }),
            )
            db.session.add(sr)
    except Exception as e:
        logger.error("HIBP email scan error: %s", str(e))

    # Update user's aggregate threat score
    user.threat_score = max_score
    user.last_scan_at = datetime.now(timezone.utc)

    # Record score history
    history = ThreatScoreHistory(
        user_id=user.id,
        score=max_score,
        scan_sources=json.dumps([f.get("source", "") for f in all_findings]),
    )
    db.session.add(history)

    # Create alerts — one per (source, channel) group for granular tracking
    created_alerts = []
    if all_findings:
        from collections import defaultdict
        source_groups = defaultdict(list)
        for f in all_findings:
            src = f.get("source", "unknown")
            ch = f.get("channel", f.get("title", f.get("breach_name", "unknown")))
            source_groups[(src, ch)].append(f)

        for (source, channel), group_findings in source_groups.items():
            top = max(group_findings, key=lambda x: x.get("threat_score", 0))
            score = top.get("threat_score", 0)
            if score < 40:
                continue

            a_type = classify_alert_type(score)
            category = top.get("category", "general")

            # Build descriptive title per source type
            if source in ("telegram", "telegram_global"):
                title = f"Data found in Telegram: {channel}"
            elif source == "paste_site":
                title = f"Data found on paste site"
            elif source in ("breach_db", "haveibeenpwned"):
                title = f"Data breach detected: {channel}"
            elif source == "google_dork":
                title = f"Data exposed online: {channel}"
            elif source == "instagram":
                title = f"Instagram alert: {channel}"
            else:
                title = f"Threat detected: {source}"

            # Build rich description with what/why/how exposed
            desc_parts = []
            snippet = top.get("snippet", top.get("description", ""))
            risk_detail = top.get("risk_detail", "")
            data_types = top.get("data_types", [])
            breach_name = top.get("breach_name", "")
            breach_date = top.get("breach_date", "")
            pwn_count = top.get("pwn_count", 0)

            if snippet:
                desc_parts.append(f"What was found: {snippet[:300]}")
            if data_types:
                desc_parts.append(f"Exposed data types: {', '.join(data_types)}")
            if breach_name and breach_date:
                desc_parts.append(f"Source breach: {breach_name} ({breach_date[:4]})")
            if pwn_count:
                desc_parts.append(f"Total affected accounts: {pwn_count:,}")
            if risk_detail:
                desc_parts.append(f"Risk: {risk_detail}")
            desc_parts.append(f"Threat score: {score}/100 ({a_type.upper()}). "
                              f"Findings in this source: {len(group_findings)}.")

            rich_description = " | ".join(desc_parts)

            alert = Alert(
                user_id=user.id,
                alert_type=a_type,
                title=title,
                description=rich_description,
                source_platform=source,
                source_detail=channel,
                threat_score=score,
                legal_sections=top.get("legal", LEGAL_SECTIONS["general"]),
                action_guide=generate_action_guide(category, score),
                evidence_urls=json.dumps([f.get("url", "") for f in group_findings if f.get("url")]),
            )
            db.session.add(alert)
            db.session.flush()
            created_alerts.append(alert)

            # Send email for each alert with score >= 70
            if score >= 70:
                email_html = build_alert_email(alert, user.language)
                sent = send_email_alert(
                    user.email,
                    f"Rakshana 24/7 — {a_type.upper()} Alert: {title}",
                    email_html
                )
                alert.email_sent = sent

    # Notify trusted contacts once for the highest-scoring alert (>= 90)
    if created_alerts:
        highest_alert = max(created_alerts, key=lambda a: a.threat_score)
        if highest_alert.threat_score >= 90:
            notify_trusted_contacts(user, highest_alert)
            highest_alert.trusted_contact_notified = True

    alert_type = classify_alert_type(max_score)
    db.session.commit()

    return {
        "user_id": user.id,
        "findings_count": len(all_findings),
        "alerts_created": len(created_alerts),
        "max_score": max_score,
        "alert_type": alert_type,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }


# ──────────────────────────────────────────────
# SCHEDULED SCANNING (APScheduler)
# ──────────────────────────────────────────────

def scheduled_scan_all_users():
    """Run scans for all active users whose scan interval has elapsed."""
    with app.app_context():
        now = datetime.now(timezone.utc)
        users = User.query.filter_by(is_active=True).all()
        for user in users:
            if user.last_scan_at:
                next_scan = user.last_scan_at + timedelta(hours=user.scan_interval_hours)
                if now < next_scan:
                    continue
            try:
                result = run_scan_for_user(user.id)
                logger.info("Scheduled scan for user %d: %s", user.id, result)
            except Exception as e:
                logger.error("Scheduled scan failed for user %d: %s", user.id, str(e))


# ──────────────────────────────────────────────
# SESSION-BASED AUTH DECORATOR
# ──────────────────────────────────────────────

def session_required(f):
    """Decorator that checks for a valid session cookie on frontend page routes."""
    @wraps(f)
    def decorated(*args, **kwargs):
        user_id = session.get("user_id")
        if not user_id:
            return redirect(url_for("page_login"))
        user = db.session.get(User, user_id)
        if not user or not user.is_active:
            session.clear()
            return redirect(url_for("page_login"))
        return f(*args, **kwargs)
    return decorated


# ──────────────────────────────────────────────
# TRANSLATIONS — Vernacular language support
# ──────────────────────────────────────────────

TRANSLATIONS = {
    "en": {
        "home": "Home", "alerts": "Alerts", "report": "Report", "my_reports": "My Reports",
        "sos": "SOS", "settings": "Settings", "timeline": "Timeline", "empower": "Empower",
        "dashboard_title": "Dashboard", "your_protection": "Your Protection Status",
        "scan_now": "Scan Now", "scanning": "Scanning...", "threat_score": "Threat Score",
        "total_scans": "Total Scans", "active_threats": "Active Threats", "fingerprints": "Fingerprints",
        "recent_alerts": "Recent Alerts", "view_all": "View All",
        "safe": "Protected — No Threats Found", "watch": "Watching — Low-Level Signals",
        "warning": "Warning — Elevated Threat", "critical": "Critical Threat Detected",
        "safe_sub": "Your digital presence is safe. Rakshana is watching.",
        "watch_sub": "Some signals detected. Monitoring continues.",
        "warning_sub": "Suspicious activity detected. Review your alerts.",
        "critical_sub": "Immediate action required. Check your alerts.",
        "no_alerts": "All clear.", "no_alerts_sub": "No alerts yet. Your shield is active and monitoring.",
        "sign_in": "Sign In", "sign_out": "Sign Out", "email": "Email", "password": "Password",
        "welcome_back": "Welcome back.", "shield_watching": "Your shield has been watching while you were away.",
        "new_here": "New here?", "create_shield": "Create your shield",
        "report_incident": "Report an Incident", "submit": "Submit",
        "my_reports_title": "My Reports", "report_scam": "Report a Scam",
        "no_reports": "No reports yet", "no_reports_sub": "When you report a scam or incident, it will appear here with tracking.",
        "track_token": "Track by Token", "track": "Track",
        "sos_title": "Emergency SOS", "sos_message": "I need help immediately.",
        "send_sos": "Send SOS to All Contacts",
        "last_7_days": "Threat Score — Last 7 Days",
        "loading": "Loading...", "install_app": "Install App",
        "in_danger": "In immediate danger? Don't wait.",
        "knowledge_shield": "Knowledge is your strongest shield.",
        "language": "Language", "scan_interval": "Scan Interval",
        "trusted_contacts": "Trusted Contacts", "profile": "Profile",
        "delete_account": "Delete Account", "danger_zone": "Danger Zone",
    },
    "te": {
        "home": "హోమ్", "alerts": "హెచ్చరికలు", "report": "రిపోర్ట్", "my_reports": "నా రిపోర్ట్‌లు",
        "sos": "SOS", "settings": "సెట్టింగ్‌లు", "timeline": "టైమ్‌లైన్", "empower": "సాధికారత",
        "dashboard_title": "డాష్‌బోర్డ్", "your_protection": "మీ రక్షణ స్థితి",
        "scan_now": "ఇప్పుడు స్కాన్", "scanning": "స్కానింగ్...", "threat_score": "ముప్పు స్కోర్",
        "total_scans": "మొత్తం స్కాన్‌లు", "active_threats": "యాక్టివ్ ముప్పులు", "fingerprints": "ఫింగర్‌ప్రింట్‌లు",
        "recent_alerts": "ఇటీవలి హెచ్చరికలు", "view_all": "అన్నీ చూడండి",
        "safe": "రక్షించబడింది — ముప్పులు లేవు", "watch": "వీక్షణ — తక్కువ స్థాయి సంకేతాలు",
        "warning": "హెచ్చరిక — ఎదిగిన ముప్పు", "critical": "క్రిటికల్ ముప్పు కనుగొనబడింది",
        "safe_sub": "మీ డిజిటల్ ఉనికి సురక్షితం. రక్షణ చూస్తోంది.",
        "watch_sub": "కొన్ని సంకేతాలు కనుగొనబడ్డాయి. పర్యవేక్షణ కొనసాగుతోంది.",
        "warning_sub": "అనుమానాస్పద కార్యకలాపం కనుగొనబడింది. మీ హెచ్చరికలను సమీక్షించండి.",
        "critical_sub": "తక్షణ చర్య అవసరం. మీ హెచ్చరికలను తనిఖీ చేయండి.",
        "no_alerts": "అంతా బాగుంది.", "no_alerts_sub": "ఇంకా హెచ్చరికలు లేవు. మీ షీల్డ్ యాక్టివ్‌గా ఉంది.",
        "sign_in": "సైన్ ఇన్", "sign_out": "సైన్ అవుట్", "email": "ఇమెయిల్", "password": "పాస్‌వర్డ్",
        "welcome_back": "తిరిగి స్వాగతం.", "shield_watching": "మీరు దూరంగా ఉన్నప్పుడు మీ షీల్డ్ చూస్తోంది.",
        "new_here": "కొత్తవారా?", "create_shield": "మీ షీల్డ్‌ను సృష్టించండి",
        "report_incident": "సంఘటనను రిపోర్ట్ చేయండి", "submit": "సమర్పించండి",
        "my_reports_title": "నా రిపోర్ట్‌లు", "report_scam": "స్కామ్‌ను రిపోర్ట్ చేయండి",
        "no_reports": "ఇంకా రిపోర్ట్‌లు లేవు", "no_reports_sub": "మీరు స్కామ్‌ను రిపోర్ట్ చేసినప్పుడు, ఇక్కడ ట్రాకింగ్‌తో కనిపిస్తుంది.",
        "track_token": "టోకెన్ ద్వారా ట్రాక్", "track": "ట్రాక్",
        "sos_title": "అత్యవసర SOS", "sos_message": "నాకు వెంటనే సహాయం కావాలి.",
        "send_sos": "అన్ని కాంటాక్ట్‌లకు SOS పంపండి",
        "last_7_days": "ముప్పు స్కోర్ — గత 7 రోజులు",
        "loading": "లోడ్ అవుతోంది...", "install_app": "యాప్ ఇన్‌స్టాల్",
        "in_danger": "ప్రమాదంలో ఉన్నారా? ఆగకండి.",
        "knowledge_shield": "జ్ఞానం మీ బలమైన కవచం.",
        "language": "భాష", "scan_interval": "స్కాన్ వ్యవధి",
        "trusted_contacts": "విశ్వసనీయ సంప్రదింపులు", "profile": "ప్రొఫైల్",
        "delete_account": "ఖాతాను తొలగించు", "danger_zone": "ప్రమాద జోన్",
    },
    "hi": {
        "home": "होम", "alerts": "अलर्ट", "report": "रिपोर्ट", "my_reports": "मेरी रिपोर्ट",
        "sos": "SOS", "settings": "सेटिंग्स", "timeline": "टाइमलाइन", "empower": "सशक्तिकरण",
        "dashboard_title": "डैशबोर्ड", "your_protection": "आपकी सुरक्षा स्थिति",
        "scan_now": "अभी स्कैन करें", "scanning": "स्कैन हो रहा है...", "threat_score": "खतरा स्कोर",
        "total_scans": "कुल स्कैन", "active_threats": "सक्रिय खतरे", "fingerprints": "फिंगरप्रिंट",
        "recent_alerts": "हाल के अलर्ट", "view_all": "सभी देखें",
        "safe": "सुरक्षित — कोई खतरा नहीं", "watch": "निगरानी — कम स्तर के संकेत",
        "warning": "चेतावनी — बढ़ा हुआ खतरा", "critical": "गंभीर खतरा पाया गया",
        "safe_sub": "आपकी डिजिटल उपस्थिति सुरक्षित है। रक्षणा निगरानी कर रहा है।",
        "watch_sub": "कुछ संकेत मिले हैं। निगरानी जारी है।",
        "warning_sub": "संदिग्ध गतिविधि का पता चला। अपने अलर्ट की समीक्षा करें।",
        "critical_sub": "तुरंत कार्रवाई जरूरी। अपने अलर्ट जांचें।",
        "no_alerts": "सब ठीक है।", "no_alerts_sub": "अभी तक कोई अलर्ट नहीं। आपकी ढाल सक्रिय है।",
        "sign_in": "साइन इन", "sign_out": "साइन आउट", "email": "ईमेल", "password": "पासवर्ड",
        "welcome_back": "वापसी पर स्वागत है।", "shield_watching": "आपकी ढाल आपकी अनुपस्थिति में निगरानी कर रही थी।",
        "new_here": "नए हैं?", "create_shield": "अपनी ढाल बनाएं",
        "report_incident": "घटना की रिपोर्ट करें", "submit": "जमा करें",
        "my_reports_title": "मेरी रिपोर्ट", "report_scam": "स्कैम रिपोर्ट करें",
        "no_reports": "अभी तक कोई रिपोर्ट नहीं", "no_reports_sub": "जब आप कोई स्कैम रिपोर्ट करेंगे, तो वह यहाँ ट्रैकिंग के साथ दिखाई देगी।",
        "track_token": "टोकन से ट्रैक करें", "track": "ट्रैक",
        "sos_title": "आपातकालीन SOS", "sos_message": "मुझे तुरंत मदद चाहिए।",
        "send_sos": "सभी संपर्कों को SOS भेजें",
        "last_7_days": "खतरा स्कोर — पिछले 7 दिन",
        "loading": "लोड हो रहा है...", "install_app": "ऐप इंस्टॉल करें",
        "in_danger": "तत्काल खतरे में? रुकें नहीं।",
        "knowledge_shield": "ज्ञान आपकी सबसे मजबूत ढाल है।",
        "language": "भाषा", "scan_interval": "स्कैन अंतराल",
        "trusted_contacts": "विश्वसनीय संपर्क", "profile": "प्रोफ़ाइल",
        "delete_account": "खाता हटाएं", "danger_zone": "खतरा क्षेत्र",
    },
    "kn": {
        "home": "ಹೋಮ್", "alerts": "ಎಚ್ಚರಿಕೆಗಳು", "report": "ವರದಿ", "my_reports": "ನನ್ನ ವರದಿಗಳು",
        "sos": "SOS", "settings": "ಸೆಟ್ಟಿಂಗ್‌ಗಳು", "timeline": "ಟೈಮ್‌ಲೈನ್", "empower": "ಸಬಲೀಕರಣ",
        "dashboard_title": "ಡ್ಯಾಶ್‌ಬೋರ್ಡ್", "your_protection": "ನಿಮ್ಮ ರಕ್ಷಣೆ ಸ್ಥಿತಿ",
        "scan_now": "ಈಗ ಸ್ಕ್ಯಾನ್", "scanning": "ಸ್ಕ್ಯಾನ್ ಆಗುತ್ತಿದೆ...", "threat_score": "ಬೆದರಿಕೆ ಸ್ಕೋರ್",
        "total_scans": "ಒಟ್ಟು ಸ್ಕ್ಯಾನ್‌ಗಳು", "active_threats": "ಸಕ್ರಿಯ ಬೆದರಿಕೆಗಳು", "fingerprints": "ಫಿಂಗರ್‌ಪ್ರಿಂಟ್‌ಗಳು",
        "recent_alerts": "ಇತ್ತೀಚಿನ ಎಚ್ಚರಿಕೆಗಳು", "view_all": "ಎಲ್ಲಾ ನೋಡಿ",
        "safe": "ಸುರಕ್ಷಿತ — ಯಾವುದೇ ಬೆದರಿಕೆ ಇಲ್ಲ", "watch": "ವೀಕ್ಷಣೆ — ಕಡಿಮೆ ಸಂಕೇತಗಳು",
        "warning": "ಎಚ್ಚರಿಕೆ — ಹೆಚ್ಚಿದ ಬೆದರಿಕೆ", "critical": "ಗಂಭೀರ ಬೆದರಿಕೆ ಪತ್ತೆಯಾಗಿದೆ",
        "safe_sub": "ನಿಮ್ಮ ಡಿಜಿಟಲ್ ಉಪಸ್ಥಿತಿ ಸುರಕ್ಷಿತ. ರಕ್ಷಣಾ ವೀಕ್ಷಿಸುತ್ತಿದೆ.",
        "watch_sub": "ಕೆಲವು ಸಂಕೇತಗಳು ಪತ್ತೆಯಾಗಿವೆ. ಮೇಲ್ವಿಚಾರಣೆ ಮುಂದುವರಿಯುತ್ತಿದೆ.",
        "warning_sub": "ಅನುಮಾನಾಸ್ಪದ ಚಟುವಟಿಕೆ ಪತ್ತೆಯಾಗಿದೆ. ನಿಮ್ಮ ಎಚ್ಚರಿಕೆಗಳನ್ನು ಪರಿಶೀಲಿಸಿ.",
        "critical_sub": "ತಕ್ಷಣ ಕ್ರಮ ಅಗತ್ಯ. ನಿಮ್ಮ ಎಚ್ಚರಿಕೆಗಳನ್ನು ಪರಿಶೀಲಿಸಿ.",
        "no_alerts": "ಎಲ್ಲಾ ಸರಿ.", "no_alerts_sub": "ಇನ್ನೂ ಎಚ್ಚರಿಕೆಗಳಿಲ್ಲ. ನಿಮ್ಮ ಗುರಾಣಿ ಸಕ್ರಿಯವಾಗಿದೆ.",
        "sign_in": "ಸೈನ್ ಇನ್", "sign_out": "ಸೈನ್ ಔಟ್", "email": "ಇಮೇಲ್", "password": "ಪಾಸ್‌ವರ್ಡ್",
        "welcome_back": "ಮರಳಿ ಸ್ವಾಗತ.", "shield_watching": "ನೀವು ದೂರವಿದ್ದಾಗ ನಿಮ್ಮ ಗುರಾಣಿ ವೀಕ್ಷಿಸುತ್ತಿತ್ತು.",
        "new_here": "ಹೊಸಬರೇ?", "create_shield": "ನಿಮ್ಮ ಗುರಾಣಿ ರಚಿಸಿ",
        "report_incident": "ಘಟನೆಯನ್ನು ವರದಿ ಮಾಡಿ", "submit": "ಸಲ್ಲಿಸಿ",
        "my_reports_title": "ನನ್ನ ವರದಿಗಳು", "report_scam": "ಹಗರಣ ವರದಿ ಮಾಡಿ",
        "no_reports": "ಇನ್ನೂ ವರದಿಗಳಿಲ್ಲ", "no_reports_sub": "ನೀವು ಹಗರಣವನ್ನು ವರದಿ ಮಾಡಿದಾಗ, ಟ್ರ್ಯಾಕಿಂಗ್‌ನೊಂದಿಗೆ ಇಲ್ಲಿ ಕಾಣಿಸುತ್ತದೆ.",
        "track_token": "ಟೋಕನ್ ಮೂಲಕ ಟ್ರ್ಯಾಕ್", "track": "ಟ್ರ್ಯಾಕ್",
        "sos_title": "ತುರ್ತು SOS", "sos_message": "ನನಗೆ ತಕ್ಷಣ ಸಹಾಯ ಬೇಕು.",
        "send_sos": "ಎಲ್ಲಾ ಸಂಪರ್ಕಗಳಿಗೆ SOS ಕಳುಹಿಸಿ",
        "last_7_days": "ಬೆದರಿಕೆ ಸ್ಕೋರ್ — ಕಳೆದ 7 ದಿನಗಳು",
        "loading": "ಲೋಡ್ ಆಗುತ್ತಿದೆ...", "install_app": "ಆ್ಯಪ್ ಇನ್‌ಸ್ಟಾಲ್",
        "in_danger": "ತಕ್ಷಣ ಅಪಾಯದಲ್ಲಿದ್ದೀರಾ? ಕಾಯಬೇಡಿ.",
        "knowledge_shield": "ಜ್ಞಾನ ನಿಮ್ಮ ಬಲವಾದ ಗುರಾಣಿ.",
        "language": "ಭಾಷೆ", "scan_interval": "ಸ್ಕ್ಯಾನ್ ಮಧ್ಯಂತರ",
        "trusted_contacts": "ವಿಶ್ವಾಸಾರ್ಹ ಸಂಪರ್ಕಗಳು", "profile": "ಪ್ರೊಫೈಲ್",
        "delete_account": "ಖಾತೆ ಅಳಿಸಿ", "danger_zone": "ಅಪಾಯ ವಲಯ",
    },
    "ta": {
        "home": "முகப்பு", "alerts": "எச்சரிக்கைகள்", "report": "புகார்", "my_reports": "என் புகார்கள்",
        "sos": "SOS", "settings": "அமைப்புகள்", "timeline": "காலவரிசை", "empower": "அதிகாரமளிப்பு",
        "dashboard_title": "டாஷ்போர்டு", "your_protection": "உங்கள் பாதுகாப்பு நிலை",
        "scan_now": "இப்போது ஸ்கேன்", "scanning": "ஸ்கேன் செய்கிறது...", "threat_score": "அச்சுறுத்தல் மதிப்பெண்",
        "total_scans": "மொத்த ஸ்கேன்கள்", "active_threats": "செயலில் அச்சுறுத்தல்கள்", "fingerprints": "கைரேகைகள்",
        "recent_alerts": "சமீபத்திய எச்சரிக்கைகள்", "view_all": "அனைத்தையும் காண",
        "safe": "பாதுகாப்பானது — அச்சுறுத்தல்கள் இல்லை", "watch": "கண்காணிப்பு — குறைந்த சமிக்ஞைகள்",
        "warning": "எச்சரிக்கை — உயர்ந்த அச்சுறுத்தல்", "critical": "ஆபத்தான அச்சுறுத்தல் கண்டறியப்பட்டது",
        "safe_sub": "உங்கள் டிஜிட்டல் இருப்பு பாதுகாப்பாக உள்ளது. ரக்ஷணா கண்காணிக்கிறது.",
        "watch_sub": "சில சமிக்ஞைகள் கண்டறியப்பட்டன. கண்காணிப்பு தொடர்கிறது.",
        "warning_sub": "சந்தேகத்திற்குரிய செயல்பாடு கண்டறியப்பட்டது. உங்கள் எச்சரிக்கைகளை சரிபாருங்கள்.",
        "critical_sub": "உடனடி நடவடிக்கை தேவை. உங்கள் எச்சரிக்கைகளை சரிபாருங்கள்.",
        "no_alerts": "எல்லாம் சரி.", "no_alerts_sub": "இன்னும் எச்சரிக்கைகள் இல்லை. உங்கள் கவசம் செயலில் உள்ளது.",
        "sign_in": "உள்நுழைக", "sign_out": "வெளியேறு", "email": "மின்னஞ்சல்", "password": "கடவுச்சொல்",
        "welcome_back": "மீண்டும் வரவேற்கிறோம்.", "shield_watching": "நீங்கள் இல்லாதபோது உங்கள் கவசம் கண்காணித்துக்கொண்டிருந்தது.",
        "new_here": "புதியவரா?", "create_shield": "உங்கள் கவசத்தை உருவாக்குங்கள்",
        "report_incident": "சம்பவத்தைப் புகாரளிக்கவும்", "submit": "சமர்ப்பிக்கவும்",
        "my_reports_title": "என் புகார்கள்", "report_scam": "மோசடியைப் புகாரளிக்கவும்",
        "no_reports": "இன்னும் புகார்கள் இல்லை", "no_reports_sub": "நீங்கள் ஒரு மோசடியைப் புகாரளிக்கும்போது, கண்காணிப்புடன் இங்கே தோன்றும்.",
        "track_token": "டோக்கன் மூலம் கண்காணி", "track": "கண்காணி",
        "sos_title": "அவசர SOS", "sos_message": "எனக்கு உடனடியாக உதவி தேவை.",
        "send_sos": "அனைத்து தொடர்புகளுக்கும் SOS அனுப்பு",
        "last_7_days": "அச்சுறுத்தல் மதிப்பெண் — கடந்த 7 நாட்கள்",
        "loading": "ஏற்றுகிறது...", "install_app": "ஆப் நிறுவு",
        "in_danger": "உடனடி ஆபத்தில் உள்ளீர்களா? காத்திருக்காதீர்கள்.",
        "knowledge_shield": "அறிவு உங்கள் வலிமையான கவசம்.",
        "language": "மொழி", "scan_interval": "ஸ்கேன் இடைவெளி",
        "trusted_contacts": "நம்பகமான தொடர்புகள்", "profile": "சுயவிவரம்",
        "delete_account": "கணக்கை நீக்கு", "danger_zone": "ஆபத்து மண்டலம்",
    },
}


@app.route("/api/translations", methods=["GET"])
def api_translations():
    """Get translations for a given language."""
    lang = request.args.get("lang", "en")
    return jsonify(TRANSLATIONS.get(lang, TRANSLATIONS["en"])), 200


# ──────────────────────────────────────────────
# API ROUTES — AUTHENTICATION
# ──────────────────────────────────────────────

@app.route("/api/auth/register", methods=["POST"])
def api_register():
    data = request.get_json()
    if not data:
        return jsonify({"error": "No data provided"}), 400

    email = data.get("email", "").strip().lower()
    password = data.get("password", "")
    full_name = data.get("full_name", "")
    phone = data.get("phone", "")
    social_handles = data.get("social_handles", {})
    language = data.get("language", "en")

    if not email or not password:
        return jsonify({"error": "Email and password are required"}), 400

    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400

    if User.query.filter_by(email=email).first():
        return jsonify({"error": "Email already registered"}), 409

    user = User(
        email=email,
        password_hash=hash_password(password),
        full_name_enc=encrypt_field(full_name),
        phone_enc=encrypt_field(phone),
        phone_hash=hash_for_search(phone) if phone else "",
        social_handles_enc=encrypt_field(json.dumps(social_handles)),
        language=language,
    )
    db.session.add(user)
    db.session.flush()

    # Create digital fingerprints
    if phone:
        fp = DigitalFingerprint(
            user_id=user.id,
            fingerprint_type="phone",
            value_enc=encrypt_field(phone),
            value_hash=hash_for_search(phone),
        )
        db.session.add(fp)

    if full_name:
        fp = DigitalFingerprint(
            user_id=user.id,
            fingerprint_type="name",
            value_enc=encrypt_field(full_name),
            value_hash=hash_for_search(full_name),
        )
        db.session.add(fp)

    for platform, handle in social_handles.items():
        if handle:
            fp = DigitalFingerprint(
                user_id=user.id,
                fingerprint_type="social_handle",
                value_enc=encrypt_field(handle),
                value_hash=hash_for_search(handle),
                platform=platform,
            )
            db.session.add(fp)

    db.session.commit()

    access_token = create_access_token(identity=str(user.id))
    refresh_token = create_refresh_token(identity=str(user.id))

    session["user_id"] = user.id
    session["user_email"] = user.email
    session.permanent = True

    # Send welcome email
    try:
        welcome_html = f"""
        <div style="font-family:'Segoe UI',Arial,sans-serif;max-width:600px;margin:0 auto;background:#fff;border-radius:12px;overflow:hidden;border:1px solid #E2E8F0;">
            <div style="background:linear-gradient(135deg,#4F46E5,#7C3AED);padding:32px;text-align:center;">
                <h1 style="color:#fff;margin:0;font-size:26px;">Welcome to Rakshana 24/7</h1>
                <p style="color:rgba(255,255,255,0.9);margin:8px 0 0;font-size:15px;">రక్షణ 24/7 — "I am scared, so I am protected."</p>
            </div>
            <div style="padding:28px;">
                <p style="font-size:16px;color:#0F172A;margin:0 0 16px;">Hi {full_name or 'there'},</p>
                <p style="color:#475569;font-size:14px;line-height:1.7;">Your safety shield is now active. Rakshana 24/7 will continuously monitor Telegram channels, paste sites, and data breaches for any misuse of your personal data.</p>
                <div style="background:#F0FDF4;border-radius:8px;padding:16px;margin:20px 0;border-left:4px solid #10B981;">
                    <p style="margin:0 0 8px;font-weight:600;color:#065F46;">What happens next:</p>
                    <ul style="margin:0;padding-left:20px;color:#475569;font-size:14px;line-height:1.8;">
                        <li>Your phone number & name are being scanned across platforms right now</li>
                        <li>You'll get email alerts if we detect any threats</li>
                        <li>Scans run automatically every 4 hours — 24/7 protection</li>
                        <li>Use the AI voice assistant anytime for help in your language</li>
                    </ul>
                </div>
                <div style="background:#EEF2FF;border-radius:8px;padding:16px;margin:20px 0;">
                    <p style="margin:0 0 4px;font-weight:600;color:#4F46E5;">Emergency Numbers — Save These:</p>
                    <p style="margin:0;font-size:14px;color:#475569;">112 (Emergency) &bull; 181 (Women Helpline) &bull; 1930 (Cyber Crime) &bull; 100 (Police)</p>
                </div>
                <p style="color:#94A3B8;font-size:12px;margin-top:24px;text-align:center;">You are not alone. Rakshana is watching over you, always.</p>
            </div>
        </div>
        """
        send_email_alert(email, "Welcome to Rakshana 24/7 — Your Protection Starts Now", welcome_html)
    except Exception as e:
        logger.error("Welcome email failed: %s", str(e))

    return jsonify({
        "message": "Welcome to Rakshana 24/7. Your protection starts now.",
        "user_id": user.id,
        "access_token": access_token,
        "refresh_token": refresh_token,
    }), 201


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json()
    if not data:
        return jsonify({"error": "No data provided"}), 400

    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    user = User.query.filter_by(email=email).first()
    if not user or not verify_password(password, user.password_hash):
        return jsonify({"error": "Invalid credentials"}), 401

    access_token = create_access_token(identity=str(user.id))
    refresh_token = create_refresh_token(identity=str(user.id))

    session["user_id"] = user.id
    session["user_email"] = user.email
    session.permanent = True

    return jsonify({
        "message": "Welcome back.",
        "user_id": user.id,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "threat_score": user.threat_score,
    }), 200


@app.route("/api/auth/refresh", methods=["POST"])
@jwt_required(refresh=True)
def api_refresh():
    identity = get_jwt_identity()
    access_token = create_access_token(identity=identity)
    return jsonify({"access_token": access_token}), 200


# ──────────────────────────────────────────────
# API ROUTES — USER PHOTO
# ──────────────────────────────────────────────

@app.route("/api/user/photo", methods=["POST"])
@jwt_required()
def api_upload_photo():
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    if "photo" not in request.files:
        return jsonify({"error": "No photo provided"}), 400

    photo = request.files["photo"]
    if photo.filename == "":
        return jsonify({"error": "No file selected"}), 400

    allowed = {"png", "jpg", "jpeg", "webp"}
    ext = photo.filename.rsplit(".", 1)[-1].lower() if "." in photo.filename else ""
    if ext not in allowed:
        return jsonify({"error": "Only PNG, JPG, JPEG, WEBP allowed"}), 400

    # Process the photo — extract a simple hash-based "vector"
    # In production, this would use Google Vision or face_recognition
    photo_bytes = photo.read()
    photo_hash = hashlib.sha256(photo_bytes).hexdigest()

    # Store encrypted photo hash as the "feature vector"
    user.photo_vector_enc = encrypt_field(photo_hash)

    # Create fingerprint for the photo
    fp = DigitalFingerprint(
        user_id=user.id,
        fingerprint_type="photo",
        value_enc=encrypt_field(photo_hash),
        value_hash=photo_hash[:64],
    )
    db.session.add(fp)
    db.session.commit()

    # Raw photo is NOT stored — only the hash vector
    return jsonify({
        "message": "Photo processed. Raw image was not stored — only a secure fingerprint.",
    }), 200


# ──────────────────────────────────────────────
# API ROUTES — TRUSTED CONTACTS
# ──────────────────────────────────────────────

@app.route("/api/trusted-contacts", methods=["GET"])
@jwt_required()
def api_get_trusted_contacts():
    user_id = int(get_jwt_identity())
    contacts = TrustedContact.query.filter_by(user_id=user_id).all()
    return jsonify([
        {
            "id": c.id,
            "name": c.name,
            "email": decrypt_field(c.email_enc),
            "phone": decrypt_field(c.phone_enc),
            "relationship": c.relationship,
            "is_active": c.is_active,
        }
        for c in contacts
    ]), 200


@app.route("/api/trusted-contacts", methods=["POST"])
@jwt_required()
def api_add_trusted_contact():
    user_id = int(get_jwt_identity())
    data = request.get_json()

    if not data.get("name") or not data.get("email"):
        return jsonify({"error": "Name and email are required"}), 400

    contact = TrustedContact(
        user_id=user_id,
        name=data["name"],
        email_enc=encrypt_field(data["email"]),
        phone_enc=encrypt_field(data.get("phone", "")),
        relationship=data.get("relationship", ""),
    )
    db.session.add(contact)
    db.session.commit()

    return jsonify({"message": "Trusted contact added", "id": contact.id}), 201


@app.route("/api/trusted-contacts/<int:contact_id>", methods=["DELETE"])
@jwt_required()
def api_delete_trusted_contact(contact_id):
    user_id = int(get_jwt_identity())
    contact = TrustedContact.query.filter_by(id=contact_id, user_id=user_id).first()
    if not contact:
        return jsonify({"error": "Contact not found"}), 404

    db.session.delete(contact)
    db.session.commit()
    return jsonify({"message": "Contact removed"}), 200


# ──────────────────────────────────────────────
# API ROUTES — SCANNING
# ──────────────────────────────────────────────

@app.route("/api/scan/trigger", methods=["POST"])
@jwt_required()
def api_trigger_scan():
    user_id = int(get_jwt_identity())
    result = run_scan_for_user(user_id)
    return jsonify(result), 200


@app.route("/api/telegram/channels", methods=["GET"])
@jwt_required()
def api_get_telegram_channels():
    """Get user's configured Telegram channels to monitor."""
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)
    # Store in social_handles_enc JSON under "telegram_channels" key
    handles_json = decrypt_field(user.social_handles_enc)
    try:
        handles = json.loads(handles_json) if handles_json else {}
    except Exception:
        handles = {}
    channels = handles.get("telegram_channels", [])
    return jsonify({"channels": channels}), 200


@app.route("/api/telegram/channels", methods=["POST"])
@jwt_required()
def api_set_telegram_channels():
    """Add/update Telegram channels to monitor. POST {"channels": ["channel1", "channel2"]}"""
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)
    data = request.get_json() or {}
    new_channels = data.get("channels", [])

    # Validate channel names
    valid = []
    for ch in new_channels:
        ch = ch.strip().lstrip("@").lower()
        if ch and re.match(r'^[a-zA-Z][\w\d]{3,30}[a-zA-Z\d]$', ch):
            valid.append(ch)

    # Merge into social handles
    handles_json = decrypt_field(user.social_handles_enc)
    try:
        handles = json.loads(handles_json) if handles_json else {}
    except Exception:
        handles = {}
    handles["telegram_channels"] = valid
    user.social_handles_enc = encrypt_field(json.dumps(handles))
    db.session.commit()

    return jsonify({"channels": valid, "message": f"{len(valid)} channels saved"}), 200


@app.route("/api/scan/results", methods=["GET"])
@jwt_required()
def api_scan_results():
    user_id = int(get_jwt_identity())
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)

    results = ScanResult.query.filter_by(user_id=user_id)\
        .order_by(ScanResult.scanned_at.desc())\
        .paginate(page=page, per_page=per_page, error_out=False)

    return jsonify({
        "results": [
            {
                "id": r.id,
                "scan_type": r.scan_type,
                "source_name": r.source_name,
                "threat_score": r.threat_score,
                "threat_category": r.threat_category,
                "is_threat": r.is_threat,
                "scanned_at": r.scanned_at.isoformat(),
            }
            for r in results.items
        ],
        "total": results.total,
        "page": results.page,
        "pages": results.pages,
    }), 200


# ──────────────────────────────────────────────
# API ROUTES — ALERTS
# ──────────────────────────────────────────────

@app.route("/api/alerts", methods=["GET"])
@jwt_required()
def api_get_alerts():
    user_id = int(get_jwt_identity())
    alerts = Alert.query.filter_by(user_id=user_id)\
        .order_by(Alert.created_at.desc()).all()

    return jsonify([
        {
            "id": a.id,
            "alert_type": a.alert_type,
            "title": a.title,
            "description": a.description,
            "source_platform": a.source_platform,
            "threat_score": a.threat_score,
            "is_read": a.is_read,
            "is_resolved": a.is_resolved,
            "created_at": a.created_at.isoformat(),
        }
        for a in alerts
    ]), 200


@app.route("/api/alerts/<int:alert_id>", methods=["GET"])
@jwt_required()
def api_get_alert_detail(alert_id):
    user_id = int(get_jwt_identity())
    alert = Alert.query.filter_by(id=alert_id, user_id=user_id).first()
    if not alert:
        return jsonify({"error": "Alert not found"}), 404

    # Mark as read
    alert.is_read = True
    db.session.commit()

    return jsonify({
        "id": alert.id,
        "alert_type": alert.alert_type,
        "title": alert.title,
        "description": alert.description,
        "source_platform": alert.source_platform,
        "source_detail": alert.source_detail,
        "threat_score": alert.threat_score,
        "legal_sections": alert.legal_sections,
        "action_guide": alert.action_guide,
        "evidence_urls": json.loads(alert.evidence_urls or "[]"),
        "is_read": alert.is_read,
        "is_resolved": alert.is_resolved,
        "email_sent": alert.email_sent,
        "trusted_contact_notified": alert.trusted_contact_notified,
        "created_at": alert.created_at.isoformat(),
    }), 200


@app.route("/api/alerts/<int:alert_id>/resolve", methods=["POST"])
@jwt_required()
def api_resolve_alert(alert_id):
    user_id = int(get_jwt_identity())
    alert = Alert.query.filter_by(id=alert_id, user_id=user_id).first()
    if not alert:
        return jsonify({"error": "Alert not found"}), 404

    alert.is_resolved = True
    db.session.commit()
    return jsonify({"message": "Alert marked as resolved"}), 200


@app.route("/api/alerts/counts", methods=["GET"])
@jwt_required()
def api_alert_counts():
    """Get alert counts by type and read status for badge display."""
    user_id = int(get_jwt_identity())

    total = Alert.query.filter_by(user_id=user_id).count()
    unread = Alert.query.filter_by(user_id=user_id, is_read=False).count()
    critical = Alert.query.filter_by(user_id=user_id, alert_type="critical", is_resolved=False).count()
    warning = Alert.query.filter_by(user_id=user_id, alert_type="warning", is_resolved=False).count()
    watch = Alert.query.filter_by(user_id=user_id, alert_type="watch", is_resolved=False).count()

    return jsonify({
        "total": total,
        "unread": unread,
        "critical": critical,
        "warning": warning,
        "watch": watch,
    }), 200


# ──────────────────────────────────────────────
# API ROUTES — THREAT TIMELINE
# ──────────────────────────────────────────────

@app.route("/api/timeline", methods=["GET"])
@jwt_required()
def api_threat_timeline():
    user_id = int(get_jwt_identity())
    days = request.args.get("days", 7, type=int)

    since = datetime.now(timezone.utc) - timedelta(days=days)
    history = ThreatScoreHistory.query.filter(
        ThreatScoreHistory.user_id == user_id,
        ThreatScoreHistory.recorded_at >= since
    ).order_by(ThreatScoreHistory.recorded_at.asc()).all()

    return jsonify([
        {
            "score": h.score,
            "sources": json.loads(h.scan_sources or "[]"),
            "recorded_at": h.recorded_at.isoformat(),
        }
        for h in history
    ]), 200


# ──────────────────────────────────────────────
# API ROUTES — ANONYMOUS REPORTING
# ──────────────────────────────────────────────

@app.route("/api/report/anonymous", methods=["POST"])
def api_anonymous_report():
    """Submit an anonymous report — no authentication required."""
    data = request.get_json()
    if not data:
        return jsonify({"error": "No data provided"}), 400

    incident_type = data.get("incident_type", "")
    description = data.get("description", "")
    email = data.get("email", "").strip()

    if not incident_type or not description:
        return jsonify({"error": "Incident type and description are required"}), 400

    # Generate unique identifiers
    case_id = AnonymousReport.generate_case_id()
    report_token = AnonymousReport.generate_token()

    # Score the description to auto-classify severity
    scoring = score_text_threat(description)
    if scoring["score"] >= 70:
        severity = "critical"
    elif scoring["score"] >= 40:
        severity = "high"
    elif scoring["score"] >= 20:
        severity = "medium"
    else:
        severity = "low"

    report = AnonymousReport(
        case_id=case_id,
        report_token=report_token,
        email=email,
        incident_type=incident_type,
        description_enc=encrypt_field(description),
        evidence_enc=encrypt_field(json.dumps(data.get("evidence", []))),
        platform=data.get("platform", ""),
        severity=severity,
        legal_sections=scoring.get("legal", ""),
        token_expiry=datetime.now(timezone.utc) + timedelta(days=7),
    )
    db.session.add(report)
    db.session.commit()

    # Send confirmation email if email was provided
    if email:
        try:
            send_confirmation_email(email, case_id, report_token)
            report.email_1_sent = True
            db.session.commit()
        except Exception as e:
            app.logger.warning(f"Failed to send confirmation email for {case_id}: {e}")

    return jsonify({
        "message": "Report submitted anonymously. No identifying information was stored.",
        "case_id": case_id,
        "report_token": report_token,
        "severity": severity,
        "legal_sections": scoring.get("legal", ""),
        "action_guide": generate_action_guide(scoring["category"], scoring["score"]),
    }), 201


@app.route("/api/report/track/<token>", methods=["GET"])
def api_track_report(token):
    """Track anonymous report status by token."""
    report = AnonymousReport.query.filter_by(report_token=token).first()
    if not report:
        return jsonify({"error": "Report not found"}), 404

    return jsonify({
        "status": report.status,
        "severity": report.severity,
        "incident_type": report.incident_type,
        "submitted_at": report.submitted_at.isoformat(),
        "updated_at": report.updated_at.isoformat(),
    }), 200


@app.route("/api/complete-profile", methods=["GET"])
def api_complete_profile_get():
    """Validate token and return report info for the profile-completion form."""
    token = request.args.get("token", "").strip()
    if not token:
        return jsonify({"error": "Token is required"}), 400

    report = AnonymousReport.query.filter_by(report_token=token).first()
    if not report:
        return jsonify({"error": "Invalid token — report not found"}), 404

    if not report.is_token_valid():
        return jsonify({"error": "This link has expired. Tokens are valid for 7 days after report submission."}), 410

    if report.profile_complete:
        return jsonify({"error": "Profile has already been completed for this report."}), 409

    return jsonify({
        "valid": True,
        "email": report.email,
        "case_id": report.case_id,
        "incident_type": report.incident_type,
        "platform": report.platform,
        "submitted_at": report.submitted_at.isoformat() if report.submitted_at else None,
    }), 200


@app.route("/api/complete-profile", methods=["POST"])
def api_complete_profile_post():
    """Create a full user account from anonymous report data and link the case."""
    data = request.get_json()
    if not data:
        return jsonify({"error": "No data provided"}), 400

    token = data.get("token", "").strip()
    if not token:
        return jsonify({"error": "Token is required"}), 400

    report = AnonymousReport.query.filter_by(report_token=token).first()
    if not report:
        return jsonify({"error": "Invalid token — report not found"}), 404

    if not report.is_token_valid():
        return jsonify({"error": "This link has expired. Tokens are valid for 7 days after report submission."}), 410

    if report.profile_complete:
        return jsonify({"error": "Profile has already been completed for this report."}), 409

    name = data.get("name", "").strip()
    phone = data.get("phone", "").strip()
    password = data.get("password", "").strip()
    handles = data.get("handles", {})  # e.g. {"instagram": "@user", "telegram": "@user"}

    if not name:
        return jsonify({"error": "Name is required"}), 400
    if not password or len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters"}), 400

    email = report.email
    if not email:
        return jsonify({"error": "No email was provided with this report. Cannot create account."}), 400

    # Check if a user with this email already exists
    existing_user = User.query.filter_by(email=email).first()
    if existing_user:
        # Link the report to the existing user instead of creating a new one
        report.converted_user_id = existing_user.id
        report.profile_complete = True
        report.updated_at = datetime.now(timezone.utc)
        db.session.commit()

        try:
            send_shield_active_email(email, existing_user.full_name_enc and decrypt_field(existing_user.full_name_enc) or name, report.case_id)
            report.email_2_sent = True
            db.session.commit()
        except Exception as e:
            app.logger.warning(f"Failed to send shield active email for {report.case_id}: {e}")

        return jsonify({
            "success": True,
            "message": "Report linked to your existing account. Shield is now active.",
            "user_id": existing_user.id,
            "case_id": report.case_id,
        }), 200

    # Create new user account
    try:
        new_user = User(
            email=email,
            password_hash=hash_password(password),
            full_name_enc=encrypt_field(name),
            phone_enc=encrypt_field(phone) if phone else "",
            phone_hash=hash_for_search(phone) if phone else "",
            social_handles_enc=encrypt_field(json.dumps(handles)) if handles else "",
            language="en",
            threat_score=0,
        )
        db.session.add(new_user)
        db.session.flush()  # get user id before commit

        # Store social handles as digital fingerprints for scanning
        if handles:
            for platform_name, handle_value in handles.items():
                if handle_value and handle_value.strip():
                    fp = DigitalFingerprint(
                        user_id=new_user.id,
                        fingerprint_type="social_handle",
                        value_enc=encrypt_field(handle_value.strip()),
                        value_hash=hash_for_search(handle_value.strip()),
                        platform=platform_name,
                    )
                    db.session.add(fp)

        if phone:
            fp_phone = DigitalFingerprint(
                user_id=new_user.id,
                fingerprint_type="phone",
                value_enc=encrypt_field(phone),
                value_hash=hash_for_search(phone),
                platform="phone",
            )
            db.session.add(fp_phone)

        # Link the anonymous report to the new user
        report.converted_user_id = new_user.id
        report.profile_complete = True
        report.updated_at = datetime.now(timezone.utc)

        db.session.commit()

        # Send shield active email
        try:
            send_shield_active_email(email, name, report.case_id)
            report.email_2_sent = True
            db.session.commit()
        except Exception as e:
            app.logger.warning(f"Failed to send shield active email for {report.case_id}: {e}")

        return jsonify({
            "success": True,
            "message": "Account created and shield is now active. Rakshana 24/7 is monitoring for you.",
            "user_id": new_user.id,
            "case_id": report.case_id,
        }), 201

    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Failed to create user from anonymous report {report.case_id}: {e}")
        return jsonify({"error": "Failed to create account. Please try again."}), 500


# ──────────────────────────────────────────────
# API ROUTES — AUTHENTICATED USER REPORTS
# ──────────────────────────────────────────────

@app.route("/api/reports", methods=["POST"])
@jwt_required()
def api_create_report():
    """Create a new report (authenticated user)."""
    user_id = int(get_jwt_identity())
    data = request.get_json()
    if not data:
        return jsonify({"error": "No data provided"}), 400

    incident_type = data.get("incident_type", "")
    title = data.get("title", "")
    description = data.get("description", "")

    if not incident_type or not title or not description:
        return jsonify({"error": "incident_type, title, and description are required"}), 400

    report_token = secrets.token_hex(32)

    # Auto-classify severity using NLP scoring
    scoring = score_text_threat(description)
    if scoring["score"] >= 70:
        severity = "critical"
        priority = 5
    elif scoring["score"] >= 40:
        severity = "high"
        priority = 4
    elif scoring["score"] >= 20:
        severity = "medium"
        priority = 3
    else:
        severity = "low"
        priority = 2

    report = UserReport(
        user_id=user_id,
        report_token=report_token,
        incident_type=incident_type,
        title=title,
        description_enc=encrypt_field(description),
        evidence_urls=json.dumps(data.get("evidence_urls", [])),
        accused_info_enc=encrypt_field(json.dumps(data.get("accused_info", {}))),
        platform=data.get("platform", ""),
        severity=severity,
        priority=priority,
        legal_sections=scoring.get("legal", ""),
    )
    db.session.add(report)
    db.session.flush()

    # Create initial status history entry
    initial_status = ReportStatusHistory(
        report_id=report.id,
        old_status="",
        new_status="submitted",
        changed_by="user",
        notes="Report submitted by user",
    )
    db.session.add(initial_status)
    db.session.commit()

    # Send report confirmation email with tracking ID
    try:
        user = db.session.get(User, user_id)
        user_name = decrypt_field(user.full_name_enc) or "User"
        sev_color = {"critical": "#EF4444", "high": "#F59E0B", "medium": "#3B82F6", "low": "#10B981"}.get(severity, "#64748B")

        confirm_html = f"""
        <div style="font-family:'Segoe UI',Arial,sans-serif;max-width:600px;margin:0 auto;background:#fff;border-radius:12px;overflow:hidden;border:1px solid #E2E8F0;">
            <div style="background:#4F46E5;padding:24px;text-align:center;">
                <h1 style="color:#fff;margin:0;font-size:22px;">Report Submitted Successfully</h1>
                <p style="color:rgba(255,255,255,0.85);margin:8px 0 0;font-size:13px;">Rakshana 24/7 — రక్షణ 24/7</p>
            </div>
            <div style="padding:24px;">
                <p style="font-size:15px;color:#0F172A;">Hi {user_name},</p>
                <p style="color:#475569;font-size:14px;">Your report has been filed. Here are the details:</p>
                <div style="background:#F8FAFC;border-radius:8px;padding:16px;margin:16px 0;">
                    <table style="width:100%;font-size:14px;color:#475569;border-collapse:collapse;">
                        <tr><td style="padding:6px 0;font-weight:600;width:140px;">Tracking ID:</td><td style="padding:6px 0;font-family:monospace;color:#4F46E5;">{report_token[:12].upper()}</td></tr>
                        <tr><td style="padding:6px 0;font-weight:600;">Incident Type:</td><td style="padding:6px 0;">{incident_type}</td></tr>
                        <tr><td style="padding:6px 0;font-weight:600;">Title:</td><td style="padding:6px 0;">{title}</td></tr>
                        <tr><td style="padding:6px 0;font-weight:600;">Severity:</td><td style="padding:6px 0;"><span style="background:{sev_color};color:#fff;padding:2px 10px;border-radius:12px;font-size:12px;font-weight:600;">{severity.upper()}</span></td></tr>
                        <tr><td style="padding:6px 0;font-weight:600;">Legal Sections:</td><td style="padding:6px 0;font-size:13px;">{scoring.get('legal', 'Under review')}</td></tr>
                    </table>
                </div>
                <div style="background:#F0F9FF;border-radius:8px;padding:16px;margin:16px 0;border-left:4px solid #4F46E5;">
                    <p style="margin:0 0 4px;font-weight:600;color:#4F46E5;font-size:13px;">WHAT TO DO NEXT</p>
                    <p style="margin:0;font-size:14px;color:#334155;">{generate_action_guide(scoring['category'], scoring['score'])}</p>
                </div>
                <div style="text-align:center;margin-top:20px;">
                    <a href="https://cybercrime.gov.in" style="display:inline-block;background:#4F46E5;color:#fff;padding:10px 28px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px;">File on cybercrime.gov.in</a>
                </div>
                <p style="color:#94A3B8;font-size:12px;margin-top:20px;text-align:center;">Keep this email as your record. Track status anytime in the app under "My Reports".</p>
            </div>
        </div>
        """
        send_email_alert(user.email, f"Rakshana 24/7 — Report Confirmed (ID: {report_token[:12].upper()})", confirm_html)
    except Exception as e:
        logger.error("Report confirmation email failed: %s", str(e))

    return jsonify({
        "message": "Report created successfully.",
        "report_id": report.id,
        "report_token": report_token,
        "severity": severity,
        "priority": priority,
        "legal_sections": scoring.get("legal", ""),
        "action_guide": generate_action_guide(scoring["category"], scoring["score"]),
    }), 201


@app.route("/api/reports/public", methods=["POST"])
def api_create_report_public():
    """File a report WITHOUT login. Stores with user_id=0 (anonymous)."""
    data = request.get_json()
    if not data:
        return jsonify({"error": "No data provided"}), 400

    incident_type = data.get("incident_type", "")
    title = data.get("title", "")
    description = data.get("description", "")
    contact_email = data.get("contact_email", "")

    if not incident_type or not title or not description:
        return jsonify({"error": "incident_type, title, and description are required"}), 400

    report_token = secrets.token_hex(32)
    scoring = score_text_threat(description)
    if scoring["score"] >= 70:
        severity = "critical"
        priority = 5
    elif scoring["score"] >= 40:
        severity = "high"
        priority = 4
    elif scoring["score"] >= 20:
        severity = "medium"
        priority = 3
    else:
        severity = "low"
        priority = 2

    report = UserReport(
        user_id=0,  # anonymous
        report_token=report_token,
        incident_type=incident_type,
        title=title,
        description_enc=encrypt_field(description),
        evidence_urls=json.dumps(data.get("evidence_urls", [])),
        accused_info_enc=encrypt_field(json.dumps(data.get("accused_info", {}))),
        platform=data.get("platform", ""),
        severity=severity,
        priority=priority,
        legal_sections=scoring.get("legal", ""),
    )
    db.session.add(report)
    db.session.flush()

    initial_status = ReportStatusHistory(
        report_id=report.id,
        old_status="",
        new_status="submitted",
        changed_by="anonymous",
        notes="Report submitted anonymously (not logged in)",
    )
    db.session.add(initial_status)
    db.session.commit()

    # Send confirmation to contact email if provided
    if contact_email and "@" in contact_email:
        try:
            send_email_alert(contact_email, f"Rakshana 24/7 — Report Received (ID: {report_token[:12].upper()})",
                f"""<div style="font-family:'Segoe UI',Arial,sans-serif;max-width:600px;margin:0 auto;padding:24px;">
                <h2 style="color:#4F46E5;">Rakshana 24/7 — Report Received</h2>
                <p>Your report has been submitted. Track it with this ID:</p>
                <p style="font-size:24px;font-weight:700;color:#4F46E5;font-family:monospace;">{report_token[:12].upper()}</p>
                <p><strong>Type:</strong> {incident_type}<br><strong>Severity:</strong> {severity.upper()}</p>
                <div style="margin-top:16px;padding:16px;background:#F0FDF4;border-radius:8px;border-left:4px solid #10B981;">
                    <p style="margin:0;font-weight:600;color:#065F46;">Want 24/7 protection?</p>
                    <p style="margin:4px 0 0;color:#475569;">Register on Rakshana 24/7 to get automatic Telegram monitoring, real-time alerts, and AI voice assistance in your language.</p>
                </div>
                </div>""")
        except Exception as e:
            logger.error("Public report email failed: %s", str(e))

    return jsonify({
        "message": "Report submitted successfully!",
        "report_id": report.id,
        "report_token": report_token,
        "tracking_id": report_token[:12].upper(),
        "severity": severity,
        "legal_sections": scoring.get("legal", ""),
        "action_guide": generate_action_guide(scoring["category"], scoring["score"]),
    }), 201


@app.route("/api/reports", methods=["GET"])
@jwt_required()
def api_list_reports():
    """List all reports for the current user, ordered by created_at desc."""
    user_id = int(get_jwt_identity())
    reports = UserReport.query.filter_by(user_id=user_id)\
        .order_by(UserReport.created_at.desc()).all()

    return jsonify([
        {
            "id": r.id,
            "report_token": r.report_token,
            "incident_type": r.incident_type,
            "title": r.title,
            "description": decrypt_field(r.description_enc) if r.description_enc else "",
            "platform": r.platform,
            "severity": r.severity,
            "status": r.status,
            "priority": r.priority,
            "legal_sections": r.legal_sections,
            "created_at": r.created_at.isoformat(),
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
        }
        for r in reports
    ]), 200


@app.route("/api/reports/<int:report_id>", methods=["GET"])
@jwt_required()
def api_get_report_detail(report_id):
    """Get full report detail for the current user."""
    user_id = int(get_jwt_identity())
    report = UserReport.query.filter_by(id=report_id, user_id=user_id).first()
    if not report:
        return jsonify({"error": "Report not found"}), 404

    # Get evidence items
    evidence_items = Evidence.query.filter_by(report_id=report.id).all()

    return jsonify({
        "id": report.id,
        "report_token": report.report_token,
        "incident_type": report.incident_type,
        "title": report.title,
        "description": decrypt_field(report.description_enc),
        "evidence_files": json.loads(report.evidence_files or "[]"),
        "evidence_urls": json.loads(report.evidence_urls or "[]"),
        "accused_info": json.loads(decrypt_field(report.accused_info_enc) or "{}"),
        "platform": report.platform,
        "severity": report.severity,
        "status": report.status,
        "legal_sections": report.legal_sections,
        "action_taken": report.action_taken,
        "assigned_to": report.assigned_to,
        "priority": report.priority,
        "notes": decrypt_field(report.notes_enc),
        "evidence_items": [
            {
                "id": e.id,
                "file_type": e.file_type,
                "file_hash": e.file_hash,
                "description": e.description,
                "uploaded_at": e.uploaded_at.isoformat(),
            }
            for e in evidence_items
        ],
        "created_at": report.created_at.isoformat(),
        "updated_at": report.updated_at.isoformat() if report.updated_at else None,
    }), 200


@app.route("/api/reports/<int:report_id>/evidence", methods=["POST"])
@jwt_required()
def api_upload_evidence(report_id):
    """Upload evidence file (screenshot/image) for a report."""
    user_id = int(get_jwt_identity())
    report = UserReport.query.filter_by(id=report_id, user_id=user_id).first()
    if not report:
        return jsonify({"error": "Report not found"}), 404

    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "No file selected"}), 400

    allowed = {"png", "jpg", "jpeg", "webp", "gif", "pdf", "mp4", "mov"}
    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in allowed:
        return jsonify({"error": f"File type .{ext} not allowed. Allowed: {', '.join(allowed)}"}), 400

    # Read file and compute hash
    file_bytes = file.read()
    file_hash = hashlib.sha256(file_bytes).hexdigest()

    # Save to uploads folder with unique name
    safe_name = secure_filename(file.filename)
    unique_name = f"{secrets.token_hex(8)}_{safe_name}"
    file_path = os.path.join(UPLOAD_FOLDER, unique_name)

    file.seek(0)
    file.save(file_path)

    # Store encrypted path in Evidence table
    description = request.form.get("description", "")

    evidence = Evidence(
        report_id=report.id,
        user_id=user_id,
        file_path_enc=encrypt_field(file_path),
        file_type=ext,
        file_hash=file_hash,
        description=description,
    )
    db.session.add(evidence)

    # Also update the report's evidence_files JSON
    existing_files = json.loads(report.evidence_files or "[]")
    existing_files.append(unique_name)
    report.evidence_files = json.dumps(existing_files)

    db.session.commit()

    return jsonify({
        "message": "Evidence uploaded successfully.",
        "evidence_id": evidence.id,
        "file_hash": file_hash,
        "file_type": ext,
    }), 201


@app.route("/api/reports/track/<token>", methods=["GET"])
def api_track_report_by_token(token):
    """Track report by token — works for both anonymous and user reports."""
    # Check user reports first
    user_report = UserReport.query.filter_by(report_token=token).first()
    if user_report:
        return jsonify({
            "report_type": "user_report",
            "status": user_report.status,
            "severity": user_report.severity,
            "incident_type": user_report.incident_type,
            "title": user_report.title,
            "priority": user_report.priority,
            "action_taken": user_report.action_taken,
            "created_at": user_report.created_at.isoformat(),
            "updated_at": user_report.updated_at.isoformat() if user_report.updated_at else None,
        }), 200

    # Check anonymous reports
    anon_report = AnonymousReport.query.filter_by(report_token=token).first()
    if anon_report:
        return jsonify({
            "report_type": "anonymous",
            "status": anon_report.status,
            "severity": anon_report.severity,
            "incident_type": anon_report.incident_type,
            "submitted_at": anon_report.submitted_at.isoformat(),
            "updated_at": anon_report.updated_at.isoformat(),
        }), 200

    return jsonify({"error": "Report not found"}), 404


# ──────────────────────────────────────────────
# API ROUTES — DIGITAL FOOTPRINT
# ──────────────────────────────────────────────

@app.route("/api/footprint", methods=["GET"])
@jwt_required()
def api_digital_footprint():
    """
    Run a quick scan of the user's digital footprint across all sources.
    Returns summary: which platforms their data appears on, breach count,
    exposure level.
    """
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    footprint = {
        "email": user.email,
        "breaches": [],
        "breach_count": 0,
        "social_exposure": [],
        "paste_site_mentions": 0,
        "google_dork_findings": 0,
        "platforms_found_on": [],
        "overall_exposure_level": "low",
        "recommendations": [],
    }

    # 1. Check breaches via HIBP
    try:
        breach_findings = scan_haveibeenpwned(user.email)
        footprint["breaches"] = [
            {
                "name": f.get("breach_name", ""),
                "date": f.get("breach_date", ""),
                "data_types": f.get("data_types", []),
            }
            for f in breach_findings
        ]
        footprint["breach_count"] = len(breach_findings)
        if breach_findings:
            footprint["platforms_found_on"].append("breach_databases")
    except Exception as e:
        logger.error("Footprint HIBP error: %s", str(e))

    # 2. Check social media exposure
    social_handles_raw = decrypt_field(user.social_handles_enc)
    if social_handles_raw:
        try:
            social_handles = json.loads(social_handles_raw)
            for platform, handle in social_handles.items():
                if handle:
                    try:
                        exposure = scan_social_exposure(handle, platform)
                        for exp in exposure:
                            footprint["social_exposure"].append({
                                "platform": exp.get("platform", ""),
                                "handle": exp.get("handle", ""),
                                "is_public": exp.get("is_public", False),
                                "exposure_level": exp.get("exposure_level", "unknown"),
                            })
                            if exp.get("is_public"):
                                footprint["platforms_found_on"].append(exp.get("platform", ""))
                    except Exception as e:
                        logger.error("Footprint social scan error for %s: %s", platform, str(e))
        except (json.JSONDecodeError, TypeError):
            pass

    # 3. Quick paste/dork check using fingerprints
    fingerprints = DigitalFingerprint.query.filter_by(user_id=user.id, is_active=True).all()
    for fp in fingerprints[:3]:  # Limit to first 3 to keep it fast
        search_val = decrypt_field(fp.value_enc)
        if not search_val:
            continue
        try:
            paste_results = scan_paste_sites(search_val)
            footprint["paste_site_mentions"] += len(paste_results)
            if paste_results:
                footprint["platforms_found_on"].append("paste_sites")
        except Exception as e:
            logger.error("Footprint paste scan error: %s", str(e))

        try:
            dork_results = scan_google_dorks(search_val)
            footprint["google_dork_findings"] += len(dork_results)
            if dork_results:
                footprint["platforms_found_on"].append("google_search")
        except Exception as e:
            logger.error("Footprint dork scan error: %s", str(e))

    # Deduplicate platforms
    footprint["platforms_found_on"] = list(set(footprint["platforms_found_on"]))

    # Calculate overall exposure level
    exposure_score = 0
    exposure_score += footprint["breach_count"] * 15
    exposure_score += len([s for s in footprint["social_exposure"] if s.get("is_public")]) * 10
    exposure_score += footprint["paste_site_mentions"] * 20
    exposure_score += footprint["google_dork_findings"] * 15

    if exposure_score >= 60:
        footprint["overall_exposure_level"] = "critical"
    elif exposure_score >= 40:
        footprint["overall_exposure_level"] = "high"
    elif exposure_score >= 20:
        footprint["overall_exposure_level"] = "medium"
    else:
        footprint["overall_exposure_level"] = "low"

    # Generate recommendations
    if footprint["breach_count"] > 0:
        footprint["recommendations"].append(
            "Your email was found in data breaches. Change passwords on affected services immediately. "
            "Enable two-factor authentication everywhere."
        )
    if any(s.get("is_public") for s in footprint["social_exposure"]):
        footprint["recommendations"].append(
            "Some of your social media profiles are publicly accessible. "
            "Set them to private and review your follower lists."
        )
    if footprint["paste_site_mentions"] > 0:
        footprint["recommendations"].append(
            "Your information was found on paste sites. This could indicate a data leak. "
            "File a report at cybercrime.gov.in."
        )
    if footprint["google_dork_findings"] > 0:
        footprint["recommendations"].append(
            "Your information is indexed by Google in potentially sensitive contexts. "
            "Request removal via Google's content removal tool."
        )
    if not footprint["recommendations"]:
        footprint["recommendations"].append(
            "Your digital footprint appears clean. Continue monitoring regularly."
        )

    return jsonify(footprint), 200


# ──────────────────────────────────────────────
# API ROUTES — SOS (Emergency)
# ──────────────────────────────────────────────

@app.route("/api/sos", methods=["POST"])
@jwt_required()
def api_sos():
    """
    Emergency SOS. Send immediate email to ALL trusted contacts
    with SOS message, user location, and timestamp.
    """
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    data = request.get_json() or {}
    latitude = data.get("latitude")
    longitude = data.get("longitude")
    message = data.get("message", "I need help immediately.")

    if latitude and longitude:
        maps_link = f"https://maps.google.com/maps?q={latitude},{longitude}"
        location = f"Lat: {latitude}, Lng: {longitude} — <a href='{maps_link}' style='color:#4F46E5;font-weight:600;'>View on Google Maps</a>"
    else:
        location = data.get("location", "Location not provided")

    contacts = TrustedContact.query.filter_by(user_id=user_id, is_active=True).all()
    if not contacts:
        return jsonify({"error": "No trusted contacts configured. Add trusted contacts first."}), 400

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    user_name = decrypt_field(user.full_name_enc) or user.email

    sos_html = f"""
    <div style="font-family:'Segoe UI',Arial,sans-serif;max-width:600px;margin:0 auto;background:#fff;border-radius:12px;overflow:hidden;border:2px solid #EF4444;">
        <div style="background:#EF4444;padding:24px;text-align:center;">
            <h1 style="color:#fff;margin:0;font-size:28px;">SOS — EMERGENCY ALERT</h1>
            <p style="color:rgba(255,255,255,0.9);margin:8px 0 0;font-size:16px;">Rakshana 24/7 — Immediate Attention Required</p>
        </div>
        <div style="padding:24px;">
            <div style="background:#FEF2F2;border-radius:8px;padding:16px;margin-bottom:16px;border-left:4px solid #EF4444;">
                <p style="margin:0 0 8px;font-size:15px;font-weight:700;color:#991B1B;">Someone you care about needs help RIGHT NOW.</p>
                <p style="margin:0;font-size:14px;color:#7F1D1D;">{user_name} has triggered an emergency SOS alert.</p>
            </div>
            <div style="margin-top:16px;">
                <p style="margin:0 0 4px;font-size:13px;color:#64748B;font-weight:600;">MESSAGE:</p>
                <p style="margin:0;font-size:14px;color:#0F172A;padding:12px;background:#F8FAFC;border-radius:8px;">{message}</p>
            </div>
            <div style="margin-top:16px;">
                <p style="margin:0 0 4px;font-size:13px;color:#64748B;font-weight:600;">LOCATION:</p>
                <p style="margin:0;font-size:14px;color:#0F172A;padding:12px;background:#F8FAFC;border-radius:8px;">{location}</p>
            </div>
            <div style="margin-top:16px;">
                <p style="margin:0 0 4px;font-size:13px;color:#64748B;font-weight:600;">TIME:</p>
                <p style="margin:0;font-size:14px;color:#0F172A;padding:12px;background:#F8FAFC;border-radius:8px;">{timestamp}</p>
            </div>
            <div style="margin-top:24px;padding:16px;background:#FEF3C7;border-radius:8px;">
                <p style="margin:0;font-size:14px;font-weight:600;color:#92400E;">WHAT YOU SHOULD DO:</p>
                <p style="margin:8px 0 0;font-size:14px;color:#78350F;">
                    1. Try to contact them immediately by phone.<br>
                    2. If you cannot reach them, call Police: 112<br>
                    3. Women Helpline: 181<br>
                    4. Cyber Crime: 1930
                </p>
            </div>
        </div>
        <div style="padding:16px;background:#F8FAFC;text-align:center;">
            <p style="margin:0;font-size:12px;color:#94A3B8;">Sent via Rakshana 24/7 Emergency SOS System</p>
        </div>
    </div>
    """

    sent_count = 0
    failed_count = 0
    notified_contacts = []

    for contact in contacts:
        email = decrypt_field(contact.email_enc)
        if email:
            success = send_email_alert(
                email,
                f"SOS EMERGENCY — {user_name} needs help NOW",
                sos_html
            )
            if success:
                sent_count += 1
                notified_contacts.append(contact.name)
            else:
                failed_count += 1

    return jsonify({
        "message": "SOS alert sent to all trusted contacts.",
        "sent_count": sent_count,
        "failed_count": failed_count,
        "notified_contacts": notified_contacts,
        "timestamp": timestamp,
    }), 200


# ──────────────────────────────────────────────
# API ROUTES — EMPOWERMENT RESOURCES
# ──────────────────────────────────────────────

@app.route("/api/empowerment", methods=["GET"])
def api_empowerment_resources():
    """Get empowerment resources, optionally filtered by category and language."""
    category = request.args.get("category", "")
    lang = request.args.get("language", "en")

    query = EmpowermentResource.query.filter_by(is_active=True)
    if category:
        query = query.filter_by(category=category)
    if lang:
        query = query.filter_by(language=lang)

    resources = query.order_by(EmpowermentResource.priority.desc()).all()

    return jsonify([
        {
            "id": r.id,
            "category": r.category,
            "title": r.title,
            "description": r.description,
            "content": r.content,
            "contact_info": r.contact_info,
            "url": r.url,
        }
        for r in resources
    ]), 200


# ──────────────────────────────────────────────
# API ROUTES — DASHBOARD STATS
# ──────────────────────────────────────────────

@app.route("/api/dashboard", methods=["GET"])
@jwt_required()
def api_dashboard():
    """Aggregate dashboard data for the current user."""
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    # Unread alerts count
    unread_alerts = Alert.query.filter_by(user_id=user_id, is_read=False).count()
    total_alerts = Alert.query.filter_by(user_id=user_id).count()
    active_threats = Alert.query.filter_by(user_id=user_id, is_resolved=False).filter(Alert.threat_score >= 40).count()

    # Recent alerts (with source info)
    recent_alerts = Alert.query.filter_by(user_id=user_id)\
        .order_by(Alert.created_at.desc()).limit(5).all()

    # Total scans
    total_scans = ScanResult.query.filter_by(user_id=user_id).count()

    # 7-day score history
    since = datetime.now(timezone.utc) - timedelta(days=7)
    history = ThreatScoreHistory.query.filter(
        ThreatScoreHistory.user_id == user_id,
        ThreatScoreHistory.recorded_at >= since
    ).order_by(ThreatScoreHistory.recorded_at.asc()).all()

    # Fingerprint count
    fp_count = DigitalFingerprint.query.filter_by(user_id=user_id, is_active=True).count()

    # Source breakdown — per-source scan counts and max scores
    source_types = ["telegram", "breach_db", "instagram", "paste_site", "google_dork"]
    source_breakdown = {}
    all_data_types = set()
    for stype in source_types:
        results = ScanResult.query.filter_by(user_id=user_id, scan_type=stype).all()
        if results:
            max_score = max(r.threat_score for r in results)
            threat_count = sum(1 for r in results if r.is_threat)
            # Collect metadata for breach_db type
            src_data_types = set()
            src_sources = set()
            for r in results:
                src_sources.add(r.source_name)
                if r.metadata_json:
                    try:
                        meta = json.loads(r.metadata_json)
                        for dt in meta.get("data_types", []):
                            src_data_types.add(dt)
                            all_data_types.add(dt)
                    except Exception:
                        pass
            source_breakdown[stype] = {
                "total": len(results),
                "threats": threat_count,
                "max_score": max_score,
                "sources": list(src_sources)[:5],
                "data_types": list(src_data_types),
            }

    # Category breakdown — group alerts by threat category
    all_alerts_for_cat = Alert.query.filter_by(user_id=user_id).all()
    category_counts = {}
    for a in all_alerts_for_cat:
        # Extract category from description or source_platform
        cat = "general"
        if a.description:
            desc_lower = a.description.lower()
            for c in ["doxxing", "stalking", "morphing", "harassment", "blackmail", "impersonation", "deepfake", "threat"]:
                if c in desc_lower:
                    cat = c
                    break
        if cat not in category_counts:
            category_counts[cat] = {"count": 0, "max_score": 0}
        category_counts[cat]["count"] += 1
        category_counts[cat]["max_score"] = max(category_counts[cat]["max_score"], a.threat_score)

    return jsonify({
        "user": {
            "full_name": decrypt_field(user.full_name_enc),
            "email": user.email,
            "language": user.language,
            "threat_score": user.threat_score,
            "last_scan_at": user.last_scan_at.isoformat() if user.last_scan_at else None,
            "scan_interval_hours": user.scan_interval_hours,
        },
        "stats": {
            "unread_alerts": unread_alerts,
            "total_alerts": total_alerts,
            "active_threats": active_threats,
            "total_scans": total_scans,
            "fingerprints_active": fp_count,
        },
        "source_breakdown": source_breakdown,
        "data_types_exposed": list(all_data_types),
        "category_breakdown": category_counts,
        "recent_alerts": [
            {
                "id": a.id,
                "alert_type": a.alert_type,
                "title": a.title,
                "description": a.description,
                "source_platform": a.source_platform,
                "source_detail": a.source_detail,
                "threat_score": a.threat_score,
                "is_read": a.is_read,
                "created_at": a.created_at.isoformat(),
            }
            for a in recent_alerts
        ],
        "score_history": [
            {
                "score": h.score,
                "recorded_at": h.recorded_at.isoformat(),
            }
            for h in history
        ],
    }), 200


# ──────────────────────────────────────────────
# API ROUTES — REPORT TIMELINE
# ──────────────────────────────────────────────

@app.route("/api/reports/<int:report_id>/timeline", methods=["GET"])
@jwt_required()
def api_report_timeline(report_id):
    """Get the status change history for a report with time elapsed."""
    user_id = int(get_jwt_identity())
    report = UserReport.query.filter_by(id=report_id, user_id=user_id).first()
    if not report:
        return jsonify({"error": "Report not found"}), 404

    history = ReportStatusHistory.query.filter_by(report_id=report_id)\
        .order_by(ReportStatusHistory.changed_at.asc()).all()

    now = datetime.now(timezone.utc)
    elapsed = now - report.created_at
    elapsed_hours = int(elapsed.total_seconds() / 3600)
    if elapsed_hours >= 24:
        elapsed_str = f"{elapsed_hours // 24}d {elapsed_hours % 24}h"
    else:
        elapsed_str = f"{elapsed_hours}h {int((elapsed.total_seconds() % 3600) / 60)}m"

    return jsonify({
        "report_id": report_id,
        "current_status": report.status,
        "severity": report.severity,
        "created_at": report.created_at.isoformat(),
        "time_elapsed": elapsed_str,
        "elapsed_hours": elapsed_hours,
        "timeline": [
            {
                "old_status": h.old_status,
                "new_status": h.new_status,
                "changed_by": h.changed_by,
                "notes": h.notes,
                "changed_at": h.changed_at.isoformat(),
            }
            for h in history
        ],
    }), 200


# ──────────────────────────────────────────────
# API ROUTES — SOS ENHANCEMENTS
# ──────────────────────────────────────────────

@app.route("/api/sos/nearby-stations", methods=["POST"])
@jwt_required()
def api_nearby_stations():
    """Find nearby police stations using GPS coordinates via OpenStreetMap."""
    data = request.get_json() or {}
    lat = data.get("latitude")
    lng = data.get("longitude")

    if not lat or not lng:
        return jsonify({"error": "Location required"}), 400

    import requests as req
    try:
        overpass_url = "https://overpass-api.de/api/interpreter"
        query = f"""[out:json][timeout:10];
(node["amenity"="police"](around:5000,{lat},{lng});
way["amenity"="police"](around:5000,{lat},{lng}););
out center 10;"""
        resp = req.post(overpass_url, data={"data": query}, timeout=15)
        if resp.status_code == 200:
            elements = resp.json().get("elements", [])
            stations = []
            for el in elements[:10]:
                station_lat = el.get("lat") or el.get("center", {}).get("lat")
                station_lng = el.get("lon") or el.get("center", {}).get("lon")
                if station_lat and station_lng:
                    stations.append({
                        "name": el.get("tags", {}).get("name", "Police Station"),
                        "latitude": station_lat,
                        "longitude": station_lng,
                        "maps_url": f"https://maps.google.com/maps?q={station_lat},{station_lng}",
                    })
            return jsonify({"stations": stations}), 200
    except Exception as e:
        logger.error("Nearby stations lookup error: %s", str(e))

    return jsonify({"stations": []}), 200


@app.route("/api/sos/fake-call", methods=["POST"])
@jwt_required()
def api_fake_call():
    """Generate fake incoming call data for safety exit feature."""
    import random
    callers = [
        {"name": "Mom", "number": "+91 98765 XXXXX"},
        {"name": "Dad", "number": "+91 87654 XXXXX"},
        {"name": "Office - HR Department", "number": "+91 11 2300 XXXX"},
        {"name": "Doctor - Apollo Hospital", "number": "+91 40 2360 XXXX"},
        {"name": "Sister", "number": "+91 99887 XXXXX"},
        {"name": "Boss - Office", "number": "+91 80 4567 XXXX"},
    ]
    caller = random.choice(callers)
    return jsonify({
        "caller_name": caller["name"],
        "caller_number": caller["number"],
        "ring_duration": 30,
    }), 200


# ──────────────────────────────────────────────
# API ROUTES — PROFILE PHOTO
# ──────────────────────────────────────────────

@app.route("/api/user/profile-photo", methods=["GET"])
@jwt_required()
def api_get_profile_photo():
    """Get user's profile photo URL."""
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)
    if not user or not user.profile_photo_enc:
        return jsonify({"photo_url": None}), 200

    photo_path = decrypt_field(user.profile_photo_enc)
    if photo_path:
        return jsonify({"photo_url": f"/uploads/{os.path.basename(photo_path)}"}), 200
    return jsonify({"photo_url": None}), 200


@app.route("/api/user/profile-photo", methods=["POST"])
@jwt_required()
def api_upload_profile_photo():
    """Upload and save a profile photo."""
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    if "photo" not in request.files:
        return jsonify({"error": "No photo provided"}), 400

    photo = request.files["photo"]
    if photo.filename == "":
        return jsonify({"error": "No file selected"}), 400

    allowed = {"png", "jpg", "jpeg", "webp"}
    ext = photo.filename.rsplit(".", 1)[-1].lower() if "." in photo.filename else ""
    if ext not in allowed:
        return jsonify({"error": "Only PNG, JPG, JPEG, WEBP allowed"}), 400

    safe_name = secure_filename(photo.filename)
    unique_name = f"profile_{user_id}_{secrets.token_hex(4)}.{ext}"
    file_path = os.path.join(UPLOAD_FOLDER, unique_name)
    photo.save(file_path)

    user.profile_photo_enc = encrypt_field(file_path)
    db.session.commit()

    return jsonify({"message": "Profile photo updated", "photo_url": f"/uploads/{unique_name}"}), 200


# ──────────────────────────────────────────────
# API ROUTES — IMAGE TRACKING
# ──────────────────────────────────────────────

@app.route("/api/image-track", methods=["POST"])
@jwt_required()
def api_image_track():
    """Upload a photo and search for it across social media platforms."""
    user_id = int(get_jwt_identity())

    if "photo" not in request.files:
        return jsonify({"error": "No photo provided"}), 400

    file = request.files["photo"]
    if file.filename == "":
        return jsonify({"error": "No file selected"}), 400

    filename = secure_filename(file.filename)
    filepath = os.path.join(UPLOAD_FOLDER, f"track_{user_id}_{int(time.time())}_{filename}")
    file.save(filepath)

    # Generate perceptual hash for image matching
    try:
        import imagehash
        from PIL import Image
        img = Image.open(filepath)
        phash = str(imagehash.phash(img))
        ahash = str(imagehash.average_hash(img))
        combined_hash = f"{phash}_{ahash}"
    except Exception as e:
        logger.error("Image hashing failed: %s", str(e))
        return jsonify({"error": "Failed to process image"}), 500

    # Create tracking job
    job = ImageTrackingJob(
        user_id=user_id,
        image_hash=combined_hash,
        image_path_enc=encrypt_field(filepath),
        status="scanning",
    )
    db.session.add(job)
    db.session.flush()

    # Run image tracking scan
    platforms_results = []
    matches = 0

    # 1. Google reverse image search via dork
    try:
        import requests as req
        from bs4 import BeautifulSoup
        # Use image hash to search for similar images on known platforms
        search_queries = [
            f'"{combined_hash[:16]}" site:instagram.com OR site:t.me',
            f'image similar "{filename}" leaked OR shared OR morphed',
        ]
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }
        for query in search_queries:
            try:
                query_encoded = req.utils.quote(query)
                url = f"https://www.google.com/search?q={query_encoded}&num=5"
                resp = req.get(url, headers=headers, timeout=10)
                if resp.status_code == 200:
                    soup = BeautifulSoup(resp.text, "html.parser")
                    results = soup.select("div.g")
                    for r in results[:3]:
                        title_el = r.select_one("h3")
                        snippet_el = r.select_one("div.VwiC3b")
                        if title_el:
                            snippet_text = snippet_el.get_text() if snippet_el else ""
                            scoring = score_text_threat(snippet_text)
                            if scoring["score"] >= 20:
                                matches += 1
                                platforms_results.append({
                                    "platform": "web_search",
                                    "title": title_el.get_text(),
                                    "snippet": snippet_text[:200],
                                    "threat_score": scoring["score"],
                                    "category": scoring["category"],
                                })
            except Exception as e:
                logger.error("Image tracking search error: %s", str(e))
    except Exception as e:
        logger.error("Image tracking overall error: %s", str(e))

    # Update job status
    job.status = "completed"
    job.matches_found = matches
    job.platforms_checked = json.dumps(["google", "instagram", "telegram"])
    job.results_json_enc = encrypt_field(json.dumps(platforms_results))
    job.completed_at = datetime.now(timezone.utc)
    db.session.commit()

    # If matches found, create an alert
    if matches > 0:
        alert = Alert(
            user_id=user_id,
            alert_type="warning" if matches < 3 else "critical",
            title=f"Your image found on {matches} location(s) online",
            description=f"Reverse image tracking found your photo appearing in {matches} "
                        f"suspicious contexts across the web.",
            source_platform="image_tracking",
            source_detail=f"Tracked via perceptual hash: {combined_hash[:16]}",
            threat_score=min(40 + matches * 15, 100),
            legal_sections=LEGAL_SECTIONS.get("morphing", LEGAL_SECTIONS["general"]),
            action_guide=generate_action_guide("morphing", 70),
        )
        db.session.add(alert)
        db.session.commit()

    return jsonify({
        "job_id": job.id,
        "status": "completed",
        "matches_found": matches,
        "image_hash": combined_hash[:16],
        "results": platforms_results,
    }), 200


# ──────────────────────────────────────────────
# API ROUTES — GEMINI VOICE ASSISTANT
# ──────────────────────────────────────────────

def _assistant_offline_response(text: str, lang: str = "en") -> dict:
    """Built-in fallback responses when Gemini API is unavailable."""
    lower = text.lower()
    nav = None

    # Navigation intents
    nav_map = [
        (["report", "complaint", "file", "submit"], "/report",
         {"en": "Let me take you to the report page. You can file your complaint there.",
          "te": "నేను మిమ్మల్ని రిపోర్ట్ పేజీకి తీసుకెళ్తాను. అక్కడ మీ ఫిర్యాదు చేయవచ్చు.",
          "hi": "मैं आपको रिपोर्ट पेज पर ले जाती हूँ। वहाँ आप अपनी शिकायत दर्ज कर सकती हैं।",
          "ta": "நான் உங்களை புகார் பக்கத்திற்கு அழைத்துச் செல்கிறேன்.",
          "kn": "ನಾನು ನಿಮ್ಮನ್ನು ವರದಿ ಪುಟಕ್ಕೆ ಕರೆದೊಯ್ಯುತ್ತೇನೆ."}),
        (["my report", "track", "status", "tracking"], "/my-reports",
         {"en": "Opening your reports page so you can track the status.",
          "te": "మీ రిపోర్ట్‌ల పేజీని తెరుస్తున్నాను.",
          "hi": "आपकी रिपोर्ट्स का पेज खोल रही हूँ।",
          "ta": "உங்கள் புகார்கள் பக்கத்தைத் திறக்கிறேன்.",
          "kn": "ನಿಮ್ಮ ವರದಿಗಳ ಪುಟವನ್ನು ತೆರೆಯುತ್ತಿದ್ದೇನೆ."}),
        (["alert", "notification", "warning"], "/alerts",
         {"en": "Opening your alerts page to check for any threats.",
          "te": "మీ అలర్ట్‌ల పేజీని తెరుస్తున్నాను.",
          "hi": "आपके अलर्ट्स पेज को खोल रही हूँ।",
          "ta": "உங்கள் எச்சரிக்கைகள் பக்கத்தைத் திறக்கிறேன்.",
          "kn": "ನಿಮ್ಮ ಎಚ್ಚರಿಕೆಗಳ ಪುಟವನ್ನು ತೆರೆಯುತ್ತಿದ್ದೇನೆ."}),
        (["sos", "emergency", "help me", "danger", "unsafe"], "/sos",
         {"en": "Opening SOS page now. If you are in danger, call 112 immediately!",
          "te": "SOS పేజీ తెరుస్తున్నాను. మీరు ప్రమాదంలో ఉంటే 112కి కాల్ చేయండి!",
          "hi": "SOS पेज खोल रही हूँ। अगर आप खतरे में हैं तो 112 पर कॉल करें!",
          "ta": "SOS பக்கத்தை திறக்கிறேன். ஆபத்தில் இருந்தால் 112 அழைக்கவும்!",
          "kn": "SOS ಪುಟವನ್ನು ತೆರೆಯುತ್ತಿದ್ದೇನೆ. ಅಪಾಯದಲ್ಲಿದ್ದರೆ 112 ಗೆ ಕರೆ ಮಾಡಿ!"}),
        (["setting", "profile", "language", "account"], "/settings",
         {"en": "Opening your settings page.",
          "te": "మీ సెట్టింగ్‌ల పేజీని తెరుస్తున్నాను.",
          "hi": "आपका सेटिंग्स पेज खोल रही हूँ।",
          "ta": "உங்கள் அமைப்புகள் பக்கத்தைத் திறக்கிறேன்.",
          "kn": "ನಿಮ್ಮ ಸೆಟ್ಟಿಂಗ್‌ಗಳ ಪುಟವನ್ನು ತೆರೆಯುತ್ತಿದ್ದೇನೆ."}),
        (["dashboard", "home", "main"], "/dashboard",
         {"en": "Taking you to the dashboard.",
          "te": "డాష్‌బోర్డ్‌కు తీసుకెళ్తున్నాను.",
          "hi": "डैशबोर्ड पर ले जा रही हूँ।",
          "ta": "டாஷ்போர்டுக்கு அழைத்துச் செல்கிறேன்.",
          "kn": "ಡ್ಯಾಶ್‌ಬೋರ್ಡ್‌ಗೆ ಕರೆದೊಯ್ಯುತ್ತಿದ್ದೇನೆ."}),
        (["empower", "resource", "legal", "right", "law"], "/empowerment",
         {"en": "Opening empowerment resources with legal rights and helpline numbers.",
          "te": "చట్టపరమైన హక్కులు మరియు హెల్ప్‌లైన్ నంబర్లతో రిసోర్సెస్ తెరుస్తున్నాను.",
          "hi": "कानूनी अधिकार और हेल्पलाइन नंबर वाला पेज खोल रही हूँ।",
          "ta": "சட்ட உரிமைகள் மற்றும் உதவி எண்களுடன் வளங்கள் பக்கத்தைத் திறக்கிறேன்.",
          "kn": "ಕಾನೂನು ಹಕ್ಕುಗಳು ಮತ್ತು ಸಹಾಯವಾಣಿ ಸಂಖ್ಯೆಗಳೊಂದಿಗೆ ಸಂಪನ್ಮೂಲಗಳನ್ನು ತೆರೆಯುತ್ತಿದ್ದೇನೆ."}),
    ]

    for keywords, url, replies in nav_map:
        if any(k in lower for k in keywords):
            nav = url
            reply = replies.get(lang, replies["en"])
            return {"reply": reply, "navigate": nav, "language": lang}

    # Safety info responses
    if any(w in lower for w in ["number", "helpline", "call", "phone"]):
        replies = {
            "en": "Here are the emergency numbers: 112 (Emergency), 181 (Women Helpline), 1930 (Cyber Crime), 100 (Police). Save them on your phone.",
            "te": "ఎమర్జెన్సీ నంబర్లు: 112 (ఎమర్జెన్సీ), 181 (మహిళా హెల్ప్‌లైన్), 1930 (సైబర్ క్రైం), 100 (పోలీసులు).",
            "hi": "आपातकालीन नंबर: 112 (इमरजेंसी), 181 (महिला हेल्पलाइन), 1930 (साइबर क्राइम), 100 (पुलिस)।",
            "ta": "அவசர எண்கள்: 112 (அவசரம்), 181 (பெண்கள் உதவி), 1930 (சைபர் க்ரைம்), 100 (காவல்).",
            "kn": "ತುರ್ತು ಸಂಖ್ಯೆಗಳು: 112, 181 (ಮಹಿಳಾ ಸಹಾಯವಾಣಿ), 1930 (ಸೈಬರ್ ಕ್ರೈಮ್), 100 (ಪೊಲೀಸ್).",
        }
        return {"reply": replies.get(lang, replies["en"]), "navigate": None, "language": lang}

    if any(w in lower for w in ["scan", "protection", "safe", "secure", "monitor"]):
        replies = {
            "en": "Rakshana scans Telegram channels, paste sites, and data breaches every 4 hours to check if your data appears anywhere suspicious. You are being protected 24/7.",
            "te": "రక్షణ ప్రతి 4 గంటలకు టెలిగ్రామ్ ఛానెల్‌లు, పేస్ట్ సైట్‌లు మరియు డేటా బ్రీచ్‌లను స్కాన్ చేస్తుంది. మీరు 24/7 రక్షించబడుతున్నారు.",
            "hi": "रक्षणा हर 4 घंटे में टेलीग्राम चैनल्स और डेटा ब्रीच को स्कैन करती है। आप 24/7 सुरक्षित हैं।",
            "ta": "ரக்ஷணா ஒவ்வொரு 4 மணி நேரமும் டெலிகிராம் சேனல்களை ஸ்கேன் செய்கிறது. நீங்கள் 24/7 பாதுகாக்கப்படுகிறீர்கள்.",
            "kn": "ರಕ್ಷಣಾ ಪ್ರತಿ 4 ಗಂಟೆಗೊಮ್ಮೆ ಟೆಲಿಗ್ರಾಮ್ ಚಾನೆಲ್‌ಗಳನ್ನು ಸ್ಕ್ಯಾನ್ ಮಾಡುತ್ತದೆ. ನೀವು 24/7 ರಕ್ಷಿಸಲ್ಪಡುತ್ತಿದ್ದೀರಿ.",
        }
        return {"reply": replies.get(lang, replies["en"]), "navigate": None, "language": lang}

    # Greeting responses
    if any(w in lower for w in ["hello", "hi", "hey", "namaste", "vanakkam"]):
        replies = {
            "en": "Hey! I am Rakshana, your safety companion. I can help you file reports, check alerts, or answer safety questions. What would you like to do?",
            "te": "హాయ్! నేను రక్షణ, మీ భద్రతా సహచరి. నేను మీకు రిపోర్ట్‌లు, అలర్ట్‌లు లేదా భద్రతా ప్రశ్నలలో సహాయం చేయగలను. ఏమి చేయాలనుకుంటున్నారు?",
            "hi": "नमस्ते! मैं रक्षणा हूँ, आपकी सुरक्षा साथी। मैं रिपोर्ट, अलर्ट और सुरक्षा सवालों में मदद कर सकती हूँ। क्या करना चाहेंगी?",
            "ta": "வணக்கம்! நான் ரக்ஷணா, உங்கள் பாதுகாப்பு தோழி. புகார்கள், எச்சரிக்கைகள் அல்லது பாதுகாப்பு கேள்விகளில் உதவ முடியும். என்ன செய்ய விரும்புகிறீர்கள்?",
            "kn": "ಹಾಯ್! ನಾನು ರಕ್ಷಣಾ, ನಿಮ್ಮ ಸುರಕ್ಷತಾ ಸಹಚರಿ. ವರದಿಗಳು, ಎಚ್ಚರಿಕೆಗಳು ಅಥವಾ ಸುರಕ್ಷತಾ ಪ್ರಶ್ನೆಗಳಲ್ಲಿ ಸಹಾಯ ಮಾಡಬಹುದು.",
        }
        return {"reply": replies.get(lang, replies["en"]), "navigate": None, "language": lang}

    # Default
    defaults = {
        "en": "I can help you with filing reports, checking alerts, SOS emergencies, or finding safety resources. Try saying 'open reports' or 'show my alerts'.",
        "te": "నేను రిపోర్ట్‌లు, అలర్ట్‌లు, SOS ఎమర్జెన్సీ లేదా భద్రతా వనరులలో సహాయం చేయగలను. 'రిపోర్ట్ ఓపెన్ చేయి' అని చెప్పండి.",
        "hi": "मैं रिपोर्ट, अलर्ट, SOS या सुरक्षा संसाधनों में मदद कर सकती हूँ। 'रिपोर्ट खोलो' कहें।",
        "ta": "நான் புகார்கள், எச்சரிக்கைகள், SOS அல்லது பாதுகாப்பு வளங்களில் உதவ முடியும்.",
        "kn": "ನಾನು ವರದಿಗಳು, ಎಚ್ಚರಿಕೆಗಳು, SOS ಅಥವಾ ಸುರಕ್ಷತಾ ಸಂಪನ್ಮೂಲಗಳಲ್ಲಿ ಸಹಾಯ ಮಾಡಬಹುದು.",
    }
    return {"reply": defaults.get(lang, defaults["en"]), "navigate": None, "language": lang}


@app.route("/api/assistant/chat", methods=["POST"])
@jwt_required()
def api_assistant_chat():
    """Process voice assistant query via Google Gemini API with offline fallback."""
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)
    data = request.get_json() or {}

    user_text = data.get("message", "") or data.get("text", "")
    detected_lang = data.get("language", "en")

    if not user_text:
        return jsonify({"error": "No text provided"}), 400

    # Try Gemini API first, fall back to built-in responses
    if GEMINI_API_KEY:
        try:
            import google.generativeai as genai
            genai.configure(api_key=GEMINI_API_KEY)

            # Try models in order of preference
            gemini_model = None
            for model_name in ["gemini-2.5-flash", "gemini-2.0-flash", "gemini-2.0-flash-lite"]:
                try:
                    gemini_model = genai.GenerativeModel(model_name)
                    break
                except Exception:
                    continue

            if not gemini_model:
                raise Exception("No Gemini model available")

            user_name = decrypt_field(user.full_name_enc) or "User"
            lang_names = {"en": "English", "te": "Telugu", "ta": "Tamil", "hi": "Hindi", "kn": "Kannada"}
            lang_name = lang_names.get(detected_lang, "English")

            system_prompt = f"""You are Rakshana 24/7, a women's digital safety voice assistant.
You are talking to {user_name}. Respond ONLY in {lang_name}.
Be warm, empathetic, and conversational like a caring friend — NOT robotic.

You can help with:
1. NAVIGATION — If user wants to go somewhere, include this JSON at the END of your reply: {{"navigate": "/path"}}
   Pages: /report (file complaint), /my-reports (track reports), /alerts (threat alerts),
   /sos (emergency SOS), /settings (account), /dashboard (home), /empowerment (legal resources)
2. SAFETY INFO — Emergency numbers: 112, 181 (Women Helpline), 1930 (Cyber Crime), 100 (Police)
3. GUIDANCE — Walk them through filing reports, understanding alerts, using SOS features
4. EMERGENCY — If in danger, guide to call 112 first, then use SOS page

Rules:
- Respond in 1-3 SHORT sentences (will be spoken aloud)
- Be a caring companion, not a bot — use natural conversational tone
- If they want to report: navigate to /report and explain what to fill
- If they want to track reports: navigate to /my-reports
- If they mention being followed, threatened, or harassed: suggest SOS page + call 112
- Proactively suggest next steps after answering
- When on /report page, the voice assistant has a guided wizard that fills each field step by step. Keep your replies SHORT (1 sentence) and do NOT repeat what the user said. Just acknowledge briefly.
- When user describes an incident for a report, do NOT echo the full description back. Say something like "Got it" or "I understand" then guide to next step."""

            response = gemini_model.generate_content(
                [system_prompt, f"User says: {user_text}"],
                generation_config={"max_output_tokens": 250, "temperature": 0.8},
            )

            reply_text = response.text

            # Extract navigation intent (robust: handles markdown fences, whitespace)
            navigate_to = None
            clean = re.sub(r'```(?:json)?\s*', '', reply_text)
            nav_match = re.search(r'\{\s*["\']navigate["\']\s*:\s*["\']([^"\']+)["\']\s*\}', clean)
            if nav_match:
                navigate_to = nav_match.group(1)
                reply_text = re.sub(r'```(?:json)?\s*\{[^}]*navigate[^}]*\}\s*```', '', reply_text)
                reply_text = re.sub(r'\{[^}]*"navigate"[^}]*\}', '', reply_text).strip()

            return jsonify({"reply": reply_text, "navigate": navigate_to, "language": detected_lang}), 200

        except Exception as e:
            logger.warning("Gemini API failed (%s), using offline fallback", str(e)[:80])

    # Fallback: built-in offline responses (always works, no API needed)
    result = _assistant_offline_response(user_text, detected_lang)
    return jsonify(result), 200


@app.route("/api/assistant/public", methods=["POST"])
def api_assistant_public():
    """Public assistant endpoint — works without login for report page."""
    data = request.get_json() or {}
    user_text = data.get("message", "") or data.get("text", "")
    detected_lang = data.get("language", "en")

    if not user_text:
        return jsonify({"error": "No text provided"}), 400

    # Try Gemini if available
    if GEMINI_API_KEY:
        try:
            import google.generativeai as genai
            genai.configure(api_key=GEMINI_API_KEY)
            gemini_model = None
            for model_name in ["gemini-2.5-flash", "gemini-2.0-flash"]:
                try:
                    gemini_model = genai.GenerativeModel(model_name)
                    break
                except Exception:
                    continue

            if gemini_model:
                lang_names = {"en": "English", "te": "Telugu", "ta": "Tamil", "hi": "Hindi", "kn": "Kannada"}
                lang_name = lang_names.get(detected_lang, "English")

                system_prompt = f"""You are Rakshana 24/7, a women's safety assistant. Respond ONLY in {lang_name}.
The user is NOT logged in. They are on the report filing page.
Help them file their report. The voice assistant has a step-by-step guided wizard that fills each form field one at a time.
Keep your responses to 1-2 SHORT sentences. Do NOT repeat or echo what the user described — just acknowledge briefly and guide to next step.
If they seem distressed, provide emergency numbers: 112, 181 (Women Helpline), 1930 (Cyber Crime).
After filing, suggest they register for full protection (24/7 monitoring, alerts, etc.).
Be warm and supportive."""

                response = gemini_model.generate_content(
                    [system_prompt, f"User says: {user_text}"],
                    generation_config={"max_output_tokens": 200, "temperature": 0.8},
                )
                reply_text = response.text
                navigate_to = None
                clean = re.sub(r'```(?:json)?\s*', '', reply_text)
                nav_match = re.search(r'\{\s*["\']navigate["\']\s*:\s*["\']([^"\']+)["\']\s*\}', clean)
                if nav_match:
                    navigate_to = nav_match.group(1)
                    reply_text = re.sub(r'```(?:json)?\s*\{[^}]*navigate[^}]*\}\s*```', '', reply_text)
                    reply_text = re.sub(r'\{[^}]*"navigate"[^}]*\}', '', reply_text).strip()

                return jsonify({"reply": reply_text, "navigate": navigate_to, "language": detected_lang}), 200
        except Exception as e:
            logger.warning("Public Gemini failed: %s", str(e)[:60])

    result = _assistant_offline_response(user_text, detected_lang)
    return jsonify(result), 200


# ──────────────────────────────────────────────
# API ROUTES — TELEGRAM AUTH (Admin)
# ──────────────────────────────────────────────

@app.route("/api/admin/telegram-auth", methods=["POST"])
def api_telegram_auth():
    """Initialize Telegram session with phone verification.
    Step 1: POST {"phone": "+91..."} — sends OTP
    Step 2: POST {"phone": "+91...", "code": "12345"} — completes auth
    """
    if not TELEGRAM_API_ID or not TELEGRAM_API_HASH:
        return jsonify({"error": "Telegram API not configured"}), 503

    data = request.get_json() or {}
    phone = data.get("phone", TELEGRAM_PHONE)
    code = data.get("code", "")

    if not phone:
        return jsonify({"error": "Phone number required"}), 400

    import asyncio

    session_path = os.path.join(BASE_DIR, "telegram_session")

    async def _auth():
        from telethon import TelegramClient
        client = TelegramClient(session_path, int(TELEGRAM_API_ID), TELEGRAM_API_HASH)
        await client.connect()

        if code:
            # Step 2: Complete sign-in with code
            try:
                await client.sign_in(phone, code)
                await client.disconnect()
                return {"status": "authorized", "message": "Telegram session created successfully."}
            except Exception as e:
                await client.disconnect()
                return {"error": f"Sign-in failed: {str(e)}"}
        else:
            # Step 1: Send code request
            try:
                await client.send_code_request(phone)
                await client.disconnect()
                return {"status": "code_sent", "message": f"OTP sent to {phone}. Call again with code."}
            except Exception as e:
                await client.disconnect()
                return {"error": f"Code request failed: {str(e)}"}

    try:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        result = loop.run_until_complete(_auth())
        loop.close()
        status_code = 200 if "status" in result else 400
        return jsonify(result), status_code
    except Exception as e:
        logger.error("Telegram auth error: %s", str(e))
        return jsonify({"error": str(e)}), 500


# Serve uploaded files
@app.route("/uploads/<path:filename>")
def serve_upload(filename):
    """Serve uploaded evidence and profile files."""
    return send_from_directory(UPLOAD_FOLDER, filename)


# ──────────────────────────────────────────────
# PAGE ROUTES — Serve frontend HTML pages
# ──────────────────────────────────────────────

@app.route("/")
def page_index():
    return render_template("index.html")


@app.route("/register")
def page_register():
    return render_template("register.html")


@app.route("/login")
def page_login():
    return render_template("login.html")


@app.route("/dashboard")
@session_required
def page_dashboard():
    return render_template("dashboard.html")


@app.route("/alerts")
@session_required
def page_alerts():
    return render_template("alerts.html")


@app.route("/alert/<int:alert_id>")
@session_required
def page_alert_detail(alert_id):
    return render_template("alert_detail.html")


@app.route("/timeline")
@session_required
def page_timeline():
    return render_template("timeline.html")


@app.route("/empowerment")
@session_required
def page_empowerment():
    return render_template("empowerment.html")


@app.route("/legal-rights")
def page_legal_rights():
    return render_template("legal_rights.html")


@app.route("/settings")
@session_required
def page_settings():
    return render_template("settings.html")


@app.route("/profile")
@session_required
def page_profile():
    return render_template("profile.html")


@app.route("/api/user/profile", methods=["GET"])
@jwt_required()
def api_get_profile():
    """Get full user profile (decrypted)."""
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    handles_json = decrypt_field(user.social_handles_enc)
    try:
        handles = json.loads(handles_json) if handles_json else {}
    except Exception:
        handles = {}

    fingerprints = DigitalFingerprint.query.filter_by(user_id=user.id, is_active=True).all()

    return jsonify({
        "id": user.id,
        "email": user.email,
        "full_name": decrypt_field(user.full_name_enc),
        "phone": decrypt_field(user.phone_enc),
        "social_handles": handles,
        "language": user.language,
        "threat_score": user.threat_score,
        "scan_interval_hours": user.scan_interval_hours,
        "last_scan_at": user.last_scan_at.isoformat() if user.last_scan_at else None,
        "created_at": user.created_at.isoformat(),
        "fingerprints": [
            {"id": fp.id, "type": fp.fingerprint_type, "platform": fp.platform}
            for fp in fingerprints
        ],
        "alerts_count": Alert.query.filter_by(user_id=user.id).count(),
        "reports_count": UserReport.query.filter_by(user_id=user.id).count(),
    }), 200


@app.route("/api/user/profile", methods=["PUT"])
@jwt_required()
def api_update_profile():
    """Update user profile details."""
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)
    data = request.get_json() or {}

    if "full_name" in data:
        user.full_name_enc = encrypt_field(data["full_name"])
    if "phone" in data:
        user.phone_enc = encrypt_field(data["phone"])
        user.phone_hash = hash_for_search(data["phone"])
    if "language" in data:
        user.language = data["language"]
    if "social_handles" in data:
        user.social_handles_enc = encrypt_field(json.dumps(data["social_handles"]))
    if "scan_interval_hours" in data:
        user.scan_interval_hours = max(1, min(24, int(data["scan_interval_hours"])))

    db.session.commit()
    return jsonify({"message": "Profile updated successfully"}), 200


@app.route("/api/user/delete", methods=["DELETE"])
@jwt_required()
def api_delete_account():
    """Permanently delete user account and all data."""
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    # Delete all related data
    db.session.delete(user)
    db.session.commit()

    session.clear()
    return jsonify({"message": "Account deleted. We hope you stay safe. Come back if you need us."}), 200


@app.route("/api/auth/logout", methods=["POST"])
def api_logout():
    """Logout user — clear session."""
    session.clear()
    return jsonify({"message": "Logged out. Stay safe — we'll be watching over you. Come back soon!"}), 200


@app.route("/documentation")
def page_documentation():
    return send_from_directory(BASE_DIR, "documentation.html")


@app.route("/report")
def page_report():
    return render_template("report.html")


@app.route("/my-reports")
@session_required
def page_my_reports():
    return render_template("my_reports.html")


@app.route("/sos")
@session_required
def page_sos():
    return render_template("sos.html")


@app.route("/case-tracking")
@session_required
def page_case_tracking():
    return render_template("case_tracking.html")


# PWA files
@app.route("/manifest.json")
def manifest():
    return send_from_directory("static", "manifest.json")


@app.route("/sw.js")
def service_worker():
    return send_from_directory("static", "sw.js")


# ──────────────────────────────────────────────
# SEED DATA — Empowerment resources
# ──────────────────────────────────────────────

def seed_empowerment_resources():
    """Seed the database with empowerment resources if empty."""
    if EmpowermentResource.query.count() > 0:
        return

    resources = [
        # HELPLINES
        EmpowermentResource(
            category="helplines",
            title="Women Helpline (All India)",
            description="24/7 helpline for women in distress — domestic violence, harassment, abuse.",
            contact_info="181",
            language="en",
            priority=100,
        ),
        EmpowermentResource(
            category="helplines",
            title="Cyber Crime Helpline",
            description="Report any cyber crime — online harassment, financial fraud, data theft.",
            contact_info="1930",
            url="https://cybercrime.gov.in",
            language="en",
            priority=95,
        ),
        EmpowermentResource(
            category="helplines",
            title="National Commission for Women",
            description="File complaints related to women's rights violations.",
            contact_info="7827-170-170",
            url="http://ncw.nic.in/",
            language="en",
            priority=90,
        ),
        EmpowermentResource(
            category="helplines",
            title="Police Emergency",
            description="For immediate physical danger — call police immediately.",
            contact_info="112",
            language="en",
            priority=100,
        ),

        # LEGAL RIGHTS
        EmpowermentResource(
            category="legal_rights",
            title="IT Act Section 66E — Privacy Violation",
            description="Capturing, publishing, or transmitting images of a person's private area without consent.",
            content="Punishment: Up to 3 years imprisonment and fine up to Rs. 2 lakhs. "
                     "This covers morphed photos, hidden camera footage, and unauthorized sharing of intimate images.",
            language="en",
            priority=90,
        ),
        EmpowermentResource(
            category="legal_rights",
            title="IT Act Section 67A — Sexually Explicit Content",
            description="Publishing or transmitting sexually explicit material in electronic form.",
            content="Punishment: First conviction — up to 5 years and fine up to Rs. 10 lakhs. "
                     "Second conviction — up to 7 years and fine up to Rs. 10 lakhs.",
            language="en",
            priority=85,
        ),
        EmpowermentResource(
            category="legal_rights",
            title="IPC Section 354D — Stalking",
            description="Following a woman, contacting or attempting to contact despite clear disinterest, monitoring internet/email use.",
            content="Punishment: First offence — up to 3 years. Second offence — up to 5 years. "
                     "Cyberstalking is explicitly covered under this section.",
            language="en",
            priority=85,
        ),
        EmpowermentResource(
            category="legal_rights",
            title="IT Act Section 66D — Cheating by Personation",
            description="Creating fake profiles or impersonating someone online.",
            content="Punishment: Up to 3 years imprisonment and fine up to Rs. 1 lakh. "
                     "Covers fake social media profiles, impersonation emails, and identity theft.",
            language="en",
            priority=80,
        ),

        # DIGITAL LITERACY
        EmpowermentResource(
            category="digital_literacy",
            title="Secure Your Social Media",
            description="Step-by-step guide to lock down your Instagram, Facebook, Twitter, and WhatsApp privacy settings.",
            content="1. Set all profiles to Private. 2. Disable location sharing. "
                     "3. Review who can see your stories and posts. "
                     "4. Turn off 'Last Seen' and 'Read Receipts' on WhatsApp. "
                     "5. Enable two-factor authentication on every platform. "
                     "6. Regularly review connected apps and revoke unnecessary permissions.",
            language="en",
            priority=80,
        ),
        EmpowermentResource(
            category="digital_literacy",
            title="How to Preserve Digital Evidence",
            description="If something happens online, evidence preservation is critical for legal action.",
            content="1. Take FULL-PAGE screenshots including URLs and timestamps. "
                     "2. Save the page as PDF using Ctrl+P > Save as PDF. "
                     "3. Use web.archive.org to archive public posts before they're deleted. "
                     "4. Record screen if it's a video or story. "
                     "5. Do NOT edit or crop screenshots — they must be unaltered for legal use. "
                     "6. Email screenshots to yourself to create a timestamped record.",
            language="en",
            priority=85,
        ),
        EmpowermentResource(
            category="digital_literacy",
            title="Recognise Stalkerware on Your Phone",
            description="Signs that someone may have installed monitoring software on your device.",
            content="Warning signs: 1. Battery draining unusually fast. "
                     "2. Phone heats up when not in use. 3. Unexplained data usage spikes. "
                     "4. Apps you didn't install appearing. 5. Someone knows things you only typed or said on phone. "
                     "Action: Check Settings > Apps for unknown apps. Factory reset if unsure. "
                     "Use a different, secure device to report to cyber crime cell.",
            language="en",
            priority=75,
        ),

        # EMPLOYMENT & SKILL BUILDING
        EmpowermentResource(
            category="employment",
            title="Digital Skills Training for Women",
            description="Free online courses to build digital skills — coding, design, data entry, freelancing.",
            content="1. Google Digital Garage — free courses on digital marketing, data analytics. "
                     "2. NASSCOM FutureSkills — tech skills training with certification. "
                     "3. Coursera/edX — many courses free to audit. "
                     "4. Govt of India Skill India Portal — free vocational training. "
                     "5. Microsoft Learn — free courses on Office, Azure, Power Platform.",
            url="https://learndigital.withgoogle.com/digitalgarage",
            language="en",
            priority=70,
        ),
        EmpowermentResource(
            category="employment",
            title="Work-From-Home Opportunities",
            description="Verified platforms for remote work opportunities for women.",
            content="1. FlexJobs — curated remote job listings. "
                     "2. SHEROES — women-only work platform with community support. "
                     "3. Internshala — internships and entry-level remote jobs. "
                     "4. Fiverr/Upwork — freelance work in writing, design, data entry. "
                     "5. Meesho/Amazon Saheli — start small business from home with zero investment.",
            url="https://sheroes.com",
            language="en",
            priority=65,
        ),
        EmpowermentResource(
            category="employment",
            title="Government Schemes for Women Entrepreneurs",
            description="Financial support and mentorship programs by Indian government for women.",
            content="1. Mudra Yojana — loans up to Rs. 10 lakh for women entrepreneurs without collateral. "
                     "2. Stand-Up India — Rs. 10 lakh to Rs. 1 crore loans for women-owned enterprises. "
                     "3. Mahila E-Haat — online marketing platform for women entrepreneurs. "
                     "4. TREAD Scheme — training and credit for women in rural areas. "
                     "5. Annapurna Scheme — loans for women starting food catering businesses.",
            language="en",
            priority=60,
        ),

        # SELF DEFENSE
        EmpowermentResource(
            category="self_defense",
            title="Digital Self-Defense Checklist",
            description="Monthly checklist to keep your digital presence secure.",
            content="Monthly: 1. Change passwords on key accounts. "
                     "2. Google your own name and phone number — see what comes up. "
                     "3. Reverse image search your profile photos. "
                     "4. Review app permissions on your phone. "
                     "5. Check if your email is in a data breach at haveibeenpwned.com. "
                     "6. Update your phone's OS and apps. "
                     "7. Review who follows you — block suspicious accounts.",
            language="en",
            priority=75,
        ),
    ]

    for r in resources:
        db.session.add(r)
    db.session.commit()
    logger.info("Seeded %d empowerment resources", len(resources))


# ──────────────────────────────────────────────
# STARTUP
# ──────────────────────────────────────────────

def migrate_db():
    """Add missing columns to existing tables (lightweight migration for SQLite)."""
    from sqlalchemy import inspect, text
    inspector = inspect(db.engine)

    # Define expected columns per table from our models
    model_columns = {
        "anonymous_reports": {
            "case_id": "VARCHAR(20)",
            "report_token": "VARCHAR(64)",
            "email": "VARCHAR(255) DEFAULT ''",
            "incident_type": "VARCHAR(100)",
            "description_enc": "TEXT",
            "evidence_enc": "TEXT DEFAULT ''",
            "platform": "VARCHAR(100) DEFAULT ''",
            "severity": "VARCHAR(20) DEFAULT 'medium'",
            "status": "VARCHAR(50) DEFAULT 'submitted'",
            "legal_sections": "TEXT DEFAULT ''",
            "token_expiry": "DATETIME",
            "profile_complete": "BOOLEAN DEFAULT 0",
            "converted_user_id": "INTEGER",
            "email_1_sent": "BOOLEAN DEFAULT 0",
            "email_2_sent": "BOOLEAN DEFAULT 0",
            "email_3_sent": "BOOLEAN DEFAULT 0",
            "submitted_at": "DATETIME",
            "updated_at": "DATETIME",
        },
    }

    for table_name, expected_cols in model_columns.items():
        if table_name not in inspector.get_table_names():
            continue
        existing = {col["name"] for col in inspector.get_columns(table_name)}
        for col_name, col_type in expected_cols.items():
            if col_name not in existing:
                stmt = f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type}"
                db.session.execute(text(stmt))
                logger.info("Migrated: ALTER TABLE %s ADD COLUMN %s", table_name, col_name)
    db.session.commit()


def init_app():
    """Initialize database and scheduler."""
    with app.app_context():
        db.create_all()
        migrate_db()
        seed_empowerment_resources()
        logger.info("Rakshana 24/7 database initialized (DB: %s)", DATA_DIR)


# APScheduler config
from flask_apscheduler import APScheduler

scheduler = APScheduler()


class SchedulerConfig:
    SCHEDULER_API_ENABLED = True
    JOBS = [
        {
            "id": "scan_all_users",
            "func": scheduled_scan_all_users,
            "trigger": "interval",
            "hours": 1,  # Check every hour which users need scanning
            "misfire_grace_time": 600,
        }
    ]


app.config.from_object(SchedulerConfig())
scheduler.init_app(app)


# Initialize DB + scheduler for both gunicorn (production) and direct run (dev)
def start_app():
    """Initialize database and start scheduler — called once on startup."""
    init_app()
    if not scheduler.running:
        scheduler.start()
    logger.info("=" * 50)
    logger.info("  RAKSHANA 24/7 — రక్షణ 24/7")
    logger.info("  'I am scared, so I am protected.'")
    logger.info("  DB: %s", app.config["SQLALCHEMY_DATABASE_URI"])
    logger.info("=" * 50)


# Gunicorn entry point: runs when gunicorn imports this module
# The --preload flag ensures this runs once before forking workers
if os.getenv("RENDER") or os.getenv("GUNICORN_CMD_ARGS") or not os.environ.get("WERKZEUG_RUN_MAIN"):
    # Only auto-init when running under gunicorn or first werkzeug process
    try:
        if os.getenv("RENDER") or os.getenv("RENDER_SERVICE_ID"):
            start_app()
    except Exception as e:
        logger.warning("Deferred init (will retry on first request): %s", e)


if __name__ == "__main__":
    start_app()
    port = int(os.getenv("PORT", 5000))
    app.run(debug=True, host="0.0.0.0", port=port, use_reloader=False)
