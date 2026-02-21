# Rakshana 24/7 — రక్షణ 24/7

## Overview
Rakshana 24/7 is a proactive digital safety platform for women. It monitors the internet for threats targeting users and alerts them before harassment reaches their inbox, phone, or door. The tagline is "I am scared, so I am protected."

## Current State
- Fully functional Flask web application
- Running on port 5000
- Uses SQLite database (rakshana.db) for data storage
- Includes user registration, login, dashboard, alerts, reporting, empowerment resources, and more

## Project Architecture
- **Language**: Python 3.11
- **Framework**: Flask 3.1.0
- **Database**: SQLite (file-based, `rakshana.db`)
- **ORM**: Flask-SQLAlchemy
- **Auth**: Flask-JWT-Extended + session-based auth
- **Encryption**: cryptography (Fernet) for field-level encryption, bcrypt for passwords
- **Scheduler**: Flask-APScheduler for periodic scanning tasks
- **Templates**: Jinja2 HTML templates in `templates/`
- **Static files**: `static/` directory (icons, manifest.json, service worker)

## Key Files
- `app.py` — Single-file backend containing all models, routes, NLP scoring, email alerts, scanners (Telegram, Instagram, HIBP, Google dorks, paste sites), and scheduler
- `templates/` — HTML templates (index, login, register, dashboard, alerts, report, settings, empowerment, timeline, case_tracking, my_reports, sos)
- `static/` — Static assets including PWA manifest and service worker
- `.env` — Environment configuration (SMTP, Telegram API, encryption keys)
- `requirements.txt` — Python dependencies

## Environment Variables
- `SECRET_KEY` — Flask secret key
- `JWT_SECRET` — JWT signing secret
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` — Email alert configuration
- `TELEGRAM_API_ID`, `TELEGRAM_API_HASH`, `TELEGRAM_PHONE` — Telegram channel scanning
- `ENCRYPTION_KEY` — Field encryption key (auto-generated if blank)
- `HIBP_API_KEY` — Have I Been Pwned API key

## Deployment
- Production uses gunicorn with 2 workers on port 5000
- Deployment target: autoscale

## Features
- **Instagram Scanner**: Uses instaloader to check public Instagram profiles and posts for threat indicators
- **Session-based Auth**: Dual auth system (JWT for API + session cookies for page navigation); session_required decorator on all logged-in pages
- **Bottom Nav**: 6-item nav (Home, Alerts, SOS, Report, My Reports, Settings) across all logged-in pages
- **PWA Install**: Install button on landing page using beforeinstallprompt event
- **Case Tracking**: Timeline view for report status tracking with token-based lookup
- **Language Switching**: EN, Telugu (te), Hindi (hi), Kannada (kn) — stored in localStorage, applied via data-i18n attributes

## Recent Changes
- 2026-02-20: Updated report page to support dual mode (anonymous + authenticated); reports from logged-in users now appear in My Reports
- 2026-02-20: Made PWA download button always visible on landing page with install instructions for all platforms
- 2026-02-20: Created SOS emergency page with location sharing, emergency calls (112, 181, 1930, 100)
- 2026-02-20: Created FEATURES.md with complete technical documentation of all features
- 2026-02-20: Added Instagram scanner, session auth, updated bottom nav, PWA install button, case tracking page, language switching
- 2026-02-20: Initial import and Replit environment setup
