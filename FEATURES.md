# Rakshana 24/7 — రక్షణ 24/7
## Complete Feature Documentation

**Tagline:** *"I am scared, so I am protected."*

Rakshana 24/7 is a proactive digital threat intelligence platform for women's safety in India. Unlike reactive safety apps that respond after an incident, Rakshana monitors the internet continuously and alerts users **before** harassment reaches them.

---

## Table of Contents
1. [Core Architecture](#core-architecture)
2. [User Authentication System](#user-authentication-system)
3. [Threat Scanning Engine](#threat-scanning-engine)
4. [NLP-Powered Threat Scoring](#nlp-powered-threat-scoring)
5. [Alert System](#alert-system)
6. [Report & Case Management](#report--case-management)
7. [Emergency SOS](#emergency-sos)
8. [Encrypted Data Storage](#encrypted-data-storage)
9. [Multi-Language Support](#multi-language-support)
10. [Progressive Web App (PWA)](#progressive-web-app-pwa)
11. [Dashboard & Analytics](#dashboard--analytics)
12. [Empowerment Resources](#empowerment-resources)
13. [API Reference](#api-reference)
14. [Environment Variables](#environment-variables)

---

## Core Architecture

### Technology Stack
| Component | Technology | Why It Was Chosen |
|---|---|---|
| **Backend Framework** | Flask 3.1.0 (Python) | Lightweight, flexible micro-framework ideal for rapid prototyping with full control over routing and middleware |
| **Database** | SQLite (via SQLAlchemy ORM) | Zero-configuration file-based database; portable, no separate server needed; ideal for MVP stage |
| **ORM** | Flask-SQLAlchemy | Object-Relational Mapping that lets us define database tables as Python classes, preventing SQL injection and simplifying queries |
| **Authentication** | Flask-JWT-Extended + Session cookies | Dual auth: JWT (JSON Web Tokens) for stateless API calls + server-side sessions for page navigation |
| **Encryption** | Fernet (AES-128-CBC) via `cryptography` library | Symmetric encryption for PII (Personally Identifiable Information) at rest; every sensitive field is encrypted before storage |
| **Password Hashing** | bcrypt | Industry-standard adaptive hashing algorithm; computationally expensive to prevent brute-force attacks |
| **Task Scheduler** | Flask-APScheduler | Runs periodic background scanning tasks (Telegram, HIBP, paste sites) without a separate cron service |
| **Frontend** | Vanilla HTML/CSS/JS with Jinja2 templates | No heavy framework overhead; fast loading on low-bandwidth connections common in rural India |

### File Structure
```
├── app.py                    # Single-file backend (all models, routes, scanners, NLP)
├── rakshana.db               # SQLite database file
├── templates/
│   ├── index.html            # Landing page with PWA install
│   ├── login.html            # Login page
│   ├── register.html         # Registration page
│   ├── dashboard.html        # Main dashboard with threat overview
│   ├── alerts.html           # Alert feed with severity levels
│   ├── report.html           # Report incident (works logged-in & anonymous)
│   ├── my_reports.html       # User's reports with tracking & filters
│   ├── sos.html              # Emergency SOS with location sharing
│   ├── settings.html         # Profile, security, trusted contacts
│   ├── empowerment.html      # Safety resources & legal guidance
│   ├── case_tracking.html    # Track report by token
│   └── timeline.html         # Report status timeline view
├── static/
│   ├── manifest.json         # PWA manifest for installability
│   ├── sw.js                 # Service worker for offline caching
│   └── icons/                # App icons for PWA
├── requirements.txt          # Python dependencies
├── FEATURES.md               # This file
└── replit.md                 # Project summary for Replit environment
```

---

## User Authentication System

### How It Works
Rakshana uses a **dual authentication** approach:

1. **JWT (JSON Web Tokens)** — For API calls. When you log in, you receive a signed token that your browser stores in `localStorage`. Every API request includes this token in the `Authorization: Bearer <token>` header. The server verifies the signature without needing to look up a session database.

2. **Server-Side Sessions** — For page navigation. When you log in, the server also sets a session cookie. This is checked by the `@session_required` decorator on all protected pages (dashboard, alerts, settings, etc.). This prevents someone from directly visiting `/dashboard` without logging in.

### Why Dual Auth?
- JWT is **stateless** — perfect for API calls, no server memory needed
- Sessions are **server-controlled** — can be invalidated immediately if compromised
- Together they provide defense in depth

### Technical Details
- **Password Storage**: bcrypt with auto-generated salt (12 rounds). Even if the database is stolen, passwords cannot be reversed.
- **JWT Expiry**: Tokens expire after a configurable period (default: 24 hours)
- **Session Secret**: Derived from `SECRET_KEY` environment variable
- **Registration**: Collects name, email, phone (encrypted), password. Phone is optional but needed for digital fingerprint scanning.

### Relevant IT Act Sections
- Section 43A: Reasonable security practices for handling sensitive personal data

---

## Threat Scanning Engine

The scanning engine is the heart of Rakshana. It continuously monitors multiple internet surfaces for a user's digital fingerprints.

### 1. Telegram Channel Scanner
**What it does:** Monitors public Telegram channels for mentions of the user's phone number, name, or social handles.

**How it works:**
- Uses Telethon library (Python Telegram API client) with user-level authentication
- Periodically scans a curated list of channels known for doxxing, harassment, and leaked data
- Searches for the user's registered phone number and name within recent messages
- Each match is scored by the NLP engine for threat severity

**Why Telegram:** Telegram is widely used in India for both legitimate and illicit purposes. Its public channels are a common vector for sharing leaked photos, phone numbers, and personal information.

**Required secrets:** `TELEGRAM_API_ID`, `TELEGRAM_API_HASH`, `TELEGRAM_PHONE`

### 2. Instagram Scanner
**What it does:** Checks public Instagram profiles for exposure indicators and scans recent posts/comments for threatening content.

**How it works:**
- Uses `instaloader` library to access public Instagram data (no login required for public profiles)
- Checks if the user's name, phone, or handle appears in public posts
- Scans post captions and comments for threat keywords
- Evaluates profile exposure level (public vs private, follower count, etc.)

**Why Instagram:** One of the most-used social platforms in India; a common venue for cyberstalking, fake profiles, and morphed image distribution.

### 3. HIBP (Have I Been Pwned) Scanner
**What it does:** Checks if the user's email or phone has appeared in known data breaches.

**How it works:**
- Queries the HIBP API v3 with the user's email
- Returns breach names, dates, and types of exposed data
- Auto-generates alerts with specific guidance based on breach type

**Why HIBP:** Over 12 billion records in the database. If a user's email appears, attackers may already have their password, phone, or address.

**Required secret:** `HIBP_API_KEY`

### 4. Paste Site Scanner
**What it does:** Checks paste sites (like Pastebin) for leaked personal information.

**How it works:**
- Searches for the user's email, phone, and social handles across paste sites
- Uses Google dork queries to find publicly indexed pastes containing user data
- Scores findings based on data sensitivity (phone vs email vs photos)

### 5. Google Dork Scanner
**What it does:** Uses advanced Google search operators to find if the user's personal information is indexed on the open web.

**How it works:**
- Constructs search queries like `"user@email.com" OR "+91XXXXXXXXXX"` with site-specific operators
- Checks for the user's data appearing on forums, directories, or leaked databases indexed by Google
- Identifies if personal photos, documents, or contact details are publicly searchable

---

## NLP-Powered Threat Scoring

### How It Works
Every piece of text detected by scanners passes through an NLP (Natural Language Processing) scoring engine that assigns a threat score from **0 to 100**.

### Scoring Algorithm
The scoring engine uses keyword-based analysis with weighted categories:

| Score Range | Severity | Color | Description |
|---|---|---|---|
| 70–100 | **Critical** | Red | Immediate danger — morphed images, extortion, physical threats |
| 40–69 | **High** | Orange | Serious concern — stalking, doxxing, harassment patterns |
| 20–39 | **Medium** | Blue | Moderate — unwanted contact, mild harassment |
| 0–19 | **Low** | Green | Informational — data exposure, breach notification |

### Keyword Categories
- **Violence/Threat indicators**: Physical harm threats, death threats, acid attack mentions
- **Sexual harassment**: Morphed images, revenge porn, sexual coercion
- **Stalking patterns**: Location tracking, surveillance, repeated unwanted contact
- **Doxxing/Privacy**: Address leaks, phone number sharing, identity theft
- **Financial**: Sextortion, blackmail, UPI fraud

### Why NLP Scoring?
- Automates triage so critical threats get immediate attention
- Reduces false positives — not every mention is threatening
- Maps each category to relevant **IT Act sections** for legal guidance

### Legal Mapping
Each threat category automatically maps to relevant Indian law:
- **Cyberstalking** → IT Act Section 354D (Stalking)
- **Morphed Images** → IT Act Section 66E (Privacy violation)
- **Revenge Porn** → IT Act Section 67A (Publishing sexually explicit material)
- **Extortion/Blackmail** → IPC Section 383/384 (Extortion)
- **Identity Theft** → IT Act Section 66C (Identity theft)
- **Defamation** → IT Act Section 499/500 (Defamation)

---

## Alert System

### How Alerts Work
1. Scanners detect a match (user's data found somewhere online)
2. NLP engine scores the match for threat severity
3. An alert is created in the database with full metadata
4. User sees the alert on their dashboard and alerts page
5. If email is configured, a notification email is sent

### Alert Structure
Each alert contains:
- **Threat Score** (0–100) with severity classification
- **Source** — Which scanner detected it (Telegram, Instagram, HIBP, etc.)
- **Platform** — Where the threat was found
- **Description** — What was detected
- **Legal Sections** — Applicable Indian law
- **Action Guide** — Step-by-step instructions on what to do

### Action Guides
Based on the threat type, the system generates specific guidance:
- What to screenshot for evidence
- Which authority to contact (cybercrime.gov.in, local police, NCW)
- How to file a complaint without revealing identity
- Timeline of legal remedies available

---

## Report & Case Management

### Dual Reporting System
Rakshana offers two ways to report incidents:

#### 1. Anonymous Reports (No login required)
- Accessible at `/report` without any authentication
- No IP address stored, no identifying information collected
- Report description is encrypted at rest using Fernet encryption
- User receives a unique **tracking token** (64-character hex string) to check status later
- Uses endpoint: `POST /api/report/anonymous`

#### 2. Authenticated Reports (Logged-in users)
- When a logged-in user submits from `/report` or from the My Reports modal
- Report is linked to their user account
- Visible in "My Reports" page with full tracking
- Supports evidence file uploads (screenshots, PDFs)
- Uses endpoint: `POST /api/reports`

### Report Fields
| Field | Purpose |
|---|---|
| Incident Type | Categorization (cyberstalking, morphed images, doxxing, etc.) |
| Title | Brief summary for easy identification |
| Description | Full incident details (encrypted at rest) |
| Platform | Where the incident occurred |
| Accused Info | Any known details about the perpetrator (encrypted) |
| Evidence URLs | Links to screenshots, posts, or profiles |
| Evidence Files | Uploaded screenshots (PNG, JPG, PDF, max 5MB) |

### Auto-Classification
When a report is submitted:
1. Description is analyzed by the NLP scoring engine
2. Severity is auto-assigned (critical/high/medium/low)
3. Priority number is set (5 = highest, 1 = lowest)
4. Applicable legal sections are identified
5. An action guide is generated

### Report Status Flow
```
Submitted → Under Review → Investigating → Escalated → Resolved → Closed
```

### Case Tracking
- Every report gets a unique tracking token
- Users can check status at `/case-tracking` or from the "My Reports" page
- Timeline view shows the full status progression with timestamps

---

## Emergency SOS

### What It Does
Sends an immediate distress signal with the user's live GPS location to all their trusted contacts.

### How It Works
1. User opens the SOS page
2. Browser requests GPS location permission
3. User can customize the emergency message
4. Pressing "SEND SOS" sends the message + location to all trusted contacts
5. Uses endpoint: `POST /api/sos`

### Quick Emergency Calls
The SOS page includes one-tap call buttons for:
- **112** — National Emergency Number (Police, Fire, Ambulance)
- **181** — National Commission for Women 24/7 Helpline
- **1930** — National Cyber Crime Reporting Portal
- **100** — Direct Police Line

### Why These Numbers?
These are India's official emergency numbers that connect to real emergency services. 112 is India's unified emergency number (equivalent to 911 in the US).

---

## Encrypted Data Storage

### What Gets Encrypted
All personally identifiable information (PII) is encrypted before being stored in the database:
- Phone numbers
- Report descriptions
- Accused information
- Evidence metadata
- Social media handles

### How Encryption Works
- **Algorithm**: Fernet (AES-128-CBC with HMAC-SHA256)
- **Key**: Generated from `ENCRYPTION_KEY` environment variable (auto-generated if not set)
- **Process**: `plaintext → Fernet.encrypt() → base64-encoded ciphertext → stored in DB`
- **Decryption**: Only happens in-memory when data needs to be displayed to the authenticated user

### Why Fernet?
- Authenticated encryption (HMAC ensures data hasn't been tampered with)
- Simple, hard to misuse (unlike raw AES where developers can make mistakes with IV/padding)
- Part of Python's `cryptography` library which is audited and maintained

### Password Security
- **Algorithm**: bcrypt with random salt
- **Rounds**: 12 (takes ~250ms per hash, making brute-force impractical)
- Passwords are **never** stored in plaintext or reversible form

---

## Multi-Language Support

### Supported Languages
| Code | Language | Script |
|---|---|---|
| `en` | English | Latin |
| `te` | Telugu | తెలుగు |
| `hi` | Hindi | हिन्दी |
| `kn` | Kannada | ಕನ್ನಡ |

### How It Works
1. Translations are stored server-side and served via `GET /api/translations?lang=te`
2. Every translatable element in HTML has a `data-i18n` attribute (e.g., `<span data-i18n="alerts">Alerts</span>`)
3. When the user selects a language:
   - It's saved to `localStorage` (persists across sessions)
   - It's also saved to the user's profile on the server
   - A JavaScript function fetches translations and replaces text content
4. On every page load, the saved language preference is applied automatically

### Why This Approach?
- **data-i18n attributes**: Clean separation of content from translation keys
- **Server-side translation store**: Easy to add new languages without changing HTML
- **localStorage**: Works even when offline (PWA scenario)
- **Vernacular support**: Critical for India where 90%+ of internet users prefer their local language

---

## Progressive Web App (PWA)

### What It Does
Allows users to install Rakshana as a native-like app on their phone's home screen, without going through an app store.

### Components
1. **manifest.json** — Tells the browser this is an installable app (name, icons, theme color, display mode)
2. **Service Worker (sw.js)** — Caches assets for offline access and enables background sync
3. **Install Button** — Always-visible green "Download App" button on the landing page

### Install Flow
- **Android Chrome**: Taps "Download App" → native install prompt appears → app installed to home screen
- **iPhone Safari**: Taps "Download App" → step-by-step instructions shown (Share → Add to Home Screen)
- **Desktop**: Taps "Download App" → Chrome/Edge shows install dialog

### Why PWA?
- **No app store needed**: Bypasses Google Play/App Store review process
- **Instant updates**: Users always get the latest version (no manual updates)
- **Lightweight**: Under 1MB vs 50MB+ for native apps
- **Works offline**: Service worker caches critical pages
- **Lower data usage**: Important in India where data plans are limited

---

## Dashboard & Analytics

### Dashboard Components
1. **Threat Score Overview** — Current overall safety score with color-coded severity
2. **Recent Alerts** — Latest threat detections with one-tap action
3. **Scanning Status** — Shows which scanners are active and last scan time
4. **Quick Actions** — Run scan, report incident, SOS, settings
5. **Digital Fingerprint Summary** — What data the system monitors for you

### Why a Dashboard?
Centralizes all safety information in one view. Users shouldn't have to navigate multiple pages to understand their current safety status.

---

## Empowerment Resources

### What's Included
- **Know Your Rights**: Simplified explanations of IT Act sections relevant to cyber harassment
- **How to File a Complaint**: Step-by-step guide for cybercrime.gov.in
- **Evidence Collection Guide**: What to screenshot, how to preserve digital evidence
- **Safety Tips**: Digital hygiene practices for online safety
- **Helpline Numbers**: All relevant Indian helplines with one-tap calling
- **Legal Aid**: How to access free legal assistance

### Why Resources?
Most victims don't report because they don't know:
1. That what happened to them is a crime
2. Which law applies
3. How to file without revealing identity
4. What evidence to collect

Rakshana bridges this knowledge gap with actionable, plain-language guidance.

---

## API Reference

### Authentication
| Method | Endpoint | Auth | Description |
|---|---|---|---|
| POST | `/api/auth/register` | None | Create new account |
| POST | `/api/auth/login` | None | Login, get JWT token |
| GET | `/api/auth/logout` | Session | Clear session |

### User Profile
| Method | Endpoint | Auth | Description |
|---|---|---|---|
| GET | `/api/user/profile` | JWT | Get user profile |
| PUT | `/api/user/profile` | JWT | Update profile |
| PUT | `/api/user/password` | JWT | Change password |

### Scanning
| Method | Endpoint | Auth | Description |
|---|---|---|---|
| POST | `/api/scan/run` | JWT | Trigger manual scan |
| GET | `/api/scan/status` | JWT | Get scan status |

### Alerts
| Method | Endpoint | Auth | Description |
|---|---|---|---|
| GET | `/api/alerts` | JWT | List all alerts |
| PUT | `/api/alerts/<id>/read` | JWT | Mark alert as read |
| DELETE | `/api/alerts/<id>` | JWT | Delete alert |

### Reports (Authenticated)
| Method | Endpoint | Auth | Description |
|---|---|---|---|
| POST | `/api/reports` | JWT | Create report |
| GET | `/api/reports` | JWT | List user's reports |
| GET | `/api/reports/<id>` | JWT | Get report detail |
| POST | `/api/reports/<id>/evidence` | JWT | Upload evidence file |
| GET | `/api/reports/track/<token>` | JWT | Track by token |

### Reports (Anonymous)
| Method | Endpoint | Auth | Description |
|---|---|---|---|
| POST | `/api/report/anonymous` | None | Submit anonymous report |
| GET | `/api/report/track/<token>` | None | Track anonymous report |

### SOS
| Method | Endpoint | Auth | Description |
|---|---|---|---|
| POST | `/api/sos` | JWT | Send SOS to all trusted contacts |

### Translations
| Method | Endpoint | Auth | Description |
|---|---|---|---|
| GET | `/api/translations?lang=te` | None | Get translations for a language |

---

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `SECRET_KEY` | Yes | Flask secret key for session signing |
| `JWT_SECRET` | Yes | JWT token signing secret |
| `ENCRYPTION_KEY` | Yes | Fernet key for field-level encryption (auto-generated if empty) |
| `TELEGRAM_API_ID` | For Telegram scanning | Telegram API application ID |
| `TELEGRAM_API_HASH` | For Telegram scanning | Telegram API application hash |
| `TELEGRAM_PHONE` | For Telegram scanning | Phone number for Telegram auth |
| `HIBP_API_KEY` | For breach scanning | Have I Been Pwned API key |
| `SMTP_HOST` | For email alerts | SMTP server hostname |
| `SMTP_PORT` | For email alerts | SMTP server port (usually 587) |
| `SMTP_USER` | For email alerts | SMTP username |
| `SMTP_PASS` | For email alerts | SMTP password |
| `SMTP_FROM` | For email alerts | From email address |

---

## Security Summary

| Layer | Protection |
|---|---|
| **Transport** | HTTPS enforced via Replit deployment |
| **Passwords** | bcrypt hashed (12 rounds, random salt) |
| **PII at rest** | Fernet encryption (AES-128-CBC + HMAC-SHA256) |
| **API auth** | JWT with configurable expiry |
| **Page auth** | Server-side session cookies |
| **Anonymous reports** | No IP logging, no identifying info stored |
| **CORS** | Configured for same-origin requests |
| **Input validation** | Server-side validation on all endpoints |

---

## Deployment

- **Development**: `python app.py` on port 5000
- **Production**: `gunicorn --bind 0.0.0.0:5000 --workers 2 --reuse-port app:app`
- **Deployment target**: Autoscale (stateless, uses database for state)

---

*Built with the mission of making every woman safer online, one alert at a time.*
