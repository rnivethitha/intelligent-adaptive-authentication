# Intelligent Adaptive Authentication & Threat Intelligence Platform

A full-stack cybersecurity research platform built on Flask + Next.js that simulates real-world password attacks, demonstrates adaptive authentication, and showcases Zero-Knowledge Proof (ZKP) authentication — all with a live security operations (SOC) dashboard.

---

## Features

### Authentication System
- Traditional bcrypt password hashing
- Adaptive authentication (risk-based escalation: NORMAL → STEP-UP → STRONG → ZKP)
- ZKP-inspired login demo (Next.js app on port 3000)
- SQL injection vulnerable demo (for educational comparison)

### Attack Simulation
| Attack Type | Description |
|---|---|
| Brute Force | Exhaustive character-space enumeration |
| Dictionary | Wordlist-based credential attacks |
| Hybrid | Dictionary + rule mutation combinations |
| Rule-Based | Smart password transformation rules |
| Credential Stuffing | Leaked credential replay simulation |
| Rainbow Table | Precomputed hash lookup attacks |

### Real-Time Risk Engine
- Per-user risk scoring (0-100) with configurable thresholds
- Tracks failed logins, attack detection, time-of-day anomalies
- Automatic policy escalation based on risk score

### Security Operations Center (SOC)
- Live dashboard with attack timeline and alert feed
- Alert management with severity filtering (CRITICAL / HIGH / MEDIUM / LOW / INFO)
- Per-user security profiles with risk history
- Analytics and experiment runner

### ZKP Lab
- Interactive step-by-step Zero-Knowledge Proof simulation
- Client/Server panel visualization with cryptographic math
- Protocol math explanation, security property analysis
- Comparison table vs traditional authentication

---

## Quick Start

### Prerequisites
- Python 3.8+
- Node.js 18+ (for ZKP demo)

### Install and Run

```bash
# Install Python dependencies
pip install flask bcrypt

# (Optional) Install Node deps for ZKP demo
cd zkp && npm install && cd ..

# Start the platform
python app.py
```

The app starts on http://localhost:5000
The ZKP demo auto-starts on http://localhost:3000

---

## Navigation

| URL | Description |
|---|---|
| /login | Login page with adaptive auth panel |
| /register | Register with password strength meter |
| /security_dashboard | SOC Dashboard (live metrics) |
| /attack_lab | Run all attack simulations |
| /analytics_page | Full analytics and charts |
| /experiments | Run controlled experiments |
| /comparison | Compare auth methods side-by-side |
| /zkp_lab | ZKP simulation and explanation |
| /alerts_page | Security alert center |
| /profile?username=alice | User security profile |

---

## REST API

| Endpoint | Method | Description |
|---|---|---|
| /api/security/dashboard | GET | Full platform metrics |
| /api/security/events | GET | Security event log |
| /api/security/alerts | GET | Active/all alerts |
| /api/security/alerts/id/acknowledge | POST | Acknowledge alert |
| /api/security/alerts/clear | POST | Clear all alerts |
| /api/security/risk/username | GET | User risk profile |
| /api/security/analytics | GET | Analytics data |
| /api/security/export/csv | GET | Export events as CSV |
| /api/security/export/json | GET | Export events as JSON |
| /api/security/prediction | POST | ML attack prediction |
| /api/auth/adaptive_login | POST | Adaptive login endpoint |
| /api/auth/reset_risk | POST | Reset risk state |
| /api/attack/start | POST | Start background attack |
| /api/attack/status | GET | Attack status |
| /api/attack/log | GET | Attack log |
| /api/zkp/status | GET | ZKP service status |

---

## Default Test Users

| Username | Password |
|---|---|
| alice | password123 |
| bob | admin123 |
| charlie | qwerty |
| dave | 123456 |
| eve | sunshine |
| guest | guest |

---

## Project Structure

```
.
app.py                    - Flask application (all routes, attack simulations)
security_logger.py        - Event logging to security.db
risk_engine.py            - Risk scoring and session tracking
adaptive_auth.py          - Adaptive authentication decisions
alert_engine.py           - Security alert generation and management
analytics.py              - Analytics aggregation
attack_predictor.py       - ML-based attack prediction
loginSimulator/
  db/
    traditional.db        - bcrypt user database
    simulation_plaintext.db  - plaintext (vuln demo)
  templates/              - All HTML templates
    login.html
    register.html
    security_dashboard.html
    attack_lab.html
    analytics.html
    experiments.html
    comparison.html
    zkp_lab.html
    alerts.html
    user_profile.html
zkp/                      - Next.js ZKP demo app
  app/
    page.tsx              - ZKP client-side logic
```

---

## Educational Purpose

This platform is designed for cybersecurity education:
- WARNING: All attack simulations run locally against test accounts only
- WARNING: ZKP is an educational simulation, not a formally audited cryptographic protocol
- WARNING: The SQL injection demo exists to show why parameterized queries matter
- WARNING: Do not deploy this publicly without a thorough security review
