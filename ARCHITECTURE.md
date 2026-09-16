# Architecture Overview — Adaptive Authentication & Threat Intelligence Platform

## System Overview

```
Browser
  |
  |  HTTP (port 5000)
  v
Flask Application (app.py)
  |
  +-- Security Modules
  |     security_logger.py  --> security.db (SQLite)
  |     risk_engine.py      --> in-memory session state
  |     adaptive_auth.py    --> auth policy decisions
  |     alert_engine.py     --> alert queue
  |     analytics.py        --> aggregated metrics
  |     attack_predictor.py --> ML scoring
  |
  +-- Traditional Auth DB
  |     loginSimulator/db/traditional.db  (bcrypt hashes)
  |     loginSimulator/db/simulation_plaintext.db
  |
  +-- HTML Templates (Jinja2)
        loginSimulator/templates/*.html

Browser (ZKP Demo)
  |
  |  HTTP (port 3000)
  v
Next.js App (zkp/)
  └── zkp/app/page.tsx  (ZKP client logic - localStorage witness)
```

---

## Module Responsibilities

### app.py
- Flask app factory and configuration
- All route definitions (page routes + REST API)
- Attack simulation functions (run in background threads)
- Auto-starts Next.js ZKP process via subprocess.Popen
- Integrates all security modules via import

### security_logger.py
- SQLite schema: `security_events`, `attack_sessions`, `risk_history`
- Functions: `log_event()`, `log_attack()`, `get_login_metrics()`, `get_attack_metrics()`
- Event types: LOGIN_SUCCESS, LOGIN_FAILURE, ATTACK_DETECTED, RISK_CHANGE, AUTH_DECISION
- Threadsafe: uses sqlite3 per-call connections

### risk_engine.py
- Per-user and global risk score computation (0–100 scale)
- Tracks: consecutive failures, attack type context, time-of-day
- Session state stored in in-memory dict `_sessions` (keyed by username)
- Functions: `evaluate_risk()`, `update_session_on_login()`, `set_attack_type()`

### adaptive_auth.py
- Maps risk score to auth policy:
  - 0–29   → NORMAL
  - 30–59  → STEP-UP (additional challenge)
  - 60–79  → STRONG (enhanced credential check)
  - 80–100 → ZKP (Zero-Knowledge Proof required)
- Functions: `adaptive_login_decision()`, `get_auth_policy()`, `is_protection_active()`

### alert_engine.py
- Generates security alerts from security events
- Alert severities: CRITICAL, HIGH, MEDIUM, LOW, INFO
- In-memory queue with SQLite persistence
- Functions: `on_login_attempt()`, `on_attack_detected()`, `on_risk_change()`
- `get_active_alerts()`, `acknowledge_alert()`, `clear_alerts()`

### analytics.py
- Aggregates metrics from security.db for dashboard display
- Produces: event breakdown, attack success rates, risk distributions
- `get_full_analytics()`, `run_experiment()`

### attack_predictor.py
- Lightweight ML-based attack predictor
- Uses: login failure rate, time pattern, IP diversity (simulated), attack history
- Returns: predicted attack type + confidence score
- `predict()`, `get_ml_status()`

---

## ZKP Protocol Flow

```
CLIENT (browser / Next.js)        SERVER (Flask or Next.js API)
---------------------------------  --------------------------------
REGISTRATION
  password = user_input
  h = SHA256(password) mod P
  witness = random() mod P
  commitment = h * witness mod P
  [store witness locally]          <-- commitment sent to server
                                       server stores commitment
LOGIN
  X = random() mod P              
  proof = h * witness * X mod P   
  [send (X, proof)] -->            receive (X, proof)
                                   server_val = commitment * X mod P
                                   if server_val == proof:
                                     AUTHENTICATED
                                   else:
                                     REJECTED
```

Key property: password `h` is never transmitted. Server verifies
algebraic relationship without learning the secret.

---

## Database Schema

### traditional.db
```sql
CREATE TABLE users (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL  -- bcrypt hash
);
```

### security.db (security_logger.py)
```sql
CREATE TABLE security_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp  TEXT,
    event_type TEXT,  -- LOGIN_SUCCESS, LOGIN_FAILURE, etc.
    username   TEXT,
    ip_address TEXT,
    details    TEXT,  -- JSON blob
    risk_score REAL,
    success    INTEGER  -- 0 or 1
);

CREATE TABLE risk_history (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp        TEXT,
    username         TEXT,
    risk_score       REAL,
    risk_level       TEXT,
    recommended_auth TEXT,
    trigger          TEXT
);

CREATE TABLE attack_sessions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id      TEXT,
    attack_type TEXT,
    target_user TEXT,
    attempts    INTEGER,
    success     INTEGER,
    cracked_pw  TEXT,
    duration_s  REAL,
    timestamp   TEXT
);
```

---

## Attack Simulation Architecture

Each attack type runs as a background thread:

```
POST /api/attack/start
  -> validate params
  -> set_attack_type(username, attack_type)  [risk_engine]
  -> on_attack_detected(...)                 [alert_engine]
  -> threading.Thread(target=run_it).start()
     run_it():
       simulate_<attack>_crack(username, run_id)
         -> attempts loop
         -> on each attempt: log to security.db
         -> if cracked: log success
     _attack_status[run_id] = result

GET /api/attack/status?run_id=...
  -> return _attack_status[run_id]
```

Thread safety: `_attack_lock` (threading.Lock) guards `_attack_status` dict.

---

## REST API Response Formats

### GET /api/security/risk/<username>
```json
{
  "profile": {
    "total_events": 42,
    "failed_logins": 8,
    "avg_risk_score": 35.2,
    "last_event": "2024-01-15 14:32:11"
  },
  "history": [
    {
      "timestamp": "2024-01-15 14:32:11",
      "risk_score": 45,
      "risk_level": "MEDIUM",
      "recommended_auth": "STEP-UP",
      "trigger": "dictionary_attack"
    }
  ]
}
```

### GET /api/security/alerts
```json
{
  "alerts": [
    {
      "id": 1,
      "severity": "HIGH",
      "title": "Dictionary Attack Detected",
      "description": "Attack targeting user alice",
      "username": "alice",
      "risk_score": 65,
      "acknowledged": false,
      "created_at": "2024-01-15 14:32:11"
    }
  ]
}
```

---

## Adaptive Auth Decision Logic

```
risk_score = evaluate_risk(username)

if risk_score < 30:   policy = NORMAL   (standard login)
elif risk_score < 60: policy = STEP-UP  (MFA prompt)
elif risk_score < 80: policy = STRONG   (strict validation)
else:                 policy = ZKP      (redirect to ZKP demo)
```

The login page displays the current policy for the entered username
and shows a ZKP escalation banner if policy == ZKP.

---

## Security Considerations

- bcrypt hashing with default cost factor (12)
- Parameterized queries on all production DB calls
- The vulnerable login route (`/login_vulnerable`) uses string concatenation for educational demonstration ONLY
- Witness storage in Next.js uses localStorage — suitable for demo only
- No CSRF protection (demo environment; add Flask-WTF for production)
- Attack simulations are CPU-bound; use a production WSGI server for concurrent access
