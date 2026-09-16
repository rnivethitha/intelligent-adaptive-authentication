"""
app.py
------
Intelligent Adaptive Authentication & Threat Intelligence Platform
Flask backend — enhanced from the original Password Attack Simulator.

PRESERVED FUNCTIONALITY:
    ✅  Traditional password authentication (bcrypt)
    ✅  ZKP-inspired Next.js frontend (auto-started on port 3000)
    ✅  Dictionary attack simulation
    ✅  Brute-force attack simulation
    ✅  Hybrid attack simulation
    ✅  Rule-based attack simulation
    ✅  Credential stuffing simulation
    ✅  Rainbow table simulation
    ✅  SQL injection demonstration
    ✅  SQLite databases (traditional.db, simulation_plaintext.db)
    ✅  Terminal attack output
    ✅  All existing routes (/login, /register, /dashboard, /logout,
        /login_vulnerable, /simulate_attack)

NEW FUNCTIONALITY:
    ✨  Security event logging (security_logger.py → security.db)
    ✨  Real-time risk engine (risk_engine.py)
    ✨  Adaptive authentication (adaptive_auth.py)
    ✨  Security alert engine (alert_engine.py)
    ✨  Analytics (analytics.py)
    ✨  Attack prediction (attack_predictor.py)
    ✨  SOC-style Security Dashboard (/security_dashboard)
    ✨  Attack Lab (/attack_lab)
    ✨  Analytics page (/analytics_page)
    ✨  Experiments page (/experiments)
    ✨  Comparison page (/comparison)
    ✨  ZKP Lab (/zkp_lab)
    ✨  Alerts page (/alerts_page)
    ✨  User Profile page (/profile)
    ✨  REST API  /api/security/*  /api/auth/*
"""

import sqlite3
import bcrypt
import hashlib
import random
import string
import time
import threading
import subprocess
import os
import sys
import socket
import json
import csv
import io
from datetime import datetime
from flask import (Flask, request, render_template, jsonify,
                   session, redirect, url_for, Response)

# ── New modules ───────────────────────────────────────────────────────────────
import security_logger as sl
from risk_engine      import (evaluate_risk, update_session_on_login,
                               set_attack_type, reset_session, reset_global,
                               get_session_context, calculate_risk)
from adaptive_auth    import (adaptive_login_decision, is_protection_active,
                               reset_protection, get_auth_policy)
from alert_engine     import (on_login_attempt, on_attack_detected,
                               on_risk_change, on_adaptive_decision,
                               on_protection_activated,
                               get_active_alerts, get_all_alerts,
                               acknowledge_alert, clear_alerts)
from analytics        import get_full_analytics, run_experiment
from attack_predictor import predict, get_ml_status

# ── Absolute paths ────────────────────────────────────────────────────────────
SCRIPT_DIR     = os.path.dirname(os.path.abspath(__file__))
LOGIN_SIM_DIR  = os.path.join(SCRIPT_DIR, 'loginSimulator')
DB_TRADITIONAL = os.path.join(LOGIN_SIM_DIR, 'db', 'traditional.db')
DB_PLAINTEXT   = os.path.join(LOGIN_SIM_DIR, 'db', 'simulation_plaintext.db')
ZKP_DIR        = os.path.join(SCRIPT_DIR, 'zkp')

app = Flask(__name__, template_folder=os.path.join(LOGIN_SIM_DIR, 'templates'))
app.secret_key = 'demo_secret_key'

# ── Attack word lists (unchanged from original) ───────────────────────────────
BASE_WORDS = [
    "password","1234", "admin", "user", "login", "welcome", "hello", "test", "guest",
    "123456", "qwerty", "abc123", "iloveyou", "sunshine", "princess", "monkey","","password123","admin123"
]

SUFFIXES = ["123", "1", "!", "2023", "2024", "01", "@123", "1234",""]

BREACHED_CREDS = {
    "admin ": "admin",
    "alice": "password123",
    "bob": "admin123",
    "charlie": "qwerty",
    "dave": "123456",
    "eve": "sunshine",
    "guest": "guest"
}

RAINBOW_TABLE = {}
for pwd in BASE_WORDS:
    RAINBOW_TABLE[hashlib.sha256(pwd.encode()).hexdigest()] = pwd
for word in BASE_WORDS:
    for suf in SUFFIXES:
        pwd = word + suf
        RAINBOW_TABLE[hashlib.sha256(pwd.encode()).hexdigest()] = pwd

# ── Live attack status (shared across threads) ────────────────────────────────
_attack_lock   = threading.Lock()
_attack_status = {
    'running':      False,
    'attack_type':  None,
    'username':     None,
    'attempts':     0,
    'success':      False,
    'log_lines':    [],   # last 200 lines for live console
    'run_id':       None,
    'risk_before':  0,
    'risk_peak':    0,
    'risk_during':  0,
    'start_time':   None,
    'end_time':     None,
    'detection_time': None,
    'adaptive_response': None,
}

def _atk_log(line):
    """Append a line to the live attack log and print to terminal."""
    print(line)
    with _attack_lock:
        _attack_status['log_lines'].append(f"[{datetime.now().strftime('%H:%M:%S')}] {line}")
        if len(_attack_status['log_lines']) > 200:
            _attack_status['log_lines'] = _attack_status['log_lines'][-200:]

def _atk_set(**kwargs):
    with _attack_lock:
        _attack_status.update(kwargs)

def _atk_inc_attempts():
    with _attack_lock:
        _attack_status['attempts'] += 1
        return _attack_status['attempts']

def _current_risk():
    ctx = get_session_context('__global__')
    return calculate_risk(ctx)['risk_score']


# ── DB initialisation ─────────────────────────────────────────────────────────
def init_dbs():
    conn = sqlite3.connect(DB_TRADITIONAL)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password_hash TEXT)''')
    default_users = [
        ("admin", "admin"),
        ("alice", "password123"),
        ("bob", "admin123"),
        ("charlie", "qwerty"),
        ("dave", "123456"),
        ("eve", "sunshine"),
        ("guest", "guest")
    ]
    for username, password in default_users:
        pwd_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
        c.execute("INSERT OR IGNORE INTO users (username, password_hash) VALUES (?, ?)",
                  (username, pwd_hash))
    conn.commit()
    conn.close()

    conn = sqlite3.connect(DB_PLAINTEXT)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS plaintext (username TEXT PRIMARY KEY, password TEXT)''')
    for username, password in default_users:
        c.execute("INSERT OR IGNORE INTO plaintext (username, password) VALUES (?, ?)",
                  (username, password))
    conn.commit()
    conn.close()

init_dbs()


# ── Plaintext helpers (unchanged) ─────────────────────────────────────────────
def save_plaintext(username, password):
    conn = sqlite3.connect(DB_PLAINTEXT)
    c = conn.cursor()
    c.execute("INSERT OR REPLACE INTO plaintext (username, password) VALUES (?, ?)",
              (username, password))
    conn.commit()
    conn.close()

def get_plaintext(username):
    conn = sqlite3.connect(DB_PLAINTEXT)
    c = conn.cursor()
    c.execute("SELECT password FROM plaintext WHERE username = ?", (username,))
    row = c.fetchone()
    conn.close()
    return row[0] if row else None

def register_user(username, password):
    save_plaintext(username, password)
    pwd_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
    conn = sqlite3.connect(DB_TRADITIONAL)
    c = conn.cursor()
    try:
        c.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                  (username, pwd_hash))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return False, "Username already exists."
    conn.close()
    return True, "Registration successful"

def get_password_strength(password):
    """Returns 'WEAK', 'MEDIUM', or 'STRONG' for risk scoring."""
    score = 0
    if len(password) >= 8:   score += 1
    if len(password) >= 12:  score += 1
    if any(c.isupper() for c in password): score += 1
    if any(c.isdigit() for c in password): score += 1
    if any(c in '!@#$%^&*().,?' for c in password): score += 1
    if score <= 1: return 'WEAK'
    if score <= 3: return 'MEDIUM'
    return 'STRONG'


# ── ATTACK FUNCTIONS (core logic unchanged; wrapped with telemetry) ───────────

def simulate_dictionary_attack_crack(username, run_id=None):
    real_password = get_plaintext(username)
    if not real_password:
        _atk_log(f"[DICTIONARY] ❌ No data for user '{username}'")
        return False
    _atk_log(f"\n[DICTIONARY ATTACK] Target: '{username}'")
    set_attack_type('dictionary')
    found = False
    for i, guess in enumerate(BASE_WORDS, 1):
        _atk_log(f"[DICTIONARY] {i}: '{guess}'")
        n = _atk_inc_attempts()
        risk = _current_risk()
        _atk_set(risk_during=risk, risk_peak=max(_attack_status['risk_peak'], risk))
        time.sleep(0.08)
        sl.log_attack_event(username, 'dictionary', n, f"candidate_{i}",
                            guess == real_password, risk, run_id=run_id)
        if guess == real_password:
            _atk_log(f"\n🔥 SUCCESS! Dictionary cracked '{username}': '<redacted>'")
            found = True
            _atk_set(success=True)
            break
    if not found:
        _atk_log(f"\n[DICTIONARY] Failed for '{username}'")
    return found


def simulate_brute_force_crack(username, max_length=5, run_id=None):
    real_password = get_plaintext(username)
    if not real_password:
        _atk_log(f"[BRUTE] ❌ No data for user '{username}'")
        return False
    if len(real_password) > max_length:
        _atk_log(f"[BRUTE] ❌ Password too long ({len(real_password)} > {max_length})")
        return False

    chars = string.ascii_lowercase + string.ascii_uppercase + string.digits
    from itertools import product
    _atk_log(f"\n[BRUTE-FORCE] Target: '{username}' | Length: {len(real_password)}")
    set_attack_type('brute_force')
    found = False
    for length in range(1, len(real_password) + 1):
        for guess_tuple in product(chars, repeat=length):
            guess = ''.join(guess_tuple)
            n = _atk_inc_attempts()
            if n % 200 == 0:
                risk = _current_risk()
                _atk_set(risk_during=risk, risk_peak=max(_attack_status['risk_peak'], risk))
                _atk_log(f"[BRUTE] Attempts: {n}, current: {guess}")
                sl.log_attack_event(username, 'brute_force', n, f"len{length}_{guess[:8]}",
                                    guess == real_password, risk, run_id=run_id)
            if guess == real_password:
                _atk_log(f"\n🔥 SUCCESS! Brute-forced '{username}' in {n} attempts")
                found = True
                _atk_set(success=True)
                # log final event
                risk = _current_risk()
                sl.log_attack_event(username, 'brute_force', n, 'MATCH',
                                    True, risk, run_id=run_id)
                break
        if found:
            break
    if not found:
        _atk_log(f"\n[BRUTE] Failed for '{username}'")
    return found


def simulate_hybrid_attack_crack(username, run_id=None):
    real_password = get_plaintext(username)
    if not real_password:
        _atk_log(f"[HYBRID] ❌ No data for '{username}'")
        return False
    _atk_log(f"\n[HYBRID ATTACK] Target: '{username}'")
    set_attack_type('hybrid')
    found = False
    for word in BASE_WORDS:
        for suffix in SUFFIXES:
            for candidate in [word + suffix, word.capitalize() + suffix]:
                n = _atk_inc_attempts()
                _atk_log(f"[HYBRID] {n}: '{candidate}'")
                risk = _current_risk()
                _atk_set(risk_during=risk, risk_peak=max(_attack_status['risk_peak'], risk))
                time.sleep(0.06)
                sl.log_attack_event(username, 'hybrid', n, candidate[:16],
                                    candidate == real_password, risk, run_id=run_id)
                if candidate == real_password:
                    _atk_log(f"\n🔥 SUCCESS! Hybrid cracked '{username}'")
                    found = True
                    _atk_set(success=True)
                    break
            if found: break
        if found: break
    if not found:
        _atk_log(f"\n[HYBRID] Failed for '{username}'")
    return found


def apply_rules(word):
    mutations = set()
    mutations.add(word)
    mutations.add(word + "1")
    mutations.add(word.capitalize())
    mutations.add(word.upper())
    mutations.add(word.replace('a', '@').replace('s', '$').replace('e', '3'))
    mutations.add(word + "!")
    mutations.add(word + "123")
    return list(mutations)


def simulate_rule_attack_crack(username, run_id=None):
    real_password = get_plaintext(username)
    if not real_password:
        _atk_log(f"[RULE] ❌ No data for '{username}'")
        return False
    _atk_log(f"\n[RULE-BASED ATTACK] Target: '{username}'")
    set_attack_type('rule_based')
    found = False
    for word in BASE_WORDS:
        guesses = apply_rules(word)
        for guess in guesses:
            n = _atk_inc_attempts()
            _atk_log(f"[RULE] {n}: '{guess}'")
            risk = _current_risk()
            _atk_set(risk_during=risk, risk_peak=max(_attack_status['risk_peak'], risk))
            time.sleep(0.08)
            sl.log_attack_event(username, 'rule_based', n, guess[:16],
                                guess == real_password, risk, run_id=run_id)
            if guess == real_password:
                _atk_log(f"\n🔥 SUCCESS! Rule-based cracked '{username}'")
                found = True
                _atk_set(success=True)
                break
        if found: break
    if not found:
        _atk_log(f"\n[RULE] Failed for '{username}'")
    return found


def simulate_credential_stuffing(username, run_id=None):
    real_password = get_plaintext(username)
    if not real_password:
        _atk_log(f"[STUFFING] ❌ No data for '{username}'")
        return False
    _atk_log(f"\n[CREDENTIAL STUFFING] Target: '{username}'")
    set_attack_type('credential_stuffing')
    found = False
    if username in BREACHED_CREDS:
        guess = BREACHED_CREDS[username]
        n = _atk_inc_attempts()
        _atk_log(f"[STUFFING] Trying breached credential for '{username}'")
        risk = _current_risk()
        _atk_set(risk_during=risk, risk_peak=max(_attack_status['risk_peak'], risk))
        time.sleep(0.3)
        sl.log_attack_event(username, 'credential_stuffing', n, 'BREACHED_CRED',
                            guess == real_password, risk, run_id=run_id)
        if guess == real_password:
            _atk_log(f"\n🔥 SUCCESS! Credential stuffing worked on '{username}'")
            found = True
            _atk_set(success=True)
    if not found:
        _atk_log(f"\n[STUFFING] No match in breached DB for '{username}'")
    return found


def simulate_rainbow_attack_crack(username, run_id=None):
    real_password = get_plaintext(username)
    if not real_password:
        _atk_log(f"[RAINBOW] ❌ No data for '{username}'")
        return False
    pwd_hash = hashlib.sha256(real_password.encode()).hexdigest()
    _atk_log(f"\n[RAINBOW TABLE] Target hash: {pwd_hash[:12]}...")
    set_attack_type('rainbow')
    n = _atk_inc_attempts()
    risk = _current_risk()
    _atk_set(risk_during=risk, risk_peak=max(_attack_status['risk_peak'], risk))
    if pwd_hash in RAINBOW_TABLE:
        _atk_log(f"\n🔥 SUCCESS! Rainbow table cracked the hash!")
        _atk_set(success=True)
        sl.log_attack_event(username, 'rainbow', n, 'HASH_MATCH',
                            True, risk, run_id=run_id)
        return True
    else:
        _atk_log(f"\n[RAINBOW] Hash not found in table")
        sl.log_attack_event(username, 'rainbow', n, 'HASH_MISS',
                            False, risk, run_id=run_id)
        return False


# ── Original Routes (PRESERVED EXACTLY) ──────────────────────────────────────

@app.route('/')
def index():
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        if not username or not password:
            return render_template('register.html', error="Both fields required.")
        if len(password) < 3:
            return render_template('register.html', error="Password too short.")
        strength = get_password_strength(password)
        success, msg = register_user(username, password)
        if success:
            sl.log_auth_event(username, 'register', True, risk_score=0,
                              auth_method='NORMAL')
            return render_template('register.html', success=msg,
                                   strength=strength)
        return render_template('register.html', error=msg)
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    # ── Compute current risk & adaptive policy ────────────────────────────────
    session_key = session.get('session_id', request.remote_addr or '__global__')
    risk_result = evaluate_risk('__global__')
    policy      = adaptive_login_decision(risk_result)
    protection  = is_protection_active()

    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        start_t  = time.time()

        conn = sqlite3.connect(DB_TRADITIONAL)
        c = conn.cursor()
        c.execute("SELECT password_hash FROM users WHERE username=?", (username,))
        row = c.fetchone()
        conn.close()

        latency_ms = (time.time() - start_t) * 1000
        prev_score = risk_result['risk_score']

        if row and bcrypt.checkpw(password.encode(), row[0]):
            # SUCCESS
            session['user'] = username
            update_session_on_login('__global__', username, True)
            new_risk = evaluate_risk('__global__')
            sl.log_auth_event(username, 'login_success', True,
                              risk_score=new_risk['risk_score'],
                              risk_level=new_risk['risk_level'],
                              auth_method=policy['policy'],
                              execution_time_ms=latency_ms)
            sl.log_risk_change(username, new_risk['risk_score'],
                               new_risk['risk_level'], new_risk['reasons'],
                               policy['policy'], 'login_success')
            on_login_attempt(username, True,
                             get_session_context('__global__')['failed_attempts'],
                             new_risk['risk_score'])
            return redirect(url_for('security_dashboard'))
        else:
            # FAILURE
            update_session_on_login('__global__', username, False)
            new_risk = evaluate_risk('__global__')
            fa_count = get_session_context('__global__')['failed_attempts']
            sl.log_auth_event(username, 'login_failure', False,
                              risk_score=new_risk['risk_score'],
                              risk_level=new_risk['risk_level'],
                              auth_method=policy['policy'],
                              execution_time_ms=latency_ms)
            sl.log_risk_change(username, new_risk['risk_score'],
                               new_risk['risk_level'], new_risk['reasons'],
                               policy['policy'], 'login_failure')
            on_login_attempt(username, False, fa_count, new_risk['risk_score'])
            on_risk_change(new_risk['risk_score'], username, prev_score)

            # Update adaptive policy after failure
            new_policy = adaptive_login_decision(new_risk)
            on_adaptive_decision(new_policy['policy'], username,
                                  new_risk['risk_score'])
            if new_policy['policy'] == 'ZKP' and prev_score < 80:
                sl.log_adaptive_decision(username, new_risk['risk_score'],
                                         new_risk['risk_level'], 'ZKP',
                                         new_risk['reasons'], 'auto')
            if new_policy['protection_active'] and not protection['active']:
                on_protection_activated(new_policy['seconds_left'],
                                        username, new_risk['risk_score'])

            return render_template('login.html',
                                   error="Invalid credentials.",
                                   risk=new_risk,
                                   policy=new_policy)

    return render_template('login.html', risk=risk_result, policy=policy,
                           protection=protection)


@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('login'))
    return redirect(url_for('security_dashboard'))


@app.route('/logout')
def logout():
    user = session.get('user')
    if user:
        sl.log_auth_event(user, 'logout', True)
    session.clear()
    return redirect(url_for('login'))


# ── Vulnerable Login (SQL Injection Demo — unchanged) ─────────────────────────
@app.route('/login_vulnerable', methods=['GET', 'POST'])
def login_vulnerable():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        query = f"SELECT username FROM users WHERE username = '{username}' AND password_hash = '{password}'"
        print(f"\n[SQLi DEMO] Query: {query}")

        # Log SQL injection attempt
        risk_result = evaluate_risk('__global__')
        set_attack_type('sql_injection')
        on_attack_detected('sql_injection', username, risk_result['risk_score'])
        sl.log_auth_event(username, 'sql_injection_attempt', False,
                          risk_score=risk_result['risk_score'],
                          metadata={'query_preview': query[:80]})

        conn = sqlite3.connect(DB_TRADITIONAL)
        c = conn.cursor()
        try:
            c.execute(query)
            result = c.fetchone()
        except Exception as e:
            print(f"[SQLi ERROR] {e}")
            return render_template('login_vulnerable.html', error=f"SQL Error: {e}")
        conn.close()
        if result:
            print(f"[SQLi SUCCESS] Logged in as: {result[0]}")
            return f"<h2>🚨 Logged in as: {result[0]}</h2><a href='/login_vulnerable'>Back</a>"
        else:
            return render_template('login_vulnerable.html', error="Login failed")
    return render_template('login_vulnerable.html')


# ── Attack Simulation (ORIGINAL route preserved + telemetry added) ─────────────
@app.route('/simulate_attack', methods=['POST'])
def simulate_attack():
    data        = request.json
    username    = data.get('username', '').strip()
    attack_type = data.get('attack_type')

    if not username:
        return jsonify({"result": "❌ Username is required."})

    conn = sqlite3.connect(DB_TRADITIONAL)
    c = conn.cursor()
    c.execute("SELECT 1 FROM users WHERE username=?", (username,))
    exists = c.fetchone() is not None
    conn.close()

    if not exists:
        return jsonify({"result": f"❌ User '{username}' not found."})

    def run_attack():
        if attack_type == 'dictionary':
            simulate_dictionary_attack_crack(username)
        elif attack_type == 'brute_force':
            simulate_brute_force_crack(username, max_length=5)
        elif attack_type == 'hybrid':
            simulate_hybrid_attack_crack(username)
        elif attack_type == 'rule_based':
            simulate_rule_attack_crack(username)
        elif attack_type == 'credential_stuffing':
            simulate_credential_stuffing(username)
        elif attack_type == 'rainbow':
            simulate_rainbow_attack_crack(username)
        else:
            print(f"[ATTACK] Unknown type: {attack_type}")

    threading.Thread(target=run_attack, daemon=True).start()
    return jsonify({"result": f"🚀 Simulating {attack_type.replace('_', ' ')} on '{username}'... Check terminal!"})


# ══════════════════════════════════════════════════════════════════════════════
# NEW PAGE ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/security_dashboard')
def security_dashboard():
    return render_template('security_dashboard.html')


@app.route('/attack_lab')
def attack_lab():
    return render_template('attack_lab.html')


@app.route('/analytics_page')
def analytics_page():
    return render_template('analytics.html')


@app.route('/experiments')
def experiments():
    return render_template('experiments.html')


@app.route('/comparison')
def comparison():
    return render_template('comparison.html')


@app.route('/zkp_lab')
def zkp_lab():
    return render_template('zkp_lab.html')


@app.route('/alerts_page')
def alerts_page():
    return render_template('alerts.html')


@app.route('/profile')
def profile():
    # Allow ?username= for demo access, fallback to session, then 'demo_user'
    username = request.args.get('username') or session.get('user', 'demo_user')
    return render_template('user_profile.html', username=username)


# ══════════════════════════════════════════════════════════════════════════════
# REST API — Security Dashboard
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/api/security/dashboard')
def api_dashboard():
    risk_result = evaluate_risk('__global__')
    policy      = get_auth_policy(risk_result['risk_score'])
    protection  = is_protection_active()
    alerts      = get_active_alerts()
    metrics     = sl.get_login_metrics()
    atk_metrics = sl.get_attack_metrics()
    ctx         = get_session_context('__global__')
    prediction  = predict(ctx)

    # Determine current threat
    threat = 'None'
    atk_type = risk_result.get('attack_type', 'none')
    if atk_type and atk_type != 'none':
        threat = atk_type.replace('_', ' ').title()

    # Security status
    risk_score = risk_result['risk_score']
    if risk_score >= 80:   status = 'CRITICAL'
    elif risk_score >= 60: status = 'HIGH RISK'
    elif risk_score >= 30: status = 'WARNING'
    elif risk_score >= 10: status = 'MONITORING'
    else:                  status = 'SAFE'

    return jsonify({
        'risk_score':    risk_result['risk_score'],
        'risk_level':    risk_result['risk_level'],
        'reasons':       risk_result['reasons'],
        'contributors':  risk_result.get('contributors', {}),
        'auth_policy':   policy['policy'],
        'auth_label':    policy['label'],
        'threat':        threat,
        'status':        status,
        'protection':    protection,
        'alerts':        alerts[:5],
        'alert_count':   len(alerts),
        'metrics':       metrics,
        'attack_metrics': atk_metrics,
        'prediction':    prediction,
        'ml_status':     get_ml_status(),
        'attack_status': _get_attack_status_snapshot(),
    })


@app.route('/api/security/events')
def api_events():
    limit = int(request.args.get('limit', 50))
    event_type = request.args.get('type')
    events = sl.get_recent_events(limit=limit, event_type=event_type)
    return jsonify({'events': events, 'count': len(events)})


@app.route('/api/security/alerts')
def api_alerts():
    all_flag = request.args.get('all', 'false').lower() == 'true'
    alerts = get_all_alerts() if all_flag else get_active_alerts()
    return jsonify({'alerts': alerts, 'count': len(alerts)})


@app.route('/api/security/alerts/<alert_id>/acknowledge', methods=['POST'])
def api_acknowledge_alert(alert_id):
    ok = acknowledge_alert(alert_id)
    return jsonify({'success': ok})


@app.route('/api/security/alerts/clear', methods=['POST'])
def api_clear_alerts():
    clear_alerts()
    return jsonify({'success': True})


@app.route('/api/security/risk/<username>')
def api_user_risk(username):
    profile = sl.get_user_profile(username)
    history = sl.get_risk_history(username=username, limit=50)
    return jsonify({'profile': profile, 'history': history})


@app.route('/api/security/timeline')
def api_timeline():
    events = sl.get_timeline_events(limit=50)
    return jsonify({'timeline': events})


@app.route('/api/security/analytics')
def api_analytics():
    return jsonify(get_full_analytics())


# ── Attack Lab API ────────────────────────────────────────────────────────────

@app.route('/api/security/attack/start', methods=['POST'])
def api_attack_start():
    data        = request.json or {}
    username    = data.get('username', '').strip()
    attack_type = data.get('attack_type', '')
    speed       = data.get('speed', 'normal')   # fast | normal | slow

    if not username or not attack_type:
        return jsonify({'error': 'username and attack_type required'}), 400

    # Check user exists
    conn = sqlite3.connect(DB_TRADITIONAL)
    c = conn.cursor()
    c.execute("SELECT 1 FROM users WHERE username=?", (username,))
    exists = c.fetchone() is not None
    conn.close()
    if not exists:
        return jsonify({'error': f"User '{username}' not found"}), 404

    with _attack_lock:
        if _attack_status['running']:
            return jsonify({'error': 'An attack is already running'}), 409

    # Reset status
    risk_before = evaluate_risk('__global__')['risk_score']
    run_id      = sl.start_attack_run(attack_type, username, risk_before)

    with _attack_lock:
        _attack_status.update({
            'running':    True,
            'attack_type': attack_type,
            'username':   username,
            'attempts':   0,
            'success':    False,
            'log_lines':  [],
            'run_id':     run_id,
            'risk_before': risk_before,
            'risk_peak':  risk_before,
            'risk_during': risk_before,
            'start_time': time.time(),
            'end_time':   None,
            'detection_time': None,
            'adaptive_response': None,
        })

    on_attack_detected(attack_type, username, risk_before)

    def run_it():
        try:
            fn_map = {
                'dictionary':          simulate_dictionary_attack_crack,
                'brute_force':         lambda u: simulate_brute_force_crack(u, max_length=4, run_id=run_id),
                'hybrid':              simulate_hybrid_attack_crack,
                'rule_based':          simulate_rule_attack_crack,
                'credential_stuffing': simulate_credential_stuffing,
                'rainbow':             simulate_rainbow_attack_crack,
            }
            fn = fn_map.get(attack_type)
            if fn:
                if attack_type == 'brute_force':
                    found = fn(username)
                else:
                    found = fn(username, run_id=run_id)
            else:
                found = False
                _atk_log(f"[ATTACK] Unknown type: {attack_type}")

            risk_after = evaluate_risk('__global__')['risk_score']
            policy     = get_auth_policy(risk_after)

            with _attack_lock:
                _attack_status['running']          = False
                _attack_status['end_time']         = time.time()
                _attack_status['adaptive_response']= policy['policy']

            sl.finish_attack_run(
                run_id,
                total_attempts   = _attack_status['attempts'],
                success          = _attack_status['success'],
                risk_peak        = _attack_status['risk_peak'],
                risk_after       = risk_after,
                detection_time_ms= 0,
                adaptive_response= policy['policy'],
            )
            on_adaptive_decision(policy['policy'], username, risk_after)

        except Exception as ex:
            _atk_log(f"[ERROR] Attack failed: {ex}")
            with _attack_lock:
                _attack_status['running'] = False

    threading.Thread(target=run_it, daemon=True).start()
    return jsonify({'run_id': run_id, 'status': 'started'})


@app.route('/api/security/attack/status')
def api_attack_status():
    return jsonify(_get_attack_status_snapshot())


def _get_attack_status_snapshot():
    with _attack_lock:
        snap = dict(_attack_status)
    # Calculate live risk
    snap['current_risk'] = evaluate_risk('__global__')['risk_score']
    snap['current_policy'] = get_auth_policy(snap['current_risk'])['policy']
    return snap


@app.route('/api/security/attack/log')
def api_attack_log():
    with _attack_lock:
        lines = list(_attack_status['log_lines'])
    return jsonify({'lines': lines})


# ── Adaptive Login API ────────────────────────────────────────────────────────

@app.route('/api/auth/adaptive-login', methods=['POST'])
def api_adaptive_login():
    data     = request.json or {}
    username = data.get('username', '').strip()
    password = data.get('password', '')

    risk_result = evaluate_risk('__global__')
    policy      = adaptive_login_decision(risk_result, username)

    conn = sqlite3.connect(DB_TRADITIONAL)
    c = conn.cursor()
    c.execute("SELECT password_hash FROM users WHERE username=?", (username,))
    row = c.fetchone()
    conn.close()

    success = bool(row and bcrypt.checkpw(password.encode(), row[0]))
    update_session_on_login('__global__', username, success)

    new_risk = evaluate_risk('__global__')
    sl.log_auth_event(username, 'login_success' if success else 'login_failure',
                      success, risk_score=new_risk['risk_score'],
                      auth_method=policy['policy'])
    sl.log_risk_change(username, new_risk['risk_score'],
                       new_risk['risk_level'], new_risk['reasons'],
                       policy['policy'], 'adaptive_login')

    on_login_attempt(username, success,
                     get_session_context('__global__')['failed_attempts'],
                     new_risk['risk_score'])
    on_adaptive_decision(policy['policy'], username, new_risk['risk_score'])

    return jsonify({
        'success':      success,
        'policy':       policy,
        'risk':         new_risk,
        'message':      'Authenticated' if success else 'Authentication failed',
    })


# ── Risk Management API ───────────────────────────────────────────────────────

@app.route('/api/security/reset', methods=['POST'])
def api_reset_risk():
    """Admin/demo reset — clears risk state and temporary protection."""
    reset_session('__global__')
    reset_protection()
    return jsonify({'success': True, 'message': 'Risk state and protection reset'})


@app.route('/api/security/prediction')
def api_prediction():
    ctx = get_session_context('__global__')
    prediction = predict(ctx)
    ml_status  = get_ml_status()
    return jsonify({'prediction': prediction, 'ml_status': ml_status, 'context': ctx})


# ── Export API ────────────────────────────────────────────────────────────────

@app.route('/api/security/export/csv')
def api_export_csv():
    events = sl.get_recent_events(limit=1000)
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=[
        'timestamp_str','username','event_type','attack_type',
        'attempt_number','risk_score','risk_level','authentication_method',
        'success','execution_time_ms','detection_status'
    ])
    writer.writeheader()
    for e in events:
        writer.writerow({k: e.get(k, '') for k in writer.fieldnames})
    output.seek(0)
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=security_events.csv'}
    )


@app.route('/api/security/export/json')
def api_export_json():
    events = sl.get_recent_events(limit=1000)
    return Response(
        json.dumps({'events': events, 'exported_at': datetime.now().isoformat()},
                   indent=2),
        mimetype='application/json',
        headers={'Content-Disposition': 'attachment; filename=security_events.json'}
    )


# ── Experiments API ───────────────────────────────────────────────────────────

@app.route('/api/security/experiments/run', methods=['POST'])
def api_run_experiment():
    data        = request.json or {}
    username    = data.get('username', 'alice')
    num_attempts= min(int(data.get('num_attempts', 50)), 200)
    attack_type = data.get('attack_type')
    result      = run_experiment(username, num_attempts, attack_type)
    return jsonify(result)


# ── ZKP Auto-redirect info ────────────────────────────────────────────────────

@app.route('/api/security/zkp-status')
def api_zkp_status():
    risk_result = evaluate_risk('__global__')
    policy      = get_auth_policy(risk_result['risk_score'])
    return jsonify({
        'zkp_required': policy['policy'] == 'ZKP',
        'zkp_url':      'http://localhost:3000',
        'risk_score':   risk_result['risk_score'],
        'policy':       policy['policy'],
    })


# ══════════════════════════════════════════════════════════════════════════════
# ZKP / Next.js Process Management (unchanged from original)
# ══════════════════════════════════════════════════════════════════════════════

def is_port_open(host, port, timeout=1):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (ConnectionRefusedError, socket.timeout, OSError):
        return False


def start_zkp_app():
    this_dir = SCRIPT_DIR
    zkp_dir  = ZKP_DIR
    if not os.path.isdir(zkp_dir):
        print("[ZKP] ERROR  zkp folder not found at: " + zkp_dir)
        sys.exit(1)
    print("[ZKP] Installing npm dependencies...")
    npm = 'npm.cmd' if sys.platform == 'win32' else 'npm'
    try:
        subprocess.run([npm, 'install'], cwd=zkp_dir,
                       capture_output=False, check=True)
    except FileNotFoundError:
        print("[ZKP] ERROR  'npm' not found.")
        sys.exit(1)
    except subprocess.CalledProcessError as exc:
        print(f"[ZKP] ERROR  npm install failed with exit code {exc.returncode}.")
        sys.exit(1)
    print("[ZKP] Starting Next.js dev server on http://localhost:3000 ...")
    zkp_proc = subprocess.Popen(
        [npm, 'run', 'dev', '--', '-p', '3000'],
        cwd=zkp_dir,
    )
    return zkp_proc


def wait_for_service(host, port, label, timeout=90, interval=2):
    deadline = time.time() + timeout
    print(f"[WAIT] Waiting for {label} on {host}:{port} ...", end='', flush=True)
    while time.time() < deadline:
        if is_port_open(host, port):
            print(f"  OK  {label} is ready!")
            return True
        print('.', end='', flush=True)
        time.sleep(interval)
    print(f"\n[WAIT] ERROR  {label} did not start within {timeout}s.")
    return False


# ══════════════════════════════════════════════════════════════════════════════
# Entry Point
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == '__main__':
    print("=" * 60)
    print("[*] INTELLIGENT ADAPTIVE AUTHENTICATION & THREAT INTELLIGENCE PLATFORM")
    print("[+] Enhanced Password Attack Simulator")
    print("=" * 60 + "\n")

    zkp_process = start_zkp_app()

    if not wait_for_service('localhost', 3000, 'ZKP Next.js app', timeout=120):
        print("[STARTUP] ERROR  Aborting - ZKP app failed to start.")
        zkp_process.terminate()
        sys.exit(1)

    print("[STARTUP] OK  Both services started.")
    print("[STARTUP] Flask        -> http://localhost:5000")
    print("[STARTUP] Dashboard    -> http://localhost:5000/security_dashboard")
    print("[STARTUP] Attack Lab   -> http://localhost:5000/attack_lab")
    print("[STARTUP] ZKP          -> http://localhost:3000")
    print("=" * 60 + "\n")

    try:
        app.run(debug=True, use_reloader=False)
    finally:
        print("\n[SHUTDOWN] Stopping ZKP Next.js app...")
        zkp_process.terminate()
        try:
            zkp_process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            zkp_process.kill()
        print("[SHUTDOWN] Done.")