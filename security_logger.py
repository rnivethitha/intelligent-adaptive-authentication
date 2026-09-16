"""
security_logger.py
------------------
Central interface for recording ALL security events to SQLite.
Prevents logging logic from being scattered across the application.

Tables created in security.db:
    security_events         — authentication & attack events
    security_alerts         — alert queue (with acknowledgement)
    risk_score_history      — risk score snapshots over time
    attack_runs             — per-attack-run metadata
    user_security_profiles  — per-user risk summary
"""

import sqlite3
import os
import time
import json
import uuid
from datetime import datetime

# ── Paths ────────────────────────────────────────────────────────────────────
SCRIPT_DIR   = os.path.dirname(os.path.abspath(__file__))
SECURITY_DB  = os.path.join(SCRIPT_DIR, 'loginSimulator', 'db', 'security.db')

# ── In-memory state (shared across threads) ───────────────────────────────────
_current_attack_run_id = None   # set when an attack starts


def _connect():
    """Return a SQLite connection with WAL mode for concurrent access."""
    conn = sqlite3.connect(SECURITY_DB, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_security_db():
    """Create all security tables if they do not already exist."""
    conn = _connect()
    c = conn.cursor()

    # ── security_events ───────────────────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id                  TEXT PRIMARY KEY,
            timestamp           REAL NOT NULL,
            timestamp_str       TEXT NOT NULL,
            username            TEXT,
            event_type          TEXT NOT NULL,
            attack_type         TEXT,
            attempt_number      INTEGER,
            simulation_label    TEXT,
            success             INTEGER,
            execution_time_ms   REAL,
            risk_score          INTEGER,
            risk_level          TEXT,
            authentication_method TEXT,
            source_identifier   TEXT,
            detection_status    TEXT,
            metadata            TEXT
        )
    """)
    c.execute("CREATE INDEX IF NOT EXISTS idx_se_timestamp   ON security_events(timestamp)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_se_username    ON security_events(username)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_se_event_type  ON security_events(event_type)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_se_attack_type ON security_events(attack_type)")

    # ── security_alerts ───────────────────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS security_alerts (
            id                  TEXT PRIMARY KEY,
            timestamp           REAL NOT NULL,
            timestamp_str       TEXT NOT NULL,
            severity            TEXT NOT NULL,
            event_type          TEXT NOT NULL,
            username            TEXT,
            risk_score          INTEGER,
            message             TEXT,
            recommended_action  TEXT,
            acknowledged        INTEGER DEFAULT 0,
            acknowledged_at     TEXT
        )
    """)
    c.execute("CREATE INDEX IF NOT EXISTS idx_sa_timestamp    ON security_alerts(timestamp)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_sa_severity     ON security_alerts(severity)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_sa_acknowledged ON security_alerts(acknowledged)")

    # ── risk_score_history ────────────────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS risk_score_history (
            id          TEXT PRIMARY KEY,
            timestamp   REAL NOT NULL,
            timestamp_str TEXT NOT NULL,
            username    TEXT,
            risk_score  INTEGER NOT NULL,
            risk_level  TEXT NOT NULL,
            reasons     TEXT,
            auth_method TEXT,
            trigger_event TEXT
        )
    """)
    c.execute("CREATE INDEX IF NOT EXISTS idx_rsh_timestamp ON risk_score_history(timestamp)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_rsh_username  ON risk_score_history(username)")

    # ── attack_runs ───────────────────────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS attack_runs (
            id              TEXT PRIMARY KEY,
            timestamp       REAL NOT NULL,
            timestamp_str   TEXT NOT NULL,
            attack_type     TEXT NOT NULL,
            target_username TEXT,
            start_time      REAL,
            end_time        REAL,
            duration_ms     REAL,
            total_attempts  INTEGER DEFAULT 0,
            success         INTEGER DEFAULT 0,
            risk_before     INTEGER,
            risk_peak       INTEGER,
            risk_after      INTEGER,
            detection_time_ms REAL,
            adaptive_response TEXT,
            status          TEXT DEFAULT 'running'
        )
    """)
    c.execute("CREATE INDEX IF NOT EXISTS idx_ar_timestamp   ON attack_runs(timestamp)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_ar_attack_type ON attack_runs(attack_type)")

    # ── user_security_profiles ────────────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS user_security_profiles (
            username                TEXT PRIMARY KEY,
            total_logins            INTEGER DEFAULT 0,
            successful_logins       INTEGER DEFAULT 0,
            failed_logins           INTEGER DEFAULT 0,
            attack_events           INTEGER DEFAULT 0,
            security_alerts         INTEGER DEFAULT 0,
            current_risk_score      INTEGER DEFAULT 0,
            current_risk_level      TEXT DEFAULT 'LOW',
            current_auth_method     TEXT DEFAULT 'NORMAL',
            last_login              TEXT,
            last_failed_login       TEXT,
            last_updated            TEXT
        )
    """)

    conn.commit()
    conn.close()
    print("[SECURITY_DB] Initialized security.db with all tables.")


# ── Helper ────────────────────────────────────────────────────────────────────

def _now_str():
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')

def _new_id():
    return str(uuid.uuid4())


# ── Public API ────────────────────────────────────────────────────────────────

def log_auth_event(username, event_type, success, risk_score=0, risk_level='LOW',
                   auth_method='NORMAL', source='127.0.0.1', execution_time_ms=0,
                   metadata=None):
    """
    Log a login / registration / logout event.

    event_type: 'login_success' | 'login_failure' | 'register' | 'logout' | 'adaptive_block'
    """
    event_id = _new_id()
    ts = time.time()
    conn = _connect()
    conn.execute("""
        INSERT INTO security_events
            (id, timestamp, timestamp_str, username, event_type, success,
             execution_time_ms, risk_score, risk_level, authentication_method,
             source_identifier, metadata)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
    """, (event_id, ts, _now_str(), username, event_type, int(success),
          execution_time_ms, risk_score, risk_level, auth_method,
          source, json.dumps(metadata or {})))
    conn.commit()
    conn.close()

    # Update user profile
    _update_user_profile(username, event_type, success, risk_score, risk_level, auth_method)

    return event_id


def log_attack_event(username, attack_type, attempt_number, simulation_label,
                     success, risk_score=0, risk_level='LOW',
                     execution_time_ms=0, run_id=None, detection_status='MONITORING'):
    """Log a single attempt within an attack simulation."""
    event_id = _new_id()
    ts = time.time()
    conn = _connect()
    conn.execute("""
        INSERT INTO security_events
            (id, timestamp, timestamp_str, username, event_type, attack_type,
             attempt_number, simulation_label, success, execution_time_ms,
             risk_score, risk_level, detection_status, metadata)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, (event_id, ts, _now_str(), username, 'attack_attempt', attack_type,
          attempt_number, simulation_label, int(success), execution_time_ms,
          risk_score, risk_level, detection_status, json.dumps({'run_id': run_id})))
    conn.commit()
    conn.close()
    return event_id


def log_risk_change(username, risk_score, risk_level, reasons, auth_method,
                    trigger_event=''):
    """Record a risk score snapshot."""
    entry_id = _new_id()
    ts = time.time()
    conn = _connect()
    conn.execute("""
        INSERT INTO risk_score_history
            (id, timestamp, timestamp_str, username, risk_score, risk_level,
             reasons, auth_method, trigger_event)
        VALUES (?,?,?,?,?,?,?,?,?)
    """, (entry_id, ts, _now_str(), username, risk_score, risk_level,
          json.dumps(reasons), auth_method, trigger_event))
    conn.commit()
    conn.close()
    return entry_id


def log_adaptive_decision(username, risk_score, risk_level, chosen_method,
                          reasons, trigger='manual'):
    """Record an adaptive authentication policy decision."""
    event_id = _new_id()
    ts = time.time()
    conn = _connect()
    conn.execute("""
        INSERT INTO security_events
            (id, timestamp, timestamp_str, username, event_type,
             risk_score, risk_level, authentication_method, metadata)
        VALUES (?,?,?,?,?,?,?,?,?)
    """, (event_id, ts, _now_str(), username, 'adaptive_decision',
          risk_score, risk_level, chosen_method,
          json.dumps({'reasons': reasons, 'trigger': trigger})))
    conn.commit()
    conn.close()
    return event_id


def start_attack_run(attack_type, target_username, risk_before=0):
    """Create an attack_run record, return its ID."""
    global _current_attack_run_id
    run_id = _new_id()
    ts = time.time()
    conn = _connect()
    conn.execute("""
        INSERT INTO attack_runs
            (id, timestamp, timestamp_str, attack_type, target_username,
             start_time, risk_before, status)
        VALUES (?,?,?,?,?,?,?,?)
    """, (run_id, ts, _now_str(), attack_type, target_username,
          ts, risk_before, 'running'))
    conn.commit()
    conn.close()
    _current_attack_run_id = run_id
    return run_id


def finish_attack_run(run_id, total_attempts, success, risk_peak, risk_after,
                      detection_time_ms, adaptive_response):
    """Finalize an attack_run record."""
    global _current_attack_run_id
    end_time = time.time()
    conn = _connect()
    # Get start_time to calculate duration
    row = conn.execute("SELECT start_time FROM attack_runs WHERE id=?", (run_id,)).fetchone()
    duration_ms = (end_time - row['start_time']) * 1000 if row else 0
    conn.execute("""
        UPDATE attack_runs SET
            end_time=?, duration_ms=?, total_attempts=?, success=?,
            risk_peak=?, risk_after=?, detection_time_ms=?,
            adaptive_response=?, status=?
        WHERE id=?
    """, (end_time, duration_ms, total_attempts, int(success),
          risk_peak, risk_after, detection_time_ms,
          adaptive_response, 'completed', run_id))
    conn.commit()
    conn.close()
    if _current_attack_run_id == run_id:
        _current_attack_run_id = None


def get_current_attack_run_id():
    return _current_attack_run_id


# ── Alert storage (called by alert_engine) ────────────────────────────────────

def store_alert(alert_id, severity, event_type, username, risk_score,
                message, recommended_action):
    """Insert a new alert into security_alerts."""
    ts = time.time()
    conn = _connect()
    conn.execute("""
        INSERT OR IGNORE INTO security_alerts
            (id, timestamp, timestamp_str, severity, event_type, username,
             risk_score, message, recommended_action, acknowledged)
        VALUES (?,?,?,?,?,?,?,?,?,0)
    """, (alert_id, ts, _now_str(), severity, event_type, username,
          risk_score, message, recommended_action))
    conn.commit()
    conn.close()


def get_active_alerts(limit=50):
    conn = _connect()
    rows = conn.execute("""
        SELECT * FROM security_alerts
        WHERE acknowledged = 0
        ORDER BY timestamp DESC
        LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_all_alerts(limit=100):
    conn = _connect()
    rows = conn.execute("""
        SELECT * FROM security_alerts
        ORDER BY timestamp DESC
        LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def acknowledge_alert(alert_id):
    conn = _connect()
    conn.execute("""
        UPDATE security_alerts
        SET acknowledged=1, acknowledged_at=?
        WHERE id=?
    """, (_now_str(), alert_id))
    affected = conn.execute("SELECT changes()").fetchone()[0]
    conn.commit()
    conn.close()
    return affected > 0


def clear_all_alerts():
    conn = _connect()
    conn.execute("UPDATE security_alerts SET acknowledged=1, acknowledged_at=? WHERE acknowledged=0",
                 (_now_str(),))
    conn.commit()
    conn.close()


# ── Query helpers ─────────────────────────────────────────────────────────────

def get_recent_events(limit=100, event_type=None):
    conn = _connect()
    if event_type:
        rows = conn.execute("""
            SELECT * FROM security_events WHERE event_type=?
            ORDER BY timestamp DESC LIMIT ?
        """, (event_type, limit)).fetchall()
    else:
        rows = conn.execute("""
            SELECT * FROM security_events
            ORDER BY timestamp DESC LIMIT ?
        """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_timeline_events(limit=50):
    """Return recent events formatted for the timeline display."""
    conn = _connect()
    rows = conn.execute("""
        SELECT timestamp_str, event_type, attack_type, username,
               risk_score, risk_level, authentication_method, success
        FROM security_events
        ORDER BY timestamp DESC
        LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_risk_history(username=None, limit=200):
    conn = _connect()
    if username:
        rows = conn.execute("""
            SELECT * FROM risk_score_history WHERE username=?
            ORDER BY timestamp ASC LIMIT ?
        """, (username, limit)).fetchall()
    else:
        rows = conn.execute("""
            SELECT * FROM risk_score_history
            ORDER BY timestamp ASC LIMIT ?
        """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_login_metrics():
    """Aggregate login metrics from security_events."""
    conn = _connect()

    total     = conn.execute("SELECT COUNT(*) FROM security_events WHERE event_type IN ('login_success','login_failure')").fetchone()[0]
    success   = conn.execute("SELECT COUNT(*) FROM security_events WHERE event_type='login_success'").fetchone()[0]
    failed    = conn.execute("SELECT COUNT(*) FROM security_events WHERE event_type='login_failure'").fetchone()[0]

    one_min_ago  = time.time() - 60
    five_min_ago = time.time() - 300

    failed_1m = conn.execute("""
        SELECT COUNT(*) FROM security_events
        WHERE event_type='login_failure' AND timestamp >= ?
    """, (one_min_ago,)).fetchone()[0]

    failed_5m = conn.execute("""
        SELECT COUNT(*) FROM security_events
        WHERE event_type='login_failure' AND timestamp >= ?
    """, (five_min_ago,)).fetchone()[0]

    unique_usernames = conn.execute("""
        SELECT COUNT(DISTINCT username) FROM security_events
        WHERE event_type IN ('login_success','login_failure')
    """).fetchone()[0]

    last_success = conn.execute("""
        SELECT timestamp_str FROM security_events
        WHERE event_type='login_success' ORDER BY timestamp DESC LIMIT 1
    """).fetchone()

    last_failed = conn.execute("""
        SELECT timestamp_str FROM security_events
        WHERE event_type='login_failure' ORDER BY timestamp DESC LIMIT 1
    """).fetchone()

    # Average time between attempts
    times = conn.execute("""
        SELECT timestamp FROM security_events
        WHERE event_type IN ('login_success','login_failure')
        ORDER BY timestamp ASC LIMIT 100
    """).fetchall()
    avg_gap = 0
    if len(times) > 1:
        gaps = [times[i+1][0] - times[i][0] for i in range(len(times)-1)]
        avg_gap = round(sum(gaps) / len(gaps), 2)

    conn.close()
    return {
        'total_attempts':       total,
        'successful_logins':    success,
        'failed_logins':        failed,
        'failed_last_1min':     failed_1m,
        'failed_last_5min':     failed_5m,
        'unique_usernames':     unique_usernames,
        'avg_time_between_sec': avg_gap,
        'last_successful_login': last_success[0] if last_success else '—',
        'last_failed_login':     last_failed[0]  if last_failed  else '—',
    }


def get_attack_metrics():
    """Per-attack-type metrics from attack_runs."""
    conn = _connect()
    rows = conn.execute("""
        SELECT attack_type,
               COUNT(*)                         AS total_runs,
               SUM(total_attempts)              AS total_attempts,
               SUM(success)                     AS successes,
               SUM(total_attempts - success)    AS failures,
               AVG(detection_time_ms)           AS avg_detection_ms,
               AVG(duration_ms)                 AS avg_duration_ms,
               MAX(risk_peak)                   AS peak_risk,
               MAX(adaptive_response)           AS last_adaptive_response
        FROM attack_runs
        WHERE status='completed'
        GROUP BY attack_type
    """).fetchall()
    conn.close()
    result = {}
    for r in rows:
        d = dict(r)
        total = d['total_attempts'] or 0
        suc   = d['successes'] or 0
        d['success_rate'] = round((suc / total * 100), 1) if total > 0 else 0
        result[d['attack_type']] = d
    return result


def get_user_profile(username):
    conn = _connect()
    row = conn.execute("""
        SELECT * FROM user_security_profiles WHERE username=?
    """, (username,)).fetchone()
    conn.close()
    return dict(row) if row else None


def _update_user_profile(username, event_type, success, risk_score,
                          risk_level, auth_method):
    """Upsert user_security_profiles after each auth event."""
    if not username:
        return
    now_str = _now_str()
    conn = _connect()
    # Ensure row exists
    conn.execute("""
        INSERT OR IGNORE INTO user_security_profiles (username, last_updated)
        VALUES (?, ?)
    """, (username, now_str))

    if event_type == 'login_success':
        conn.execute("""
            UPDATE user_security_profiles SET
                total_logins = total_logins + 1,
                successful_logins = successful_logins + 1,
                current_risk_score = ?,
                current_risk_level = ?,
                current_auth_method = ?,
                last_login = ?,
                last_updated = ?
            WHERE username=?
        """, (risk_score, risk_level, auth_method, now_str, now_str, username))

    elif event_type == 'login_failure':
        conn.execute("""
            UPDATE user_security_profiles SET
                total_logins = total_logins + 1,
                failed_logins = failed_logins + 1,
                current_risk_score = ?,
                current_risk_level = ?,
                last_failed_login = ?,
                last_updated = ?
            WHERE username=?
        """, (risk_score, risk_level, now_str, now_str, username))

    conn.commit()
    conn.close()


# ── Initialise on import ──────────────────────────────────────────────────────
init_security_db()
