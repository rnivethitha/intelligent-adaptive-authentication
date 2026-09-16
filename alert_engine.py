"""
alert_engine.py
---------------
Security Alert Engine.

Generates, stores, retrieves, acknowledges and clears security alerts.

Severity levels: INFO | LOW | MEDIUM | HIGH | CRITICAL

Each alert contains:
    - Timestamp
    - Severity
    - Event Type
    - Username
    - Risk Score
    - Message
    - Recommended Action

Alerts are stored in security.db via security_logger.
"""

import uuid
import threading
from datetime import datetime

import security_logger as sl

# ── Alert cooldown tracking (prevents duplicate alert spam) ───────────────────
_lock     = threading.Lock()
_cooldown = {}   # key → last_alert_time (unix timestamp)

import time

COOLDOWN_SECONDS = {
    'CRITICAL': 30,
    'HIGH':     60,
    'MEDIUM':  120,
    'LOW':     300,
    'INFO':    600,
}

# ── Alert Rule Definitions ─────────────────────────────────────────────────────
# Each rule: (event_type, severity, message_template, recommended_action)
ALERT_RULES = {
    'login_success': (
        'AUTH_SUCCESS', 'INFO',
        'Successful authentication for {username}',
        'No action required'
    ),
    'login_failure_single': (
        'AUTH_FAILURE', 'LOW',
        'Single failed login attempt for {username}',
        'Monitor for additional failures'
    ),
    'login_failure_repeated': (
        'AUTH_FAILURE_REPEATED', 'MEDIUM',
        'Repeated authentication failures detected for {username} ({count} attempts)',
        'Increase authentication requirements'
    ),
    'login_failure_brute': (
        'BRUTE_FORCE_DETECTED', 'HIGH',
        'Brute-force behaviour detected targeting {username}',
        'Enforce strong authentication or temporary block'
    ),
    'attack_dictionary': (
        'DICTIONARY_ATTACK', 'HIGH',
        'Dictionary attack simulation detected targeting {username}',
        'STEP-UP or STRONG authentication recommended'
    ),
    'attack_credential_stuffing': (
        'CREDENTIAL_STUFFING', 'CRITICAL',
        'Credential stuffing pattern detected targeting {username}',
        'ZKP authentication enforced'
    ),
    'attack_hybrid': (
        'HYBRID_ATTACK', 'HIGH',
        'Hybrid attack detected targeting {username}',
        'STRONG authentication recommended'
    ),
    'attack_rule_based': (
        'RULE_BASED_ATTACK', 'HIGH',
        'Rule-based attack detected targeting {username}',
        'STRONG authentication recommended'
    ),
    'attack_rainbow': (
        'RAINBOW_TABLE_ATTACK', 'HIGH',
        'Rainbow table attack detected targeting {username}',
        'Enforce ZKP or salted-hash verification'
    ),
    'attack_brute_force': (
        'BRUTE_FORCE_ATTACK', 'CRITICAL',
        'Brute-force attack simulation detected targeting {username}',
        'ZKP authentication enforced'
    ),
    'attack_sql_injection': (
        'SQL_INJECTION', 'CRITICAL',
        'SQL injection attempt detected',
        'Sanitize all inputs; use parameterised queries'
    ),
    'risk_critical': (
        'RISK_CRITICAL', 'CRITICAL',
        'Risk score exceeded 90 ({score}/100) for session involving {username}',
        'ZKP authentication enforced; monitor closely'
    ),
    'risk_high': (
        'RISK_HIGH', 'HIGH',
        'Risk score reached HIGH level ({score}/100)',
        'Strong authentication recommended'
    ),
    'adaptive_zkp': (
        'ADAPTIVE_ZKP', 'CRITICAL',
        'Adaptive authentication system escalated to ZKP for {username}',
        'User must complete ZKP verification'
    ),
    'adaptive_step_up': (
        'ADAPTIVE_STEP_UP', 'MEDIUM',
        'Adaptive authentication: STEP-UP required for {username}',
        'Additional verification required'
    ),
    'protection_activated': (
        'PROTECTION_ACTIVE', 'CRITICAL',
        'Temporary protection activated — normal auth restricted ({seconds}s)',
        'Only ZKP authentication accepted during protection window'
    ),
}


def _alert_key(rule_key, username):
    return f"{rule_key}:{username}"


def _in_cooldown(key, severity):
    with _lock:
        last = _cooldown.get(key)
        if last is None:
            return False
        cd = COOLDOWN_SECONDS.get(severity, 60)
        return (time.time() - last) < cd


def _set_cooldown(key):
    with _lock:
        _cooldown[key] = time.time()


def generate_alert(rule_key, username='', risk_score=0, extra=None):
    """
    Generate and store an alert based on a rule key.

    Parameters
    ----------
    rule_key    : key from ALERT_RULES
    username    : affected user (may be empty)
    risk_score  : current risk score
    extra       : dict of extra template variables (count, score, seconds, etc.)

    Returns the alert_id if generated, or None if in cooldown.
    """
    if rule_key not in ALERT_RULES:
        return None

    event_type, severity, msg_template, recommended = ALERT_RULES[rule_key]
    cd_key = _alert_key(rule_key, username or '__global__')

    if _in_cooldown(cd_key, severity):
        return None   # skip duplicate

    # Fill template
    vars_ = {'username': username or 'unknown', 'score': risk_score}
    if extra:
        vars_.update(extra)
    try:
        message = msg_template.format(**vars_)
    except KeyError:
        message = msg_template

    alert_id = str(uuid.uuid4())
    sl.store_alert(alert_id, severity, event_type, username,
                   risk_score, message, recommended)
    _set_cooldown(cd_key)

    return alert_id


def get_active_alerts():
    """Return list of unacknowledged alerts."""
    return sl.get_active_alerts()


def get_all_alerts(limit=100):
    return sl.get_all_alerts(limit)


def acknowledge_alert(alert_id):
    return sl.acknowledge_alert(alert_id)


def clear_alerts():
    sl.clear_all_alerts()


# ── Smart alert generation triggered by events ────────────────────────────────

def on_login_attempt(username, success, failed_count, risk_score):
    """
    Called after every login attempt.
    Decides which alert(s) to generate based on state.
    """
    if success:
        generate_alert('login_success', username, risk_score)
    else:
        if failed_count <= 2:
            generate_alert('login_failure_single', username, risk_score)
        elif failed_count <= 5:
            generate_alert('login_failure_repeated', username, risk_score,
                           extra={'count': failed_count})
        elif failed_count > 10:
            generate_alert('login_failure_brute', username, risk_score)
        else:
            generate_alert('login_failure_repeated', username, risk_score,
                           extra={'count': failed_count})


def on_attack_detected(attack_type, username, risk_score):
    """Called when an attack simulation starts."""
    rule_map = {
        'dictionary':          'attack_dictionary',
        'brute_force':         'attack_brute_force',
        'hybrid':              'attack_hybrid',
        'rule_based':          'attack_rule_based',
        'credential_stuffing': 'attack_credential_stuffing',
        'rainbow':             'attack_rainbow',
        'sql_injection':       'attack_sql_injection',
    }
    rule_key = rule_map.get(attack_type)
    if rule_key:
        generate_alert(rule_key, username, risk_score)


def on_risk_change(risk_score, username='', previous_score=0):
    """Called whenever risk score changes significantly."""
    if risk_score >= 90 and previous_score < 90:
        generate_alert('risk_critical', username, risk_score,
                       extra={'score': risk_score})
    elif risk_score >= 60 and previous_score < 60:
        generate_alert('risk_high', username, risk_score,
                       extra={'score': risk_score})


def on_adaptive_decision(policy, username, risk_score):
    """Called when adaptive auth system makes a decision."""
    if policy == 'ZKP':
        generate_alert('adaptive_zkp', username, risk_score)
    elif policy == 'STEP_UP':
        generate_alert('adaptive_step_up', username, risk_score)


def on_protection_activated(seconds_left, username='', risk_score=0):
    """Called when temporary protection window activates."""
    generate_alert('protection_activated', username, risk_score,
                   extra={'seconds': seconds_left})
