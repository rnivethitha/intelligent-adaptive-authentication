"""
risk_engine.py
--------------
Deterministic, explainable risk scoring engine.

All weights are in RISK_WEIGHTS — a single configuration dict.
No magic numbers scattered throughout the codebase.

Usage:
    from risk_engine import calculate_risk, get_session_context, update_session_context

    context = get_session_context('alice')
    result  = calculate_risk(context)
    # result = {
    #   'risk_score': 87,
    #   'risk_level': 'CRITICAL',
    #   'reasons': [...],
    #   'recommended_authentication': 'ZKP',
    #   'alert_severity': 'CRITICAL',
    #   'contributors': {...}
    # }
"""

import time
import threading
from collections import defaultdict, deque

# ── Configurable Weight Table ─────────────────────────────────────────────────
RISK_WEIGHTS = {
    # Failed attempt buckets: (min_attempts, max_attempts, score)
    'failed_attempts': [
        (0,  2,  0),
        (3,  5,  15),
        (6,  10, 30),
        (11, 20, 45),
        (21, 9999, 60),
    ],

    # Attempts-per-minute thresholds: (min_apm, score)
    'request_speed': [
        (0,    0),    # normal
        (10,  10),    # suspicious
        (30,  20),    # highly rapid
    ],

    # Unique usernames thresholds: (min_unique, score)
    'unique_usernames': [
        (0,   0),
        (2,  10),
        (6,  20),
        (10, 30),
    ],

    # Attack type scores
    'attack_type': {
        'none':                 0,
        'suspicious':          15,
        'dictionary':          25,
        'brute_force':         30,
        'hybrid':              25,
        'rule_based':          25,
        'credential_stuffing': 40,
        'rainbow':             35,
        'sql_injection':       50,
    },

    # Modifiers
    'new_device':           10,
    'abnormal_login_time':   5,
    'previous_failed':       5,
    'previous_high_risk':   10,

    # Decay: risk decays toward 0 over time when no events occur
    'decay_per_minute':      8,   # points lost per quiet minute
    'decay_floor':           0,
}

# ── Risk Level Thresholds ─────────────────────────────────────────────────────
RISK_LEVELS = [
    (80, 'CRITICAL'),
    (60, 'HIGH'),
    (30, 'MEDIUM'),
    (0,  'LOW'),
]

AUTH_POLICY = [
    (80, 'ZKP'),
    (60, 'STRONG'),
    (30, 'STEP_UP'),
    (0,  'NORMAL'),
]

ALERT_SEVERITY = [
    (80, 'CRITICAL'),
    (60, 'HIGH'),
    (30, 'MEDIUM'),
    (0,  'LOW'),
]

# ── Per-session / per-IP state (in-memory, thread-safe) ───────────────────────
_lock = threading.Lock()

# Keyed by (username or session_id)
_session_state = defaultdict(lambda: {
    'failed_attempts':      0,
    'success_attempts':     0,
    'attempt_timestamps':   deque(maxlen=200),  # unix timestamps
    'unique_usernames':     set(),
    'current_attack_type':  'none',
    'attack_detected':      False,
    'last_risk_score':      0,
    'last_event_time':      None,
    'previous_failed':      False,
    'new_device':           False,
    'login_hour':           None,
    'detection_time':       None,
})

# Global state (cross-session, simulates network-wide monitoring)
_global_state = {
    'failed_attempts':    0,
    'unique_usernames':   set(),
    'attempt_timestamps': deque(maxlen=500),
    'current_attack_type':'none',
    'attack_detected':    False,
    'last_risk_score':    0,
    'last_event_time':    None,
}


# ── State Management ──────────────────────────────────────────────────────────

def get_session_context(session_key='__global__'):
    """Return a snapshot of the current risk context for a session."""
    with _lock:
        state = _session_state[session_key]
        now   = time.time()

        # Calculate attempts per minute (last 60 seconds)
        one_min_ago = now - 60
        recent_attempts = sum(1 for t in state['attempt_timestamps'] if t >= one_min_ago)

        return {
            'session_key':          session_key,
            'failed_attempts':      state['failed_attempts'],
            'success_attempts':     state['success_attempts'],
            'attempts_per_minute':  recent_attempts,
            'unique_usernames':     len(state['unique_usernames']),
            'attack_type':          state['current_attack_type'],
            'attack_detected':      state['attack_detected'],
            'previous_risk_score':  state['last_risk_score'],
            'new_device':           state['new_device'],
            'previous_failed':      state['previous_failed'],
            'login_hour':           state['login_hour'],
            'last_event_time':      state['last_event_time'],
            'detection_time':       state['detection_time'],
        }


def update_session_on_login(session_key, username, success, attack_type='none'):
    """Update in-memory state after a login attempt."""
    with _lock:
        state = _session_state[session_key]
        now   = time.time()

        state['attempt_timestamps'].append(now)
        state['unique_usernames'].add(username)
        state['login_hour']      = time.localtime(now).tm_hour
        state['last_event_time'] = now

        if success:
            state['success_attempts'] += 1
            state['previous_failed']   = False
        else:
            state['failed_attempts']  += 1
            state['previous_failed']   = True

        if attack_type and attack_type != 'none':
            state['current_attack_type'] = attack_type
            state['attack_detected']     = True
            if state['detection_time'] is None:
                state['detection_time'] = now

        # Global
        _global_state['attempt_timestamps'].append(now)
        _global_state['unique_usernames'].add(username)
        _global_state['last_event_time'] = now
        if not success:
            _global_state['failed_attempts'] += 1


def set_attack_type(attack_type, session_key='__global__'):
    """Called when an attack simulation starts."""
    with _lock:
        _session_state[session_key]['current_attack_type'] = attack_type
        _session_state[session_key]['attack_detected'] = True
        if _session_state[session_key]['detection_time'] is None:
            _session_state[session_key]['detection_time'] = time.time()
        _global_state['current_attack_type'] = attack_type
        _global_state['attack_detected'] = True


def reset_session(session_key='__global__'):
    """Reset a session's risk state (admin demo reset)."""
    with _lock:
        _session_state[session_key] = {
            'failed_attempts':      0,
            'success_attempts':     0,
            'attempt_timestamps':   deque(maxlen=200),
            'unique_usernames':     set(),
            'current_attack_type':  'none',
            'attack_detected':      False,
            'last_risk_score':      0,
            'last_event_time':      None,
            'previous_failed':      False,
            'new_device':           False,
            'login_hour':           None,
            'detection_time':       None,
        }


def reset_global():
    """Reset global risk state."""
    with _lock:
        _global_state['failed_attempts']    = 0
        _global_state['unique_usernames']   = set()
        _global_state['attempt_timestamps'] = deque(maxlen=500)
        _global_state['current_attack_type']= 'none'
        _global_state['attack_detected']    = False
        _global_state['last_risk_score']    = 0
        _global_state['last_event_time']    = None


# ── Core Scoring Function ─────────────────────────────────────────────────────

def _tier_score(value, tiers):
    """Pick score from the highest matching tier."""
    score = 0
    for (threshold, tier_score) in tiers:
        if value >= threshold:
            score = tier_score
    return score


def _bucket_score(value, buckets):
    """Pick score from (min, max, score) buckets."""
    for (lo, hi, score) in buckets:
        if lo <= value <= hi:
            return score
    return 0


def calculate_risk(context):
    """
    Calculate risk score from context dict.

    Parameters
    ----------
    context : dict  (as returned by get_session_context)

    Returns
    -------
    dict with keys:
        risk_score, risk_level, reasons, contributors,
        recommended_authentication, alert_severity
    """
    contributors = {}
    reasons      = []

    # 1. Failed attempts
    fa_score = _bucket_score(context.get('failed_attempts', 0),
                             RISK_WEIGHTS['failed_attempts'])
    if fa_score > 0:
        fa = context['failed_attempts']
        contributors['failed_attempts'] = fa_score
        reasons.append(f"+{fa_score}  {fa} failed attempt{'s' if fa != 1 else ''}")

    # 2. Request speed
    apm = context.get('attempts_per_minute', 0)
    speed_score = _tier_score(apm, RISK_WEIGHTS['request_speed'])
    if speed_score > 0:
        contributors['request_speed'] = speed_score
        label = 'Suspicious' if speed_score == 10 else 'Highly rapid'
        reasons.append(f"+{speed_score}  {label} request rate ({apm}/min)")

    # 3. Multiple usernames
    un_score = _tier_score(context.get('unique_usernames', 0),
                           RISK_WEIGHTS['unique_usernames'])
    if un_score > 0:
        un = context['unique_usernames']
        contributors['unique_usernames'] = un_score
        reasons.append(f"+{un_score}  {un} unique usernames targeted")

    # 4. Attack type detection
    atk_type  = context.get('attack_type', 'none')
    atk_score = RISK_WEIGHTS['attack_type'].get(atk_type, 0)
    if atk_score > 0:
        contributors['attack_detected'] = atk_score
        reasons.append(f"+{atk_score}  {atk_type.replace('_', ' ').title()} attack detected")

    # 5. Modifier: new device
    if context.get('new_device'):
        nd_score = RISK_WEIGHTS['new_device']
        contributors['new_device'] = nd_score
        reasons.append(f"+{nd_score}  New / suspicious device")

    # 6. Modifier: abnormal login time (before 7am or after 11pm)
    hour = context.get('login_hour')
    if hour is not None and (hour < 7 or hour >= 23):
        t_score = RISK_WEIGHTS['abnormal_login_time']
        contributors['abnormal_time'] = t_score
        reasons.append(f"+{t_score}  Abnormal login time ({hour:02d}:xx)")

    # 7. Modifier: previous failed
    if context.get('previous_failed'):
        pf_score = RISK_WEIGHTS['previous_failed']
        contributors['previous_failed'] = pf_score
        reasons.append(f"+{pf_score}  Previous failed authentication")

    # 8. Modifier: previous high risk session
    prev_risk = context.get('previous_risk_score', 0)
    if prev_risk >= 60:
        hr_score = RISK_WEIGHTS['previous_high_risk']
        contributors['previous_high_risk'] = hr_score
        reasons.append(f"+{hr_score}  Previously high-risk session")

    # ── Apply time-based decay ────────────────────────────────────────────────
    last_event = context.get('last_event_time')
    decay = 0
    if last_event:
        quiet_minutes = (time.time() - last_event) / 60
        decay = int(quiet_minutes * RISK_WEIGHTS['decay_per_minute'])

    raw_score  = sum(contributors.values())
    risk_score = max(RISK_WEIGHTS['decay_floor'], min(100, raw_score - decay))

    # ── Derive levels ─────────────────────────────────────────────────────────
    risk_level = _level_from_score(risk_score, RISK_LEVELS)
    auth_method = _level_from_score(risk_score, AUTH_POLICY)
    alert_sev  = _level_from_score(risk_score, ALERT_SEVERITY)

    if not reasons:
        reasons = ['No significant risk factors detected']

    return {
        'risk_score':                 risk_score,
        'risk_level':                 risk_level,
        'reasons':                    reasons,
        'contributors':               contributors,
        'recommended_authentication': auth_method,
        'alert_severity':             alert_sev,
        'decay_applied':              decay,
        'raw_score':                  raw_score,
        'attack_type':                atk_type,
    }


def _level_from_score(score, table):
    for (threshold, label) in sorted(table, reverse=True):
        if score >= threshold:
            return label
    return table[-1][1]


# ── Convenience: full pipeline ────────────────────────────────────────────────

def evaluate_risk(session_key='__global__'):
    """
    Get the current context for a session and compute risk.
    Returns the risk result dict.
    """
    ctx = get_session_context(session_key)
    return calculate_risk(ctx)
