"""
adaptive_auth.py
----------------
Maps risk scores to authentication policies and manages
temporary protection windows.

The decision logic lives here, not in Flask routes.

Policy Map
----------
  0–29   → NORMAL    (standard password authentication)
 30–59   → STEP_UP   (step-up / MFA simulation)
 60–79   → STRONG    (strong authentication required)
 80–100  → ZKP       (ZKP authentication enforced)

Temporary Protection
--------------------
When risk >= 90 a 60-second protection window restricts normal
login. This can be reset by the admin/demo reset endpoint.
"""

import time
import threading

# ── Policy Map (must stay in sync with risk_engine.AUTH_POLICY) ───────────────
POLICY_MAP = [
    (80, 'ZKP',      'ZKP Authentication Required',
         '🚨 Critical security event. ZKP verification required.'),
    (60, 'STRONG',   'Strong Authentication Required',
         '⚠ High risk detected. Stronger authentication required.'),
    (30, 'STEP_UP',  'Step-Up Authentication Required',
         '⚡ Suspicious activity. Additional verification required.'),
    (0,  'NORMAL',   'Normal Authentication',
         '✅ Normal authentication in effect.'),
]

PROTECTION_THRESHOLD  = 90   # risk score that triggers temporary restriction
PROTECTION_DURATION   = 60   # seconds the restriction lasts

# ── Protection State ──────────────────────────────────────────────────────────
_lock = threading.Lock()
_protection = {
    'active':      False,
    'activated_at': None,
    'reason':      '',
    'risk_score':  0,
}


def get_auth_policy(risk_score):
    """
    Return the authentication policy for a given risk score.

    Returns
    -------
    dict:
        policy      — 'NORMAL' | 'STEP_UP' | 'STRONG' | 'ZKP'
        label       — human-readable policy name
        message     — UI message for the user
        risk_score  — the input score
        risk_level  — LOW | MEDIUM | HIGH | CRITICAL
    """
    from risk_engine import RISK_LEVELS, _level_from_score

    for (threshold, policy, label, message) in sorted(POLICY_MAP, reverse=True):
        if risk_score >= threshold:
            risk_level = _level_from_score(risk_score, RISK_LEVELS)
            return {
                'policy':     policy,
                'label':      label,
                'message':    message,
                'risk_score': risk_score,
                'risk_level': risk_level,
                'auto_selected': True,
            }
    # Fallback (should never reach here)
    return {
        'policy':     'NORMAL',
        'label':      'Normal Authentication',
        'message':    '✅ Normal authentication in effect.',
        'risk_score': risk_score,
        'risk_level': 'LOW',
        'auto_selected': True,
    }


def maybe_activate_protection(risk_score, reason='High risk score'):
    """
    Activate temporary protection if risk >= PROTECTION_THRESHOLD
    and protection is not already active.

    Returns True if protection was just activated.
    """
    with _lock:
        if risk_score >= PROTECTION_THRESHOLD and not _protection['active']:
            _protection['active']       = True
            _protection['activated_at'] = time.time()
            _protection['reason']       = reason
            _protection['risk_score']   = risk_score
            return True
    return False


def is_protection_active():
    """
    Check whether temporary protection is currently active.
    Auto-expires after PROTECTION_DURATION seconds.

    Returns dict:
        active       — bool
        seconds_left — remaining seconds (0 if not active)
        reason       — why it was activated
        risk_score   — risk score that triggered it
    """
    with _lock:
        if not _protection['active']:
            return {'active': False, 'seconds_left': 0, 'reason': '', 'risk_score': 0}

        elapsed = time.time() - _protection['activated_at']
        if elapsed >= PROTECTION_DURATION:
            _protection['active'] = False
            return {'active': False, 'seconds_left': 0, 'reason': '', 'risk_score': 0}

        return {
            'active':       True,
            'seconds_left': int(PROTECTION_DURATION - elapsed),
            'reason':       _protection['reason'],
            'risk_score':   _protection['risk_score'],
        }


def reset_protection():
    """Admin / demo reset — clear temporary protection."""
    with _lock:
        _protection['active']       = False
        _protection['activated_at'] = None
        _protection['reason']       = ''
        _protection['risk_score']   = 0


def adaptive_login_decision(risk_result, username=''):
    """
    Given a risk_result dict (from risk_engine.calculate_risk),
    determine the full adaptive authentication decision.

    Returns
    -------
    dict:
        allowed          — bool  (should login proceed at all?)
        policy           — 'NORMAL' | 'STEP_UP' | 'STRONG' | 'ZKP'
        label            — human-readable policy
        message          — UI message
        risk_score       — int
        risk_level       — str
        protection_active — bool
        seconds_left     — int
        reasons          — list[str]  (from risk_result)
        auto_selected    — True (always automatic)
        zkp_url          — URL to ZKP demo if ZKP is required
    """
    risk_score = risk_result.get('risk_score', 0)
    reasons    = risk_result.get('reasons', [])

    policy_info  = get_auth_policy(risk_score)
    protection   = is_protection_active()

    # Check if protection just triggered
    just_triggered = False
    if risk_score >= PROTECTION_THRESHOLD:
        just_triggered = maybe_activate_protection(
            risk_score,
            reason=f'Risk score {risk_score}/100 — {policy_info["policy"]} enforced'
        )

    return {
        'allowed':           True,   # we never hard-block; we escalate
        'policy':            policy_info['policy'],
        'label':             policy_info['label'],
        'message':           policy_info['message'],
        'risk_score':        risk_score,
        'risk_level':        policy_info['risk_level'],
        'protection_active': protection['active'],
        'seconds_left':      protection['seconds_left'],
        'reasons':           reasons,
        'auto_selected':     True,
        'zkp_url':           'http://localhost:3000',
        'contributors':      risk_result.get('contributors', {}),
    }
