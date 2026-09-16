"""
analytics.py
------------
Aggregation layer for dashboard charts and analytics page.
Reads from security.db; computes stats from real stored data.
"""

import json
import time
import security_logger as sl


def get_attack_attempts_by_type():
    """
    Bar chart data: total attack attempts per attack type.
    Returns dict suitable for Chart.js.
    """
    metrics = sl.get_attack_metrics()
    labels  = []
    values  = []
    for atk_type, data in metrics.items():
        labels.append(atk_type.replace('_', ' ').title())
        values.append(data.get('total_attempts', 0))
    return {'labels': labels, 'values': values}


def get_attack_success_rates():
    """
    Bar chart data: success rate per attack type.
    """
    metrics = sl.get_attack_metrics()
    labels  = []
    values  = []
    for atk_type, data in metrics.items():
        labels.append(atk_type.replace('_', ' ').title())
        values.append(data.get('success_rate', 0))
    return {'labels': labels, 'values': values}


def get_risk_over_time(limit=100):
    """
    Line chart data: risk score over time.
    Returns {timestamps: [...], scores: [...], levels: [...]}
    """
    history = sl.get_risk_history(limit=limit)
    return {
        'timestamps': [r['timestamp_str'] for r in history],
        'scores':     [r['risk_score']     for r in history],
        'levels':     [r['risk_level']     for r in history],
    }


def get_auth_distribution():
    """
    Pie chart data: distribution of authentication methods used.
    """
    events = sl.get_recent_events(limit=500, event_type='login_success')
    counts = {}
    for e in events:
        method = e.get('authentication_method') or 'NORMAL'
        counts[method] = counts.get(method, 0) + 1
    return {
        'labels': list(counts.keys()),
        'values': list(counts.values()),
    }


def get_failed_vs_successful():
    """
    Bar chart: failed vs successful login counts.
    """
    metrics = sl.get_login_metrics()
    return {
        'labels': ['Successful Logins', 'Failed Logins'],
        'values': [
            metrics.get('successful_logins', 0),
            metrics.get('failed_logins', 0),
        ],
    }


def get_detection_times():
    """
    Bar chart: average detection time per attack type (ms).
    """
    metrics = sl.get_attack_metrics()
    labels  = []
    values  = []
    for atk_type, data in metrics.items():
        avg_ms = data.get('avg_detection_ms') or 0
        labels.append(atk_type.replace('_', ' ').title())
        values.append(round(avg_ms, 1))
    return {'labels': labels, 'values': values}


def get_adaptive_decisions():
    """
    Pie chart: how many times each adaptive policy was selected.
    """
    import sqlite3, os
    SECURITY_DB = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        'loginSimulator', 'db', 'security.db'
    )
    conn = sqlite3.connect(SECURITY_DB)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("""
        SELECT authentication_method, COUNT(*) as cnt
        FROM security_events
        WHERE event_type = 'adaptive_decision'
        GROUP BY authentication_method
    """).fetchall()
    conn.close()
    labels = [r['authentication_method'] for r in rows]
    values = [r['cnt'] for r in rows]
    return {'labels': labels, 'values': values}


def get_full_analytics():
    """
    Returns all chart datasets for the analytics page.
    """
    return {
        'attack_attempts':    get_attack_attempts_by_type(),
        'success_rates':      get_attack_success_rates(),
        'risk_over_time':     get_risk_over_time(),
        'auth_distribution':  get_auth_distribution(),
        'failed_vs_success':  get_failed_vs_successful(),
        'detection_times':    get_detection_times(),
        'adaptive_decisions': get_adaptive_decisions(),
        'login_metrics':      sl.get_login_metrics(),
        'attack_metrics':     sl.get_attack_metrics(),
    }


def run_experiment(target_username, num_attempts, attack_type=None):
    """
    Run a controlled experiment:
      - Simulate `num_attempts` login attempts (mix of success/fail)
      - Collect metrics before, during, after
      - Return experiment summary

    This uses the existing attack infrastructure and real DB data.
    """
    from risk_engine import evaluate_risk, update_session_on_login
    from adaptive_auth import get_auth_policy

    session_key = f'experiment_{int(time.time())}'
    results = []
    risk_scores = []
    auth_methods = []

    start_ts  = time.time()
    risk_before = evaluate_risk(session_key)['risk_score']
    alerts_before = len(sl.get_active_alerts())

    for i in range(num_attempts):
        # Alternate success/failure to generate realistic traffic
        success = (i % 5 == 0)   # 1 in 5 success
        update_session_on_login(session_key, target_username,
                                success, attack_type or 'none')
        risk_result = evaluate_risk(session_key)
        policy      = get_auth_policy(risk_result['risk_score'])
        risk_scores.append(risk_result['risk_score'])
        auth_methods.append(policy['policy'])

        results.append({
            'attempt':  i + 1,
            'success':  success,
            'risk':     risk_result['risk_score'],
            'policy':   policy['policy'],
        })

    end_ts = time.time()
    alerts_after = len(sl.get_active_alerts())

    peak_risk = max(risk_scores) if risk_scores else 0
    avg_risk  = round(sum(risk_scores) / len(risk_scores), 1) if risk_scores else 0

    escalations = {
        'STEP_UP': auth_methods.count('STEP_UP'),
        'STRONG':  auth_methods.count('STRONG'),
        'ZKP':     auth_methods.count('ZKP'),
    }

    return {
        'target_username': target_username,
        'attack_type':     attack_type or 'none',
        'num_attempts':    num_attempts,
        'duration_sec':    round(end_ts - start_ts, 2),
        'risk_before':     risk_before,
        'peak_risk':       peak_risk,
        'avg_risk':        avg_risk,
        'new_alerts':      alerts_after - alerts_before,
        'escalations':     escalations,
        'attempts_detail': results,
        'risk_timeline':   risk_scores,
    }
