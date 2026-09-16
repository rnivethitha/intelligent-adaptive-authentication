"""
attack_predictor.py
-------------------
Transparent rule-based threat prediction module.

This module is intentionally NOT machine-learning-based.
It uses explicit, documented rules so that faculty can
understand exactly why a prediction was made.

The code structure is designed so that a trained ML model
could replace the `_rule_based_predict` function in the future
without changing the public API.

If ML is later enabled, display separately:
    Rule Risk:           82/100
    ML Threat Probability: 91%
    Final Risk:          87/100
"""

import time
from collections import deque

# ── ML Status ─────────────────────────────────────────────────────────────────
ML_ACTIVE   = False   # Set True only when a trained model.pkl exists
ML_MODEL    = None    # Placeholder for future model


# ── Rule-Based Prediction Rules ───────────────────────────────────────────────
# Each rule: (name, condition_fn, prediction, confidence, evidence_label)

def _rule_based_predict(context):
    """
    Apply transparent rules to predict the likely attack pattern.

    Parameters
    ----------
    context : dict from risk_engine.get_session_context()

    Returns
    -------
    dict: prediction, confidence, evidence, recommended_action
    """
    failed      = context.get('failed_attempts', 0)
    apm         = context.get('attempts_per_minute', 0)
    unique_un   = context.get('unique_usernames', 0)
    attack_type = context.get('attack_type', 'none')
    risk_score  = context.get('previous_risk_score', 0)

    evidence = []
    scores   = {}   # prediction → confidence contribution

    # ── Rule 1: Active attack type from simulator ─────────────────────────────
    if attack_type and attack_type != 'none':
        label = attack_type.replace('_', ' ').title()
        return {
            'prediction':        f'{label.upper()}-CONFIRMED',
            'confidence':        99,
            'evidence':          [f'Active {label} simulation detected'],
            'recommended_action': _recommended_for_attack(attack_type),
            'method':            'RULE',
            'ml_active':         False,
        }

    # ── Rule 2: Credential stuffing signature ─────────────────────────────────
    # Multiple unique usernames + moderate attempts + some success
    if unique_un >= 3 and apm >= 5:
        evidence.append(f'{unique_un} unique usernames targeted')
        evidence.append(f'{apm} attempts per minute')
        scores['CREDENTIAL-STUFFING-LIKE BEHAVIOUR'] = min(90,
            40 + unique_un * 5 + apm * 2)

    # ── Rule 3: Brute-force signature ─────────────────────────────────────────
    # High attempt rate + single username
    if apm >= 20 and unique_un <= 1:
        evidence.append(f'Sequential attempt rate: {apm}/min')
        evidence.append(f'Single target username')
        scores['BRUTE-FORCE-LIKE BEHAVIOUR'] = min(95, 50 + apm * 1.5)

    # ── Rule 4: Dictionary attack signature ───────────────────────────────────
    if 5 <= apm < 20 and failed >= 5 and unique_un <= 2:
        evidence.append(f'{failed} failed attempts with moderate speed')
        evidence.append('Consistent target pattern')
        scores['DICTIONARY-LIKE BEHAVIOUR'] = min(85, 40 + failed * 3)

    # ── Rule 5: Normal suspicious behaviour ───────────────────────────────────
    if failed >= 3 and not scores:
        evidence.append(f'{failed} failed login attempts')
        scores['SUSPICIOUS AUTHENTICATION BEHAVIOUR'] = min(60, 20 + failed * 8)

    # ── No prediction ─────────────────────────────────────────────────────────
    if not scores:
        return {
            'prediction':        'NO THREAT DETECTED',
            'confidence':        5,
            'evidence':          ['Insufficient data for prediction'],
            'recommended_action': 'Continue monitoring',
            'method':            'RULE',
            'ml_active':         False,
        }

    # Pick highest confidence prediction
    best_pred = max(scores, key=scores.get)
    confidence = min(99, int(scores[best_pred]))

    return {
        'prediction':        best_pred,
        'confidence':        confidence,
        'evidence':          evidence,
        'recommended_action': _recommended_for_prediction(best_pred),
        'method':            'RULE',
        'ml_active':         False,
    }


def _recommended_for_attack(attack_type):
    recs = {
        'brute_force':         'Enforce ZKP authentication immediately',
        'dictionary':          'Activate STEP-UP or STRONG authentication',
        'hybrid':              'Activate STRONG authentication',
        'rule_based':          'Activate STRONG authentication',
        'credential_stuffing': 'Enforce ZKP and monitor all affected accounts',
        'rainbow':             'Enforce ZKP; use salted hashes',
        'sql_injection':       'Block input; use parameterised queries',
    }
    return recs.get(attack_type, 'Increase authentication requirements')


def _recommended_for_prediction(prediction):
    if 'BRUTE'       in prediction: return 'Enforce ZKP or block temporarily'
    if 'CREDENTIAL'  in prediction: return 'Enforce ZKP; check all accounts'
    if 'DICTIONARY'  in prediction: return 'Enforce STRONG authentication'
    if 'SUSPICIOUS'  in prediction: return 'Activate STEP-UP authentication'
    return 'Continue monitoring'


# ── Public API ────────────────────────────────────────────────────────────────

def predict(context):
    """
    Predict the likely threat pattern from a session context.

    If ML_ACTIVE is True and ML_MODEL is loaded, the ML model is used.
    Otherwise falls back to transparent rule-based prediction.

    Always returns the rule-based result for academic explainability.
    """
    rule_result = _rule_based_predict(context)

    if ML_ACTIVE and ML_MODEL is not None:
        try:
            # Future: extract feature vector and run model
            # features = extract_features(context)
            # ml_prob  = ML_MODEL.predict_proba([features])[0]
            # rule_result['ml_probability'] = round(float(max(ml_prob)) * 100, 1)
            # rule_result['ml_active']       = True
            pass
        except Exception as e:
            rule_result['ml_error'] = str(e)

    return rule_result


def get_ml_status():
    """Return current ML model status for display in the UI."""
    return {
        'ml_active':     ML_ACTIVE,
        'model_loaded':  ML_MODEL is not None,
        'message': (
            'ML model active and loaded.'
            if ML_ACTIVE and ML_MODEL
            else '⚠ ML model not active. Using transparent rule-based prediction only.'
        ),
    }
