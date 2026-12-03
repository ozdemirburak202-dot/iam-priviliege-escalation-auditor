from auditor import audit_iam


def test_audit_detects_failures_and_privilege_change() -> None:
    events = [
        {"actor": "u1", "action": "Login", "status": "failure"},
        {"actor": "u1", "action": "Login", "status": "failure"},
        {"actor": "u1", "action": "Login", "status": "failure"},
        {"actor": "u2", "action": "PutUserPolicy", "status": "success"},
    ]
    alerts = audit_iam(events, failure_limit=3)
    reasons = {item["reason"] for item in alerts}
    assert "repeated_auth_failure" in reasons
    assert "high_risk_action:PutUserPolicy" in reasons
  
