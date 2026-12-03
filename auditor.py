from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

DEFAULT_HIGH_RISK_ACTIONS = frozenset({
    "AttachRolePolicy",
    "PutUserPolicy",
    "CreateAccessKey",
    "AttachUserPolicy",
})


def load_config(config_path: str | None) -> dict[str, Any]:
    defaults: dict[str, Any] = {
        "failure_limit": 4,
        "high_risk_actions": sorted(DEFAULT_HIGH_RISK_ACTIONS),
    }
    if not config_path:
        return defaults
    loaded = json.loads(Path(config_path).read_text(encoding="utf-8"))
    defaults.update(loaded)
    return defaults


def audit_iam(
    events: list[dict[str, Any]],
    failure_limit: int = 4,
    high_risk_actions: set[str] | frozenset[str] | list[str] | None = None,
) -> list[dict[str, Any]]:
    risky_actions = (
        set(high_risk_actions)
        if high_risk_actions is not None
        else set(DEFAULT_HIGH_RISK_ACTIONS)
    )
    failures_by_actor: dict[str, int] = defaultdict(int)
    alerts: list[dict[str, Any]] = []

    for ev in events:
        actor = str(ev.get("actor", "unknown"))
        action = str(ev.get("action", ""))
        status = str(ev.get("status", "success")).lower()

        if status in {"failure", "failed", "denied"}:
            failures_by_actor[actor] += 1
            if failures_by_actor[actor] == failure_limit:
                alerts.append({
                    "actor": actor,
                    "category": "Credential Access",
                    "reason": "repeated_auth_failure",
                    "risk": 65,
                })

        if action in risky_actions:
            alerts.append({
                "actor": actor,
                "category": "Privilege Escalation",
                "reason": f"high_risk_action:{action}",
                "risk": 85,
            })

    return alerts


def main() -> None:
    parser = argparse.ArgumentParser(description="IAM yetki ve erişim denetleyici")
    parser.add_argument("--input", required=True, help="IAM olayları JSON dosyası")
    parser.add_argument("--config", default=None, help="Kural JSON dosyası")
    parser.add_argument("--failure-limit", type=int, default=None, help="Hata eşik sayısı")
    args = parser.parse_args()

    cfg = load_config(args.config)
    failure_limit = args.failure_limit if args.failure_limit is not None else int(cfg["failure_limit"])
    events = json.loads(Path(args.input).read_text(encoding="utf-8"))
    results = audit_iam(
        events,
        failure_limit=failure_limit,
        high_risk_actions=cfg["high_risk_actions"],
    )
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
