"""Evaluate sanitized ZAP JSON under the shared security policy."""
import argparse
import json
from pathlib import Path

RISKS = {"0": "INFORMATIONAL", "1": "LOW", "2": "MEDIUM", "3": "HIGH"}


def evaluate(policy, report, mode="enforce"):
    if mode not in ("report-only", "enforce"):
        raise ValueError("Invalid policy mode")
    config = policy["dast"]
    if config["enabled"] is not True:
        raise ValueError("DAST must be enabled for this required check")
    threshold = config["block_on"]
    if not isinstance(threshold, list) or not threshold or any(x not in RISKS.values() for x in threshold):
        raise ValueError("Invalid DAST block_on")
    sites = report["site"]
    if not isinstance(sites, list) or not sites:
        raise ValueError("Missing ZAP sites")
    counts = dict.fromkeys(RISKS.values(), 0)
    for site in sites:
        if not isinstance(site["alerts"], list):
            raise ValueError("Invalid ZAP alerts")
        for alert in site["alerts"]:
            counts[RISKS[str(alert["riskcode"])]] += 1
    findings = sum(counts[risk] for risk in set(threshold))
    allowed = mode == "report-only" or findings == 0
    return {"mode": mode, "block_on": threshold, "counts": counts,
            "policy_findings": findings, "allowed": allowed, "errors": []}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("enforce", "report-only"), default="enforce")
    parser.add_argument("--policy", type=Path, default=Path("security/policy.json"))
    parser.add_argument("--report", type=Path, default=Path("reports/dast/zap-api.json"))
    parser.add_argument("--output", type=Path, default=Path("reports/dast/dast-gate.json"))
    args = parser.parse_args()
    try:
        result = evaluate(json.loads(args.policy.read_text()), json.loads(args.report.read_text()), args.mode)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        result = {"allowed": False, "errors": ["Missing or invalid DAST evidence or policy"]}
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if result["allowed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
