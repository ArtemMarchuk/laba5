"""Fail closed on missing evidence and scanner errors; report findings separately."""
import argparse
import json
from pathlib import Path


def evaluate(policy, results, enforce=False):
    mode = 'enforce' if enforce else policy['mode']
    if mode not in {'enforce', 'report-only'}:
        raise ValueError('Invalid gate mode')
    required = policy['required_checks']
    errors = [name for name in required if results.get(name, {}).get('status') not in {'passed', 'findings'}]
    findings = [name for name in required if results.get(name, {}).get('status') == 'findings']
    # A broken test baseline is never treated as a successful experiment.
    allowed = not errors and 'functional' not in findings and (mode == 'report-only' or not findings)
    return {'mode': mode, 'allowed': allowed, 'errors': errors, 'findings': findings}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--enforce', action='store_true')
    args = parser.parse_args()
    result = evaluate(json.loads(Path('security/policy.json').read_text()),
                      json.loads(Path('reports/status.json').read_text()), args.enforce)
    Path('reports/gate.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
    return 0 if result['allowed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
