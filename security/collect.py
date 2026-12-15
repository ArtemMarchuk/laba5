"""Collect independent scanner outcomes. Run from repository root on Linux CI."""
import json
import os
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

R = Path('reports')
R.mkdir(exist_ok=True)
# Clean only known outputs, not arbitrary files.
for name in ('functional.xml','authorization.xml','sast.json','secrets.json','sca.json','configuration.json','image.json','sbom.cdx.json','image.tar','status.json','gate.json'):
    (R / name).unlink(missing_ok=True)
RESULTS = {}
IMAGE = os.environ.get('ORDER_IMAGE', 'orderapi:ci')
TRIVY = 'ghcr.io/aquasecurity/trivy:0.76.2'
GITLEAKS = 'ghcr.io/gitleaks/gitleaks:v8.24.3'


def run(name, command, findings_code=None, validate=None):
    try:
        with (R / f'{name}.log').open('w') as log:
            proc = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=900, check=False)
        code = proc.returncode
        status = 'passed' if code == 0 else 'findings' if code == findings_code else 'error'
        if status != 'error' and validate is not None:
            try:
                if not validate(code):
                    status = 'error'
            except (ValueError, OSError, KeyError, TypeError, ET.ParseError):
                status = 'error'
        RESULTS[name] = {'status': status, 'exit_code': code}
    except (OSError, subprocess.TimeoutExpired) as exc:
        RESULTS[name] = {'status': 'error', 'detail': str(exc)}
    print(name, RESULTS[name], flush=True)
    (R / 'status.json').write_text(json.dumps(RESULTS, indent=2))


def report(name):
    return json.loads((R / name).read_text())


def tests(name, path):
    def valid(code):
        root = ET.parse(R / f'{name}.xml').getroot()
        suites = list(root.iter('testsuite'))
        count = sum(int(s.get('tests', '0')) for s in suites)
        failures = sum(int(s.get('failures', '0')) for s in suites)
        errors = sum(int(s.get('errors', '0')) for s in suites)
        skipped = sum(int(s.get('skipped', '0')) for s in suites)
        return count > 0 and not errors and not skipped and ((code == 1) == (failures > 0))
    run(name, [sys.executable, '-m', 'pytest', '-q', path, f'--junitxml=reports/{name}.xml'], 1, valid)


def trivy(*args):
    cmd = ['docker', 'run', '--rm', '-v', f'{Path.cwd()}:/work', '-v', 'orderapi-trivy-cache:/root/.cache/']
    return cmd + [TRIVY, *args]


def main():
    tests('functional', 'tests/test_functional.py')
    tests('authorization', 'tests/test_security.py')
    run('sast', [sys.executable, '-m', 'bandit', '-r', 'app', '-f', 'json', '-o', 'reports/sast.json'], 1,
        lambda c: not report('sast.json')['errors'] and ((c == 1) == bool(report('sast.json')['results'])))
    run('secrets', ['docker', 'run', '--rm', '-v', f'{Path.cwd()}:/work', GITLEAKS, 'dir', '/work/app',
        '--config', '/work/.gitleaks.toml', '--report-format', 'json', '--report-path', '/work/reports/secrets.json',
        '--redact=100', '--exit-code', '23', '--no-banner'], 23,
        lambda c: (c == 0 and not (R / 'secrets.json').exists()) or ((c == 23) == bool(report('secrets.json'))))
    run('sca', [sys.executable, '-m', 'pip_audit', '-r', 'requirements.txt', '-f', 'json', '-o', 'reports/sca.json', '--strict'], 1,
        lambda c: bool(report('sca.json')['dependencies']) and all('vulns' in d for d in report('sca.json')['dependencies']) and
        ((c == 1) == any(d['vulns'] for d in report('sca.json')['dependencies'])))
    run('configuration', trivy('config', '--severity', 'HIGH,CRITICAL', '--exit-code', '23', '--format', 'json',
        '--output', '/work/reports/configuration.json', '/work/Dockerfile'), 23,
        lambda c: ((c == 23) == any(x.get('Misconfigurations') for x in report('configuration.json').get('Results', []))))
    run('build', ['docker', 'build', '--pull', '-t', IMAGE, '.'])
    if RESULTS['build']['status'] == 'passed':
        run('export', ['docker', 'save', '-o', 'reports/image.tar', IMAGE])
    if RESULTS.get('export', {}).get('status') == 'passed':
        run('image', trivy('image', '--input', '/work/reports/image.tar', '--scanners', 'vuln', '--severity', 'HIGH,CRITICAL',
            '--ignore-unfixed', '--exit-code', '23', '--format', 'json', '--output', '/work/reports/image.json'), 23, lambda c: ((c == 23) == any(x.get('Vulnerabilities') for x in report('image.json').get('Results', []))))
        run('sbom', trivy('image', '--input', '/work/reports/image.tar', '--format', 'cyclonedx', '--output', '/work/reports/sbom.cdx.json'), validate=lambda c: report('sbom.cdx.json')['bomFormat'] == 'CycloneDX' and bool(report('sbom.cdx.json')['components']))
    else:
        for name in ('image', 'sbom'):
            RESULTS[name] = {'status': 'error', 'detail': 'Build failed'}
    # Keep reports/image.tar: CI uploads this exact scanned image for CD promotion.
    (R / 'status.json').write_text(json.dumps(RESULTS, indent=2))


if __name__ == '__main__':
    main()
