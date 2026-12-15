"""Regression tests for the evidence renderer (no external dependencies)."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from report import CHECKS, detail, render_html, render_summary


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, value):
        (self.root / name).write_text(json.dumps(value), encoding='utf-8')

    def test_baseline_and_gate_modes(self):
        findings = ['authorization', 'sast', 'secrets', 'sca', 'configuration', 'image']
        status = {key: {'status': 'findings' if key in findings else 'passed', 'exit_code': 1 if key in findings else 0}
                  for key, *_ in CHECKS}
        for mode, allowed, label in [('report-only', True, 'PASSED'), ('enforce', False, 'BLOCKED')]:
            gate = {'mode': mode, 'allowed': allowed, 'findings': findings, 'errors': []}
            summary = render_summary(status, gate)
            self.assertIn('| 4 | 6 | 0 | 0 |', summary)
            self.assertIn('Security Gate: ' + label, summary)
            self.assertIn(label, render_html(self.root, status, gate))

    def test_missing_and_error(self):
        summary = render_summary({'sast': {'status': 'error', 'exit_code': 2}}, {})
        self.assertIn('| 0 | 0 | 1 | 9 |', summary)
        self.assertIn('NOT EVALUATED', summary)
        self.assertIn('Report unavailable', render_html(self.root, {}, {}))

    def test_details_and_escaping(self):
        fixtures = {
            'sast.json': {'results': [{'test_id': 'B608', 'code': '<script>alert(1)</script>'}]},
            'secrets.json': [{'RuleID': 'training-rule', 'Secret': 'NEVER_RENDER_THIS', 'Match': 'NEVER_RENDER_THIS'}],
            'sca.json': {'dependencies': [{'name': 'flask', 'vulns': [{'id': 'TEST-CVE', 'fix_versions': ['3.1.1']}]}]},
            'configuration.json': {'Results': [{'Misconfigurations': [{'ID': 'TEST-CONFIG'}]}]},
            'image.json': {'Results': [{'Vulnerabilities': [{'VulnerabilityID': 'TEST-IMAGE'}]}]},
            'sbom.cdx.json': {'bomFormat': 'CycloneDX', 'components': [{'name': 'test-package'}]},
        }
        for name, value in fixtures.items():
            self.write(name, value)
        (self.root / 'authorization.xml').write_text('<testsuite><testcase name="owner"><failure message="expected 404"/></testcase></testsuite>')
        result = render_html(self.root, {}, {})
        for token in ['B608', '&lt;script&gt;alert(1)&lt;/script&gt;', 'training-rule', '[REDACTED]', 'TEST-CVE', 'TEST-CONFIG', 'TEST-IMAGE', 'test-package', 'expected 404']:
            self.assertIn(token, result)
        self.assertNotIn('NEVER_RENDER_THIS', result)
        self.assertNotIn('<script>alert(1)</script>', result)
        self.assertIn('No findings reported', detail(self.root, 'secrets', 'absent.json', 'passed'))
        (self.root / 'sast.json').write_text('broken JSON')
        self.assertIn('Unable to parse', detail(self.root, 'sast', 'sast.json', 'error'))

    def test_cli_writes_both_reports_without_modifying_evidence(self):
        self.write('status.json', {'functional': {'status': 'passed'}})
        self.write('gate.json', {'mode': 'enforce', 'allowed': False})
        before = {name: (self.root / name).read_bytes() for name in ['status.json', 'gate.json']}
        step = self.root / 'step.md'
        env = dict(os.environ, GITHUB_STEP_SUMMARY=str(step))
        subprocess.run([sys.executable, str(Path(__file__).with_name('report.py')), '--reports', str(self.root)], env=env, check=True)
        self.assertTrue((self.root / 'security-report.html').exists())
        self.assertEqual(step.read_text(encoding='utf-8').strip(), (self.root / 'summary.md').read_text(encoding='utf-8').strip())
        for name, content in before.items():
            self.assertEqual((self.root / name).read_bytes(), content)


if __name__ == '__main__':
    unittest.main()
