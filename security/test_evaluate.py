import unittest
import tempfile
import json
from pathlib import Path
from evaluate import evaluate
from report import gate_label, result_text, render_summary


class GateTests(unittest.TestCase):
    def test_report_only_is_not_labelled_passed(self):
        self.assertEqual(
            gate_label({'mode': 'report-only', 'allowed': True, 'findings': ['sast'], 'errors': []}),
            ('REPORT ONLY — FINDINGS PRESENT', 'findings'),
        )

    def test_clean_report_only_is_still_not_a_release_pass(self):
        self.assertEqual(
            gate_label({'mode': 'report-only', 'allowed': True, 'findings': [], 'errors': []}),
            ('REPORT ONLY — NO FINDINGS', 'report-only'),
        )

    def test_enforced_clean_release_is_passed(self):
        self.assertEqual(
            gate_label({'mode': 'enforce', 'allowed': True, 'findings': [], 'errors': []}),
            ('PASSED', 'passed'),
        )

    def test_report_counts_and_missing_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'sast.json').write_text(json.dumps({'results': [{'issue_severity': 'MEDIUM'}]}))
            (root / 'image.json').write_text(json.dumps({'Results': [{'Vulnerabilities': [
                {'Severity': 'HIGH', 'VulnerabilityID': 'CVE-example'},
                {'Severity': 'HIGH', 'VulnerabilityID': 'CVE-example'}]}]}))
            self.assertEqual(result_text(root, 'sast', 'findings'), '1 Medium')
            self.assertIn('2 package findings / 1 unique advisory IDs', result_text(root, 'image', 'findings'))
            self.assertEqual(result_text(root, 'sca', 'missing'), 'Not available')
            self.assertEqual(result_text(root, 'sca', 'passed'), 'Evidence unavailable or invalid')
            self.assertEqual(result_text(root, 'secrets', 'passed'), '0 matches')
            status = {'sast': {'status': 'findings', 'exit_code': 1}}
            summary = render_summary(status, {}, root)
            self.assertIn('1 Medium', summary)
            self.assertNotIn('Exit code', summary)

    def test_matrix(self):
        required = ['functional', 'authorization', 'sast']
        policy = {'required_checks': required}
        ok = {k: {'status': 'passed'} for k in required}
        self.assertTrue(evaluate(policy, ok)['allowed'])
        self.assertFalse(evaluate(policy, {}, 'report-only')['allowed'])
        self.assertFalse(evaluate(policy, dict(ok, sast={'status':'error'}), 'report-only')['allowed'])
        self.assertFalse(evaluate(policy, dict(ok, functional={'status':'findings'}), 'report-only')['allowed'])
        bola = dict(ok, authorization={'status':'findings'})
        self.assertTrue(evaluate(policy, bola, 'report-only')['allowed'])
        self.assertFalse(evaluate(policy, bola)['allowed'])


if __name__ == '__main__':
    unittest.main()
