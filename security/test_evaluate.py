import unittest
from evaluate import evaluate
from report import gate_label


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

    def test_matrix(self):
        required = ['functional', 'authorization', 'sast']
        policy = {'mode': 'report-only', 'required_checks': required}
        ok = {k: {'status': 'passed'} for k in required}
        self.assertTrue(evaluate(policy, ok, True)['allowed'])
        self.assertFalse(evaluate(policy, {}, False)['allowed'])
        self.assertFalse(evaluate(policy, dict(ok, sast={'status':'error'}), False)['allowed'])
        self.assertFalse(evaluate(policy, dict(ok, functional={'status':'findings'}), False)['allowed'])
        bola = dict(ok, authorization={'status':'findings'})
        self.assertTrue(evaluate(policy, bola)['allowed'])
        self.assertFalse(evaluate(policy, bola, True)['allowed'])


if __name__ == '__main__':
    unittest.main()
