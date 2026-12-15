import unittest
from evaluate import evaluate


class GateTests(unittest.TestCase):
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
