import unittest
from evaluate_dast import evaluate


class DastGateTests(unittest.TestCase):
    def test_matrix(self):
        for mode in ("report-only", "enforce"):
            policy = {"mode": mode, "dast": {"enabled": True, "block_on": ["HIGH", "MEDIUM"]}}
            for risk in range(4):
                with self.subTest(mode=mode, risk=risk):
                    report = {"site": [{"alerts": [{"riskcode": str(risk)}]}]}
                    result = evaluate(policy, report)
                    self.assertEqual(result["allowed"], mode == "report-only" or risk < 2)
                    self.assertEqual(result["policy_findings"], int(risk >= 2))
            self.assertTrue(evaluate(policy, {"site": [{"alerts": []}]})["allowed"])
            with self.assertRaises(ValueError):
                evaluate(policy, {"site": []})
            with self.assertRaises(KeyError):
                evaluate(policy, {"site": [{"alerts": [{"riskcode": "9"}]}]})


if __name__ == "__main__":
    unittest.main()
