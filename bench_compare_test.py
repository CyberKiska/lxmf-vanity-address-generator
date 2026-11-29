import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location("bc", pathlib.Path(__file__).parent / "scripts" / "bench_compare.py")
bc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bc)


class StatsTest(unittest.TestCase):
    def test_median(self):
        self.assertEqual(bc.median([3, 1, 2]), 2)
        self.assertEqual(bc.median([4, 1, 3, 2]), 2.5)

    def test_bootstrap_deterministic(self):
        r = [1.1, 1.2, 1.3, 1.25, 1.15]
        self.assertEqual(bc.bootstrap_ci(r), bc.bootstrap_ci(r))
        low, high = bc.bootstrap_ci(r)
        self.assertTrue(1.1 <= low <= high <= 1.3)

    def test_labels(self):
        self.assertEqual(bc.label(0.80, 0.90), "LOSS-INVESTIGATE")
        self.assertEqual(bc.label(0.90, 1.00), "INCONCLUSIVE")
        self.assertEqual(bc.label(1.00, 1.30), "OK")
        self.assertEqual(bc.goal(1.20), "GOAL-MET")
        self.assertEqual(bc.goal(1.19), "GOAL-NOT-MET")

    def test_summarize_labels_constructed_runs(self):
        pairs = lambda ratio: [{"go": {"rate": 100.0, "wall_rate": 100.0},
                                "rust": {"rate": 100.0 * ratio, "wall_rate": 100.0 * ratio}}] * 5
        self.assertEqual(bc.summarize(pairs(0.8))["rate"]["label"], "LOSS-INVESTIGATE")
        self.assertEqual(bc.summarize(pairs(1.3))["rate"]["goal"], "GOAL-MET")

    def test_order_alternates(self):
        self.assertEqual([bc.order(i)[0] for i in range(4)], ["go", "rust", "go", "rust"])
        self.assertEqual(bc.order(1), ("rust", "go"))


if __name__ == "__main__":
    unittest.main()
