import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch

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


class MeasurementTest(unittest.TestCase):
    def test_rejects_bad_calibration_and_inexact_limits(self):
        for rc, attempts, elapsed, wall in [(1, 10, 1, 1), (0, 0, 1, 1), (0, 10, 0, 1),
                                            (0, 10, float("nan"), 1), (0, 10, 1, 0)]:
            res = {"status": "benchmark", "attempts": attempts, "elapsed_seconds": elapsed}
            with patch.object(bc, "run_once", return_value=(rc, res, wall)), self.assertRaises(RuntimeError):
                bc.calibrate("bin", "segmented", 1, 10)
        res = {"status": "limited", "attempts": 999, "elapsed_seconds": 1}
        with patch.object(bc, "run_once", return_value=(4, res, 1)), self.assertRaises(RuntimeError):
            bc.measure("bin", "B", "segmented", 1, 1000)

    def test_cli_rejects_invalid_workers_and_duration(self):
        for args in (["--workers", "0"], ["--workers", "257"], ["--seconds", "0"], ["--seconds", "inf"]):
            with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit) as err:
                bc.main(["--baseline", "a", "--candidate", "b", "--out", "unused", *args])
            self.assertEqual(err.exception.code, 2)

    def test_cli_keeps_labels_and_ratio_when_execution_order_flips(self):
        # Stand in for two executables with the same version but different speeds.
        def run(binary, args):
            rate = 4000 if binary == __file__ else 8000
            if args[0] == "--benchmark":
                self.assertIn(args[1], ("3s", "0.5s"))
                elapsed = float(args[1][:-1])
                return 0, dict(status="benchmark", attempts=int(rate * elapsed), elapsed_seconds=elapsed), elapsed
            self.assertEqual(args[args.index("--max-attempts") + 1], "2000")
            elapsed = 2000 / rate
            return 4, dict(status="limited", attempts=2000, elapsed_seconds=elapsed), elapsed

        for first, second in (bc.LEGACY, bc.BUILDS):
            with (tempfile.TemporaryDirectory() as tmp, patch.object(bc, "run_once", run),
                  patch.object(bc, "sh", return_value="v2"), patch("sys.stdout", io.StringIO()) as table,
                  patch("sys.stderr", io.StringIO())):
                out = pathlib.Path(tmp) / "data.json"
                bc.main(["--" + first, __file__, "--" + second, bc.__file__, "--out", str(out),
                         "--seconds", "0.5", "--workers", "1", "16", "--pause", "0", "--pairs", "2",
                         "--max-pairs", "2"])
                data = json.loads(out.read_text())
            self.assertIn(first.title() + " median", table.getvalue())
            self.assertIn(second.title() + " median", table.getvalue())
            env = data["environment"]
            self.assertEqual(env[first + "_version"], "v2")
            self.assertNotEqual(env[first + "_sha256"], env[second + "_sha256"])
            self.assertEqual({c["workers"] for c in data["cells"]}, {1, 16})
            for cell in data["cells"]:
                self.assertEqual([list(pair) for pair in cell["runs"]], [[first, second], [second, first]])
                self.assertEqual(cell["summary"]["rate"]["ratio_median"], 2)


if __name__ == "__main__":
    unittest.main()
