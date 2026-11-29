import json
import os
import subprocess
import sys
import tempfile
import unittest

from summarize import compare, expected_results

HERE = os.path.dirname(os.path.abspath(__file__))


class CompareTest(unittest.TestCase):
    def test_every_step_down_is_a_regression(self):
        regressions, improvements = compare(
            {"a": "STRICTLY_SUCCEEDED", "b": "STRICTLY_SUCCEEDED", "c": "CONCEPTUALLY_SUCCEEDED",
             "d": "PARTIALLY_FAILED", "e": "STRICTLY_SUCCEEDED"},
            {"a": "CONCEPTUALLY_SUCCEEDED", "b": "PARTIALLY_FAILED", "c": "FULLY_FAILED",
             "d": "FULLY_FAILED", "e": "TEST_SUITE_ERROR"})
        self.assertEqual(["a", "b", "c", "d", "e"], [t for t, _, _ in regressions])
        self.assertEqual([], improvements)

    def test_an_accepted_failure_that_stays_is_quiet(self):
        self.assertEqual(([], []), compare({"f": "FULLY_FAILED"}, {"f": "FULLY_FAILED"}))

    def test_a_step_up_is_only_a_note(self):
        regressions, improvements = compare(
            {"f": "FULLY_FAILED", "p": "PARTIALLY_FAILED", "c": "CONCEPTUALLY_SUCCEEDED"},
            {"f": "STRICTLY_SUCCEEDED", "p": "CONCEPTUALLY_SUCCEEDED", "c": "STRICTLY_SUCCEEDED"})
        self.assertEqual([], regressions)
        self.assertEqual(["c", "f", "p"], [t for t, _, _ in improvements])

    def test_a_new_test_has_to_strictly_succeed(self):
        regressions, improvements = compare(
            {}, {"n1": "STRICTLY_SUCCEEDED", "n2": "CONCEPTUALLY_SUCCEEDED", "n3": "FULLY_FAILED"})
        self.assertEqual([("n2", "new", "CONCEPTUALLY_SUCCEEDED"), ("n3", "new", "FULLY_FAILED")],
                         regressions)
        self.assertEqual([("n1", "new", "STRICTLY_SUCCEEDED")], improvements)

    def test_a_test_that_stops_checking_is_a_regression(self):
        regressions, _ = compare(
            {"gone": "STRICTLY_SUCCEEDED", "off": "STRICTLY_SUCCEEDED", "was-off": "DISABLED"},
            {"off": "DISABLED"})
        self.assertEqual([("gone", "STRICTLY_SUCCEEDED", "missing"),
                          ("off", "STRICTLY_SUCCEEDED", "DISABLED")], regressions)

    def test_a_disabled_test_that_starts_running(self):
        regressions, improvements = compare(
            {"x": "DISABLED", "y": "DISABLED"}, {"x": "STRICTLY_SUCCEEDED", "y": "PARTIALLY_FAILED"})
        self.assertEqual([("y", "DISABLED", "PARTIALLY_FAILED")], regressions)
        self.assertEqual([("x", "DISABLED", "STRICTLY_SUCCEEDED")], improvements)

    def test_an_unknown_result_counts_as_worst(self):
        regressions, _ = compare({"u": "PARTIALLY_FAILED"}, {"u": "SOMETHING_NEW"})
        self.assertEqual([("u", "PARTIALLY_FAILED", "SOMETHING_NEW")], regressions)

    def test_notes_in_the_baseline_are_not_results(self):
        self.assertEqual({"t": "FULLY_FAILED"},
                         expected_results({"_accepted": {"t": "why"}, "FULLY_FAILED": ["t"]}))


class CommittedBaselinesTest(unittest.TestCase):
    def test_the_fragmentation_artefact_is_the_only_accepted_failure(self):
        for offer, accepted in (("default", set()), ("tls12", {"5246-M5X6WTePcK"})):
            baseline = json.load(open(os.path.join(HERE, f"expected-results-{offer}.json")))
            failing = {t for t, r in expected_results(baseline).items()
                       if r in ("PARTIALLY_FAILED", "FULLY_FAILED", "TEST_SUITE_ERROR")}
            self.assertEqual(accepted, failing, offer)
            self.assertEqual(accepted, set(baseline.get("_accepted", {})), offer)


class CommandLineTest(unittest.TestCase):
    def run_summarize(self, results, baseline):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out")
            os.makedirs(out)
            json.dump({"Strength": 1, "TotalTests": len(results)},
                      open(os.path.join(out, "report.json"), "w"))
            for test_id, result in results.items():
                os.makedirs(os.path.join(out, test_id))
                json.dump({"TestId": test_id, "Result": result},
                          open(os.path.join(out, test_id, "_testRun.json"), "w"))
            baseline_path = os.path.join(tmp, "baseline.json")
            if baseline is not None:
                json.dump(baseline, open(baseline_path, "w"))
            written = os.path.join(tmp, "actual.json")
            done = subprocess.run(
                [sys.executable, os.path.join(HERE, "summarize.py"), out,
                 "--baseline", baseline_path, "--write-expected", written],
                capture_output=True, text=True)
            actual = json.load(open(written)) if os.path.exists(written) else None
            return done, actual

    def test_red_on_a_regression(self):
        done, _ = self.run_summarize({"a": "PARTIALLY_FAILED"}, {"STRICTLY_SUCCEEDED": ["a"]})
        self.assertEqual(1, done.returncode)
        self.assertIn("a: STRICTLY_SUCCEEDED -> PARTIALLY_FAILED", done.stdout)

    def test_green_with_a_note_on_an_improvement_and_notes_carried_over(self):
        done, actual = self.run_summarize(
            {"a": "STRICTLY_SUCCEEDED"},
            {"_accepted": {"a": "why"}, "FULLY_FAILED": ["a"]})
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertIn("better than the baseline - please update", done.stdout)
        self.assertEqual({"_accepted": {"a": "why"}, "STRICTLY_SUCCEEDED": ["a"]}, actual)

    def test_a_missing_baseline_is_an_error(self):
        done, _ = self.run_summarize({"a": "STRICTLY_SUCCEEDED"}, None)
        self.assertNotEqual(0, done.returncode)


if __name__ == "__main__":
    unittest.main()
