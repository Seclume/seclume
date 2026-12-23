import tempfile
import unittest
from pathlib import Path

from require_suite import problems


def report(directory, cases):
    path = Path(directory) / "TEST-x.xml"
    body = "".join(f'<testcase name="c{i}">{inner}</testcase>' for i, inner in enumerate(cases))
    path.write_text(f'<?xml version="1.0" encoding="UTF-8"?><testsuite>{body}</testsuite>',
                    encoding="utf-8")
    return path


class RequireSuiteTest(unittest.TestCase):

    def test_every_case_passed(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual([], problems(report(d, ["", ""]), 2))

    def test_a_class_aborted_before_its_cases_is_no_proof(self):
        with tempfile.TemporaryDirectory() as d:
            found = problems(report(d, ['<skipped message="no PostgreSQL"/>'] * 3), 3)
            self.assertEqual(3, len(found))

    def test_fewer_cases_than_expected_fail(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(problems(report(d, [""]), 34))

    def test_a_failure_fails(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(problems(report(d, ["", "<failure/>"]), 2))

    def test_a_missing_report_fails(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(["missing report: " + str(Path(d) / "none.xml")],
                             problems(Path(d) / "none.xml", 1))


if __name__ == "__main__":
    unittest.main()
