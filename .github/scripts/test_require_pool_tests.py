import re
import tempfile
import unittest
from pathlib import Path
# Only constructs and serializes synthetic test fixtures; never parses input.
import xml.etree.ElementTree as ET  # nosemgrep: python.lang.security.use-defused-xml.use-defused-xml

from require_pool_tests import read_report, require


class RequiredPoolTestsTest(unittest.TestCase):
    def test_dtd_and_entity_input_is_rejected_before_parsing(self):
        for document in (
            '<!DOCTYPE testsuite [<!ENTITY x SYSTEM "file:///etc/passwd">]><testsuite>&x;</testsuite>',
            '<!ENTITY x "expansion"><testsuite/>',
            '<\x00!DOCTYPE testsuite><testsuite/>',
        ):
            with self.subTest(document=document), tempfile.TemporaryDirectory() as directory:
                report = Path(directory) / "report.xml"
                report.write_text(document, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "DTD/entity"):
                    read_report(report)

    def test_missing_report_is_not_a_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "missing report"):
                require("MySQL", Path(directory))

    def test_all_required_cases_must_exist_and_pass(self):
        for database in REQUIRED:
            required = REQUIRED[database]
            with self.subTest(database=database, outcome=None), \
                    tempfile.TemporaryDirectory() as directory:
                write_reports(Path(directory), required)
                self.assertEqual(sum(map(len, required.values())),
                                 require(database, Path(directory)))
            for suite, names in required.items():
                for name in names:
                    for outcome in ("skipped", "failure", "error", "missing"):
                        with self.subTest(database=database, case=name, outcome=outcome), \
                                tempfile.TemporaryDirectory() as directory:
                            write_reports(Path(directory), required, (suite, name, outcome))
                            with self.assertRaisesRegex(ValueError, f"{suite}.{re.escape(name)}"):
                                require(database, Path(directory))

    def test_the_counts_per_database_are_those_of_the_review(self):
        # 22 cases before, 14 added for what a borrow hands out.
        self.assertEqual({"PostgreSQL": 13, "MySQL": 7, "SQL Server": 7, "Oracle": 9},
                         {db: sum(map(len, s.values())) for db, s in REQUIRED.items()})

    def test_a_missing_unwrap_report_is_not_a_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            required = dict(REQUIRED["MySQL"])
            unwrap = required.pop("UnwrapAfterReturnTest")
            write_reports(Path(directory), required)
            with self.assertRaisesRegex(ValueError, "missing report.*UnwrapAfterReturnTest"):
                require("MySQL", Path(directory))
            self.assertEqual(3, len(unwrap))


SESSION = ["theNextBorrowerDoesNotInheritTheTenant", "aConnectionThatSetNothingGoesBackAsItWas",
           "statementsLeftOpenAreClosedOnReturnAndCounted",
           "hiddenProcedureStateDoesNotReachTheNextBorrower"]
UNWRAP = ["theDriverConnectionItselfIsNotLentAgain",
          "metaDataKeptPastItsBorrowIsRefusedDuringTheNext",
          "aContextViewKeptPastItsBorrowIsRefusedDuringTheNext"]


def _cases(methods, index):
    return [f"{method}(Db)[{index}]" for method in methods]


REQUIRED = {
    "PostgreSQL": {
        "SessionResetTest": _cases(SESSION, 1),
        "UnwrapAfterReturnTest": _cases(
            UNWRAP + ["aLargeObjectBlobKeptPastItsBorrowIsRefusedDuringTheNext"], 1),
        "PoolHandOnSeamTest": ["aDetachedConnectionIsOpenAndNoLongerThePools",
                               "anAdoptedConnectionIsReturnedLikeAnyOther",
                               "aFullPoolRefusesToAdopt",
                               "aConnectionFromElsewhereCannotBeDetached",
                               "tenantAndTransactionSurviveHandoffAndAreResetOnlyOnReturn"],
    },
    "MySQL": {"SessionResetTest": _cases(SESSION, 2),
              "UnwrapAfterReturnTest": _cases(UNWRAP, 2)},
    "SQL Server": {"SessionResetTest": _cases(SESSION, 3),
                   "UnwrapAfterReturnTest": _cases(UNWRAP, 3)},
    "Oracle": {
        "SessionResetTest": _cases(SESSION, 4) + ["anAlteredOracleSessionIsReplacedNotLent"],
        "UnwrapAfterReturnTest": _cases(
            UNWRAP + ["anOracleLobKeptPastItsBorrowIsRefusedDuringTheNext"], 4),
    },
}


def write_reports(directory, required, broken=None):
    """Surefire reports with every required case passed, but for the one broken."""
    for suite, names in required.items():
        root = ET.Element("testsuite")
        for name in names:
            outcome = broken[2] if broken and broken[:2] == (suite, name) else None
            if outcome == "missing":
                continue
            case = ET.SubElement(root, "testcase", name=name)
            if outcome:
                ET.SubElement(case, outcome)
        # Another database's case, skipped in this job: neither satisfies nor fails it.
        other = ET.SubElement(root, "testcase", name=f"{SESSION[0]}(Db)[9]")
        ET.SubElement(other, "skipped")
        ET.ElementTree(root).write(directory / f"TEST-space.seclume.pool.{suite}.xml")


if __name__ == "__main__":
    unittest.main()
