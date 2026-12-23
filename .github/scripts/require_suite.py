"""Fails unless a whole test class ran and passed in a surefire XML report.

    require_suite.py <report> <least cases>

The class passed when its report is there, holds at least that many test
cases, and not one of them has a <failure>, <error> or <skipped>. A class
whose server was missing aborts in its @BeforeAll and reports every case
skipped - green to Maven, and no proof of anything.
"""
import sys
from pathlib import Path

from require_pool_tests import read_report     # refuses DTDs and entities before parsing


def problems(report, least):
    """What is wrong with the class's report; empty when it all ran and passed."""
    if not report.exists():
        return [f"missing report: {report}"]
    cases = list(read_report(report).iter("testcase"))
    found = []
    if len(cases) < least:
        found.append(f"{report.name}: {len(cases)} cases, at least {least} expected")
    for case in cases:
        for outcome in ("skipped", "failure", "error"):
            if case.find(outcome) is not None:
                found.append(f"{report.name}: {case.get('name')} {outcome}")
    return found


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    report = Path(argv[1])
    found = problems(report, int(argv[2]))
    for problem in found:
        print(f"::error title=required test class::{problem}")
    if not found:
        print(f"{report.name}: every case ran and passed")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
