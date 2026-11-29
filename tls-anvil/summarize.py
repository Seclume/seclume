"""Summarize a TLS-Anvil run: counts, and every test that did not succeed.

Writes Markdown to stdout (for the job summary and the PR comment) and
prints GitHub annotations for the failures. With --baseline, also compares
every test with its result in the expected results and exits 1 when one got
worse (see compare()). A test that got better only prints a note: the run is
not red for it, but the baseline should be updated, or the next regression to
the old result would pass unnoticed.

A baseline that is named but missing is an error, not a report-only run: the
check would otherwise switch itself off with a renamed file.

Keys of the baseline starting with "_" are notes for the reader (the accepted
results and why); --write-expected carries them over, so that writing a new
baseline over the old one keeps them.
"""
import glob
import json
import os
import sys

# Worse is a higher rank. DISABLED is not on this scale: a test that does not
# apply to what the client offers says nothing about how well it does.
RANK = {
    "STRICTLY_SUCCEEDED": 0,
    "CONCEPTUALLY_SUCCEEDED": 1,
    "PARTIALLY_FAILED": 2,
    "FULLY_FAILED": 3,
    "TEST_SUITE_ERROR": 3,
}
DISABLED = "DISABLED"
FAILED = {"PARTIALLY_FAILED", "FULLY_FAILED", "TEST_SUITE_ERROR"}


def load(folder):
    reports = glob.glob(os.path.join(folder, "**", "report.json"), recursive=True)
    if not reports:
        sys.exit("no report.json under " + folder)
    report = json.load(open(reports[0]))
    runs = {}
    for path in glob.glob(os.path.join(folder, "**", "_testRun.json"), recursive=True):
        run = json.load(open(path))
        test_id = run.get("TestId") or os.path.basename(os.path.dirname(path))
        runs[test_id] = run
    return report, runs


def expected_results(baseline):
    """test id -> result, from a baseline of {result: [test ids]} (notes skipped)."""
    return {t: r for r, ids in baseline.items() if not r.startswith("_") for t in ids}


def compare(expected, actual):
    """Return (regressions, improvements), each a sorted list of (test, before, now).

    A regression is any change for the worse: a lower rank lost (strictly to
    conceptually succeeded, succeeded to partially failed, partially to fully
    failed), a new test that does not strictly succeed, a test that ran and is
    disabled now or is gone from the run - both mean it no longer checks
    anything, which is how a dropped feature would hide a broken one. An
    improvement is the opposite, including a disabled test that now runs and
    strictly succeeds.
    """
    regressions, improvements = [], []
    for test_id in sorted(set(expected) | set(actual)):
        before = expected.get(test_id)
        now = actual.get(test_id)
        if before == now:
            continue
        if now is None:
            if before != DISABLED:
                regressions.append((test_id, before, "missing"))
            continue
        if before is None:
            if now == DISABLED or RANK.get(now) == 0:
                improvements.append((test_id, "new", now))
            else:
                regressions.append((test_id, "new", now))
            continue
        if now == DISABLED:
            regressions.append((test_id, before, now))
            continue
        if before == DISABLED:
            (improvements if RANK.get(now) == 0 else regressions).append((test_id, before, now))
            continue
        # A result this script does not know (a newer TLS-Anvil) counts as worst.
        if RANK.get(now, 9) > RANK.get(before, 9):
            regressions.append((test_id, before, now))
        else:
            improvements.append((test_id, before, now))
    return regressions, improvements


def main():
    folder = sys.argv[1]
    baseline_path = None
    if "--baseline" in sys.argv:
        baseline_path = sys.argv[sys.argv.index("--baseline") + 1]
    write_expected = None
    if "--write-expected" in sys.argv:
        write_expected = sys.argv[sys.argv.index("--write-expected") + 1]

    baseline = None
    if baseline_path:
        if not os.path.exists(baseline_path):
            print(f"::error title=TLS-Anvil baseline missing::{baseline_path}", file=sys.stderr)
            sys.exit(f"baseline {baseline_path} does not exist")
        baseline = json.load(open(baseline_path))

    report, runs = load(folder)
    counts = {
        "Strictly succeeded": report.get("StrictlySucceededTests", 0),
        "Conceptually succeeded": report.get("ConceptuallySucceededTests", 0),
        "Partially failed": report.get("PartiallyFailedTests", 0),
        "Fully failed": report.get("FullyFailedTests", 0),
        "Disabled (not applicable)": report.get("DisabledTests", 0),
        "Test suite errors": report.get("TestSuiteErrorTests", 0),
    }
    out = ["## TLS-Anvil: seclume's TLS client", "",
           f"Strength {report.get('Strength')}, {report.get('TotalTests')} tests, "
           f"{report.get('ElapsedTime', 0) // 60000} min.", "",
           "| Result | Tests |", "|---|---|"]
    out += [f"| {name} | {count} |" for name, count in counts.items()]

    actual = {test_id: run.get("Result") or "NOT_SPECIFIED" for test_id, run in runs.items()}
    if write_expected:
        by_result = {}
        for test_id, result in actual.items():
            by_result.setdefault(result, []).append(test_id)
        written = {k: v for k, v in (baseline or {}).items() if k.startswith("_")}
        written.update({k: sorted(v) for k, v in sorted(by_result.items())})
        json.dump(written, open(write_expected, "w"), indent=2)

    failing = [(test_id, run) for test_id, run in sorted(runs.items())
               if run.get("Result") in FAILED]
    if failing:
        out += ["", "### Not passed", "", "| Test | Result | Class.method | Reason |",
                "|---|---|---|---|"]
        for test_id, run in failing:
            reason = (run.get("FailedReason") or "").replace("|", "\\|").replace("\n", " ")[:300]
            where = f"{(run.get('TestClass') or '').split('.')[-1]}.{run.get('TestMethod') or ''}"
            out.append(f"| {test_id} | {run.get('Result')} | {where} | {reason} |")
            print(f"::warning title=TLS-Anvil {test_id}::{run.get('Result')} {where}: "
                  f"{reason[:200]}", file=sys.stderr)

    regressions = []
    if baseline is not None:
        regressions, improvements = compare(expected_results(baseline), actual)
        out += ["", f"Compared with `{baseline_path}`: "
                + (f"**{len(regressions)} regression(s)**" if regressions else "no regression.")]
        for test_id, before, now in regressions:
            out.append(f"- {test_id}: {before} -> {now}")
            print(f"::error title=TLS-Anvil regression {test_id}::{before} -> {now}",
                  file=sys.stderr)
        if improvements:
            out += ["", f"{len(improvements)} test(s) better than the baseline - please update "
                    f"`{baseline_path}` from this run's `actual-results.json` (TESTING.md, "
                    "\"The TLS client against TLS-Anvil\"):"]
            for test_id, before, now in improvements:
                out.append(f"- {test_id}: {before} -> {now}")
                print(f"::notice title=TLS-Anvil improvement {test_id}::{before} -> {now}; "
                      "update the baseline", file=sys.stderr)

    print("\n".join(out))
    sys.exit(1 if regressions else 0)


if __name__ == "__main__":
    main()
