#!/usr/bin/env python3
"""One HTML page from many heapcheck JSON reports: what was found in which build.

  history.py <directory of reports> > history.html
  history.py build-101.json build-102.json ... > history.html

Rows are the named secrets (by source file and kind) and the detectors of --discover,
columns are the reports in the order they were made. "not checked" is shown as
such: a secret that was not looked for is not a secret that is gone. The page
loads nothing and runs no script, and like the reports it holds no secret.

Exit 0: written; 2: no report, or one that cannot be read.
"""
from collections import Counter
import html
from pathlib import Path
import re
import sys

from compare import _discovery, _load, _scope


# HTML's own limit on the columns one cell can cover.
MOST_COLUMNS = 1000


def moment(at):
    """The time a report was made as something to sort by: "12:00:00.1Z" is after "12:00:00Z"."""
    parts = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d)(?::(\d\d)(?:\.(\d{1,9}))?)?Z", at) if isinstance(at, str) else None
    if not parts:
        raise ValueError("no time in the report")
    return parts[1], parts[2] or "00", (parts[3] or "").ljust(9, "0")


def read(path):
    data = _load(path)
    discovery = _discovery(data)
    return {"name": Path(path).stem, "at": moment(data.get("checkedAt")), "discovery": discovery,
            "secrets": _scope(data, allow_empty=discovery is not None)}


def rows(reports):
    """(title, {column: (found/clean, its words)}); a column that is not there was not checked.

    A row is a source as one kind, or a detector that ran at least once: the same file
    searched for as text and then as bytes is two searches, and one does not clean the other.
    """
    secrets, detectors = {}, {}
    for column, report in enumerate(reports):
        for source, (kind, found) in report["secrets"].items():
            secrets.setdefault((source, kind), {})[column] = ("found", "found") if found else ("clean", "clean")
        discovery = report["discovery"]
        for detector in discovery["detectors"] if discovery else ():
            count = discovery["values"].get(detector, 0)
            detectors.setdefault(detector, {})[column] = ("found", f"found ({count})") if count else ("clean", "clean")
    for source, kind in sorted(secrets):
        yield f"{source} ({kind})", secrets[source, kind]
    for detector in sorted(detectors):
        yield f"discovered: {detector}", detectors[detector]


def cells(row, columns):
    """The row's cells as (kind, words, columns covered), its gaps in one piece.

    With a cell for each, a source that has another path in every build makes the page
    grow with the square of the builds.
    """
    at = 0
    for column in sorted(row) + [columns]:
        while at < column:
            covered = min(column - at, MOST_COLUMNS)
            yield "unchecked", "not checked", covered
            at += covered
        if column < columns:
            yield *row[column], 1
            at = column + 1


def times(reports):
    """Each report's time to the minute, and further where another has the same one."""
    minutes = Counter(r["at"][0] for r in reports)
    seconds = Counter(r["at"][:2] for r in reports)
    for minute, second, fraction in (r["at"] for r in reports):
        text = minute.replace("T", " ")
        if minutes[minute] > 1:
            text += ":" + second
        if seconds[minute, second] > 1:
            text += "." + (fraction.rstrip("0") or "0")
        yield text


def page(reports):
    e = html.escape
    head = "".join(f"<th>{e(r['name'])}<br><small>{e(at)}</small></th>" for r, at in zip(reports, times(reports)))
    body = "".join(f"<tr><th scope=row><code>{e(title)}</code></th>"
                   + "".join(f'<td class="{kind}"' + (f" colspan={covered}" if covered > 1 else "")
                             + f">{e(words)}</td>" for kind, words, covered in cells(row, len(reports))) + "</tr>\n"
                   for title, row in rows(reports))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Heap check history</title><style>
:root{{color-scheme:light dark}}body{{font:15px/1.5 system-ui,sans-serif;margin:32px}}
div{{overflow-x:auto}}table{{border-collapse:collapse}}
th,td{{text-align:left;padding:7px 14px 7px 0;border-bottom:1px solid #8885}}
.found{{color:light-dark(#b3341c,#ff8f7a);font-weight:600}}.clean{{color:light-dark(#0b6b52,#6bdcb8)}}.unchecked{{opacity:.6}}
</style></head><body><h1>Heap check history</h1><div><table>
<tr><th></th>{head}</tr>
{body}</table></div>
<p>Each column is one heap dump at one moment. "Clean" holds for what was looked for in it.</p>
</body></html>
"""


def main(argv):
    paths = [p for a in argv for p in (sorted(Path(a).glob("*.json")) if Path(a).is_dir() else [Path(a)])]
    try:
        reports = sorted((read(p) for p in paths), key=lambda r: (r["at"], r["name"]))
        if not reports:
            raise ValueError("no reports")
    except (OSError, ValueError, TypeError, RecursionError):
        # Contents of a report and a decoder's message can contain data; neither is echoed.
        print("Cannot write a history: expected valid heapcheck JSON reports.", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(page(reports).encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
