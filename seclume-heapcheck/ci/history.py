#!/usr/bin/env python3
"""One HTML page from many heapcheck JSON reports: what was found in which build.

  history.py <directory of reports> > history.html
  history.py build-101.json build-102.json ... > history.html

Rows are the named secrets (by source file) and the detectors of --discover,
columns are the reports in the order they were made. "not checked" is shown as
such: a secret that was not looked for is not a secret that is gone. The page
loads nothing and runs no script, and like the reports it holds no secret.

Exit 0: written; 2: no report, or one that cannot be read.
"""
import html
from pathlib import Path
import sys

from compare import _discovery, _load, _scope


def read(path):
    data = _load(path)
    discovery = _discovery(data)
    if not isinstance(data.get("checkedAt"), str):
        raise ValueError("no time in the report")
    return {"name": Path(path).stem, "at": data["checkedAt"], "discovery": discovery,
            "secrets": _scope(data, allow_empty=discovery is not None)}


def cells(reports):
    """(row title, one of found/clean/unchecked with its words, per report)."""
    sources = sorted({s for r in reports for s in r["secrets"]})
    detectors = sorted({d for r in reports if r["discovery"] for d in r["discovery"]["values"]})
    for source in sources:
        yield source, [("unchecked", "not checked") if source not in r["secrets"]
                       else ("found", "found") if r["secrets"][source][1] else ("clean", "clean")
                       for r in reports]
    for detector in detectors:
        row = []
        for r in reports:
            if not r["discovery"] or detector not in r["discovery"]["detectors"]:
                row.append(("unchecked", "not checked"))
            else:
                count = r["discovery"]["values"].get(detector, 0)
                row.append(("found", f"found ({count})") if count else ("clean", "clean"))
        yield f"discovered: {detector}", row


def page(reports):
    e = html.escape
    head = "".join(f"<th>{e(r['name'])}<br><small>{e(r['at'][:16].replace('T', ' '))}</small></th>" for r in reports)
    body = "".join(f"<tr><th scope=row><code>{e(title)}</code></th>"
                   + "".join(f'<td class="{kind}">{e(words)}</td>' for kind, words in row) + "</tr>\n"
                   for title, row in cells(reports))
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
