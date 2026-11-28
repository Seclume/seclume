"""The differences seclume-diff allows between seclume and a vendor driver.

    python3 allow_list.py [repository root]

Reads every ``.allow("key", "reason" + "...")`` in the differential tests
and prints one line per entry: database, key, reason. MIGRATING.md has to
name each one; test_migrating_doc.py holds the two together, so that a
difference allowed in a test is never missing from what users read before
they switch drivers.
"""
import glob
import os
import re
import sys

DATABASES = {
    "PostgresDifferentialTest": "PostgreSQL",
    "MySqlDifferentialTest": "MySQL",
    "SqlServerDifferentialTest": "SQL Server",
    "OracleDifferentialTest": "Oracle",
}
STRING = r'"((?:[^"\\]|\\.)*)"'
ALLOW = re.compile(r'\.allow\(\s*' + STRING + r'\s*,((?:\s*\+?\s*' + STRING + r')+)\s*\)')


def entries(root="."):
    """(database, key, reason) for every allowed difference, in file order."""
    found = []
    pattern = os.path.join(root, "seclume-diff", "src", "test", "java", "space", "seclume",
                           "diff", "*DifferentialTest.java")
    for path in sorted(glob.glob(pattern)):
        name = os.path.splitext(os.path.basename(path))[0]
        database = DATABASES.get(name)
        if database is None:
            continue
        with open(path, encoding="utf-8") as source:
            text = source.read()
        for match in ALLOW.finditer(text):
            reason = "".join(re.findall(STRING, match.group(2)))
            found.append((database, match.group(1), reason.replace('\\"', '"')))
    return found


if __name__ == "__main__":
    for database, key, reason in entries(sys.argv[1] if len(sys.argv) > 1 else "."):
        print(f"{database} | {key} | {reason}")
