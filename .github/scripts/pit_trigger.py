"""Whether a pull request changes anything under mutation at all.

  pit_trigger.py <base commit> <head commit>

Prints "run" or "skip", and the first files that decided it. Called by
mutation.yml's first job when ci.yml calls it for a pull request: the paths
below are the ones mutation.yml's own pull_request trigger had, before it
became part of CI (03.12.2026) - the same pull requests start it, no more and
no fewer. Which packages then run is pit_inputs.py's business, module by module.

The patterns are GitHub's: * matches within a directory, ** across them.
Run in a checkout with both commits present (fetch-depth 0).
"""
import re
import subprocess
import sys

PATHS = (
    "seclume-core/src/main/java/space/seclume/crypto/**",
    "seclume-core/src/main/java/space/seclume/secret/**",
    "seclume-core/src/main/java/space/seclume/field/**",
    "seclume-core/src/main/java/space/seclume/audit/**",
    "seclume-core/src/main/java/space/seclume/tls/**",
    "seclume-core/src/main/java/space/seclume/internal/**",
    "seclume-core/src/test/**",
    "seclume-pool/src/main/java/space/seclume/pool/**",
    "seclume-pool/src/test/**",
    "seclume-postgresql/src/main/java/space/seclume/postgresql/wire/**",
    "seclume-postgresql/src/main/java/space/seclume/postgresql/auth/**",
    "seclume-postgresql/src/test/**",
    "seclume-mysql/src/main/java/space/seclume/mysql/wire/**",
    "seclume-mysql/src/main/java/space/seclume/mysql/auth/**",
    "seclume-mysql/src/test/**",
    "seclume-sqlserver/src/main/java/space/seclume/sqlserver/tds/**",
    "seclume-sqlserver/src/test/**",
    "seclume-oracle/src/main/java/space/seclume/oracle/net/**",
    "seclume-oracle/src/main/java/space/seclume/oracle/auth/**",
    "seclume-oracle/src/test/**",
    ".github/workflows/mutation.yml",
    ".github/scripts/pit_*.py",
    ".github/pit-shards.json",
    ".github/ci-tools/pit-history/**",
)


def pattern(glob):
    """A GitHub path filter as a regular expression over the whole path."""
    out, i = [], 0
    while i < len(glob):
        if glob.startswith("**", i):
            out.append(".*")
            i += 2
        elif glob[i] == "*":
            out.append("[^/]*")
            i += 1
        elif glob[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(glob[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


MATCHERS = [pattern(glob) for glob in PATHS]


def deciding(files):
    return [name for name in files if any(m.match(name) for m in MATCHERS)]


def changed_files(base, head):
    out = subprocess.run(["git", "diff", "--name-only", f"{base}...{head}"], check=True,
                         capture_output=True, text=True).stdout
    return [line for line in out.splitlines() if line]


def main(base, head):
    files = deciding(changed_files(base, head))
    print("run" if files else "skip")
    for name in files[:10]:
        print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
