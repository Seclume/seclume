"""Whether a commit on main is exactly what a pull request's green CI tested.

  ci_tested.py <repository> <commit>        GITHUB_TOKEN in the environment

Prints "tested=true" or "tested=false" and a "reason=" line, for
$GITHUB_OUTPUT. True only when all of this holds:

- a pull request into main that is merged names the commit (the API's
  commits/<sha>/pulls),
- that pull request's head commit has the very same tree - not a similar one:
  the same files, byte for byte, the same ci.yml among them - and
- a CI run of that head commit, for the pull request, finished green.

A rebase merge onto a main that moved since makes another tree, and CI runs.
So does every answer the API does not give, or gives in another shape: false
is the answer whenever anything is unsure.
"""
import json
import os
import sys
import urllib.request

API = "https://api.github.com/"


def github(path):
    # Only ever GitHub's API over https: the paths are built here from the
    # repository and commit names the workflow passes, never a whole URL.
    if "://" in path or path.startswith("/"):
        raise ValueError("not an API path: " + path)
    request = urllib.request.Request(API + path, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urllib.request.urlopen(request, timeout=30) as response:  # nosemgrep - https://api.github.com/ only, see above
        return json.load(response)


def tree(api, repository, sha):
    return api(f"repos/{repository}/commits/{sha}")["commit"]["tree"]["sha"]


def tested(api, repository, sha):
    """(True, why) when a green pull-request CI run covered this very tree."""
    mine = tree(api, repository, sha)
    pulls = [p for p in api(f"repos/{repository}/commits/{sha}/pulls")
             if p.get("merged_at") and p.get("base", {}).get("ref") == "main"]
    if not pulls:
        return False, f"no merged pull request names {sha}"
    for pull in pulls:
        head = pull["head"]["sha"]
        if tree(api, repository, head) != mine:
            continue
        runs = api(f"repos/{repository}/actions/workflows/ci.yml/runs"
                   f"?head_sha={head}&event=pull_request&per_page=50")["workflow_runs"]
        for run in runs:
            if (run.get("head_sha") == head and run.get("status") == "completed"
                    and run.get("conclusion") == "success"):
                return True, (f"the tree of pull request #{pull['number']}'s head {head[:12]},"
                              f" whose CI passed: {run['html_url']}")
        return False, f"pull request #{pull['number']} has this tree, but no green CI run of it"
    return False, "no merged pull request with this tree - a rebase onto a newer main"


def main(repository, sha, api=github):
    try:
        result, why = tested(api, repository, sha)
    except Exception as e:  # anything unexpected: CI runs
        result, why = False, f"could not tell ({type(e).__name__}: {e})"
    print(f"tested={'true' if result else 'false'}")
    print("reason=" + why.replace("\n", " "))
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
