#!/usr/bin/env python3
"""The caches of pull requests that are gone, and the older fills of open ones.

    cache_cleanup.py [--delete]     (GH_TOKEN and GITHUB_REPOSITORY from the environment)

The dependencies job of CI fills a Maven repository for a pull request whose poms
differ from main's: about 700 MB per platform, four platforms. A pull request
that changes its poms twice has two such sets, and one that is merged or closed
keeps its own until GitHub evicts it. Past the repository's 10 GB GitHub evicts
the least recently used - main's fill too, and then every job of the next pull
request fetches from Maven Central again, which is what the fill is there to
prevent.

So this deletes the caches of a pull request that is no longer open, and of an
open one every m2- cache but the newest per key prefix (platform). Main's
caches and anything that is not a pull request's are never touched. Without
--delete it only says what it would delete.
"""
import json
import os
import re
import sys
import urllib.error
import urllib.request

API = "https://api.github.com"
PULL = re.compile(r"^refs/pull/(\d+)/merge$")
# m2-<os>-<arch>-<hash of the poms>[-...]: the platform is the first three parts.
PLATFORM = re.compile(r"^(m2-[^-]+-[^-]+)-")


def call(method, path, token):
    request = urllib.request.Request(API + path, method=method, headers={
        "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28"})
    with urllib.request.urlopen(request, timeout=30) as reply:  # nosemgrep - fixed host
        body = reply.read()
    return json.loads(body) if body else None


def caches(repo, token):
    found, page = [], 1
    while True:
        batch = call("GET", f"/repos/{repo}/actions/caches?per_page=100&page={page}",
                     token)["actions_caches"]
        found += batch
        if len(batch) < 100:
            return found
        page += 1


def doomed(all_caches, is_open):
    """The caches to delete, with why: is_open(number) says whether a PR is open."""
    out = []
    newest = {}
    for cache in all_caches:
        match = PULL.match(cache.get("ref", ""))
        if not match:
            continue
        number = int(match.group(1))
        if not is_open(number):
            out.append((cache, f"pull request #{number} is closed"))
            continue
        platform = PLATFORM.match(cache["key"])
        if not platform:
            continue
        slot = (number, platform.group(1))
        kept = newest.get(slot)
        if kept is None or cache["created_at"] > kept["created_at"]:
            if kept is not None:
                out.append((kept, f"an older fill of #{number}"))
            newest[slot] = cache
        else:
            out.append((cache, f"an older fill of #{number}"))
    return out


def main(argv):
    delete = "--delete" in argv
    token, repo = os.environ["GH_TOKEN"], os.environ["GITHUB_REPOSITORY"]
    states = {}

    def is_open(number):
        if number not in states:
            states[number] = call("GET", f"/repos/{repo}/pulls/{number}", token)["state"] == "open"
        return states[number]

    freed = 0
    for cache, why in doomed(caches(repo, token), is_open):
        size = cache["size_in_bytes"] // 1048576
        print(f"{'deleted' if delete else 'would delete'} {cache['key']} ({size} MB): {why}")
        if delete:
            try:
                call("DELETE", f"/repos/{repo}/actions/caches/{cache['id']}", token)
            except urllib.error.HTTPError as e:
                if e.code != 404:       # gone already
                    raise
        freed += size
    print(f"{freed} MB {'freed' if delete else 'to free'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
