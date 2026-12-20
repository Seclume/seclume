#!/usr/bin/env python3
"""What the build fetches by name instead of by content - and that it gets no more.

    pinned_inputs.py --list  [--root .]     every input that is not pinned
    pinned_inputs.py --check [--root .]     fail on an unpinned input the ratchet does not name,
                                            and on a ratchet entry that is pinned by now
    pinned_inputs.py --pin   [--root .]     replace each image tag by tag@digest (needs crane or
                                            docker buildx and the network; a maintainer runs it)
    pinned_inputs.py --verify  [--root .]   fail on a pinned image the registry no longer serves
    pinned_inputs.py --refresh [--root .]   pin each image the registry no longer serves anew,
                                            to what its tag points to now

A container image named by its tag, a Maven distribution without
distributionSha256Sum, or an archive checked against a checksum fetched from
the same place as the archive, is whatever the registry or the mirror serves
on the day: a moved tag changes the build - and the code that runs next to the
test databases' passwords and the signing step - without a change in this
repository. .github/unpinned-inputs.json lists the inputs that are not pinned
yet; --check (run in CI) keeps the list from growing and makes it shrink: a new
unpinned input fails, and so does an entry that is pinned now and still listed.

A digest is only as lasting as a tag that points to it: a registry may delete
a manifest no tag names any more. "latest" and "2022-latest" move with every
update, and what they pointed to before may be gone a week later (SQL Server's
2022-latest@sha256:4525e3... was, in December 2026). So --check also refuses a
moving tag with a digest - pin a version tag (2022-CU27-GDR2-ubuntu-22.04) -
and --verify, run every day on its own, finds a pinned image that went anyway
before the jobs that pull it fail on it; --refresh pins it anew.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time

RATCHET = os.path.join(".github", "unpinned-inputs.json")
SCANNED = (".github", "examples")
SUFFIXES = (".yml", ".yaml", ".sh", ".properties")
NAMES = ("Dockerfile", "Containerfile")

DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
# A tag that moves with every update: what it pointed to may be deleted after.
MOVING = re.compile(r":(?:[\w.-]*-)?latest@sha256:[0-9a-f]{64}$")
# An image reference: [registry/]path[:tag][@digest], or one with a ${...} in it.
REFERENCE = re.compile(r"^[\w.${}-]+(?::\d+)?(?:/[\w.${}-]+)*(?::[\w.${}-]+)?(?:@sha256:[0-9a-f]{64})?$")
# docker / podman options that take a value as the next word.
VALUED = {"-e", "--env", "-p", "--publish", "-v", "--volume", "--name", "--network", "--net",
          "--hostname", "-h", "-m", "--memory", "--user", "-u", "--entrypoint", "-w", "--workdir",
          "--platform", "--cap-add", "--cap-drop", "--mount", "--label", "-l", "--env-file",
          "--health-cmd", "--health-interval", "--health-retries", "--health-timeout",
          "--shm-size", "--ulimit", "--add-host", "--tmpfs", "--restart", "--cpus",
          "--security-opt", "--ip", "--dns", "--log-driver", "--log-opt", "--stop-timeout",
          "--device", "--sysctl", "--pid", "--ipc", "--userns", "--group-add", "--expose",
          "--format", "-f", "--mac-address", "--memory-swap", "--pull"}


def files(root):
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in ("node_modules", "target"))
        for name in sorted(names):
            if name.startswith(NAMES) and not folder.startswith(tuple(os.path.join(root, t) for t in SCANNED)):
                path = os.path.join(folder, name)
                yield os.path.relpath(path, root).replace(os.sep, "/"), path
    for top in SCANNED:
        for folder, dirs, names in os.walk(os.path.join(root, top)):
            dirs[:] = sorted(d for d in dirs if d not in ("node_modules", "target"))
            for name in sorted(names):
                if name.endswith(SUFFIXES) or name.startswith(NAMES):
                    path = os.path.join(folder, name)
                    yield os.path.relpath(path, root).replace(os.sep, "/"), path


def logical_lines(text):
    """(line number, line) with shell continuations joined and comments dropped."""
    joined, start = "", None
    for number, line in enumerate(text.splitlines(), 1):
        stripped = re.sub(r"(^|\s)#(?!\{).*$", "", line) if not line.lstrip().startswith("- name:") else line
        if start is None:
            start = number
        if stripped.rstrip().endswith("\\"):
            joined += stripped.rstrip()[:-1] + " "
            continue
        yield start, joined + stripped
        joined, start = "", None
    if start is not None:
        yield start, joined


def words(command):
    """The command's words, quotes taken off (no expansion)."""
    return [w.strip("'\"") for w in re.findall(r"\"[^\"]*\"|'[^']*'|\S+", command)]


def image_of(args):
    """The image a docker run / create / pull names: the first word that is no option."""
    skip = False
    for word in args:
        if skip:
            skip = False
            continue
        if word.startswith("-"):
            skip = word in VALUED and "=" not in word
            continue
        return word
    return None


def is_image(word):
    return bool(word) and REFERENCE.match(word) and not word.startswith("$") and (
        "/" in word or ":" in word) and not word.startswith(("http", "./", "/"))


REGISTRY = re.compile(r"(?<![\w./@-])((?:docker\.io|quay\.io|ghcr\.io|gcr\.io|mcr\.microsoft\.com|"
                      r"public\.ecr\.aws|container-registry\.oracle\.com|registry\.k8s\.io)"
                      r"/[\w./-]+(?::[\w.${}-]+)?(?:@sha256:[0-9a-f]{64})?)")
ASSIGNED = re.compile(r"(?<![\w-])\w*image\w*=['\"]?([^'\"\s;]+)", re.I)
# Images the build makes itself: docker build -t NAME, or the admission webhook's build-image.sh NAME.
BUILT = re.compile(r"\b(?:(?:docker|podman)\s+(?:buildx\s+)?build\b.*?(?:-t|--tag)[ =]|build-image\.sh\s+)"
                   r"['\"]?([^'\"\s]+)")


def tidy(line):
    """${{ matrix.x }} as one word."""
    return re.sub(r"\$\{\{\s*(.*?)\s*\}\}", lambda m: "${{" + m.group(1).replace(" ", "") + "}}", line)


def images(text):
    """(line, reference) for each container image the text names, but those it builds itself."""
    built = {m.group(1) for m in BUILT.finditer(text)}
    return [(number, image) for number, image in named_images(text) if image not in built]


def named_images(text):
    found = []
    for number, line in logical_lines(text):
        line = tidy(line)
        match = re.match(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", line, re.I)
        if match and match.group(1).lower() != "scratch":
            found.append((number, match.group(1)))
        for match in REGISTRY.finditer(line):
            found.append((number, match.group(1)))
        for match in ASSIGNED.finditer(line):
            if is_image(match.group(1)):
                found.append((number, match.group(1)))
        match = re.match(r"^\s*(?:-\s*)?image:\s*['\"]?([^'\"\s]+)", line)
        if match:
            found.append((number, match.group(1)))
        # docker-retry.sh run / pull is docker run / pull, retried.
        for match in re.finditer(r"(?:\b(?:docker|podman)|docker-retry\.sh\"?)\s+(run|create|pull)\b(.*)", line):
            image = image_of(words(match.group(2)))
            if image and is_image(image):
                found.append((number, image))
        for match in re.finditer(r"\$\{\w*IMAGE\w*:-([^}\s]+)\}|\b\w*_?image=\$\{\w+:-([^}\s]+)\}"
                                 r"|^\s*\w*IMAGE\w*:\s*['\"]?([^'\"\s]+)", line, re.I):
            value = next(g for g in match.groups() if g)
            if is_image(value):
                found.append((number, value))
    unique, seen = [], set()
    for number, image in found:
        if (number, image) not in seen:
            seen.add((number, image))
            unique.append((number, image))
    return unique


def downloads(text):
    """(line, url) for each download checked only against a checksum from the same place."""
    found = []
    lines = list(logical_lines(text))
    for number, line in lines:
        for match in re.finditer(r"(https://\S+?)\.(sha256|sha512)\b", line):
            found.append((number, match.group(1).strip("'\"") + "  (checksum from the same server)"))
    return found


def maven_distribution(text):
    """The wrapper's distribution, when no distributionSha256Sum pins it."""
    if "distributionUrl=" in text and not re.search(r"^distributionSha256Sum=[0-9a-f]{64}\s*$", text, re.M):
        url = re.search(r"^distributionUrl=(\S+)", text, re.M).group(1)
        number = text[:text.index("distributionUrl=")].count("\n") + 1
        return [(number, url + "  (no distributionSha256Sum)")]
    return maven_wrapper_jar(text)


def maven_wrapper_jar(text):
    """The wrapper jar itself: without wrapperSha256Sum mvnw runs whatever the
    server sends, and a wrapperUrl of another version than wrapperVersion says
    the version was changed without the checksum that goes with it. With
    distributionType=only-script there is no jar: mvnw fetches Maven itself."""
    if "wrapperUrl=" not in text and "wrapperVersion=" not in text:
        return []
    if re.search(r"^distributionType=only-script\s*$", text, re.M) and "wrapperUrl=" not in text:
        return []
    found = []
    url = re.search(r"^wrapperUrl=(\S+)", text, re.M)
    version = re.search(r"^wrapperVersion=(\S+)", text, re.M)
    where = url or version
    number = text[:where.start()].count("\n") + 1
    name = url.group(1) if url else "maven-wrapper " + version.group(1)
    if not re.search(r"^wrapperSha256Sum=[0-9a-f]{64}\s*$", text, re.M):
        found.append((number, name + "  (no wrapperSha256Sum)"))
    if url and version and ("/" + version.group(1) + "/") not in url.group(1):
        found.append((number, name + "  (wrapperUrl is not wrapperVersion " + version.group(1) + ")"))
    return found


def pinned_matrix(text, image):
    """Whether an image named only as ${{ matrix.K }} has a digest in every value of K.

    The reference itself says nothing - the values do, each on its own line of
    the same file, where they are scanned as images too. So it is pinned when
    the file gives K at least one literal value and every one of them has a
    digest; a matrix built elsewhere (fromJSON) has none here and stays unpinned.
    """
    match = re.fullmatch(r"\$\{\{matrix\.(\w+)\}\}", image)
    if not match:
        return False
    values = [value for value in re.findall(r"^\s*(?:-\s*)?" + match.group(1)
                                            + r":\s*['\"]?([^'\"\s]+)['\"]?\s*$", text, re.M)
              if not value.startswith("$")]
    return bool(values) and all(DIGEST.search(value) for value in values)


def unpinned(root):
    """Sorted (file, input) for every input that is not pinned."""
    result = set()
    for relative, path in files(root):
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
        if relative.endswith("maven-wrapper.properties"):
            result.update((relative, what) for _, what in maven_distribution(text))
            continue
        result.update((relative, image) for _, image in images(text)
                      if not DIGEST.search(image) and not pinned_matrix(text, image))
        result.update((relative, url) for _, url in downloads(text))
    wrapper = os.path.join(root, ".mvn", "wrapper", "maven-wrapper.properties")
    if os.path.isfile(wrapper):
        with open(wrapper, encoding="utf-8") as f:
            result.update((".mvn/wrapper/maven-wrapper.properties", what)
                          for _, what in maven_distribution(f.read()))
    return sorted(result)


def pinned(root):
    """Sorted (file, reference) for every image pinned by digest, with no ${...} in it."""
    result = set()
    for relative, path in files(root):
        if relative.endswith("maven-wrapper.properties"):
            continue
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
        result.update((relative, image) for _, image in images(text)
                      if DIGEST.search(image) and "$" not in image)
    return sorted(result)


def moving(root):
    """Sorted (file, reference) for every image pinned under a tag that moves."""
    return [(relative, image) for relative, image in pinned(root) if MOVING.search(image)]


def check(root):
    with open(os.path.join(root, RATCHET), encoding="utf-8") as f:
        listed = {(e["file"], e["input"]) for e in json.load(f)["unpinned"]}
    found = set(unpinned(root))
    new = sorted(found - listed)
    done = sorted(listed - found)
    return new, done


def digest(image):
    """The digest a tag points to now, from the registry."""
    if shutil.which("crane"):
        out = subprocess.run(["crane", "digest", image], check=True, capture_output=True, text=True)
        return out.stdout.strip()
    out = subprocess.run(["docker", "buildx", "imagetools", "inspect", image, "--format",
                          "{{json .Manifest}}"], check=True, capture_output=True, text=True)
    return json.loads(out.stdout)["digest"]


def served(image):
    """Whether the registry still serves the pinned image - None when it did not say."""
    if shutil.which("crane"):
        command = ["crane", "manifest", image]
    else:
        command = ["docker", "buildx", "imagetools", "inspect", image]
    for attempt in range(3):
        if attempt:
            time.sleep(5 * attempt)
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode == 0:
            return True
        if re.search(r"not found|MANIFEST_UNKNOWN|manifest unknown", result.stderr + result.stdout, re.I):
            return False
    # Neither served nor said to be missing: the registry or the network failed.
    print(f"{image}: the registry did not answer - {result.stderr.strip()[:300]}")
    return None


def gone(root, unanswered=None):
    """Sorted (file, reference) for every pinned image the registry says it no longer
    serves; those it did not answer for go to unanswered."""
    answers = {}
    result = []
    for relative, image in pinned(root):
        if image not in answers:
            answers[image] = served(image)
        if answers[image] is False:
            result.append((relative, image))
        elif answers[image] is None and unanswered is not None:
            unanswered.append((relative, image))
    return result


def refresh(root):
    """Each pinned image the registry no longer serves: tag@digest anew, in place."""
    missing = {image for _, image in gone(root)}
    changed = 0
    for relative, path in files(root):
        with open(path, encoding="utf-8") as f:
            text = f.read()
        updated = text
        for image in sorted(missing):
            if image not in updated:
                continue
            if MOVING.search(image):
                raise SystemExit(f"{relative}: {image} - a moving tag; pin a version tag by hand")
            tag = DIGEST.sub("", image)
            updated = updated.replace(image, tag + "@" + digest(tag))
        if updated != text:
            with open(path, "w", encoding="utf-8") as f:
                f.write(updated)
            changed += 1
            print(f"pinned anew in {relative}")
    return changed


def pin(root):
    """Each tagged image (without ${...}) becomes tag@digest, in place."""
    changed = 0
    for relative, path in files(root):
        with open(path, encoding="utf-8") as f:
            text = f.read()
        updated = text
        for _, image in images(text):
            if DIGEST.search(image) or "$" in image:
                continue
            pinned = image + "@" + digest(image)
            updated = re.sub(r"(?<![\w./@-])" + re.escape(image) + r"(?![\w.:/@-])", pinned, updated)
        if updated != text:
            with open(path, "w", encoding="utf-8") as f:
                f.write(updated)
            changed += 1
            print(f"pinned in {relative}")
    return changed


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=".")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--pin", action="store_true")
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--refresh", action="store_true")
    mode.add_argument("--write-ratchet", action="store_true", help=argparse.SUPPRESS)
    options = parser.parse_args(argv)
    if options.list:
        for relative, what in unpinned(options.root):
            print(f"{relative}: {what}")
        return 0
    if options.write_ratchet:
        entries = [{"file": f, "input": i} for f, i in unpinned(options.root)]
        with open(os.path.join(options.root, RATCHET), "w", encoding="utf-8") as f:
            json.dump({"_comment": [
                "Inputs the build fetches by name, not by content, that are not pinned yet.",
                "pinned_inputs.py --check fails on one that is not listed here, and on one listed",
                "here that is pinned by now: this list only shrinks. --pin pins the images."],
                "unpinned": entries}, f, indent=2)
            f.write("\n")
        return 0
    if options.pin:
        pin(options.root)
        return 0
    annotate = bool(os.environ.get("GITHUB_ACTIONS"))
    if options.refresh:
        refresh(options.root)
        return 0
    if options.verify:
        unanswered = []
        missing = gone(options.root, unanswered)
        for relative, image in unanswered:
            if annotate:
                print(f"::warning file={relative},title=registry did not answer::{image}")
        for relative, image in missing:
            print(f"no longer served: {relative}: {image}")
            if annotate:
                print(f"::error file={relative},title=pinned image gone::{image} - "
                      "python3 .github/scripts/pinned_inputs.py --refresh pins it anew")
        if not missing:
            print(f"every pinned image is served ({len(pinned(options.root))} references)")
        return 1 if missing else 0
    new, done = check(options.root)
    drifting = moving(options.root)
    for relative, image in drifting:
        print(f"pinned under a moving tag: {relative}: {image}")
        if annotate:
            print(f"::error file={relative},title=moving tag pinned::{image} - what it points to "
                  "may be deleted once the tag moves; pin a version tag")
    for relative, what in new:
        print(f"not pinned: {relative}: {what}")
        if annotate:
            print(f"::error file={relative},title=unpinned input::{what} - pin it by digest or checksum")
    for relative, what in done:
        print(f"pinned now, take it off {RATCHET}: {relative}: {what}")
        if annotate:
            print(f"::error file={RATCHET},title=pinned input still listed::{relative}: {what}")
    return 1 if new or done or drifting else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
