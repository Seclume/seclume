# Contributing to seclume

Use [GitHub issues](https://github.com/Seclume/seclume/issues) for ordinary bug
reports, feature requests and design discussions. English reports and comments
are welcome. Include the affected version, module, expected and observed
behavior, and a small reproduction with synthetic data.

Report suspected vulnerabilities privately using the process in
[SECURITY.md](SECURITY.md). Do not attach production credentials or dumps
containing secrets to public issues or pull requests.

## Pull requests

Work on a dedicated branch and open a pull request against `main`. Explain the
problem, the resulting behavior, and how the change was verified. Keep changes
focused and preserve existing public API behavior unless an intentional change
is described. Describe user-facing changes in full in
[changelog/unreleased.md](changelog/unreleased.md); a change of behaviour goes under
"Upgrading" there. [CHANGELOG.md](CHANGELOG.md) keeps a short summary per release and is
written when the release is made.

The repository requires successful CI and security checks before merging.
Documentation-only pull requests also run the required checks. A change is
ready when its current commit passes; a failed check needs investigation.

A fix that comes from a code review is recorded in [REVIEWS.md](REVIEWS.md)
with its severity and pull request, and so is what a review read and found
sound.

Add automated regression tests for fixes and tests for substantial new
behavior. A useful regression exercises a concrete failure and passes after
the fix; for security checks, include a failing control where practical.
Database behavior must also be exercised against the relevant real servers
in CI. See [TESTING.md](TESTING.md) for the testing approach.

A change to a hot path - the pool's borrow and return, a driver's session
reset, what every statement or result passes through - gets the label
`benchmarks`. The benchmark workflow then runs on the pull request, and a cost
shows up as an annotation on the run, with the baseline line that would
accept it. Remove a cost nobody meant. Accept a deliberate one, the price of a
security fix for instance, in `seclume-bench/baseline.properties` in the same
pull request, with a comment that names the change and the runs the value
comes from.

## Building and checking a change

Use Java 25 and the checked-in Maven wrapper:

```sh
./mvnw -B test
./mvnw -B -pl seclume-postgresql -am test
```

On Windows, use `mvnw.cmd`. Tests needing a database or another service can be
skipped locally when it is unavailable; that does not replace the corresponding
CI integration tests. See [README.md](README.md#building-and-testing) for build
profiles and local service settings.

Follow the surrounding Java style. The build enables compiler warnings and
treats them as errors. Address warnings and confirmed findings from CodeQL,
Semgrep and the dependency checks rather than broadly suppressing them.

No credential goes into a commit, not even one that is revoked. CI runs
[gitleaks](https://github.com/gitleaks/gitleaks) over every pull request's
commits; to have it refuse such a commit before it is made, install gitleaks and
run `git config core.hooksPath .githooks` once in your clone. A key or token made
only for a test is listed in `.gitleaksignore`, or marked on its line with a
`gitleaks:allow` comment.

Keep credentials and traffic secrets out of Java heap objects. Use the existing
secret-handling APIs, keep bounds checks and cleanup intact, and do not add a
runtime dependency to a driver without discussing the effect on its design.

Every artifact and plugin the build downloads is checked in CI against its
SHA-256 in `.mvn/checksums`. After changing a dependency or plugin, run
`.github/scripts/record-checksums.sh` (add `-Prelease` or another profile if
you changed something only that one uses) and commit the new lines. Review
them as you would code: each one is a file the project now trusts. An existing
entry that no longer matches fails the build; it is never replaced by the
script.

`.mvn/maven.config` sets `aether.checksums.algorithms=SHA-1,MD5` so that a
release bundle stays under Maven Central's file limit. The same setting picks
the repository checksum a download is compared with. That comparison guards
against a broken transfer, not against the repository: whoever controls it
serves the checksum too, in any algorithm. What guards against the repository is
the SHA-256 lock above, which does not depend on this setting.

For cryptographic changes, identify the protocol or algorithm specification,
the interoperability requirements, and the test vectors used. Preserve peer
authentication and fail-closed behavior. Check [TLS.md](TLS.md) and
[PROVENANCE.md](PROVENANCE.md) when changing protocol implementations.

## Releases and vulnerability fixes

Release versions and tags are unique and follow the numbering described in
[CHANGELOG.md](CHANGELOG.md). At a release, `changelog/unreleased.md` becomes
`changelog/<version>.md`, a new empty `unreleased.md` is started, and CHANGELOG.md gets a
summary of ten to twenty lines. Release notes describe behavior changes and their
effect on users. When a release fixes a publicly known vulnerability in seclume
with an assigned CVE or advisory identifier, include that identifier and the
affected and fixed versions in the release notes. Coordinate disclosure of
non-public reports through the private reporting process first.

A release is built where anybody can build it again: `.github/scripts/release-in-linux.sh
<tag> deploy` clones the tag in a Linux container with the Temurin build named in
`.github/release-jdk`, signs and deploys from there (`check` builds the same without
signing). `reproducible.yml` then rebuilds the tag the same way and compares every jar
with Maven Central; a difference fails it, and `jar_entries_diff.py` says where - an
entry, a timestamp, the order, or an entry's file mode.
