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
CI integration tests. `-Papicheck verify` compares
the public API with the last release. [TESTING.md](TESTING.md) has the local service settings.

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

## Rules of honesty

- No placeholder that pretends to work. What is not implemented throws.
- No provisional delegation to a vendor driver, not even commented out.
- A protocol detail that cannot be established with certainty counts as unsupported rather
  than being guessed.
- Test results are reported with their output. "Should work" does not count.

## Build inputs and inventories

CI checks resolved files with entries in [the SHA-256 list](.mvn/checksums).
An ordinary CI build can still accept an unknown file. Release and rebuild
commands must also reject missing entries. Run the release check with an
empty local repository before tagging. For a dry run of the release and
Central profiles on Linux with JDK 25, without signing or publishing, use

```sh
repo=$(mktemp -d)
./mvnw -B -ntp --strict-checksums -Dmaven.repo.local="$repo" \
  -Daether.artifactResolver.postProcessor.trustedChecksums=true \
  -Daether.artifactResolver.postProcessor.trustedChecksums.failIfMissing=true \
  -Daether.artifactResolver.postProcessor.trustedChecksums.checksumAlgorithms=SHA-256 \
  -Daether.trustedChecksumsSource.summaryFile=true \
  -Daether.trustedChecksumsSource.summaryFile.basedir="$PWD/.mvn/checksums" \
  -Prelease,central -DskipTests -Dgpg.skip=true verify
```

After a dependency or plugin update, use
[`record-checksums.sh`](.github/scripts/record-checksums.sh) with the
affected profiles, including `-Prelease,central` for release inputs.
Review the diff, including transitive dependencies. Compare each new file
with a separately fetched copy, for example from Google's Maven Central
mirror at `https://maven-central.storage-download.googleapis.com/maven2/`
using the relative path in the list. A mirror cross-check can detect
different bytes but shares the same upstream. Investigate discrepancies
before accepting a new hash. Recheck with a fresh repository and recording
disabled. A negative control should remove one required entry in a temporary
copy of the list and confirm the build stops on that artifact.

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

### Component inventories

| Inventory | Generator and output | Scope |
|---|---|---|
| [CI scan](.github/workflows/security.yml) | CycloneDX 2.9.1 `makeAggregateBom`, root `target/bom.json` | Reactor dependencies including tests and benchmarks, scanned by Trivy |
| [Release](pom.xml) | CycloneDX 2.9.3 `makeAggregateBom`, root `target/bom.json` | Every deployed module and its dependencies, excluding test scope; attached to the parent POM (`seclume-parent-<version>-cyclonedx.json`) and to the GitHub release |

Keep the JDK, native libraries, build plugins, container digests and the
application's resolved runtime classpath in the deployment record. Neither
SBOM alone describes all those inputs.

### Review of build and test changes

[The three image exceptions](.github/unpinned-inputs.json) in
[CI](.github/workflows/ci.yml) exercise updated database images by tag.
The MongoDB job uses the selected MongoDB release line, PostgreSQL uses
the selected server line for both the service and its TLS control, and
SQL Server uses the selected year's `-latest` image. A tag can move.
For release evidence, record the resolved repository digest and platform
for each matrix entry from the runner that pulled it. Reproduce the run
with those digests. Remove an exception once all its variants are pinned
and run `python3 .github/scripts/pinned_inputs.py --check`.

[Gate files](.github/workflows/gates.yml) flags changes to the build,
workflows, security policy and selected guard tests. [CODEOWNERS](.github/CODEOWNERS)
requests review from one maintainer. The label alone cannot require approval.
Before release, verify the effective branch rules require independent review,
cover the latest push and restrict bypasses. For a change by the sole owner,
arrange a second eligible owner with repository write access and check the
approval on the actual pull request. Record the reviewer and reviewed commit.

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
with Maven Central, and the jars of the tools `seclume-verify` and `seclume-admission`, which
are not deployed, with the ones attached to the GitHub release; a difference fails it, and `jar_entries_diff.py` says where - an
entry, a timestamp, the order, or an entry's file mode.
