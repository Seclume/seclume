# Security quality, measured

[![ci](https://github.com/Seclume/seclume/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Seclume/seclume/actions/workflows/ci.yml?query=branch%3Amain)
[![security](https://github.com/Seclume/seclume/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/Seclume/seclume/actions/workflows/security.yml?query=branch%3Amain)
[![codeql](https://github.com/Seclume/seclume/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/Seclume/seclume/actions/workflows/codeql.yml?query=branch%3Amain)
[![fuzz](https://github.com/Seclume/seclume/actions/workflows/fuzz.yml/badge.svg)](https://github.com/Seclume/seclume/actions/workflows/fuzz.yml)
[![mutation](https://github.com/Seclume/seclume/actions/workflows/mutation.yml/badge.svg)](https://github.com/Seclume/seclume/actions/workflows/mutation.yml)
[![OpenSSF Scorecard](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fapi.scorecard.dev%2Fprojects%2Fgithub.com%2FSeclume%2Fseclume%3Fsource%3Dbadge&query=%24.score&label=openssf%20scorecard&color=green)](https://scorecard.dev/viewer/?uri=github.com/Seclume/seclume)

What the tests of seclume establish, and how much of the code they reach. The rules for this
file:

- **Every figure is from a CI run that is linked next to it** and can be checked against the
  counts in that run's log. No figure is estimated, rounded up or taken from a local run.
- A figure is replaced by a newer one only together with the link to the run that produced it.
- What is not measured says so. An empty cell is not a zero and not a pass.

The security properties themselves, each with its attacker and its test, are in
[SECURITY-VERIFICATION.md](SECURITY-VERIFICATION.md). The attackers are in
[THREAT-MODEL.md](THREAT-MODEL.md). How to run each kind of test is in [TESTING.md](TESTING.md).

## Test architecture

| Layer | What it shows | Where it runs |
|---|---|---|
| Unit tests | each class's behaviour, including its error paths | every pull request, `core` job (31 modules) |
| Database tests | the drivers against real servers: PostgreSQL 15, 18, 19rc1; MySQL 8.4, 9.7, 26.10; MariaDB 11.4 to 13.1-rc; SQL Server 2022, 2025; Oracle Free; CockroachDB; YugabyteDB; PgBouncer | every pull request, one job per server |
| Heap and process proofs | no secret in a heap dump or anywhere in process memory after a real login - each with a negative control that must be found | `core`, `postgresql`, `security-platforms` |
| Security gate | every test that carries a security claim ran and passed - a skip fails the job | every job with a group in [`.github/security-gate.json`](.github/security-gate.json) |
| Property tests | invariants over thousands of seeded random cases: field encryption, the secret lifecycle (`SecretScopeModelTest`), URL redaction and parsing (`JdbcUrlPropertyTest`), the vendor drivers as oracles (`seclume-diff`, see below) | every pull request; `seclume-diff` on those that touch a driver or the core, and nightly (`differential.yml`, since 11.11.2026 - before, only `PgBouncerTest` of it ran in CI) |
| Hostile servers | every TLS mode against servers that refuse, break or fake TLS (`TlsNeverFallsBackTest`); logins and decoders against corrupted answers | every pull request |
| Fuzzing | Jazzer, corpus replay and coverage-guided search | `parser-fuzz` (three jobs, a minute per target) on every pull request; nightly `fuzz` |
| Mutation testing | whether the tests notice a fault put into the code | `mutation` on pull requests that touch the packages; weekly |
| Static analysis | CodeQL, Semgrep, OpenSSF Scorecard | every pull request; Scorecard on `main` |
| Dependencies | CycloneDX SBOM of everything the build uses, checked by Trivy for HIGH and CRITICAL | every pull request (`dependencies`) |
| TLS conformance | TLS-Anvil against the own TLS client; interop against OpenSSL, GnuTLS, Go's crypto/tls, rustls and JSSE | scheduled (`tls-anvil`, `tls-interop`) |
| Flakiness | the whole of `ci.yml` three times on one commit | by hand, Saturday night (`flake-hunt`) |

**What blocks a merge.** Branch protection on `main` requires 16 checks, and administrators are
held to it too: `core`, `post-quantum`, `dependencies`, `semgrep`, `postgresql (15)`,
`postgresql (18)`, `pgbouncer`, `mysql (mysql:8.4, …)`, `mysql (mariadb:11.4, …)`, `sqlserver`,
`oracle`, `cockroachdb`, `yugabytedb`, `rabbitmq`, CodeQL and `analyze`.

## Current state, 28 November 2026

Measured on `main` at
[`5c7779e`](https://github.com/Seclume/seclume/commit/5c7779ee), unless a row names another
run. Where the state was first measured and how it moved since is under [History](#history).

### Coverage

The `coverage` job of [run 46155235762](https://github.com/Seclume/seclume/actions/runs/46155235762):
the `core` job's data merged with that of the database, broker and framework jobs, so every
test that records coverage is counted wherever it ran. `covered / all`.

| | Lines | Line coverage | Branches | Branch coverage |
|---|---:|---:|---:|---:|
| **All modules with a report** | 52735 / 70522 | **74.8 %** | 24852 / 36200 | **68.7 %** |
| seclume-core | 18108 / 22413 | 80.8 % | 8865 / 11670 | 76.0 % |
| seclume-postgresql | 3330 / 4438 | 75.0 % | 1386 / 2050 | 67.6 % |
| seclume-mysql | 2736 / 3874 | 70.6 % | 1191 / 1938 | 61.5 % |
| seclume-sqlserver | 3742 / 5292 | 70.7 % | 1654 / 2743 | 60.3 % |
| seclume-oracle | 4856 / 6810 | 71.3 % | 2266 / 3442 | 65.8 % |

The security-critical packages, as named in
[`.github/coverage-critical.json`](.github/coverage-critical.json):

| Package | Lines | Line coverage | Branches | Branch coverage |
|---|---:|---:|---:|---:|
| `space.seclume.field` | 914 / 970 | 94.2 % | 497 / 542 | 91.7 % |
| `space.seclume.heapdump` | 1482 / 1581 | 93.7 % | 967 / 1086 | 89.0 % |
| `space.seclume.audit` | 435 / 470 | 92.6 % | 267 / 310 | 86.1 % |
| `space.seclume.pool` | 2396 / 2598 | 92.2 % | 867 / 1015 | 85.4 % |
| `space.seclume.tls` | 2926 / 3552 | 82.4 % | 1327 / 1774 | 74.8 % |
| `space.seclume.secret` | 3655 / 4489 | 81.4 % | 1712 / 2325 | 73.6 % |
| `space.seclume.internal` | 5472 / 6986 | 78.3 % | 3083 / 4044 | 76.2 % |
| `space.seclume.crypto` | 3065 / 4184 | 73.3 % | 913 / 1390 | 65.7 % |

Every figure in both tables has a floor in
[`.github/coverage-floors.json`](.github/coverage-floors.json): a pull request that takes one
below it fails. What keeps `crypto` and `secret` lowest is code no Linux runner can reach:
the Windows classes (`CngSigningKey` 0 / 295 lines, `WindowsStoreClientIdentity` 0 / 233,
`CngMlKem`, `CngEcdh`, `CngAesGcm`, `CngEcdsaSigner`, `DpapiSecretProvider`,
`CredentialManagerSecretProvider`, `Sspi`) run in the Windows jobs, whose coverage is not in
the merge. The job lists the least tested classes in every run.

### Mutation score

The scheduled weekly run of 22 November,
[44967731110](https://github.com/Seclume/seclume/actions/runs/44967731110) (commit `61ca1c5`).
"With a test" counts the mutants on lines some test under PIT runs; "all" also counts those on
lines none does, most of which need a server, a KMS or Windows. Every pull request that
touches one of these packages is held to a floor on the mutants of its changed lines.

| Package | Killed, of those with a test | Score with a test | Killed, of all | Score of all |
|---|---:|---:|---:|---:|
| `field` | 472 / 483 | 97.7 % | 472 / 534 | 88.4 % |
| `audit` | 276 / 300 | 92.0 % | 276 / 321 | 86.0 % |
| `crypto` | 2383 / 2596 | 91.8 % | 2383 / 3198 | 74.5 % |
| `tls` | 1839 / 2019 | 91.1 % | 1839 / 2364 | 77.8 % |
| `secret` | 1450 / 1649 | 87.9 % | 1450 / 2490 | 58.2 % |
| `pool` | 966 / 1178 | 82.0 % | 966 / 1354 | 71.3 % |
| `internal` | 2880 / 3538 | 81.4 % | 2880 / 4968 | 58.0 % |

#### Every mutant, every time: what a pull request takes over

A pull request that touches a package under mutation does not run all of the package's mutants
again. For each mutant it first asks whether the last full run already knows its result, and
takes that result over only if **nothing the result can depend on has changed**. Every mutant is
still counted, and the score is still compared with the same floor. Only the work of running a
mutant whose result cannot have changed is skipped.

A result is kept under a key, a SHA-256 over all of these
([`.github/ci-tools/pit-history`](.github/ci-tools/pit-history/README.md)):

- the mutant itself (class, method, instruction, mutator) and its class file;
- the tests PIT runs against it, by name, as this pull request's coverage assigns them;
- every class those tests can reach, by content. This is read from the class files, not the
  sources: a class a test calls, extends, annotates with or names in a string, its nested
  classes, and every class a `META-INF/services` file or another resource names;
- the whole classpath by content (every dependency jar and resource), the JDK, PIT and its
  plugins, and every setting that changes how a mutant runs: mutators, timeouts, JVM arguments.

Where the class files cannot settle what a test reaches, the key covers more, never less:

- **Open closures.** A test that loads a class by a name made at run time, or uses a framework
  that scans packages for classes, depends on every class of the project.
- **Tests that can read the repository.** A test that can get at the repository's files (a path
  of the repository named in a literal, the working directory handed to `Path.of`, its own
  class's location) depends on every file git tracks.
- **Results not taken over at all.** Only KILLED and SURVIVED are taken over. A timeout, a
  memory error or a broken run always runs again.

**Checked every week.** The weekly and the manual runs take nothing over. They run every
mutant, compare it with the result the history holds for the same key, and fail if a single
one differs. Then they write the history the next pull requests read. A difference would mean
either a flaky test or a gap in the rules above. Either is a finding to fix, not noise to
retry. The rules and what they cannot see are written down in the plugin's README. The first local check, on `audit` (20.12.2026), compared 305 taken-over results with a fresh
run, and none differed. After a change to a TLS class that the `audit` tests do not reach, 303 of
its 312 results were taken over, with the same score. After a change to `AccessLog`, which every
`audit` test reaches, none were taken over. A mutant that timed out (9 of them) always runs again,
and those take most of the package's time.

### Native sanitizers

seclume has no C code of its own: the native code it calls is OpenSSL 3 and, on Windows, CNG,
through the FFM API. OpenSSL's libcrypto is built with AddressSanitizer and
UndefinedBehaviorSanitizer, and the tests of `seclume-core` and `seclume-keys`, and the JWT and SSH tests of
`seclume-http` and `seclume-protocols`, run against that build
([`sanitizers.yml`](.github/workflows/sanitizers.yml)) on every pull request and every night.
A control - a call that reads 64 bytes of a buffer of 8 - has to be stopped by the sanitizer
in every run, or the job fails. The last four nights on `main`:

| Night | Run | Result |
|---|---|---|
| 25 Nov | [45617584597](https://github.com/Seclume/seclume/actions/runs/45617584597) | green |
| 26 Nov | [45819847612](https://github.com/Seclume/seclume/actions/runs/45819847612) | green |
| 27 Nov | [45996792099](https://github.com/Seclume/seclume/actions/runs/45996792099) | green |
| 28 Nov | [46141050011](https://github.com/Seclume/seclume/actions/runs/46141050011) | green |

### Fuzzing

Twenty coverage-guided targets, fifteen minutes each a night
([`fuzz.yml`](.github/workflows/fuzz.yml)); `parser-fuzz` replays the corpus and searches a minute per target on
every pull request. The last eight nights on `main` were green, none with a finding:
[21](https://github.com/Seclume/seclume/actions/runs/44892927601),
[22](https://github.com/Seclume/seclume/actions/runs/45011299254),
[23](https://github.com/Seclume/seclume/actions/runs/45162822233),
[24](https://github.com/Seclume/seclume/actions/runs/45397938895),
[25](https://github.com/Seclume/seclume/actions/runs/45606508219),
[26](https://github.com/Seclume/seclume/actions/runs/45810607487),
[27](https://github.com/Seclume/seclume/actions/runs/45989759686) and
[28 November](https://github.com/Seclume/seclume/actions/runs/46136915515).

### Tests

| | Count | Source |
|---|---:|---|
| Tests run by the `core` job | 6187, of them 247 skipped | Surefire's totals per module, summed, [run 46155235762](https://github.com/Seclume/seclume/actions/runs/46155235762) |
| Security regression tests in the gate | 58 (core 40, PostgreSQL 6, MySQL 4, SQL Server 4, Oracle 4) | [`.github/security-gate.json`](.github/security-gate.json) |
| Coverage-guided fuzz targets, nightly | 20 | [`.github/workflows/fuzz.yml`](.github/workflows/fuzz.yml) |

The database, broker and framework jobs run many more tests; this count is that of the one
job whose results are summed here.

## Platforms and JDKs

| | Tested | How |
|---|---|---|
| linux-x64 | everything above | every job |
| linux-arm64 | the security gate's core group | `security-platforms` |
| windows-x64, macos-arm64 | the security gate's core group; the PostgreSQL, MySQL and MongoDB drivers | `security-platforms`, `postgresql-platforms`, `mysql-platforms`, `mongodb-platforms` |
| JDK 25 (Temurin) | everything | every job; the code is compiled for release 25 |
| JDK 27 | Helidon 27 SE only | `framework-compat` |

Other JDKs and other platforms are not tested.

## Known limits and untested areas

- **No external audit.** No independent firm has audited seclume. The reviews so far are the
  project's own, each finding with its test and pull request in [REVIEWS.md](REVIEWS.md).
- **Coverage of the Windows and macOS code** is uploaded to the coverage job from December 2026 on; the figures
  above are from before that: the
  `security-platforms` jobs (all of `seclume-core` on Windows, macOS and Linux ARM64) and the
  `postgresql-platforms`, `mysql-platforms` and `mongodb-platforms` jobs (the drivers against
  servers on Windows and macOS) upload their execution data, and the coverage job measures it
  against the classes the Linux jobs compiled. SQL Server and Oracle run on Linux only.
- **Native code** is OpenSSL's and CNG's. OpenSSL runs under AddressSanitizer and
  UndefinedBehaviorSanitizer in every pull request and every night. CNG is part of Windows and
  cannot be built with a sanitizer, and MemorySanitizer is not run: it needs every library in
  the process instrumented, the JVM included.
- **Mutation testing** covers seven packages. The drivers' own code is not under it yet.
- **The constant-time measurement** found `ConstantTime.equals` leaking on two of five nights
  and not on the others or locally. The failure now names the processor, so that the red nights
  can be attributed to the code, a processor model or noise. Open until then.
- **A process killed with `SIGKILL`** wipes nothing; its locked pages go back to the kernel,
  which zeroes them before reuse. Tested only as far as that the pages were locked.
- **Property-test library.** The property tests use a seeded `Random` and a model, not jqwik:
  jqwik runs on the JUnit Platform 1.x only, and the tests run on JUnit 6. Each failure names its
  seed and round and replays with `-Dseclume.<name>.seed=`.

## History

How the figures above came about: the state before the round of work that started on
8 November 2026, and the measurements since, each as it was written down then.

### Baseline, 8 November 2026

The state before the round of work that started on 8 November 2026. It is the reference for
the before-and-after comparison.

#### Coverage

The `core` job's tests - all that need no server - with JaCoCo 0.8.14, for commit
[`1c99717`](https://github.com/Seclume/seclume/commit/1c99717e97f9d28072d288f2875a3641c0e7110a).
Its Java code and tests are those of `main` at `0ed8239`.
[Run 42475880953](https://github.com/Seclume/seclume/actions/runs/42475880953), job `core`.
The figures are `covered / all`.

| | Lines | Line coverage | Branches | Branch coverage |
|---|---:|---:|---:|---:|
| **All 29 modules with a report** | 31272 / 55618 | **56.2 %** | 14694 / 28056 | **52.4 %** |
| seclume-core | 14228 / 20924 | 68.0 % | 6786 / 10556 | 64.3 % |
| seclume-postgresql | 1296 / 4277 | 30.3 % | 530 / 1932 | 27.4 % |
| seclume-mysql | 1668 / 3593 | 46.4 % | 627 / 1724 | 36.4 % |
| seclume-sqlserver | 1404 / 5172 | 27.1 % | 580 / 2656 | 21.8 % |
| seclume-oracle | 2292 / 6656 | 34.4 % | 1037 / 3302 | 31.4 % |
| seclume-pool | 1056 / 1837 | 57.5 % | 561 / 923 | 60.8 % |
| seclume-heapdump | 1272 / 1380 | 92.2 % | 752 / 880 | 85.5 % |

The security-critical packages, as named in
[`.github/coverage-critical.json`](.github/coverage-critical.json):

| Package | Why | Lines | Line coverage | Branches | Branch coverage |
|---|---|---:|---:|---:|---:|
| `space.seclume.secret` | secret providers, scopes, wiping | 2885 / 4368 | 66.0 % | 1382 / 2245 | 61.6 % |
| `space.seclume.internal` | native memory, locking, transports, TLS plumbing, URL parsing | 3205 / 6120 | 52.4 % | 1834 / 3292 | 55.7 % |
| `space.seclume.crypto` | keys in OpenSSL/CNG, primitives | 3003 / 4079 | 73.6 % | 890 / 1370 | 65.0 % |
| `space.seclume.tls` | the own TLS client | 2690 / 3442 | 78.2 % | 1168 / 1720 | 67.9 % |
| `space.seclume.field` | field encryption | 718 / 823 | 87.2 % | 399 / 452 | 88.3 % |
| `space.seclume.audit` | the signed access log | 362 / 385 | 94.0 % | 200 / 226 | 88.5 % |
| `space.seclume.pool` | the pool: session resets, tenant isolation | 1056 / 1837 | 57.5 % | 561 / 923 | 60.8 % |
| `space.seclume.heapdump` | heap dump redaction and scanning | 1272 / 1380 | 92.2 % | 752 / 880 | 85.5 % |

**Read with care.** These are the tests that need no server. Most of a driver's code runs only
against one, in the database jobs, and those did not record coverage then: the drivers' low
figures say what the unit tests reach, not what is tested. The `coverage` job merges the
database jobs' data with the core job's. Its first figures replace this caveat once a run on
`main` has produced them. Thirteen modules have no report: ten whose tests run only in other jobs
(`seclume-spring-boot-starter`, the MongoDB modules, `seclume-redis`, `seclume-kafka`,
`seclume-elasticsearch`, `seclume-micronaut`, `seclume-helidon`, `seclume-r2dbc`), and three that are
not library code (`seclume-bench`, `seclume-tls-anvil`, `seclume-spring-test`). Two runs of the
same commit can differ by a few lines where a test's path depends on timing - `seclume-ldap`
was 84.9 % in [run 42472937189](https://github.com/Seclume/seclume/actions/runs/42472937189)
and 84.5 % in the run above.

#### Tests

| | Count | Source |
|---|---:|---|
| Tests run by the `core` job | 6045, of them 674 skipped | Surefire's results per module, [run 42475880953](https://github.com/Seclume/seclume/actions/runs/42475880953) |
| Security regression tests in the gate | 51 (core 37, PostgreSQL 5, MySQL 3, SQL Server 3, Oracle 3) | [`.github/security-gate.json`](.github/security-gate.json) at `0ed8239` |
| Fuzz test classes | 31, of them 12 with Jazzer `@FuzzTest` methods (21 methods) | the repository at `0ed8239` |
| Coverage-guided fuzz targets, nightly | 16, 15 minutes each | [`.github/workflows/fuzz.yml`](.github/workflows/fuzz.yml) |

The database jobs run more tests. They are not in this count, which is that of the one job
whose results are summed here.

#### Mutation score

PIT 1.30.1 on the four packages `mutation.yml` covered, in the scheduled
[run 42427494528](https://github.com/Seclume/seclume/actions/runs/42427494528) of 7 November
2026 (commit `1a48071`). Two scores, as `pit_report.py` reports them. "With a test" counts the
mutants on lines some test runs. "All" also counts the mutants on lines no test under PIT runs.
Most of those lines need a server, a KMS or Windows.

| Package | Killed, of those with a test | Score with a test | Killed, of all | Score of all |
|---|---:|---:|---:|---:|
| `field` | 472 / 483 | 97.7 % | 472 / 534 | 88.4 % |
| `audit` | 228 / 250 | 91.2 % | 228 / 268 | 85.1 % |
| `crypto` | 2368 / 2549 | 92.9 % | 2368 / 3148 | 75.2 % |
| `secret` | 1431 / 1641 | 87.2 % | 1431 / 2486 | 57.6 % |

`tls`, `internal` and `pool` were not under mutation testing.

#### Fuzzing

The nightly `fuzz` run on the five nights before the baseline:

| Night | Run | Result |
|---|---|---|
| 5 Nov | [42005416211](https://github.com/Seclume/seclume/actions/runs/42005416211) | red: `ConstantTimeLeakageTest` (t = -11.5), not a fuzz finding |
| 6 Nov | [42197677715](https://github.com/Seclume/seclume/actions/runs/42197677715) | green |
| 7 Nov | [42358677439](https://github.com/Seclume/seclume/actions/runs/42358677439) | red: `ConstantTimeLeakageTest` (t = 6.8, 15.3, 8.9), not a fuzz finding |
| 8 Nov | [42467135680](https://github.com/Seclume/seclume/actions/runs/42467135680) | green |

No coverage-guided target failed on these nights. An input that fails a target is uploaded as
an artifact (`crash-*`); it then goes into `src/test/resources` as a regression case, which
replays in every build.

#### Native sanitizers

Not run. seclume has no C of its own in the library: native code is OpenSSL 3 and, on
Windows, CNG, reached through the FFM API. Building OpenSSL with AddressSanitizer and running
the tests against it has not been set up yet.

### What the 8 November round found

Each finding was reproduced, has a regression test that fails on the code before the fix, and
was fixed in the same pull request.

| Finding | Found by | Fixed in |
|---|---|---|
| A vendor's JDBC URL in an error message kept its password: SQL Server's `;password=`, `//user:pw@`, Oracle's `user/pw@`, MySQL's key-value hosts | `JdbcUrlPropertyTest` (new property test) | [#266](https://github.com/Seclume/seclume/pull/266) |
| A seclume URL with `user:pw@` before its host: the password became a port or part of a host name, and was named in messages | `JdbcUrlPropertyTest` | [#266](https://github.com/Seclume/seclume/pull/266) |
| A renewal's old key stayed in OpenSSL's memory for a minute, through a checkpoint; a closed Vault PKI, SPIFFE or reloading key manager freed no key at all | the core job's red `VaultPkiTest` | [#263](https://github.com/Seclume/seclume/pull/263) |

Tested and found sound: no TLS mode of the PostgreSQL or MySQL driver falls back, against
seven hostile servers on both TLS stacks (`TlsNeverFallsBackTest`,
[#268](https://github.com/Seclume/seclume/pull/268)). Three faults put into each driver's TLS
negotiation are each detected.

### State, 12 November 2026

Measured on `main` at
[`38ca730`](https://github.com/Seclume/seclume/commit/38ca730), in
[run 43183826393](https://github.com/Seclume/seclume/actions/runs/43183826393) (jobs `core` and
`coverage`), next to the baseline above. Nothing here is estimated; where there is no run yet,
it says so.

#### Coverage

The baseline is the `core` job alone. Since [#278](https://github.com/Seclume/seclume/pull/278)
the `coverage` job merges the data of the database jobs - the drivers against their servers -
with the core job's, so the second column is all the tests that record coverage, wherever they
ran. Both differences are in it: more tests, and tests counted that ran before but were not
recorded.

| | Baseline, lines | 12 November, lines | Baseline, branches | 12 November, branches |
|---|---:|---:|---:|---:|
| **All modules with a report** | 31272 / 55618 = 56.2 % (29 modules) | 47030 / 65738 = **71.5 %** | 14694 / 28056 = 52.4 % | 21666 / 33127 = **65.4 %** |
| seclume-core | 68.0 % | 16334 / 21148 = 77.2 % | 64.3 % | 7777 / 10752 = 72.3 % |
| seclume-postgresql | 30.3 % | 3043 / 4303 = 70.7 % | 27.4 % | 1254 / 1946 = 64.4 % |
| seclume-mysql | 46.4 % | 2438 / 3593 = 67.9 % | 36.4 % | 969 / 1724 = 56.2 % |
| seclume-sqlserver | 27.1 % | 3597 / 5172 = 69.5 % | 21.8 % | 1570 / 2656 = 59.1 % |
| seclume-oracle | 34.4 % | 4596 / 6656 = 69.1 % | 31.4 % | 2059 / 3302 = 62.4 % |
| seclume-pool | 57.5 % | 1310 / 1837 = 71.3 % | 60.8 % | 696 / 923 = 75.4 % |
| seclume-heapdump | 92.2 % | 1289 / 1380 = 93.4 % | 85.5 % | 779 / 880 = 88.5 % |

The security-critical packages:

| Package | Baseline, lines | 12 November, lines | Baseline, branches | 12 November, branches |
|---|---:|---:|---:|---:|
| `space.seclume.secret` | 66.0 % | 3554 / 4384 = 81.1 % | 61.6 % | 1644 / 2249 = 73.1 % |
| `space.seclume.internal` | 52.4 % | 4208 / 6228 = 67.6 % | 55.7 % | 2337 / 3408 = 68.6 % |
| `space.seclume.crypto` | 73.6 % | 3008 / 4079 = 73.7 % | 65.0 % | 899 / 1370 = 65.6 % |
| `space.seclume.tls` | 78.2 % | 2775 / 3470 = 80.0 % | 67.9 % | 1215 / 1736 = 70.0 % |
| `space.seclume.field` | 87.2 % | 775 / 823 = 94.2 % | 88.3 % | 415 / 452 = 91.8 % |
| `space.seclume.audit` | 94.0 % | 422 / 457 = 92.3 % | 88.5 % | 246 / 286 = 86.0 % |
| `space.seclume.pool` | 57.5 % | 1310 / 1837 = 71.3 % | 60.8 % | 696 / 923 = 75.4 % |
| `space.seclume.heapdump` | 92.2 % | 1289 / 1380 = 93.4 % | 85.5 % | 779 / 880 = 88.5 % |

What is still not covered, by the job's own list of the least tested classes: the Windows
classes on a Linux runner (`CngSigningKey` 0 / 286 lines, `WindowsStoreClientIdentity`
0 / 233, `DpapiSecretProvider` 0 / 122, `Sspi` 20 / 191 - they need Windows, and no
Windows job's coverage is in the merge), and in the drivers' shared JDBC code `QueryAsCallable` (8 / 281) and
`OutParameters` (17 / 287). `crypto` did not move for the first reason. `audit` has more code
than at the baseline (457 lines, 385 then) and a lower share of it covered. Modules still
without a report: `seclume-kafka`, `seclume-micronaut`, `seclume-helidon`, and the three that
are not library code.

#### Tests

| | Baseline | 12 November | Source |
|---|---:|---:|---|
| Tests run by the `core` job | 6045, of them 674 skipped | 6135, of them 679 skipped | Surefire's totals per module, summed |
| Security regression tests in the gate | 51 | 58 (core 40, PostgreSQL 6, MySQL 4, SQL Server 4, Oracle 4) | [`.github/security-gate.json`](.github/security-gate.json) |
| Fuzz test classes | 31, of them 12 with `@FuzzTest` methods (21 methods) | 31, 12, 21 | the repository |
| Coverage-guided fuzz targets, nightly | 16 | 16 | [`.github/workflows/fuzz.yml`](.github/workflows/fuzz.yml) |

The core job's count grew little because most of what was added since runs elsewhere: in the
database jobs, the brokers' jobs and the MongoDB jobs, which this count does not sum. The
gate grew by seven tests of the findings since the baseline, all in its five groups. The regression tests in the modules without a group - mail, Redis,
Kafka, NATS, HTTP, keys, MongoDB - run in every build but are not in the gate. That is open.

#### Mutation score

A run on `main` started by hand on 12 November
([43224031993](https://github.com/Seclume/seclume/actions/runs/43224031993), commit `38ca730`),
the same two scores as at the baseline:

| Package | Baseline, with a test | 12 November, with a test | Baseline, of all | 12 November, of all |
|---|---:|---:|---:|---:|
| `field` | 97.7 % | 472 / 483 = 97.7 % | 88.4 % | 472 / 534 = 88.4 % |
| `audit` | 91.2 % | 276 / 300 = 92.0 % | 85.1 % | 276 / 321 = 86.0 % |
| `crypto` | 92.9 % | 2424 / 2596 = 93.4 % | 75.2 % | 2424 / 3198 = 75.8 % |
| `secret` | 87.2 % | 1451 / 1648 = 88.0 % | 57.6 % | 1451 / 2490 = 58.3 % |
| `tls` | not measured | 1779 / 2000 = 89.0 % | not measured | 1779 / 2362 = 75.3 % |
| `internal` | not measured | 2431 / 3016 = 80.6 % | not measured | 2431 / 4818 = 50.5 % |
| `pool` | not measured | 544 / 784 = 69.4 % | not measured | 544 / 1305 = 41.7 % |

`tls`, `internal` and `pool` are measured here for the first time, so they have no earlier
value to compare with. `pool` is the weakest: 240 mutants on lines a test runs survived, and
521 are on lines no test under PIT runs. From this run on the three have a floor in
`mutation.yml`, like the other four: the whole percent below the measured score, less one.

**13 November, PR #340** (tests aimed at survivors; run
[43460151108](https://github.com/Seclume/seclume/actions/runs/43460151108), compared with the
day's integration run [43416680859](https://github.com/Seclume/seclume/actions/runs/43416680859)):

| Package | 13 Nov, integration | PR #340 | Survivors | Classes whose survivors went |
|---|---:|---:|---:|---|
| `pool` | 789 / 1081 = 73.0 % | 934 / 1152 = 81.1 % | 292 → 218 | `PoolEntry` 24 → 0, `PooledConnection` 44 → 24, `PoolConfiguration` 13 → 2, `StatementCache` 8 → 2 |
| `internal` | 2792 / 3443 = 81.1 % | 2849 / 3451 = 82.6 % | 651 → 602 | `WireBuffer` 46 → 23, `JdbcUrl` 30 → 18, `Scram` 30 → 21 |
| `tls` | 1802 / 2000 = 90.1 % | 1819 / 2003 = 90.8 % | 198 → 184 | `HostnameMatch` 10 → 3 |
| `crypto` | 2430 / 2596 = 93.6 % | 2420 / 2596 = 93.2 % | 166 → 176 | none changed; within the run-to-run spread (93.4 % on 12 Nov) |
| `secret`, `field`, `audit` | 88.2 / 97.7 / 92.0 % | 88.1 / 97.7 / 92.0 % | | not targeted |

The floors of `pool` and `internal` rise with it, to 80 and 81. In the same PR the `coverage`
job got floors of its own (`.github/coverage-floors.json`, per module and per critical
package), and two of the new tests found faults - see REVIEWS.md, round 5.

#### Fuzzing

The nightly `fuzz` run since the baseline:

| Night | Run | Result |
|---|---|---|
| 9 Nov | [42599479454](https://github.com/Seclume/seclume/actions/runs/42599479454) | green |
| 10 Nov | [42798094688](https://github.com/Seclume/seclume/actions/runs/42798094688) | green |
| 11 Nov | [42998264173](https://github.com/Seclume/seclume/actions/runs/42998264173) | green |
| 12 Nov | [43198332453](https://github.com/Seclume/seclume/actions/runs/43198332453) | green |

#### Native sanitizers

Not run at the baseline. Now: OpenSSL's libcrypto built with AddressSanitizer and
UndefinedBehaviorSanitizer, and the tests of the modules that call it run against that build
([`sanitizers.yml`](.github/workflows/sanitizers.yml)). Green in the scheduled
[run 43205613209](https://github.com/Seclume/seclume/actions/runs/43205613209) of 12 November
on `main`. A control - a call that reads 64 bytes of 8 - has to be stopped by the sanitizer
in every run, or the job fails.

#### Findings

What reading the code found since the baseline, each with its severity, its test and its
pull request, is in [REVIEWS.md](REVIEWS.md).
