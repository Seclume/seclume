# Review notes for the open pull request

What this pull request changes, why, and what shows that it works. It is kept up to date while the
pull request is open, and it is rewritten for the next one. The user-facing account is
`changelog/unreleased.md`.

A counter-check means the test was run once more with the change taken out, and it failed there.

## Key material in secret memory

| Change | Evidence |
|---|---|
| **`SecretMemoryArena`** (internal): an `Arena` whose every allocation is a `SecretScope` - `memfd_secret` pages, locked pages where there are none - wiped and freed with the arena. | `SecretMemoryArenaTest`: alignment up to 4096, sizes, refused arguments, every scope freed once on close. |
| **AES round keys.** The expanded key equals the key, and every `AesKey` kept it in a plain shared arena: the Oracle login's keys from the password hash, an encrypted secret file's key, field encryption, Oracle's network encryption. Now in secret memory. A caller with an arena of its own can have the round keys put there. | `KeyMaterialInSecretMemoryTest.aesRoundKeysAreSecret` (red before). |
| **Diffie-Hellman working values** (they end as the shared secret) and **AES-GCM-SIV's message keys and keystream**. | `KeyMaterialInSecretMemoryTest` (2 more, red before). |
| **Oracle native network encryption**: the session keys, the checksum keys, the seed and keystream blocks they are derived from. | `NativeEncryptionMemoryTest`: an AES-256/SHA-256 session holds its keys in secret scopes and frees them all at close. Counter-check: 4 secret segments held before. |
| Speed. | On Windows (locked pages), JMH-style loop: sealing a field value 91 µs before, 70 µs now - its round keys no longer take a shared arena of their own. A standalone `AesKey`: 32 µs before, 39 µs now, once per connection or login. |

## HTTP and TLS ends

| Change | Evidence |
|---|---|
| **A connection the server closed is not pooled.** A response that ended with the server's close_notify left a connection nothing more comes on; it went back to the pool and the next request failed on it - a POST, which is not sent twice, for good. | `SeclumeHttpTest.aConnectionTheServerClosedIsNotPooled` (red before: the POST failed). |
| **`SeclumeSslEngine.closeInbound()` throws before the peer's close_notify**, as `SSLEngine` says; the keys are freed first. httpcore5 and httpcore-nio never call it. | `SeclumeSslEngineTest` (3 cases: after close_notify silent, before a handshake silent, otherwise `SSLException`). |
| **The token endpoint's chunk longer than its size line is refused** instead of dropping the excess. | `OAuthClientCredentialsTest.aChunkLongerThanItsSizeIsRefused` (red before: the excess was dropped). |

## Pool

| Change | Evidence |
|---|---|
| **Read/write split: a connection whose settings failed half way is dropped.** The next statement ran on it in autoCommit, where a rollback undoes nothing. | `ReadWriteSplitRoutingTest.aConnectionThatFailedItsSettingsIsNotKept` (red before). |
| **A detached connection's statements name the connection**, not the pool's closed handle. | `DetachedFrontTest` (red before). |
| **Housekeeping keeps to the keepalive and idle timeout** when they are shorter than the validation timeout: it sleeps at most a quarter of either, never below 250 ms. | `HousekeepingTickTest`. |
| **A foreign driver with no session reset and no `resetSql` is warned about, once per pool.** Forcing a reset was not an option: the right SQL depends on the database. | `ResetSqlTest.withoutAResetItIsSaidOnce` (red before). |

## Admission

| Change | Evidence |
|---|---|
| **A secret volume named twice is mounted once.** Two mounts at one path made Kubernetes refuse the patched pod after the webhook, where `failurePolicy: Ignore` no longer helps. | `InjectionTest.aSecretVolumeNamedTwiceIsMountedOnce` (red before). |
| **The pod author's text is escaped** in warnings, in the answer and in the log: annotation values and the pod name, read before the API server validated them. | `AdmissionServerTest.whatThePodsAuthorWroteIsEscapedInTheWarnings` (red before). |

## Heap dumps, heapcheck, process exposure

| Change | Evidence |
|---|---|
| **The partial copy of a redaction is its owner's only on Windows.** It took the directory's ACL. | `RedactorTest.thePartialCopyIsItsOwnersOnly`. Counter-check on this machine: a local group had read access to the copy. |
| **heapcheck: a mount namespace that cannot be read is not taken for this one.** | `ProcessHeapTest.aFileSystemThatCannotBeToldIsNotTakenForThisOne` (as a non-root user on Linux, init's namespace is unreadable). |
| **heapcheck: recorded secret names escaped; jcmd judged by "Heap dump file created"; a path with a space passed quoted.** The space was found by the new test: jcmd joins its arguments and the JVM splits them again. | `CommandLineTest.aRecordedSecretsNameCannotDriveTheTerminal` (red before), `ProcessHeapTest.aPathThatSaysFailedIsNoFailure` (a folder `failed Exception`), `aPathGoesToJcmdAsOneArgument`. |
| **Process exposure:** flags by their last occurrence; a debugger dialling out to another machine HIGH; a management config file named, not read (it could hold anything); a process that could not be closed reported. | `ProcessExposureTest` (4 new). The address parser missed `address=` as the first option; found by the test. |

## Field encryption and mutation history

| Change | Evidence |
|---|---|
| A read from a closed ring is an `SQLException` (`22000`), as a write is. | `FieldEncryptionTest.aClosedRingIsAnSqlExceptionOnReadAsOnWrite` (red before: `IllegalStateException`). |
| History: an unholdable test name leaves its result out; a closure without a hash made once; jars from the class path off a URLClassLoader; a hung git ended. | `HistoryFileTest`, `MutantKeysTest` (2 closures counted before), `RunInputsTest`. |
| HTTP: a token answer cut without close_notify is refused. | `OAuthClientCredentialsTest.anAnswerCutOffWithoutCloseNotifyIsRefused`. Counter-check: with a TCP close taken as the end, the token was used. |

## CI

| Change | Evidence |
|---|---|
| 23 more classes in `.github/security-regressions.txt`: log masking, rotation and session settings in the pool, wire buffers, client-auth trust, the Oracle and SQL Server login memory, heap-dump redaction and the heapcheck watch. Left out: `BigDumpTest` (a 3 GB file) and `TransformPbkdf2Test` (skips itself where OpenSSL's block transforms are missing, and an all-skipped class fails the job). | `security-regressions.sh` in a Linux container (`maven:3.9-eclipse-temurin-25`, no database services, as the job runs): all 65 classes ran, none all-skipped. |

## Checks before the pull request

- `ForbiddenApiTest`, `ErrorMessageTest`, `CheckpointCoverageGateTest`, `ConfigurationReferenceTest`: green.
- The modules touched, in full on Windows: seclume-core 4978 tests, seclume-http 143, seclume-pool 587,
  seclume-admission 30, seclume-oracle 439, seclume-heapcheck 71, seclume-heapdump 80 - 0 failures, 0 errors.
  The mutation-history plugin: 38 tests.
- On Linux as a non-root user (`maven:3.9-eclipse-temurin-25`): `ProcessHeapTest`, `CommandLineTest`,
  `RedactorTest`, `ProcessExposureTest`, `FieldEncryptionTest`, `SecretMemoryArenaTest`,
  `KeyMaterialInSecretMemoryTest` green; only the test that needs root skipped.
