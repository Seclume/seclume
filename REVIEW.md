# Review notes for the open pull request

What this pull request changes, why, and what shows that it works. It is kept up to date while the
pull request is open, and it is rewritten for the next one. The user-facing account is
`changelog/unreleased.md`.

Every live test named here ran against real servers in local containers: PostgreSQL 16, MySQL 8.4,
SQL Server 2022 and Oracle 23ai Free. A counter-check means the test was run once more with the
change taken out or turned off, and it failed there.

## Security

| Change | Evidence |
|---|---|
| **PBKDF2 in secret pages.** Where `memfd_secret` is in use, PBKDF2 runs in seclume's HMAC (`TransformPbkdf2`), with the key, padded blocks, chaining values and every U in secret pages. Only the compression function is OpenSSL's (`SHA1/256/512_Transform`), given a context in that memory. OpenSSL's `PKCS5_PBKDF2_HMAC` is not used there, because it copies the password into ordinary memory for the length of the derivation. Without OpenSSL, the Java digests keep their key-material buffers in secret pages too. | Crash job, PostgreSQL. With OpenSSL's PBKDF2, root found the password in 3 of 20 reads of `/proc/<pid>/mem` during logins. With the fix it found nothing in 40 reads, across five forms that include the HMAC pads. `TransformPbkdf2Test`, 21 cases on Linux, matches the Java code: SHA-1/256/384/512, keys longer than a block, salts that put the padding on either side of a block's end, results longer than one hash. Speed: 270 logins/s with it, against 268 with OpenSSL's PBKDF2 (SCRAM-SHA-256, 4096 rounds). The Java-only path managed 161. |
| **Crash job** (`.github/workflows/crash.yml`, `.github/crash/`, `.github/scripts/crash_scan.py`). | Local run on all four databases (see below). zizmor clean. `pinned_inputs.py --check` clean. All images are pinned by digest. |

What the crash job checks, as run locally:

- **The seclume process is killed in the middle of logins** (PostgreSQL; the job runs all four).
  - The positive control is found in memory and in its core dump.
  - The same user cannot read the process.
  - Root reads it during logins and finds nothing.
  - Three crashes at random moments leave hs_err files without the password and no core dump.
- **The server is killed under a client.** On every database, a query in flight and a stream of
  logins each end in an `SQLException` within a second:
  - `08007` for an auto-commit statement in flight;
  - `08001`/`08006` for logins.
  - The client reconnects 2 to 10 s after the restart.
  - Its output holds no password.

### Fixes from a code review of R2DBC, MongoDB, the pool, admission, heapcheck, heap-dump redaction and process hardening

Each fix came after a test that failed on the old code; the tests named are those red tests.

| Change | Evidence |
|---|---|
| **MongoDB: a closed or handed-off session cannot act on the next caller's transaction.** The pool retires the object a session used and pools a successor; the old one, and iterables or publishers made with it, are refused before server selection. | `ClosedSessionTest` (3), `ClosedSessionPublisherTest`: before, a stale `commitTransaction()` publisher committed the next borrower's transaction. Module: 195 tests, 0 failures; the live session tests run in CI. |
| **R2DBC: no pooled connection lost on early cancel**, on every `create()` path. | `R2dbcCancelDescribeTest`: `Mono.zip(Mono.error(..), create())`, also inside `usingWhen` - borrowed 50 / returned 0 before, equal now. |
| **R2DBC: an unmappable isolation level is refused** (`0A000`), the connection unchanged. | `ConnectionTest.anIsolationLevelThatCannotBeMappedIsRefused`, `theStandardLevelsAreTakenInTheirCommonSpellings`. |
| R2DBC: auto-commit back on, statement timeout for scripts and batches, update-count statement closed at once, arrays on live rows, range check on copied rows. | `ConnectionTest`, `ResultTest`, `RowTest`; module 334 tests, 0 failures. |
| MongoDB: cursor completion without extra demand, nulls left out of reactive `distinct`, bulk retryability from the model type, partial result on a later `getMore` failure. | `CursorEndTest`, `BulkRetryableTest`, `ClientBulkWriteGetMoreTest`. |
| **Redaction of non-ASCII secrets in Flight Recorder files**, length-preserving per character. | `RecordedCharsRedactionTest` (child JVM, `Pässwört€…ß` and Latin-1 secrets; a visible non-ASCII text as control); the JDK reader reads the masked events back. |
| Redacted dumps read back for structure; stale partial copies removed; a shrinking dump ends the scan; linear placement of many matches; no UTF-16 shadow match. | `RedactorTest` (a real HotSpot dump as control), `DumpFolderTest`, `ShrunkDumpTest` (looped before), `DiscoveryTest`; 400 000 matches 0.06 s, timed out at 10 s before. Module 70 tests, 0 failures. |
| **An invalid `seclume.mlock[.required]` value fails closed.** | `ProcessHardeningTest.aMemoryLockSettingThatIsNoneOfTheValuesIsRefused` (a child made the secret with `mlock=yes` before), `MemoryLockRegressionTest`. |
| **Pool: result sets name the handed statement**, so `getStatement()` cannot reach the driver's past the `08003` guard. One small allocation per query, nothing on borrow or return. | `ResultSetsNameTheViewTest`, `HandedDelegationTest`. |
| Pool: `abort`/`setClientInfo` after the return, the rotation grace and the statement cache, commit with `readYourWrites`, settings put back at the return, 64 closed statements, a login overlapping a rotation. | `SessionSettingsOnReturnTest`, `RotationGraceTest`, `ReadWriteSplitRoutingTest`, `HandedStatementAfterReturnTest`, `RotationDuringLoginTest`; module 574 tests, 0 failures. |
| **Admission: no dumps where the sidecar cannot read them**; sidecar with `--delete-unredactable` and seccomp; options as `JDK_JAVA_OPTIONS` only. | `InjectionTest` (4 new, red before). The kind e2e job checks `JDK_JAVA_OPTIONS` now. |
| **Admission: bounded requests** (2 MiB, `413` unread; a JSON value limit; a shared byte and review budget, `503`). Opt-in NetworkPolicy: the API server is no pod, and a wrong default would make the webhook unreachable, which `failurePolicy: Ignore` turns into no injection. | `AdmissionServerTest`, `JsonTest`. The old parser held 139 MiB for 4 MiB of input and ran out of memory at `-Xmx64m`; the new one stays near 6 MiB. `helm lint` and renders with and without the policy. |
| **Heap-dump redaction overwrites inside values only**; a match reaching into the next record no longer breaks the copy. | `StructureOverlapTest` (refused as unreadable before); `CommandLineTest.aWatchedFolderIsRedactedAsDumpsArrive` with a real dump in a Linux container (kept unredacted before, as in CI). |
| **A dump that cannot be opened stops nothing else**: reported once, deleted with `--delete-unredactable`. | `DumpFolderTest.aDumpThatCannotBeOpenedStopsNothingElse` (a dump denied by ACL or mode; the look stopped at it before). |
| **Field encryption: an unreadable value is counted, not fatal**, in a rotation and a census; no key retired while one remains. `SubjectKeys` keeps shreds only while a read is under way. | `ColumnRotationTest` (2 new, red before), `SubjectKeysTest.shreddingKeepsNothingPerSubjectOnceNoReadIsUnderWay` (1000 entries before, 0 after). seclume-core: 4923 tests. |
| **SQL Server: an owed reset goes along a hand-over**; a stale carried-over cursor fails nothing; batch-first DDL after a changed setting. | `ResetGoesAlongTest`, `CursorsLeftTest`, `BatchFirstStatementTest` (21 cases, 13 red before); live on SQL Server 2022 `LocalHandOverStateTest` (temp table survived the hand-over before; error 16909; error 111). Module: 338 tests. |
| **Starter: the application's redaction secrets are always wired**; `/actuator/heapdump` in an owner-only directory swept after a crash; a `HeapDumpPath` file watched; the redact switches strict. | `RedactionSecretsWiringTest`, `HeapDumpEndpointTest` (a child JVM killed while redacting: a raw dump survived the next start before), `OomDumpRedactionTest`, `WeakenedSettingsTest`. Starter: 197 tests. |
| **No password in a query fingerprint** (tags, span attributes, JFR, messages). | `QueryFingerprintTest.noPasswordEverSurvives` (31 statements, 5 dialects; red before), `QueryMetricsTest.aPasswordIsNoTagValue`. |
| **Starter: TLS of connection details beans; client certificates against the bundle's trust.** | `ConnectionDetailsTest` (the URL's `encrypt=strict` was dropped before), `ClientAuthTrustTest` (cacerts was used before). |
| **Log masking: no line out unmasked** - a refused JUL formatter, a line during a checkpoint, a closed masker; every output checked under strict. | `JulRedactionTest.anUnsupportedDelegateNeverLeavesTheLineUnmasked`, `RestoreOffTheLogThreadTest.aWipeDuringTheRestoreNeverReleasesALineUnmasked` (unmasked 4 of 4 before), `SecretMaskerTest.aClosedInstalledMaskerDoesNotPassSecretsThrough`, starter `LogRedactionTest.aFailedStartIsReportedMasked`, `LogbackMaskingTest`, `Log4j2MaskingTest`, `JulMaskingTest`, `StrictLogRedactionTest`. |
| Log masking linear; no secret memory for a line with nothing to decode. | `LinearMaskingTest` (8 times the input took 54 times as long before; 12,000 secret scopes for 4,000 lines before, 0 now). |
| SQL Server: the varchar question about an application's statement goes as parameters of a constant query. Oracle: the LTXID loop counts in a checked int. heapcheck: no sleep under a lock. | Code scanning on this branch; `VarcharParametersTest` 6/6 and `LocalSqlServerTest` 30/30 live on SQL Server 2022, still 3 round trips in the batch test; `PendingDumpTest.aDisarmWaitsForTheRunningHook`. |
| Every mutant on a line this branch changes is killed (PBKDF2, pool). | PIT as the mutation job runs it: crypto in a Linux container, 0 survivors on changed lines; pool: `RotationDuringReturnTest` and new cases in the pool tests. |
| **SQL Server: LOGIN7 written in a send buffer of secret memory.** | The crash job: root found the obfuscated password in 1 of 40 reads before. |
| **Oracle: the login's copies of the password and its keys in secret memory.** | The crash job: root found the password in 1 of 40 reads of a process logging in to Oracle before. `LoginSecretMemoryTest` (4 steps, all red before). |
| **heapcheck: a stopped check leaves no dump** (shutdown hook; leftovers of a killed check removed after an hour). | `HeapCheckTest.aCheckStoppedDuringTheDumpLeavesNoDump` (a child JVM; the dump stayed before), `PendingDumpTest`. |
| **heapcheck: nothing taken from the examined process.** The dump goes through `jcmd` only; no JMX address from the process, no management agent started in it. | `AgentAddressTest.theCheckConnectsToNothingTheProcessNames`: the check connected to the endpoint the process published before. |
| heapcheck: named secrets in dumps over 2 GB; the dump file pinned once (`O_PATH` on Linux, held open on Windows); a secret directory with an unusable entry stops the check. | `BigDumpTest` (a sparse 3 GB file; exit 2 before), `PinnedFileTest`, `SecretDirTest`. All heapcheck classes also ran as root in a Linux container: 65 passed. |
| **Windows: the token's own DACL is protected** before the default DACL is set. | `ProcessHardeningTest.aClosedProcessTokenCannotBeAdjustedByTheUser` reads the token DACL of a closed child: full access for the user before, read and query only now. |

## Transactions

| Change | Evidence |
|---|---|
| **Oracle Transaction Guard.** On a service with `COMMIT_OUTCOME = TRUE`, a COMMIT whose answer is lost is resolved by `DBMS_APP_CONT.GET_LTXID_OUTCOME` on a second session, and only on the same database (`CON_DBID`). Committed: `commit()` returns. Not committed: `40000`, and the transaction is blocked for good. Anything else: `08007` with the reason. Without the `EXECUTE` grant it reports `08007` and names the grant. | `LocalCommitOutcomeTest`, 8 tests against a relay that swallows answers or drops requests: the first transaction of a session, a later one, after a log-in-again, a COMMIT that never arrived, off, no second session, and a variant without the grant run separately. Counter-check: the walk stopping at the piggyback turns two of them red. The full Oracle module, 429 tests, is green against both a plain service and a Transaction Guard service. |
| **How the id arrives** was measured, not assumed. It comes as server piggyback type 23, kind 7, and is always the id of the next transaction. The login answer carries it behind a replay-context piggyback (kind 8). Both are parsed by their layout and never searched for. A wrong id could be reported "not committed" while the real one committed. | Probe against 23ai Free. `GET_LTXID_OUTCOME` said committed for the id that came with the commit before, and not committed for the one still to come. |
| **Fix: answers on Transaction Guard services were cut short.** The walk stopped at the piggyback, so an auto-committed `INSERT ... SELECT` of three rows reported 0. | `anAnswerWithAnIdInFrontIsReadToTheEnd`. Red without the fix (0 instead of 3). |
| PostgreSQL keeps `08007`. Its transaction id comes back in the same packet as the COMMIT's answer, so it is lost with it. Getting it reliably costs one more round trip per COMMIT. | Built and tested, then left out on purpose. |

## SQL Server

| Change | Evidence |
|---|---|
| **The type question inside transactions.** Varchar parameters are described inside transactions too, guarded by `if (@@options & 16384) = 0` so that `XACT_ABORT` cannot cost the transaction. Before, any string parameter inside a transaction went as `nvarchar(4000)`, and against a `varchar` key that is a scan, with locks on every row. | `VarcharParametersTest` 6/6. Red before. Counter-check without the guard: `XACT_ABORT` loses the row. |
| **`rewriteBatchedInserts=true`** (opt-in): multi-row inserts in blocks of up to 1000 rows and 2098 parameters, all blocks sent as RPCs in as few requests as fit. | `InsertBatchTest`, `LocalRewrittenBatchTest` (2500 rows, 6 trips at most; a failing block; generated keys; off by default). |
| **Nulls fit a compiled statement.** A null no longer forces a new compile when its declared type differs from the value's. | `LocalBatchNullsTest`: 1000 rows, alternating null, 4 trips at most. Counter-check: 2000 round trips. |
| **Fix: session recovery stayed off after the first batch.** | `LocalSessionRecoveryTest`. Red before. |

## Oracle compatibility

| Change | Evidence |
|---|---|
| `prepareCall` takes anonymous PL/SQL blocks with `?` parameters: inputs, outputs and cursors. A `?` inside a literal or comment stays as it is. A q-quoted literal is refused, and names are not guessed. | `LocalAnonymousBlockTest` 5/5. The callable, ref-cursor and implicit-result tests are green. |

## Observability

| Change | Evidence |
|---|---|
| `seclume.query-storms=true` in Spring Boot: the N+1 detector that already existed, a warning with a suggested fix (rate-limited), and the `seclume.query.storms` counter. | `QueryStormsAutoConfigurationTest`, `QueryMetricsTest`. |

## Measured and left out

- **PostgreSQL re-parse behind `DISCARD ALL`.** The gap is the round trip that confirms the reset,
  not parsing. Sending ahead of an unconfirmed reset fails open in every variant tried.
- **PostgreSQL `unnest` batches.** −2 % with cached plans, which is seclume's path. It would need
  the values as array text on the heap.
- **MySQL byte-sized blocks.** Blocks of one size are already pipelined.
- **SQL Server deferred unprepare.** Reading its answer later can cross a `cancel()` from another
  thread.

## CI

| Change | Evidence |
|---|---|
| The crash job runs on pull requests only when they touch crypto, secret or login code (`auth/` of each driver). The rest of a driver is left to the weekly run. | The paths filter. Each run costs about 15 runner minutes. |
| The crash scripts use `head -n`/`tail -n`. The coreutils on `ubuntu-26.04` refuse the old `-20` form. | Found in a local run on an image with the same coreutils. |

Mutation testing takes 628 of a pull request's 770 runner minutes. Setup is under 3 % of that, PIT uses all four cores, and the shards were weighed again on 20.12. The rest is the analysis itself. Shorter PIT timeouts would be faster, but they would change results, so they stay.

## Checks before the pull request

- `ForbiddenApiTest`, `ErrorMessageTest`, `ConfigurationReferenceTest`: green.
- The modules touched: green with the local servers, and with
  `-Dseclume.sqlserver.allowCleartextOverUnverifiedTls=true` as CI sets it.
- Still to do: the full reactor once everything is merged into one branch.
