# Unreleased

Everything merged since the last release, in full - each pull request adds its entry here. At a release this file becomes `<version>.md` and [CHANGELOG.md](../CHANGELOG.md) gets the summary.

## Upgrading

- **Seventeen integration modules are now five.** Same classes, same package names; only the artifact to depend
  on changed. The old artifacts are published once more, for this release, as poms that relocate to the new one,
  so Maven, Gradle and dependency updaters move over on their own; from the next release on they are gone.
  - `seclume-cloud`: `seclume-aws`, `seclume-azure`, `seclume-gcp`.
  - `seclume-messaging`: `seclume-kafka`, `seclume-rabbitmq`, `seclume-nats`, `seclume-redis`.
  - `seclume-protocols`: `seclume-ssh`, `seclume-mail`, `seclume-ldap`.
  - `seclume-http` takes in `seclume-jwt`, `seclume-grpc`, `seclume-elasticsearch` and `seclume-jgit`.
  - `seclume-mongodb-driver` takes in `seclume-mongodb-reactive`; `mongodb-driver-reactivestreams` is now
    optional there, so an application on the reactive API declares it (Spring Boot's reactive MongoDB starter
    brings it). The Spring Boot starter makes the reactive client only when it is on the class path.
  - Why: a release puts every module's jar, sources, javadoc, pom and SBOM into Maven Central, each signed and
    with checksums - 844 files for 0.18.0, past the monthly limit that held 0.18.0 back. With these modules
    merged, the one SBOM below and the tools off Central, a release has 448 (508 with the relocations of this
    one). Each client library stays the application's own (`provided` or `optional`), as it was in the
    separate modules.
- **One SBOM for the release instead of one per module.** It lists every published module and its
  dependencies, without test scope, and is attached to `seclume-parent`
  (`seclume-parent-<version>-cyclonedx.json`) and to the GitHub release (`seclume-<version>-cyclonedx.json`).
  An application's own SBOM is made from its resolved dependencies and is unchanged by this.
- **`seclume-verify` and `seclume-admission` are no longer on Maven Central.** Nobody depends on them as a
  library: the runnable jars are attached to each GitHub release, each with its `.asc` signature, and
  `reproducible.yml` compares the rebuilt jars with those. The admission image is still built with
  `seclume-admission/deploy/build-image.sh`. The BOM no longer manages the two.

## Fixes

- **SQL Server: `varchar` parameters inside a transaction too.** The question which text parameters meet a
  `varchar` column was only asked outside a transaction. So a statement first run inside one went as `nvarchar`:
  with `autoCommit=false`, which is the usual case under a pool or a framework.
  - What that cost: under a SQL collation the server then converted the column row by row and scanned instead
    of seeking. In an `UPDATE` or `DELETE` it took an update lock on every row it read, and waited behind any
    other open transaction.
  - The question is now asked inside a transaction as well. A statement the server cannot describe is an error.
    With `XACT_ABORT OFF` that error leaves the transaction open and committable; with `XACT_ABORT ON` it would
    roll it back. So the same request checks `@@OPTIONS` first and asks nothing when it is on: the text goes as
    `nvarchar`, and the question is asked again later.
  - Cost: the check rides in the same request. The question itself costs one round trip per statement text,
    server and process, inside a transaction as it always did outside.
  - `VarcharParametersTest` reads the cached plan inside a transaction, runs an undescribable statement between
    two inserts and commits both, and does the same under `XACT_ABORT ON`.
- **Linux: root could read the password from memory during PBKDF2, despite secret pages.** SCRAM
  (PostgreSQL) and Oracle's 12c verifier derive a key from the password with PBKDF2, done by OpenSSL where
  it is installed. OpenSSL's HMAC keeps a copy of the key, which here is the password, in ordinary memory
  of its own while the derivation runs. Root, or anything with `CAP_SYS_PTRACE`, can read that memory
  through `/proc/<pid>/mem`, which is exactly what `memfd_secret` is there to stop. In the new crash job,
  root found the password in 3 of 20 reads in the middle of PostgreSQL logins. Where secret pages are in
  use, PBKDF2 now runs in seclume's own HMAC, and only the hash's compression function is OpenSSL's
  (`SHA256_Transform` and its kin), given a context in seclume's memory. The key, the padded key blocks,
  the chaining values and every intermediate value are in secret pages, and 40 reads found nothing.
  Logins are as fast as before: 270 PostgreSQL logins/s against 268 with OpenSSL's PBKDF2. The Java
  digests, which are used without OpenSSL, keep their buffers for key material in secret pages too. The
  same user, core dumps and hs_err files were never affected: the process is not dumpable, and the copy
  lived only during the derivation.
- **Oracle: on a Transaction Guard service, an answer was read only up to the transaction id in front of
  it.** A service with `COMMIT_OUTCOME = TRUE` puts the next transaction's logical id in front of what a
  committing call answers, and the walk stopped there. In auto-commit mode an `INSERT ... SELECT` of three rows
  reported 0, and the same goes for every DDL's and auto-committed DML's outcome. The id is now read and the
  walk goes on. `LocalCommitOutcomeTest`.
- **SQL Server: session recovery stayed off after the first batch.** A connection that died while idle is put
  back on a new one only when the session holds no compiled statement, and the count of those went up with
  every batch and never down - so after the first `executeBatch` on a connection a dropped connection was an
  error for the rest of its life, closed statements or not. Giving a statement back now counts it down.
  `LocalSessionRecoveryTest`.

## Compatibility

- **Oracle: `prepareCall` takes an anonymous PL/SQL block.** `begin ... end;` and `declare ... begin ... end;`
  with `?` parameters work as in ojdbc: inputs, outputs (including a cursor the block opens), and a `?` inside a
  literal or comment left alone. Before, such a block went through as a plain query, and registering an output
  was refused. A block with a q-quoted literal is refused, because a `?` inside it could be numbered.
  `LocalAnonymousBlockTest`.

## Transactions

- **Oracle: a COMMIT whose answer was lost is asked about, with Transaction Guard.** On a service with
  `COMMIT_OUTCOME = TRUE` the driver keeps each transaction's logical id, which the server hands out before the
  transaction starts: at the login and with every commit. When the connection breaks during `commit()`, a second
  session opened the same way calls `DBMS_APP_CONT.GET_LTXID_OUTCOME`, on the same database only.
  - Committed: `commit()` returns.
  - Not committed: `SQLTransactionRollbackException` (`40000`); Oracle blocks that transaction from committing
    later.
  - Anything else: `TransactionResolutionUnknownException` (`08007`) as before, with the reason.
  - Without `EXECUTE` on `DBMS_APP_CONT` nothing changes: `08007`, and the message names the grant that would
    help.
  - On by default; `commitOutcome=off` only reports. `LocalCommitOutcomeTest`.

## Performance

- **SQL Server: a batch whose rows mix nulls and values no longer compiles the statement again at every
  change.** A compiled statement was reused only for a row whose declaration was the same text, and a null
  declares differently from a value (`decimal(38,10)` for a null decimal, `datetime2` against
  `datetime2(7)`): every switch cost a `sp_unprepare` and a `sp_prepexec`, two round trips. 1000 rows with
  every second one null took 2000 round trips; they now take the compiling first row and the requests of
  the rest. A null fits any declared type its own null converts to - an `nvarchar` null every type but a
  binary or table one, a binary null a binary type. It carries no value, so nothing can be truncated; a value
  that does not fit still compiles the statement again. `LocalBatchNullsTest`.
- **SQL Server: `rewriteBatchedInserts=true`.** The option PostgreSQL and MySQL have: a batch of a plain
  `INSERT ... VALUES (?, ...)` goes as multi-row inserts - blocks of the most rows that fit (at most 1000 rows
  and 2098 parameters per statement), the rest in falling powers of two, so a statement has a handful of shapes
  in the plan cache. All blocks travel as `sp_executesql` calls in as few requests as fit. Off by default, as
  elsewhere: a block is one statement, so it succeeds or fails as a whole, commits as a whole in auto-commit
  mode, and fires a statement trigger once. An `OUTPUT` clause, `INSERT ... SELECT`, `EXEC`, `DEFAULT VALUES`,
  a `;`, a second tuple or a nested comment keep the row-by-row path, and so does a statement asked for
  generated keys. `InsertBenchmark`'s `rewrite` row now sets it on SQL Server, against mssql-jdbc's
  `useBulkCopyForBatchInsert`. `InsertBatchTest`, `LocalRewrittenBatchTest`.

## Observability

- **The N+1 in Spring Boot with one property.** `seclume.query-storms=true` installs `QueryStorms` -
  beside the tracing listener when there is one, so spans still reach it - with
  `seclume.query-storms.threshold` (20) and `seclume.query-storms.window` (1s). A storm is logged as a warning,
  at most once a minute per statement shape, with what to do instead: a join, `in (?)` with the whole
  collection bound to one parameter, or writes as a batch or through `Pipeline`. The metrics bridge counts the
  `space.seclume.QueryStorm` event as `seclume.query.storms` by `kind` and `fingerprint`. Off by default: a
  statement listener makes every statement compute its fingerprint. `QueryStormsAutoConfigurationTest`,
  `QueryMetricsTest`.

## Build

- **A crash job, `crash.yml`.** Weekly, by hand, and on pull requests that touch login, secret or crypto
  code. It runs against all four databases.
  - It kills the seclume process in the middle of logins. It then scans its memory (as the same user,
    which must be refused, and 40 times as root), its hs_err file, its core dump and its output for the
    password in five forms. A positive control that holds the password on purpose must be found.
  - It kills the database server in a query and in logins. It expects a clean `SQLException` within a
    minute, no hang, no password in the output, and a working connection after the restart.
  - It found the PBKDF2 copy above.

- **The release builds again on Linux.** `release-in-linux.sh` installs `unzip`: without it the Maven wrapper
  fetched the `.tar.gz`, whose checksum is not the `.zip`'s it names. The trusted-checksums check in it and in
  `reproducible.yml` no longer sets `failIfMissing`, which refused the build's own modules (`seclume-core` for the
  TCK); every artifact with an entry in `.mvn/checksums` is still checked against it.
