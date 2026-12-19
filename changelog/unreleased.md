# Unreleased

Everything merged since the last release, in full - each pull request adds its entry here. At a release this file becomes `<version>.md` and [CHANGELOG.md](../CHANGELOG.md) gets the summary.

## Upgrading

- **MongoDB Reactive waits for positive demand before creating indexes.** Subscribing alone no longer
  sends the command. An invalid initial request reports an error without creating indexes. Requesting
  one result at a time still sends a single command.

- **Inside a distributed transaction the connection no longer ends the branch itself.** `commit()`, `rollback()`,
  `setAutoCommit(true)` and `setSavepoint()` on a connection whose XA resource has a branch open (started, not
  yet prepared or ended by the transaction manager) throw `SQLException` with state `2D000` - on the driver's
  connection itself and on the handle an `XAConnection` hands out, on all four drivers (JDBC 4.3, 12.4). Before,
  they went through: on PostgreSQL, where the branch is the session's own transaction, a `commit()` committed it
  outside two-phase commit. Code that does this was already wrong under any transaction manager; there is no
  opt-out.

- **A process with a secret is closed to other processes of its user, by default.** Before the first secret,
  seclume makes the process not dumpable on Linux (no `ptrace`, no `/proc/<pid>/mem`, no core dump), gives it a
  DACL on Windows that leaves the user only ending and querying it (no memory reads, no debugger) - its threads
  as well, the ones there and every later one, so that no thread can be suspended and its registers read or set,
  and every process started from it - and denies debuggers on macOS. **On Windows a closed process cannot start
  processes**: `ProcessBuilder` and `Runtime.exec` fail with `CreatePipe error=5`, and a console program started
  without pipes ends at once (`0xC0000142`); **and JFR records no execution samples** (`jdk.ExecutionSample`,
  the CPU profile) - the sampler needs the right to suspend a thread that is closed to another process of the
  user, and a DACL cannot tell the two apart. An application that starts processes, or is profiled, sets
  `-Dseclume.startsProcesses=true`: processes start and threads made later are sampled, and they are open; the
  process and the threads it had at its first secret stay closed. On Linux, `seclume-heapcheck --in-target`
  across containers needs root against a closed process; its error now says so. It was opt-in (`-Dseclume.dumpable=false`), and its documentation said `jcmd` and
  `seclume-heapcheck --pid` stopped working on Linux: they do not - the JVM's attach mechanism is a socket, and
  it still answers (measured on JDK 25). On Windows they do stop, and `jps` no longer lists the process;
  `taskkill`, `Stop-Process` and Task Manager still end it. Nor can an agent attach to the JVM at run time
  there, from itself either: Mockito's inline mock maker and Jazzer do unless their agent is given with
  `-javaagent` at start, as the JDK asks for since 21 (JEP 451) - tests on Windows that use them do that, or
  run with `-Dseclume.dumpable=true`. `-Dseclume.dumpable=true` leaves the process open,
  for a debugger or a profiler that attaches, and is named among the weakened settings; `false` refuses the
  first secret where the process cannot be closed; a value that is neither is refused. On Linux the process's
  own `/proc/self/mem`, `environ` and `auxv` are closed to it as well: seclume reads none of them.

- Use the HTTP placeholder overload with explicit servers. The first-request overload is deprecated.
- TLS record sequence restoration is package-private. Oracle native encryption requires integrity
  whenever AES is selected. Use TCPS to authenticate the server.
- NATS challenge logins require TLS unless explicitly allowed with `allowPlaintext=true`.
- RDS IAM checks all URL endpoints and Aurora instance patterns and rejects Patroni address ranges.
  Inline credentials are refused across spelling variants, including integrated SQL Server logins.

- **What a pooled borrow hands out belongs to that borrow.** Kept past its return, it ran in the session of
  whoever borrowed the connection next - another tenant's - because the driver connection refused only while
  it was in the pool. Now `DatabaseMetaData`, PostgreSQL large objects and their `Blob`s, and Oracle LOBs
  remember the borrow they were made in and refuse after it (`08003`), during the next borrow too. `unwrap`
  on a pooled connection returns, for seclume's public interfaces (`SessionContext`, `Pipelined`,
  `RoundTrips`, ...), a view that refuses after the borrow - no longer the driver's own object, so `==`
  against it no longer holds. Unwrapping the driver's own connection, its session or an unknown
  extension retires the physical connection on return.

## Changed

- **Refusals and handovers as metrics, without a secret in them.** Two new Flight Recorder events:
  `space.seclume.ProtectionRefused` - strict refusing a contradicting setting or `tlsStack=jsse`, or a secret page
  refused under `seclume.mlock.required`, by rule and the setting's name, never a value - and
  `space.seclume.PoolHandover` for every `detach` and `adopt` of a pool, by pool, direction and outcome. The
  starter's Micrometer bridge and `seclume-opentelemetry`'s `SeclumeMetrics` count them as
  `seclume.protection.refusals{rule, setting}` and `seclume.pool.handovers{pool, direction, outcome}`.

- **`-Dseclume.strict=true` holds the heap promise instead of describing it.** Off by default; nothing changes
  without it. With it, `tlsStack=jsse` is refused on all four drivers (SQLState `08001`): the JDK's TLS keeps the
  session keys, and briefly what it decrypts, on the heap. A secret page that cannot be both locked into RAM and
  kept out of crash dumps is refused, as with `seclume.mlock.required=true` - on macOS, which cannot keep a page
  out of a core dump, every secret page. The process is closed to other processes of its user before the first
  secret, or no secret is made, as with `seclume.dumpable=false`. A setting that would weaken one of these
  (`seclume.mlock=false`, `seclume.mlock.required=false`, `seclume.dumpable=true`, `seclume.startsProcesses=true`,
  `seclume.secretmem=false`) is not overridden in silence: the first secret is refused, naming both settings. On
  Windows a strict process therefore cannot start processes, and JFR records no execution samples. With the
  Spring Boot starter and `seclume.logging.redact=true`, masking that does not work stops the start, as with
  `seclume.logging.redact.strict=true`; `redact.strict=false` contradicts it and is refused. Rows, bound
  parameters and the application's own secrets stay outside it, as before (`Sensitive` for columns).
  `seclume-verify --doctor` reports whether strict is on, a setting that contradicts it, whether the connection's
  `tlsStack` passes it, whether the process is closed and whether `memfd_secret` pages are in use. The README
  recommends strict for production.

- On Windows a failed `VirtualLock` now reports the native error code. After
  error 1453, `-Dseclume.mlock.windowsMinKiB=1024` allows one attempt to raise
  the current process's minimum working set to 1 MiB. The default leaves
  the process limits unchanged. The configured minimum must be above the
  current minimum and below the maximum. If locking still fails,
  `-Dseclume.mlock.required=true` continues to refuse the allocation.

- **The migration tool reads standalone HikariCP and Spring Hikari settings.** It checks for
  conflicting data source URLs and database users, flags custom pgjdbc TLS settings for review
  and reports initialization SQL that needs manual migration.

- **MongoDB: `commandOption(name, value)` on aggregations and change streams** (MongoDB Java driver 5.17,
  which seclume-mongodb-driver now builds against). A field set by name reaches the `aggregate` command,
  encoded through the codec registry as the official driver encodes it - on `AggregateIterable`,
  `ChangeStreamIterable` and their reactive publishers.

- **Linux: AES-GCM in the kernel, on request.** `-Dseclume.crypto.aesGcm=kernel` encrypts TLS records through the
  kernel's crypto API (`AF_ALG`, `gcm(aes)`): the key goes in once, and the key schedule made from it is the
  kernel's - no copy in memory seclume does not own, as OpenSSL's context keeps one. What the key is made from - the
  traffic secret, under TLS 1.2 the key itself - stays in seclume's `SecretScope`, as in every mode: a KeyUpdate
  and a hand-over need it. It works for every
  socket. Where the kernel has no `algif_aead` or a sandbox refuses the socket, the
  connection is refused and says why.

- **XA branch state can be read and restored.** `AbstractXaResource.branch()` describes the open branch (its
  Xid and whether it was ended), and `continueBranch(Branch)` restores it on a resource over a resumed session.
  Each driver's XA data source builds that resource over an open connection
  (`SeclumeXaDataSource.resource(Connection)`, `MyXaDataSource`, `OraXaDataSource`; SQL Server's
  `TdsXaDataSource.resource(Connection, Connection control)`). On SQL Server, `TdsSession.detach(true)` /
  `snapshot(true)` accept a session enlisted in an XA branch, with `Detached.enlisted()`; `detach()` refuses it
  as before.

- **SQL Server: `detach()` and `snapshot()` accept a session with server-side cursors open.** Before, they
  refused it - a result set read with a fetch size and not closed was enough. The cursor handles are now
  recorded in `Detached.cursors()`, and `resume()` closes them on the server with `sp_cursorclose` before the
  first request, so nothing is left holding resources or locks. The result sets themselves end with the
  detached session, as every result set of a detached session does. `TdsSession.cursorsOpen()` says how many
  cursors are open.

## Fixed

- **Helidon CDI releases resources on startup failure.** If pool setup or bean registration fails,
  the extension closes the pools and field key ring it created and lets another container start
  even when the failed container never sends a shutdown event.

- **Micronaut: a seclume URL under `jdbc-url` is guarded too.** Micronaut's Hikari binds every
  `HikariConfig` setter, so `datasources.<name>.jdbc-url` is the data source's URL as much as `url`.
  The password guard read `url` alone. A password next to a seclume URL given as `jdbc-url` therefore
  did not stop the start, and stayed on the heap as a `String` for the life of the application.

- **PostgreSQL clears a plain statement's batch even on failure.** Reusing the statement
  after an error previously ran earlier commands again, including updates that had already
  committed. A later batch now runs only newly added commands.

- **PostgreSQL large object deletion** now consumes the single row returned by `lo_unlink`
  and closes the result set in its own resource block before closing the prepared statement.

- Windows uses separate process, thread and token default ACLs. Dump redaction reads the source
  once without following a symbolic link and scans the restricted copy. On Linux,
  `seclume-heapcheck --in-target` can redact a dump through the file descriptor
  already verified inside the target container.

- Reactive MongoDB cancellation interrupts cursor calls only and clears the interrupt before closing the cursor.

- **PostgreSQL keeps generated keys separate from query results.** Asking for keys when none
  were requested no longer empties the current result or advances a suspended portal.
  Re-executing or closing the statement closes the previous keys.

- PostgreSQL R2DBC preserves question-mark operators through JDBC rewriting, including scripts.
- Read/write routing keeps replicas read-only after a flag reset. Suspended pools retire new
  borrows on return. Checkpoint preparation also waits for logins, replacements and physical
  closes to finish. Stop application traffic before starting a checkpoint.

- **Spring Boot caches pool health for two seconds after a check completes.** A slow connection
  attempt used to consume the cache interval before the next waiting probe could read the answer.

- The pool refuses retained statements after return and closes abandoned statements on foreign drivers.
  A connection is retired if those statements cannot all be tracked or closed.
  Unwrapping a statement to a JDBC interface keeps the pool handle. A successful vendor-specific
  unwrap retires the connection on return because the driver statement can expose it.

- **SQL Server preserves large update counts.** The three `executeLargeUpdate` overloads
  with generated-key options no longer cap the count at 2,147,483,647. A prepared statement
  rejects replacement SQL on the large-update path as it does for `executeUpdate`.

- **A rejected session setting stops the dependent statement.** Previously PostgreSQL and MySQL could
  commit writes despite a setting error and leave an unread answer for the next call or borrower.
  Both drivers now wait for confirmation before sending dependent work, including batches and pipelines.
  This costs one round trip per group of pending settings. The pool confirms session context during
  checkout and retires the connection on failure. R2DBC borrows that need a tenant context
  use a worker thread even when the pool has an idle connection.
  PostgreSQL still sends a standalone `BEGIN` and
  the first prepared statement together under one Sync. SQL Server stops its batch on a setting error.
  PostgreSQL also closes the connection (`08006`) on an unexpected reset reply or unsolicited COPY input.

- **PostgreSQL respects the requested key columns on plain updates.** Both update methods now
  use the supplied names in `RETURNING`. Large counts stay at 64 bits, and `executeUpdate`
  caps them at the largest positive int. Prepared statements reject replacement SQL on the
  large-update path. With `NO_GENERATED_KEYS`, a query that returns rows raises an error.

- **PostgreSQL: `copyIn` given a `COPY ... TO` leaves the connection usable.** It threw at the server's first
  answer, and the rows the server streamed after it were read by the next call. They are now read to the end
  and dropped before the error (`42601`). A `COPY BOTH` (replication), which neither `copyIn` nor `copyOut`
  speaks, closes the connection (`08006`); before, `copyOut` waited for ever.

- **Spring closes the pool if startup fails while setting up a secret watch or warming the pool.**
  An invalid watch interval could leave a background thread running after the context failed.

- **Spring: a closed context's data source no longer blocks heap dump redaction.** Its secret stayed on
  the redaction's list until the next garbage collection; once its source was gone (a deleted file),
  redaction refused every dump, as it does for any secret it cannot read. A data source now leaves the
  list when its context closes.

- **A field encryption key ring is let go of once nobody holds it.** The crypto inventory keeps rings weakly, but
  the check it was given for "closed" held the ring itself, so every `FieldKeys` ever built stayed in memory, its
  column and blind index objects with it (the keys themselves were wiped at `close()`). An application that builds
  rings again and again - per tenant, on every rotation - grew without bound; the nightly fuzzing ran out of
  memory. The check now reads a flag of its own.

- **Windows: a TLS connection's AES-GCM key schedule is in secret memory.** CNG kept the key object
  of every live connection on its own heap - not locked, not kept out of crash dumps. It is now
  put in the connection's `SecretScope`, next to the traffic secret, and wiped with it; the Java
  AES-GCM's round keys too. On Linux and macOS OpenSSL keeps the key schedule in its own memory,
  which takes no buffer from outside: TLS.md now lists where each key lives, and THREAT-MODEL.md
  (A5) names what is left.

- **TLS: both downgrade sentinels are refused.** While TLS 1.3 is on offer, a TLS 1.2 ServerHello whose random
  ends in `DOWNGRD` followed by `00` - the marker for TLS 1.1 and below - is refused like the one ending in `01`,
  as RFC 8446 section 4.1.3 requires of a client. The server random is signed in the ServerKeyExchange, so this
  closes a gap in conformance rather than a known attack.

- **TLS documentation says what the TLS 1.2 profile does.** The extended master secret is asked for and used
  whenever the server has it, and required only with `-Dseclume.tls.requireExtendedMasterSecret=true`; several
  descriptions in the code and the README still said it was always required. The TLS 1.3 handshake's own
  description now names what it supports - several key shares, one HelloRetryRequest, a client certificate
  during the handshake - instead of saying it does none of them.
