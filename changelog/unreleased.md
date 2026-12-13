# Unreleased

Everything merged since the last release, in full - each pull request adds its entry here. At a release this file becomes `<version>.md` and [CHANGELOG.md](../CHANGELOG.md) gets the summary.

## Upgrading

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

## Changed

- **MongoDB: `commandOption(name, value)` on aggregations and change streams** (MongoDB Java driver 5.17,
  which seclume-mongodb-driver now builds against). A field set by name reaches the `aggregate` command,
  encoded through the codec registry as the official driver encodes it - on `AggregateIterable`,
  `ChangeStreamIterable` and their reactive publishers.

- **Linux: AES-GCM in the kernel, on request.** `-Dseclume.crypto.aesGcm=kernel` encrypts TLS records through the
  kernel's crypto API (`AF_ALG`, `gcm(aes)`): the key goes in once, and the key schedule made from it is the
  kernel's - no copy in memory seclume does not own, as OpenSSL's context keeps one. What the key is made from - the
  traffic secret, under TLS 1.2 the key itself - stays in seclume's `SecretScope`, as in every mode: a KeyUpdate
  and a hand-over need it. It works for every
  socket, a mobility tunnel's included. Where the kernel has no `algif_aead` or a sandbox refuses the socket, the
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
