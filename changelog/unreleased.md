# Unreleased

Everything merged since the last release, in full - each pull request adds its entry here. At a release this file becomes `<version>.md` and [CHANGELOG.md](../CHANGELOG.md) gets the summary.

## Upgrading

- **LDAP with Kerberos requires a new connection for another bind.** Rebinding on the same socket
  now fails immediately. JNDI could otherwise consume the answer while the caller waited indefinitely.

- **SQL Server: `getBoolean` of a text is true for `1`, and for what begins with `t` or `y`**, as in the other three
  drivers. Everything but `0` and `false` was true, the `N` of a flag in a `char(1)` and `FALSE` among it. A decimal or a
  float is true when it is not 0; 0.5 was refused as a decimal and false as a float.
- **A value that does not fit is refused** (`22003`): `getLong` of a binary float past the longs on MySQL and Oracle. It was
  `Long.MAX_VALUE`, and 0 for Oracle's NaN.
- **An output parameter read with a calendar is in the calendar's zone**, as a column is. The calendar was left aside.
- **SQL Server and Oracle bind `setTimestamp` with a calendar as a local timestamp.** Comparing
  with a column without a zone now uses the same fields as storing the value. For a column with a
  zone use `setObject` with an `OffsetDateTime` to preserve the instant. Otherwise the server applies
  its conversion from a local timestamp.
- **A `java.sql.Date` before Christ is what it says.** PostgreSQL and Oracle were sent one of the year 44 for one of 44 BC and
  stored it. SQL Server and MySQL have no such days, and were sent the wrong one as well. The one's driver refuses it now,
  the other's server does, in its strict mode.
- **PostgreSQL: a `timestamptz` before 1583 read as a `Timestamp` has the fields it was written with**, as pgjdbc reads it;
  an `Instant`, an `OffsetDateTime` and everything later are as before.
- **PostgreSQL and MariaDB: a server cannot turn a password login into a Kerberos login.** With a password configured, a
  server that asks for Kerberos is refused (`28000`) and gets no ticket. Kerberos needs `provider=none`, as documented;
  `requireAuth=gss` on PostgreSQL says what the server may ask for and does not replace it.
  Advisory SECLUME-2026-008 in [SECURITY.md](../SECURITY.md).
- **A login with this process's own identity, chosen in a URL or Properties, needs the JVM's leave**, as the providers that
  read this machine do. Whoever writes a URL also picks the host it goes to. Add the names in use to the start-up option
  `-Dseclume.secret.providers=...`; without it the connection is refused, and the message names the word:

  | In the URL | Name |
  |---|---|
  | Kerberos: `authentication=kerberos`, `integratedSecurity=true`, or `provider=none` with a server that asks for it | `kerberos` |
  | Oracle `authentication=nts` | `nts` |
  | `clientCertSpiffe=` | `spiffe-x509` |
  | `clientCertThumbprint=` | `windows-store` |
  | MongoDB `ENVIRONMENT:k8s` | `file` |

  Set up in code, through a data source's setter or a `ClientIdentity`, it needs nothing.
- **MariaDB and Oracle: the Kerberos service a server names has to be on the host connected to.** Behind an alias, an
  address or a cluster's common name, name the service at start-up:
  `-Dseclume.kerberos.services=mariadb/db1.example.com`. A short host name stands for the first part of the long one.
- **The Spring Boot starter's `secret.provider=integrated` and the URL have to say the same.** `integrated` works for SQL
  Server and Oracle as well now, with `authentication=kerberos` (or `nts`) in the URL. A password beside such a URL is
  refused; it was used in place of the ticket.
- **An option that stands in the URL and in the Properties with two values is refused.** Where only the spelling of its name
  differed, the URL's could win without a word. The same value twice is fine.
- **PostgreSQL, MySQL and Oracle: `tlsPin` with `tls=prefer` or `off` is refused.** The key is compared in the handshake,
  and with a server that offers no TLS there is none: the login went out with nothing compared.
- **`seclume.server.ssl.client-auth` without `seclume.server.ssl.bundle` stops the start.** It had no effect.
- **`-Dseclume.tls.tls12=false` refuses SQL Server's `tds=7.4`**, whose handshake is TLS 1.2 whatever the server can do. It
  had no effect there. Use `tds=8.0` (SQL Server 2022 and later).
- **Oracle: a connection inside TLS does not take part in Native Network Encryption by itself.** A server that requires both
  needs `nativeEncryption=requested`.
- **The crypto policy's `tls.require-authentication` also fails for a connection without TLS**, and `tls=prefer` on Oracle is
  logged as weakened, as on the others.
- **`@SeclumeTransactionRetry` repeats a method only when its own transaction did not commit.** A failure that came after
  the commit, from a listener for instance, is thrown. `Retry` counts its time limit from before each attempt, and ends with
  `SQLTimeoutException` (`57014`).
- **`ReadWriteSplit.readYourWrites` refuses a negative time**, and on MySQL a read whose remaining time is below a
  millisecond goes to the primary; the server takes 0 for "without a limit".
- **A running pool keeps the settings it was made with.** It takes a copy: a setter called later on the `PoolSettings`
  handed in is for the next pool, and on `pool.settings()` it throws `IllegalStateException`. A changed timeout used to
  take effect at once, a changed maximum only showed in the report.
- **The pool ends each connection up to a fortieth before `maxLifetime`**, where that is more than ten seconds. Never later.

- **The pool never retries a commit or SQLState `08007` on a replacement connection.**
  This includes turning auto-commit on. Repeating the current mode preserves pending
  work and savepoints, including after adoption. Check the outcome before retrying.
- **A lost auto-commit reply can now report `08007` for more statements.** These include
  multiple statements, `EXPLAIN ANALYZE`, and calls to unknown or quoted functions in
  `VALUES` and `SELECT`. The check errs on the side of a possible write.
- **XA honours `TMFAIL` through handover.** Prepare and one-phase commit roll the branch
  back and report `XA_RBROLLBACK` on successful rollback. PostgreSQL and Oracle restore
  the original auto-commit mode. Handover adapters must carry `rollbackOnly` and
  `autoCommitBefore` along with `xid` and `ended`. The two-argument `Branch` constructor
  assumes the old defaults of `false` and `true` for the two new fields.
- **Start each XA recovery scan with `TMSTARTRSCAN`.** The entire result arrives on
  that call, including when combined with `TMENDRSCAN`. Continuations return no rows.
- **PostgreSQL rejects transaction names of 200 bytes or more at XA start** with
  `XAER_INVAL`. Existing names keep their encoding. Drivers that send the Xid parts
  separately accept up to 64 bytes per part, including for handover and rollback.

- **R2DBC keeps the active transaction on a second begin.** A new isolation level, a different
  read-only setting or a lock wait timeout is refused with `25001` before any setting changes.
  A rejected begin used to roll back earlier work and turn auto-commit on.

- **PostgreSQL: numbers, booleans, `bytea` and UUIDs are sent with their types.** `where text_column = ?` with
  `setInt` is refused by the server now (`42883`), as in SQL; cast, bind a text, or go back with
  `parameterTypes=unspecified` in the URL.
- **A parameter that was never set is refused** (`07001`) by every driver. It went as NULL on some.
- **PostgreSQL: an isolation level or read-only set inside an open transaction is refused** (`25001`), as pgjdbc
  does. It had no effect.
- **`executeUpdate` of a prepared statement that returns rows is refused** (`0100E`), and PostgreSQL's `oid[]` is a
  `Long[]`; nested arrays have the element's type. `infinity` in a date or timestamp is a value, not an error.
- **A write that finished as its query timeout ran out is reported as done**, not as cancelled.
- **XA: error codes say what happened** - `XAER_RMFAIL` for a lost connection, `XAER_NOTA`, `XA_RB*` - and a branch
  that wrote nothing answers `XA_RDONLY`. `TMJOIN` is refused where the driver cannot join (`XAER_INVAL`).
- **Oracle: a failed batch is a `BatchUpdateException`** with a count for each row, and in auto-commit the rows ahead
  of the failed one are committed, as on the other drivers.
- **A connection that is loading rows takes no other statement** (`55000`). One whose rows are read from the
  connection itself waited for good.
- **MySQL: `getGeneratedKeys` after an insert of several rows returns a key for each.**
- **MongoDB rejects new sessions as soon as the client starts closing.** Calling
  `startSession()` on a closed client now throws `IllegalStateException` immediately.
  Sessions returned during shutdown stay out of the pool.
- **A URL whose options stand behind `;` is refused.** seclume's stand behind `?`, with `&` between them.
- **`seclume-verify`:** `--audit-verify` with a key ends with 3 for an empty log, `--policy` and `--quantum` with 2 for
  an inventory without a cryptographic asset. **heapcheck** ends with 2 for a dump or a recording that is packed, cut
  short, empty or something else, and for a folder with an unfinished one. It said that nothing was found.
- **R2DBC: every option is passed on.** 38 of the drivers' options, `requireAuth`, `maxResultRows` and
  `sessionVariables` among them, were dropped without a word; what stands in a URL takes effect now.
- **R2DBC: committing a PostgreSQL transaction in which a statement failed is an `R2dbcRollbackException`**; the server
  rolls it back, and the commit was reported as done. `LOCK_WAIT_TIMEOUT` of a transaction is honoured, and refused on
  Oracle, which has no setting for it.
- **`needsReencryption` is true for a value whose length does not fit the column's padding**, so a rotation rewrites the
  rows of a padding before. Name it with `Padding.formerly(...)`, so that `searchTerms` finds them until then.
- **`searchTerms` of a deterministic column with a padding returns twice as many values**, for the rows written
  before the padding. Make as many `?` as it returns.
- **Options seclume does not know are refused** where they were dropped: in the URLs of Redis, NATS, RabbitMQ, mail and
  LDAP, in the settings of the HTTP, gRPC, search, JGit, Kubernetes and cloud clients, in Kafka's JAAS options and in the
  key rings of Helidon, Micronaut and Quarkus, and for SPIFFE, Vault's PKI and keys in a key service, where a misspelt
  `peer-ids` let the whole trust domain in. So are options without a value and options given twice. The error names
  the place, not what was written there. A JDBC URL's unknown options are still only warned of.
- **An empty `tlsPin`, `tlsRootCert` or `secret-tlsPin` is refused**, also without its `=`, and so is a pin or a CA with `tls=none` or a scheme
  without TLS. They counted as not given.
- **NATS: a read has no limit by default**; the client's pings find a dead server. With `timeout=` they go out three times
  as often. **Redis: `timeout=0` means none with Lettuce as well**, and `connectTimeout=0` is refused.
- **NATS and RabbitMQ connect to the hosts of the URL.** Name others the application passes, or the cluster tells of, in
  `cluster-hosts=`. An IP address with the URL's port is the URL's host, with another port it is another broker.
- **PostgreSQL arrays: an element that does not fit the number asked for is refused** (`22003`) when it is read from
  `Array.getResultSet()`. `getLong` on a `numeric` of 18446744073709551621 returned 5, and a `float8` past the range its
  limit. `getBoolean` is true for 0.1, and the metadata names the element's own Java class.
- **PostgreSQL: a `COPY FROM STDIN` in a prepared batch of several rows is refused** (`0A000`) before anything is sent. It
  cost the connection.
- **Mail: a connect to another host, port or user than the URL's is refused**, and so is `sasl.authorizationid`. The
  URL's went ahead without a word.
- **`ssl.enabled.protocols` and `ssl.cipher.suites` of Kafka, and the protocols set on seclume's sockets, are kept to.**
  With TLS 1.3 only, a server that has nothing newer than 1.2 is refused.
- **A client certificate goes only to a server that names its authority**, or none.
- **JWT: a token whose JSON has a name twice, escapes in a name, text behind it or a date that is no number is refused.**
- **`--audit-verify` of an empty log ends with 3 without a key as well.**
- **heapcheck names settings that were called secret and are too short to look for** (`NOT LOOKED FOR`), on the terminal, in
  each report (`notLookedFor` in JSON) and for each file of `--redact-dir`. The exit code stays what it is.
- **Starter: switches take their own words only.** `seclume.logging.redact` is `true` or `false`,
  `seclume.secret-guard` is `warn`, `fail` or `off`; anything else stops the start, and so do
  `seclume.logging.redact.strict=true` without `redact=true` and half a `seclume.read-write-split`. The same for
  `seclume.kafka.bind-to-key` and `read-unbound`.
- **Starter: `management.server.ssl.client-auth` needs the bundle's `trust-certificates`**, as
  `server.ssl.client-auth` does.
- **HTTP client: `timeout` is the limit for the head of an answer as a whole**, interim answers included. For a body
  it still counts silence. The token endpoint has it for the whole answer.
- **Vault: while it does not answer** (unreachable, 429, 5xx), the secret and the token in hand are used - a leased one
  to its end. A refusal is a refusal. The duration of a KV version 1 secret is no lease any more: it is read again
  after `seclume.vault.kvMaxAgeSeconds`, or sooner when it says so.
- **Pool: `connectionTimeout` bounds the wait for a server that says nothing**, a second at least. The connect
  timeout did, for each host.
- **A presigned S3 URL of a bucket with a dot in its name has the bucket in its path.**
- **Values the database cannot hold are refused instead of stored as others.** Oracle: numbers from 1E126 on or
  closer to zero than 1E-130, NaN and infinity, dates outside 4712 BC to 9999. SQL Server: dates outside the years
  1 to 9999. The error's SQLState begins with 22.
- **Oracle dates before the year 1 are read and written a year earlier than before**, as other clients see them:
  `java.time` has a year 0 and Oracle does not. Such dates written by an earlier seclume are one year off.
- **A failed prepared batch on SQL Server throws `BatchUpdateException`** with a count for every row, as the other
  drivers do. The rows behind the failed one ran as well.
- **An `OUT DECIMAL` on SQL Server registered without a scale has four places**, as with the vendor's driver. It had
  none, and 12.75 came back as 13.
- **MySQL: `getGeneratedKeys` after a batch returns a key for each row**, no row where none was generated, and refuses
  after a batch sent as multi-row inserts (`rewriteBatchedInserts`), where the server names only the first of each.
  The driver asks the server for its isolation level the first time `getTransactionIsolation` is called.
- **`SeclumeSslEngine` names TLS 1.2 where that was agreed**, and lists it among its protocols. With only `TLSv1.3`
  enabled it refuses a server that has nothing newer.
- **At most ten certificates in a server's chain.**
- **The Spring Boot starter refuses to start with an inline password in an environment variable** next to a seclume
  URL, as it does with one in a property file.
- **`seclume-verify --policy` ends with 2 when nothing could be checked.** It ended with 0.
- **`ColumnRotation` refuses a column whose values are padded** unless it is named with its padding
  (`column(name, key, mode, context, padding)`).
- **Key material takes more secret memory.** AES round keys, Diffie-Hellman working values, AES-GCM-SIV's message
  keys and Oracle's network encryption keys are now in secret pages (locked pages where there are none). An
  Oracle connection with native encryption holds about ten small blocks while it is open; the rest is held only
  for the length of a computation. Within the default memlock limit; a process near its limit sees
  `seclume.secretmem=required` refuse, or a warning, as for any other secret.
- **`SeclumeSslEngine.closeInbound()` throws before the peer's close_notify**, as the `SSLEngine` contract says.
  The keys are freed first; a client that calls it on a connection the peer ended without close_notify hears of
  the possible truncation. httpcore5 and httpcore-nio never call it.
- **Process exposure (`/actuator/seclume`, `ProcessExposure.check()`) reads flags as HotSpot does** - the last of a
  `-XX` flag given twice counts - and reports two more things: `process-not-closed` (MEDIUM) where seclume could not
  close the process and only warned, and `jmx-config-file` (INFO) where the management agent takes its settings from
  a file. A JDWP agent that dials out to another machine is HIGH now. With `-XX:+DisableAttachMechanism`,
  `dynamic-agents` is no longer reported.
- **AWS session tokens.** On an HTTP 4xx or 5xx response to a request with a token, the SDK sees
  the status code and an empty body. The connection closes. Server details, including service
  error codes, request IDs and retry hints, can contain request data and are discarded.
- **On Windows a redacted heap dump is its owner's only**, as it already was elsewhere (mode 0600). Copy it to share it.
- **heapcheck refuses a process whose mount namespace it cannot read** unless `--in-target`, `--dump-dir` or
  `--keep-dump` says where the dump goes, as for a process in another container. A process that closed itself
  (dumpable 0, as seclume does) hides its namespace from its own user; its mount table, still readable, tells
  whether it is this one, and such a process is checked as before.
- **The pool warns once when a foreign driver has no session reset and no `resetSql` is set**: what a borrower
  leaves in the session goes to the next one. Set `resetSql`; seclume's own drivers reset on their own.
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
- **Admission: `redact-dumps` needs a known user, and the options go to `JDK_JAVA_OPTIONS`.** Heap dumps are
  turned on only when every container that gets the dump folder has a `runAsUser` (its own or the pod's) and
  they share it; otherwise the pod gets a warning and nothing for `redact-dumps`. Before, the sidecar could run
  as another user than the application, fail to read the dump, and leave it unredacted on the node. The
  sidecar now runs with `--delete-unredactable` and a `RuntimeDefault` seccomp profile. The options are set only
  as `JDK_JAVA_OPTIONS`; a container that sets it already gets a warning instead.
- **`seclume-heapcheck --pid` takes the dump with `jcmd` only.** It no longer starts the application's local
  management agent, nor connects to a JMX address the examined process names - that process chose the endpoint
  the check connected to and the objects it read. A JRE without `jcmd` is refused; use a JDK. In
  `--secret-dir`, an entry that is not a readable file now stops the check (exit 2) instead of being skipped.

- **Starter: TLS of connection details beans.** Only connection details from Testcontainers or Docker Compose keep
  the relaxed TLS (now named among the weakened settings). An application that publishes its own
  `JdbcConnectionDetails` and relied on it (plain-TCP Oracle, a self-signed certificate, `sslmode=require`) now
  fails at start-up or at the first connection; configure `seclume.datasources.main` with an explicit `tls=`,
  `tlsRootCert=` or `tlsPin=` instead.
- **Starter: client certificates are checked against the bundle's own trust.** `seclume.server.ssl.client-auth`
  (or Boot's `server.ssl.client-auth`) `want` or `need` on a file or `vault-pki` bundle needs
  `seclume.ssl.bundles.<name>.trust-certificates=<the clients' CA, PEM>`, or the application no longer starts; the
  JVM's `cacerts`, which let any certificate of a public CA through, is never used for it.
- **Starter: `seclume.heapdump.redact` and `seclume.heapdump.oom.redact` take `true` or `false` only.** Anything
  else (`on`, `1`, `yes`) fails at start-up; it turned redaction off before. `false` is named as weakened.
- **Starter: `/actuator/heapdump` dumps into `<java.io.tmpdir>/seclume-heapdump-<user>/`** (owner-only; refused with
  500 while that directory is a link, another user's or open to others). Raw dumps an earlier version left directly
  in `java.io.tmpdir` (`heap*.hprof`, `.seclume-redact-*.part`) are not removed automatically - check for them once.
  On a JVM that is not HotSpot the endpoint reports the dumper as unavailable.
- **Query fingerprints of statements that manage credentials** keep only their kind (`alter user ?`), as does
  `SET ROLE x`; dashboards or alerts keyed on the old text need updating. A meter that already holds such a
  password in a time-series database is not removed by the upgrade.
- **Starter: excluding `SeclumeRedactionSecretsAutoConfiguration`** while keeping the heap-dump endpoint, the OOM
  watch or log masking now fails at start-up instead of running without the application's secrets.

- **Log masking: a closed masker withholds lines instead of passing them through.** `SecretMasker.close()` no
  longer uninstalls it; while a closed masker is installed, every line it is asked to mask becomes a "line
  withheld" notice. `SecretMasker.install(null)` stops masking. With the starter, lines logged after the context is
  closed - a failed start's report among them - stay masked.
- **Log masking: every output is checked.** With `seclume.logging.redact.strict=true` (or `seclume.strict=true`),
  the start is refused when any Logback appender, Log4j 2 layout or java.util.logging handler does not mask -
  appenders other than console and file ones included, and any logging backend seclume cannot check; without
  strict a warning is logged. `new RedactingFormatter()` with an unsupported `delegate` no longer throws; it
  withholds every line.
- **In-memory JDBC BLOBs and CLOBs validate positions and lengths before narrowing them.**
  Invalid writes, negative lengths and partial streams outside the value now raise
  `SQLException`. A large position could overwrite the beginning. `getBytes` and
  `getSubString` still return up to the amount requested. Extending a truncated BLOB
  with a gap fills it with zeroes, just as on a new BLOB.

- **Client URLs: a `#` is refused; write `%23`.** In the URLs of the NATS, RabbitMQ, LDAP, mail, HTTP, search and
  Kubernetes clients all that stood behind one was dropped without a word. Times below 0 are refused in mail and
  MongoDB URLs, and MongoDB takes no `Password=`, `pwd=`, `passwd=`, `pass=` or `token=` any more.
- **SPIFFE: `peer-ids=` with nothing behind it is refused.** Leave it out to accept every workload of the trust domain.
- **R2DBC: `options` takes no setting of a secret provider**, such as `endpoint=` or `auth-method=`. They go into the URL
  by their own names.
- **Admission webhook: a pod with more than 256 containers, or 256 names for them, is let through as it is**, with a
  warning.
- **Starter: more of Spring Boot's own passwords stop the start.** Beside `seclume.ldap.url` that is
  `spring.ldap.password`, beside the RabbitMQ and Elasticsearch URLs an address with a password written without
  `amqp://` or as a list in YAML.
- **`seclume-verify --migrate` does not translate an Oracle URL with an `@` in a password that is not in quotes.**

- MongoDB refuses unknown `tls` and `ssl` options during URL parsing. Check the
  spelling of server trust settings before upgrading.

## Fixes

- **After a rollback that was not confirmed, `Retry` closes the connection.** It turned auto-commit back on, which commits
  what is open, and then ran the work once more.
- **PostgreSQL: a read behind your own write waits for that write.** The position asked for was the last one written to disk;
  with `synchronous_commit=off` the write could be behind it, and the replica's older rows were returned.
- **R2DBC: a commit that was done is reported as done.** When restoring the connection's settings failed afterwards, the
  caller was told that the commit had failed. The connection is closed instead, with a warning.
- **R2DBC: `rowsUpdated` of a statement that returns rows is their number**, a filter is applied to it, and a result can be
  taken only once, as the specification says.
- **A connection adopted while the pool shuts down is refused or closed.** It could be left over: open, and nobody's.
- **A statement kept over the end of a borrow closes nothing of the next one.** Its handle no longer reaches the statement
  cache once the connection is back.
- **Login messages are taken once and in their order.** PostgreSQL: until the login is done only what belongs to it, and one
  method. MySQL: a full password exchange only where the plugin has one. Before the login a server can make the driver
  hold 64 KiB (SQL Server's first answer), 4 MiB (its login answer) or 1 MiB (MySQL), not what a length field says.
- **A cancel request checks the server as the connection did**, with its pin or CA. PostgreSQL and MySQL open a second
  connection for it, and that one knew only the defaults.
- **Options of a secret provider get the connection's address on SQL Server and Oracle too**, and an RDS token is not made
  for a provider beneath another one, which would send it elsewhere.
- **The heap dump redactor finds the JVM's own dump.** It looks where the JVM writes one that has no `HeapDumpPath`, and for the
  JVM's own file name in a configured folder.
- **A SPIFFE Workload API answer has to begin with its headers.**
- **NATS: with an NKey or a credentials file, what comes between the greeting and TLS is refused** by seclume itself, not
  only by the library beneath.
- **A cryptographic inventory that is empty at the start is said**: nothing had connected, so the policy had nothing to judge.
- **`SecretScope.open()` counts the open scopes.** It was the difference of two counters read one after the other, and
  far below zero at times while other threads opened and closed scopes. Now it is a counter of its own.
- **What the pool says when it is exhausted is right.** The JFR event of a wait named every borrow the pool had ever
  seen as the connections in use. Without leak detection the message of a timeout and `report()` gave a borrowed
  connection the clock's own age, days for one out for a moment; they say "not timed" now. With it, the time spent
  waiting for the connection no longer counts as time it was held, in the leak report and the return event.
- **SQL Server: bytes sent in the clear before TLS are refused.** What stood behind the server's PRELOGIN answer was kept
  and read as the answer to the login. Somebody on the network path could send the login, and with it the password, to
  a server of theirs that had a certificate the client accepts. TDS 8.0 (`encrypt=strict`), `tlsPin` and a
  `tlsRootCert` of your own CA were not open to it.
  Advisory SECLUME-2026-007 in [SECURITY.md](../SECURITY.md).
- **`getTimestamp` with a calendar is right after the JVM's default zone changed in the middle of a result.** The value
  was made in the zone before and taken apart in the one after, and was hours off.
- **SQL Server takes a decimal with 38 places after the point.** `1E-38` and every other number of that scale was refused
  as too long: the zero ahead of the point counted as a digit.
- **Oracle: the question for a lost commit's outcome uses bind variables.** The two ids in it were checked and then put
  into the text of the block, so nothing could be injected; now that no longer has to be shown.
- **Oracle: a transaction only the server knows of is ended by `commit()` and `rollback()`.** Whether a query had
  opened one was read from its text. A query over a synonym for another database's table does not show it, nor a
  `for /* a comment */ update`: nothing was sent, and the transaction or the lock stayed for as long as the
  connection was in the pool. The driver now takes the server's word, which comes with every answer.
- **MariaDB: `explain`, `analyze table` and `check table` work with a fetch size.** The server opens no cursor for
  them and sends the rows at once; the statement ran and was then reported as failed (error 1421).
- **MySQL: the source of a `LOAD DATA` can no longer write into the load through a pipeline** on the same
  connection. It is refused with `55000`, as other statements there were already.
- **PostgreSQL: a prepared statement whose connection broke says so** (`08006`). It said "this connection is
  closed" (`08003`), without the cause.
- **A commit the server answers by ending the session is no longer reported as refused.** Killed or shut down
  during a `COMMIT`, SQL Server, Oracle and MariaDB send an error of their own, and it says nothing about whether
  the transaction was applied. It is now a `TransactionResolutionUnknownException` (`08007`), as a lost connection
  is; with Transaction Guard, Oracle is asked. The same holds for a write in auto-commit, and for a
  distributed transaction Oracle reports as in doubt (`ORA-02050`, `ORA-02054`). On PostgreSQL only a `PANIC`
  leaves it open; every other end of a session there comes before the commit or after its answer.
- **`Retry` no longer repeats a commit whose outcome the server does not know.** `40003`, statement completion
  unknown, is in the class of rollbacks and was repeated with them. CockroachDB answers a commit with it whose
  result is ambiguous: if it had been applied, the work was done twice. It is now a
  `TransactionResolutionUnknownException` (`08007`), as a connection lost during a commit is.

- **PostgreSQL: `setTimestamp` with a calendar stores the calendar's clock again.** Since parameters are sent with their types,
  a value for a `timestamp` column was moved into the session's zone: 10:00 with a calendar in UTC was stored as 12:00 by
  a JVM in Berlin, and looked for as 12:00. That is how Hibernate writes with `hibernate.jdbc.time_zone`. Not in a release.
  - `setTime` with a calendar says its offset too, so that a `timetz` is the moment meant.
  - Without a calendar, `setTime` now sends the JVM offset at the given instant. The session used
    its own offset on the day of the query, which could be in another season.
- **PostgreSQL: a `Timestamp` before October 1582 can be bound.** `0001-01-01`, a usual "no date", threw a
  `DateTimeException` as the message was written, and the connection ended with its transaction. A day that no calendar
  of today has, the 29th of February 1500, is refused as it is bound (`22008`).
- **`infinity` with a calendar is infinity.** `getTimestamp` threw an `ArithmeticException`, and `-infinity` was a day in the
  far future. `getDate` and `getTime` with a calendar take the day and the time a `timestamptz` has in that zone.
- **MySQL gives one answer in both protocols.** Through a `PreparedStatement`, `getBoolean` of a `Y` in a `char(1)` was refused, of
  0.1 false, and `getDouble` of a `bigint unsigned` past the longs refused; through a `Statement`, `getDouble` of a `bit` and
  `getInt` of 1.1 were.
- **Oracle: `getBoolean` of a `BINARY_DOUBLE` is true when it is not 0.** Only what begins with a 1 was.
- **A value that is no number is not in the message**, nor in its cause: `getLong` and `getDouble` on a text quoted the text.
- **An HTTP/2 request with priority fields and more than 16 KB of headers is taken.** Its first frame was five bytes too long,
  for which a server ends the connection.
- **`getAsciiStream` has a `?` for a character outside of Latin-1.** It had the low byte of its number: a line feed for one, a
  quote for another.

- AWS presigning now uses the SDK's empty payload hash for a request without
  a body when payload signing is enabled.
- A failed AWS role refresh can reuse cached credentials only until they expire, even
  during the retry delay. Empty or expired answers cannot replace a valid key, and a
  delayed refresh cannot overwrite newer credentials. `AwsInstanceRoleRefreshTest`.
- A malformed result limit stops a connection handover without quoting its value. MySQL
  reports an unreadable generated-key increment as a `SQLException` with state `22018`.
- **Sensitive parameters with a shared prefix are masked together.** A server error quoting one
  value could retain its suffix when a different value matched the beginning. All matches are
  now recorded before the receive buffer is masked. `SensitiveEchoTest`.
- **Reading with `Sensitive.of(rows)` keeps the pooled connection reusable.** The reader is valid
  only for the lifetime of the result and its borrow. `ResultSetsNameTheViewTest`.

- **Security: heap dumps.**
  - Search and redaction also cover Gson's HTML escapes for `=`, `&`, `<`, `>` and the single quote.
    The native search builds the extra form off heap.
  - After an `OutOfMemoryError` the starter's redaction thread could die of the next one, and the dump stayed as it
    was. It tries again, up to ten times.
  - Base64, percent, JSON and `.properties` forms of a secret are looked for with two bytes to a character as well. In
    a `String` that is not Latin-1 they were missed, and the dump was said to hold none. The testkit looks for them too.
  - A dump packed by the JVM is named as not redacted, and the starter warns of `-XX:HeapDumpGzipLevel`. A dump that is
    never finished is named after a minute. While a secret file cannot be read, `--watch` leaves dumps alone.
- **Security: what a login works in is secret memory.** The blocks of a hash, the pads of an HMAC key, the packet with the
  password and a TLS record before its encryption lay in ordinary native memory for a moment, where root could read them.
- **Security: tenants.** On PostgreSQL a batch with generated keys behind a session context read the wrong column and lost
  the connection. On MariaDB a change of database by dynamic SQL stayed for the pool's next borrower, also where the statement
  failed afterwards. Notifications a
  borrower had listened for are gone when he is.
- **Security: trust.** A pin is compared before the client's certificate goes out, and found however it is spelt. SCRAM
  refuses a mandatory extension it does not know. A server's RSA key has 1024 to 16384 bits.
- **Security: passwords a server repeats** are masked in the errors of NATS and RabbitMQ. With Lettuce the password no
  longer stays in a buffer that Netty uses again. `seclume-verify` hides one behind `;` or with a `/` in it.
- **Security: log masking and recordings.** What the masker compares with is in native memory, all of it. A redacted
  flight recording kept secrets made of digits only, the second value of an argument and `--name value`.
- **Security: a secret with a line break is not put into the head of a request**, and the connection is ended with it.
- **Security: a URL refused for another vendor's form is not quoted.** `;password=...` stood in the exception, and in
  `seclume-verify`'s report.
- **Security: the access log no longer ends in silence.** Closing it interrupted its checkpoint, and a thread with its
  interrupt flag set closed the file for all.
- **HTTP: an answer nobody asked for is nobody's.** On a kept connection it was taken for the answer to the next request,
  and every later request got the one before. A `POST` no longer fails on a connection the server has closed. After a
  time-out a request is not sent again: it was, on a kept connection, a `DELETE` too.
- **HTTP: an OAuth token is used until the next one is there.** It was given up first, and a token endpoint that was busy for
  a moment failed every request. Past its end it is not sent any more, however recently the endpoint was asked.
- **`--discover` is much faster on text with addresses in it**: 0.3 instead of 28 seconds for 4 MB of JSON, and no text can hold it up
  for minutes. Long tokens are found whole in two-byte strings too.
- Cancelling an R2DBC connection request while its timeout settings are being applied now returns
  the connection to the pool. The subscriber never received it and could not close it.
- **R2DBC: the result of a statement whose caller has given up is closed**, writes that return rows have a count, and
  comments within comments, `]]` and `$` or `#` in names are read as the servers read them.
- **Mail: a message the server refuses at `DATA` no longer spoils the ones after it** on that connection, and an IMAP `IDLE`
  is no longer cut by the login's time limit.
- **JPA: `EncryptedStringConverter` and `EncryptedBytesConverter` follow `FieldKeys.install`.** They kept the first ring.
- **Keys: a private key is found behind other blocks of a PEM file**, as `openssl ecparam -genkey` writes it.
  `DpapiSecretProvider.raw()` keeps the entropy.
- **`seclume.query.slow` counts what is over its threshold** also beside another flight recording.
- **MySQL: a prepared statement keeps to the types and the database it runs with.** After a number a text was compared
  as a number, and after `setCatalog` or `USE` it ran in the database before. `BigDecimal` beyond 65 digits is no longer
  cut. The pool's reset on 8.0 no longer takes away the rights granted on a database.
- **MariaDB before 11.1: `setReadOnly` and the isolation level work.** They failed with `Unknown system variable`. After a
  deadlock, a branch of an XA transaction can be rolled back.
- **MySQL: smaller fixes.** `setAutoCommit(true)` after a failed statement, the count of a call, the types of its outputs,
  statements that cannot be prepared, values of 16 MB and more.
- **SQL Server: a transaction the server ended is told.** After a deadlock in a part of an answer that was skipped,
  `commit()` returned. Nulls without a type, long outputs, statements after `setCatalog`, and statements that write and
  return rows.
- **PostgreSQL: results with a fetch size have a portal each**; read side by side they ended early or mixed.
- **PostgreSQL: the rows of a batch are typed together.** An `Integer` in one row and a `Long` in the next were compared as
  texts, and so was everything under `rewriteBatchedInserts`. `java.time` values and `java.sql.Date` have their types, so
  that `values (?, ?)` takes them.
- **PostgreSQL: a write with generated keys under a fetch size or `setMaxRows`** has its whole count and all its keys.
  `with ... select ... for update` is no write. A function can be called in a batch.
- **PostgreSQL: a `COPY` run as a statement is refused instead of waiting for good**, and a stream that fails leaves the
  connection usable. A late cancellation no longer hits the next statement. Keys after a batch, calls of functions, typed
  arrays, JDBC escapes, session context after a rollback, and the reason of a fatal error. A host that is starting,
  stopping or full is skipped in a list of hosts.
- **Oracle: a batch takes a column's type from all its rows.** A null in the last one made texts of the numbers. After
  `setSchema` a statement no longer runs in the schema before.
- **XA: a PostgreSQL transaction that failed is not answered as prepared**, a MySQL connection is usable after a deadlock,
  and auto-commit is put back.
- **A session that is handed over knows its transaction**, its options, result limits, roles and database. On MySQL a
  commit after a hand-over sent nothing. The pool puts back a network timeout that came along.
- **All drivers: `isValid` keeps to its time, and the query timeout holds for batches and calls.** An interrupt flag from
  before no longer costs the connection.
- **MongoDB change streams keep unread events on resume.** Calling `hasNext()` can buffer an event. Its resume
  token becomes visible only when `next()` or `tryNext()` delivers the event.
- **MongoDB: a transaction whose first statement lost its answer is known to the server**, and its commit asks it. A commit
  sent again goes to another router. A server that is not there is waited for once, a command to a secondary needs no
  primary, `withTransaction` aborts after an `Error`, and connections to servers that left the set are closed.
- **AWS: requests with a role no longer wait for each other**, and `seclume-cloud` knows
  `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` (`container-relative-uri=`), which is all ECS sets.
- **PKCS#11: closing one identity no longer logs the others out**, and a session the token lost is opened again.
- **Patroni: an endpoint that is silent is left alone for five seconds**, an answer has three seconds in all, and what it
  said is kept across connections. A member without a port is left out.
- **TLS to a host with an underscore in its name or a dot at its end.**
- **Vault: a login goes to the port the request after it goes to.**
- **Inventory and policy:** a replaced certificate is forgotten; `CbomDiff` calls a server that is no longer checked a step
  back; `tls.require-hybrid` is not asked of it; RSA keys for PSS alone have their size.
- **RabbitMQ and NATS: an idle connection stays open**; it was closed after 15 seconds, or a minute. Closing a NATS
  connection no longer waits for a write nobody takes.
- **Redis, NATS, RabbitMQ: a host completed from the search list gets its password**, as in Kubernetes, and NATS goes on to a
  server with a certificate of its own. Jedis' client-side cache hears of changes.
- **SSH: logins through Apache SSHD work with Bouncy Castle on the class path.**
- **HTTP: a token endpoint that says nothing holds up one request**, not all, while the token in hand is good. A
  WebSocket passes once the server has agreed to it, as the Kubernetes client's `exec` needs. A chunked body written at
  once goes out in one record.
- **TLS engine: an engine that was dropped gives its keys and memory back**, the alert for a refused certificate is sent, an
  answer that is no TLS fails at once, and all buffers are filled.
- **Hand-over: a server with `autocommit=0`, a pool that adopts before it has a connection, a PostgreSQL session between two
  transactions, and its catalog.** Behind a transaction pooler it keeps its isolation level and read-only. On MySQL the
  pool goes back to the server's isolation level and not to the driver's guess. `commit()` with `readYourWrites` leaves no transaction open.
- **PostgreSQL arrays: `java.time` reads keep what the server sent**: microseconds, offsets, and local times in the hour a
  clock change skips. A slice with a count up to `Integer.MAX_VALUE` ends at the last element.
- **A decimal with a huge exponent is refused when it is bound** (`22003`), by every driver. `1e999999999` - eleven
  characters of a user's input - was written out as a billion digits, for a column or for a requested scale: an
  `OutOfMemoryError`, or a minute of a processor. The limit is PostgreSQL's, 147455 digits.
- **PostgreSQL and MySQL: a value that fails while it is being written ends the connection.** After an
  `OutOfMemoryError`, or a number of the application's own class that throws, half a message stayed in the send
  buffer and the next statement went out behind it; the server read the one as part of the other.
- **PostgreSQL: after a rollback to a savepoint that is gone the work stays in its transaction.** A `COPY` in a prepared batch
  is refused, and the reason of a failure is not hidden behind `25P02`.
- **MariaDB Enterprise is known as MariaDB.**
- **Pool: an `Error` out of a listener no longer costs a connection.**
- **Field encryption: a rotation keeps the length a value was padded to.**
- **Kubernetes: the path of the API server's address is kept.** Kafka: a `client.id` that begins with `seclume-kafka-` works.
- **Secret memory is given back and used again** where all of it is free, and a Diffie-Hellman exchange holds 2 KB, not 270.
- **Read-write split: a write in auto-commit is noted** also when the connection becomes read-only or begins a transaction
  afterwards.
- **Starter:** two data sources of one name are both looked for in dumps and logs; options of connection details that are
  not carried over are named.
- **Smaller fixes.** A long token in a request to a secret manager; the pause of a SPIFFE watch; statements that stayed in
  the timer's queue; a request path that begins with two slashes under SigV4.
- **PostgreSQL: getters of another type on binary columns.** From the second execution of a prepared statement on,
  `getDouble` of an `int`, `getInt` of a `real`, `getBoolean` of a number and `getBigDecimal` of a float read the wrong
  bytes.
- **Times around the clock change, fractions and far years.** `LocalDateTime` in the skipped hour, `setTimestamp` and
  `COPY` in the repeated one, the fraction of a `LocalTime`, dates before the year 1 and after 9999, the scale of
  `setObject`, and `bytea` under `bytea_output=escape`.
- **`commit()` reaches the server** on SQL Server when a setting was made after the writes, and on Oracle after
  `SELECT ... FOR UPDATE`, a query over a database link and in a serializable session.
- **Results read side by side with a fetch size** keep their own cursors on Oracle and MySQL. The outer one ended after
  its first block, or the connection broke. On SQL Server a statement run again with a fetch size over a half-read result
  gave no rows, and `setMaxRows` counts over all blocks on all three.
- **MySQL: statements after a `CALL` that returns results** got each other's answers.
- **MySQL: servers with `autocommit=0` or another default isolation level** are told what JDBC promises.
- **MySQL: bytes in the clear before the TLS handshake are refused**, and `BigDecimal` parameters are compared as decimals.
- **SQL Server: errors at the end of a result go to that result**, not to the next statement. A row refused in a batch
  no longer damages the next request. Decimals keep all their places. `setBytes(null)` works.
- **Oracle: outputs over 252 bytes, `DATE` and `TIMESTAMP` outputs, `IN OUT` text registered as a number, CLOBs of
  single-byte databases, `RETURNING` over several rows**, and escaped patterns in `getTables` and `getColumns`.
- **R2DBC reads a Blob or Clob once per binding.** Each occurrence of the parameter receives
  the same bytes or text, including when a SQL type was specified.
- **R2DBC: `Result.flatMap` hands each mapping its own row**, also when it answers later.
- **The echo masks for LDAP and Kafka cover the answer to the login alone** and leave data that follows as it is.
- **Access log: checkpoints signed by a key service verify**, and signing no longer blocks threads that read secrets.
- **A password file is read straight into secret memory.** It passed through a page of ordinary memory, wiped after
  the copy, where root could catch it. That page is now used only on file systems that cannot read into secret pages
  (9p, FUSE, NFS with direct I/O).
- **A write beside a waiting read no longer ends the read's network timeout.**
- **Metadata calls close their statements** with the result.
- **`SubjectKeys` keeps a ring open while its key is unchanged**; it was closed under its users once a minute.
- **Temporary AWS credentials are renewed by one thread** while the others go on with the current ones.
- **`heapcheck --watch` reads the secret files again for every dump.** `DumpFolder.watch` takes a supplier of settings.
- **Security: a server's error no longer carries a value bound with `setSensitive`, on any driver and for any row.**
  From 23ai on Oracle quotes the row of a duplicate key (`ORA-03301 ... with column values (K:'...')`), and the Oracle
  driver masked nothing: the value was in the exception's message. The other drivers masked it, but in a batch only the
  values of the last row they wrote, and so did SQL Server in a pipeline block. MySQL's message for a row before it
  and SQL Server's for a statement before it carried the value; PostgreSQL's `detail()` was open to the same. And a value the server cut short in its quote was not recognised. All values of a call are
  masked now before the error is decoded, and a shortened one from sixteen bytes on. Also in 0.18.0. If you bind
  secrets with `setSensitive`, look for them in logs of refused inserts. `RefusedValueTest`, `SensitiveEchoTest`.
- **PostgreSQL and MySQL: a value the driver refuses no longer costs the connection.** A value of an unknown type,
  sensitive memory closed too early, or a MySQL command of 16 MB or more was refused with half the message in the send
  buffer. The next statement went out behind it and the server ended the connection. A type is now refused when bound
  (`HY004`), closed memory before anything is written (`HY010`), and a MySQL command that is too long is taken out of
  the buffer (`54000`). In a batch the rows ahead of the refused one run, and the `BatchUpdateException` counts them.
  On Oracle the refusal is an `SQLException` now rather than an `IllegalArgumentException`. Also in 0.18.0.
- **MySQL, SQL Server and Oracle batches: a row keeps the values it was added with, and the statement keeps what was
  set after it.** A loop reusing one `byte[]`, `Date` or `Timestamp` wrote the last row's value into every row, and
  the next `executeUpdate` sent the batch's last row again. As for PostgreSQL below. Also in 0.18.0.
- **SQL Server: a pipeline block that failed is closed.** The connection stayed in the block when its last flush
  failed. Later updates on it were only buffered, and no new block could be opened. Also in 0.18.0.
  `RefusedValueTest`.
- **Pool: a connection returned with its pipeline block still open is closed.** It was lent again in that mode, on
  every driver: the next borrower's updates were only buffered, and sent when something asked for an answer or never.
  Also in 0.18.0. `PipelineBlockLeftOpenTest`.
- **MySQL batches: a failed batch is not sent again with the next one.** Its rows stayed in the statement, so the next
  `executeBatch` on it sent them once more. The same for a batch of statement texts (`addBatch(String)`), on Oracle
  too. Also in 0.18.0. `BatchContractTest`.
- **A batch of statement texts that fails says how far it came.** PostgreSQL, MySQL and Oracle threw a plain
  `SQLException`; it is a `BatchUpdateException` with the counts of the statements ahead of the refused one now.
- **SQL Server: the counts of the first batch of statement texts in a transaction are its own.** The setting that opens
  the transaction was counted as its first statements, so every count stood two places late and a failed statement was
  reported as done. Also in 0.18.0.
- **A batch row with too few values is refused before anything is sent** (`07001`). On Oracle a later row that was too
  short left the connection waiting for good; on MySQL the missing value was written as NULL. Also in 0.18.0.
- **Oracle: `clearParameters()` after the last `addBatch()` leaves the batch as it is.** `executeBatch` failed with
  ORA-01008. Also in 0.18.0.
- **Log masking: a checkpoint's wipe no longer breaks a line being masked.** A line's scan read the masking key after
  the index, so a wipe that closed the key in between ended the line with an exception on the logging thread, and a
  restore's new key under the old index could miss a secret. Masking now runs under an optimistic read that every
  wipe, key change and close invalidates; a line a wipe overtook is masked again or withheld, never let through.
  `WipeUnderLoggingTest`, now among the security regressions.
- **SQL Server bulk loads and table values: a date the type cannot hold is refused, and kept rows are copies.** A
  `DATE`/`DATETIME2` past year 9999 wrapped round to another date in the three bytes of days, and a `DATETIMEOFFSET`
  lost the seconds of its offset; each is now refused with `22008`, naming the row and the column. A table value and
  the rows a bulk load samples kept the caller's `byte[]`, `Date` and `Timestamp`, so reusing one for the next row
  changed rows not yet sent; they are copied now, and a null row is refused with its number. Also in 0.18.0.
  `TdsBulkTest`, `TableValueCopyTest`.
- **SQL Server batches: a row refused in the driver no longer costs the connection.** A large batch is sent as its
  packets fill. When a later row could not be sent - a `decimal` of more than 38 digits - the message stayed open, the
  next statement went out as the rest of it, and the server ended the connection. The message now ends behind the last
  whole row, and the connection goes on. Also in 0.18.0. `LocalRefusedBatchRowTest`.
- **Pool: closing it ends the waits in its lanes.** A borrower waiting in a full lane went on waiting for its whole
  timeout after `close()`. Now it is let through at once and told the pool is closed. `PoolLaneTest`.
- **Pool: a request past its deadline gets no connection on the immediate path either, and lane waits count as
  timeouts.** `getConnectionIfReady` lent a free connection after the request's deadline had passed. The time a lane
  supplier takes now comes out of the borrow's budget, and a borrow whose budget ran out in the lane is refused rather
  than given at least a nanosecond. A lane that stays full until the deadline counts in `statistics().timeouts()` and
  says it was the request's deadline; an interrupted lane wait is no longer reported as timed out.
  `RequestDeadlineWaitTest`.
- **PostgreSQL: a query queued in a pipeline block keeps its statement's `setMaxRows`.** `Pipeline.query` returned
  every row, where `executeQuery` on the same statement returned the limit. The limit in force when the query is
  queued now applies; rows past it are read and dropped. `LocalRequestDeadlineTest`.
- **Pipeline blocks do not nest.** A second `Pipeline.open` on a connection with a block open reset the first
  block's bookkeeping: its statements still ran, and its `counts()` came back empty - read as "not run" by a caller
  who would then run them again. It is now refused with `HY010`, in `Pipeline.open` and in each driver's
  `beginPipeline`, and `flush()` on a closed block is refused as `query()` was. Also in 0.18.0.
  `PipelineNestingTest`.
- **PostgreSQL: batches and pipeline blocks keep to the request's deadline and the query timeout.** A single execute
  past a `RequestDeadline` was refused with `HYT00`, but `executeBatch` sent its rows anyway, and a batch ran past
  `setQueryTimeout`. Batches now run under the same clock as a single statement. A pipeline block queues nothing once
  the deadline has passed, a flush or a deferred `get()` that runs past it is cancelled, and a block that ends past it
  with work still unsent is rolled back rather than left to be committed. `LocalRequestDeadlineTest`.
- **PostgreSQL batches: a row keeps the values it was added with, and the statement keeps what was set after it.**
  The rows were encoded only at `executeBatch`, from the caller's objects: a loop reusing one `byte[]`, `Date` or
  `Timestamp` changed the rows already added. And the batch was sent through the statement's own parameters, so the
  next `executeUpdate` sent the batch's last row again - even after `setInt` or `clearParameters`. Mutable values
  are now copied at `addBatch`, and the batch is sent through parameters of its own. Also in 0.18.0.
  `LocalBatchBindingTest`.
- **Spring starter: a row limit of the URL's own no longer switches the default byte limit off.** The starter added
  `maxResultBytes` (a quarter of the heap, 16-256 MB) only when the URL set neither `maxResultBytes` nor
  `maxResultRows`, so `maxResultRows=1000` - or `maxResultRows=0` - left a result unbounded in bytes. Only
  `maxResultBytes` in the URL replaces the default now; `maxResultBytes=0` remains the way to have none.
  `ResultLimitDefaultTest`.
- **R2DBC: `contains` finds a column by the same rule as `get` and `getColumnMetadata`.** It lower-cased both names,
  while the others compared ignoring case, so a column `İD` was found by `get("id")` and missed by `contains("id")`.
  All three use one rule now, and a result wider than sixteen columns looks names up in an index made at the first
  lookup instead of walking the columns each time. A null name is refused with `IllegalArgumentException`.
  `RowMetadataTest`.
- **R2DBC: a positive timeout is never rounded down to none.** `setStatementTimeout` and `setLockWaitTimeout` cut to
  whole milliseconds before rounding up, so a timeout under a millisecond became no timeout at all (PostgreSQL's
  `lock_timeout = 0`), and `Long.MAX_VALUE` milliseconds overflowed to one second. They now round up from the
  nanoseconds and stop at the largest value, refuse null and negative durations with `IllegalArgumentException`,
  and the statement timeout takes effect when its publisher is subscribed, in order - not when it is made.
  `ConnectionTest`.
- **R2DBC: a transaction whose begin failed half way no longer leaves its settings behind.** A definition's isolation
  level and read-only setting were applied before auto-commit was turned off; when that last step failed, they stayed,
  and the next transaction on the connection ran read-only under the other level. A failed begin now puts back what it
  changed, and where that fails too the connection is closed. Also in 0.18.0. `ConnectionTest`.
- **MySQL `LOAD DATA` bulk loads: the application's savepoint survives, and a failed undo commits nothing.** A load
  inside a transaction used the savepoint name `seclume_bulk`, and MySQL replaces a savepoint of the same name, so an
  application's own was lost; each load now has a name of its own and releases it. Where taking a refused load back
  failed, auto-commit was turned on anyway, which commits what is open; now the connection is closed instead (the
  server rolls back) and the undo's failure is attached to the load's. `LocalBulkTest`.
- **Bulk loads (PostgreSQL `COPY`, MySQL `LOAD DATA`): a string with a lone UTF-16 surrogate is refused.** It was
  encoded with a question mark in its place and loaded as a different value. Now the load stops with `22021`,
  naming the column and not the text. `BulkTextTest`.
- **`Retry`: the longest wait bounds every wait.** `backingOff(first, growth, most)` capped the wait before the jitter
  multiplied it by up to one and a half, and took a first wait above `most` as it was. The jittered wait is now cut
  to `most`, the first one included. Also in 0.18.0. `RetryLoopTest`.
- **`Retry`: a block that failed with an exception of the application's own is rolled back, not committed.** The
  loop caught only `SQLException`; a `RuntimeException` or an `Error` from the block went past it, and putting
  auto-commit back on with the transaction open committed what the block had written - the caller saw the
  failure, the database kept the work. Any failure now rolls back first. Auto-commit is put back only once the
  transaction has ended; where the rollback itself failed it stays off, the rollback's failure is attached, and
  the block does not run again on that connection. A `SQLTransientConnectionException` (class 08) is no longer
  retried on the connection it lost. Also in 0.18.0. `RetryLoopTest`, `RetryClassificationTest`,
  `LocalRetryTest`.
- **AES round keys and the arithmetic on keys in secret memory.** The round keys of every `AesKey` - the Oracle
  login's keys from the password hash, an encrypted secret file's key, Oracle's native network encryption -
  were in the process's ordinary memory, readable by root through `/proc/<pid>/mem`; so were the working values
  of a Diffie-Hellman exponentiation (they end as the shared secret), AES-GCM-SIV's message keys and keystream,
  and the seed and keystream blocks Oracle's checksum keys come from. Sealing a field value got faster on the
  way: its round keys no longer take a shared arena of their own.
- **HTTP: a connection the server closed is not pooled.** A response that ended with the server's close_notify
  left a connection nothing more comes on; it went back to the pool, and the next request failed on it - a POST,
  which is not sent twice, for good.
- **HTTP: the token endpoint's chunk longer than its size line is refused** instead of dropping the excess.
- **Pool: a read/write split connection whose settings failed half way is dropped.** The next statement ran on
  it as it was - in autoCommit, where a rollback undoes nothing.
- **Pool: a detached connection's statements name the connection**, not the pool's closed handle.
- **Pool: housekeeping keeps to the keepalive and idle timeout** when they are shorter than the validation
  timeout; a 30 s keepalive under a 60 s validation timeout went out after the server had dropped the session.
- **HTTP: a token answer cut off without TLS's close_notify is refused** - shown by a test now; a body without a
  length is taken as complete only at close_notify.
- **Heap-dump redaction: the partial copy is its owner's only on Windows** - it took the ACL of the directory the
  caller chose, readable by whoever may read there, while it held every secret.
- **heapcheck:** recorded secret names are escaped before they reach the terminal; a dump path with a space
  (`C:\Users\First Last`) was refused by jcmd and is passed whole; a path with `failed` or `Exception` in it no
  longer reads as a refused dump.
- **Field encryption: a read from a closed ring is an `SQLException` (`22000`)**, as a write is.
- **Mutation history:** a test name with a tab or a line break no longer cuts the history file short; a closure
  without a hash is made once; the tool jars are found off a URLClassLoader; a hung git is ended.
- **Admission: a secret volume named twice is mounted once** - two mounts at one path made Kubernetes refuse the
  patched pod; **the pod author's text is escaped** in warnings and in the log.
- **SQL Server: the login message is written in secret memory.** LOGIN7 carries the password, only obfuscated, and
  was written in the connection's ordinary send buffer, readable by root through `/proc/<pid>/mem` until it was
  zeroed after the send (once in 40 reads in the new crash job).
- **Oracle: the password was in the process's ordinary memory during a login.** The 12c and 11g login copied it -
  for the 4096 PBKDF2 rounds, the encrypted `AUTH_PASSWORD` and the 11g verifier - and the keys made from it into
  plain native memory, where root read it through `/proc/<pid>/mem` (once in 40 reads in the new crash job). They
  are in secret memory now, like the other drivers' handshakes.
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
- **Reactive MongoDB publishers stop a blocked cursor read on invalid demand.** Calling `request(0)` or
  requesting a negative count closes the cursor and signals `IllegalArgumentException`. Subscriber callbacks
  can finish without interruption.
- **MongoDB: a closed session could act on the next caller's transaction.** The session pool handed the same
  internal object to the next borrower, and a `ClientSession` kept it after `close()` or a hand-off. Such a
  leftover session - and an iterable or publisher made with it - could start, commit or abort a transaction, or
  run a query, inside the transaction of whoever had the server session now. A closed or handed-off session and
  everything made with it is now refused with `IllegalStateException`; the pool keeps a fresh object per borrow.
- **R2DBC: a connection could stay borrowed for good.** A PostgreSQL or MySQL connection the pool could lend at
  once was not closed when the subscriber cancelled before requesting it (for example `Mono.zip` with a sibling
  that fails immediately), so the pool slot never came back. It is now closed and returned.
- **R2DBC: an unknown isolation level ran as READ COMMITTED.** A level the connection cannot map (for example
  `SNAPSHOT`) now fails with `R2dbcNonTransientResourceException` (`0A000`) and leaves the connection unchanged;
  before, it ran as READ COMMITTED while `getTransactionIsolationLevel()` reported the level asked for. The
  standard levels are accepted in any case and with underscores (`serializable`, `REPEATABLE_READ`).
- **R2DBC, smaller fixes.**
  - Switching auto-commit back on inside a transaction ends it like a commit: isolation and read-only of its
    `TransactionDefinition` are restored, savepoints discarded.
  - `setStatementTimeout` also bounds multi-statement texts and every statement of a `Batch`.
  - The statement behind an update count is closed as soon as the count is read, so a subscriber that takes
    only the first segment no longer leaves it open; such results honour `filter` and are read once, as the
    specification requires.
  - `Row.get(column, byte[].class)` and other array types work on rows of single statements.
  - Rows of multi-statement texts and Oracle implicit results refuse a number that does not fit the integer
    type asked for (`22003`) instead of wrapping it; `Byte` and `Float` can be requested.
- **MongoDB, smaller fixes.**
  - Reactive publishers over a cursor complete as soon as the cursor is exhausted, without waiting for more
    demand.
  - Reactive `distinct` leaves out BSON nulls instead of emitting `null`, as the reference driver does.
  - `bulkWrite` no longer reads an inserted document's own `multi` or `limit` fields as write options.
  - A client `bulkWrite` whose result `getMore` fails after the first batch throws `ClientBulkWriteException`
    with the partial result of the batches already applied.
  - A client bulk write that completes a delete or update without matching a document now returns a partial
    result on a later write error, even when every count is zero.
- **Heap-dump redaction.**
  - A secret with characters beyond ASCII is also found and masked in Flight Recorder files, in the form events
    written from Java store it - character by character, keeping the string's length. Such a secret was left in
    the copy, and the copy was reported clean. `Redactor.Fill.VARINT_CHARS` is the new fill for it.
  - A redacted heap dump is read back record by record before it is handed out; a copy whose structure an
    overwrite hit is deleted and the redaction fails.
  - A partial copy left behind by a redaction that died is removed after an hour, as documented.
  - A dump cut short while it is searched now ends the search with an error instead of looping.
  - A short secret that occurs hundreds of thousands of times is placed in linear time.
  - A UTF-16 string at the end of its array is no longer reported twice, the second time reaching into the
    next record.
- **`seclume.mlock` and `seclume.mlock.required` are read like the other switches.** Case and surrounding spaces
  are ignored, and a value that is neither `true` nor `false` keeps the protection on and is refused at the
  first secret. Before, a value such as `yes` switched memory locking and the dump exclusion off in silence.
- **Windows: threads made later could be opened by a process of the same user.** The process token now carries
  a protected DACL of its own before its default DACL is set, so that default can no longer be reset through
  the token.
- **Pool: a result set led back to the driver's own statement.** `ResultSet.getStatement()` returned the
  driver's statement, past the guard that refuses a returned handle (`08003`). Every result set the pool hands
  out now names the handed statement; `unwrap` to a driver type marks the connection raw, so it is closed at
  the return.
- **Pool, smaller fixes.**
  - `abort()` and `setClientInfo()` on a returned handle no longer reach the next borrower's connection.
  - The grace timer of a secret rotation no longer closes the statement cache a borrower is using.
  - With `readYourWrites`, a commit that succeeded never throws; when the position cannot be read, reads go to
    the primary until the next write, and `ReadWriteSplit.writesNotNoted()` counts it.
  - Holdability, type map and client info are put back at the return, and the network timeout at a renew.
  - A borrow that closed each of its statements no longer retires the connection at 64 statements.
  - A login that overlapped `rotateSecret(true)` is closed instead of lent.
- **Admission: requests are bounded.** A request over 2 MiB is answered `413` without being read, the JSON
  values of one review are limited, and the bytes and reviews in flight share a budget (`503` beyond it), so
  one large request can no longer take the webhook down. The image exits on `OutOfMemoryError`. The chart
  ships an opt-in NetworkPolicy (`networkPolicy.enabled`, `networkPolicy.from`).
- **A stopped check left the whole heap dump behind.** Ctrl-C, SIGTERM or a timeout during `--pid` left the
  unredacted dump on disk. It is now deleted on the way out (after the JVM finished writing it), and a dump
  left by a check killed with SIGKILL is removed by the next check after an hour.
- **The dump is pinned once and read through that.** On Linux it is opened with `O_PATH` and read through the
  descriptor; on Windows it is held open. A file swapped in between the checks is no longer read.
- **Named secrets in dumps over 2 GB** are searched in overlapping windows; the search failed before.
- **Field encryption: one unreadable value no longer stops a column rotation or a census.** A value under a key
  the ring no longer holds, or not in the field encryption format, is left as it is and counted -
  `Progress.unreadable()` with its row id in `unreadableIds()`, and in a census `Census.unreadable()` per column
  with `unreadableIds()` (the first 100 row ids, never a value). `requireNoneUnder(key)` refuses while any value
  is unreadable: which key it is under is not known, and it may be the one about to go.
- **Field encryption: `SubjectKeys` no longer keeps an entry for every subject it ever shredded.** A shred is
  remembered only while a read of that subject is under way - what keeps a read from handing out a key shredded
  meanwhile.
- **Heap-dump redaction overwrites inside values only.** A search of the file meets a secret wherever its bytes
  are, so a match could run on past the end of the value holding it into the next record's tag or id. Written
  over in full, the structure broke, and the read-back refused the copy - a real dump redacted with discovery kept
  every secret it held. What is overwritten is now cut to the values; the copy is still searched again.
- **A dump the redaction cannot open stops nothing else.** Another user's dump in a shared folder (mode 0600)
  stopped `--watch` at every look - it was never deleted, even with `--delete-unredactable`, and the dumps after
  it stayed unredacted - and ended `--redact-dir` with exit 2. It is now one failed dump: reported once, deleted
  where that is asked for.
- **SQL Server: a reset owed at a hand-over is no longer lost.** A session detached or snapshotted while it still
  owed the reset of the borrow before carries that along, and the first request after the resume pays it; before,
  the next borrower ran in the previous borrower's session state. Code that rebuilds `Detached` from its fields
  must carry the new `resetOwed`.
- **SQL Server: a carried-over cursor the server already closed** no longer fails the first request on the
  receiving side, and the cursors after it are still closed - they blocked session recovery before.
- **SQL Server: `CREATE VIEW`, `PROCEDURE`, `FUNCTION`, `TRIGGER`, `SCHEMA` right after a changed setting.**
  Settings still to be sent (auto-commit, isolation, those put back after a pool return) went in the same batch,
  and these statements must open theirs (error 111). For them alone the settings now go in a batch of their own.
- **Starter: switching the OOM dump redaction off no longer switches off the rest.** With
  `seclume.heapdump.oom.redact=false`, `/actuator/heapdump` and the log masker lost the application's own secrets
  as well.
- **Starter: `/actuator/heapdump` leaves no raw dump behind.** A JVM stopped while the endpoint redacted (SIGTERM, a
  failed liveness probe, SIGKILL) left the raw dump and a second raw copy in `java.io.tmpdir`. They are now in a
  directory of the endpoint's own, removed when the context closes and, at the latest, at the next start.
- **No password in a query fingerprint.** `IDENTIFIED BY <password>` (Oracle and generic SQL) stayed in it, and the
  fingerprint goes out as a Micrometer tag, an OpenTelemetry attribute, the span attribute `db.query.text`, JFR
  events and driver error messages. The token after `IDENTIFIED BY` or `REPLACE` and a quoted token after
  `PASSWORD` or `SECRET` are masked now, in every dialect.
- **Starter: a `-XX:HeapDumpPath` that names a file** (not ending in `.hprof`, with `%p` or a `.1` suffix) is watched
  as that file; the OOM watch said such dumps were redacted and never touched them.
- **java.util.logging printed secrets in clear when the redacting formatter was refused.** An unsupported
  `delegate` made its constructor throw, and JUL quietly put an unmasked `SimpleFormatter` in its place.
- **A line logged during a CRaC checkpoint or SnapStart snapshot could come out unmasked**: it waited behind the
  restore and was released just as the next wipe emptied the masker. It is withheld now; a restore overtaken by
  a wipe does not publish, and no fresh key of one reaches the image.
- **Log masking stays linear** in a line with many `%XX` runs (one array per run made it quadratic - 64 KB took
  almost a second), and takes no secret memory for a line with nothing to decode; a `+`, as in a timestamp's
  `+01:00`, made every line about 80 times slower.
- **Logback reported masking in use when any one converter was seclume's**, so strict passed while stack traces
  (a pattern without a stack-trace word) or a second appender (a JSON encoder) went out unmasked.
- **Oracle: `READ COMMITTED` is really back after `SERIALIZABLE`.** The driver sent `read_committed` with an
  underscore. The server refused it (ORA-02183), nobody read the refusal, and the session stayed serializable while
  `getTransactionIsolation()` said otherwise - also for the pool's next borrower. ORA-08177 and stale reads followed.
- **Oracle: savepoints and `isValid` no longer leave a cursor open each.** A few hundred of them on one connection
  ended in ORA-01000. What the server refuses - a schema that is not there (ORA-01435), a savepoint that is gone
  (ORA-01086) - is now reported instead of ignored. `LocalDriverCommandsTest`.
- **SQL Server: metadata and named procedure parameters work under every collation.** The catalog's names are
  written as the server spells them; in a database with a binary or a Turkish collation `getTables`, `getColumns`
  and the others ended in "Invalid object name 'information_schema.columns'". `LocalSqlServerTest`.

- **JDBC URLs: a pin, a CA file or a `tls=off` behind a `#` counts.** To the drivers a `#` is a part of its value,
  but `tlsPin` and `tlsRootCert` were looked for ahead of it only. With `?user=app#1&tls=require&tlsPin=...` the pin was
  not checked. The starter's list of weakened settings and `--print-pin` read the URL the same way, and in the starter
  no such data source started. `TrustChoicePinTest`, `WeakenedSettingsTest`, `ResultLimitDefaultTest`.
- **No password from a client URL in a message.** The JDK's message for a URL it cannot read holds the whole URL: a `%` or
  `^` in a password somebody had left in it put it into the log, with every client that takes one. A port, a time or a
  provider that is none is not repeated either, nor is a secret that was put in place of its URI.
  `ClientUrlTest`, `NatsUrlTest`, `RabbitUrlTest`, `LdapUrlTest`, `MailUrlTest`, `ApiUrlTest`, `RefusedMongoUrlTest`.
- **`seclume-verify`: the rest of a password behind its own `@`, `&` or `?` is not printed.** It was, for vendors' URLs with a
  password that is not escaped. The driver's refusal of an Oracle URL did the same. `VerifyTest`, `JdbcUrlRedactEdgeTest`.
- **LDAP: a password that the server repeats is masked in the answer to every bind.** For a second bind on a connection
  the answer was not searched. `EchoedBindPasswordTest`.
- **Mail, LDAP, MongoDB: what a server says stays on one line of the log**, with its control characters escaped.
  `ServerWordsTest`, `LdapWordsTest`.
- Jedis login errors use fixed reasons such as `WRONGPASS`. The RESP password
  length is written directly in native memory.
- **MONGODB-AWS signs for a host name only.** A server could name one with a line break in it.
- **Admission webhook: a review with tens of thousands of containers no longer takes all memory** (270 KB were enough) or
  half a minute (370 KB). `InjectionTest`.
- **Log masking: rotated secrets are still looked for after an `OutOfMemoryError`** at one reading. `LogRedactionRetryTest`.
- **Tracing: a statement with a capital dotted I in a quoted name failed after it had run.** `TracingTest`.
- **Starter: a container without a password gets its pool.** Testcontainers and Docker Compose give none for PostgreSQL
  with `trust`. `ConnectionDetailsTest`.
- **Starter: `allowPublicKeyRetrieval=true` and `seclume.ssh.allow-unknown-hosts=true` are named among the weakened
  settings.** The first was documented so.

- JDBC hides a bare option and everything after it when it could continue
  an unescaped password in a refused URL.

## Secret manager

- China and European Sovereign Cloud regions now select the regional DNS suffix for KMS,
  Secrets Manager, regional STS and presigned S3 URLs. Explicit endpoints keep their original host.

- **Its own CA, or its key: `secret-tlsRootCert` and `secret-tlsPin`.** The database's `tlsRootCert` holds for the
  secret manager too, and still does by default: one CA for both is named once. Where the two are not one,
  `secret-tlsRootCert=/path/ca.pem` names the secret manager's, `secret-tlsRootCert=jvm` the JVM's trust store, and
  `secret-tlsPin=sha256/...` its public key. So the database's CA need not vouch for a Vault, and a database with a
  private CA can take its password from a cloud's secret manager, which was refused. For every provider, key
  services and Vault's PKI included, on both TLS stacks; a refused certificate names the option.
  `SecretManagerTrustTest`.
- **`tlsRootCert` holds for every read of a secret, not only during a login.** The pool's watch for a rotated
  password reads on a thread of its own and checked the secret manager against the JVM's trust store: with a Vault
  whose CA only `tlsRootCert` names it never read anything, and a rotation went unnoticed.
  Closing a provider asks the secret manager as well: the token of a login and a leased database user were not
  revoked with such a Vault, and lived on until their time was up.

## Pool

- **A pool no longer logs in with all of its connections at once.** A cold start, or a database that has just
  come back, was met by a login for every waiting thread of every instance. The pool now begins with four at a
  time, doubles that per round while the database answers as fast as usual, and halves it when the database
  refuses or slows down; after a refusal everybody waits for a moment that grows and is drawn at random.
  Connections that broke while they were borrowed take their turn as well. `maximumConcurrentLogins`
  (`seclume.datasources.<name>.pool.maximum-concurrent-logins`) sets a limit below the pool's size.

## Diagnosis and documentation

- **`seclume-verify --doctor --profile`** checks an application's settings against a named profile:
  `development`, `standard`, `production` or `high-assurance`. The report ends with a summary per condition, and
  the exit code says whether the profile is met. [DIAGNOSTICS.md](../DIAGNOSTICS.md) lists what each asks for
  and which option makes the application refuse without it.
- **Heapcheck writes an HTML report** (`--report heapcheck.html`): one page, no script, nothing loaded.
  `ci/history.py` makes a page over many builds, where a secret or a detector that a build did not look for is
  "not checked", never clean. There is a job for GitLab CI, a
  Dockerfile, an installer that checks the signature, and recipes for Maven and Gradle builds.
- **The README is shorter.** What it no longer holds is in FEATURES.md, SECURITY-VERIFICATION.md, THREAT-MODEL.md
  and SUPPORT.md.
- **[SECURITY.md](../SECURITY.md) lists fixed weaknesses in one form**: affected and fixed versions, modules, impact, remediation.
- **The refusal of an unknown provider names `shamir` as well.** It was missing from the list.
- **The Oracle benchmark ran without TLS, on both sides.** BENCHMARKS.md said every connection had it.

## Compatibility

- **PostgreSQL 19 is supported.** The driver's suite passes against 19.0, over TLS too; CI runs it in place of the
  release candidate.

- **Oracle 19c: tested.** The Oracle module's suite ran against Enterprise Edition 19.3 (Oracle's container
  registry; not in CI, the image needs a login): everything passes or skips for a feature that came later
  (BOOLEAN, the JSON type, FAST_AUTH). A PL/SQL `dbms_session.sleep` that is cancelled sometimes ends as a
  success on 19c instead of ORA-01013 - the server's choice, ojdbc sees the same.
- **Oracle: `prepareCall` takes an anonymous PL/SQL block.** `begin ... end;` and `declare ... begin ... end;`
  with `?` parameters work as in ojdbc: inputs, outputs (including a cursor the block opens), and a `?` inside a
  literal or comment left alone. Before, such a block went through as a plain query, and registering an output
  was refused. A block with a q-quoted literal is refused, because a `?` inside it could be numbered.
  `LocalAnonymousBlockTest`.
- **MySQL: `sessionVariables`**, as Connector/J's option: `name=value` pairs set at the login and again behind
  every session reset, which takes session variables back to the server's defaults - in the same write as the
  reset, so a pooled borrow costs no extra round trip. A quoted value may hold commas
  (`sql_mode='STRICT_TRANS_TABLES,NO_ZERO_DATE'`). A value is a quoted string, a number or a word; anything that
  would put SQL of its own into the statement is refused when connecting, and a variable the server refuses ends
  the connection. `LocalSessionVariablesTest`, `SessionVariablesTest`.
- **PostgreSQL: `options`**, as pgjdbc's: `-c name=value` settings sent in the startup message, which the server
  makes the session's own defaults - a pool's reset keeps them. The values the driver reads the session by
  (ISO date output, UTF-8, the time zone, every float digit) still win over the same names. A setting the
  server refuses fails the login. `LocalStartupOptionsTest`.
- **PostgreSQL: `autosave`**, as pgjdbc's: `always` or `conservative` set a savepoint ahead of each statement in a
  transaction, in the same write as the statement - it costs no round trip. `always` takes a failed statement back
  to it and the transaction goes on; `conservative` does so only for a plan the server no longer runs because a
  table changed under it, and runs the statement again. A batch or a pipeline group is taken back as a whole. An
  unknown mode is refused when connecting. `LocalAutosaveTest`.
- **SQL Server: `applicationIntent=ReadOnly` and `multiSubnetFailover=true`**, as mssql-jdbc's. The login carries
  the read-only flag, and a login the server routes - an availability group's listener sending a read-only login
  to a secondary, Azure SQL's gateway - is followed once to the server it names, with every setting and the
  certificate checked against that server's name; a second routing is refused. Before, a routing answer failed
  the login as malformed. `multiSubnetFailover` dials every address of the host name at once and runs TLS and the
  login on the first to answer. `LocalApplicationIntentTest`, `IntentAndRoutingTest`.
- **SQL Server 2025: `json` and `vector(n)` in their own types.** Every login asks for both. A `json` column says
  it is `json` and reads as text; a `vector(n)` column reads as a `float[]` through `getObject`, every bit as
  stored, and as its JSON array through `getString`; a `float[]` parameter goes out as a `vector(n)`. Before, both
  came as `nvarchar` text and a vector's elements were rounded to the server's text. A server that did not
  acknowledge vectors is sent no `float[]` (`0A000`). `getObject(i, type)` now also gives a column's value when
  it already is of the class asked for. `LocalJsonVectorTest`, `TdsVectorTest`.
- **Oracle Fast Application Notification.** `OracleFan.subscribe(options, pool::drain)` follows a RAC cluster's
  ONS (`onsNodes`) over TLS with the key of the cluster's CA pinned (`onsTlsPin`; the ONS makes a new certificate
  at each start, so the CA's key is the pin that outlives an ONS restart - with the node's key pinned, no event
  arrived after one; a refused certificate is logged as a warning; `onsTls=off` for the clear) and
  drains the connections of a service, instance, database or node that went down. `SeclumePool.drain(which)`
  closes the free ones at once and the lent ones on their return; `OraConnection.instance()` names a
  connection's instance, service and host from the login answer. `LocalOracleFanTest` (Oracle RAC 23ai),
  `OracleFanTest`, `DrainTest`, `OnsFuzzTest`.
- **Oracle: a session whose service was stopped reads on.** Oracle 23ai tells such a session in band (TNS-12572,
  in a control packet ahead of the next answer) that it is to end; the answer was refused as "expected a DATA
  packet, got CONTROL". It is now read past the notice, and the connection reports `isValid() == false` so that
  a pool does not lend it again. `InbandNotificationTest`, `LocalOracleFanTest`.
- **SQL Server Always Encrypted.** `columnEncryptionSetting=Enabled` with the column master key from a secret
  provider (`columnMasterKey-provider=...`) reads encrypted columns as their plain values and real types, and
  sends parameters for encrypted columns encrypted: plain Java values, no vendor types, in every statement, batch
  and procedure call. Which parameters those are is asked once per statement text and default schema
  (`sp_describe_parameter_encryption`); where a value's own type does not fit the column - a `decimal`, a `char`
  column, a `datetime` - the server's answer names the column's type and that is used. The question cannot roll
  back the caller's transaction, under `XACT_ABORT ON` either. A value the column cannot hold exactly is refused
  before it is sent, not rounded - the server cannot check what it cannot read, so a year past 9999, an offset past
  fourteen hours and NaN are refused as well. The master key and the column keys stay in native memory, and so does each
  value while it is encrypted; a column key is used only if its wrapping is signed by the master key, and a value
  only after its MAC. The RSA keys of the key backends (OpenSSL, CNG) can now decrypt RSA-OAEP.
  `AlwaysEncryptedTest` (mssql-jdbc reads what seclume wrote, and the other way round), `ColumnEncryptionTest`,
  `ParameterEncryptionTest`, `AlwaysEncryptedFuzzTest`, `OaepDecryptTest`.
- **PostgreSQL logical replication.** `replication=database` opens a replication connection, and
  `PgConnection.startLogicalReplication(slot, from, options)` streams the slot's changes as its output plugin sends
  them (`pgoutput`, `test_decoding`, `wal2json`), with `acknowledge(lsn)` moving the slot. A message is copied off the
  wire once; `Change.copyTo(ByteBuffer)` writes it into a buffer the caller keeps. `LocalLogicalReplicationTest`,
  `ReplicationStreamWireTest`.
- **Reads in a pipeline block: `Pipeline.query(statement)`.** On PostgreSQL a query is buffered like a write and its
  rows come back with the group, so several lookups and writes cost one round trip; `Deferred.get()` sends the
  group if needed. Elsewhere the query runs at once, after what is buffered. `PipelineTest`.
- **Pool lanes.** `PoolSettings.setLanes(...)` limits how many connections a lane - a tenant, a kind of caller - may
  borrow at once; a borrow beyond that waits for one of its own lane, not of everybody's. Named with `PoolLane` or
  a supplier; a wait is recorded as the JFR event `space.seclume.PoolLaneWait`. `PoolLaneTest`.
- **One bulk insert for all four: `Bulk.insert(connection, table, columns, rows)`.** COPY on PostgreSQL, `LOAD DATA
  LOCAL` on MySQL (with `loadDataLocal=true`), the bulk-load protocol on SQL Server, array DML on Oracle. Table and
  columns must be identifiers. On MySQL the load runs behind a savepoint and is rolled back if LOCAL turned a
  duplicate key or a value that does not fit into a warning. `LocalBulkTest` (all four databases), `BulkTextTest`.
- **Oracle refuses a value no bind can carry when it is bound** (`HY004`), not while the call is being written.
- **SQL Server's bulk load** ends the load cleanly when the caller's rows fail or a row is null, instead of leaving
  the session in the middle of a message.
- **A deadline for the whole request: `RequestDeadline`.** Inside `RequestDeadline.call(budget, ...)` a borrow from
  the pool waits at most the time left, and every statement of the four drivers runs with a query timeout of at
  most the time left - cancelled through the protocol when it runs out, reported as a `SQLTimeoutException` that
  names the request's deadline. A request past its deadline gets no connection and sends no statement. Nested
  deadlines keep the earlier one. `RequestDeadlineTest`, `RequestDeadlineWaitTest`, `LocalRequestDeadlineTest`
  (all four databases).

## Transactions

- **PostgreSQL: a COMMIT whose answer was lost is asked about.** The transaction's number comes along with its
  first write, without a round trip of its own; after a lost answer a second session asks the server. `commit()`
  returns, or throws `SQLTransactionRollbackException` (`40000`), which is safe to run again. `08007` is left
  for what nobody can say, for instance after a failover to a replica. On by default; `commitOutcome=off` only
  reports.
- **All four databases: `commitOutcome=table` finds out with a table the driver keeps itself.** The only way on
  MySQL, MariaDB and SQL Server, and one that holds across a failover. Off by default; the driver creates the
  table `seclume_commit_outcome`.
- **`Retry` takes a data source**, and then runs a transaction again on another connection when the first was
  lost before the COMMIT was sent. Never when the outcome is unknown.
- **Spring Boot: `seclume.transaction-retry.enabled=true` runs a `@Transactional` method again** when its
  transaction is known not to have been committed. Off by default.
- **Oracle: the question about a lost COMMIT is asked again** while no second session is to be had, for up to
  15 seconds or the request's deadline. It was given up after the first try, in the middle of a failover.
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
- **A statement whose answer is read later, also in another session object.** All four drivers' sessions
  (`PgSession`, `MySession`, `TdsSession`, `OracleSession`) have `sendForLater(sql)`, `answerArrived()` and
  `readLaterAnswer()`. The statement runs on the server while the caller does something else. `answerArrived()`
  looks without reading or waiting. `readLaterAnswer()` returns the update count or -1, or throws the statement's
  own error.
  - Until the answer is read the session takes no other request (`55000`).
  - `detach()` and `snapshot()` carry `Detached.answerOwed()`, and the session resumed from them reads the answer.
    The open transaction goes along, as with any hand-over.
  - PostgreSQL sets notices and parameter changes that arrive meanwhile aside as usual (`asidesRead()`). Once the
    first message of the answer has been looked at, the session cannot be handed over before the answer is read.
  - Oracle gives the session's cursors back before sending, so that nothing has to ride along later.
  - `LaterAnswerTest` (PostgreSQL), `LocalLaterAnswerTest` (MySQL, SQL Server, Oracle).

## Performance

- **Opening and closing a TLS connection stops the JVM's threads less often.** Closing a shared arena makes every
  thread of the process halt for a moment. What one method fills, reads and wipes is in memory of its own thread
  now, and OpenSSL's length fields, which hold nothing secret, are left to the garbage collector. Secrets are
  wiped as before.
- **`getDate` and `getTime` take the zone's offset from a table**, as `getTimestamp` did: about an eighth faster,
  with less than half the garbage for each row. A change of the JVM's default zone in the middle of a result no longer
  shows in that result, which was so for `getTimestamp` already. A value asked for with a calendar is not affected.
- **A transaction of a few statements makes about a third less garbage.** Whether a text changes the session was
  worked out anew for each as soon as there were two of them. 32 are remembered now, by the whole text.
- **PostgreSQL sends the parts of a large batch while the next one is written.**
- **Oracle reads LOB lengths only for results with a LOB column**, and closing a connection without open
  statements builds no list of them.
- R2DBC determines whether a script contains multiple statements without copying the rest
  of the script after each semicolon. Allocation now grows linearly for this check.

- **Connections that were opened together are not all replaced together.** With one lifetime for all, a pool of twenty logged
  in twenty times within the same second, every half an hour, each with its call to the secret source. Each lives up to a
  fortieth less than `maxLifetime` now, a share of its own.
- **PostgreSQL: `bytea` is sent as it is**, where a parameter is announced as one: `setBytes`, unless
  `parameterTypes=unspecified`. In text it was two hex digits for a byte. Writing 1 MB takes as long as with pgjdbc instead
  of 1.7 times, and half the bytes on the network.
- **MySQL: `getObject` reads a `datetime`, a `timestamp` and a `decimal` from the row**, not by way of a text: 20 000 rows of
  seven columns take 4.6 MB instead of 37, and half the time.

- **MySQL and MariaDB: a batch takes half the time.** 1000 rows over TLS on one machine 12.4 ms instead of 22.8: the
  server's answers are read together, and no longer each by itself.
- **PostgreSQL: a batch allocates a tenth less, and a login a quarter less** on both databases.
- **HTTP: a chunked body no longer waits for the last piece**, 0.6 ms instead of 46 for a small one.
- **Heap-dump redaction looks for all secrets in one pass.** 197 MB with five secrets: 2.3 s instead of 55.9 s. heapcheck
  uses the same search.
- **Log masking: a line with `&` or `%` in it takes 10 µs**, not 149, with five secrets.
- **`getTimestamp` allocates less**: 10 000 rows with one take 2.0 MB on PostgreSQL instead of 3.4, 1.8 on MySQL instead
  of 3.0. The JDK's calendar is asked only near a change of the zone's offset.
- **MySQL: choosing the database a connection is in already keeps its statements prepared**, and the fingerprint for the
  flight recorder is made once for each statement.
- **A credential in a request header takes 16 µs with 200 threads beside it**, not 215. `SecretScope.allocateConfined` and
  `fromProviderConfined` are for what one thread fills, reads and wipes.
- **PostgreSQL: `bytea`, wide rows and `timestamptz`.** Against pgjdbc, reading 1 MB of `bytea` took 5.4 times as long
  and takes 1.3 times, writing it 4.2 and 1.7, reading 101 columns by name 3.2 and 1.2, `timestamptz` as
  `OffsetDateTime` 4.8 and 2.0, with a tenth of the memory.
- **A `tlsRootCert` is parsed once, not for every connection**: 5 ms of CPU per connect for `aws-rds`, 0.2 ms for a
  single CA. A file that is replaced is read again.
- **MySQL: `getGeneratedKeys` needs no query.** Oracle: `setMaxRows` stops the fetching.
- **Oracle: `sessionUser` - the session reset without a login.** With `sessionUser=app` the connection logs in
  as `user` once and each session runs as `app`, opened through that login (proxy authentication; the database
  needs `ALTER USER app GRANT CONNECT THROUGH user`). The pool's reset logs the session off and opens the next
  through the login in one call without a credential: 4.2 to 4.8 ms instead of 10 to 10.6 on Oracle Free 23.26,
  and the password is read once per connection, not once per reset. A user the login may not connect through to
  is refused (`28000`); nothing runs in the login's own session. Off by default. `LocalSessionThroughTest`.
- **PostgreSQL and MySQL bulk load: a write a block, not a write a row.** The rows of `Bulk.insert` were
  read one row at a time, and the driver flushed each: 100,000 short rows made 100,000 writes where 45 full
  64 KiB blocks carry the same bytes. A read now takes as many rows as fit. A row refused after earlier ones
  went out in the same read ends the next read, and no row after it is read. `BulkTextTest`.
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

- **`SeclumePool.partIdle()` and `adoptIdle(connection, age)`**: a free, reset connection taken out of a pool,
  and one taken in among the free ones - `detach` and `adopt` for a connection nobody has borrowed. The lifetime
  counts from the login, not from the adoption; a login from before the pool's last rotation is refused, and so
  is every one where the credential ends. While a pool gives connections up it opens none ahead. `IdlePartingTest`.

- **Redacting a heap dump with many tokens of one issuer.** Tokens that begin alike were compared each with each. A pass
  over 32,000 of them takes 1.2 s, down from 38 s. `ManyEchoesTest`.

## Observability

- A runtime exception from a statement listener at the end of a query no longer changes
  the result or hides a database failure. Listener messages stay out of the log.

- **The N+1 in Spring Boot with one property.** `seclume.query-storms=true` installs `QueryStorms` -
  beside the tracing listener when there is one, so spans still reach it - with
  `seclume.query-storms.threshold` (20) and `seclume.query-storms.window` (1s). A storm is logged as a warning,
  at most once a minute per statement shape, with what to do instead: a join, `in (?)` with the whole
  collection bound to one parameter, or writes as a batch or through `Pipeline`. The metrics bridge counts the
  `space.seclume.QueryStorm` event as `seclume.query.storms` by `kind` and `fingerprint`. Off by default: a
  statement listener makes every statement compute its fingerprint. `QueryStormsAutoConfigurationTest`,
  `QueryMetricsTest`.

## Build

- The framework table shows a class with zero tests as unverified. When several test reports
  describe the same cell, their counts are combined so that every failure remains visible.

- **The checksum list is complete for a release again.** 329 files of the release and API check builds had no
  entry in `.mvn/checksums`, since Dependabot changes the versions and not the list. No entry changed.
- **`DhGroupTest` works the public value out again instead of timing it.** On a busy or slow machine the right exponent
  took as long as the wrong one was allowed to.

- The CI tools' axios is pinned to 1.22.0 (GHSA-26pv-57r2-4g6r, a request sent past a slash-only base URL). It comes
  with Azure's storage emulator, which only seclume's own tests start; nothing of it ships.
- **Mutation testing takes over fewer earlier results.** Where the tests can load classes by a name made at run
  time and any class of the project could read a repository file, a mutant now runs again whenever a tracked file
  changes.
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

- **The Quarkus extension is tested in CI.** Its tests ran in no job. A job of its own now starts all four
  databases for them and fails if one of the tests is skipped.
- **The Oracle job no longer fails now and then with ORA-12516.** The listener refused logins after about 110 within
  a minute, although each had been closed again: it hears of the logoffs late, and the image allows 200 processes. The
  job now gives the instance 1,000.
- **The three examples build with the current release.** Their `pom.xml` still said 0.14.0 beside a README that said
  0.18.0, and CI overrides the version, so nothing noticed. `test_example_versions.py` holds the two together.
