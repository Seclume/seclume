# Changelog

All notable changes to seclume are recorded here. Versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Upgrading: what changes behaviour

- **A PostgreSQL `boolean` and a SQL Server `bit` are `Types.BIT` in the catalogue too.**
  `DatabaseMetaData.getColumns` and `getTypeInfo` said `Types.BOOLEAN` (16) while
  `ResultSetMetaData` said `Types.BIT` (-7), two answers about one column. Both now say `BIT`,
  as pgjdbc and mssql-jdbc do in both places. Code that compared the catalogue's `DATA_TYPE` of
  such a column with `Types.BOOLEAN` compares with `Types.BIT`.
- **An Oracle `NUMBER` without a declared scale has scale -127, as with ojdbc.**
  `ResultSetMetaData.getScale` said 0, which claims the column holds integers; it now passes
  on the -127 the server describes, as ojdbc does, for `FLOAT` too. In the catalogue such a
  `NUMBER` has `COLUMN_SIZE` 0 (it was the byte length, 22) and `DECIMAL_DIGITS` -127.
- **The Oracle catalogue names a `BOOLEAN` column `Types.BOOLEAN` and a `FLOAT` column
  `Types.FLOAT`**, as ojdbc does and as `ResultSetMetaData` did already; they were `OTHER` and
  `DOUBLE`.
- **SQL Server: update counts are results of their own, placed and chosen as mssql-jdbc does.**
  Which of the server's `DONE` tokens is a count is now decided by the kind of statement and
  how it ran, measured shape by shape against mssql-jdbc (`SqlServerResultSequenceTest`):
  - `executeUpdate` on a text of several statements returns the **first** count, not the last;
    the others follow through `getMoreResults`. A prepared statement's `executeUpdate` keeps
    the last, as with mssql-jdbc, since its statements run inside `sp_executesql`.
  - DDL (`create table`, ...) is a count of 0; `select @x = ...` is no count (it was 1).
  - An insert's count from inside a trigger is not handed out by a plain `Statement`; the count
    behind the rows of an `OUTPUT` clause is not a count of its own.
  - `executeUpdate` refuses a prepared statement or a procedure call whose first result is rows,
    as a plain statement already did; what follows stays readable through `getMoreResults`.
    A procedure call's `executeUpdate` returns its first count.
  - `Statement.executeBatch` returns a count per statement instead of `SUCCESS_NO_INFO` for all,
    and a statement that fails or returns rows ends in a `BatchUpdateException` carrying the
    counts (`EXECUTE_FAILED` in its place), not a plain `SQLException`.
  - `{? = call p(?)}` runs as `exec ? = p ?`, as with mssql-jdbc: the return status of a
    procedure, or the value of a scalar function. It was a `select p(?)`, which refused a
    procedure as a syntax error; a built-in function (`abs`) is refused now, as with mssql-jdbc.
- **An Oracle block that calls `DBMS_SQL.RETURN_RESULT` has results now.** `execute` on a
  plain `Statement` answers `true` for it (it answered `false`), its update count is -1 on
  every kind of statement (it was 0), and `getResultSet` refuses until `getMoreResults` has moved to the first
  returned cursor - ojdbc's behaviour in all three. Through R2DBC such a block yields one
  `Result` per cursor instead of one update count.
- **MySQL: an `UPDATE` counts the rows it matched, as with Connector/J.** seclume now asks for
  `CLIENT_FOUND_ROWS`, as Connector/J does: a row set to the values it already has counts 1,
  not 0, and so does `INSERT ... ON DUPLICATE KEY UPDATE` on such a row. An optimistic lock
  that checks for 1 no longer sees a conflict there. `useAffectedRows=true` (URL or
  `setUseAffectedRows`) counts the rows changed, as before.
- **MySQL: an `Instant` or `OffsetDateTime` is written as the JVM's wall clock, as with
  Connector/J.** An `Instant` went as the wall clock in UTC and an `OffsetDateTime` as its own
  fields, with the offset dropped; read back through Connector/J, or by anything that takes
  the column in the JVM's zone, they were hours off. `connectionTimeZone=UTC` (or any zone id,
  URL or `setConnectionTimeZone`) writes them in that zone; `connectionTimeZone=SERVER` is
  refused, since seclume does not ask the server for its zone. With a JVM in UTC nothing
  changes.
- **MySQL: `serverTimezone` is read, as `connectionTimeZone` under its older name, as with
  Connector/J.** It was ignored, so a configuration carrying `serverTimezone=UTC` on a JVM in
  another zone wrote and read its points in time in the JVM's zone. It now takes effect as
  described under Added; with a JVM in that zone already nothing changes.
- **MySQL: `loadDataLocal`, `rewriteBatchedInserts` and `connectionTimeZone` are read on a
  `jdbc:seclume:mariadb:` URL too.** They were parsed under the `mysql` prefix only and fell
  back to their defaults there without a word.
- **MySQL: `getTime` on a zero date (`0000-00-00`) in a `DATE` is midnight**, as with
  Connector/J and as for a `DATETIME` already; it was refused. The other date getters still
  refuse it, now with a message naming `zeroDateTimeBehavior`.
- **A connection detached and resumed keeps its client-side options.** `facts()` writes them
  down beside the transaction state and `resume` takes them up again: `connectionTimeZone`,
  `zeroDateTimeBehavior` and `rewriteBatchedInserts` (MySQL), `proxyMode`,
  `rewriteBatchedInserts` and `statementCacheSize` (PostgreSQL), `sendTimeAsDatetime` and
  `varcharParameters` (SQL Server), `oracle.jdbc.J2EE13Compliant` (Oracle). They lived in the
  connection object only, so the resumed connection had the defaults - and one behind a
  transaction pooler (`proxyMode=transaction`) set session state the pooler's next client
  would see. Settings the server session keeps itself (`currentSchema`, `useAffectedRows`)
  needed nothing. `ConnectionFacts` without options, as before, still gives the defaults.
- **A `getTimestamp(i, calendar)` before 1583 counts in the calendar `Timestamp` itself uses**
  (Julian), as the vendor drivers do; it used java.time's proleptic Gregorian one and was off
  by days.
- **PostgreSQL: `stringtype=varchar` is refused when connecting.** It was ignored: seclume
  always leaves a string parameter's type to the server, as `stringtype=unspecified` does,
  and a configuration that asks for `character varying` relies on what seclume does not do.
  `stringtype=unspecified` is taken.
- **PostgreSQL: a session whose `DateStyle` stops being ISO is ended, as with pgjdbc.** The
  session starts with `DateStyle=ISO`, so a role's or database's other default no longer
  applies, and a `SET datestyle` to anything else ends the connection with `08P01` rather than
  have `getString` hand on `28.11.2026`.
- **PostgreSQL: `currentSchema` sets the search path, as in pgjdbc.** It was not read, and a
  connection that named it worked in the server's default schema. It is sent as a startup
  value, so a pool's reset at the end of a borrow keeps it.
- **SQL Server: a `java.sql.Time` goes as a date and time on 1970-01-01, as with mssql-jdbc**
  (`sendTimeAsDatetime=true`, its default). A `datetime` column then holds 1970-01-01 10:00
  rather than 1900-01-01 10:00. A `time` column is not affected. `sendTimeAsDatetime=false`
  (URL or `setSendTimeAsDatetime`) sends a `time`, as before. `LocalTime` still goes as a
  `time`.
- **Oracle: `getDate` on a `DATE` keeps the time of day, as with ojdbc.** The
  `java.sql.Date`'s milliseconds held midnight; they now hold the column's time of day, as
  ojdbc's do. `toString()` and `toLocalDate()` are unchanged; code that takes `getTime()` as
  the moment, or compares two such dates, sees the time. `-Doracle.jdbc.DateZeroTime=true`
  gives midnight, as it does with ojdbc.
- **MySQL: a pooled connection's reset sets the roles the login had, not the default roles.**
  The reset sent `SET ROLE DEFAULT`; with `activate_all_roles_on_login` a login activates every
  granted role and `DEFAULT` only the default ones, so a connection had fewer privileges after
  its first return than when it was new. The login now reads `current_role()` with the
  identity question it already sends, and the reset sets exactly those roles (`SET ROLE NONE`
  where there were none). Where the answer is not a role list as MySQL writes one, or a
  MySQL-compatible server knows no `current_role()` (the identity is then asked for alone),
  the reset falls back to `SET ROLE DEFAULT`.
- **`tls=true` means `verify-full`; it meant `prefer`.** Whoever writes `tls=true` asks for
  TLS, and `prefer` went on in the clear whenever the server - or whoever stood in front of
  it - offered none, without checking a certificate when it did. A connection that relied on
  that to reach a server with a self-signed certificate fails until the CA is given
  (`tlsRootCert=...`, `tlsPin=...`) or the URL says `tls=require` on purpose. `tls=false` stays
  `off`, `tls=allow` stays `prefer`.

### Added

- **MySQL: `connectionTimeZone` (and `serverTimezone`) covers every point in time, as in
  Connector/J.** In a zone other than the JVM's, a `Timestamp` is written as that zone's wall
  clock too (`setObject`, `setTimestamp`), and `getTimestamp`, `getObject` of a `TIMESTAMP`
  and `getObject(i, OffsetDateTime.class)` read the stored fields in it; `getDate`, `getTime`
  and `LocalDateTime` keep the fields. A calendar names its own zone and wins:
  `setTimestamp(i, ts, calendar)` writes the calendar's wall clock whatever the connection's
  zone. `DataSource`: `setServerTimezone`.
- **MySQL: `zeroDateTimeBehavior`, as in Connector/J.** `CONVERT_TO_NULL` reads
  `0000-00-00` as SQL NULL in every date getter, `ROUND` as 0001-01-01, `EXCEPTION` (the
  default) refuses it; `getString` hands the text on in each. Any other value is refused
  when connecting. URL or `setZeroDateTimeBehavior`.
- **Oracle: `oracle.jdbc.J2EE13Compliant`, as in ojdbc**, as a connection option (URL or
  `setJ2EE13Compliant`) or a system property, the connection's first: `true` makes a
  `FLOAT` a `Double` to `getObject` and `Types.FLOAT` in the metadata. A value that is
  neither `true` nor `false` is refused - also in the system property, where it now stops
  Oracle connections rather than being read as `false`.
- **The vendor options that change results are compared against the vendor drivers**:
  `connectionTimeZone`/`serverTimezone`, `zeroDateTimeBehavior`, `stringtype=unspecified`
  and `oracle.jdbc.J2EE13Compliant`, given to both in `VendorDefaultsTest`; MIGRATING.md
  lists what each does. `seclume-verify --migrate` carries them across, with `currentSchema`
  and `useAffectedRows`, instead of dropping them.
- **[MIGRATING.md](MIGRATING.md) lists every way a result differs from the vendor driver's**,
  held to the differential tests: a difference allowed there and missing from the page, or
  named there and allowed by no test, fails the build. A differential run fails as well on an
  allowed difference that no longer occurs - ten of them did.
- **The Oracle comparison covers Oracle's own types**: `NUMBER` without precision, `FLOAT(n)`,
  `TIMESTAMP WITH (LOCAL) TIME ZONE`, both `INTERVAL`s, and 23ai's `BOOLEAN` and `JSON`, written
  through both drivers. The values agree; what ojdbc names its own (`OracleTypes` codes,
  `oracle.sql` classes) is listed on MIGRATING.md.
- **What the vendor drivers do at their default settings is tested against them.** Eight
  places where pgjdbc, Connector/J, mssql-jdbc or ojdbc stored or returned something else at
  their defaults - an update count, an `Instant` written to MySQL, a `Time` into a `datetime`,
  ojdbc's `getDate` - run against both drivers in `VendorDefaultsTest`, and now agree (see
  Upgrading); each vendor switch back is compared too. A difference found later is listed on
  MIGRATING.md until it is fixed.
- **`NoSecretInHeap` checks every secret of an application, and says what holds it.** Several
  files in `seclume.tck.secret-file`, or every file of a directory with
  `seclume.tck.secret-dir` - a mounted Kubernetes secret; `assertAbsent(first, more...)` for
  several at once. With `seclume-heapdump` on the test classpath, a finding names the class and
  field that hold the secret, and `seclume.tck.discover=true` or `assertNoKnownCredentials()`
  looks for credentials of known shapes nobody named - without the report ever carrying a
  value. Discovery without seclume-heapdump is refused rather than passing without looking.
- **Secret pages on Linux: `memfd_secret`.** Where the kernel offers it (Linux 5.14 on, by
  default from 6.5), every `SecretScope` lives in secret pages: removed from the kernel's direct
  map, locked, in no core dump, and not readable through `ptrace`, `/proc/<pid>/mem` or
  `process_vm_readv` - not by another process of the same user, and not by root without a
  kernel exploit. Pages are mapped in 64 KiB chunks and handed out in blocks, wiped when given
  back; before a checkpoint the idle chunks go back to the kernel. Where the kernel has none,
  seclume says so once and locks pages as before. `-Dseclume.secretmem=required` refuses a
  secret it cannot put there; `-Dseclume.secretmem=false` does without, and is named among the
  weakened settings.
- **`-Dseclume.dumpable=false`: a process other processes cannot read.** Opt-in:
  `prctl(PR_SET_DUMPABLE, 0)` before the first secret, so that `ptrace`, `/proc/<pid>/mem` and
  core dumps are refused - to `jcmd` and `seclume-heapcheck --pid` as well, which is why it is
  not the default. Asked for where it cannot be had (not Linux), the first secret is refused.
- **Oracle implicit results.** The cursors a PL/SQL block hands to `DBMS_SQL.RETURN_RESULT`
  (12c and later) are the statement's further results, reached with `getMoreResults` in the
  order the block returned them, as with ojdbc: `execute` answers `true` on a `Statement` and
  `false` on a `PreparedStatement` or `CallableStatement`, the block has no update count, and the first result is current only after the first
  `getMoreResults`. All three modes work; `CLOSE_ALL_RESULTS` closes the result being left
  too, where ojdbc leaves it open (see MIGRATING.md). Output parameters of the same call
  come back as before. Each cursor is read out and given back to the server at once, so a
  session with results in hand can still be detached and moved. Through R2DBC each returned
  cursor is a `Result` of its own. `supportsMultipleResultSets` and
  `supportsMultipleOpenResults` now answer `true` on Oracle. Before, the answer was read only
  as far as the message that carries them: the cursors were lost, each run left them open on
  the server, and the status behind them was never read.

### Fixed

- **Pool: a borrow and return costs what it did before the driver connection learned it was
  lent.** Telling the driver connection that it is lent and back in the pool (5b53c59e) wrote a
  volatile field twice per borrow, a full fence each time on x86: about 10 % more per borrow and
  return, and the MySQL nightly benchmark's lead over HikariCP gone. The flag is written with
  release and read with acquire now; what `unwrap()` returned during a borrow is refused after
  it as before, on every thread.
- **MySQL: `MyConnection.reset()` left an answer in the stream when the server refused.** The
  reset sends `COM_RESET_CONNECTION` and a `SET ROLE` in one write. Refused at the first, it
  threw before reading the second answer, and the connection stayed open: the next command
  read the `SET ROLE`'s answer as its own. A refused `SET ROLE` after a reset that went through
  kept the cached prepared statements, whose ids the server had dropped. On MariaDB, where the
  login's role is unknown, half the reset was left in the write buffer. Now either refusal
  closes the connection (08006), as the pool's deferred reset already did, and a reset that
  cannot put the role back is refused before anything is written.
- **Oracle: a TLS start that fails says what to change.** Since `verify-full` became the
  default, a URL naming the plain listener on 1521 fails in the handshake; the message now
  points at the TCPS listener and at `tls=off`.
- **MySQL 9's `VECTOR` reads as Connector/J reads it**: `Types.LONGVARBINARY`, type name
  `VECTOR`, and `getObject` a `byte[]`. It was a `VARCHAR` named `UNKNOWN` whose value was the
  vector's bytes decoded as text.
- **MariaDB 11.4: text sizes and names in `ResultSetMetaData` are right.** A collation the
  driver did not know, such as MariaDB's default `utf8mb4_uca1400_ai_ci`, counted one byte a
  character: a `varchar(64)` had precision 256, and a `text` was named `MEDIUMTEXT`. An unknown
  collation now counts as utf8mb4, as with Connector/J. A MariaDB `timestamp` is no longer
  named `TIMESTAMP UNSIGNED`: only numbers are unsigned.
- **SQL Server: `{? = call p(?)}` on a procedure** failed with a syntax error; the return status
  is read now. A prepared `executeUpdate` of `update ...; select ...` returned 0 instead of the
  update's count.
- **An Oracle `REF CURSOR` output goes back to the server once it is read.** Each call left
  its cursor open, and a procedure called a few hundred times on one connection ended in
  `ORA-01000: maximum open cursors exceeded`.
- **R2DBC: a transaction's isolation level and read-only end with it.** What a
  `TransactionDefinition` set stayed on the connection: after a read-only transaction the next
  one's first write was refused on PostgreSQL, MySQL and Oracle, and on SQL Server the next
  transaction ran at the other isolation level. Commit and rollback now put back what the
  connection had; a level set with `setTransactionIsolationLevel` inside the transaction stays.
- **`ResultSet.wasNull()` on a closed result set throws `SQLException`**, as JDBC says and
  pgjdbc and mssql-jdbc do. It answered from the last value read.
- **An OUT parameter past a long's range is refused, not wrapped.** `getLong` - and through it
  `getInt`, `getShort` and `getByte` - on a callable statement returned the low 64 bits of a
  `NUMERIC`/`DECIMAL` value or digits too large for a long: 2^64 + 5 read as 5. It now throws
  `SQLDataException` (22003), as the vendors' drivers do.
- **A callable statement's by-name methods keep what the by-index ones get.** `getDate`,
  `getTime` and `getTimestamp` by name now pass their calendar on, `getObject` its type map, and
  `getNString`, `setNString`, `setNCharacterStream` and `setNClob` by name now reach the driver's
  own N variant instead of the plain one.
- **R2DBC: a row reads a primitive type.** `row.get(0, int.class)` was refused with "column 1 is a
  java.lang.Integer, not a int" - a primitive's `Class` counts as abstract, and was taken for a
  supertype like `Number`. A script's rows refused `boolean.class` for a boolean column the same
  way. Both read the value as its box now.
- **R2DBC: a failure reading a result's columns is an R2DBC exception.** It reached the subscriber
  as the driver's raw `SQLException`, and the JDBC statement stayed open until the connection
  closed. It is translated by its SQLSTATE and the statement closed, as for a failed row.
- **R2DBC: `Batch.add(null)` and a negative `Statement.fetchSize` are refused** with an
  `IllegalArgumentException`, as R2DBC says. The null failed only at `execute()`, in the driver;
  the negative size was ignored.
- **An ECDSA signature for JWS is taken only as OpenSSL writes it.** `OpenSslSigningKey.rawEcdsa`
  accepted a DER sequence followed by more bytes, or one holding more than its two integers,
  and converted the first two; both are refused now.
- **TLS-Anvil fails on every result that got worse.** A test that went from partially to fully
  failed, or from strictly to conceptually succeeded, or stopped running, passed the comparison
  with the baseline; only a passing test that failed turned the run red.

## [0.15.0] - 2026-11-28

### Upgrading: what changes behaviour

- **`provider=process` runs a program only where the JVM allows it.** A JDBC URL - which some
  applications take from their users - could start any program with `provider=process`. It now
  needs `-Dseclume.secret.process.allowed=true` (or `process` in `-Dseclume.secret.providers`);
  a provider built in code is unchanged.
- **A query that ignores its cancellation loses its connection.** After the query timeout and a
  grace (`seclume.queryTimeoutGraceSeconds`), a statement the server did not stop has its
  connection closed; a write reports `TransactionResolutionUnknownException` (08007), and the
  pool retires the connection.
- **`verify-full` is the default TLS mode.** A URL without `tls=` encrypted where the server
  offered it and checked no certificate (`prefer`; Oracle: no encryption at all) - so a server
  in the middle was taken for the database. Now PostgreSQL, MySQL and Oracle check the
  certificate and the host name unless the URL says otherwise; SQL Server did already. A
  connection to a server with a self-signed or private-CA certificate fails until the CA is
  given (`tlsRootCert=...`, `tlsPin=...` or the JVM's trust store), or the URL relaxes it on
  purpose: `tls=require` (encrypted, certificate not checked), `tls=prefer` or `tls=off`. A
  relaxed mode is named among the weakened settings. Oracle without TCPS needs `tls=off`.
- **A field encryption key of one repeated byte is refused.** 32 zero bytes already were; one
  byte 32 times - a placeholder filled in, a test value - has eight bits of choice and is
  refused now as well when the key ring is built. Make a real key: `openssl rand -base64 32`.
- **A database login has a budget: `seclume.loginBudgetFactor` (3) times the connect timeout.**
  A server - or something between - that answered a byte at a time kept a login going for as
  long as it liked. Now a login, the TLS handshake included, that has not finished within three
  connect timeouts is aborted with 08001 naming the budget. A login that is slow on purpose
  (Kerberos with a distant KDC, a cold Vault) needs a longer `connectTimeout`, or a larger
  factor.
- **No Base64 is decoded with the JDK's intrinsic.** On unpatched JVMs CVE-2026-114938 makes
  `java.util.Base64`'s decoder exploitable with crafted input, and seclume decoded with it what
  an attacker controls - a JWT before its MAC was checked, an HMAC signature, a KMS's answer, a
  stored ciphertext. A decoder of its own does it now, as strictly as the JDK's and stricter on
  stray bits; a source rule refuses the JDK's decoders in production code. SECURITY.md names the
  fixed JDK, 25.0.5.1.
- **`/actuator/seclume` takes no connection from the application at every poll.** It borrowed
  one from each pool per call to read the login, TLS and certificate; what it learned is shown
  again for ten seconds now, the pool's numbers always current.
- **A TLS 1.2 connection is closed when its key wears out.** TLS 1.3 connections change their
  sending key after 2^24 records; TLS 1.2 has no KeyUpdate, and its connections went on under
  one AES-GCM key past that limit. Such a connection is now closed at the limit, sending or
  receiving - the pool opens a new one, with new keys. (2^24 records is up to 256 GiB.)
- **`/actuator/seclume` lists the weakened settings.** What the start-up line names - a data
  source off `verify-full`, the secret guard off, a lowered SCRAM floor, an opt-out such as
  `seclume.crac.holdExpiry=release` - is the endpoint's `weakenedSettings` too, for a dashboard
  or a check that asks rather than reads the log.
- **A signed access log is vouched for only from its first entry.** One whose start was cut
  off - its checkpoints holding over what is left - counted as vouched for. `vouched()` now
  needs the log from entry 1, and `--audit-verify` with a key exits 3 for such a log, naming the
  entry it starts at; given with the files before it, the whole log is checked.
- **The access log check names a log never opened with the key it is checked against.** A
  log whose `log.opened` says it was unsigned - its signing taken out and the chain hashed
  again - or names another key, without a checkpoint to show it, passed as a chain that merely
  was not vouched for. Checked against a key, it is now refused, naming the line. A log
  unsigned at first and opened with the key later still holds.
- **A server's status or reply line reaches no log raw.** `SeclumeHttp`'s messages and
  `Response.reason()`, and the IMAP, POP3 and SMTP refusals, carried the server's line as it
  came - an ESC sequence or a bare CR in it went on to the log and the terminal showing it. It
  is escaped now, as the database drivers' server messages already were.
- **A pull request is held to the coverage floors of the base branch.** The floors and their
  gate script were read from the change itself, which could lower a floor in the commit that
  drops the tests it guarded. As with the security gate, a pull request is now checked with the
  base branch's floors and script (`trusted_coverage_floors.sh`); a change to them applies once
  merged.
- **gRPC call credentials name their server.** `SeclumeGrpc.bearer(spec, "host:port")` and
  `header(name, spec, "host:port")` send the secret to that server only; the forms without one
  are deprecated, as `SeclumeGit.credentials(user, spec)` was - they bound the secret to
  whichever server they were first used with.
- **MySQL and MariaDB: a borrower's `SET ROLE` no longer reaches the next borrower.**
  `COM_RESET_CONNECTION` keeps the active roles (measured on MySQL 8.4 and MariaDB 11.4): a
  borrower that activated a role handed its privileges to whoever borrowed the connection
  next. The reset now puts the login's roles back in the same write - `SET ROLE DEFAULT` on
  MySQL; on MariaDB, which has no such statement, the role the login activated, read with the
  query the login already sends. Where it is not known the connection is closed instead.
  Found by the new live reset tests, which also cover `sql_mode` and `SET NAMES`.
- **A PKCS#11 module named in a URL is loaded only where the JVM allows it.**
  `clientCertPkcs11` names a native library that is loaded and run in the process; a URL or
  Properties - configuration some applications let others write - could name any. Such a module
  now has to be listed in `-Dseclume.pkcs11.modules=...`, or it is refused before anything is
  loaded. A `Pkcs11ClientIdentity` built in code is unchanged.
- **CRaC: a checkpoint's hold no longer ends by itself.** After `seclume.crac.holdMillis` (60 s)
  the hold on new secrets used to end, though a resource notified after seclume's could still
  be running and the image not yet written - a secret made then was in it (shown on a CRaC JDK).
  Now the waiting secret is refused and the hold stays until the restore or the abort.
  `seclume.crac.holdExpiry=release` restores the old behaviour, with a warning.
- **Patroni: an endpoint without a scheme is asked over https.** `patroni=db1:8008` was asked
  over plain http, where anybody on the way could write the answer that picks the server. It
  is https now. `http://` still works where the URL says so, with a warning once per endpoint,
  and any other scheme is refused. New: `patroniHosts=` address ranges admit members that
  Patroni names by address, which no host name in the URL matches.
- **Admission webhook: a SPIFFE host directory only for the namespaces named.** With
  `--spiffe-host-path`, every pod annotated `seclume.space/spiffe: "true"` got a `hostPath`
  volume, in any namespace, including privileged ones where Pod Security lets it through.
  `--spiffe-namespaces` (Helm: `spiffe.namespaces`) is required with it now, and pods of other
  namespaces get a warning instead of the volume. The CSI driver's volume is unchanged.
- **Redis: a cluster over plain `redis://` needs `allow-plain-discovery=true`.** Its nodes come
  from `CLUSTER SLOTS` and `MOVED` answers that anybody on the way can write, and without TLS
  no certificate stops the application's data from going where they say (the password already
  stayed with the listed hosts). `rediss://` is unchanged.
- **JWT: a token without `exp` is refused.** `SeclumeJwt.verify` accepted a token with no
  expiry, which is valid for ever once it leaks. It is refused now; `require-exp=false` in the
  spec accepts such tokens where that is meant. New: `max-lifetime=` seconds bounds
  `exp - iat` (both then required) and refuses an `iat` in the future.
- **Kafka: the credential goes only to brokers in the domains of `bootstrap.servers`.** The
  cluster's metadata names every broker a client logs in to, and one announced elsewhere - a
  compromised broker, a changed `advertised.listeners` - got the PLAIN password or the bearer
  token. Brokers outside the bootstrap hosts' domains get no credential now; name theirs in
  `seclume.kafka.allowed-brokers=<suffix>,...`. The same rule as for MongoDB's members, now one
  rule in `space.seclume.internal.SeedDomains`.
- **JGit: credentials name their remote.** `SeclumeGit.credentials(user, spec)` named none, and
  JGit gives a login to whichever server asks - a submodule's host from a `.gitmodules` someone
  else wrote among them; the secret was bound to whichever asked first. It is refused now, with a
  message pointing to `credentials(user, spec, remoteUrl)`, which sends the secret to that host
  only.
- **Kafka: a value is bound to its record's key.** Kafka does not show a value's serializer the
  key, so whoever could write to the broker could move account-17's value under account-99, and it
  was read there. `EncryptingSerializer` binds a value to its key now, which needs the key's
  serializer wrapped in `KeyBinding.serializer(...)` (and the consumer's key deserializer in
  `KeyBinding.deserializer(...)`); without it a value is refused rather than written unbound. A
  topic written before: read it with `seclume.kafka.read-unbound=true` while it holds both, or keep
  writing and reading it unbound with `seclume.kafka.bind-to-key=false` (or the constructor's
  `bindToKey`) on both sides.
- **A provider that reads this machine is named at start-up.** `file`, `env-file`,
  `unix-socket`, `process`, `dpapi`, `credential-manager`, `libsecret`, `keychain`, `shamir` and
  `spiffe-jwt` are chosen from a URL or Properties only where the JVM is started with
  `-Dseclume.secret.providers=<names>` (comma-separated; `process` also with its old switch).
  Whoever writes a URL also picks the host the secret goes to, and could have the machine read
  any file it can as the password. A URL with `provider=file` now fails with a message naming
  the property; set it once where the application starts. Providers built in code, and the
  remote ones (Vault, the cloud stores and KMSs, RDS IAM), are unchanged.
- **md5 and `mysql_native_password` only to a server that proved who it is.** Under
  `tls=prefer` or `require` - and without TLS - a server in the middle could ask for either and
  take a fast hash of the password, for a salt it chose, to guess against. They are answered only
  under `tls=verify-full` or `tlsPin` now, as the cleartext methods are. A MySQL login whose
  server proposes `mysql_native_password` offers `caching_sha2_password` instead, so an account
  with a SHA-2 hash logs in as before; an account that only has a native hash (MariaDB's
  default), and every PostgreSQL role whose server asks for md5 (YugabyteDB 2024 and older,
  `password_encryption = md5`), is refused with SQLState 28000 and a message naming the way out:
  check the certificate, move the account to SCRAM or `caching_sha2_password`, or set
  `allowLegacyHashOverUnverifiedTls=true` (URL, DataSource, or
  `-Dseclume.postgresql.allowLegacyHashOverUnverifiedTls=true` /
  `-Dseclume.mysql.allowLegacyHashOverUnverifiedTls=true`). The Spring Boot connection details
  for MySQL and MariaDB containers set it, as they set `allowCleartextOverUnverifiedTls`.
- **Pool: a driver connection that is back in the pool refuses.** What
  `unwrap(PgConnection.class)` (or `MyConnection`, `TdsConnection`, `OraConnection`) returned
  during a borrow and was kept past `close()` ran in the next borrower's session. Between two
  borrows it now throws `08003`; keep such a reference no longer than the borrow.
- **Redis: the password goes only into an AUTH for its own user.** A placeholder after another
  user's name - or in a password-only `AUTH`, which is the `default` user's, where the URL names
  a user - is sent as it is and the login fails. With Sentinel, a connection to a Sentinel of
  the URL rewrites the Sentinel's placeholder only and any other connection the data nodes'
  only: either written into the other's AUTH sent that password to the wrong server.
- **MongoDB: an announced member outside the seeds' domains gets no connection.** Any host in a
  hello's member lists got one, and the SCRAM proof, AWS signature or OIDC token with it. Members
  may be the seeds' hosts, hosts in a seed's parent domain (`a.db.example` admits `b.db.example`),
  or hosts under `-Dseclume.mongodb.allowedHosts=<suffix>,...` (`*.b.example` is understood);
  others are warned about and left out. The same holds for the official driver through
  `SeclumeMongo`: its socket refuses to connect to such a host, before any byte is sent.
- **A column rotation goes past a value that does not open.** One tampered or damaged value,
  or one under a key no longer in the ring, stopped the whole rotation with a
  `FieldEncryptionException`. It is left as it is and counted: `Progress` has `unreadable()` and
  `unreadableIds()` (the first 100) now.
- **R2DBC: `options` may not set an option that has its own** - `provider`, `path`, `tls...`,
  `trustServerCertificate`, `vault...`, `user` and the like. It was appended to the JDBC URL as it
  came; give those as options of their own (`?trustServerCertificate=true`).
- **Elasticsearch: a nested field name is refused** (`field("address.street", ...)`). Only a
  document's top-level fields are encrypted; the nested one went to the cluster in the clear.
- **SQL Server: the session context is set read-only.** An application that sets the same
  key again within one borrow gets an error; an SQL injection can no longer rewrite the tenant.
  The reset on return still clears it.
- **`verify=false` on a secret source is for this machine only.** Vault, transit, a KMS and the
  cloud metadata services sent their token and secret to whoever answered with it, wherever the
  host was. Off loopback it takes `-Dseclume.allowUnverifiedSecretSources=true` now.
- **A field encryption key of 32 zero bytes is refused** - a file from `/dev/zero`, an empty
  vault field, `AAAA...=`. Everything under such a key is readable by anybody who tries it.
- **JWT `leeway` is 0 to 300 seconds.** It was taken as given; `leeway=99999999` let an
  expired token pass for three years.
- **Elasticsearch: an index whose name has a dot gets a column name of its own.**
  `search.<index>.<field>` named index `a`, field `b.c` and index `a.b`, field `c` alike, so one
  key opened the other's values. An index with a dot is now `search:<length>:<index>.<field>`;
  values encrypted in such an index before have to be encrypted again (read with 0.14, write
  with this). An index without a dot keeps its name and its data.
- **A Shamir share is not written where its readers cannot be restricted** - a file system
  with neither POSIX permissions nor ACLs (FAT32, exFAT, some network shares). It was written
  with the medium's defaults; `-Dseclume.shamir.allowUnprotected=true` where the medium is
  protected otherwise.
- **A control character in user, database or application name is refused when the URL is
  read** (`IllegalArgumentException`), for all four drivers, before a socket opens. Each driver
  frames these fields its own way, and a control character has ended one or started another.
- **PostgreSQL: a malformed answer is SQLState `08P01`**, a line that went dead stays `08006`.
  Both lose the connection; the class says which to look for. A DataRow before any
  RowDescription in a simple query is such an answer now; it was read against no columns.
- **R2DBC takes its session context from the Reactor context.** A `SeclumeSessionContext` was
  asked on whichever thread borrowed - an event loop when a connection was free, a thread of the
  pool's when it had to wait - so a request had its tenant at low load and lost it under load.
  Declare a `ReactiveSessionContext` bean (or call `SeclumeConnectionFactory.withSessionContext`);
  the starter warns at start-up when R2DBC is on and only a blocking context is there.
- **A key the JDBC URL gives twice is refused** (`IllegalArgumentException` naming the key).
  The last value used to win, so `...?tls=verify-full&...&tls=off` was off. Give each option
  once; `Properties` still override the URL.
- **Patroni may name only the URL's own hosts.** A `/cluster` answer can reorder the servers
  the URL lists, not add one. List every member in the URL.
- **SPIFFE: without `peer-ids`, only the workload's own trust domain is a peer.** A federated
  domain's workload used to be accepted as any server and client. Name federated peers in
  `peer-ids`.
- **An HTTP credential placeholder is written only into credential headers**
  (`Authorization`, `Proxy-Authorization`, `X-Api-Key`, `Api-Key`, `X-Auth-Token`). Elsewhere it
  goes as it is.
- **`Driver.connect` throws only `SQLException`.** A secret provider's or a URL's unchecked
  failure is SQLSTATE 08001 with it as the cause.
- **Redis: a node discovery names gets the password only if the URL or `cluster-hosts=` /
  `master-hosts=` allows it** (a host, an IP, a `.suffix`, or `*`). One forged `-MOVED` or Sentinel
  answer sent the password where it pointed. A cluster whose nodes are not all in the URL, or a
  Sentinel whose master is not, needs the option.
- **The pool's grade warns for an encrypted connection whose server was not checked**
  (`tls=prefer`, `require`); `Secured.serverAuthenticated()` says which it is.

### Added

- **`SeclumeKeys.keyManager(chain, SecretProvider[, interval])`.** A key file a program's own
  configuration names is read through a provider built in code; `provider=file` in a key spec
  stays for where the JVM allows it. The admission webhook reads its TLS key so, as do the AWS
  container and web-identity sources and MongoDB's Kubernetes OIDC token for a path the
  platform sets; a token file named in the URL still needs the JVM's allowance.
- **A credential placeholder can be taken back.** `SeclumeSslSocketFactory.forget(placeholder)`
  removes it - a request still carrying it is refused from then on - and closes its secret
  provider. For a client that is done, not for each request: placeholders are meant to be made
  once and kept, as the Javadoc of `placeholder`, `SeclumeGit.credentials` and
  `SeclumeGrpc.bearer` now says.
- **A transport says where it comes from, and can be kept to the ones meant.** The first
  connection over a transport other than `socket` logs, once, the class and the jar that
  carry it. `-Dseclume.transport.allowed=a,b` limits what a `transport=` URL option or
  `seclume.transport` may name - for URLs that come from further away than the class path;
  a name it does not list opens nothing. Unset, any provider on the class path may be named,
  as before: a URL picks among code that is already there, it cannot load any.
- **`heapcheck --in-target`: a hostile application cannot lead the check out of its file
  system.** The check, usually root, walked the application's links itself and opened the path
  afterwards; in between the application could swap a directory for an absolute link, which
  the kernel follows from the host's root - and the check read, or deleted, a host file. Every
  file is now opened by the kernel inside the application's root (`openat2`,
  `RESOLVE_IN_ROOT`) and read by its descriptor; deletion removes a link, never its target.
  The same for the dump a process in another container left behind. A FIFO in place of the
  dump is refused instead of blocking. Linux 5.6 or later.
- **Documented, and measured: revoking a Vault lease leaves open sessions running.** With
  Vault's default revocation a dropped PostgreSQL user's session carries on, and a pool holds it
  until the lease would have ended. PROVIDERS.md gives the `revocation_statements` that end them
  per database; `.github/scripts/vault_revocation_proof.sh` shows both cases.
- **A SQL Server session that impersonated is closed on return, not lent dead.** After
  `EXECUTE AS` without `REVERT`, `SETUSER` or `sp_setapprole` without a cookie, SQL Server answers
  the reset by killing the session - and the reset rides on the next request, so the next
  borrower got error 596 on its first statement. The driver now refuses the reset for such a
  session and the pool closes it. Nothing leaked before (the server refused), but a borrower
  failed. Impersonation hidden in dynamic SQL or a procedure is not seen in the text and still
  ends that way - fail closed. Found by the new live tests, which also show that an open
  transaction left on return is rolled back on all four databases.
- **CRaC with Spring Boot and Quarkus needs no code.** With `seclume-crac` on the class path the
  starter registers the process's part (cached credentials and keys wiped, new secrets held back)
  and every seclume pool in the context. The Quarkus extension registers the process's part.
  Before, nothing loaded `SeclumeCrac` in an application without a pool, so its checkpoint image
  kept what the process held. Registering a pool twice is now nothing, and
  `SeclumeCrac.isRegistered(pool)` / `isProcessRegistered()` say what is registered.
- **The security regressions run together, and none can drop out unnoticed.** A job in
  `security.yml` runs the classes listed in `.github/security-regressions.txt` (33 now, across
  13 modules) and fails when one of them did not run, or skipped all of its tests.
- **The workflows are linted with zizmor.** `security.yml` runs zizmor 1.32.0, installed by
  hash, over `.github/workflows` and fails on a medium or high finding. Its first run found 50
  checkouts that left the GitHub token in `.git/config` (all set `persist-credentials: false`
  now) and a Maven cache in the release rebuild, through which another run could have fed the
  attested build (removed).
- **Downloaded artifacts are checked against a checked-in SHA-256 lock.** `--strict-checksums`
  only compared a download with the repository's own checksum, which a compromised repository
  or cache serves along with the file. `.mvn/checksums` now holds the SHA-256 of every
  artifact and plugin of the test and release builds (2,514), and every workflow checks
  downloads against it with Maven Resolver's trusted checksums. A pinned version served with
  other bytes fails the build. New artifacts are not refused yet; they are recorded with
  `.github/scripts/record-checksums.sh`, and `.mvn/` is a code-owned gate path.
- **Every release is rebuilt from its tag and compared with Maven Central.** `reproducible.yml`
  runs when a GitHub release is published (or by hand for an earlier tag). It builds the tag as
  the release is built and compares every jar, sources and javadoc included, byte for byte with
  Maven Central. Only jars that match get a SLSA build provenance attestation. Rebuilding 0.14.0
  showed that no jar matched: the release was built on Windows, where `core.autocrlf` put the
  LICENSE, the license texts and the bundled `pom.xml` into the jars with CRLF. With
  `.gitattributes` now checking out text with LF everywhere, a Windows build and a Linux build
  of 0.14.0 are byte for byte the same. 0.15.0 is the first release the check can pass for.
- **Pull requests that change the security gate are named.** A new workflow, `gates.yml`, lists
  the changed files the gate is made of (workflows, build files, Maven wrapper, `SECURITY.md`,
  the source-rule tests) in the run summary and labels the pull request `touches-gates`. It reads
  the file list from the API, checks nothing out, and labels only pull requests from this
  repository.
- **Field encryption can hide the length of a value.** A ciphertext showed its plaintext's
  length to the byte. `FieldKeys.column(name, mode, context, padding)` with
  `Padding.toMultipleOf(n)` or `Padding.toPowerOfTwo(min)` writes the value's length, the
  value and zeros up to the padded size, all of it encrypted. A flag bit in the authenticated
  header marks the value padded. Every column reads padded and unpadded values. A padding
  column reports unpadded ones as needing re-encryption, and padding is never taken off.
  `plaintextLength` is an upper bound for a padded value. The JPA bytes converter returns the
  exact length.
- **Crypto policy: `tls.require-authentication`.** A TLS connection encrypted to whoever
  answered - `tls=require`, `trustServerCertificate=true` - is kept in the crypto inventory with
  `authenticated=false`. With the rule set, it fails the policy: the start fails in `fail` mode
  and the `cryptoPolicy` health contributor is `DOWN`.
- **`Context.REQUIRED` for an encrypted column.** `FieldKeys.column(name, mode,
  Context.REQUIRED)` refuses a value written or read without a context, which would open in
  any row. The keys and format are unchanged. Kafka and Redis use it. Elasticsearch gained
  `encrypt(id, source)` / `decrypt(id, source)`, which bind randomized fields to their document.
- **CRaC: any client can be registered.** `SeclumeCrac.register` took a `SeclumePool` only;
  `register(SeclumeCrac.Suspendable)` suspends and resumes any client - MongoDB, HTTP, Redis on
  seclume's TLS - and `closeBeforeCheckpoint(client)` closes one that cannot be suspended.

### Fixed

- **An X.509-SVID the agent pushes as it closes is not left in memory.** The stream gave its
  buffer back - a window update to the agent - before it handed the decoded SVID on; when that
  write failed, the SVID was nobody's and its key stayed in OpenSSL's memory, through every
  checkpoint. It is handed on first now.
- **A shredded subject stays shredded.** A read that came while `SubjectKeys.shred` was deleting
  the key - after the cached ring was dropped, before the store's delete - loaded the key that was
  still stored and cached its ring, and every read after the shred opened the subject's values
  again. The cache is forgotten once more after the delete; a ring read in between is refused or
  dropped.
- **A password a server repeats in its refusal no longer reaches the heap.** Where the
  password itself goes to the server - PostgreSQL's `password` (and `ldap`, `pam`, `radius`),
  MySQL's `mysql_clear_password` and the SHA-2 plugins over TLS, an LDAP simple bind - a server
  that answers "password authentication failed for '...'" with it, or one in the middle that was
  given it, put the password into the exception's message: a `String` on the heap, and in every
  log of the exception. The answer after the password is now masked in native memory before it
  becomes text (PostgreSQL: every error and notice of the login; MySQL: every refusal of the
  login, the secret read again for it; LDAP: the bytes after the bind, read through native
  memory before JNDI sees them; Kafka: the broker's answer after a SaslAuthenticate request that
  carried a secret, decrypted into native memory and masked before Kafka's buffer gets it). Mail
  and Redis did this already.
- **A blocking cancellation no longer holds up every other query timeout.** The deadlines of
  all connections of a process shared one scheduler thread, and the cancellation ran on it.
  MySQL's cancellation is a login and a `KILL QUERY`; against a busy server that login took
  up to the connect timeout - and meanwhile no other statement's timeout fired and no kill
  after the grace either. A query that trickled its answer was bounded by about 11 seconds
  instead of the timeout and the grace. Cancellation and kill run on threads of their own
  now; the same query ends after 2 seconds.
- **A host is a name or an address, checked once for every driver and every list.** The URL's
  first host, its failover hosts and what a cluster's topology adds: a space, a slash, an `@`,
  a `?` or a control character in a host was taken as it stood into DNS, the TLS server name
  and log lines. Such a URL is refused now, naming the character. An internationalized name
  (`dbé.example`) is written in its ASCII form (`xn--db-cja.example`), as DNS and TLS take it
  anyway.
- **Discovery adds no host, also where nothing was given to hold it to.** `PatroniTopology.of(option)`
  without the URL's hosts took every member Patroni's answer named; it takes none now (the
  driver always passed the URL's hosts, so connections are unchanged). An Aurora instance
  identifier with dots in the cluster's answer is no instance name and is ignored - it put
  labels of the answer's choosing in front of the cluster's domain.
- **R2DBC: a transaction left open at `close()` is rolled back before the close.** It was left
  to what closing means underneath - a pool's return, a driver's disconnect; now its writes
  and locks end with the connection, explicitly, before anyone else gets the session.
- **Oracle: a value is never read past what arrived.** The last cell of a row, and a LOB
  locator a call returned, could announce more bytes than the message held; they were framed
  anyway, and `getString` or the next LOB call read on into what an earlier message had left
  in the receive buffer. Both are refused now, like any answer cut short. Found by the new
  getter fuzzing, which also found two exceptions `getString` does not promise: a time zone
  offset beyond 18 hours (now `22009`) and a UTF-8 sequence beyond U+10FFFF. The UTF-8
  decoder follows RFC 3629 now - overlong forms, surrogates and five-byte forms become the
  replacement character instead of a second spelling of `/` or a quote.
- **MySQL: getters over a hostile answer, swept and fuzzed like the other drivers'.** The
  decoder fuzzing's seeds ended their rows in a way a modern session reads as one more row,
  so they never reached a value; they do now.
- **PostgreSQL: a ReadyForQuery in place of the login is refused.** A server - or whoever stands
  between - that answered the startup message with ReadyForQuery alone was taken as logged in,
  so neither `requireAuth` nor SCRAM's server signature was ever checked; under `tls=prefer` a
  server in the middle was taken for the database. It is refused with 28000 at the login now,
  and so is an AuthenticationOk that comes before SCRAM or Kerberos has finished.
- **Oracle: a service or host name cannot add entries to the connect descriptor.** A
  parenthesis or an equals sign in either went into the `(DESCRIPTION=...)` as it was - another
  `SERVICE_NAME`, another address. Only letters, digits and `_ . $ # -` pass now.
- **MySQL: a literal beyond ASCII goes as hex.** In GBK, Big5 or SJIS - by
  `skip-character-set-client-handshake`, `init_connect` or `SET NAMES` - a lead byte swallowed
  the escaping backslash, and a catalog pattern became SQL. Such values go as
  `_utf8mb4 X'...'` now. A zero byte in the user or database is refused before the login answer.
- **R2DBC: host, port and database are checked before they go into the URL.** A database named
  `tenant_a?user=app&sts-endpoint=...` was a query of its own: the login name, an STS endpoint
  and any option the application did not set came from whoever chose the database.

- **Deadlines compared by difference, spans clamped.** Two places compared `System.nanoTime()`
  with `<` or `>` (the pool's search for a free connection, MongoDB's SRV rescan). Such a
  comparison is wrong wherever the clock, whose origin is arbitrary, stands near the end of its
  range. Configured millisecond waits (CRaC quiesce, the Unix-socket provider) were multiplied
  without a bound, so a huge value wrapped into the past. `space.seclume.internal.Deadlines`
  does it once and right. A source rule refuses both direct comparisons and the wall clock in
  production code, except where `SSLSession.getCreationTime` requires it.
- **TLS traffic keys live in `SecretScope`, and SQL Server connections wipe theirs.** The own
  stack's traffic secrets, IVs and nonces were in a plain native arena. They are in a
  `SecretScope` now: locked, out of core dumps, counted and wiped. A KeyUpdate's next secret is
  wiped once the new key holds it (a scratch arena was freed with it inside). Counting them
  showed that closing a SQL Server connection closed the socket but never the TLS layer under
  it, so its keys stayed in memory that was never freed. The layer is closed now.
- **Log masking after a restore reads the secrets off the logging thread.** The first line
  after a CRaC restore read every secret inside the masker's lock, so a slow vault held every
  thread that logged. They are read on a thread of their own now. A line waits up to 2 s for
  that, and one that cannot be checked by then is withheld rather than written unmasked. While
  a secret cannot be read, the reading is tried again every 5 s instead of every refresh
  interval (5 minutes). A refresh that throws no longer ends the schedule.
- **The pool health check does not borrow from a busy pool.** With threads waiting or every
  connection handed out, the probe waited the pool's whole timeout, took a connection a request
  needed, and reported `DOWN`, taking a busy instance out of service. Such a pool, and a borrow
  that ran into the pool's timeout, is now `UNKNOWN`, reported from the pool's numbers. A
  server refusing connections is still `DOWN`. An answer is kept for two seconds.
- **R2DBC: a cancelled borrow over SQL Server or Oracle closes its connection.** A connection
  lent at once is described on the lane for these drivers. A subscriber that cancelled before
  the lane ran that left the connection borrowed and never closed (#63), and so did one that
  cancelled while it was being described. Every connection lent is now either handed on or
  closed.
- **AES-GCM: a close during an encryption is safe.** The OpenSSL and CNG keys read their native
  context several times per call. A `close()` from another thread freed it in between, a use
  after free in the memory of the key schedule. Encrypt, decrypt and close are serialized per
  key now, and CNG refuses a closed key by name instead of with an invalid-handle status.
- **Kafka and AWS placeholders are random each.** They were a process nonce and a count (AWS:
  and an identity hash), so a placeholder seen in a log named every one after it. Anybody who
  could put text where the rewriter looks could have prepared the next login's. Each is 16
  random bytes now, as HTTP's already were.
- **HTTP/2: the secret goes only into a credential header, as over HTTP/1.1.** Over HTTP/2,
  every header with a placeholder got the secret, including `X-Opaque-Id`, which Elasticsearch
  writes into its logs and answers. Only `Authorization`, `Proxy-Authorization`, `X-Api-Key`,
  `Api-Key` and `X-Auth-Token` get it now, plus the headers named in
  `-Dseclume.http.credential-headers` (e.g. `x-vault-token`), on both protocols.
- **TLS: no `connect` takes a null trust as "do not check the server".** The overloads with
  ALPN and with the versions to offer accepted a null trust and then encrypted without
  authenticating, unlike the others, which refuse it so that an unauthenticated connection is
  named where it is made. They refuse it too now. `connectWithoutAuthenticating` has the
  matching variants, and the internal callers use them for `verify=false`.
- **PostgreSQL: a statement with a NUL character is refused before it is sent.** The protocol
  carries a statement as a NUL-terminated string, so a NUL inside it ended the statement there
  and the rest was read as the message's next field. It is refused now with SQLState 22023
  before a byte of the message is written, and the connection goes on. The wire buffer refuses
  a NUL in any NUL-terminated field as well, for MongoDB's BSON keys among others.
- **Vault: `seclume.vault.kvMaxAgeSeconds` is read when it is needed.** It was read once, when
  the provider class was loaded, so a setting made after that was ignored. It is now read on
  each use, and is at least one second.
- **Pool: housekeeping survives a driver whose `close()` throws an Error.** Closing a
  connection for good caught only `SQLException`, and housekeeping caught `RuntimeException`
  and `StackOverflowError`. An `AssertionError` or `LinkageError` from a driver's `close()`
  ended the housekeeping thread, and the pool never swept or refilled again. Both catch it
  now.
- **TLS host names: `1.2.3.` is a name, not an IPv4 address.** A host of digits and three dots
  was taken for an address even with an empty label.
- **heapcheck: `--keep-dump` does not replace an existing file.** The JVM writes its dump
  itself and refuses a path that is taken, so the file there was deleted first, whatever it
  was. An existing path is refused now with exit 2, as `--redact` already did.
- **heapcheck: a `--dump-dir` the process does not share is named as such.** The dump stayed in
  the process's file system, and the check said "could not check process ... - <the missing
  file>". It now says where the process wrote it, that `--dump-dir` must be shared (or
  `--in-target` used), and that the dump was deleted in the process's file system.
- **A database login past its budget says so, in all four drivers.** The budget closed the
  connection, and the error was the read or write the close broke ("the connection failed
  during startup: ..."). It is now a `SQLTransientConnectionException` (08001): "the login to
  host:port did not finish within its budget of N s (seclume.loginBudgetFactor F x the connect
  timeout of T ms)".
- **LDAP: a Kerberos bind past its budget says so.** The budget closed the socket under the
  bind, and the error was the write that the close broke. It is now a `SocketTimeoutException`
  saying the server did not finish within the budget's seconds, as StartTLS already said.
- **NATS: Options not built by `SeclumeNats.build` are refused.** `SeclumeNats.configure()`
  names seclume's data port, and only `build()` registers the trust and the credentials. Options
  finished with the builder's own `build()` connected with neither the pin nor the root CA and
  the login line unfilled; that data port now refuses with a message naming `build`.
- **SPIFFE: a warning when no `peer-ids` are set.** Every workload of the own trust domain is
  then a peer, as SPIFFE means it; the trust is not narrowed, but the start now says so once.
- **Azure SharedKey: names sorted as the service sorts them.** `x-ms-*` headers and query
  parameters were sorted by code point; the service and the Azure SDK use a collation in which
  a hyphen counts for little and an underscore sorts before a digit. Metadata such as
  `x-ms-meta-a-b` next to `x-ms-meta-a1` got a signature the service rejected. A header value
  with a line break or another control character is now refused instead of signed. Values are
  otherwise signed as they stand, as the SDK signs them.
- **`--migrate` writes only what reads back as meant.** Every URL it writes is parsed again as
  the driver parses it; one whose options or database came back otherwise is refused with exit
  code 2. Pool values that are not a number or a duration are reported, not copied into a
  properties line, and a TNS alias is checked like a host. `sslpassword` was listed as "handled
  by seclume"; it is the client key's password in the configuration, and is now reported as
  unsafe, with `clientKey-provider` as the way to give the key.
- **R2DBC: the driver's threads inherit no thread locals.** A lane's thread, started for one
  subscriber's task, serves the ones after it - and took the first one's
  `InheritableThreadLocal`s, a tenant or a principal, along to theirs. They start with none now.
- **Log masking: two overlapping secrets are both masked whole.** Where two secrets overlapped
  in a line, neither inside the other, the one found second was dropped, and what of it reached
  beyond the first went out in the clear. The mask covers their union now.
- **Terminal output escapes what a server or a dump chose.** `seclume-verify`'s text report,
  `--print-pin`'s certificate names and heapcheck's holders (class and field names from the
  dump) went to the terminal as they were: an ESC there drove it, a CR overwrote the line before.
  Control characters are written as `\xNN` now; the JSON reports were escaped already.
- **A login that finished is not closed by its budget.** The budget's task was only cancelled
  when a login finished; one already running closed the connection the driver had just been
  handed. Whoever takes the budget off first decides now.
- **Spring Boot: the secret guard sees more.** A placeholder's plain default -
  `${DB_PASSWORD:SuperSecret}`, the secret used whenever the variable is unset - was taken for a
  reference and not reported; and names ending in `secret-key`, `access-key`, `api-key`, `pwd` or
  `credentials` were not looked at. seclume's own `seclume.datasources.*.secret.*` settings,
  which say where a secret lives, are still left alone.
- **Heap dumps: links are not followed.** The sidecar took a link named like a dump for one and
  read, redacted and deleted the file it pointed to. `seclume-heapcheck --in-target` read a
  container's paths through `/proc/<pid>/root`, where the container's absolute links lead into
  the host's file system; it resolves every link inside the container's root now and refuses a
  dump that is not a regular file.
- **MySQL under `NO_BACKSLASH_ESCAPES`.** The catalog queries doubled every backslash, and LIKE
  there has no escape character unless one is named: a column called `a` was not found by
  `getColumns`. The JDBC escape translation took a literal ending in a backslash for one that
  went on, and left the escape clause after it untranslated. Both follow the session's
  `sql_mode` now.
- **LDAP Kerberos: a refused bind is not passed on as a success.** The bind response handed to
  JNDI carried the server's result code in one byte: 256 arrived as 0, a successful bind. It is
  encoded as BER encodes an integer now.
- **Log masking: XML and HTML references read in one pass.** Each `&` looked up to 32
  characters on for its `;`, so a line of many `&` cost 32 reads a character; the next `;` is
  found once now. A line of 200,000 `&` is masked in about 3.6 ms instead of 8. Long lines stay
  fully masked: there is no length past which a line goes out unread.
- **CRaC: a pool's refused checkpoint says where the open secrets came from.** The
  process's refusal named the places with `-Dseclume.debug.scopes=true`, or said how to find
  them; the pool's gave the count alone.
- **An unknown credential placeholder is a JFR event.** A request with a placeholder this
  process never handed out was refused and logged at 1, 2, 4, 8 ...; every one is now also a
  `space.seclume.PlaceholderRefused` event with kind, target and the count so far - never the
  placeholder.
- **Heap check: names from the dump stay text in the Markdown report.** Only `|` and line
  breaks were escaped, so a class or field name - chosen by whoever wrote the dump - could put
  a link, an image, emphasis or HTML into the report. Every Markdown character is escaped now,
  and inside code spans a backtick can no longer end the span.
- **`ClientIdentities.closeAll()` waits for running handshakes.** It was safe only "where no
  handshake is running", and nothing held it to that: a handshake signing with a client
  certificate at that moment failed half way. It waits for them now, ten seconds at most, and
  then warns and closes anyway.
- **MySQL: a cancellation kills nothing on another server.** `KILL QUERY` goes over a second
  connection, and behind a load balancer that can reach another backend, where the same
  connection id is somebody else's session. The session now knows which server it is on
  (`@@hostname`, `@@port`, `@@server_id`, asked right after the login and read with the first
  statement, so no extra round trip), and a cancellation whose second connection lands elsewhere
  is refused with SQLState 0A000 instead.
- **HTTP: a refused credential placeholder is refused at once.** The connection with the
  half-written request stayed open, and OkHttp, reading for an early answer, waited out its read
  timeout (ten seconds by default) before the refusal reached the application. It is closed now.
- **SQL Server: `getLong` beyond a long is out of range, not a wrong number.** A `float` of 1e30
  was cast to `Long.MAX_VALUE`, and a `DECIMAL(30)` beyond a long was "not a number" (22018).
  Both are 22003 now, as in the other drivers; a fraction is still no long.
- **A number too large for `getLong` is SQLState 22003**, not 22018. A BIGINT UNSIGNED above
  `Long.MAX_VALUE` (MySQL, text and binary protocol) or a PostgreSQL numeric of twenty digits was
  refused as text that is no number; it is a number out of range, and `getBigDecimal` reads it.
- **SQL Server: `getBoolean`** on a value its converter does not take refuses with an
  `SQLDataException` (22018) instead of letting a `NumberFormatException` out.
- **Pool: `rotateSecret(closeIdleNow, grace)`** closes connections still lent out under the old
  login once the grace is over. A connection held for good - a batch, a leak - kept the old login
  until `maxLifetime`, which is what a rotation after a leaked password is meant to end.
- **Logging: masking that masks nothing is said.** With `seclume.logging.redact=true` and no
  seclume converter or `RedactingEncoder` in Logback's configuration, the starter warns at
  start (`seclume.logging.redact.strict=true` refuses to start); Log4j 2's status log warns
  about a `%redact{...}` without a stack trace word.
- **A secret provider that fails at the login is an `SQLException`.** Its failure - a file not
  there, Vault not reachable - left `DriverManager.getConnection` as
  `SecretUnavailableException`, past every pool and retry that catches `SQLException`.
- **JGit credentials can be bound to their remote.** `SeclumeGit.credentials(user, spec)`
  bound its placeholder to the first server that asked - a submodule's host from someone
  else's `.gitmodules`, if it asked first. `credentials(user, spec, remoteUrl)` binds it to the
  remote's host and port.
- **A TLS handshake has a deadline of its own**: `seclume.loginBudgetFactor` (3) times the
  network timeout. A server that sent a byte before each read timeout ran out held it for as
  long as it liked.
- **MySQL, SQL Server and Oracle close a statement's connection when the server ignores its
  cancellation** after the query timeout and a grace, as PostgreSQL did.
- **`AccessLogVerifier.Result.vouched()`**: whether a key vouches for every entry. `holds()`
  was true for a chain written from scratch with its checkpoints left out.
- **A JSON answer broken before a field is an error, not that field's absence** - an expiry,
  a lease or a renewal flag of Vault, Azure Key Vault, the metadata endpoints, SPIFFE, OAuth or
  Google Cloud was skipped for an answer that could not be read that far.
- **Oracle: a short ROWID or DATE is SQLSTATE 22000**, and **SQL Server: a value cut short is
  08S01** - both used to leave the getter as an unchecked exception.
- **Heap dump discovery looks for a discovered credential in every encoding**, and finds a
  bare `Basic` or `Bearer` value held without its header name (`http-credential-value`).
- **The default result limit reads the URL's options**: `maxResultRows=` in another option's
  value (`applicationName=report-maxResultRows=5`) meant no limit.
- **R2DBC: a result cancelled after its first row leaves no statement open** - the pool found
  it open on every return and counted a leak.
- **LDAP: the same server registered twice with the same `tlsPin` is the same trust**; it was
  refused as another certificate.
- **The TLS record layer refuses an inner plaintext beyond 2^14 + 1 bytes** on every path.
- **The LDAP service account's placeholder is no login for a user.** Read from a heap dump and
  typed into a login form whose user name maps to the service account's DN, it logged the user in
  as the service account. `SeclumeLdap.serviceBindsOnly()` writes it in only for binds opened
  through `SeclumeLdap.asService`; the starter's context source opens its own contexts so.
- **A value bound with `setSensitive` is masked in the server's error.** PostgreSQL's
  `DETAIL: Key (...)=(...) already exists`, MySQL's `Duplicate entry '...'` and SQL Server's
  `The duplicate key value is (...)` quoted it, and it became a String in every log that printed
  the exception.
- **A Windows CNG signing key is not freed while another thread signs with it** - an access
  violation in `ncrypt.dll`, as the OpenSSL key had been.
- **The log masker keeps asking for an early refresh while a secret was never read**; one failed
  read made the next one look complete.
- **A pooled statement's `getConnection()` is the pool's handle**, not the driver's connection
  behind it: closed there it closed under the pool, and kept it outlived the borrow.
- **PostgreSQL refuses a column format it never asked for**; a binary claim for a text column was
  decoded by the binary reader.
- **DPAPI never shows a prompt** (`CRYPTPROTECT_UI_FORBIDDEN`), and **the macOS keychain's copy of a
  secret is zeroed before it is freed**.
- **R2DBC: a borrow cancelled while it waits gives its connection back**; maximumPoolSize such
  cancels emptied the pool. **`setStatementTimeout` and `setLockWaitTimeout` take effect** (the query
  timeout on every statement; `lock_timeout`, `innodb_lock_wait_timeout`, `LOCK_TIMEOUT`); they
  answered success and set nothing. Oracle has no session lock timeout and says so.
- **CRaC and SnapStart without a seclume pool**: wiping, the wait for open secrets and keys, the
  hold and OpenSSL's reseed after the restore ran only inside a pool's resource. An application
  using seclume for TLS alone got none of it, and every clone of its image drew the same random TLS
  key shares. They are a process resource of their own, registered when `seclume-crac` loads
  (`SeclumeCrac.registerProcess()` says so in code).
  A checkpoint is also refused while a TLS connection of seclume's own stack is open - a MongoDB
  pool, HTTP keep-alive, a Redis or Kafka client - and the message names who opened it.
- **SQL Server: the driver's own `sp_describe_undeclared_parameters` question no longer reaches a
  `StatementListener`**, nor its failure as a failed statement the application never ran.

- **The security gate asks for every method of a security test, not for one passing case.** One
  passing case named anything used to count as PASS, so a gated test reduced to a placeholder
  still let the build through. `.github/security-gate.json` now lists each entry's `methods`
  (`gate_methods.py`), and on a pull request the gate runs with the base branch's manifest and
  script (`trusted_gate.sh`).
- **CI fails on a checksum that does not match, and on a new input fetched by name alone.**
  Every workflow that runs Maven sets `MAVEN_ARGS=--strict-checksums`; a mismatching dependency
  or plugin used to be a warning. `pinned_inputs.py --check` (core job) fails on a container
  image without a digest, a Maven distribution without `distributionSha256Sum`, or an archive
  checked only against a checksum from the same server - unless `.github/unpinned-inputs.json`
  lists it, and that list may only shrink. `pinned_inputs.py --pin` pins the listed images.
- **heapcheck: no "nothing found" for a check that looked for nothing.** A recording that names
  no secret, checked without `--secret-file`, `--secret-dir` or `--discover`, exited 0; it is
  now a misuse (exit 2).
- **heapcheck leaves no management agent behind.** The dump is taken through `jcmd` first; the
  process's JMX agent is used only when it runs already, and started only without a `jcmd`, with
  a warning: once started, it stays open in the process until it ends.
- **heapcheck leaves no dump in another container.** A process in another mount namespace,
  checked without `--in-target`, wrote its dump into its own `/tmp`, where it stayed when the
  check failed to find it. That is refused before the dump now; with `--dump-dir`, a dump the
  process wrote out of this check's sight is deleted through `/proc/<pid>/root`.
- **Mail and LDAP logins have a time limit as a whole.** The read timeout was per read: a server
  that sent a byte just before each read ran out - or anyone on the path before STARTTLS - held
  an SMTP, IMAP or POP3 login, and JNDI's connect through StartTLS and the handshake, for good.
  Each now has `seclume.loginBudgetFactor` (3) times the read timeout; `timeout=0` still waits.
- **Secret fetches time out.** The timeout a secret provider gives - Vault, AWS, Azure, GCP,
  their KMS, the metadata services - was the connect's only: a server that took the
  connection and said nothing held the TLS handshake and the answer, and every login waiting for
  the secret, for good. It is the read timeout as well now, and the whole exchange has
  `seclume.loginBudgetFactor` (3) times it.
- **`SeclumeRedisSocketFactory`'s timeout covers the TLS handshake.** It was set after it, so a
  silent `rediss://` server held Jedis's `createSocket` for good.
- **`SeclumeSslSocketFactory.createSocket(host, port)` bounds its handshake.** It makes the TCP
  connection itself, and `connectTimeout` bounded only that: a server that took the connection
  and said nothing held the TLS handshake for good. `connectTimeout` bounds each read of the
  handshake now; the socket is handed out without a read timeout, as before.
- **`SeclumeS3Presigner` takes bucket names only.** A bucket is the first label of the host of
  a virtual-host style URL, and was put there as it was: `evil.example#` made a presigned URL
  that points at `evil.example`. A name S3 would not take is refused, as the SDK's presigner
  refuses it.
- **A literal no longer comes out in a statement's fingerprint.** A backslash before a quote
  was taken for an escape in every dialect. A literal ending in one - `'C:\data\'`, a SQL
  Server backup path - then ran on to the quote that opened the next literal, and that one's
  contents - a password - went into JFR events, trace spans (`db.query.text`), metric tags and
  the drivers' messages as words. A quoted identifier ending in a backslash, `"col\"`, copied the
  rest of the statement, literals and all, verbatim. Identifiers take a backslash for what it
  is; `E'...'` for an escape; and where the dialect and its settings decide - MySQL's
  `NO_BACKSLASH_ESCAPES`, PostgreSQL's `standard_conforming_strings` - the rest of the statement
  is masked.
- **`JdbcUrl.redact` hides a password whole, whatever its characters.** Before the query, a value
  ended at any of `; , ( )`: a SQL Server password with a `(`, `,` or `"` in it was cut there and
  the rest shown, and a MySQL key-value password at its `;`. And a `//` inside an Oracle
  password in quotes was taken for an authority, so the whole password was shown. Values end
  now as the syntax around them says - `;` at the top level, `,` and `)` inside parentheses -
  and both readings of a `//` in quotes are hidden. Redacted URLs are what refusals,
  `seclume-verify --migrate` and the logs print.
- **The log masker finds a secret however an encoder wrote it.** It looked for a secret
  percent-encoded only as RFC 3986 strictly or as `URLEncoder` encode it, and JSON-escaped only
  as `\"` and `\\`. But most URL builders encode only what their part of a URL does not allow -
  `java.net.URI`, Spring, OkHttp: `p@ss%20word` - and Gson escapes `= ' < > &` as backslash-u
  sequences by default: with a special character in it, about half of the passwords written so
  went to the log unmasked. A line with `%`, `+` or a backslash is now also read decoded, in
  native memory, and a secret found there is masked where it stands.
- **PostgreSQL: a `?` in an escape string is text.** `E'it\'s ?'` was read as a plain literal
  that ended at the escaped quote, so the `?` in it became `$1` and a real `?` after it stayed as
  it was - an unterminated literal, or a statement the server refused. Values are bound on the
  server, so no value ever went into the text.
- **A heap dump's redaction, and heapcheck, find a secret in the forms an application leaves it
  in.** A named secret was looked for as itself, UTF-16, Latin-1 and its own Base64. In an
  `Authorization: Basic` header its Base64 starts at whatever offset the user name leaves - for
  `svc:` or `abcd:` nothing like the password's own - and URL-safe Base64, percent-encoded and
  JSON-escaped copies were not looked for either: the redacted copy kept them, its own check
  passed, and `heapcheck` said NOT FOUND for a process holding a password in a header only. The
  same for the application's own secrets behind `/actuator/heapdump`. One list of encodings
  (`SecretEncodings`) now serves the search, the check after a redaction, the native patterns of
  the application's secrets and the TCK's heap scanner.
- **The log masker finds a secret in XML and HTML output.** `java.util.logging`'s
  `XMLFormatter`, one of the two delegates `RedactingFormatter` names, writes `&`, `<` and `>`
  as `&amp;`, `&lt;` and `&gt;`; Log4j 2's `%enc{...}{XML}` and `{HTML}` and XML layouts
  escape quotes too. A secret with one of these characters went to the log unmasked. A line
  with `&` is now also read with its character references resolved - the five named ones and
  numeric ones in decimal or hex.
- **Logback output is masked under every word Spring Boot and Logback write a message or a
  stack trace with.** The documented rules replaced only `%msg` and `%xEx`. Spring Boot's
  patterns write `%m` and `%wEx`, so with `logback-spring.xml` as documented neither message
  nor stack trace was masked; `%ex`, `%throwable`, `%rEx` and `%message` were not either, nor
  the stack trace Logback adds to a pattern that has none, nor a JSON encoder's output.
  `<include resource="space/seclume/logging/logback/redact-rules.xml"/>`, after Spring
  Boot's `defaults.xml` or `base.xml`, registers masking converters for all of them, and
  `RedactingEncoder` masks a whole line - a pattern's, MDC and the added stack trace
  included, or another encoder's.

### Documentation

- **A Kafka value is not bound to its record's key, nor a Redis value to its key** unless it is
  written with `EncryptedCodec.encodeValueFor`. Within a topic or a name, whoever can write to
  the broker or to Redis can copy one key's value under another.
- **A JPA-converted value is not bound to its row.** `EncryptedStringConverter` and
  `EncryptedBytesConverter` cannot use a context - a converter is not told its entity - so a
  value copied by someone who can write to the table into another row of the same column is
  read there as that row's. ENCRYPTION.md and the converters say so now, with `Sealed` sealed
  with the row's id for values whose place matters.

## [0.14.0] - 2026-11-18

### Upgrading: what changes behaviour

Each of these is described in full in its entry below.

- **The password goes only to a server whose certificate was checked.** PostgreSQL's
  `password` (and `ldap`, `pam`, `radius`) and MySQL's cleartext paths are refused with
  SQLSTATE 28000 under `tls=prefer` and `tls=require`. Use `tls=verify-full` (with
  `tlsRootCert` for your own CA) or `tlsPin`; for MySQL, `allowCleartextOverUnverifiedTls=true`
  keeps the old behaviour. A MySQL 8 user on `tls=prefer` otherwise fails the first login after
  a server restart.
- **SCRAM refuses fewer than 4096 iterations** (PostgreSQL, Kafka, MongoDB);
  `-Dseclume.scram.minIterations` moves the floor.
- **`PoolConfiguration` refuses every inline secret**, and **Quarkus refuses a datasource
  password at start-up** as well as in the build (`QUARKUS_DATASOURCE_PASSWORD`, mounted config).
- **`getInt`, `getShort` and `getByte` refuse a value that does not fit** (SQLSTATE 22003)
  instead of cutting it.
- **A JWT must be canonical base64url**, and a token with a `crit` header is refused.
- **An OAuth client-credentials token is renewed within a day** at the latest.

### Changes

- **R2DBC: one statement ahead of r2dbc-postgresql.** A connection's work (its "lane") ran on
  a virtual thread, which parks on the socket. The JDK's poller then waits for the answer
  instead and wakes it onto a carrier: two more hand-overs per round trip than a platform
  thread blocked in the kernel. Under JFR, `ForkJoinPool.deactivate` was 55 % of the samples
  of one statement. Lanes now run on a bounded set of shared platform threads
  (`seclume.r2dbc.platformThreads`, 128 by default; 0 keeps every lane virtual). A lane that
  finds none free runs on a virtual thread at once, and the borrow, which may wait for a full
  pool, stays virtual. Measured in one CI run on PostgreSQL, the same build with the setting
  at 128 and at 0, against r2dbc-postgresql in the same run: `selectOne` 69 µs (90 µs at 0)
  against 73 µs, `selectRow` 71 µs (91 µs) against 79 µs, `selectManyRows` 403 µs (415 µs)
  against 679 µs. Through the pool, `R2dbcPoolBenchmark` 323 µs (349 µs) against 408 µs for
  r2dbc-pool with the same reset; `R2dbcContentionBenchmark` with 512 requests 21.6 ms
  (22.6 ms) against 19.3 ms. `LaneTest` covers the thread choice and the order.
- **R2DBC over the seclume pool: half the time per borrow, ahead of r2dbc-pool at the same
  reset.** Measured in CI on PostgreSQL, against r2dbc-pool with the same `DISCARD ALL` on
  release: `R2dbcPoolBenchmark` 343 µs against 398 µs (737 µs before);
  `R2dbcContentionBenchmark` with 512 requests 22.2 ms against 20.0 ms (53.7 ms before).
  r2dbc-pool without any reset stays faster (202 µs and 10.1 ms) - it hands the next borrower
  the session as the last one left it. What changed:
  - A return or a freed permit wakes one waiter that nobody has woken yet, and a waiter that
    leaves with a wakeup it did not use passes it on; the safety-net park backs off from 2 ms
    to 64 ms. Before, a burst of eight returns served one of 64 waiters until the net woke the
    rest (`WaiterWakeupTest`).
  - `ImmediateBorrow`, implemented by `SeclumePool`: a borrow that does not wait, lends a
    connection only once its reset is answered and confirmed, and never one due for
    validation or past its lifetime (`ImmediateBorrowTest`). The R2DBC adapter uses it to lend
    a ready connection without a hop to another thread.
  - A result read to its end closed its statement after the completion had gone downstream,
    so the pool found it open on every return, closed it as forgotten and counted a leak. It
    is closed before the completion now (`LocalR2dbcPostgresTest`).
  - The fingerprint of an open statement is kept per statement and text instead of computed
    on every return, and R2DBC parses a text's placeholders once per dialect.
- **Pipeline: a broken connection on MySQL, lost rows on Oracle - and Oracle no longer sends
  calls ahead.** Found by a unit-of-work benchmark (an order, its items as a batch, a counter).
  MySQL: a statement prepared inside a `Pipeline` block - a text the connection had not run
  yet, singly or as `executeBatch` - sent its prepare without reading the buffered answers
  first, took the first of them as its own and broke the connection ("the message ends after
  11 bytes, but 2 more were needed"). Every request now reads the outstanding answers before
  it goes out, in the one place all of them pass through. Oracle sent the calls of a block
  without waiting, which is pipelining the server had not been told of; Oracle's own
  pipelining is a mode the client announces (OCI, 23ai). Measured on Oracle 23.26 Free:
  130 inserts over 97 texts in one block were refused at random with `ORA-03146: invalid
  buffer length for TTC field`; the refusal came with a reset, which drops the calls sent
  behind it, and the driver then waited for their answers for ever. Before that, a refusal
  in the block was not reported at all, and every call parsed a cursor that was never closed
  (`ORA-01000` after 300 calls). Now each call is answered before the next goes out - the
  block saves nothing on Oracle, as the documentation once said, until the announced mode is
  implemented; the 199 ms against 46 ms measured over a slow line for eight inserts of one
  text did not hold for a unit of work. Calls run on the cached cursor for their text, and a
  refusal ends the block with the exception it raises outside it (a duplicate key is a
  `SQLIntegrityConstraintViolationException`), naming the statement and its place. If a
  refusal ever comes with calls behind it, the reset is counted and they are reported as not
  run instead of waited for. New: `PipelineTest.aStatementPreparedInsideTheBlockGetsItsOwnAnswer`
  (MySQL); `manyDifferentTextsInOneBlockAllArrive`, `moreCallsInTheBlockThanTheServerAllowsCursors`
  and `aRefusedCallInTheBlockIsReportedWithItsPlace` (Oracle). Removed:
  `overASlowLineTheBlockRemovesMostOfTheWaiting`, which held the unsafe behaviour to its
  speed.
- **TLS: a server certificate the client will not go on with ends in an alert.** An empty
  TLS 1.3 Certificate, a certificate that cannot be read, and one the trust store refuses -
  for another name, an unknown issuer, expired - were refused as a plain `IOException`, with
  no alert, so the server saw the connection drop and logged nothing of why. Now, as RFC 8446
  asks: `decode_error` for the empty list (section 4.4.2.4, a MUST; the TLS 1.2 handshake
  already sent it), `bad_certificate` for one that is corrupt and `certificate_unknown` for
  one refused (section 6.2; the JDK's client sends the same), for TLS 1.3 and TLS 1.2 alike.
  The exceptions are `TlsProtocolException`s with the same messages as before.
  `ServerCertificateAlertTest` and `Tls12ServerCertificateAlertTest` failed on all three
  before the change.
- **tls mutation score: 90.3 %, and no longer a matter of the runner.** The tls floor of 86 %
  was met or missed by the speed of the machine: of 30 report logs since 8 November, 141
  mutants survived in every run and 160 only in some - those no fast test failed on, which a
  slow runner timed out and PIT counted as killed. The last fast run before this scored
  86.0 %. New tests that fail at once where a socket test only took long:
  `CertificateMessageTest`, `CertificateVerifyMessageTest`, `StrictExtensionsTest`,
  `RecordStreamTest`, `RecordProtectionEdgesTest`, `TlsConnectionLifecycleTest`,
  `ServerCertificateShapeTest` (the handshake checks the server's Certificate before reading
  it - removing that call failed no test), `ClientHandshakeWireTest`,
  `ClientHandshakePropertiesTest`, `ClientHelloNameTest`, and more in
  `HandshakeReassemblerTest` and `HostnameMatchTest`. Measured on the pull request: 1819 of
  2014 mutants with a test killed (90.3 %), 195 survived, 29 timed out - against 281 to 301
  survivors on the fast runs before. The floor stays at 86. `pit_report.py` now logs every
  timeout and how many tests each survivor ran.
- **JDBC URL redaction: a password after Oracle's `@//` is hidden.** `JdbcUrl.redact` - what
  every message naming a wrong URL prints - took the `@` of `jdbc:oracle:thin:@//...` for
  Oracle's `user/password@` and, finding no `/` before it, hid nothing:
  `jdbc:oracle:thin:@//app:secret@db:1521/svc` was printed with its password. The authority's
  `user:password@` rule now applies there as for any URL (`JdbcUrlRedactEdgeTest`, and an
  EZConnect family in `JdbcUrlPropertyTest`; both fail on the code before).
- **SCRAM: the `c=` buffer is wiped.** The copy of the GS2 header and the channel binding data
  the client's final message is encoded from was left in the arena when it was freed
  (`ScramWipeTest`, which reads every segment of an exchange at `close()`).
- **Tests and CI: tests for what mutation testing found unchecked, and coverage floors.** New
  tests for the pool's return path, statement cache, entry state and URL checks, the wire
  buffer's wiping, SCRAM's wiping, the hostname check's edges and URL redaction; the
  `coverage` job now fails below `.github/coverage-floors.json` - per module and per
  security-critical package, the failure annotated with the module.
- **Constant time: the measurement no longer tells the two classes apart by its own setup.**
  The nightly check of `ConstantTime.equals` failed on 7 and 13 November (t = 6.8 to 45.7). The
  setup copied the input and then wrote the two bytes that may differ - one changed, one as it
  was - and which store changed something was enough to tell the classes apart: on eight
  runners (Xeon Platinum 8573C, EPYC 7763, EPYC 9V74) an operation that does not read the input
  had |t| up to 85 after it. Each class's input is now made beforehand and copied in whole;
  after that the same operation stayed below 4.5 in 79 rounds of 80 and `ConstantTime.equals`
  below 2.7 in all 80, while the early-exit control is still found (t around -1650). The GCM
  tag check is set up the same way, and `thePreparationAloneIsQuiet` keeps the setup honest.
- **TLS 1.3: a server CertificateVerify that does not verify ends in `decrypt_error`.** The
  handshake refused it, but as a bare `IOException` and without an alert, so the server saw a
  reset; RFC 8446 section 4.4.3 asks for `decrypt_error`, which the TLS 1.2 handshake already
  sent for its ServerKeyExchange. `ServerCertificateVerifyTest` runs the check inside the
  handshake for the first time - a scripted server with the right certificate signing with
  another key, and CertificateVerify messages whose signature does not fill them - with and
  without a trust store. Mutation testing had shown that removing the call to the signature
  check, or to the shape check before it, failed no test; now the first fails two and the
  second four.
- **SQL Server: a cancellation that the server answers before the ATTENTION's write returns
  is still reported.** The ATTENTION was counted as owed only after its eight bytes were
  written, while the thread that sent the statement may already be reading the server's
  answer and asking whether a cancellation is owed. Told nothing, `execute` returned as if the
  statement had run to the end, and the acknowledgement was left for the next statement. The
  SQL Server job of #345 failed so: `waitfor delay '00:00:30'`, cancelled after half a second,
  ended then without `HY008`. The ATTENTION is now owed before it is written, and taken back if
  the write fails; `AttentionCountedBeforeSentTest` asks the channel from inside that write, as
  the reading thread can, and failed before the fix. Oracle's break already set its flag first.
- **Differential tests: a plaintext MySQL login no longer depends on another class having
  logged in first.** MySQL 8's caching_sha2_password answers from a cache of the password's hash
  that is empty after the server starts; filling it over plaintext needs the server's key, which
  seclume asks for only with `allowPublicKeyRetrieval=true`. Six classes logged in with
  `tls=off` and without it, and passed only when another class had filled the cache - the
  differential `mysql` job of 13 November failed in two of them, and a fresh MySQL 8.0 refused
  all six every time. They allow the key now, as the other plaintext logins of the module did;
  `PlaintextMySqlLoginTest` reads the module's sources and fails on a plaintext MySQL login
  that does not.
- **CI tools: `@opentelemetry/instrumentation-http` 0.222.0.** The CI's Azure storage emulator
  (Azurite, a test helper; nothing of it ships) brings 0.221.0 through `applicationinsights`, and
  GHSA-3v2p-hm54-8qcq (sensitive data in logs, fixed in 0.222.0) failed `npm_audit.py` in the core
  job of every pull request. An override pins the fixed version, as for `uuid` and
  `@azure/msal-node`; no release of `@azure/monitor-opentelemetry` asks for it yet.
- **CI: a job runs the tests of its own modules, not those of every module it builds.**
  `mvn -pl MODULES -am test` runs the tests of every module Maven builds on the way: each of
  the eighteen database jobs ran the core's 4,138 tests again - the same tests with the same
  results as the core job's - and the PostgreSQL jobs, which build the Spring Boot starter,
  those of some 25 modules (MongoDB, MySQL, Oracle, SQL Server, AWS, NATS ...) without their
  servers. `.github/scripts/mvnw-own-tests.sh` builds and installs what MODULES need without
  tests, then tests MODULES alone. `seclume-r2dbc`, whose tests ran only that way, is named in
  the PostgreSQL jobs now; the unit tests of the MongoDB modules, Redis and Elasticsearch, whose
  coverage came from those runs, run in the core job, once. The jobs on Windows, macOS and Linux on ARM are unchanged: there
  the other modules' tests are tests on another platform (`test_mvnw_own_tests.py`).
- **Mutation testing in shards, and on a pull request only where it can change something.**
  The long packages run in parallel shards - tls in four, internal in three, crypto and the
  pool in two - and each package's check scores its shards' mutants together against the same
  floor: the same mutants against the same tests as one job. tls took 1.4 to 2.6 hours in one.
  `pit_shard.py` gives each top-level class, with its nested classes, to one shard by size, so a
  new class is in a shard without being listed. On a pull request a package is not run again
  when nothing it depends on differs from main - its module and the seclume modules that module
  depends on, sources and tests, and the build (`pit_inputs.py`); the pull request cannot change
  its result. The weekly and the manual runs run everything (`test_pit_shard.py`,
  `test_pit_inputs.py`, `test_pit_report.py`).
- **PostgreSQL and MySQL: less garbage per execution.** MySQL compared each column description
  with the last one through a `MemorySegment` made for it at every execution, and built a new
  list of the same columns; the segments are made once and the list is handed out again when
  every column is the same. PostgreSQL built the result formats of a prepared statement - a list
  and new column descriptions - at every execution; they are kept for the list that asked for
  them. A PostgreSQL result set made two scratch arrays even when it read no text. Allocated per
  operation: MySQL lookup 1143-1228 to 783-788 bytes and `select 1` 569-578 to 400-405;
  PostgreSQL lookup 1371-1396 to 1176-1192 and `select 1` 905-910 to 682-685
  (`LocalMySqlTest.columnDescriptionsReusedAcrossExecutionsAreEachStatementsOwn`,
  `LocalJdbcTest.resultFormatsReusedAcrossExecutionsAreEachStatementsOwn`).
- **SQL Server and Oracle: a date and time is read from its fields, not rendered and parsed back.**
  `getTimestamp`, `getDate` and `getTime` on a SQL Server `datetime2`, `datetime` or
  `smalldatetime`, and on an Oracle `DATE` or `TIMESTAMP`, wrote the bytes as text and parsed it
  again; `getObject` of a SQL Server one did the same. They take the fields now - those the text
  was written from, the fraction to the column's scale - and anything the text has to say (a
  year past 9999, an invalid byte, a zoned type) goes the text way as before. Per value, measured
  over two million: `datetime2(7)` 237-300 to 104-142 ns, Oracle `TIMESTAMP` 233-370 to 81-119 ns
  (`TdsTemporalFieldsTest`, `OracleDateFieldsTest` against the text in five zones; against the
  servers `LocalSqlServerTest.aDatetimeReadFromItsFieldsIsTheValueItsTextIs` and
  `LocalOracleJdbcTest.aDateReadFromItsFieldsIsTheValueItsTextIs`, which run in CI).
- **MySQL: a binary `DECIMAL` is read from its digits, not from a String.** The binary protocol
  carries a `DECIMAL` as text inside the row, as the text protocol does, but `getBigDecimal`
  made a String of it and parsed that; it reads the bytes the way the text protocol's values
  are read now (`TextNumber`). Prepared scan of ten thousand rows on MariaDB 10.11, client CPU:
  3.3-3.9 to 2.7-3.0 ms (`LocalMySqlTest.aBinaryDecimalIsTheValueItsTextIs`, Statement against
  PreparedStatement up to `DECIMAL(65,30)`).
- **MySQL: a binary `DATETIME` is read from its fields, not rendered as text and parsed back.**
  `getTimestamp`, `getDate` and `getTime` on a `DATETIME` or `TIMESTAMP` read through a
  PreparedStatement wrote the value as text and parsed it again. They take the fields now
  (`ReadOnlyResultSet.localDateTimeAt`), cut to the column's declared digits as the text is; the
  zero date and fields java.time does not have go the text way as before, and `getObject`
  conversions are unchanged. Prepared scan of ten thousand rows on MariaDB 10.11, client CPU:
  5.3-6.4 to 4.4-4.8 ms (`BinaryTemporalFieldsTest` against the text in five zones and an
  Arabic locale; `LocalMySqlTest.aBinaryDatetimeIsTheValueItsTextIs`, Statement against
  PreparedStatement).
- **JDBC: a timestamp without an offset and a short decimal are read once.**
  `getTimestamp` on a value without an offset - PostgreSQL's `timestamp`, MySQL's `DATETIME` as
  text - read its digits looking for an offset, made two more Strings looking again, and then
  had `Timestamp.valueOf(String)` parse a third. It reads the fields once now and builds the
  Timestamp with `Timestamp.valueOf(LocalDateTime)`, which ends in the same constructor:
  the same value in the JVM's zone and calendar. A day java.time does not have (a Julian leap
  day, the 30th of February) goes the old way. A decimal of up to eighteen digits is
  `BigDecimal.valueOf(unscaled, scale)` - the parser's value and scale - instead of a parse.
  Ten thousand rows, client CPU: PostgreSQL 16 text scan 5.3-6.4 to 4.3-5.1 ms, prepared scan
  5.4-6.4 to 3.7-4.2 ms; MariaDB 10.11 prepared scan 6.5-7.4 to 4.8-5.6 ms, its text scan no
  clear change (5.1-7.5 before, 5.4-5.8 after) (`LocalTimestampTest` against `Timestamp.valueOf(String)` in eight zones,
  `TextNumberTest` against `new BigDecimal`).
- **AWS: the session token is not written into a chunked body however its coding is spelled.**
  `SessionTokenSocket` recognised a chunked body only by `transfer-encoding: chunked` with
  exactly one space - the gap `seclume-http`'s framing closed in the third review round (#273).
  Written `Transfer-Encoding:chunked`, with a tab, as `gzip, chunked`, over two header lines or
  next to a `Content-Length`, the body was taken for none or for that many bytes, its chunks for
  the next head, and the session token written into an `X-Amz-Security-Token` line inside it
  (and into the trailer): into the object S3 stores. The socket now frames a request as RFC 9112
  does and refuses what a server could read another way - a coding after `chunked`, two lengths
  that differ, a length that is not digits, a folded line, a space before a colon - before a
  byte of it is sent; a head is at most 64 KiB (`SessionTokenFramingTest`). Found in the fourth
  review round.
- **PostgreSQL: a catalogue pattern is a value whatever `standard_conforming_strings` says.**
  `DatabaseMetaData` put the application's schema and table names and patterns into `'...'`
  with the quotes doubled. With `standard_conforming_strings` off - a role's, a database's or
  a session's setting - a backslash escapes the quote after it, so a pattern such as
  `\' or true --` ended its literal and the rest ran as SQL: `getTables` with it listed every
  table of every schema. Every such literal is now an escape string, `E'...'`, with backslashes
  and quotes doubled, which the server reads the same way under either setting
  (`MetaDataLiteralTest` against a model of PostgreSQL's lexer, with the old quoting as its
  control; `LocalJdbcTest.metaDataPatternsStayValuesWithStandardConformingStringsOff`). Found in
  the fourth review round.
- **PostgreSQL: a session value that ends like its quote's tag is set as it is.**
  `SessionContext` values are dollar-quoted, so that no server setting changes what they mean;
  the tag was chosen only so that the value did not contain it. A value ending in `$seclume`
  made a tag together with the closing tag's first `$`: `x$seclume` closed the quote after `x`,
  and the `seclume$` left over failed the statement. The tag is now one that first occurs where
  the closing tag starts (`ContextValuesTest`, with 20 000 random values of tag-like text and
  the old choice as its control; `LocalJdbcTest.aSessionValueEndingLikeTheQuoteTagIsSetAsItIs`).
- **MySQL: a binary `DATE`, `DATETIME` or `TIME` as text is ASCII and a tenth of the cost.**
  Read with `getString` from a server-side prepared statement, these were written with
  `String.format`, which uses the JVM's default locale: under `ar-EG`, `th-TH-u-nu-thai` or
  `hi-IN-u-nu-deva` the digits came back Arabic-Indic, Thai or Devanagari, and
  `Timestamp.valueOf` or an ORM refused them. They are now written digit by digit, the same
  text in ASCII; a `DATETIME(6)` costs about 75 ns instead of 720 ns (measured locally,
  `BinaryTemporalTextTest` against the old format for 50 000 random values under `ar-EG`). The
  MySQL `YEAR`-as-date text, Oracle's `TIMESTAMP WITH TIME ZONE` and `INTERVAL DAY TO SECOND`
  text and the `ORA-nnnnn` numbers in error messages pin `Locale.ROOT` for the same reason.
  Found in the fourth review round.
- **Temporal getters refuse an unreadable value with a `SQLException`.** A MySQL zero date
  (`0000-00-00 00:00:00`), PostgreSQL's `infinity` and `-infinity`, a year past 9999 or text
  that is no date reached `getTimestamp`, `getDate`, `getTime`, `getObject` and
  `getObject(i, LocalDateTime.class)` and its siblings as the `IllegalArgumentException` or
  `DateTimeParseException` of `Timestamp.valueOf` and `java.time` - past an application's
  `catch (SQLException e)`, which JDBC promises is enough. They now end in a `SQLDataException`
  with SQLSTATE 22007 and the original as its cause, for all four drivers; an unreadable UUID
  likewise (`UnreadableTemporalTest`, which fails on the code before). Found in the fourth review
  round.
- **SQL Server XA works on the current 2022 image again.** It refuses an `sp_xa_*` call whose
  output parameters are declared smaller than 8000 bytes (error 47204, "has declared size 2048
  bytes"), and seclume declared the message `nvarchar(1024)`, the transaction cookie and unit of
  work `varbinary(4000)`, the DLL version `nvarchar(64)`: every distributed transaction failed
  to open. All of them are 8000 bytes now (`LocalTdsXaTest`).
- **Line and branch coverage, measured.** A `coverage` profile runs JaCoCo's agent in the test
  JVMs, and CI's `core` job uses it for its 25 modules: per-module and per-security-package
  tables in the job summary, the reports and `coverage.json` (with the commit and run) as an
  artifact. Nothing is excluded (`.github/scripts/coverage_report.py`, tested by
  `test_coverage_report.py`).
- **Kubernetes: the token is bound to the API server the client was made for.**
  `SeclumeKubernetes.client(url)` registered the token's placeholder without a server, so the
  token went to whichever server the client's first request reached - another one, if the
  client was pointed elsewhere before it. It is bound to the URL's host and port now; any
  other server gets the placeholder
  (`KubernetesClientTest.theTokenGoesOnlyToTheServerTheClientWasMadeFor`).
- **JDBC: an integer that does not fit is refused, not cut.** `getInt`, `getShort` and
  `getByte` - of a result set of any of the four drivers and of a call's OUT parameters - cast
  the value to the type: 5,000,000,000 read with `getInt` was 705,032,704, with nothing to say
  so. Now an `SQLDataException` with SQLSTATE 22003; the value is not in the message. `getByte`
  still takes 128 to 255, an unsigned `TINYINT`'s bits (`NumericResultSetTest`,
  `OutParametersTest`).
- **JDBC: a query prepared with `prepareCall` takes `executeLargeUpdate` and `setObject` with
  an `SQLType`.** `QueryAsCallable` left out the methods JDBC 4.2 added with a default body,
  and that body throws "not implemented"; they go to the query now, as the same text prepared
  with `prepareStatement` has them. `QueryAsCallableTest` checks every method of the interface:
  delegated with its arguments, or refused.
- **JDBC: OUT parameters.** Text that is no date, time or timestamp is an `SQLException`, not
  an `IllegalArgumentException`; `setDate`, `setTime` and `setTimestamp` by name pass their
  `Calendar` on instead of dropping it (`OutParametersTest`).
- **Read/write split: a replica that is not in recovery no longer makes every read wait.**
  With `readYourWrites`, a read waited until `pg_last_wal_replay_lsn()` reached the last write.
  A server that is not in recovery - the primary configured as its own replica on a
  developer's one server, or a standby promoted since - answers NULL there, or the position
  its start-up recovery ended at: it never caught up, and every read after a write waited the
  whole limit before it went to the primary. Such a server is asked for its own position now.
  For MySQL, of two GTID sets noted by two connections the later one is kept, not the one
  stored last. The routing connection passes on `beginRequest`, `endRequest` and the sharding
  keys. `ReadWriteSplitRoutingTest` tests the split's decisions without a database.
- **CI: the read/write split runs against real replicas.** `ReadWriteSplitTest` and
  `ReadWriteSplitMySqlTest` need a primary and a replica and skipped themselves in every
  build, because no job had either. The new `replication` job starts a PostgreSQL primary with
  a streaming standby and a MySQL primary with a GTID replica, runs both, and fails if a test
  was skipped (`.github/scripts/require_replication_tests.py`).
- **MySQL: `enquoteLiteral` escapes a backslash.** The driver left `Statement.enquoteLiteral`
  to JDBC's default, which doubles single quotes and nothing else. MySQL reads a backslash as
  an escape, so a value of `\' or 1=1 -- ` became `'\'' or 1=1 -- '` - a string of one quote,
  and the rest SQL: an injection through the method an application calls to prevent one. The
  driver's own doubles the backslash too, unless the session has `NO_BACKSLASH_ESCAPES`, which
  the server reports with every answer. `enquoteIdentifier` uses backticks - in double quotes
  MySQL reads a string, not a name (`MyQuotingTest`,
  `LocalMySqlTest.anEnquotedLiteralIsOneValueToTheServerInBothModes`).
- **MySQL, Oracle, SQL Server: `executeLargeUpdate()` of a callable statement.** Left to
  JDBC's default, which throws "not implemented"; it answers as `executeUpdate()` does.
- **JDBC: a result read in blocks counts its rows across them.** With a fetch size, all four
  drivers read a result block by block, and the shared result set took each block for the
  whole result: `getRow()` began again at 1, `isFirst()` was true on the first row of every
  block and `isLast()` on the last - a loop that stopped at `isLast()` lost every block after
  the first. Row numbers now go on across the blocks. On the last row of a full block the
  server may or may not have more, and reading on would replace the block the row is in:
  `isLast()` says so with `SQLFeatureNotSupportedException` there instead of a guess
  (`BlockResultSetTest`, `LocalJdbcTest.aResultReadInBlocksCountsItsRowsAcrossThem`,
  `LocalMySqlTest.aFetchSizeReadsTheResultInBlocks`).
- **Session state: a statement's text is judged once, not at every execution.** Each
  execution ran the text through the expressions that look for a `SET`, a temporary table or
  a session function - and the filter in front of them let any text with an underscore
  through, which is nearly every text with a table or column name in it. For
  `select id, name, amount, created from zb_rows where id = ?` that was 3.2 µs per
  execution, for a join over `order_items` 9.9 µs. The last text judged to set nothing is
  remembered weakly, so a prepared statement run again costs about 1 ns; the filter now looks
  for the words the forms contain, and a text seen for the first time takes 137 and 513 ns.
  A one-row lookup through the PostgreSQL driver against a local server, five runs each:
  client CPU time 13.0-15.3 µs before, 9.1-10.8 µs after (`SessionStateTest`).
- **Session state: what a prepared, batched or pipelined statement sets is noted.** Each
  driver notes the text of what it runs, so that a pool does not silently renew a broken
  connection whose session had a `SET` - the new one would run without it, for another
  tenant. MySQL and SQL Server noted only statements sent as text: a prepared
  `SET @tenant = ?` or `exec sp_set_session_context ...` left no trace, and the recording
  named the wrong statement. No driver noted a batch or a pipelined execution
  (`sessionStateSetByAPreparedStatementIsNoted` in `LocalMySqlTest`, `LocalJdbcTest`,
  `LocalSqlServerTest`).
- **PostgreSQL: `enquoteLiteral` means the same whatever `standard_conforming_strings` is.**
  It was JDBC's default: single quotes doubled, nothing else. With
  `standard_conforming_strings = off` - a setting a session, a role or a database can have up
  to PostgreSQL 18 - the server reads a backslash there as an escape, and `\' or 1=1 -- `
  ended the literal: the rest of the value was SQL. A value with a backslash is written as an
  escape string `E'...'` now, as libpq's `PQescapeLiteral` does; `enquoteNCharLiteral` too
  (`LocalJdbcTest.anEnquotedLiteralIsOneValueToTheServerInBothSettings`, which checks `off`
  where the server still allows it - PostgreSQL 19 refuses it). The catalogue queries of
  `DatabaseMetaData` had the same flaw; that fix is #323.
- **Log masking: URL-safe Base64 is looked for at every offset.** A secret inside a longer
  Base64 text is looked for at the three places a byte can start. For the URL-safe alphabet the
  second and third were skipped whenever the secret's own Base64 had no `+` or `/` - and a
  secret that got one a byte further in went into the log readable, in a token's payload for
  one. Percent-encoding is now also found with lower-case hex digits (`%2f`). A line is
  scanned once per length of a form, not once per length and form: with ten secrets a
  174-character line took 142 µs and takes 18.5 µs, with one 8.8 and 2.6 µs
  (`SecretMaskerTest.urlSafeBase64InsideALongerTextIsMaskedAtEveryOffset`,
  `everyOneOfManySecretsIsMasked`).
- **Oracle: `getColumns` names national character columns as a result set does.** The
  catalogue said `VARCHAR` and `CHAR` for `NVARCHAR2` and `NCHAR` columns, where the result
  set's own metadata - and ojdbc - say `NVARCHAR` and `NCHAR`. Found when the differential
  run began to compare Oracle's catalogue at all: it had looked the columns up in lower
  case, found none in either driver, and counted that as agreement
  (`LocalOracleJdbcTest.theCatalogueAndAResultSetNameTheSameType`).
- **MongoDB: a `hello` that cannot be read no longer ends the monitor.** One thread looks at
  the servers. A `hello` with a field of another type than expected - `tags` that are not
  strings, a member that is no address - was an exception thrown through that thread, and no
  server was looked at again: a primary that stepped down stayed the primary for this client.
  Such a `hello` now makes its server unknown, with the reason, and the monitor goes on
  (`TopologyHelloTest`). And closing a client no longer waits `serverSelectionTimeoutMS` to
  end its server sessions when no server is known.
- **AWS: temporary credentials near their end no longer fail requests, and a request's head
  costs a fiftieth.** A credentials source may answer with a set that is already inside the
  five minutes before its expiry - the instance metadata service hands out the old one until it
  has the next. Asked again for every request, each answer became a new generation, and the
  fourth request closed the one the first had just been signed with: "a session token
  placeholder whose credentials are gone". A source is now asked at most every five seconds,
  and when it cannot be reached, the set at hand is used for as long as it is valid
  (`TemporaryCredentialsRefreshTest`; the same in the core's `AwsInstanceRole`, where it was a
  round trip to the metadata service for every use, `AwsInstanceRoleRefreshTest`). And
  `SessionTokenSocket` copied the whole request head for every byte of it and wrote a chunked
  body's framing a TLS record per byte: a 1500 byte head took 241 µs of CPU, now 4.4 µs; a
  chunked upload of 64 KiB in 8 chunks 78 records, now 27 (`SessionTokenFramingTest`).
- **MongoDB: a `hello` cannot raise the message limit above 48 MB.** The size of a reply is
  checked against the server's `maxMessageSizeBytes` before the bytes for it are allocated -
  and that number was taken from the `hello` as it came, which is answered before the login. A
  peer that named 2 GB there and announced a reply of 2 GB had the client allocate them. The
  limit is now what the server names and never more than the 48 MB every server has had; a
  number that is none is refused (`MessageLimitTest`). And only the reply's own `cursor` keeps
  its batch as bytes: a document named `cursor` inside the application's data - what a
  `findAndModify` returns - came back with documents that could not be changed (`OpMsgTest`).
- **Coverage of all the tests, wherever they ran.** One run each of the PostgreSQL, MySQL, SQL
  Server and Oracle jobs records coverage too, and the `coverage` job merges every job's and
  every module's data and reports each module from all of it - code of the core that the
  drivers' or `seclume-keys`' tests run counts as run (`coverage_merge.py`, the
  `coverage-merged` artifact). The core job's own tables stay as they were.
- **Redis: a value is not read byte by byte.** Every byte a Redis connection writes goes
  through the follower that finds the password's place in `AUTH` and `HELLO`. It looked at
  each one - at a value's too, at about 6 ns a byte. What is left of a bulk string nobody has
  to look at is now passed over at once: a `SET` of 1 KiB 6.7 µs → 0.3 µs of the follower's own
  work, of 64 KiB 351 µs → 0.5 µs (measured locally). What it finds is the same
  (`RespPasswordSlotTest`, with random commands in random writes).
- **Mail: a password a server sends back is not read.** A server that answers a line it does
  not understand with that line - "unknown command: PASS ..." - gave the password, written to
  it from native memory, back in its refusal; `seclume-mail` made a `String` of every reply
  line and put the refusal into its exception's message, for SMTP, POP3 and IMAP alike. From
  the moment a credential is written until the login is over, the server's lines are now read
  into native memory first and searched for it - as it was sent (base64) and as it is - and
  what is found is overwritten with `*` (`EchoMask` in the core, `EchoedCredentialTest`,
  `EchoMaskTest`). No protection from the server itself, which was given the password.
- **MongoDB: a change stream on a dropped collection ends.** After the `invalidate` event the
  server closes the stream's cursor. `hasNext()` went on asking for the next event of a cursor
  that was gone, in a loop that never returned and kept a CPU busy; iterating
  `collection.watch()` did not end when the collection was dropped. It now returns `false`
  (`LocalChangeStreamTest.aStreamOnADroppedCollectionEnds`).
- **MongoDB: a cursor whose `getMore` got no answer is killed when it is closed.** Every failed
  `getMore` was taken as the server's refusal, and the cursor's id forgotten. After a lost
  connection or a timeout on this side the server still holds the cursor, and `close()` did
  nothing: it stayed open there until the server's idle timeout. Such a cursor is not read on -
  the server may have sent a batch nobody received - but `close()` now sends `killCursors` for
  it (`LocalNothingCarriesOverTest.aCursorWhoseGetMoreGotNoAnswerIsKilledByClose`).
- **MongoDB: `$merge` with the target's name alone gives its results.** `{ $merge: "name" }`
  is the short form the server accepts. The pipeline wrote, and reading the results back then
  failed, because only the document form was expected
  (`LocalDriverTest.mergeIntoACollectionNamedByAString`).
- **MongoDB: dropping the indexes of a collection that is not there is no error.** `dropIndex`
  and `dropIndexes` passed the server's NamespaceNotFound on, where `drop()` and the official
  driver do not (`LocalDriverTest.droppingTheIndexesOfNoCollectionIsNoError`).
- **No private key in a checkpoint image.** A TLS server's or client's key, a GCP service
  account's, SSH, JWT and access log signing keys live in OpenSSL's or CNG's memory for as long
  as the application runs, and `seclume-crac` did not count them: a CRaC or SnapStart image held
  them. A key that can be read again - named by a keySpec, from a key file, from its provider -
  is now freed before the checkpoint and read again at its first signature after the restore
  (`PrivateSigningKey.reloadable`; a different key there is refused). A key that cannot be read
  again - generated, issued by SPIFFE or Vault PKI, or decoded from a `SecretProvider` handed to
  `SeclumeKeys.privateKey` - makes `seclume-crac` refuse the checkpoint, naming who made it;
  `SeclumeKeys.privateKey(Supplier)` is the reloadable form of the latter. The access log's
  signing key no longer leaves its provider open (`ReloadableSigningKeyTest`,
  `CheckpointKeyTest`, `CheckpointSigningKeyTest`, `QuiesceTest`).
- **HTTP: a request's head is scanned once.** `seclume-http` looked for the end of a head in a
  copy of the head so far, made for every byte of it, and passed a chunked body's size lines,
  CRLFs and trailers on a byte - a TLS record - at a time. The framing's own work per request,
  measured locally: a head of 590 bytes 78 µs → 9.8 µs, of 1491 bytes 316 µs → 15 µs, of 3999
  bytes 1645 µs → 43 µs; a chunked upload of 64 KiB in 8 chunks 78 TLS records → 27. The bytes
  sent are the same (`HttpFramingRunsTest`, and the model test as before).
- **NATS without TLS: no copy of the CONNECT line left on the heap.** The line, the password
  written into it in native memory, went to the socket's stream through an array made for it
  and left as it was. The array is wiped once the stream has had it
  (`SocketStreamTransportTest`). Found in the third review round.
- **MongoDB: a batch too large for one message is cut without being encoded whole.** An
  `insertMany` or `bulkWrite` beyond the server's 48 MB per message is sent in parts; to find
  the part that fits, the whole batch was encoded, found too large, halved and encoded again -
  for every part anew, starting from the limit each time. So documents were encoded more than
  once, and a batch of several gigabytes was written out in memory before anything was sent. The encoding now stops where the limit is passed
  (`OpMsgTest`), and the next part starts at the size that fitted.
- **A certificate that comes between a checkpoint and the first use after the restore is not
  kept.** An SVID the SPIFFE agent pushed down the open stream, or a Vault PKI or SPIFFE renewal
  on its timer, after a checkpoint had freed the keys was installed with its key - in the image
  when it came before the image was taken - and the first use after the restore installed one
  more and forgot that pair without freeing it: its key stayed in OpenSSL's memory after close.
  Such a pair's key is now freed at once; the first use asks for a new one as before. Found by
  a flaky CI run (`SpiffeTest`).
- **MongoDB: a client `bulkWrite` reads all of its results.** The per-operation results come in
  a cursor. Without a session of the application's, the command ran in a server session of the
  driver's that was given back with the command's reply; when the results did not fit that
  reply, the `getMore` for the rest named no session, and the server refused it. The whole
  bulk write now runs in one session, the reading of its results included
  (`LocalSameAsOfficialTest.clientBulkWriteWhoseResultsNeedAGetMoreIsTheSame`).
- **An issued identity is asked for again after a restore, not a reason to refuse the
  checkpoint.** A Vault PKI certificate's key and a SPIFFE SVID's - for a database connection's
  client certificate or a server's key manager - were made in OpenSSL or fetched from the agent
  and cannot be read again, so `seclume-crac` refused a checkpoint while one was open. Now the
  keys are freed before the checkpoint, the one in use and those still retiring, and the first
  handshake after the restore gets a new pair from Vault, or the SVID again from the agent;
  renewing goes on as before. Listing the certificates asks nobody. And a closed Vault PKI,
  SPIFFE or reloading key manager frees its keys - the one in use, the one before, one a renewal
  replaced less than a minute ago: they stayed in OpenSSL's memory until the process ended
  (`VaultPkiClientIdentityTest`, `VaultPkiTest`, `SpiffeTest`).
- **The password itself goes only to a server whose certificate was checked.** PostgreSQL's
  `password` authentication (and `ldap`, `pam`, `radius`), MySQL's `caching_sha2_password` full
  path, `sha256_password` and `mysql_clear_password` send the password as it is - inside TLS, or
  for PostgreSQL even without it. Under the default `tls=prefer`, and under `tls=require`, the
  certificate is not checked: a server in the middle that terminated TLS itself and asked for
  the password was handed it. Such a login is now refused (SQLSTATE 28000) before a byte of the
  password leaves, unless the connection is `tls=verify-full` or `tlsPin`. **This changes what
  works:** a MySQL 8 user on `tls=prefer` now fails the first login after a server restart.
  Check the certificate (`tls=verify-full`, with `tlsRootCert` for your own CA, or `tlsPin` -
  `seclume-verify --print-pin` shows it), or set `allowCleartextOverUnverifiedTls=true`
  (MySQL; `-Dseclume.mysql.allowCleartextOverUnverifiedTls=true` for the process). A container's
  connection details in Spring Boot set it, as they set `trustServerCertificate` for SQL Server.
  PostgreSQL has no opt-out (`CleartextPasswordTest`, `CleartextOptOutUrlTest`,
  `ConnectFailureWipeTest`).
- **REVIEWS.md: the second round.** The tools around the drivers, the framework integrations'
  password checks, the cloud modules and the default TLS mode's cleartext logins - six findings,
  the open question of private keys in checkpoint images, and what was found sound.
- **`--audit-verify` says when a log does not start at entry 1, and checks rotated files as one
  log.** A log whose first entries were cut off holds like a rotated one - the chain cannot tell
  them apart - and the tool printed "continuing a rotated log" as if it knew; the documentation
  listed only a cut at the end as what it cannot find. Now it says that the first entries are
  not there and how to check them, and several files given in order are verified as one chain
  (`AuditVerifyTest`).
- **Entries appended to an access log while it was closed are no longer signed by its next
  checkpoint.** A log opened again continues its chain from its last line, and its next
  checkpoint signs over everything before - also over entries that whoever could write the file
  appended, correctly chained, while the application was down: they came out of
  `AccessLogVerifier` vouched for. The `log.opened` entry of a log with a signing key now names
  in `vouched` the last entry a checkpoint of that key had signed when the file was opened -
  found from the end, under the next signature - and the verifier names the entries between as
  vouched for by no checkpoint, whatever follows; after a crash that took the last checkpoint
  too. Found in the third review round (`AccessLogRestartTest`).
- **The log masker finds a secret in the forms it takes on its way into a line.** It looked for
  the secret and its padded Base64 only. The usual leak is neither: a wire log's
  `Authorization: Basic base64(user:password)`, where the password starts one or two bytes into
  the Base64; a JDBC URL with the password percent-encoded; a JSON body with `\"` in it; a
  token in unpadded or URL-safe Base64. Each of these is looked for now - the same way, a
  fingerprint and an HMAC tag computed in native memory, no copy of the secret on the heap
  (`SecretMaskerTest`, 5 tests more).
- **A vendor's JDBC URL in a message no longer carries its password.** `JdbcUrl.redact`, which
  every message naming a wrong URL goes through (the drivers' "not a seclume URL", Spring Boot's
  "which no seclume driver handles" and the container connection details' log line), removed the
  values of `?key=value` only. SQL Server's `;password=hunter2`, `//user:hunter2@host` (MySQL,
  MariaDB, MongoDB), Oracle's `thin:scott/tiger@host` and MySQL's key-value hosts
  `(host=db,password=hunter2)` came back as they were - into the exception and the log. Each is
  masked now, braced SQL Server values and quoted Oracle passwords included. And a seclume URL
  with `user:password@` before its host is refused: the parser took it for a host named
  `user:password@db`, or the password for a port, and the message of either named it. Found by
  the new property tests (`JdbcUrlPropertyTest`).
- **Property tests for the secret lifecycle and the URL parser.** `SecretScopeModelTest` runs
  random sequences of allocating, filling (and failing to fill), writing, reading and closing -
  twice, from two threads at once, from the wrong thread - against a model; `JdbcUrlPropertyTest`
  generates URLs in every vendor's spelling and arbitrary strings. Both are seeded and replay a
  failure with `-Dseclume.scope.seed=` and `-Dseclume.url.seed=`.
- **An R2DBC bind index on PostgreSQL is its `$` number.** `bind(i, ...)` took the i-th of the
  placeholders the statement has, so in `... $1 ... $3` index 1 bound `$3`, and `$01` and `$1` -
  one parameter to PostgreSQL - were two. Index `i` is now `$(i+1)`, as PostgreSQL and its own
  R2DBC driver count, one the statement does not have is refused, and leading zeros name the
  same parameter (`PlaceholdersTest`). Found in the third review round. Parsing no longer runs
  a regular expression per comparison of two parameters: 1.0 instead of 3.3 microseconds for a
  statement with five.
- **The password guards see environment variables.** Spring's, Micronaut's and Helidon's
  check for a password in the configuration matched property names only - `.password` - while
  the environment's property source lists its variables by their own names: a password in
  `SPRING_DATASOURCE_PASSWORD`, `DATASOURCES_DEFAULT_PASSWORD` or
  `SECLUME_DATASOURCES_ORDERS_PASSWORD`, how containers pass one, was never named, though the
  framework reads it as the same property and it is the same `String` on the heap. Spring's
  guard also knows `app.db-password` and `app.db_password` now; Micronaut's refuses a password
  among Hikari's `data-source-properties`. Note: with `seclume.secret-guard=fail` an application
  whose environment holds such a variable no longer starts until it is removed or listed in
  `seclume.secret-guard-allow` (`SeclumeEnvironmentPostProcessorTest`,
  `ConfigurationGuardEverywhereTest`, `SeclumeSettingsTest`, `SeclumeCdiExtensionTest`).
- **PostgreSQL and MySQL: a test that no TLS mode falls back.** `TlsNeverFallsBackTest` runs
  `prefer`, `require` and `verify-full`, over both TLS stacks, against seven servers: no TLS,
  bytes that are not TLS after a yes, a hang-up mid-handshake, a fatal alert, and - for
  `verify-full` - a self-signed certificate, one from a trusted CA for another host, and one
  that expired (`HostileTls` in `seclume-tck` plays them). Every refusal is SQLSTATE 08, with
  no login in the clear, none inside a TLS whose certificate failed, no second connection, the
  password never read and no secret left open. The one case that goes on in the clear is
  `prefer` against a server without TLS, as documented. Three hand-made faults in each
  driver's `negotiateTls` - `require` ignored, a failed handshake carried on, `verify-full` not
  checking - each turn it red.
- **The application's own `DISCARD ALL` or `DEALLOCATE ALL` no longer breaks its prepared
  statements.** Both drop every prepared statement of the session on the server; the driver kept
  using the plans it had cached and those of statements still open, and every one of them failed
  afterwards with `prepared statement "seclume_1" does not exist`. The driver now notices the
  command tag, as pgjdbc does, and parses again under a new name (`LocalJdbcTest`). Found
  measuring the pool's reset by hand.
- **SQL Server and Oracle: the same test.** TDS 7.4 against a server whose PRELOGIN answer refuses
  encryption: refused, and nothing more goes to it - no LOGIN7, no ClientHello. TDS 8.0
  (`encrypt=strict`), on both stacks, with and without `trustServerCertificate`, against every
  server `HostileTls` plays (which now offers ALPN, as TDS 8.0 requires). Oracle over TCPS,
  `require` and `verify-full`, on both stacks, against the same servers. `HostileTls` now also
  reports a client that went on in the clear where a ClientHello belonged, and all four drivers'
  tests check it. Ignoring the refused encryption, not checking the certificate, or Oracle
  connecting without TCPS turns them red.
- **Oracle's `getColumns` as JDBC describes a column.** `IS_NULLABLE` was the catalogue's
  `Y` or `N` where JDBC says `YES` or `NO`, and the `COLUMN_SIZE` of a character column its
  length in bytes - an `nvarchar2(64)` was 128 long - where JDBC says characters; the bytes are
  `CHAR_OCTET_LENGTH`, as before (`LocalOracleJdbcTest.describesAColumnTheWayJdbcSays`). Found in
  the third review round: the differential run never compared Oracle's catalogue with ojdbc's.
- **A SCRAM server cannot ask for a cheap proof.** The iteration count is the server's to
  choose, and the client's proof is a PBKDF2 of the password with it: a server - or anybody in
  the middle - asking for one iteration got a proof that costs one hash per guessed password to
  test offline. PostgreSQL and Kafka accepted any count from 1; only MongoDB had a floor. Now
  every SCRAM login refuses a count below 4096 (RFC 7677's, and every server's default) before
  any proof is made, and `-Dseclume.scram.minIterations` lowers or raises it for the whole
  process. A refused server-first message no longer leaves a half-read state that a proof
  could be made from (`ScramMinimumIterationsTest`).
- **A JWT signing key must be on the curve its algorithm names.** ES256 is P-256, ES384 P-384,
  ES512 P-521 (RFC 7518, 3.4), and only "an EC key" was checked: a P-256 key under ES512
  signed tokens that a careful verifier refuses and a lax one takes, a P-384 key under ES256
  failed on some signatures only. Another curve is refused at the first signature now.
- **The constant-time measurement names the processor it ran on.** The nightly run found
  `ConstantTime.equals` leaking on 5 and 7 November (t = -11.5; 6.8, 15.3, 8.9 in three rounds)
  and not on the three nights between; locally it is quiet. A leak in the code would show every
  night, one in a processor model only on that model, a noisy neighbour on no pattern at all -
  the message now says which model, so that the red nights can be told apart. Open until then.
- **The nightly benchmarks measure all four databases against their vendor drivers.** The
  MySQL run had failed every night since the password went only over checked TLS: the benchmark
  now tells seclume what Connector/J does by itself, against a container on the same machine.
  PostgreSQL, SQL Server and Oracle over JDBC - a statement, rows, inserts, the pool - run
  beside it, each ratio a notice on the run.
- **Quarkus refuses a datasource password at the start too, not only in the build.** The
  check that a seclume datasource has no `quarkus.datasource.password` - Agroal would keep it as
  a `String` for the application's life - ran only as a build step. The datasource password is a
  runtime property: `QUARKUS_DATASOURCE_PASSWORD` in a container's environment, a
  `config/application.properties` beside the jar or a mounted Kubernetes secret was never seen
  by the build, and only a password committed with the source was stopped. The same check now
  runs at start-up, and knows the environment-variable spellings, a quoted name's
  `QUARKUS_DATASOURCE__USERS__PASSWORD` among them (`PasswordGuardNamesTest`,
  `RuntimePasswordRefusedTest`).
- **SECURITY-QUALITY.md: what the tests reach and catch, measured.** The test architecture, what
  blocks a merge, and the baseline of 8 November 2026 - coverage per module and per
  security-critical package, the number of tests and of security regression tests, mutation
  scores, the nightly fuzzing - each figure with the CI run it came from; what that round found,
  the platforms and JDKs tested, and what is not tested.
- **OPENSSF.md: the Best Practices badge and Scorecard, criterion by criterion.** Every one of
  the 67 criteria of the badge's passing level with the answer this repository supports and
  where the evidence is, so that the form on bestpractices.dev can be filled from it and
  checked against it - `crypto_call` unmet by design and said so. A second workflow,
  `scorecard-report.yml`, runs Scorecard on every push to `main` and weekly and writes each
  check's score and reason into the run's summary (`scorecard_summary.py`), a warning for
  each below 10; `scorecard.yml` keeps uploading SARIF to code scanning and publishing the
  result. The Scorecard badge is in the README. TLS.md no longer says the own TLS stack is
  not the default - it has been since 30 September.
- **`seclume-verify --migrate` prints no password, whatever form the URL writes it in.** The
  translation drops `password=`, but a URL has other places for one, and their contents went
  into the printed configuration: Connector/J's `user:password@host` stayed in the host list;
  its key-value hosts `(host=db,password=...)` too; a braced mssql-jdbc value
  `password={a;b=c}` was split at the `;` and the piece after it was printed as a "not
  translated" property name; an Oracle password with an `@` in quotes became part of the host;
  and a URL no driver here reads was quoted to 30 characters in the error. mssql-jdbc property
  names are read in any case now (`Password=`, `TrustServerCertificate=true` was "not
  translated" instead of named unsafe), and Connector/J's `password1`-`password3` count as
  passwords (`MigrateNeverPrintsAPasswordTest`, 9 tests). The report's URL line masks more
  than `password=` and `secret=` now: a provider's nested `token-value=`, `share.1.value=` or
  `secret-id-value=`, a `user:password@` before the host, `%`-encoded names (`VerifyTest`).
- **Mutation testing for the TLS client, the native plumbing and the pool, and a floor for the
  rest.** `mutation.yml` puts faults into `space.seclume.tls`, `space.seclume.internal` and
  `seclume-pool` as well. `crypto`, `secret`, `field` and `audit` have a floor now, their score
  of 7 November less a point: a pull request whose tests notice fewer faults than that fails
  the job. The notice gives both scores, of the mutants a test ran and of all of them.
- **The database matrix, brought up to date (6 November 2026).** Checked against the official
  images: PostgreSQL (19 is still at rc1), MySQL, MongoDB, Redis, RabbitMQ, Kafka, OpenBao and
  SQL Server were current. MariaDB's 13.1 release candidate joins the matrix, as PostgreSQL's
  does, so that a protocol change shows up before the release; YugabyteDB 2026.1.2.0 becomes
  2026.1.3.0 and CockroachDB 26.2.10 becomes 26.2.11.
- **The differential tests run in CI.** `seclume-diff` - the same values through seclume and
  through pgjdbc, Connector/J, mssql-jdbc and ojdbc - skips without a server, and no CI job
  started one for it: of its test classes CI ran `PgBouncerTest` alone, while TESTING.md and
  SECURITY-QUALITY.md said every pull request. `differential.yml` now runs the whole module
  against PostgreSQL 18, MySQL 8.4, SQL Server 2022 and Oracle Free, on pull requests that
  touch a driver, the core or the harness and nightly; a test that skipped for want of its job's
  server fails the job, and the summary lists per class what passed, failed and was skipped
  (`differential_summary.py`, tested by `test_differential_summary.py`). Found in the third
  review round.
- **`seclume-http` never takes a request body for a head.** The framing that decides where a
  credential may be written read a body as chunked only for `Transfer-Encoding: chunked` with
  one space. A client that wrote `transfer-encoding:chunked`, a tab, or `gzip, chunked` had its
  body taken for none - and a request head inside that body, a document holding a placeholder,
  for the next request's, with the secret written into it. The framing now follows RFC 9112
  section 6 for any spelling and refuses what a server could read another way: a coding after
  `chunked`, two lengths that differ, a length or chunk size that is not digits, a folded line, a
  space before a colon. Found by `HttpFramingModelTest`, a model of HTTP/1.1's framing run over
  random request sequences.
- **Long secrets in a request head.** The HTTP/1.1 rewrite wrote into room for twice the head
  and 64 KB; a head whose secrets came to more - a few JWTs or SAML assertions in headers, a long
  Basic password - ended in an `IndexOutOfBoundsException` out of the socket's `write`. The room
  now grows as the secrets are written, the smaller scope closed and wiped
  (`LongSecretsTest`). Found in the third review round.
- **`seclume-verify --print-pin` no longer logs in.** It connects with `tls=require` -
  encryption that checks nothing, because the server's key is what it wants to find out - and
  then went on to the whole login: the secret read from its provider and sent to whoever had
  answered. A server in the middle got a cleartext password from PostgreSQL's password
  authentication or MySQL's `caching_sha2_password` full path, and an offline-testable proof
  from the rest. The connection now ends with the TLS handshake, before a byte of the protocol,
  on all four drivers and both TLS stacks, SQL Server's TDS 7.4 handshake included
  (`TrustChoice.certificateOnly`; `CertificateOnlyTest`, 6 tests).
- **The boundary to OpenSSL under AddressSanitizer and UndefinedBehaviorSanitizer.** A new
  workflow, `sanitizers`, builds libcrypto with both and runs the tests of the modules that call
  it against that build: a read or write past a buffer seclume handed over, a use after free or
  a double free stops the JVM. `SanitizedOpenSslTest` makes sure the sanitized library is the one
  in use and drives the boundary from eight threads at once; `SanitizerControl`, a read of 64
  bytes of 8, has to be stopped, or the job fails. The first run, locally: `seclume-core`'s
  tests, no report.
- **REVIEWS.md: the code reviews on record.** What the internal reviews of 6 and 7 November
  read, the 22 findings with their severity and the pull request that fixed each, what was found
  sound, the residuals accepted, and where the next review starts. Linked from SECURITY.md and
  AUDIT.md; CONTRIBUTING asks every review fix to be entered there.
- **The pool's tenant isolation, under concurrent borrowers.** `TenantContextConcurrencyTest`:
  six threads borrow from one pool at once, each request for another tenant or for none, some
  running nothing, some setting a value of their own, resets refused now and then. Every borrow
  has to carry its own tenant and nothing else, no connection two holders, no connection whose
  reset was refused lent again, and a connection that cannot take a context is not lent at all.
  Removing the pool's reset of a context that nothing ran with, ignoring a refused reset, or
  lending a connection that could not take the context - each turns it red.
- **The nightly jobs say why they failed.** The fuzz job's constant-time step failed on two of
  four nights with nothing on the run's page but an exit code. Failing tests are now error
  annotations in every nightly job, as in the CI (`surefire_errors.py`, shared with `ci.yml`);
  the constant-time measurements take up to three rounds and call code leaky only when every
  round says so, the negative control seen when one does; and the nightly, benchmark and TLS
  workflows run Maven through `mvnw-retry.sh` too.
- **The admission webhook keeps answering while connections say nothing.** It served on eight
  threads with no limit on how long a request may take: eight connections that opened and said
  nothing - from any pod that can reach the service - held them all, the API server's call
  timed out after its five seconds, and with `failurePolicy: Ignore` every pod created meanwhile
  was admitted without what the webhook adds. Each exchange has a virtual thread of its own
  now, and a request that has not arrived in 10 seconds is closed
  (`sun.net.httpserver.maxReqTime`, unless set; `AdmissionServerTest`).
- **`seclume-verify --split` writes all of its shares or none, and owner-only on Windows
  too.** A split that failed at a later file - one already there - left the earlier shares on
  disk while the tool said "no shares written". On Windows a share took its directory's ACL,
  which in a shared or system directory lets every local user read it; it now has an ACL of its
  owner alone, set before a byte of the share is written. Each file is written through the
  channel that created it, so a link swapped in under its name gets nothing, and the copy of the
  secret, the shares and their text are in locked memory kept out of core dumps, as every secret
  is (`ShamirSharesTest`, 3 tests more).
- **The MongoDB drivers on Windows and macOS against real servers.** `mongodb-platforms` runs
  the core and driver modules' tests against the image's MongoDB 7.0 (Windows) and Homebrew's
  8.0 (macOS) - a standalone and a three-member replica set, TLS required, SCRAM and X.509 -
  started as mongod processes by `mongo_native_fixtures.sh`, as `mongo_fixtures.sh` starts them
  in containers on Linux. Only the load-balanced cluster is left to Linux.
- **LDAP: the placeholder logs in only the application.** Spring Security binds an end user
  over the same socket factory as the application, with what they typed - and the socket
  replaced the placeholder in any simple bind, whatever the name, whichever registered server
  the connection went to. The placeholder was `seclume-ldap-binds-in-native-memory:1`, a
  counter. Typed into a login form, it bound as the service account wherever the user name
  led to the service account's DN; with `authentication=kerberos` it did more: the socket ran
  the service's Kerberos bind and answered JNDI with its success, whatever user was logging
  in. And one registration's password went to another registered server if its placeholder
  was sent there. Now the placeholder is 144 random bits after the prefix, and it is replaced -
  or starts the Kerberos bind - only in a bind as the registration's `user=`, on a connection
  to the registration's host and port; anywhere else it goes out as typed, and the server
  refuses it. An unknown placeholder no longer ends the connection, and a BindRequest whose BER
  lengths run past it is refused rather than read past. `LdapPlaceholderSlotTest` (12 tests,
  without a server; 6 fail on the old socket).
- **Redis: a password a server gives back in an error does not reach the client.** A server
  that does not know a command answers with its arguments: Redis 5 has no `HELLO`, and to
  Lettuce's `HELLO 3 AUTH user password` - the password written in from native memory - it
  says ``unknown command `HELLO`, with args beginning with: `3`, `AUTH`, `user`, `password` ``.
  Lettuce made a `String` of that line, the message of an exception; the login for Jedis did
  the same with a server that does not know `AUTH`. The answers are now followed from the
  connection's first byte, and in the errors among the sixteen that follow a password, the
  password - or the beginning of it where the server cut its line - is replaced by `*` before
  the client reads it; values are never touched (`RespReplyGuard`, `EchoedPasswordTest`,
  `RespReplyGuardTest`). Found in the third review round.
- **An HTTP placeholder's secret goes to one server.** The TLS sockets of seclume-http
  (JGit, Kubernetes, gRPC, Elasticsearch, `SeclumeSslSocketFactory`) wrote the secret into any
  request that carried its placeholder, whatever host the connection went to - and a client
  sends its credentials where it is led: JGit gives the same login to a submodule's host from
  `.gitmodules` and after a redirect. Now a placeholder is bound to the host and port of the
  first request it is written for; on a connection to any other it goes as the placeholder,
  and that server refuses it. Elasticsearch binds it to the URL's nodes, and
  `SeclumeSslSocketFactory.placeholder(spec, servers)` names the servers for a secret several
  take (`PlaceholderServerTest`, 8 tests: HTTP/1.1, Basic, HTTP/2, a cluster, a race of first
  requests).
- **Kafka: the trusted certificates of a JKS or PKCS12 store stay in memory.**
  `SeclumeSslEngineFactory` wrote them - and those of `ssl.truststore.certificates` - to a file
  in the temporary directory, and that file was read again at every connection. A cleaner that
  removed it after its days ended every reconnect, and whoever then wrote a file of that name -
  the directory is everybody's - chose which broker this client trusts with its password. They
  are read once and held (`TrustChoice.ofCertificates`); a PEM trust store named by its path is
  still read at every connection, as `tlsRootCert` is (`TrustStoreInMemoryTest`,
  `TrustChoiceTest`). Found in the third review round.
- **The PostgreSQL and MySQL drivers on Windows and macOS against real servers.** Linux x64
  was the only platform whose CI talked to databases. `postgresql-platforms` and
  `mysql-platforms` run the drivers' tests on Windows (the image's PostgreSQL 17 and MySQL 8.4)
  and macOS (Homebrew's PostgreSQL 18 and MySQL 8.4), over TLS - so the TLS key exchange is
  CNG's and Homebrew OpenSSL's against a real server - then the security gate's group for that
  driver, and fail if a test skipped for want of the server. `LocalDirectTlsTest`'s refusal by a
  server before 17 now asks the server's version first instead of assuming it.
- **RabbitMQ: a Start-Ok that does not add up is refused, and nothing goes out after it.** The
  socket that writes the real password into the client's `Connection.Start-Ok` believed the
  lengths in that frame: a client-properties table or a response longer than the frame - or
  "negative" - ended in an index exception rather than a refusal, and the frame's end octet was
  not looked at. Each length is now checked against what is left of the frame, a refusal closes
  the socket, and the handshake frames are collected in pieces rather than copied once per byte.
  `AmqpStartOkTest` (14 tests) covers the rewrite without a broker: lengths in UTF-8 bytes,
  writes split at every byte, frames before and after the login, and each refusal.
- **Heap-dump redaction finds a password beyond ASCII where a `String` holds it.** A named
  secret was looked for as UTF-8, UTF-16 and Base64 - but a compact `String` of characters up
  to U+00FF lies in a dump as Latin-1, one byte per character: `Grüße` is `47 72 FC DF 65`, not
  its UTF-8. Such a password stayed in the copy, and the check at the end, looking for the same
  encodings, let the copy out as clean. It is looked for as Latin-1 too now - for secrets kept
  off the heap as well, encoded in native memory (`RedactorTest`, `OffHeapSecretsTest`).
- **A MySQL row's cells stay inside the row.** A row is a window onto the receive buffer, and
  the length in front of a cell was believed as it came: the last cell of a text row could run
  into the next packet and come back as its value with the next row's first bytes in it; an
  eight-byte length was cut down to an int and came out negative - which is what NULL looks
  like - or small, which is what a value looks like; a binary row's fixed-length and time cells,
  and its NULL bitmap, were read before anything checked they were there. Every cell is now
  held to what is left of the row, and anything that does not fit is a `Truncated` - a
  connection failure, as the session maps it, not a value (`MyRowBoundsTest`).
- **A checkpoint with field encryption, log masking or a secret watch: taken, and without
  their keys.** `seclume-crac` waits until no secret is open before it lets a checkpoint
  through - but a field key ring holds its data keys (and every column's and blind index's key)
  for as long as it is open, the log masker its HMAC key, a secret watch its key and
  fingerprint. With any of them in use the checkpoint was refused after
  `seclume.crac.quiesceMillis`, every time; and without `seclume-crac` an image held them - the
  data keys outright, and keyed tags that test password guesses offline. Now each wipes what it
  holds before a checkpoint and reads or makes it again at its next use: the ring from its
  providers, which stay open with it (they were closed once the keys were read), a subject's
  ring from its store, the masker and the watch with a new key. The first look of a watch after
  a restore reports a change, since it cannot compare (`FieldKeysCheckpointTest`, 4 tests;
  `SecretWatchTest`, `SecretMaskerTest`).
- **The Maven wrapper's jar from the cache.** The first full flake hunt - `ci.yml` three times
  at once - found no flaky test; its three failures were jobs whose runner could not download
  `maven-wrapper.jar` from Maven Central in three attempts. `mvnw-retry.sh` now keeps the jar in
  `~/.m2/repository`, which setup-java caches, takes it from there when its SHA-256 matches
  `maven-wrapper.properties`, otherwise fetches it from Maven Central or Google's mirror of it
  under the same check, and retries a failure before the build up to three more times with
  growing, jittered pauses.
- **The certificate's address check never asks DNS.** `HostnameMatch` compared an IPv6 host
  with a certificate's iPAddress entries through `InetAddress.getByName`, which parses a
  literal - and sends anything else with a colon in it, such as a host with its port left on
  (`db.example.com:5432`), to the resolver: the name of the host being checked went out in a
  DNS query, against the class's own rule that nothing is looked up. It now parses with
  `InetAddress.ofLiteral`, which takes a literal or refuses (`HostnameAddressTest`).
- **A TLS 1.3 CertificateRequest is read like the rest of the flight.** The client took only
  the request context from it, by the context's own length byte, and checked nothing else: a
  context reaching past the message, an extensions block of the wrong length, bytes after it
  and a request without `signature_algorithms` were all accepted - the TLS 1.2 path read its
  CertificateRequest strictly, this one did not. RFC 8446 section 4.3.2 now holds: an empty
  context during the handshake (`illegal_parameter` otherwise), one extensions block filling
  the message (`decode_error`), a well-formed, non-empty `signature_algorithms`
  (`missing_extension` without one); unknown extensions are ignored, as the RFC asks
  (`CertificateRequestStrictnessTest`).
- **Tests against the mutants PIT left alive in field encryption.** A closed key ring says so
  wherever it is asked and wipes every scope it opened; the providers are closed once read; Base64
  keys at every edge of the alphabet and of the trimmed whitespace; the shortest sealed value, a
  key id using every header byte, an unknown flags byte; prefixes of 1 and 64 characters, the
  characters just outside the digits and the capitals; a rotation that commits with auto-commit
  off, asks for one batch of rows, and keeps to it when the driver returns more.
- **Which Azure endpoint a managed identity asks, under test.** The choice between IMDS (a VM),
  App Service's endpoint and header, and Azure Arc's challenge was made from the process's own
  environment variables only, so no test could reach it, and ten of its conditions survived
  every mutant run. The environment is now a parameter inside the package; the public
  constructors read the process's as before (`AzureManagedIdentityEndpointTest`: every
  combination of the three variables, blank ones, a non-HTTP endpoint, Arc's one identity).
- **seclume-heapcheck dumps a process that refuses JMX.** `--pid` asks for the dump through
  JMX, which runs over RMI; a process whose serialization filter rejects what RMI sends -
  Helidon sets `!*` - refused it (`InvalidClassException: filter status: REJECTED`). The same dump
  is then asked for with this JDK's `jcmd <pid> GC.heap_dump -all`, through the attach mechanism
  alone. `ProcessHeapTest` dumps a JVM started with `-Djdk.serialFilter=!*` and finds in the dump
  the text that JVM holds.
- **Redis: the password goes into AUTH and nowhere else.** The Lettuce integration replaced
  its placeholder with the password wherever the placeholder stood as a RESP bulk string of its
  own - in `SET session:42 <placeholder>` as much as in `AUTH`. The placeholder is the client's
  "password", on the heap, and a heap dump gives it away: whoever had it and could make the
  application store a string of their choosing would have had the real password written into
  Redis in its place, to read back. The rewriter now follows the commands from the
  connection's first byte, across writes split anywhere, and replaces only the password
  argument of `AUTH [user] password` and `HELLO protover AUTH user password`; on anything it
  cannot follow it stops replacing, and the login fails rather than the password going
  elsewhere (`RespPasswordSlotTest`).
- **A Vault transit secret of exactly `max-length` bytes is read.** `provider=vault-transit`
  refused before decoding whatever Base64 decoded to an upper bound above the target plus two -
  and that bound is three bytes above the truth, so a 32-byte data key with `max-length=32` was
  "does not fit". It now refuses early only what cannot fit whatever the padding, and checks the
  decoded length exactly as before. Found by the tests written against PIT's survivors in the
  secret package (`VaultTransitEdgesTest`, `AwsCredentialsParserTest`: STS's XML and the
  container endpoint's JSON read at their edges).
- **Tests against the mutants PIT left alive in the access log.** The entry parser character
  by character and number by number (19 characters, the ends of printable ASCII, escapes), the
  bytes a checkpoint signs, a signature of 4096 hex digits read and one of 4098 not, an Ed25519
  key, an existing empty file and one longer than the 64 KiB window the writer continues from,
  sources described up to 200 characters, the checkpoint timer only with a key and a positive
  interval, on a daemon thread (`AccessLogEdgesTest`).
- **OpenSSL 4 as well as 3.** Homebrew's `openssl` is OpenSSL 4 now (`openssl@4`), and the
  GitHub runner images announce it as macOS 26's default; seclume-core looked only for
  OpenSSL 3. `LibCrypto` now also loads `libcrypto.so.4` on Linux and `openssl@4`'s
  `libcrypto.4.dylib` on macOS, 3 first where both are - the EVP, OSSL_PARAM and decoder calls
  the backends make are OpenSSL 3's current API, which 4 keeps. CI runs the native
  cryptography and TLS tests on macOS a second time on OpenSSL 4.
- **NATS: the password goes into `"pass"` and nowhere else.** The data port replaced the
  first placeholder anywhere in the client's `CONNECT` line. The placeholder is on the heap and
  not a secret; given as the connection's `"name"` - which comes before `"pass"`, and which the
  NATS server logs and shows on its monitoring port - it had the real password written there.
  Now only the value of `"pass"` (or `"auth_token"` for a token) is replaced. The slot search
  and the JSON escaping are `ConnectLine`'s, under test in `ConnectLineTest` (8 tests) without
  the client library.
- **AWS: the session token goes into its header and nowhere else.** With temporary
  credentials the TLS socket wrote the session token where it first found the placeholder's
  prefix in a request head - the request target or any header, an `x-amz-meta-` value an
  application took from its user as much as `X-Amz-Security-Token` - and checked for a second
  one only after it had written the head. The placeholder is on the SDK's heap; whoever had it
  could have had the token written into a header of their choosing, signed as the placeholder,
  refused by AWS and sent back in the error's canonical request. Now only the value of the
  `X-Amz-Security-Token` header is replaced, two such headers are refused before anything is
  written, and the placeholder anywhere else stays as it is (`SessionTokenHeadTest`).
- **Tests against the mutants PIT left alive in the crypto package**, each checked against the
  JDK's own implementation where there is one: DER ECDSA signatures in every length form and at
  every bound, PBKDF2 past 255 output blocks in the Java code, RSA PKCS#1 and OAEP with the
  longest message each padding takes, decrypted by the JDK; DER read at its bounds, EC private
  keys in PKCS#8, SEC1 and PEM of both curves, Shamir's bounds, the Java AES-GCM past 255 counter
  blocks; OpenSSH Ed25519 keys built field by field; and 300 Ed25519 signatures byte for byte
  against the JDK's.
- **SSH: every curve under test, and no signature for another key type.** `JschLoginTest`
  logged in with Ed25519, P-384 and RSA; P-256 and P-521 join them - P-521's signature is the
  one whose DER takes a long length - and new tests check each public-key blob against
  `ssh-keygen`'s `.pub`, every ECDSA signature against the public key once made DER again, and
  RSA's `rsa-sha2-256`/`-512`. `SeclumeJschIdentity.getSignature` asked for another key type's
  algorithm (`ssh-ed25519` of an RSA key, say) threw from JCA; it returns null now, as JSch
  expects of an identity that does not sign that way.
- **A PostgreSQL row has as many values as its result has columns.** The `DataRow` decoder
  took the server's value count as it came. One value too few, and the missing cell kept the
  place and length of the row before - offsets into the same receive buffer - so another row's
  value was handed on as this one's, silently: bob's row with alice's secret in it. A row whose
  count is not the `RowDescription`'s now breaks the connection (`RowColumnCountTest`; two of its
  three tests fail on the old decoder).
- **An Oracle row stays inside its answer.** A TTC row is not framed: it ends wherever the
  lengths of its values say. A row whose last length said more than the answer held reached
  into the bytes the receive buffer had after it, and since the JDBC result takes rows over by
  copying their span from the raw segment, those bytes came back as the end of a value - the
  same shape as the MySQL row fix. A row that ends past its answer is refused as malformed,
  before the handler sees it (`TtcResultTest`).
- **R2DBC: three more kinds of literal left alone.** The placeholder rewriting (`$1`, `:name`
  to JDBC's `?`) read past the end of PostgreSQL's `E'it\'s'` strings, where a backslash
  escapes the quote, and of Oracle's `q'[it's]'` strings, where a quote needs no escape - and a
  `$1` or `:a` after such a quote, inside the literal, became a parameter; and it took the `$1`
  of a PostgreSQL identifier such as `col$1` for one. Each is copied as it is now
  (`PlaceholdersTest`, 6 tests more; 4 fail on the old parser).
- **Examples for Micronaut and Helidon MP** (`examples/micronaut`, `examples/helidon`): an
  application with no seclume code, the pool from `application.yml` or
  `microprofile-config.properties`, the password from Vault. `examples/check-example.sh` starts
  each, searches a heap dump for the password and checks that a configured password stops the
  start without being printed; the `framework-examples` job runs both on every pull request.
  SUPPORTED-VERSIONS.md has a table of the framework versions.
- **SMTP: an address stays inside its command line.** `SmtpConnection.send` wrote the envelope
  sender and recipients into `MAIL FROM:<...>` and `RCPT TO:<...>` as they were. A recipient
  typed into a form with a line break in it - `b@example.com>\r\nRCPT TO:<everyone@...` -
  ended the command and sent the rest as commands of the logged-in session: more recipients,
  or a `DATA` of its own. An address with a control character or an angle bracket is refused
  now, before anything of the message is sent (a `SendFailedException` through Jakarta Mail),
  and `ehlo=` must be one word of printable ASCII.
- **A JWT is checked as it is written.** `SeclumeJwt.verify` decoded each part with the JDK's
  base64url decoder, which also takes padding and a last character whose spare bits are set:
  a signature written so decodes to the same MAC, so one token could be passed as several
  different strings - and a list of used or revoked tokens kept by their string would not
  know it again. Every part must now be base64url as RFC 7515 writes it. A token with a `crit`
  header is refused too: RFC 7515 makes it invalid unless the recipient understands every
  extension listed, and this verifier understands none (`SeclumeJwtTest`).
- **The admission webhook leaves what `envFrom` sets alone.** It added `JAVA_TOOL_OPTIONS`
  (and `SPIFFE_ENDPOINT_SOCKET`) to a container that set neither in `env` - but a container may
  take them from a ConfigMap or Secret through `envFrom`, which the webhook cannot see, and an
  `env` entry wins over `envFrom`: the application's own JVM options were replaced by the
  webhook's. A container with `envFrom` gets the folder and a warning saying what to add, and no
  variable.
- **HTTP: a credential goes into a header, never into the request target.** A credential
  placeholder was replaced wherever it stood in a request head, the request line included -
  HTTP/2's `:path` and `:authority` as well. The client holds the placeholder on the heap, a heap
  dump gives it away, and applications put what their users typed into paths and queries:
  whoever had the placeholder could have had the API key written into a URL, the server's access
  log and every response that echoes the request. The request line and HTTP/2's pseudo-headers
  now go as they are; header lines are rewritten as before (`RequestTargetTest`).
- **The pool puts catalog and schema back when a connection is returned.** It restored
  auto-commit, read-only, the isolation level and the network timeout, but left
  `setCatalog`/`setSchema` where the last borrower took them, and the session reset does not
  cover them everywhere: MySQL's `COM_RESET_CONNECTION` keeps the current database, and a
  foreign driver may have no reset at all. With a schema per tenant, the next borrower got
  another tenant's tables. Now the first `setCatalog` or `setSchema` of a borrow asks what was
  there, and the return puts it back - or closes the connection where there was none to put
  back. A borrow that changes neither costs no question (`CatalogAndSchemaOnReturnTest`).
- **The README starts with the check.** Its first screen now says in two paragraphs what the
  problem is and what seclume is, then gives the one-minute check for any JVM application:
  download `seclume-heapcheck` from Maven Central and run it against a process. The heapcheck
  JAR declares `Enable-Native-Access: ALL-UNNAMED`, so `java -jar` needs no flag and prints no
  warning; `DocumentationTest` keeps the download's version at the latest release.
- **SecretFetch reads responses to the letter.** The HTTP client every secret manager and
  metadata endpoint is reached through skipped the two bytes after a chunk's data without
  looking at them, so a chunk longer or shorter than its size was read from the middle of its
  data on; it now refuses it. A `Transfer-Encoding` other than `chunked` (gzip, or gzip under
  chunked) was read as if chunked, and is refused. And the end of the headers was searched
  from the first byte again after every read: a head sent a byte at a time cost a scan of the
  whole buffer per byte; the search goes on from where it stopped (`SecretFetchStrictnessTest`).
- **An OAuth token is renewed within a day.** The client-credentials token was kept for
  whatever `expires_in` said; seconds times 10^9 overflow a long at 292 years, and an
  `expires_in` near that - a typo, a "never" written as a large number - wrapped the renewal
  time into the past or past the token's real end. At most a day now, at least a second, five
  minutes without one (`OAuthLifetimeTest`).
- **macOS: native cryptography, and a third platform in CI.** seclume-core looked for OpenSSL
  only as `libcrypto.so.3`, the Linux name, so on macOS the TLS key exchange, signing with a
  private key and native AES-GCM and PBKDF2 were not there at all. One lookup (`LibCrypto`)
  now serves every OpenSSL backend: `libcrypto.so.3` on 64-bit Linux, Homebrew's or MacPorts'
  `openssl@3` on macOS, or the absolute path in `-Dseclume.crypto.libcrypto`; what it loads
  must report OpenSSL 3 or later, and macOS's `/usr/lib/libcrypto.dylib` - a LibreSSL stub
  that ends the process loading it - is never tried. Where none is found, every backend says
  what it needs and what was tried. The security gate's core group runs on macOS ARM64 too,
  next to Linux x64 and ARM64 and Windows x64 (`LibCryptoTest`), followed on all three by the
  whole of seclume-core's tests. `HeapCheckTest`'s probe secret is made up per run instead of
  being a constant: on macOS the probe JVMs loaded the test class, and with its class file
  held the "secret" they were never given. macOS has no per-page exclusion from core dumps;
  the gate says so instead of passing quietly.
- **Tests against the mutants PIT left alive in the secret package.** Shamir shares at the edges
  of their format - the longest line, numbers of one to three digits, thresholds and numbers just
  inside and outside their range, the shortest and longest values, hex in either case, a target
  of exactly the secret's length (`ShamirSharesEdgesTest`); secret names, URIs that start with
  `?` or `:`, inline secrets, a scope of one byte filled exactly, a closed scope, a watch whose
  source is unreadable when it starts and one that wipes its scopes on close (`SecretEdgesTest`);
  a Vault renewal of exactly half the TTL kept and one second less replaced, a refused renewal,
  an empty namespace, the token scope wiped when forgotten, replaced or closed
  (`VaultLoginEdgesTest`).
- **`provider=process` with the helper's standard output works, and no local helper or agent waits for ever.**
  Without `{fifo}` in the command, the helper's standard output is the FIFO - and the JVM
  opens that write end itself, inside `ProcessBuilder.start()`, which waits for a reader; the
  reader was opened only after `start()` returned, so the two waited for each other and the
  call never returned. The read end is now opened first, on a thread of its own. And the
  timeout applied only after the FIFO had been read to its end: a helper that failed before
  opening the path it was given, or that never finished, held the caller for ever. A watchdog
  now ends the helper at the timeout and releases the read (`ProcessSecretProviderTest`).
  `provider=unix-socket` had the same flaw: it read until the agent closed the connection,
  with no timeout, so an agent that kept it open after its answer held the caller for ever.
  The whole answer now has to arrive within `timeout-millis` (10 000 by default)
  (`UnixSocketSecretProviderTest`).
- **What the server sent is wiped once it is read.** The TLS record layer opened every record
  into one buffer of its own, and the caller copied the plaintext out - but the buffer kept it:
  the tail of a longer record behind every shorter one, the last record until the memory was
  reused, after close too. A password from Vault or a data key from a KMS travels exactly this
  way, while `SecretFetch` wiped its own copies carefully. The plaintext is now zeroed once the
  caller has taken all of it, before the next record is opened, and on close
  (`OpenedRecordWipeTest`).
- **Helidon** (`seclume-helidon`, new). `SeclumeHelidon` for SE (from `Config`) and
  `SeclumeCdiExtension` for MP (from MicroProfile Config): a `SeclumePool` per
  `seclume.datasources.<name>` - named beans in MP, `default` the default one - and the field
  encryption key ring, built, installed and wiped with the application; a password in the
  configuration stops the start. Tested with a stub driver, inside a Helidon MP container and
  against CI's PostgreSQL with a heap dump.
- **A SCRAM iteration count that wraps is refused.** The count in the server's first message
  was read into an `int` without a bound on its digits: `i=4294971392` came out as 4096 and was
  taken. At most eight digits are read now - more is above the 10 000 000 the count is checked
  against anyway (`ScramIterationTest`).
- **Log lines masked with Log4j 2 and java.util.logging too.** Besides Logback's converters,
  `seclume-logging` has `%redact{...}` for Log4j 2 - what the inner pattern writes, message and
  stack trace, masked, the stack trace written once - and `RedactingFormatter` for
  java.util.logging and `System.Logger`, around any formatter or named in `logging.properties`.
  Both use the installed `SecretMasker`, so `seclume.logging.redact=true` in the Spring Boot
  starter covers them as it does Logback. Tested with a real Log4j 2 configured from XML and with
  JUL handlers, the XML formatter, the logging configuration and `System.Logger`.
- **Jakarta Data, and blind indexes for JPA.** `StringBlindIndex` (seclume-jpa) is the index
  value an entity stores next to a randomized `String` attribute and the search through any
  repository: `find(value, repository::byNameIndex, Patient::name)` asks for every search term of
  the ring and keeps the rows whose attribute matches. `BlindIndex.matches` compares two values
  after the transform, in native memory and without an early exit. `JakartaDataCase` runs
  Hibernate 7.4's Jakarta Data repositories against the four databases; `FrameworkMatrix` has a
  row for them.
- **Ranges over a blind index, as buckets.** `StringBlindIndex.findAny(values, query,
  attribute)` searches for several values in one query - every value's search terms, the rows
  kept that match one - so a range is the buckets it covers: a `prefix(7)` index over ISO dates
  and `findAny(List.of("2026-01", "2026-02", "2026-03"), ...)` for a quarter. There is no
  order-revealing index on purpose; ENCRYPTION.md says why.
- **`PoolConfiguration` refuses every inline secret, and repeats none.** Besides `password=`,
  a URL with `secret=` or `value=` (the keys the drivers refuse at the first login) or a password
  in its user information (`//user:password@host`) is refused when the pool is made, not when
  it first connects. A URL that is not seclume's is named by its scheme alone - before, the
  first 30 characters were quoted, which for `jdbc:mysql://root:<password>@...` was the
  password. `UrlDataSource.toString()` leaves out SQL Server's `;` settings as it did the query.
- **Micronaut** (`seclume-micronaut`, new). Named `SeclumePool` data sources from
  `seclume.datasources.<name>.*` and the field encryption key ring from
  `seclume.field-encryption.*`, from `application.yml` alone; a password in the configuration -
  beside a seclume URL, under `seclume.datasources`, or in the URL - stops the start.
  `PoolConfiguration` (seclume-pool) reads pool settings by the same keys for every framework.
  Tested in a context with a stub driver and against CI's PostgreSQL with a heap dump.
- **Micronaut Data, Helidon MP on a real server, Log4j 2 through the starter, R2DBC under
  contention.** `LocalMicronautDataPostgresTest`: a Micronaut Data JDBC repository saves, finds,
  counts and deletes on seclume's pool against CI's PostgreSQL, and Micronaut's transaction
  manager commits and rolls back on its connection. Micronaut Data wraps every bean that is a
  `DataSource`, the `SeclumePool` bean included, which then failed whoever injected a
  `SeclumePool` with a `ClassCastException`: a listener running after every other hands back the
  pool, and the `DataSource` bean stays Micronaut's proxy. `LocalHelidonMpPostgresTest`: an injected
  `DataSource` logs in, a second named pool keeps its own URL, and the heap holds no password.
  `Log4j2RedactionStarterTest`: `seclume.logging.redact=true` masks Log4j 2 lines through
  `%redact{...}` while the context runs, and stops when it closes. `R2dbcContentionBenchmark`:
  batches of 64 and 512 requests on a pool of 16, seclume beside r2dbc-pool, in a new nightly
  PostgreSQL job that writes every result with its ratio as a notice.
- **Micronaut 5 and Helidon 27, tested beside the versions built against.** The
  `framework-compat` job runs seclume-micronaut's tests on Micronaut 5.2 and seclume-helidon's
  SE tests on Helidon 27 (JDK 27; Helidon 27 has no MicroProfile, so `-Dhelidon.se` leaves the MP
  test out). `microprofile-config-api` has its own version now, as Helidon 27's BOM no longer
  manages it.
- **Field encryption: a key commitment in every value, and R2DBC and MongoDB.** The format
  (unreleased until now, so changed in place) carries HMAC-SHA-256 of header and nonce under a
  second key derived with the column key, checked first: a value opens under the key it was made
  with and no other - AES-GCM-SIV alone does not promise that. 66 bytes of overhead, up from 34;
  the vectors are regenerated by the separate Python implementation. `EncryptedValues`
  (seclume-r2dbc) binds and reads encrypted values over R2DBC; `EncryptedFields`
  (seclume-mongodb-driver) stores them as BSON binary of subtype 0x80 and searches a
  deterministic field with `$in` over every key of the ring.
- **A cryptography bill of materials** (`space.seclume.inventory`, `/actuator/cbom`,
  `seclume-verify --cbom`). `CryptoInventory` records, where seclume does the work, every secret
  a provider read, every field encryption ring, every private key opened in OpenSSL, CNG or a
  KMS, every TLS session on either stack with its key exchange, and every server certificate -
  facts, never values. `CycloneDxCbom` writes it as CycloneDX 1.6, each algorithm with its
  classical and NIST quantum security level and `seclume:quantum-vulnerable` counting what a
  quantum computer would break. CI checks the CBOMs the tests write against CycloneDX's JSON
  schema (ajv, pinned in `.github/ci-tools`).

- **Field encryption in Quarkus, and against an AWS KMS emulator.** `seclume-quarkus` builds the
  key ring from `seclume.field-encryption.keys.<n>.*` and `.primary` at start-up, as a
  `@Singleton` `FieldKeys`, installed for the JPA converters and wiped at shutdown; the library's
  `field` and `inventory` packages are initialised at run time in a native image, like the rest.
  CI's brokers job runs `provider=kms-decrypt&kms=aws-kms` against moto: a data key made by
  `Encrypt`, opened by a signed `Decrypt`, an altered ciphertext refused.
- **Field encryption in JPA entities** (`seclume-jpa`, new). `EncryptedStringConverter` and
  `EncryptedBytesConverter` - one small subclass per column, which names it and its mode -
  encrypt a `String` or `byte[]` attribute; JPQL `=`/`in` and derived queries on a
  deterministic attribute work, because the parameter is converted like the attribute.
  `Sealed` (seclume-core) is an attribute type that stays ciphertext in the entity:
  `column.seal(...)` from native memory, `column.open(sealed, target)` into it, and
  `SealedConverter` maps it (`@Convert`, or `autoApply` when listed with the entities). Converters take
  the ring `FieldKeys.install` made available, at their first value.
- **Key rotation for encrypted columns, as a job.** `ColumnRotation` moves a table's encrypted
  columns onto the ring's primary key in batches, one transaction each, resumable from the last
  id, writing a value back only if it is still the one it read - a row the application changed
  meanwhile stays as written and is counted as a conflict. `census()` says how many values are
  under each key; a listener gets the progress after every batch. Run against all four
  databases in `EncryptedColumnContract`.
- **The key ring from `application.properties`**: `seclume.field-encryption.keys.<n>.*` - a
  provider's settings under each key's number, or one `uri` - and
  `seclume.field-encryption.primary`. The starter builds the ring, installs it and wipes it
  when the context closes; a key that cannot be read stops the start.
- **`provider=kms-decrypt`**: a data key the cloud opens - AWS KMS `Decrypt`, Cloud KMS
  `decrypt`, Azure Key Vault `unwrapKey` (`kms=aws-kms|gcp-kms|azure-key-vault`, and
  `vault-transit`), with the services' own credentials as for signing keys and the answer's
  Base64 (Key Vault's Base64url) decoded off the heap.
- Tests: Hibernate 7.4 on PostgreSQL, MySQL/MariaDB, SQL Server and Oracle with a generated
  schema, ciphertext-only storage, a JPQL query and unique constraint on a deterministic
  attribute, `in`, NULLs, an update, a `Sealed` token as a query parameter and a heap dump in
  which the sealed token and the key are not and the `String` attribute is
  (`JpaFieldEncryptionCase`, required by the framework gate); the converters alone
  (`ConvertersTest`); the starter's ring, its
  installation, wiping and every misconfiguration (`FieldEncryptionAutoConfigurationTest`);
  the three services against stand-ins (`KmsDecryptSecretProviderTest`).

- **Field encryption: columns the database cannot read** (`space.seclume.field`, in
  seclume-core). `FieldKeys` holds a ring of 256-bit data keys in locked native memory, read
  from any provider; `EncryptedColumn` encrypts a column's values in the application with
  AES-256-GCM-SIV (RFC 8452) - randomized, or deterministic so that `where ssn = ?`, a unique
  index and a join still work (`searchTerms`). Each column has its own key (HKDF over its name
  and mode), a context can bind a value to its row, and rotation runs while the table is in
  use (`needsReencryption`, `reencrypt`, the plaintext in native memory on the way). Values
  are bound with `setBytes` and read with `getBytes`, so the format is the same on every JDBC
  driver; `set`/`readInto` keep the plaintext off the heap, `setString`/`getString` are for
  data that is a String anyway. `AesGcmSiv` is new in `space.seclume.crypto`, built on
  seclume's constant-time AES and GHASH. See [ENCRYPTION.md](ENCRYPTION.md).
- **`provider=vault-transit`**: a secret Vault's (or OpenBao's) transit engine encrypted -
  field encryption's data key, made by `transit/datakey/wrapped` - decrypted there on every
  read, with Vault's Base64 answer decoded off the heap. The ciphertext stands in the
  configuration; the token needs `update` on `transit/decrypt/<key>` and nothing else.
- **Tests for both**, in the release gate: all 202 Wycheproof AES-GCM-SIV vectors; the format
  pinned against vectors from an independent Python implementation; thousands of random rings,
  columns and values (`FieldEncryptionPropertyTest`); coverage-guided fuzzing of stored values
  and of AES-GCM-SIV (`EncryptedValueFuzzTest`, in `parser-fuzz` and the nightly run); all four
  databases with ciphertext-only storage, a unique index on a deterministic column, a rotation
  in use, copied and tampered values refused and a heap dump without the value or the key
  (`LocalEncryptedColumnTest`, from the TCK's `EncryptedColumnContract`); Vault and OpenBao
  with a token that may open one key and no other (`LocalVaultTransitFieldKeyTest`).

- **Tests that skipped in CI without anybody noticing now run.** Eighteen of the MySQL driver's
  tests looked for the server on port 3307, a developer's second server, and skipped in the
  mysql job, whose server is on 3306; they run there now. The Spring Data, Spring JDBC,
  entity-shape and Hibernate-edge suites of seclume-spring-test - four databases each - ran in
  no job at all; they run in the four database jobs. `require_servers.py` fails a database job
  in which any test skipped because it did not find that job's own server or its password
  file. The README's version table says what CI runs on every pull request.
- **Flight Recorder recordings redacted like heap dumps.** `heapcheck --dump app.jfr` checks a
  recording and `--redact app-redacted.jfr` writes a copy without its credentials; `--redact-dir`,
  `--watch` and the starter's folder watch take `.jfr` files as well (`.redacted.jfr`). A
  recording names its own secrets: values of environment variables, system properties and
  arguments whose names say password, secret, token or key are looked for without being named,
  reported by name only. Occurrences are masked in place, so chunks and offsets stay as they
  were, and the copy is walked chunk by chunk and parsed by `jdk.jfr.consumer.RecordingFile`
  before it is let out. `Recordings` in seclume-heapdump; tested with recordings of real JVMs.
- **A secret nobody holds alone: `provider=shamir`.** `seclume-verify --split "<secret uri>" k n
  <directory>` splits a secret into `n` Shamir shares (GF(2^8), table- and branch-free), any `k`
  of which give it back; each is a line `seclume-share-1.<split>.<k>.<x>.<value>.<crc>` in an
  owner-only file. `provider=shamir` reads `share.1.*` … `share.n.*`, each through a provider
  of its own, until it has `k`, passing over the ones that cannot be read and refusing the ones
  that are wrong - a typo (CRC-32), another split, a duplicate, or a combination whose shared
  SHA-256 check does not match. All of it in native memory. Tests: a known answer from an
  independent implementation, every `k`-of-`n` choice, perfect secrecy below the threshold
  shown exhaustively, every single-character change refused, a fuzz target on the format.
- **SPIFFE rotations as they happen, and federation.** seclume-keys' SPIFFE key manager keeps
  the Workload API's `FetchX509SVID` stream open (`SpiffeWorkloadApi.watchX509Svids`): an SVID
  or bundle the agent pushes is taken at once, the stream reopened when it breaks, the HTTP/2
  window reopened as it is read; the look at 55% stays as a fallback, and a replaced SVID that
  arrives late is not taken back (`stream=false` turns the stream off). The bundles of
  federated trust domains (`federated_bundles`) come with each SVID, and a peer is checked
  against the CAs of its own ID's trust domain - an SVID from another domain's CA claiming
  this one is refused. `FakeWorkloadApi` serves each call on its own thread, keeps streams
  open, pushes, ends streams and sends federated bundles.
- **A crypto policy, and what a quantum computer would break.** `CryptoPolicy` checks the
  inventory against rules - RSA and EC key sizes, TLS version and forward secrecy, the ML-KEM
  hybrid, certificate lifetimes, forbidden signatures and algorithms, where secrets and data
  keys may come from, quantum-vulnerable assets: from `seclume.crypto-policy.rules.*` at
  start-up (`on-start=warn|fail`) and in the `cryptoPolicy` health contributor, and in a
  pipeline with `seclume-verify --policy` on a CBOM or a connection. `--cbom-diff` compares two
  CBOMs and fails on a step back; `.github/actions/crypto-policy` does both in a GitHub job
  summary. `QuantumReadiness` (`/actuator/quantum`, `--quantum`) sorts what breaks by the
  threat - harvest-now-decrypt-later key exchanges first, then signatures, then AES-128 - with
  the replacement and how to get there. `CbomReader` reads seclume's CBOMs back; the CBOM
  carries `seclume:algorithm`, `seclume:bits` and `seclume:expires` for that.
- **Log lines with the application's secrets masked** (`seclume-logging`, opt-in with
  `seclume.logging.redact=true`). `SecretMasker` finds a secret - itself or its Base64 - in a
  message or stack trace and writes `[redacted:<label>]`, keeping no secret: each is held as a
  rolling fingerprint and an HMAC-SHA-256 tag keyed with random bytes in locked native memory,
  and a heap dump test shows no copy is left. Logback converters for `%msg` and `%xEx`; the
  starter looks for every data source's password and `seclume.heapdump.secrets`, read again
  every `seclume.logging.refresh-interval`.
- **An access log nobody can quietly rewrite** (`space.seclume.audit`). Every secret a provider
  is asked for, every field encryption ring and every private key opened is an entry - facts,
  never values - in a JSON-lines file whose entries are chained by SHA-256 and whose head is
  signed at intervals with a KMS or local key (`seclume.audit.file`, `.checkpoint-interval`,
  `.signing-key.*`). `seclume-verify --audit-verify` finds changed, removed, swapped and
  slipped-in entries and re-hashed chains; `SeclumeAccessLogExporter` copies every entry to
  OpenTelemetry, where a cut-off tail shows. CI checks a signed log with an independent
  implementation (hashlib and openssl) and that it refuses forgeries.
- **Keys in AWS KMS, Google Cloud KMS and Azure Key Vault** (`kms=aws-kms`, `gcp-kms`,
  `azure-key-vault`), next to Vault transit and everywhere it goes: JDBC client certificates,
  key managers, Spring SSL bundles, Tomcat. The hash is made here and signed there - AWS with
  SigV4 and `MessageType DIGEST` (the secret key in native memory, workload roles taken), Cloud
  KMS by the key's one algorithm, Key Vault's r and s turned into DER, its version pinned when
  opened. The AWS request signing is now shared with Secrets Manager (`AwsJsonCall`).
  `FakeKms` answers as all four services.
- **Crypto-shredding: a key per subject** (`SubjectKeys`, `SubjectKeyStore`). Every customer,
  patient or tenant gets a data key of its own, stored wrapped by the ring in a two-column table;
  `shred(subject)` deletes it, and every value of theirs - in any table, index, replica or export -
  opens nothing again. Backups of the key table end with the ring key that wrapped them, which a
  rotation retires. Tested in memory and against the four databases.
- **Tomcat serves `vault-pki=` and `spiffe=` bundles.** `seclume.server.ssl.bundle` names any
  bundle now; for the two that renew their certificate themselves Tomcat shares the bundle's key
  manager, so a renewed certificate is served from the next handshake on.
  `seclume.server.ssl.client-auth` (`none`, `want`, `need`) makes the connector ask for a client
  certificate - checked by the trust domain's bundle for SPIFFE, which is mutual TLS between
  workloads. `SeclumeTomcat.enableHttps(connector, keyManager, trustManager, clientAuth)` does
  the same without Spring. Tested with an embedded Tomcat, a SPIFFE agent stand-in and a rotated
  SVID.
- **SPIFFE JWT-SVIDs as a secret provider** (`provider=spiffe-jwt&audience=...`): a bearer token
  for an audience from the Workload API's `FetchJWTSVID`, written from the agent's socket
  through native memory into wherever it is sent - HTTP clients, Kafka's OAUTHBEARER,
  PostgreSQL 18's `oauth` login - never a `String`; its `exp`, decoded in native memory, is
  reported as the credential's end. `SpiffeWorkloadApi.fetchJwtSvid`; `FakeWorkloadApi` answers
  `FetchJWTSVID`.
- **Keys that never leave a key management service** (`kms=vault-transit`, opt-in). A key in
  Vault's or OpenBao's transit engine signs there: the message is hashed here, only the hash is
  sent, and the process holds the public half and a token - nothing a dump could take for the
  key. `KmsSigningKey` (core) is a `PrivateSigningKey`, so it works wherever one does:
  `clientKey-kms=` for a database connection's client certificate on seclume's TLS, `kms=` in
  place of `provider=` for seclume-keys' key managers and Spring SSL bundles,
  `CertificationRequest` (now also P-384 with SHA-384 and RSA) and `VaultPkiIssuer.certify(key)`
  for its certificate. Opening it reads the public half and verifies one signature; the key
  version is pinned. Each signature is a `space.seclume.RemoteSignature` event. Tested against
  `FakeKms` (seclume-tck) and, in CI, by a PostgreSQL login with a transit key certified by
  Vault's and OpenBao's PKI.
- **Blind indexes: searching encrypted columns with less said** (`FieldKeys.blindIndex`).
  HMAC-SHA-256 of the value - or its digits, its first or last characters, case folded - under a
  key of its own, cut to a chosen number of bits, stored in a numeric column: a search returns
  candidates that share the index value, the application keeps the matches. `bitsFor` sizes it
  for a table, `searchTerms` covers a rotation. Known answers from an independent implementation;
  run against the four databases.
- **A Kubernetes admission webhook** (`seclume-admission`). Pods annotated
  `seclume.space/redact-dumps: "true"` get an `emptyDir` for heap dumps, the JVM options that write
  there (as `JAVA_TOOL_OPTIONS`, or `JDK_JAVA_OPTIONS` when the pod sets the first), and a sidecar
  running `seclume-heapcheck --watch` as the application's user, with the volumes in
  `seclume.space/secret-volumes` searched as well; `seclume.space/spiffe: "true"` mounts the SPIFFE
  Workload API socket and sets `SPIFFE_ENDPOINT_SOCKET`. The webhook never refuses a pod, never
  repeats a value of the pod's in its patch, and changes nothing on a second pass. Its TLS key
  stays in native memory and is taken up again when renewed. Image, manifests and an install
  script in `seclume-admission/deploy`; tested on kind with an application that runs out of memory.
- **A Helm chart for the admission webhook** (`seclume-admission/helm/seclume-admission`). It
  supports three TLS modes:
  - a CA the chart makes on install and keeps across upgrades;
  - cert-manager, with its CA injector setting `caBundle`;
  - an existing secret.

  The defaults are two replicas with a PodDisruptionBudget, `failurePolicy: Ignore`, opt-in
  namespaces, and a non-root pod with a read-only root file system. CI lints the chart,
  renders it in each mode and installs it on kind. There it switches from the chart's CA to
  cert-manager and checks after each step that pods are still mutated.
- **Field encryption for Kafka, Redis and Elasticsearch.** `EncryptingSerializer` and
  `DecryptingDeserializer` (seclume-kafka) encrypt record keys and values per topic, bound to it;
  `EncryptedCodec` (seclume-redis) encrypts Lettuce values, and keys if asked; `EncryptedDocument`
  (seclume-elasticsearch) encrypts chosen fields of a document, deterministic ones searchable by a
  terms query through a rotation. The same ring and format as the database columns; tested
  against a real broker, Redis and Elasticsearch in CI.
- **Certificate gauges through OpenTelemetry.** `seclume.certificate.expiry` (seconds) and
  `seclume.certificate.renewal.failing`, attributed `bundle`, as OpenTelemetry gauges -
  `SeclumeCertificateInstruments` in seclume-opentelemetry, and in the starter with
  `seclume.metrics.opentelemetry=true` for every SSL bundle seclume-keys keeps current (Vault
  PKI, SPIFFE, reloading files) - the counterpart of the Micrometer meters of the same names.
- **Prepared for an external review.** `THREAT-MODEL.md` goes through the attackers seclume
  defends against and those it does not, with the test that proves each defence. `AUDIT.md`
  lists the cryptography implemented here and why, the decoders of hostile input with their fuzz
  targets, and the open questions. New fuzz targets cover the SPIFFE agent's answers and KMS
  answers, and a seeded sample covers broken heap dumps. CI now runs a minute of Jazzer per
  hostile-input decoder on every pull request. Fixed on the way: a broken heap dump could make
  attribution allocate up to 2 GB from a record length; heapcheck's HPROF scanner ended broken
  dumps in unchecked exceptions; an unreadable SVID key from a SPIFFE agent surfaced as an
  `IllegalArgumentException`; a protobuf length near 2^63 in its answer wrapped a bounds check, and a
  federated bundle for no trust domain threw the wrong exception. Each now ends in an `IOException`.
- **`kubectl seclume redact <pod> -o <file>`**: a heap dump of the pod's JVM for a memory leak or
  a support case, redacted inside the pod - named secrets, the shapes and their echoes, checked
  again there - and only the copy copied out, owner-only, never over a file; a copy that does
  not come out clean stays in the pod and the command exits 2. The kind CI job checks the
  copies with the credential itself.
- **SPIFFE X.509-SVIDs with the key off the heap.** `SpiffeWorkloadApi` (core) calls the
  Workload API's `FetchX509SVID` over the agent's Unix socket with a small HTTP/2 client of its
  own - no gRPC or Netty needed - reads the answer into locked native memory and parses it
  there, the PKCS#8 key going straight into OpenSSL or CNG. `SeclumeKeys.spiffeSslContext` /
  `spiffe` / `spiffeKeyManager` (seclume-keys) give mutual TLS between workloads, the trust
  domain's bundle as the trust and `peer-ids` as the allowed SPIFFE IDs;
  `seclume.ssl.bundles.<name>.spiffe` makes it a Spring SSL bundle; `clientCertSpiffe=true`
  presents the SVID as a database client certificate on seclume's TLS. Rotated SVIDs are taken
  up from the next handshake on, listed (kind `spiffe`), graded and metered like Vault PKI
  certificates. `FakeWorkloadApi` (seclume-tck) is a stand-in agent for tests. The renewal of
  JDBC client certificates is shared by Vault PKI and SPIFFE (`RenewingClientIdentity`).
- **The application's own secrets are redacted from its dumps - searched for off the heap.**
  `/actuator/heapdump` and the OOM-dump redaction look for every data source's password and
  `seclume.heapdump.secrets.<label>.*` (a secret provider's settings) as well as the shapes:
  each provider writes into locked native memory, the patterns (UTF-16 both ways, Base64) are
  built there (`OffHeapSecrets`, seclume-heapdump), the dump is searched in native windows, and
  everything is zeroed afterwards - a value of no known shape that leaked into a `String` goes,
  and no new copy of any secret is made. `NoSecretInHeap` proves the last part in the tests.
- **A database login by a Vault certificate alone** (`clientCertVaultPki-` settings, every
  driver on seclume's TLS stack). The client identity generates a P-256 key in OpenSSL or CNG,
  has Vault's `pki/sign/<role>` sign a request for it, presents the certificate - PostgreSQL's
  `cert` method, MySQL's `REQUIRE SUBJECT` - and renews it with a new key before it ends; a
  handshake under way keeps the key it began with. `VaultPkiIssuer` (core) now issues for both
  this and seclume-keys' key manager, and `CertificationRequest` moved to core. Tested with
  real TLS 1.3 handshakes against a stand-in Vault and in CI by logging into PostgreSQL with a
  certificate from Vault's and OpenBao's PKI.
- **Heap dumps from an `OutOfMemoryError` are redacted where they land.**
  `seclume-heapcheck --redact-dir <dir>` (once) and `--watch <dir>` (a sidecar) redact each
  finished dump - it ends with HotSpot's `HEAP DUMP END` record and has stopped growing - into
  `<name>-<time>.redacted.hprof` beside it and delete the original; one that cannot be made
  clean is kept and reported once, or deleted with `--delete-unredactable`. The Spring Boot
  starter watches the JVM's own `HeapDumpPath` (`seclume.heapdump.oom.*`), so a dump from
  before a restart is redacted once the application is up. In `seclume-heapdump` as
  `DumpFolder`; tested on hand-written and real HotSpot dumps, with a watcher process fed a
  dump while it runs.
- **Certificates that renew themselves are visible before they end.**
  `SeclumeKeys.managedCertificates()` lists every open Vault-PKI or file-reloading key manager
  with subject, validity, next renewal, generations and the last failure; `/actuator/seclume`
  shows them under `certificates` with a grade (`SeclumeAssessment.ofCertificate`: a
  self-renewing certificate judged by its own lifetime - warning when a renewal fails or is
  overdue, critical with a tenth of its life left - one on disk in days); the meters
  `seclume.certificate.expiry` and `seclume.certificate.renewal.failing` per bundle; and the
  Flight Recorder events `space.seclume.CertificateRenewal` (each issue and renewal) and
  `space.seclume.HeapDumpRedaction` (each redaction, with its counts or why it failed). A
  Vault-PKI bundle is named after itself (`name=`).
- **`kubectl seclume heapcheck <pod>`** (`seclume-heapcheck/kubectl/kubectl-seclume`): the
  check runs in an ephemeral container beside the application's JVM, the dump stays in the
  pod and is deleted there, and only the report comes out - Markdown, JSON or SARIF on stdout,
  the check's exit code as the command's. For it, `seclume-heapcheck --in-target` reads the
  secret files and the dump through `/proc/<pid>/root` while reports name them as given, and
  `--dump-dir` says where the process writes its dump. Tested end to end in CI on a kind
  cluster: a leaking, a clean and a token-holding JVM running as an unprivileged user.
- **`/actuator/heapdump` serves a redacted copy** (`SeclumeHeapDumpWebEndpoint`). The starter
  puts it in the place of Boot's endpoint: the dump is taken as before, every credential of a
  known shape and its copies and parts are overwritten by `seclume-heapdump`, String hashes
  cleared, the copy checked again, and only the copy served; the dump itself is deleted first.
  A dump that cannot be made clean is a 500, never the original. `seclume.heapdump.ignore`
  leaves detectors out (an unknown one stops the start), `seclume.heapdump.redact=false`
  restores Boot's endpoint. Tested on a dump of the test JVM itself with a token planted in it.
- **Client certificates from Vault's PKI with the key never off OpenSSL**
  (`SeclumeKeys.vaultPkiKeyManager`, `vaultPkiKeyManagerFactory`, `vaultPkiSslContext`; Spring:
  `seclume.ssl.bundles.<name>.vault-pki`). A P-256 key is generated in OpenSSL or CNG
  (`PrivateSigningKey.generateP256`, the scalar copied only within native memory), a PKCS#10
  request is signed with it there, and `pki/sign/<role>` returns the certificate - Vault never
  has the key, and no JSON answer carries it. Renewed with a new key at two thirds of the
  lifetime, retried while the old certificate holds; generations keep their aliases
  (`RotatingKeyManager`, now shared with the file-reloading key manager). The Vault token from
  the same logins as `provider=vault` (`SecretProviders.vaultToken`, now public). Tested with a
  stand-in that verifies the request and signs with `openssl`, an mTLS handshake, and in CI
  against Vault's and OpenBao's PKI engines.
- **`seclume-heapcheck --redact <copy.hprof>`**: a copy of a heap dump that can be handed on.
  Every occurrence of the named secrets (UTF-8, UTF-16 both ways, Base64; binary ones as
  bytes) and, with `--discover`, the value of every credential of a known shape is
  overwritten with `*` in its own encoding or with zeros - and then its echoes: the same
  value, a JWT's segments, a key's lines, a token's body without its prefix, wherever else
  they lie without a shape to be found by. Nothing moves, so the copy opens in any analyser;
  the `hash` of every `String` whose text went is cleared. The copy is owner-only, renamed
  into place, never over an existing file, and searched again before that: anything left
  and it is deleted, exit 2. Discovery, attribution and redaction move to the new
  dependency-free module **`seclume-heapdump`** (`space.seclume.heapdump`), which
  `seclume-heapcheck` uses; tested byte for byte on hand-written dumps, across read-window
  edges, and on real dumps of a process with named and unnamed credentials.
- **The Vault provider logs in with the cloud's identity**: `auth-method=aws` (iam type),
  `gcp` (gce type) and `azure`. AWS signs an `sts:GetCallerIdentity` request with the workload's
  role (`aws-credentials=instance|container|web-identity`) or a key pair, and the secret access
  key, the session token, the signature and the base64 header document Vault replays are all
  built in native memory - the signed request is a fifteen-minute credential of its own;
  `aws-iam-server-id` ties it to one Vault. GCP sends the VM's identity token in full format
  for audience `http://vault/<role>` (`GcpMetadataSecretProvider.fullIdentity`); Azure the
  managed identity's token with subscription, resource group and VM or scale set name, from
  IMDS once or configured. `VaultLoginBody` assembles every login's JSON off the heap. Tested
  against stand-ins for Vault and the metadata services, the AWS signature against an
  independent SigV4 implementation, and the AWS login in `VaultLoginHeapTest`, whose fake
  Vault checks the signature as AWS would: key, session token, Vault token and password
  absent from the heap.
- **OpenBao in CI pinned to 2.7.2** instead of the moving `2` tag.
- **`seclume-heapcheck` says what holds a finding** (`Attribution`). Every match in the dump
  file, named or discovered, is followed to the `byte[]` or `char[]` it lies in, through a
  `String` where there is one, to the instance field, static field or object array that keeps
  it - "String in com.acme.Config.apiKey" rather than a byte offset - or reported as
  `unreferenced` garbage or `outside any object`. In all three report formats (`heldBy` in
  JSON), class and field names only; three windowed passes, so dumps past 2 GB work;
  `--no-attribution` to skip. Tested on hand-written HPROF files for every holder kind with 4-
  and 8-byte ids and records across the read window, and on a real dump.
- **Discovery in the CI tools.** `compare.py` compares `--discover` results by detector -
  `new`, `persistent`, `resolved`, `not_checked`, `more_values` - with an ignored or skipped
  detector counting as not checked, never as fixed; a discovery-only report is a valid scope.
  The GitHub Action takes `discover` and `ignore`, and `secret-directory` becomes optional
  with `discover`. The `heapcheck-action` job adds a clean run, a negative control and an
  ignored detector with discovery on.
- **The Vault provider logs in by itself** (`VaultLogin`). `auth-method=kubernetes`, `jwt` or
  `approle` replaces the token file a Vault Agent had to keep fresh: the pod's
  service-account token, any JWT the mount trusts, or an AppRole secret id goes into the
  login request from native memory, and the client token that comes back is held off the
  heap, renewed halfway through its TTL, replaced by a new login when Vault will not renew it,
  and revoked when the provider closes. Since Vault revokes a lease with the token that
  created it, the token's end now bounds `credentialsValidUntil()`, and a credential of a
  replaced token is fetched again instead of renewed. A 403 gets one new login before the
  provider gives up. `VaultLoginHeapTest` proves the JWT, the token and the password stay
  off the heap, with a negative control; the CI fixture logs in by AppRole and JWT against a
  real Vault and, with the same fixture, against OpenBao. `JsonOff.bool` reads `renewable`.
- **`seclume-heapcheck --discover`: credentials nobody named.** Every run of printable text in
  a dump - single bytes and UTF-16 in both byte orders - is held against 17 credential
  shapes (`--list-detectors`): PEM private keys, JWTs, AWS, Vault/OpenBao, GitHub, GitLab,
  Slack, Stripe, Google, npm and AI-provider keys, Azure Storage keys and SAS signatures,
  passwords in URLs, `Authorization` values. Reports say which kind, how many distinct values,
  how often and where - never a value or a hash of one; JSON gets a `discovery` object with
  its own verdict, so the existing `verdict` and `compare.py` are unchanged; SARIF one rule per
  detector. `--ignore <detector>` leaves one out. Tested on synthetic dumps across window
  edges and encodings, on a real process holding four kinds, and on a plain JVM, which must
  come out clean.
- **The login methods a server may ask for, restricted.** The method is the server's choice;
  until now the drivers answered whatever they were asked. `requireAuth` for PostgreSQL
  (libpq's `require_auth`, also accepted under that name) lists the methods allowed -
  `scram-sha-256`, `gss`, `oauth`, `password`, `md5`, `sspi`, `none` - or, negated, the ones
  refused: `requireAuth=!md5,!password`. `disabledAuthenticationPlugins` for MySQL and MariaDB
  (Connector/J's option) names plugins a login may never use, `mysql_native_password` above
  all. A refused method is refused before anything is computed or sent for it; an unknown name
  is a configuration error, not an exclusion that excludes nothing. Both are on the
  `DataSource` as well.
- **Small server keys can be switched off for the own TLS stack too.** It leaves path
  validation to the JDK, so `jdk.certpath.disabledAlgorithms` (for example
  `RSA keySize < 2048`) applies to it as to JSSE; `KeyLengthPolicyTest` proves it in a JVM
  started with that policy. TLS.md says which key sizes the stack uses and how to raise the floor.

- **OpenTelemetry metrics without Micrometer** (`seclume-opentelemetry`). `SeclumeMetrics.start`
  turns the drivers' Flight Recorder events into OpenTelemetry instruments with the starter's
  names and attributes (histograms in seconds), and `SeclumePoolInstruments.observe` reads a
  pool under the semantic conventions for connection pools (`db.client.connection.*`). Depends
  on `opentelemetry-api` alone; nothing is measured until started.
  In the Spring Boot starter, `seclume.metrics.opentelemetry=true` starts it through the
  application's `OpenTelemetry` bean and observes every configured pool.

- **A release fits Maven Central's 1,000 files.** The central plugin makes MD5 and SHA-1
  checksums only (`<checksums>required</checksums>`), no longer SHA-256 and SHA-512 as well; the
  signatures get none, and `.mvn/maven.config` says the same for deploys through Maven Resolver
  (`aether.checksums.algorithms=SHA-1,MD5`). A jar module now adds 20 files to the bundle instead
  of 30: 0.13.1 had 1,056, the next release with today's modules has 744 instead of 1,116. CI
  counts the bundle from the poms on every pull request (`.github/scripts/central_bundle.py`)
  and fails at 1,000. Internal modules (benchmarks, proofs, test harnesses) stay out of the
  deployment as before; `seclume-tck` stays in, because it is for users' own tests.

- **Getting started in five minutes** (`examples/getting-started`). A Spring Boot
  application whose database password comes from Vault over HTTPS, with `setup.sh` for
  PostgreSQL and Vault in Docker. `compare.sh` runs it twice, the usual way (HikariCP, pgjdbc,
  the password from the environment) and with seclume, and has heapcheck search a heap dump of
  each. CI runs the example against every commit and requires the usual way to leak the
  password and seclume not to.
- **Tested against the current server releases.** CI now runs the drivers against:
  - PostgreSQL 19 RC1, besides 15 and 18;
  - MySQL 9.7 LTS and 26.10, besides 8.4;
  - MariaDB 12.3 LTS and 13.0, besides 11.4;
  - SQL Server 2025, besides 2022;
  - MongoDB 9.0, besides 8.0.

  Images that had fallen behind were brought up to date:
  - CockroachDB 24.1 to 26.2, YugabyteDB 2024.1 to 2026.1;
  - Vault 1.20 to 2.0, the Kafka broker 4.1 to 4.4, HAProxy 3.0 to 3.4;
  - RabbitMQ 3.12 (Ubuntu's package) to 4.4 in a container.

  SUPPORTED-VERSIONS.md says which versions CI covers; it claimed SQL Server 2025 before CI ran it.
- **A release gate for the security tests.** `.github/security-gate.json` names the 33
  tests that carry seclume's security claims, by CI job. `security_gate.py` gives each of them
  PASS, FAIL, SKIPPED, INCONCLUSIVE or NOT APPLICABLE from the job's reports. Only PASS and NOT
  APPLICABLE let the build through, so a skipped or missing security test fails it. The gate
  runs in the core job and the four database jobs. The new `security-platforms` job runs the
  core group on Linux ARM64 and Windows x64, which CI had never run before.
  `SECURITY-VERIFICATION.md` ties every claim to its test, method, result, limits and platform,
  including what each platform protects. `TEST-STRATEGY-REPORT.md` records the state before and
  after, the defects found, the remaining risks and a rating.

## [0.13.1] - 2026-10-21

- **Fixed: `seclume-heapcheck` shipped the TCK's fuzz harness** - its classes and the
  scripted transport registered as a `TransportProvider` service. Only a URL asking for
  `transport=scripted` reached it, and without a script it refused, but test code has no
  place in the tool. The shade plugin now leaves `space/seclume/tck/fuzz` and the service
  entry out.
- **On Maven Central** from this release on, as well as GitHub Packages. `-Prelease,central deploy` uploads the bundle to the Central
  Portal, which validates it and waits for "Publish" there (`autoPublish=false`). The modules
  that skip deploy are left out. `seclume-quarkus-deployment` got its description, the one
  piece of required POM metadata that was missing.

## [0.13.0] - 2026-10-21

- **Faster: a MongoDB cursor reads its documents once** (`OpMsg`, `Bsons`). The documents of
  `firstBatch` and `nextBatch` used to become a `BsonDocument` tree first and were then decoded
  again into the application's type. Now they stay as bytes in the reply (a `RawBsonDocument`
  each, without a copy) and are decoded once. A find of 1000 documents: 1281 to 1079 µs, the
  official driver 1039 µs (the benchmark host, before and after in one session).

- **Fixed: Oracle never checked the server's proof of the password.** The answer to O5LOGON's
  second stage carries `AUTH_SVR_RESPONSE` - `SERVER_TO_CLIENT` encrypted under the combo key,
  which only a server that knows the password can derive. Nothing looked at it, so whatever
  answered the login with a parameter message was taken for the database. It is now required
  and checked in constant time, with both verifiers; the combo key is kept, in a wiped scope,
  for that one round trip.

- **Fixed: an LDAP bind that failed could be sent again and hang** (`LdapSocket`). JNDI's
  buffered stream keeps a write that failed and flushes it again while cleaning up; a refused
  Kerberos bind went out a second time, JNDI's own reader could take its answer, and the
  thread waiting for it waited for good. A message that cannot be sent now closes the socket.

- **Fixed: a refused record while another thread wrote** (`TlsConnection`). A record that does
  not authenticate - one flipped bit on the wire is enough - made the reading thread send its
  alert under the write key without the write lock, so it could take the sequence number, and
  with it the AES-GCM nonce, of a record another thread was sealing; and it freed the cipher
  state that thread was still using. The alert now goes out only when no record is being
  written, and the memory is freed once the writer lets go, as `close` already did.
- **Fixed: a closed OpenSSL AES-GCM key** handed a NULL context to libcrypto and the JVM died
  with a SIGSEGV; it is refused with an `IllegalStateException`, as the Java version does.
- **Fixed: a frozen connection could still write** (`TlsConnection`). `freeze` does not wait for
  a reader blocked on the peer, and that read went on after it: a KeyUpdate asking for an answer,
  a HelloRequest or a refused record made it send a record under the frozen write state - the
  nonce the thawed connection's next record uses again. A frozen connection now sends nothing,
  and a refusal after the freeze leaves the socket, which belongs to the continuation, alone.
- **Fixed: thawing wrote into the blob it read** (`TlsMigration`): it zeroed the checksum field
  in place and put it back, which failed on a read-only segment and raced with a second reader.
  The checksum is the same value, so blobs from earlier builds still thaw.
- **Fixed: MySQL took a public key nobody asked for.** A key arriving as `AuthMoreData` was used
  to encrypt the password whatever the plugin and whether one had been requested, so
  `allowPublicKeyRetrieval=false` guarded only the request; a man in the middle of an
  unencrypted connection could send his own. It is refused unless the login asked for it.
- **Fixed: `SeclumePool.adopt`** kept its permit when the connection could not report its state,
  and the pool stayed one connection smaller for good.
- **GHASH** reads its key H from the caller's native memory instead of copying it into heap
  fields that could not be wiped; **HKDF-Expand** wipes its last block on the way out of an
  exception too.

- **Signing with a private key on Windows** (`CngSigningKey`): seclume-keys, seclume-jwt and SigV4a
  sign through CNG where there is no OpenSSL - RSA (PKCS#1 v1.5, PSS) and ECDSA on P-256, P-384,
  P-521, the key imported from native memory into an ephemeral CNG key. Ed25519 stays with
  OpenSSL.
- **Dependencies:** Jackson 2.22.4 and 3.1.8, amqp-client 5.37.0 and Netty 4.2.19 where the new
  search clients and the starter's optional clients brought versions with known holes.
- **Vault dynamic database credentials, complete**: the drivers log in as the user Vault created
  (`DynamicUser`), the lease is renewed halfway instead of a new user being made, until
  `max_ttl` caps it; closing the provider revokes the lease. Fixed: a lease shorter than a
  minute was due at once, and every connection got a new database user. Live against Vault
  and PostgreSQL in CI.
- **SigV4a** (seclume-aws): S3 multi-region access points and anything else the SDK signs with
  `aws.auth#sigv4a` - an ECDSA P-256 key derived from the secret key in native memory, signed
  by OpenSSL; checked against AWS's SigV4a test suite.
- **Azure App Service, Functions and Container Apps identities**: `azure-managed-identity` asks
  `IDENTITY_ENDPOINT` with `IDENTITY_HEADER` where the platform sets them; on **Azure Arc** it
  answers the agent's challenge with the file it names, read only from the agent's token
  directory.
- **Desktop keyrings as providers**: `libsecret` (the Linux Secret Service, read as libsecret's
  wiped `SecretValue`) and `keychain` (macOS, not yet tested on a Mac).
- **MongoDB**: snappy and zstd compression (aircompressor, optional), Atlas Search index
  commands, GridFS through the official driver's buckets; `listIndexes` on a collection that
  is not there is an empty cursor, as in the official driver - GridFS's first upload failed on
  it.
- **Oracle generated keys of any column type**: the key columns are described once per
  connection and bound with their type - a VARCHAR2 key, a RAW (a UUID from `sys_guid()`) or the
  ROWID come back as text or bytes; a NUMBER key stays a number.
- **SQL Server**: a prepared statement's and a procedure call's `execute()` hand out update
  counts and rows in the order the server sent them, as `Statement.execute(String)` already
  did and mssql-jdbc does; `executeQuery` and `executeUpdate` read as before.
- **An APM agent in the process, for MongoDB**: the OpenTelemetry Java agent records both
  drivers' commands, and the heap dump holds no password - with the control that finds it
  when the official driver is given the password itself.
- **MongoDB behind a load balancer** (`loadBalanced=true`) in seclume's own driver: cursors and
  transactions keep the connection - and so the mongos - they began on; errors distrust the
  connections to one router only. The `mongodb` CI job runs it against two mongos behind
  HAProxy (`.github/scripts/mongo_lb_fixtures.sh`).
- **Redis and Kafka in CI** (job `brokers`): Jedis, Lettuce and the Kafka logins against real
  servers with TLS 1.3, their Flight Recorder events included, and the controls that show the
  vendors' own clients leaving the secret on the heap.
- **Randomness by system call:** `getrandom(2)` on Linux and `getentropy(3)` on macOS, written
  straight into native memory, instead of opening `/dev/urandom` for every fill (still the
  fallback).
- **MONGODB-OIDC with Azure and Google identities** (`ENVIRONMENT:azure`, `ENVIRONMENT:gcp`,
  with `TOKEN_RESOURCE`): the token read from IMDS or the metadata server into native memory.
- **`gcp-metadata` with `audience=`**: the service account's identity token, a JWT for that
  audience, instead of an access token.
- **Amazon OpenSearch Service with SigV4** (`SeclumeOpenSearch.awsClient`, and
  `seclume.opensearch.url=...?auth=aws` in the starter): opensearch-java's `AwsSdk2Transport`,
  signed from native memory with a long-term key or a workload's temporary credentials.
- **`SeclumeAws.resigning(spec, service)`** (seclume-aws): for a client that signs with the SDK's
  own signer and lets nobody replace it - placeholder credentials for it, and an HTTP client that
  signs every request again with seclume's signer.
- **Changed:** a Kerberos login (GSSAPI on Linux, SSPI on Windows) now asks for integrity
  protection along with mutual authentication - for the LDAP SASL bind, and so also for the
  database drivers' Kerberos logins. Servers that take Kerberos take it; a context that is
  refused for it is refused with the GSSAPI or SSPI status, as before.
- **Spring Boot starter: MongoDB, Elasticsearch, OpenSearch, RabbitMQ, NATS and Redis** from one
  property each (`seclume.mongodb.url`, `seclume.elasticsearch.url`, `seclume.opensearch.url`,
  `seclume.rabbitmq.url`, `seclume.nats.url`, `seclume.redis.url`); Spring Boot's own settings
  with a password for the same service are refused at start.
- **`SeclumeLettuce.prepare(url)`**: the `RedisURI` and the client resources for a Lettuce
  client built elsewhere, such as Spring Data Redis's.
- **LDAP StartTLS and Kerberos/GSSAPI binds** (`seclume-ldap`): `ldap://` URLs (default port
  389) negotiate RFC 4511 StartTLS (`1.3.6.1.4.1.1466.20037`), refuse plaintext injection
  after the `ExtendedResponse`, and upgrade the connection to seclume's TLS before handing
  the socket to JNDI. `authentication=kerberos` (or `gssapi`, with optional `serviceName=`,
  `serverSpn=` and `user=`/`authorizationId=`) runs the 3-step RFC 4752 SASL `GSSAPI` bind
  over `ldaps://` or `ldap://` (StartTLS) using the OS ticket cache (`libgssapi_krb5.so.2`
  on Linux, `secur32.dll` SSPI on Windows) with mutual authentication and `NO_PROTECTION`
  over TLS.
- **Redis Cluster and Sentinel in `SeclumeLettuce`** (`seclume-redis`): `SeclumeLettuce.clusterClient(url)`
  for Redis Cluster and `sentinelMasterId=` / `redis-sentinel://` / `rediss-sentinel://` (with
  optional `sentinelUser=` and `sentinel-*` secret provider settings) for Redis Sentinel. The
  TLS 1.3 `SeclumeSslEngine` is attached as each Netty channel connects to its target address,
  so seed nodes, cluster shards discovered on topology refresh, Sentinels and Sentinel-resolved
  masters each have their certificate checked against their own host name or IP address, with
  every password kept off the heap.
- **Elasticsearch and OpenSearch** (`seclume-elasticsearch`, new): the official clients -
  elasticsearch-java 9 (`ElasticsearchClient`, `Rest5Client`), the `RestClient` of
  elasticsearch-rest-client and opensearch-java 3 - with the API key, token or password written
  into each request head by seclume's TLS 1.3 engine from native memory; bodies untouched.
- **`SeclumeSslContext`** (seclume-http): an `SSLContext` whose engines are seclume's TLS 1.3 and
  write the secrets of `SeclumeSslSocketFactory.placeholder` into HTTP/1.1 request heads - for
  clients that take an `SSLContext` rather than a socket factory.
- **seclume's own MongoDB driver**, what it refused until now: change streams that resume by
  themselves, the client-level `bulkWrite`, snapshot sessions, `w: 0`, client-side
  operation timeouts (`timeoutMS`, both cursor modes), `mongodb+srv://`, zlib compression,
  and the logins `MONGODB-X509`, `MONGODB-AWS` and `MONGODB-OIDC` (FEATURES.md has the
  details). Still refused: Atlas Search indexes.
- **Flight Recorder events where there were none**: the official MongoDB driver on seclume's
  socket (connection, login, each command by its shape), Redis (the login through Jedis, the
  password written in for Lettuce), Kafka (the secret written into SASL PLAIN and OAUTHBEARER, the
  SCRAM login).
- **Flight Recorder events from seclume's own MongoDB driver**: the connection, the login by
  mechanism, each command by its shape (`find shop.orders filter {status: ?}` - never a value),
  a new primary and a retry as `Failover` (OBSERVABILITY.md).
- **`SeclumeSessions`**: a session handed off by one client and taken up by another - in
  another process - with its transaction still open.
- **The reactive API** (`seclume-mongodb-reactive`, new): the official Reactive Streams
  `MongoClient` over seclume's own driver, the publishers on virtual threads with
  backpressure and cancel; the Reactive Streams TCK passes, and Spring Data MongoDB reactive
  runs on it.
- **Fixed**: an EC client certificate key (`ClientIdentity`) shared between connections
  could only sign on the thread that loaded it; on any other the handshake failed.

- **Pool metrics**: `seclume.pool.acquire`, `.usage` and `.creation` as timers with
  histograms - how long a borrower waited, how long a connection was held, how long opening
  one took - through the new `PoolListener`, which costs nothing when nobody listens.
  `seclume.pool.resets.refused` counts failed resets. **Changed:** `seclume.pool.connections.max`
  reported the connections held and now reports the configured maximum; the numbers that only
  grow (`borrowed`, `created`, `retired`, `timeouts`, `leaks`, `renewed`, `secret.rotations`)
  are counters instead of gauges, so Prometheus names them `..._total` - dashboards and
  alerts on the old names need the suffix.
- **An assessment per data source** in `/actuator/seclume` and the health details: a grade
  and its findings (certificate expiry, TLS, login method, timeouts, saturation, leaks,
  refused resets). It never takes the health status down. **Changed:** the health details of
  a pool are a map now (`pool`, `grade`, `findings`) instead of one line of text.
- **A Grafana dashboard** in `demo/grafana`.
- **The pool reads a reset's answer when it lends the connection**, not on a thread of its
  own: under load the virtual thread per return was a fifth of the client's CPU. A connection
  whose answer has not arrived is passed over for one whose has. PostgreSQL pool, 8 threads:
  329 to 253 µs per borrow with a prepared statement.
- **PostgreSQL `rewriteBatchedInserts`**: the blocks of every size go out in one pipeline,
  and their plans stay cached; 500 rows went from 3.04 to 1.53 ms, level with pgjdbc. A
  failing block now rolls back its whole group, as with pgjdbc, and the counts say so per
  row.

- **Oracle and the pool**: a used session is replaced by logging off and in
  again on the same connection, instead of closing the connection and opening a
  new one. The new session carries nothing of the old: package state,
  application contexts, client identifier, NLS settings, current schema, roles
  and temporary table rows are all at their defaults, and an open transaction
  is rolled back. Under load, the new connections ran Oracle out of server
  processes (ORA-12516 with 8 threads on Oracle Free); this needs none.
- **Pool**: a server that refuses a new connection for now (no free server
  process, too many connections: `SQLTransientException`) is waited out until
  the connection timeout, as a returned connection or a retry after a pause
  that doubles. The timeout then names the refusal as its cause. A refusal
  that is not transient still ends the borrow at once.
- **PBKDF2** runs in OpenSSL on Linux and in CNG on Windows (SHA-1 and SHA-256
  there), off-heap as before, with this library's own code as the fallback. A
  SCRAM-SHA-256 login's 4096 rounds took 2.8 ms and take 0.8 ms on Windows. The
  own SHA-256 and SHA-512 are faster too.
- **Proofs that run**: the own TLS against OpenSSL, GnuTLS, Go, rustls and JSSE, including
  X25519MLKEM768 and seven servers that must be refused (`tls-interop` workflow);
  `ConstantTimeLeakageTest` (dudect-style timing of the comparisons and AES-GCM);
  `ProcessMemoryTest`, which searches the process's own memory for the password after a
  login over TLS; `ApmAgentHeapDumpTest`, the same with the OpenTelemetry Java agent
  instrumenting JDBC in the process; seeded state-machine tests of the pool, alone and with
  threads. See TESTING.md.
- **BENCHMARKS.md and the README's speed table** cover all four databases from one run each,
  including the rows where seclume is behind: the pool's reset on PostgreSQL, MySQL and
  Oracle.
- **MongoDB** (`seclume-mongodb`, new): off-heap TLS 1.3 and SCRAM-SHA-256 pre-authentication for the
  official MongoDB Java sync driver (`mongodb-driver-sync` 5.x). The driver holds no `MongoCredential`;
  seclume opens the TLS connection, checks the certificate and host name (`tlsRootCert=`, `tlsPin=`),
  reads the password into native memory from any configured `SecretProvider`, computes SCRAM-SHA-256
  off-heap via `space.seclume.internal.Scram`, and hands an already-authenticated `SSLSocket` to the
  driver. Standard MongoDB URL options (`replicaSet`, multiple hosts, timeouts, `readPreference`) are
  forwarded to the driver. A password in the URL, `tls=false`/`ssl=false`, passwords with non-ASCII
  characters, and server iteration counts under 4096 are strictly refused. The connect timeout bounds the
  login. Tested against MongoDB 8 with `NoSecretInHeap` proving neither password nor client proof reaches the JVM heap.
- **seclume's own MongoDB driver** (`seclume-mongodb-driver`, new, in progress):
  `SeclumeMongoClients.create(url)` returns a `MongoClient` of the official sync API - CRUD,
  cursors, aggregation, bulk writes, indexes; replica sets and mongos with server selection;
  sessions, causal consistency, transactions, retryable writes and reads; Spring Data MongoDB
  on Spring Boot; a pool that leaves nothing of one borrower to the next (FEATURES.md lists
  what is there). Under it the session core - TCP, seclume's TLS 1.3, `hello` with the client's metadata and
  `saslSupportedMechs` (a user the server would log in only with SCRAM-SHA-1 is refused
  before anything is sent), SCRAM-SHA-256 off the heap, then commands as OP_MSG with document
  sequences. A refused command is a `MongoCommandException` and the session goes on; a read
  timeout, a reply that cannot be parsed and `abort` from another thread close it. The reply
  parser is fuzzed; it checks every length in a document before the bson library reads it,
  whose reader allocated what a length announced - 2^31 bytes from a 200-byte reply.
- **R2DBC** (`seclume-r2dbc`, new): an R2DBC driver over the four JDBC drivers, each
  connection's calls in order on a virtual thread, with each database's own placeholders.
  `r2dbc:seclume:<database>://user@host/db?provider=...`; a password in the URL is refused.
  R2DBC's conformance suite passes in full against all four databases (on MySQL and Oracle
  the case of several statements in one text checks that it is refused). With Spring Boot it is the application's `ConnectionFactory`, over the seclume
  pool and its reset.
- **Pool: the methods JDBC gives a default** - `getLargeUpdateCount`, `executeLargeUpdate`,
  `setLargeMaxRows`, `setObject` with a `SQLType`, the `enquote` methods - are passed on to
  the driver by a cached statement. **Fixed:** they went to the interface's own body, and
  `getLargeUpdateCount` threw `UnsupportedOperationException`.
- **Statement and connection fixes found by R2DBC's test kit and by review:**
  - SQL Server: a savepoint as the first thing after `setAutoCommit(false)` failed with 628,
    "no active transaction"; a transaction is begun first now, as mssql-jdbc does.
  - Oracle: `getObject` on a BLOB or CLOB column answered "a BLOB is not text"; it is a
    `Blob` / `Clob`, as `getColumnClassName` says.
  - Oracle: generated keys of an insert with no value of its own to bind
    (`insert ... values ('x')` with `new String[] {"id"}`) failed with ORA-03146.
  - Pool: a statement prepared again in the same borrow came back with the settings of the
    use before - `setMaxRows`, the query timeout, the fetch size; they are reset now.
  - Pool: a read-write split whose replica could not say how far it was lost that replica
    connection.
  - Oracle and SQL Server: every cancel and query timeout kept a few bytes of native memory
    for good; the buffer is freed now.
- **Hardening:** a header, path or secret header with a line break or NUL is refused before
  a request to a secret store is written; secret, project and version names for Key Vault
  and Secret Manager are checked; UTF-8 and UTF-16 that are not valid (overlong forms,
  lone surrogates, stray continuation bytes) are refused instead of read as something
  else; `freeze` and `snapshot` copy the write state under the write lock; after
  `SSLEngine.closeInbound` a `wrap` says CLOSED.
- **AWS and Azure signatures** of a name with a character beyond the BMP (an emoji in an
  object or blob name) were computed over CESU-8 and refused; they are UTF-8 now, and half a
  surrogate pair is refused. Smaller: a canonical request is wiped whole on close, an
  OpenSSH key's lengths are checked against what is left of it, AES-GCM lengths beyond an
  `int` are refused before the native call, and a DER signature is read with every bound
  checked.
- **SQL Server: `Statement.execute` on a batch** hands out every result in the order it came,
  update counts included - `insert ...; select ...` is a count, then the rows, as with
  mssql-jdbc. **Fixed:** a count between two results was not a result of its own.
  `executeQuery`, `executeUpdate` and procedure calls read their answers as before.
- **PostgreSQL: a text of several statements** (`select 1; select 2`, plain statement) has
  one result per statement, through `getMoreResults`, as with pgjdbc. **Fixed:** before, the
  rows of all of them went into one result under the first statement's columns.
- **Oracle queries**: a prepared query run again goes out as the short call that leaves the
  variables' description out (function 78, as ojdbc sends it), whenever the description is
  the same byte for byte; and the buffers that carry a row from one answer to the next are
  wiped and handed on instead of closed, which stopped every thread of the JVM once per
  query. One row: 63 to 40 µs (ojdbc 40); `select 1`: 59 to 37 µs (ojdbc 61).

## [0.12.0] - 2026-10-12

Faster where the benchmark showed seclume behind, and client keys that never
enter the process.

- **Pool**: the session reset's round trip is no longer paid by the next
  borrower. Measured over a LAN, borrow, query and return went from 1236 µs to
  639 µs, level with HikariCP and pgjdbc, and every used session is still
  reset. A pool closed while a reset is on its way leaves that connection to
  the thread reading the answer. The handle takes 56 bytes per borrow.
- **PostgreSQL**: `rewriteBatchedInserts`. A failing batch now says per row
  what landed (`BatchUpdateException`).
- **SQL Server**: an idle connection the server dropped comes back with its
  database, language and `SET` options (`SESSIONRECOVERY`).
- **Client certificates**: a key in a PKCS#11 token (smart card, HSM, TPM 2.0
  through `tpm2-pkcs11`). From the Windows store, the intermediate
  certificates are sent and a renewal is taken up without a restart.
- **Benchmarks**: both drivers encrypt, or neither (`-Dbench.tls`).

### The pool: the session reset's round trip is no longer the next borrower's

A used connection is reset when it is returned: `DISCARD ALL` on PostgreSQL,
`COM_RESET_CONNECTION` on MySQL. The reset is sent at the return and its
answer is read before the next statement, so that no statement ever reaches a
session whose reset was not confirmed. That rule stays. What changes is who
waits for the answer. Before, the next borrower of that connection did, a full
round trip on its first statement. Now the pool reads it on a virtual thread
and lends the connection again only after that (`SessionReset.resetOwed()` and
`settleReset()`). A borrower takes another connection that is ready, and waits
as before only when there is none. A refused reset retires the connection.
`activeCount()` counts borrowed connections only; one whose reset is on its way
back is not anybody's.

Measured over a LAN against PostgreSQL 16 (`PoolBenchmark.borrowQueryReturn`,
pool of 16, TLS on both sides):

| | before | after |
|---|---|---|
| seclume pool + seclume driver | 1236 µs | 639 µs |
| HikariCP + pgjdbc | 633 µs | 626 µs |

seclume is now as fast as HikariCP with pgjdbc, and it still resets every used
session, which HikariCP does not do.

### PostgreSQL: `rewriteBatchedInserts`, and a batch failure says which rows landed

`rewriteBatchedInserts=true` (URL, or `SeclumeDataSource.setRewriteBatchedInserts`)
sends a batch of a plain `INSERT ... VALUES (?, ...)` as multi-row inserts, as
pgjdbc's `reWriteBatchedInserts` and seclume's MySQL option do. It is off by
default:
- Blocks of up to 128 rows, the rest in powers of two, so there are at most
  eight plans.
- `ON CONFLICT` without placeholders is allowed. `RETURNING`, a `WITH`, a
  `$` and a backslash are declined, and those batches run row by row.
- The counts are 1 per row, or `SUCCESS_NO_INFO` where `ON CONFLICT` skipped a
  row.

The benchmark had pgjdbc at twice seclume's speed here, because seclume could
not do it.

A batch that fails now throws a `BatchUpdateException` with a count for every
row sent, rewritten or not. Before, it threw a plain exception, and the caller
could not tell what had landed. PostgreSQL rolls back the group that failed,
back to its `Sync`, and the groups before it stand. So their rows count 1, the
failed group's rows count `EXECUTE_FAILED`, and rows that were never sent are
not listed. Tested against PostgreSQL 16 (`LocalRewriteBatchTest`).

### Fixed

- The pool's message for a session that cannot be reset read "is is(CLOSED)",
  a slip in an earlier refactoring.

### The pool: a borrow allocates no more than HikariCP's

A borrowed connection's handle was 72 bytes, allocated on every borrow. It
held sixteen booleans and three copies of settings its pool entry keeps
anyway. HikariCP's handle is 56 bytes. Now the yes/no state is one bit each in
an `int`, the initial settings are read from the entry, and the handle is 56
bytes too, measured to the byte with JMH's GC profiler
(`PoolBenchmark.borrowAndReturn`). Measured on Windows 11 against SQL Server:
0.089 µs per borrow and return, against HikariCP's 0.115 µs.

### Client certificates: a key in a PKCS#11 token, the chain and renewals from the Windows store

**A key in a token on Linux.** `clientCertPkcs11` names a PKCS#11 module. The
key may sit in a smart card, an HSM, SoftHSM, or a TPM 2.0 through
`tpm2-pkcs11`. The token signs the handshake (`C_Sign`, `CKM_ECDSA`), and
nothing in this process could ask it for the key. The one secret this side
holds is the PIN, for the moment of `C_Login`: it is read from its provider
(`clientCertPin-provider=...`) into native memory and wiped afterwards.
`clientCertPkcs11Token` picks the token by label, and `clientCertPkcs11Key`
picks key and certificate by label. `clientCert` can name a chain file
instead of the token's certificate. P-256 and P-384 are supported. This works
on systems with a 64-bit `long`; on Windows the certificate store does the
same. Tested against SoftHSM with a real mutual TLS handshake in CI
(`Pkcs11ClientIdentityTest`: the token's certificate, a chain from a file, a
wrong PIN, a missing key).

**The chain from the Windows store.** The intermediate certificates go with
the leaf now. They are built by Windows (`CertGetCertificateChain`), without
a self-signed root at the end. Before this, only the leaf was sent.

**A renewed certificate without a restart.** `clientCertSubject` names the
certificate by subject, either a whole DN or a common name, instead of by
thumbprint. The newest certificate valid now is used. At most once a minute
the store is checked again, and a renewed certificate (new key, new
thumbprint) is taken up by the next handshake. The previous key is closed a
minute later. Tested on Windows 11 (`WindowsStoreIdentityTest`: leaf plus
intermediate without the root; a renewal enrolled while the identity is in
use, then a handshake with each).

### SQL Server: an idle connection the server dropped comes back with its settings

SQL Server's idle connection resiliency (TDS feature `SESSIONRECOVERY`) is
used now. At login the driver asks for the feature, then keeps what the server
reports about the session's state. Before it sends a request on a connection
that has been quiet for a second, it checks without a round trip whether the
server has closed it. A server restart, a failover or a `KILL` all look like
that. If the connection is gone, the driver logs in again with that state and
sends the request on the new connection. The server sets up a new session with
the same database, language and `SET` options.

This happens only when nothing can be lost:
- no transaction is open;
- no prepared handle is held;
- the server still says the session can be recovered. A temporary table, a
  cursor or `EXECUTE AS` makes it say no.

In every other case the failure goes through as before. When the new login
itself fails, the error has SQLState `08001`: nothing was sent, so it is not
reported as an auto-commit statement of unknown outcome. Tested against
SQL Server 2022 (`LocalSessionRecoveryTest`: two recoveries in a row; a
temporary table and an open transaction are not recovered) and byte for byte
(`RecoveryStateTest`).

### Fixed: a rebuilt connection no longer drops session state silently

The pool rebuilds a connection that breaks while it is borrowed
(`PoolSettings.setRenewBrokenConnections`). It does so only when nothing is
open, and it puts back autocommit, read-only, isolation, catalog and schema.
Before this fix, state set by SQL in the same borrow was lost: a
`SET search_path`, a time zone, a temporary table, a session variable or
`setSessionContext`. The application's next query ran without it, and nothing
told the application. Now the pool asks the driver whether such a statement
passed since the borrow began. If one did, the connection failure goes through
as it does inside a transaction. `RenewBrokenConnectionTest` covers both cases.

### Fixed: notices for the code and data seclume carries

NOTICE now names python-oracledb (UPL-1.0 or Apache-2.0), from which parts of
the Oracle driver are derived, with its licence text in `licenses/`, and the
Public Suffix List (MPL-2.0). Every published jar carries `LICENSE`, `NOTICE`
and `licenses/` under `META-INF` - they were in the repository only.

### Fixed: Oracle - native memory left behind by a broken-off answer

Collecting an answer that spans several packets allocates native memory, which
was freed only when the answer was complete. One that broke off - a connection
lost mid-answer - left it behind every time. Since 0.11.1 every answer from a
server before 23ai is collected that way, and the nightly fuzz run grew past
the runner's memory (15 GB in ten minutes; 1.2 GB flat with the fix). Those
answers are also no longer walked once per packet: bytes already received are
more of the same answer, and only when none are waiting is the end looked for.

## [0.11.1] - 2026-10-11

Older servers: Oracle 18c and 21c are supported, TCPS included, and 11g with
`legacyVerifier=11g`; PostgreSQL 9.6-14 and SQL Server 2017-2019 are tested,
with SUPPORTED-VERSIONS.md recording how.

Beyond that, in short:
- **TLS**: P-384 client certificates; Ed25519, Ed448 and RSA-PSS server
  certificates; a refused client certificate is named; TLS 1.2 without the
  extended master secret is accepted (it is used whenever offered).
- **Fixes**: "prepared statement already exists" on PostgreSQL after a pooled
  return; floats before PostgreSQL 12; hangs on malformed Oracle and SQL Server
  answers; a moved TLS connection's cipher suite; `lz4-java` pinned for
  CVE-2026-106451.

### Added: client certificates on P-384

`EcClientIdentity` presents a P-256 or a P-384 client certificate - the curve is
the certificate's, P-384 signing with SHA-384 (`ecdsa_secp384r1_sha384`) - with
the key off the heap as before: from a secret provider into native memory, into
CNG or OpenSSL. `clientCert=`/`clientKey-*` take either curve, and so does
`clientCertThumbprint=` for a key in the Windows certificate store.
`P256ClientIdentity` keeps its API and still takes P-256 only. Tested against a
JSSE server held to the whole P-384 profile - P-384 server certificate, the
secp384r1 group alone, AES-256-GCM with SHA-384, a P-384 client certificate
demanded - over TLS 1.3 and the TLS 1.2 profile; `EcdsaSigner` has the JDK
verify its signatures on both curves. Live: PostgreSQL (held to secp384r1) and
MySQL logins by a P-384 certificate alone.

### Added: servers with Ed25519, Ed448 and RSASSA-PSS certificates

A server whose certificate holds an EdDSA key, or an RSA key restricted to PSS
(`id-RSASSA-PSS`), can sign with one scheme only - `ed25519`, `ed448` or
`rsa_pss_pss_*` - and the own stack did not offer them, so such a server
answered `handshake_failure`. They are offered now and verified by the JDK,
over TLS 1.3 and the TLS 1.2 profile, where an EdDSA certificate rides on the
ECDHE_ECDSA suites (RFC 8422). Tested against JSSE servers holding each key.

### Added: Oracle 11g verifier, opt-in

An account whose password was last set where only the 11g verifier is kept -
on 11g itself - logs in with `legacyVerifier=11g` in the URL, or
`setLegacyVerifier("11g")` on `OraDataSource`. Off by default: that verifier
is a single SHA-1 round, and without the option the login is refused with a
sentence naming the option. The password stays off the Java heap as with the
12c verifier.

### Changed: TLS 1.2 without the extended master secret is accepted

The own stack asks for the extended master secret (RFC 7627) and uses it
whenever the server has it, but no longer refuses a server without it - Oracle
18c and 21c's TCPS among them. What RFC 7627 closes is the triple handshake,
which needs resumption or renegotiation, and the own stack does neither.
`-Dseclume.tls.requireExtendedMasterSecret=true` restores the refusal.

### Tested: PostgreSQL 9.6 to 14, SQL Server 2017 and 2019, Oracle 11g, 18c and 21c

Each in a container, against the driver's whole suite; the protocol is in
SUPPORTED-VERSIONS.md, the matrix in the README. PostgreSQL 9.6-14, SQL Server
2017/2019 and Oracle 18c and 21c are supported; Oracle 11g with the option below.

### Fixed: PostgreSQL - "prepared statement already exists" after a pooled return

The pool's `DISCARD ALL` is answered just before the next borrower's first
message. When that message was the first execution of a new plan, the reset's
ReadyForQuery was counted as the one closing the plan's Parse; the Parse was
taken for failed and sent again with the next execution, which the server
refused. Seen as the second slice of a Spring `batchUpdate`.

### Fixed: PostgreSQL before 12 - floats lost digits in the text format

The server's default was 15 significant digits, so `1.0/3` read as
`0.333333333333333` in text and `0.3333333333333333` in binary. The driver
sends `extra_float_digits=3` at login now, as pgjdbc does.

### Fixed: PostgreSQL 9.6 and 10 - catalogue calls failed

`getColumns` named `pg_attribute.attidentity` (PostgreSQL 10), and
`getProcedures`, `getProcedureColumns` and `getFunctions` named
`pg_proc.prokind` (PostgreSQL 11); on older servers they failed outright. Both
are read by name at run time now.

### Fixed: Oracle servers before 23ai

- A plaintext listener's `RESEND` is answered with the CONNECT again, not with
  a TLS handshake. `FAST_AUTH` is sent only to a server that announces it in
  its ACCEPT; to others protocol, data types and the first login step go one by
  one.
- The driver speaks the lower of its own and the server's TTC field version
  instead of always 23.4: the token number in every call, the newer column
  fields, the trailing fields of an execute, `oaccolid` and the shape of an
  error message follow it. `OracleSession.Detached` carries it, and a new
  `resume` overload takes it.
- Before protocol 319 the end of an answer is found by walking it to the call's
  closing status; that walk no longer moves a chunked value it passes over,
  which spoiled values longer than 252 bytes for the real read after it, and a
  chunk reaching past what has arrived waits for the next packet instead of
  breaking the connection.
- Negative numbers (sign bit in the length byte) are read as such.
- On 11g: one-byte chunk lengths, and LOB locators of 148 bytes - cut to 112,
  a read beyond the first blocks ended in `ORA-00600` on the server.
- A listener's `RESEND` brings up a new TLS session only when its header asks
  for one; a TLS proxy in front of a plaintext 18c or 21c listener sends none,
  and the handshake inside it met a server process speaking NS.
- The first login step carries the token number where the server expects one,
  so a 23ai server reached without `FAST_AUTH` reads it right too.
- A malformed LOB answer from such a server ends the call instead of waiting
  for packets that never come.
- `legacyVerifier=11g` covers the two 11g verifiers only; an account with the
  10g one is refused with that reason instead of failing as a wrong password.

### Fixed: Oracle - return parameters with a key/value pair

They were walked over as bare blocks; a server that sends one (11g after every
select) shifted the walk off the status behind it, and the call waited for an
answer it had already read.

### Fixed: a client key file longer than 256 bytes

The key's secret provider (`clientKey-*`) was held to the 256 bytes a password
gets by default, and refused a P-384 key in PKCS#8 PEM (306 bytes as OpenSSL
writes it) or a key file with `openssl pkcs12` attributes in front. A key file
may now be up to 4 KiB unless `clientKey-max-length` says otherwise.

### Fixed: SQL Server - a negative value length could hang the reading thread

A `sql_variant`, `text`, `ntext` or `image` value carries a four-byte length,
and the row reader added it to its position without looking at it. A negative
length moved the reader back onto the row it had just read, and it read that
row again for ever - the same hold on the caller's thread, and a pooled
connection, as the Oracle case below. Such a length, or one that would wrap
round, is now refused as a malformed answer, and the token stream refuses any
token that does not move it forward. Found by the nightly coverage-guided
fuzzing; the input is kept as a regression case.

### Fixed: Oracle - a malformed object column could hang the reading thread

A chunked value inside an object column (`XMLType` and other object types)
took its chunk length without the limits the other chunked reads apply. A
length that came out negative walked the reader backwards over the same bytes
for ever, so a hostile or broken answer held the caller's thread - and, in a
pool, a connection. It is now refused as a malformed answer. Found by the
nightly coverage-guided fuzzing; the input is kept as a regression case.

### Fixed: TLS - smaller things

- A server signing with `rsa_pss_rsae_*` must hold an rsaEncryption key, one
  signing with `rsa_pss_pss_*` an RSASSA-PSS key (RFC 8446 section 4.2.3); the
  JDK's verifier takes either key for either scheme, so the client checks it.
- A client key's `max-length` set in any spelling the provider reads - such as
  `clientKey-maxlength` - is no longer overridden by the 4096-byte default.
- A thawed TLS 1.2 connection reports a real suite name to
  `SSLSession.getCipherSuite()`; the description, which cannot know the
  server's signature algorithm, keeps it as `*`.
- A client certificate that fails to sign is reported as that, not as the
  server refusing the certificate.

### Fixed: TLS 1.2 - a refused client certificate now says so

A TLS 1.2 server judges a client certificate as soon as it reads it and closes
while the rest of the client's handshake is still being written; the reset
throws its alert away. The failure was then only "Connection reset by peer".
It now names the certificate as the likely cause - check the issuer, validity
and key usage - as the TLS 1.3 handshake already did. Found with PostgreSQL
and MySQL held to TLS 1.2; certificate logins themselves work over TLS 1.2.

MySQL over TLS 1.3 gets the same sentence: the server checks the certificate
only after the client's Finished, so the refusal can meet the login on its way
out instead of the handshake, and was then only "the connection broke while
sending the login".

### Fixed: a moved connection names its cipher suite again

After a detach and resume, `tlsDescription()` said only `TLSv1.2 (seclume)` or
`TLSv1.3 (seclume)`. The frozen state carries the key length and the hash,
which name the suite: `TLSv1.3 / TLS_AES_256_GCM_SHA384`, and for TLS 1.2
everything but the server's signature algorithm, which is not carried:
`TLSv1.2 / TLS_ECDHE_*_WITH_AES_256_GCM_SHA384`.

## [0.11.0] - 2026-10-06

seclume's own TLS now serves every server, TLS 1.2 included, and JSSE is used
only where it is asked for. Every file of this release is signed with the
release key named in [SECURITY.md](SECURITY.md).

Beyond that, in short:
- **TLS**: a lean TLS 1.2 profile (ECDHE, AES-GCM, extended master secret) in
  the own stack, TDS 7.4 for SQL Server 2016-2022 on it, HelloRetryRequest,
  X25519 and P-384; the TLS 1.3 client as an `SSLEngine`.
- **Oracle**: Native Network Encryption, Kerberos and Windows-native (NTS)
  logins. **MariaDB**: `client_ed25519` and `parsec`.
- **Beyond databases**: HTTP APIs (API keys, OAuth 2.0, JWT), mail, LDAP, SSH
  and private keys, AWS, Azure Storage, Google Cloud, Kubernetes, JGit, gRPC,
  RabbitMQ, Kafka PLAIN/OAUTHBEARER and Redis via Lettuce - each with its
  secret off the heap.
- **Operations**: rotation without a restart, events and metrics for every
  module, `seclume-verify --doctor`, heap checks with SARIF for CI.
- **Security work**: two audits' findings fixed (every used pooled session is
  reset, asynchronous secret cleanup, no TLS wildcards over public suffixes);
  `tlsStack=seclume` no longer accepts a server that never authenticated;
  Project Wycheproof vectors; the TLS record layer fuzzed.
- **Faster**: the pool's session reset no longer waits for the server,
  `select 1` level with Connector/J, a TLS record layer up to three times
  faster, quicker PBKDF2.

### Installation diagnostics, heapcheck CI and framework edge cases

- `seclume-verify --doctor` diagnoses native memory protection, secret-file access,
  negotiated TLS, certificate settings/validity and optional pool capacity. Text
  and JSON reports omit URLs, provider values and exception messages.
- Heapcheck writes SARIF 2.1.0 with `.sarif` or `.sarif.json` report names. A
  composite CI action preserves reports and enforces the scan result; a Python
  comparator distinguishes new/persistent/resolved leaks and missing scan scope
  without letting a baseline waive leaks. See [DIAGNOSTICS.md](DIAGNOSTICS.md).
- jOOQ and MyBatis tests close cursors early and exercise database errors and
  rollback. Liquibase tests repeated deployment and failed transactional data
  migrations, including history and lock release. CI requires all nine cases
  for each database instead of accepting skipped tests as coverage.

### Changed: seclume's own TLS for every server - TLS 1.2 included, no silent JSSE

- **A TLS 1.2 profile in the own stack**, for servers without TLS 1.3: ECDHE on X25519, P-256
  or P-384, AES-GCM records, the extended master secret (RFC 7627) and secure renegotiation
  (RFC 5746) required, the RFC 8446 downgrade marker refused - and no static RSA key exchange,
  no CBC, no renegotiation, no resumption. The PRF, the master secret, the key block and both
  Finished values stay in native memory. Proven against servers held to TLS 1.2: PostgreSQL 18,
  MySQL 8.4 (with a heap dump: the full `caching_sha2_password` login sends the password inside
  TLS, and it is not on the heap), SQL Server 2025 and Oracle Free 23 over TCPS.
- **SQL Server's TDS 7.4 on the own stack.** Its handshake inside the pre-login packets is TLS 1.2
  by construction and always needed the JDK's TLS; now SQL Server 2016 to 2022 log in without
  the password passing through the heap (`tds=8.0` still gives TLS 1.3).
- **No fallback to JSSE.** `tlsStack=auto` (the default) is the own stack for every server; the
  fallback added for SEC-04 is removed. A server that speaks neither TLS 1.3 nor the TLS 1.2
  profile is refused with a message naming `tlsStack=jsse`, which still reaches it.
  `-Dseclume.tls.tls12=false` keeps the own stack to TLS 1.3, and
  `-Dseclume.tls.requireExtendedMasterSecret=false` lets a TLS 1.2 server without the extended
  master secret through.
- **X25519 and P-384, and HelloRetryRequest.** X25519 is offered with a share beside P-256 and
  P-384 without one; a TLS 1.3 server limited to P-384 asks for it with a HelloRetryRequest,
  which is followed once and checked strictly (`HelloRetryRequestTest`, `TlsGroupsTest`
  against JDK servers allowing one group each).
- `seclume-verify` no longer answers a refused TLS version with "check host, port and firewall".
- TESTING.md: `network.tlsprotocols` does limit SQL Server 2025's strict encryption, which is how
  the TLS 1.2 profile is tested against it; and how to start each server held to TLS 1.2.

### Faster: the pool's session reset no longer waits for the server

- Since every used session is reset on return, PostgreSQL (`DISCARD ALL`) and MySQL
  (`COM_RESET_CONNECTION`) waited a full round trip on every return. The reset is now sent on
  return and its answer read before the next command goes out - no statement ever reaches a
  session whose reset was not confirmed. A refused reset closes the connection (SQLState
  08006) and the next borrower's statement is never sent (`DeferredDiscardTest`,
  `ProtocolTest`). SQL Server already reset with the next request; Oracle is unchanged.
- MySQL drops its prepared statements with the reset. The ones a borrow used are prepared
  again in the same write as the reset, so the next borrower finds them ready instead of
  paying a round trip each.
- Borrow and return: the clock is read once per return instead of three times, the borrow
  writes no volatile fields when leak detection is off, and the driver's handle link is
  looked up once per connection. Bare borrow-and-return over the seclume driver went from
  0.71 to 0.53 µs (HikariCP 0.55 µs, same machine and run conditions).

### Fixed: TLS wildcards cannot cover public suffixes

- Certificate hostname checks now reject wildcards such as `*.co.uk` and
  `*.com.au`, using the ICANN section of a bundled Public Suffix List with exact rules,
  wildcard rules and exceptions. Exact names and wildcards below a
  registrable domain remain supported, including internal DNS names.
- The data is loaded locally, with no new runtime dependency or network
  request. Missing or unreadable data refuses wildcard matches.
- PRIVATE hosting entries are not used as certificate issuance boundaries,
  preserving cloud-provider wildcard certificates such as those used by RDS.

### Fixed: `getInt` on text threw `NumberFormatException` instead of `SQLException`

- `getInt`, `getLong`, `getDouble`, `getBigDecimal` (and the narrower getters) on a column
  holding text that is not a number - `select 'abc'` - let the parser's
  `NumberFormatException` escape on all four drivers. A caller catching `SQLException` did
  not see it. It is now an `SQLDataException` with SQLState 22018, and the row stays readable
  (`TextIsNotANumberTest`, with all four servers, failing without the fix). Found through
  CodeQL's `java/uncaught-number-format-exception`.
- Smaller code-scanning findings: a null RAW bind on Oracle no longer risks a
  `NullPointerException` in sizing its buffer; the Oracle wire decoders count with `long` where
  the server sends a 64-bit count; `mkfifo` for `ProcessSecretProvider` is run by absolute path.

### SEC-04: seclume's own TLS is the default, JSSE only where a server needs it

- `tlsStack` has a third value, `auto`, and it is the default for all four drivers. A
  connection starts on seclume's own TLS 1.3; a server that refuses it before its ServerHello
  (TLS 1.2 only, no group in common, or hanging up on the ClientHello) is connected to again on
  the JDK's TLS, with a warning naming the server. That server is remembered for an hour.
- Until now the default was JSSE, whose AES-GCM copies decrypted plaintext through
  short-lived heap arrays, so a login sent in clear text inside TLS reached the heap.
- `tlsStack=seclume` refuses servers without TLS 1.3 and allows no fallback; `tlsStack=jsse`
  keeps the previous behaviour. SQL Server reaches the own stack only with `tds=8.0`.
- The handshake reports such refusals as `TlsVersionRefused`; a certificate the client refuses
  never is one. Proven against JDK servers held to TLS 1.2 or to a foreign group, a listener
  that hangs up, and a PostgreSQL limited by `ssl_max_protocol_version=TLSv1.2`
  (`TlsVersionRefusedTest`, `TlsFallbackTest`, `LocalTlsStackAutoTest`).

### SEC-01: every used pooled session is reset

- The pool resets each used Seclume connection on return, whatever the SQL tracker
  noted: stored procedures and functions can set state it never sees. Unwrapping
  counts as use; a failed reset retires the connection.
- PostgreSQL now resets with `DISCARD ALL`, so prepared statements no longer survive
  a borrow. MySQL and SQL Server reset on every used return.
- Oracle sessions are retired after a used borrow; the next borrow logs in anew.
- `detach()` / `adopt()` keep session and transaction; the reset happens when the
  adopted borrow is returned.

### SEC-02: asynchronous secret cleanup

- Owned `SecretScope` allocations now use shared arenas so timeout threads can
  wipe and release them. Concurrent closes wait for cleanup to finish.
- Caller-owned arenas retain their lifetime and thread restrictions; writers
  must be stopped before cleanup. `allocateShared` remains source compatible.
- Regression coverage includes async provider cleanup, complete capacity wipes,
  concurrent closes and TLS record-state handoff to another thread.

### Faster: `select 1` level with Connector/J

A plain `Statement` round trip on MySQL went from 45.0 to 41.6 µs against Connector/J's
41.4 (same machine, same server, JMH, 4 forks - within the error). Found by profiling it with
JFR; nothing about what is checked or wiped changed:

- **The receive buffer was wiped whole after every answer** - 32 KB on MySQL, and on Oracle at
  every packet. Only what the bytes reached is wiped now: nothing is ever written behind the
  filled mark, so the rest is still zero. PostgreSQL, whose buffer can be swapped, keeps a
  high-water mark and wipes a swapped-in buffer whole once. The three `ReceiveBufferWipeTest`s
  still hold, and fail when the wipe is removed.
- **Session-state tracking ran two regular expressions over every statement.** Exact filters
  in front: the leading expression can only match statements that begin with one of eight
  words, the other only text with `_`, `#` or `@` in it; a statement without a `;` is judged
  whole. `SessionStateTest` checks 20 000 random statements against the expressions alone.
- **MySQL's column descriptions were decoded into four strings each, every time.** A
  description byte-identical to the last one for that column is now taken over as it was.
- Small ones: no array and no string for an empty protocol string; a short run of zeroes
  written byte by byte instead of through a slice made for it.

The numbers in the README follow with the next recorded run (`BenchRecord`).

### CI: PgBouncer pinned, and its control on what still leaks

- PgBouncer 1.26.0 resets read-only between clients in transaction mode; the isolation level it
  still carries over. The control of `PgBouncerTest` asked for the read-only leak and went red
  when the unpinned `edoburu/pgbouncer:latest` moved from 1.25.2 to 1.26.0 on 30.09.2026. It
  now asks for the isolation level, which leaks on both - `proxyMode=transaction` is still
  needed - and the image is pinned by digest.

### Oracle: Kerberos

- `authentication=kerberos` for Oracle: no user and no password, the operating system's
  ticket - GSSAPI on Linux, SSPI on Windows.
- How it works:
  - The exchange runs inside the advanced negotiation.
  - The AP-REQ goes to Oracle without the GSS-API frame, as `Krb5Token`, and the server's
    AP-REP is checked for mutual authentication.
  - The login's second stage is sent without a user or password
    (`TtcLogin.phaseTwoExternal`), after protocol and data types are negotiated on their own.
- Combines with native encryption.
- Shown with an MIT KDC, Oracle Free 23 and a client in containers (`proof/kerberos.sh`):
  - the server reports KALICE by KERBEROS for alice@SECLUME.TEST, with and without AES256;
  - without a ticket, refused.

### Oracle: Windows-native authentication (NTS)

- `authentication=nts` for Oracle on Windows: no user and no password, the Windows logon
  session's credentials through SSPI.
- How it works:
  - NTLM's negotiate, challenge and authenticate messages travel inside the advanced
    negotiation; SSPI makes them, so no password or hash enters the process.
  - SSPI's NTLM is a separate context (`Gssapi.initiateNtlm`). The Kerberos context still
    never offers NTLM.
  - The login's second stage is the same as for Kerberos.
- `OracleOsLogin` (`KERBEROS`, `NTS`) stands in for the secret provider in both cases.
- Shown with Oracle Database Free 23.9 for Windows in a Windows Server 2022 VM
  (`proof/nts.sh`):
  - the server reports `OPS$<HOST>\SECLUME` by OS, with AES256 by default and with
    `nativeEncryption=required`, unencrypted with `nativeEncryption=off`;
  - a Windows user the database does not know is refused with ORA-01017.

### Oracle: Native Network Encryption

- Oracle's own encryption and checksums, for listeners that require them
  (`SQLNET.ENCRYPTION_SERVER`, `SQLNET.CRYPTO_CHECKSUM_SERVER`) rather than offering TCPS.
  Those listeners used to hang up after the ACCEPT, and the driver reported only "the login
  failed".
- New option `nativeEncryption`:
  - `accepted` (default): as Oracle's client, negotiated when the server asks for it.
    Nothing changes for any other server, not even a round trip.
  - `requested`, `required`: offered in the CONNECT. `required` refuses a plain session, and
    a listener at Oracle's defaults agrees to it.
  - `off`: a server that requires it is refused before the login, with the reason.
- AES-256/192/128-CBC with SHA-256/384/512 checksums. RC4, DES, MD5 and SHA-1 are not offered.
- Everything keyed lives in native memory:
  - the Diffie-Hellman exponent, through the new `DiffieHellman` and a constant-time
    `modPowSecret`;
  - the shared secret, the AES keys and the checksum keystream.
- Detaching or snapshotting a session under native encryption is refused, since the keystream
  cannot move.
- The protocol follows go-ora (MIT); see NOTICE, `licenses/go-ora-MIT.txt` and PROVENANCE.md.
- Shown against Oracle Free 23 with encryption and checksums REQUIRED (`proof/nne.sh`,
  `LocalOracleNneTest`):
  - the server's `v$session_connect_info` names AES256 and SHA256;
  - large binds and results go out in many sealed packets;
  - failing statements go through the markers and the re-keying;
  - the heap dump holds no password;
  - `required` against a default listener encrypts too.

### MariaDB: `client_ed25519` and `parsec`

- The two MariaDB logins by signature, where the server keeps only a public key:
  - `client_ed25519`: the server's scramble signed under the key expanded from the password;
  - `parsec`: an empty packet asks for the ext-salt, the seed is PBKDF2-SHA-512 of password and
    salt, and the client's own scramble goes with the signature over both.
- New `crypto/Ed25519`: signing only, on native memory, the one curve computed by seclume itself.
  No provider can do `client_ed25519` (MariaDB expands the password, not a 32-byte seed), and
  CNG has no Ed25519.
  - Checked against RFC 8032, against the JDK for 200 random keys and messages, and against
    MariaDB's documented key for `secret`.
  - About 2.5 ms per signature.
- The fake server checks both answers with the JDK (`Ed25519LoginTest`); against MariaDB 11.8
  both users log in, a wrong password is refused and the heap is clean
  (`LocalMariaDbEd25519Test`, `proof/ed25519.sh`).

### Mail: this host's name looked up once, not per session and per message

- `SeclumeMail.of` without an `ehlo` option looked this host's name up with a reverse DNS query
  every time, and Jakarta Mail did the same again for every default sender and Message-ID.
  Neither keeps the answer; where no PTR record answers, each lookup waits for the resolver's
  timeout - 4.5 s on a Windows machine. The name is now found once per JVM and kept, and a
  session built by `SeclumeMail.session` carries it as `mail.host` - the value Jakarta Mail
  would have looked up itself - unless the caller set `mail.host` or `mail.from`. The mail
  tests went from 88 to 17 s.

### PostgreSQL: the receive buffer grows with the bytes, and the tests run faster

- **Fixed:** the receive buffer doubled on every read instead of when it was full. A server
  announcing a message of almost a gigabyte and sending it a byte at a time had the client
  holding - copying and wiping on the way - a gigabyte of native memory after 69 bytes. It now
  grows only when the bytes that arrived have filled it (`AnnouncedLengthTest`). Found by the
  run time of the dribbling fuzz sweep: 9 s, where the other drivers take a tenth of a second,
  and 0.04 s now.
- The tests: classes side by side with `@Isolated` on everything global, keytool inside the
  test JVM, and fixtures that had been silently skipping brought back (YugabyteDB, XA two-phase
  commit, PostgreSQL 17 direct TLS) - see TESTING.md. Five tests that did not wait for their
  helper process on Windows fixed.

### TLS: no sequence number wraps round, and the record layer is fuzzed

- **Fixed:** a frozen TLS connection (`TlsConnection.thaw`) could carry the last sequence
  number, 2^64 - 1; after one more record the key went on at 0 and repeated a nonce under the
  same AES-GCM key. `TlsMigration.decode` now refuses sequence numbers of 2^63 and more, and a
  record key refuses its last number in both directions (RFC 8446 section 5.3). In ordinary
  traffic the number is out of reach; a written-down state from another node was the way in.
- Coverage-guided fuzzing of the TLS client, nightly with the four decoders: before the key,
  the encrypted flight, the records after the handshake (`PostHandshakeRecords`: what reaches
  the application must be exactly a prefix of the data records) and the frozen state
  (`FrozenConnections`). Deterministic samples in every build (`TlsRecordFuzzSampleTest`).

### Kerberos on Windows: SSPI

- The Kerberos logins now work on Windows through SSPI (`secur32.dll`, the Kerberos package,
  mutual authentication required):
  - SQL Server's `authentication=kerberos`;
  - PostgreSQL's `gss`;
  - MariaDB's `auth_gssapi`.
- The credentials are the logon session's: from the domain logon, or from `runas /netonly`
  outside a domain. No password or key enters the process.
- `Gssapi.Context` is now an interface, with MIT's library behind it on Linux and SSPI on
  Windows. `SspiTest`: the library binds, and an unknown service is refused with its SSPI
  status by name.
- Shown from a Windows 11 machine outside any domain (`seclume-postgresql/proof/sspi.ps1`,
  server side `sspi-server.sh`), against an MIT KDC and PostgreSQL 16:
  - with alice's network credentials: logged in as alice by `gss`;
  - without them: refused with `SEC_E_NO_CREDENTIALS`.
- The script puts the machine back byte for byte: the hosts file, and `ksetup`'s realm, KDC
  and mappings.
- Shown from a domain member as well: a Windows Server 2022 VM joined to the Samba AD domain
  of `seclume-sqlserver/proof/kerberos.sh`, the proof run as `SECLUME\alice`. SQL Server
  reported `SECLUME\alice`, `auth_scheme` KERBEROS, encrypted, from the VM's address. The VM,
  the domain and everything that belonged to them were removed afterwards.
- Outside a domain, against Active Directory, Windows 11 24H2 and later gets the TGT but asks
  for no service ticket with it. This happened with Samba 4.17 and 4.22, and `klist get`
  fails the same way. It matches the reported regression for machines outside the domain.

### Kafka: PLAIN and OAUTHBEARER with the secret off the heap

- New login modules for SASL PLAIN and OAUTHBEARER in `seclume-kafka`:
  `SeclumePlainLoginModule` and `SeclumeOAuthBearerLoginModule`.
  - They give Kafka a placeholder instead of the password or token.
  - `SeclumeSslEngineFactory` (`ssl.engine.factory.class`) puts Kafka's TLS on seclume's own
    TLS 1.3 stack.
  - As the SaslAuthenticate request is encrypted, the engine writes the secret and the
    lengths that follow from it into the request from native memory.
- OAUTHBEARER has two token sources:
  - the OAuth 2.0 client credentials grant of `seclume-http` (`token-url=...`, new public
    `OAuthClientCredentials`);
  - any secret provider, such as a token file, `azure-managed-identity` or `gcp-metadata`.
  - `extension_*` options are sent as SASL extensions.
- Both modules refuse to log in without `SASL_SSL` and that engine factory.
- Shown three ways:
  - Kafka's own serialisation and parsing (`SaslAuthenticateRewriterTest`, SaslAuthenticate
    v0 to v2).
  - A Kafka 4.1 broker on SASL_SSL (`LocalKafkaSaslSslTest`): PLAIN, OAUTHBEARER and SCRAM
    produce and consume, and the heap dump holds neither the password nor the token.
  - A control: Kafka's own `PlainLoginModule` on the JDK's TLS, where the same search finds
    the password.
- `seclume-kafka` now compiles against `kafka-clients` (scope `provided`) and has no
  `module-info` any more, like the other client modules.

### Redis: Lettuce with the password off the heap

- New `SeclumeLettuce.client("rediss://...")` in `seclume-redis`.
  - Lettuce gets a random placeholder for the password.
  - The password is written in its place from native memory, with its RESP length:
    - for `rediss://`, inside a Netty `SslHandler` on seclume's own TLS 1.3 engine;
    - for `redis://`, by the first handler before the socket.
  - This covers every `AUTH` and `HELLO`, reconnects included.
- Shown against Redis 8 (`LocalLettuceTest`):
  - plain and TLS logins;
  - a server-side kill and the new login after it;
  - a wrong password and an untrusted server refused;
  - a heap free of the password, where the control (Lettuce given the password) leaves it.

### TLS: seclume's TLS 1.3 client as an `SSLEngine`

- New `SeclumeSslEngine`, for clients that take an engine rather than a socket, such as Kafka
  and Netty.
  - The handshake runs on a virtual thread over an in-memory pipe, and `wrap` and `unwrap`
    wait for it, so no delegated task is ever asked for.
  - After the handshake, whole records pass through `wrap` and `unwrap`.
  - An `Outgoing` hook may replace plaintext with bytes from a `SecretScope` on its way into
    the cipher.
- `SeclumeSslEngineTest` runs it against the JDK's engine as the server:
  - handshake, data both ways over many records, the replacement;
  - a wrong host name and an unknown CA refused;
  - `close_notify` on close.

### TLS 1.3 client: legacy_version ignored, as RFC 8446 requires

- seclume's own TLS client refused a ServerHello whose `legacy_version` was not 0x0303,
  with a `protocol_version` alert. RFC 8446 section 4.2.1 says the client MUST ignore that
  field when `supported_versions` is present, and this client requires `supported_versions`
  to say TLS 1.3 in every case. Found by TLS-Anvil (`8446-oysw9PbeiT`), the one test that
  failed in its first run.

### Faster PBKDF2 (SCRAM, Oracle 12c)

- `Hmac` hashes the padded key once and restores that state for every message instead of
  hashing both pads again on each `doFinal`. That removes two of the four hash compressions
  in every PBKDF2 round. Measured 4096 rounds, best of several runs on a 2-vCPU host:
  SHA-256 about 4.5-6 ms before and 2.7-4 ms after; SHA-512 about 6.6-8.7 ms before and
  3.5-4.7 ms after, which puts SHA-512 on a par with the JDK. `Pbkdf2Benchmark` in
  `seclume-bench` measures it with JMH, no database needed.
- Tried and not kept: PBKDF2 through OpenSSL 3.0's `PKCS5_PBKDF2_HMAC` was no faster than
  this, and it would have put copies of the password in OpenSSL memory that is not kept out
  of core dumps. Unrolling SHA-256's rounds ran out of registers under C2 and was slower.

### Security: findings from an external audit (28.09.2026)

- **Secret managers are asked over seclume's own TLS 1.3 by default.** Vault, AWS Secrets
  Manager, Azure Key Vault and Google Secret Manager used the JDK's `SSLEngine`, whose AES-GCM
  decrypts a direct buffer through short-lived `byte[]` on the heap - so the answer, with the
  password in clear text, passed through the heap until the next collection. A heap dump
  taken with `live=false` before that collection could contain it.
  `-Dseclume.secretFetch.tlsStack=jsse` brings the JDK's TLS back for a server that cannot do
  TLS 1.3 with P-256, with that exposure.
- The JSSE layer (`tlsStack=jsse`, the database default) zeroes its three direct buffers on
  close. They held decrypted records and were freed without being erased.
- `SecretScope.close()` from a thread that does not own the scope is refused with
  `WrongThreadException` and leaves the scope open for its owner. It used to mark the scope
  closed and then fail in the wipe, leaving the secret in memory for good.
- `Scram.close()` zeroes what is left in its arena, as its documentation always said.

### Events and metrics for every module

- New JFR events: `space.seclume.SecretUse` for every secret seclume writes into a request
  (HTTP, Kubernetes, JGit, gRPC, AWS, Azure Storage, LDAP, RabbitMQ), and `space.seclume.Signature` for every
  signature made or checked with a key held off the heap (TLS server keys, SSH, Google, JWT,
  webhooks).
- Mail logins (SMTP, IMAP, POP3) are `space.seclume.Authentication` events, like database
  logins. The event's `kind` field is now labelled "Kind".
- The Spring starter's metrics bridge adds `seclume.authentications`, `seclume.secret.uses`,
  `seclume.signatures`, `seclume.secret.reads` and `seclume.tls.handshakes`.
  `seclume.metrics.events=true` turns the bridge on without a database.
- `seclume-tck`: `Recorded.during(...)` returns the events a piece of code emitted.

### Rotation without a restart

- `SecretWatch` in the core notices a secret that changed at its source. It compares keyed
  fingerprints in native memory and holds neither the secret nor a plain hash of it.
- The pool: `watchSecret(provider, interval)`; Spring:
  `seclume.datasources.<name>.pool.secret-watch-interval`.
- TLS server keys and certificates: `SeclumeKeys.keyManager(chain, keySpec, interval)`,
  `SeclumeTomcat.enableHttps(..., interval)`; Spring:
  `seclume.ssl.bundles.<name>.reload-interval`. A renewed pair is served from the next
  handshake on, and a half-finished renewal is refused.
- The JFR event `space.seclume.SecretRotation`, and the Micrometer counter
  `seclume.secret.rotations`.
- `seclume-pool` now requires `seclume.core` transitively.

### Heap check for audits

`seclume-heapcheck` checks existing dumps (`--dump`) and several secrets at once
(`--secret-file` repeated, `--secret-dir`). It looks for binary secrets as bytes and writes
Markdown or JSON reports (`--report`) that hold no secret and no hash of one.

### Any HTTP client: `SeclumeSslSocketFactory`

An `SSLSocketFactory` in `seclume-http` for OkHttp, `HttpsURLConnection` and anything else
that takes one. The client holds placeholders. seclume's TLS writes the secrets into
HTTP/1.1 heads, Basic logins included, or into HTTP/2 header blocks (`http2()`).

### Kubernetes: `seclume-kubernetes`

The official Java client, in a pod or with an explicit API server. The service account
token is read from its file for each request.

### Git: `seclume-jgit`

JGit over HTTPS: the password or access token is written into the Basic login from native
memory.

### gRPC: `seclume-grpc`

The OkHttp transport over seclume's TLS with call credentials that hold a placeholder: a
bearer token or an API key header.

### AWS: temporary credentials and presigned URLs

- `credentials=instance`, `container` and `web-identity` cover EC2, ECS and EKS Pod Identity,
  and EKS IRSA.
- The secret key and the session token stay in native memory. The token is signed there and
  written into each request by seclume's TLS, as the SDK's Apache 5 client's socket.
- `SeclumeS3Presigner` presigns S3 URLs with the key off the heap.
- Spring: `seclume.aws.credentials`.

### Azure Storage: `seclume-azure`

Shared Key signing for Blob, Queue, File and Data Lake. The account key is decoded and used
in native memory. Tested against the SDK's own credential and against Azurite.

### Google Cloud: `seclume-gcp`

Service account credentials: the key file is read into native memory, and its private key
is decoded by OpenSSL. The auth library signs through seclume's JCA provider.

### Keys: Ed25519, OpenSSH key files, JSch

- `seclume-keys` reads Ed25519 keys and OpenSSH's own key format. The conversion runs in
  native memory, including RSA's CRT values.
- `seclume-ssh` adds `SeclumeJschIdentity`, which covers Ed25519, ECDSA and RSA for JSch.

### Core: `SecretFetch.sendSecretBody`, `AwsInstanceRole.validUntil`

Two additions to the core:

- `SecretFetch.sendSecretBody` sends a request whose body comes from native memory.
- `AwsInstanceRole.validUntil` says when the instance role's credentials expire.

A caller's own `Accept` header now replaces the default one.

### Security audit 27.09.2026

Fixes for the known findings K1–K6 and N1–N8 and for twelve new ones; the report is on
pull request #38. Of note for users:

- **`-Dseclume.mlock.required=true`**: fail closed when a secret's memory cannot be locked and
  kept out of crash dumps. The default is unchanged, but a failed dump exclusion now warns.
- **`seclume-crac`** waits for borrowed connections and open secrets before a checkpoint,
  wipes cached credentials, holds new secrets back until the restore and reseeds OpenSSL's
  random generator after it (`seclume.crac.quiesceMillis`, `seclume.crac.holdSecrets`,
  `seclume.crac.holdMillis`).
- **The pool** never parks or hands out a connection whose credential has actually expired;
  the planned replacement a margin before stays as it was.
- Vault's cached credential is now usable - and wiped - from any thread.

### Tests: Project Wycheproof

The cryptography seclume implements itself now also runs against Project Wycheproof's test
vectors: AES-GCM (in Java and through OpenSSL or CNG), HMAC, HKDF and PBKDF2 with SHA-1/256/384/512,
and P-256 key agreement with invalid, twisted and malformed peer points. About 1,800 cases,
counted so a skip cannot grow unnoticed. See [TESTING.md](TESTING.md).

### Private keys off the heap: `seclume-keys`, `seclume-ssh`

RSA and EC private keys are decoded by OpenSSL from native memory and kept there. A JCA
provider signs with them. Uses:

- TLS servers: an `SSLContext`, a `KeyManagerFactory`, or `SeclumeTomcat` for embedded Tomcat.
- Spring SSL bundles, via `seclume.ssl.bundles.<name>` and `seclume.server.ssl.bundle`.
- SSH/SFTP logins with Apache MINA SSHD.

### AWS: `seclume-aws`

A SigV4 signer for the AWS SDK for Java 2. The secret access key is read into native memory
for each signature and wiped afterwards. It works for S3, SQS and every other client, and for
S3-compatible stores. Its signatures are compared byte for byte with the SDK's own signer.
Async clients are supported too: their body is collected before it is signed.

### Spring Boot: AWS, LDAP and SSH from `application.properties`

| Properties | What you get |
| --- | --- |
| `seclume.aws.*` | A customizer for every client Spring Cloud AWS makes |
| `seclume.ldap.url` | The `LdapContextSource` for `LdapTemplate` and Spring Security |
| `seclume.ssh.*` | An `SshClient` |
| `seclume.sftp.*` | Spring Integration's `DefaultSftpSessionFactory` |

### LDAP: `seclume-ldap`

A JNDI socket factory for LDAP, Active Directory and Spring LDAP. It writes the service
account's password into the simple bind from native memory, over seclume's TLS 1.3.

### AWS signatures: non-ASCII text is encoded as UTF-8

`AwsSigV4.urlEncode` encoded each non-ASCII character by its UTF-16 value (`%FC` for `ü`) where
AWS signs its UTF-8 bytes (`%C3%BC`). Secrets Manager names and RDS user names with such
characters could not be signed correctly.

### Tests: `CredentialExpiryTest` waits for the retirement

The pool counts the replacement connection before it retires the old one. The test read the
retirement count too early and could fail depending on timing.

### Post-quantum key exchange on Windows

X25519MLKEM768 now runs on Windows too, through CNG, where Windows 11 has
ML-KEM since its post-quantum update (`BCryptDecapsulate`, the `ML-KEM`
provider with parameter set `768`). The X25519 half is CNG's ECDH on
`curve25519`. As on Linux, both private keys stay native handles and the
64-byte secret goes into native memory (`CngMlKem`). A Windows without the
update is found by generating one real key pair at start-up; there the
ClientHello stays P-256 alone, as before.
- **Byte order:** CNG's curve25519 public blob is the RFC 7748
  little-endian u as it is; only the raw secret comes reversed, as it does
  for P-256. Found against the JDK's own ML-KEM and X25519, which play the
  server in `HybridMlKemTest` - twenty rounds, the same 64 bytes on both sides.
- **Low-order points:** OpenSSL refuses an all-zero X25519 result itself;
  for CNG it is checked here (RFC 8446, 7.4.2).
- `BCryptDecapsulate` is registered for a native image.

Shown on Windows 11 (build 26200.9457) against cloudflare.com and
www.google.com: `TLS_AES_256_GCM_SHA384 with X25519MLKEM768`, through the
verified Finished; the control with `-Dseclume.tls.postQuantum=false`
negotiates P-256 against the same servers. `proof/PqProof.java` takes
`host port` for this.

And against OpenSSL 3.5.8 `s_server` in containers, from the same Windows
machine, the three runs of `proof/pq.sh`: a hybrid-only server negotiates
X25519MLKEM768, a P-256-only server gets P-256 at once, and the control - the
hybrid-only server with the hybrid switched off - refuses with
`handshake_failure`, so the first run really used ML-KEM from CNG.

### RabbitMQ: `seclume-rabbitmq`

A `ConnectionFactory` for the official client and Spring AMQP. The login is written from native
memory into `Connection.Start-Ok` over seclume's TLS 1.3, and the client only ever holds a
placeholder. Automatic recovery logs in the same way. A CI job runs it against a real broker.

### TLS: closing while another thread reads no longer crashes the JVM

`close()` freed the native cipher state while a reader thread could still be decrypting with
it. That caused a SIGSEGV in `EVP_DecryptUpdate`, found by RabbitMQ's recovery test, and
anything else that closes from another thread could hit it too (`Connection.abort`, pool
eviction). Reads and writes now hold locks. `close()` closes the socket first, then waits for
them before freeing. A KeyUpdate answer from the read path takes the write lock.
`ConcurrentCloseTest` closes mid-stream 200 times.

### HTTP: `auth=jwt`, a JWT the client signs itself

For APIs that take a signed JWT instead of a secret, such as GitHub Apps, Google service
accounts, Apple and Zoom. `seclume-http` signs the token with the key held by OpenSSL (or an
HMAC key read per use), reuses it until shortly before it expires, and signs it afresh after
a 401. The options are `jwt-iss`, `jwt-sub`, `jwt-aud`, `jwt-ttl`, `jwt-alg` and `jwt-kid`.
OAuth and self-signed tokens now share one bearer mechanism.

### JWT and webhooks: `seclume-jwt`, signing keys off the heap

A new module. `SeclumeJwt` signs tokens with HS256/384/512, computed in native memory with
the key read per use and wiped. It signs RS, PS and ES tokens (256/384/512) with a private key
that OpenSSL decodes from native memory and holds, so the JVM never sees it. It also verifies
HMAC tokens: the algorithm is taken from the key, `none` and swapped algorithms are refused,
signatures are compared in constant time, and `exp`/`nbf` are checked. `SeclumeHmac` checks
GitHub, Stripe and any other HMAC webhook signature. In `seclume-core`, the new
`OpenSslSigningKey` decodes PEM or DER private keys with `OSSL_DECODER` and signs with
`EVP_DigestSign`. `NoKeyOnTheHeapTest` proves it, and every signature is checked against the
JDK's own crypto.

### HTTP: OAuth 2.0 without a client secret (`client-auth=private_key_jwt`)

The token request carries a JWT assertion signed with the application's private key (RFC
7523), with the `x5t#S256` thumbprint from `assertion-certificate=` for Entra ID. No client secret
is needed at all.

### TCK: secrets of bytes

`NoSecretInHeap.assertAbsent` searches a `.bin` or `.der` file as bytes and in base64. A key
decoded on the heap, its DER in a `byte[]`, is found as surely as a password in a `String`.

### HTTP: OAuth 2.0 client credentials with the client secret and the token off the heap

`auth=oauth2` in `seclume-http` fetches an access token from the token endpoint (Entra ID,
Keycloak, Okta, Auth0) and sends it as a bearer token. The client secret is form-encoded, and
for `client-auth=basic` base64-encoded, in native memory. With `post`, the Content-Length is
written there too. The access token is read from the TLS-decrypted answer, parsed in native
memory and kept there. It is renewed before it expires and once more when the API answers
401. `NoCredentialOnTheHeapTest` now checks the client secret, the issued token and the
Basic form as well.

### Starter: HTTPS APIs from `application.properties`

`seclume.http.clients.<name>.url` in `seclume-spring-boot-starter` makes a `RestClient` bean for
each name, with its own server and its own secret sent off the heap. With
`seclume.http.clients.<name>.interface`, an `@HttpExchange` interface is made on the client as
well. Each client starts from Boot's `RestClient.Builder` where one is present, and no builder
bean is added, so Boot's own is left alone. seclume-http and spring-web are optional
dependencies of the starter.

### HTTP: `seclume-http`, REST APIs with the API key or token off the heap

A new module: an HTTPS client whose credential (a bearer token, an API key in a header of the
API's own, or a Basic password) is read from the secret provider for each request, written
as a header line from native memory into seclume's own TLS 1.3, and wiped. It goes only to the
URL's origin: requests elsewhere are refused, redirects are not followed, and a request that
sets the header itself is refused. HTTP/1.1 with kept connections, and fixed-length, chunked
and close-delimited bodies. It works on its own or as `SeclumeHttpRequestFactory` below
Spring's `RestClient` and `RestTemplate`. `NoCredentialOnTheHeapTest` proves it with the
servers in a JVM of their own, including a control.

### TLS: a server's `user_canceled` before its `close_notify` ends the stream, not the read

The JDK's TLS server sends the warning alert `user_canceled` ahead of its `close_notify` when
it closes right after answering, which RFC 8446 6.1 allows. The own stack threw it as an
error. An HTTP server with `Connection: close` hit it first, but any JDK-based server could.
It is now read as the announcement of the close that follows. `UserCanceledCloseTest`
reproduces it against the old code.

### TLS: the post-quantum key exchange is tested end to end in CI

The own stack has offered the hybrid X25519MLKEM768 wherever OpenSSL 3.5 is there, but only
the ClientHello was under test: the CI machines have OpenSSL 3.0, so every handshake there ran
with the hybrid off. A new CI job builds OpenSSL 3.5 (cached, the tarball checked against its
published SHA-256) and `HybridHandshakeTest` connects to its `s_server`. When the server accepts
only the hybrid, the handshake completes and the server itself reports X25519MLKEM768 as the
shared group. With the hybrid switched off, the same server refuses the client. A P-256-only
server still gets a connection. Where `SECLUME_OPENSSL35` is set, a libcrypto without ML-KEM
fails the test instead of skipping it, so the job cannot quietly stop testing anything.

### SQL Server and Oracle: two lengths off the wire reached an array allocation unchecked

The first nightly coverage-guided fuzz run found both on 27.09.2026. A `sql_variant` whose
property count exceeded its length (SQL Server) and a chunked column name whose chunk length
turned negative when cast to an int (Oracle) ended as `NegativeArraySizeException` - no
`SQLException`, and nothing a caller or a pool can act on. Both are now refused as a malformed
answer, which reaches the application as a connection failure. On the same paths the length is
checked against the buffer before an array of that size is made, so a length that is large
rather than negative cannot become an `OutOfMemoryError` either. `TdsValuesMalformedTest` and
`TtcDescribeMalformedTest` reproduce both findings byte for byte against the old code. The
fuzz workflow now uploads findings from where Jazzer writes them; the first run uploaded none.

### Mail: `seclume-mail`, sending and reading with the password or OAuth token off the heap

A new module, for all three mail protocols: sending over SMTP and reading over IMAP and POP3.
It logs in itself, from native memory: SMTP `AUTH PLAIN`, `LOGIN` or `XOAUTH2`; IMAP
`AUTHENTICATE PLAIN` or `XOAUTH2` (with or without SASL-IR) or `LOGIN` with the password as a
literal; POP3 `AUTH PLAIN` or `XOAUTH2` or `USER`/`PASS`. The argument is built and
base64-encoded off the heap and written to seclume's own TLS 1.3 stack, with STARTTLS
(`smtp://`, `imap://`, `pop3://`; a server without it is refused) or implicit TLS (`smtps://`,
`imaps://`, `pop3s://`). Bytes injected after the STARTTLS reply are refused. The secret
providers are the JDBC drivers', including OAuth tokens from the machine's Azure or GCP
identity (Microsoft 365, Google).

`SeclumeMail.session(urls...)` makes a Jakarta Mail session in which `smtp`, `imap` and `pop3`
(and their `s` variants) are served by seclume under their usual names; nothing is registered
globally, and other sessions are unchanged. It goes to Spring's `JavaMailSenderImpl`, Spring
Integration's mail adapters or Camel as it is. For reading, Angus Mail's own IMAP and POP3
stores run on a socket seclume has already logged in: IMAP is told so with `PREAUTH`, and
POP3's `USER`/`PASS` are answered by the socket and never reach the server. A password handed
to Jakarta Mail or Spring is refused. `SeclumeMail.of(url)` sends without Jakarta Mail, or
opens a store. With `seclume-spring-boot-starter`, `seclume.mail.send` and `seclume.mail.read`
in `application.properties` are all it takes: the starter makes the `Session` and a
`JavaMailSender`, Boot's own mail sender steps aside, and `spring.mail.password` is refused.

The mail itself is the application's data and stays a normal heap object.
`NoCredentialOnTheHeapTest` proves the claim with the servers in a JVM of their own: after
logging in with every mechanism of all three protocols, alone and through Jakarta Mail,
neither password nor token nor their base64 wire forms are in the heap dump, and a control
that puts one there is found.

The README and the project description now say what seclume has become: clients whose
credentials never reach the heap - databases, Kafka, Redis and mail - rather than JDBC drivers
alone.

### TLS: the record layer of `tlsStack=seclume` is up to 3 times faster, its Java AES-GCM 4 times

`RecordBenchmark` (new, no database needed) measures one record sealed and opened. With OpenSSL a
64-byte record took 1.5 µs and takes 0.5 µs now, a 16 KiB record 5.4 to 5.9 µs and 3.4 to
4.3 µs now: no arena per record any more, and the OpenSSL downcalls are exact-typed instead of
going through `invokeWithArguments`. The constant-time Java AES-GCM, which platforms without
OpenSSL or CNG get (macOS among them), went from 9.5 to 2.2 ms per 16 KiB record: the S-box
inversion with four multiplications instead of thirteen, four counter blocks per pass, bit
planes by 8x8 transposes. It is still some 500 times slower than OpenSSL, and TLS now logs a
warning once when it falls back to it. Details and both runs in BENCHMARKS.md.

### `tlsPin` refused one server key in 64

A pin whose base64 starts with '/' - one key in 64 - was read as curl's `sha256//<base64>`,
lost its first character and was refused as "not base64", so such a server could not be pinned
at all. A leading '/' is now taken for curl's extra slash only when the pin does not decode to a
SHA-256 without it. `TrustChoicePinTest` reads every first character both ways; the same bug
made `TrustChoiceTest.thePinnedKeyIsTrusted` fail on one CI run in 64.

### TLS: post-handshake messages are checked, not dropped

On an established `tlsStack=seclume` connection only NewSessionTicket (dropped) and KeyUpdate
are accepted now. A KeyUpdate has to be exactly one byte of 0 or 1 and end its record; anything
else is `illegal_parameter`. Every other handshake message is `unexpected_message`. Before,
those were dropped without a word, and a KeyUpdate of 2 to 255 counted as "not requested". The
alert goes to the server and the connection is closed. `PostHandshakeTest` covers each case,
and three legal ones as the control.

### Security: `tlsStack=seclume` accepted a server that never authenticated

**Critical, fixed.** The own TLS stack checked the server's certificate and its
CertificateVerify only when those messages arrived. A server - or anybody in the middle - that
sent EncryptedExtensions and then its own Finished, with no Certificate and no
CertificateVerify, was accepted even under `tls=verify-full`, and `peerCertificate()` was null.
That is a working man-in-the-middle; a review reproduced it on 26.09.2026. The default stack
(`jsse`) was not affected.
- The server's flight is now read as the state machine of RFC 8446 section 4.4:
  EncryptedExtensions, optionally CertificateRequest, Certificate, CertificateVerify, Finished,
  each exactly once and in that order. Anything else ends the handshake with
  `unexpected_message`, which is also sent to the server.
- Certificate and CertificateVerify are required in every handshake, also through
  `connectWithoutAuthenticating`: that skips the trust and hostname check, not the proof that the
  server holds the key it presented.
- A second check before the application secrets are derived refuses a server with no
  certificate or no verified CertificateVerify, so that a later change to the order cannot bring
  the hole back unnoticed.
- `ServerFlightOrderTest` drives a scripted server that makes every signature and Finished valid
  where it stands, and refuses each broken order with and without trust. It also tries all 3905
  flights of up to five messages: exactly the two legal ones connect. The fuzzing now reaches the
  encrypted flight as well (`ServerHelloFuzzTest`, sampled in every build by
  `EncryptedFlightSampleTest`), and the sample finds the old hole at its seventh case.

## [0.10.0] - 2026-09-26

The three items listed under *Not yet* in 0.9.0 are done: the four wire
parsers are fuzzed, the compatibility matrix is generated from the test run
rather than written by hand, and the benchmark figures are recorded by a
harness that states the machine they came from.

Beyond that, in short:
- **Logins with no secret in the process**: Kerberos for PostgreSQL, MariaDB
  and SQL Server; PostgreSQL 18 OAuth; Azure SQL access tokens; RDS IAM and
  Secrets Manager from the EC2 instance role.
- **Beyond databases**: `seclume-kafka` (SASL/SCRAM) and `seclume-redis`
  (Jedis) without the password on the heap; `seclume-quarkus`, JVM and native.
- **Security work**: constant-time AES, Base64 and RSA; AES-GCM from the
  operating system; post-quantum key exchange; a code review's ten findings
  fixed; Semgrep, Trivy, CodeQL and Scorecard in CI.
- **Tested against real AWS**: seven bugs found there and fixed
  ([test-reports/aws-2026-09-26.md](test-reports/aws-2026-09-26.md)).
- A pool bug that lost a connection to every Spring `queryForStream`, and a
  login that could hang for ever on a silent server, fixed.

### Against real AWS: seven bugs no stand-in showed, and credentials from the instance role

A day on AWS (Aurora PostgreSQL, RDS MySQL and SQL Server, EC2 on x86 and ARM) found what
tests against stand-ins had not. The full log is in [test-reports/aws-2026-09-26.md](test-reports/aws-2026-09-26.md).
- **RDS IAM tokens were signed for the wrong service** (`rds` instead of `rds-db`), and every
  login was refused. The independently computed test vector shared the mistake. The token now
  matches the AWS CLI's, made in the same second, byte for byte.
- **`tlsRootCert=aws-rds` lacked the Amazon Trust Services roots** that Aurora's relay and RDS
  Proxy chain to. The four roots were added and checked against the JDK's trust store.
- **A login could hang for ever** on a server that accepted the connection and then went
  silent. An Aurora instance mid-failover did that. `connectTimeout` now bounds every wait of
  the login in all four drivers, and is lifted once logged in.
- **MySQL's IAM login broke**: 256 bytes were reserved for the answer, and a token is about
  370.
- **SQL Server 2019's TLS handshake overflowed** the buffer a flight is collected in on TDS 7.4.
- **Secrets Manager refused every signature**: a second `Content-Type` beside the signed one.
  AWS's own reason is now part of the error.
- **`aurora=true` refused a first `secondary` connection** before anything was known. It now
  learns the topology from whichever instance answers.
- **`credentials=instance`** for `rds-iam` and `aws-secrets-manager`: the EC2 instance role's
  temporary credentials from IMDSv2. The secret key and the session token go into native
  memory, and so does the metadata service's own token. `rds-iam` can now sign with a session
  token at all, and it writes the finished token, which is the password for fifteen minutes,
  straight into native memory. It used to be a `String` first.
- Also shown there: session moves, a real crash (`stop-instances --force`) and a real network
  partition across EC2 machines in splice and tunnel mode, and a crash taken over from an x86
  machine by an ARM machine. PostgreSQL and MySQL throughout.

### Aurora: failover without waiting for DNS

`aurora=true` on PostgreSQL and MySQL: after each login the driver reads the cluster's
instances from the instance itself, and the next connect tries them directly. The writer comes
first for `primary` and the readers first for `secondary`, with the cluster endpoint last. The
topology logic is generalised (`ClusterTopology`, which Patroni's now implements too). Shown
against a stand-in with PostgreSQL primary and replica (`proof/aurora.sh`): after the failover
the new writer is found in 29 ms, and without `aurora=true` the dead endpoint refuses.
- MySQL's role probe now reads `@@read_only or @@innodb_read_only`: an Aurora MySQL reader says
  it is one in the second.

### SQL Server: integrated login with Kerberos, and a LOGIN7 field table put right

`authentication=kerberos` (also `integratedSecurity=true`): LOGIN7 with `fIntSecurity` and the
first GSSAPI token, further tokens as SSPI packets. The login counts only when the server's
own token completes the context. Shown against SQL Server 2022 with a Samba Active Directory
(`proof/kerberos.sh`, domain controller, database and client in rootless containers).
- Found on the way: LOGIN7 had ten offset/length pairs before `ClientID` where MS-TDS has
  nine. `ClientID`, the SSPI pair and the rest sat four bytes late. That was harmless while
  all of them were zero, and wrong for the first token that had to go there.
  `Login7LayoutTest` pins the offsets.
- `authenticationMethod()` now says how the session logged in (password, token or Kerberos)
  instead of always "SQL login".

### The pool lost a connection to every `queryForStream`

`Statement.getConnection()` returned the driver's connection, not the pool's handle it was
made through. JDBC says it returns the connection that made the statement, and frameworks
rely on it: Spring's `JdbcTemplate.queryForStream` gives its connection back by closing
`statement.getConnection()`. Closing the driver's connection behind the pool's back ended the
session, and the pool never saw the handle return. Every streamed query cost the pool one
connection for good; after `maximum-pool-size` of them the pool was empty and waited out its
connection timeout. `DatabaseMetaData.getConnection()` and the XA handle had the same fault.
- Found by the build, not by a user: the Spring suite's JVM waited at exit for connections that
  could never come back, ten seconds per pool, and surefire killed it after thirty (61 s ->
  31 s for that module now).
- A driver connection now knows the handle in front of it (`Fronted`, set by the pool on
  borrow and by the XA connection on `getConnection()`, cleared on return). A statement or a
  metadata object names the handle that was in front when it was made; a cached statement
  names the handle that took it from the cache.
- `StatementsNameTheHandleTest`, all four, with and without the statement cache: the handle
  from every statement and the metadata, and closing what a statement names gives the
  connection back. With the handle not set, all four fail.

### Quarkus: the native image, built and checked

The extension had only been shown in JVM mode. The first native build failed. Quarkus
initialises classes when the image is built, and seclume's classes that bind native code
(CNG, OpenSSL, the memory lock) tried to do that on the build machine: `Cannot open library:
bcrypt.dll` on Linux. The extension now has the library's packages initialised at run time,
as a plain native image already does.
- `seclume-quarkus/native-it`: four datasources, built with GraalVM 25 in 1 min 44 s. From
  the binary all four log in (SCRAM-SHA-256, caching_sha2_password, LOGIN7 inside TLS,
  O5LOGON), and the image's own heap dump holds none of the four passwords. As a control,
  the same search finds the user name in the same dump.

### Redis: Jedis without the password on the heap

`seclume-redis`: a `JedisSocketFactory` that logs in before Jedis gets the socket. `AUTH` is
written from native memory, and over `rediss://` it goes through seclume's own TLS 1.3 with the
traffic keys off the heap as well. Jedis is given no password. Shown against Redis 8 with an ACL
user, plain and TLS 1.3, one connection and a pool. The heap dump afterwards holds no copy of
the password, while Jedis configured with it does. `proof/redis.sh` keeps only the password's
SHA-256 in the server's ACL file.

### Kafka: SASL/SCRAM without the password on the heap

The first client beyond databases. `seclume-kafka` holds a JAAS login module,
`SeclumeScramLoginModule`, that takes `username` and a secret provider's settings instead of
`password`, and a SCRAM-SHA-256/512 client that reads the secret into native memory for the
one step that needs it. Kafka's own module keeps the password as a `String` in the
configuration, a `String` in the JAAS subject and a `char[]` per login. It plugs in through
`javax.security.sasl` (a provider in front, stepping aside for logins it was not configured
for), so it compiles against no Kafka class.
- Shown against Kafka's `ScramSaslServer` in process, and against a Kafka 4.1 broker with
  kafka-clients 4.3.1: produce and consume with both mechanisms, a wrong password refused,
  the heap dump free of the password. With Kafka's own login module the same check finds it.
- SCRAM moved from the PostgreSQL driver into the core (`space.seclume.internal.Scram`),
  generic over the hash. It now encodes a user name as UTF-8 (it wrote each character's low
  byte, which PostgreSQL never noticed because it sends no name) and reports a server's
  `e=` error by its name.

### Constant-time crypto, and AES-GCM from the operating system

An outside review pointed at `Aes.java`: `SubBytes` looked up `SBOX[state byte]`, a table
indexed by secret data. That is the classic cache-timing channel against AES (Bernstein 2005;
Osvik, Shamir and Tromer 2006). The review was right, and the same pattern was in more places
than it named:
- **AES**: SubBytes and InvSubBytes, the key schedule's SubWord (indexed by the key itself),
  and `xtime`, which branched on the state's top bit;
- **Base64**: encoding the SCRAM client proof and decoding PEM keys went through tables;
- **RSA** (MySQL's password encryption): the multiplication skipped zero words, and the
  reduction branched on the bits of the value being reduced;
- **DPAPI hex decoding**: a branch per digit.

All of them are now arithmetic with masks and no branches or indexes on secret data:
- **The S-box is computed, not looked up.** It is the inverse in GF(2^8) (x^254 by an
  addition chain) and the affine map, evaluated bitsliced over all sixteen bytes of a block
  at once. `AesSubBytesTest` holds it to the table for all 256 inputs in both directions.
- **Base64** maps values to characters by range masks. `Base64OffTableFreeTest` checks every
  value and every byte, and an invalid character is no longer echoed in the error message
  (it may be part of a secret).
- **The RSA arithmetic** does the same work for every value: full rows, a carry stored
  rather than propagated in a loop, and an always-computed subtraction kept by a mask.

The price is speed. The constant-time Java AES is about seven times slower than the table
one: AES-GCM on 16 KB records went from 19 to 2.7 MB/s. That does not matter for Oracle's
login or the `encrypted` provider, which handle a few blocks. It matters for TLS records, so
those no longer use Java AES where there is a better one. **`AesGcmCipher`** takes OpenSSL's
EVP (Linux) or CNG (Windows), the libraries the TLS stack already needs for its key exchange.
They use AES-NI where the CPU has it, and they keep the key in their own key object, never
on the heap. Measured with CNG: **6.1 GB/s**, against 19 MB/s before. `AesGcmCipherTest` checks
that the native cipher agrees with the Java one byte for byte, across both key sizes and
lengths from 0 to 16 385 bytes, and matches NIST GCM test case 4. It also checks that a
flipped tag bit is refused with the output left zeroed. The same check ran against OpenSSL
3 on Linux (42 shapes). Elsewhere the constant-time Java version remains
(`-Dseclume.crypto.aesGcm=java` forces it).

### MySQL: `rewriteBatchedInserts`, and a fair batch benchmark

The README's biggest figure, 17.8 against 28.9 ms for a batch of 500 rows, compared seclume
with Connector/J's default. Connector/J sends a batch row by row by default and rewrites it
into multi-row inserts with `rewriteBatchedStatements=true`. With that set, it measured 5.4 ms
here, faster than seclume's 18. An outside review suspected this, and it was right.

Two changes:
- **`rewriteBatchedInserts=true`** does for seclume what Connector/J's setting does. A batch
  of a plain `INSERT ... VALUES (?, ...)` goes as multi-row inserts in blocks of up to 128
  rows. The rest is sent in powers of two, so a statement has at most eight shapes in the plan
  cache, and each shape's blocks are pipelined. It is off by default for the same reason as
  Connector/J's: a block succeeds or fails as a whole. The counts are 1 per row when a
  block's affected rows add up, and `SUCCESS_NO_INFO` when they do not. Anything the parser
  (`InsertBatch`) cannot take apart with certainty runs row by row:
  - `INSERT ... SELECT`, a `SET` form, a second tuple;
  - placeholders after the tuple;
  - a backslash or `#` comment, which MySQL reads differently from the generic scanner.
  `seclume-verify --migrate` now translates `rewriteBatchedStatements=true` into it.
- **`InsertBenchmark` measures both ways, with both drivers set alike** (`batching=default`
  and `batching=rewrite`). Without rewriting, seclume is ahead (17.9 against 29.1 ms). With
  it, neither is: every fork of either driver ran at about 5 or about 12 ms, a split that
  comes from the server. Both runs are in BENCHMARKS.md. The README table now shows only
  recorded rows; the LAN figures and the round-trip counts, which had no recorded run, are
  gone until they have one.

**Found on the way:** the first benchmark run of the new option failed at once. After a
rewritten batch the statement's parameters still held the last block's values, so the next
`addBatch()` took eight values instead of two. The tests had run one batch per statement.
The parameters are now cleared after a rewritten batch, and `LocalRewriteBatchTest` batches
the same statement three times.

### Longer fuzzing campaigns, and what the first one found

The coverage-guided targets had run for 30 to 60 seconds each. A 20-minute campaign per wire
decoder found one more defect within 80 seconds. **Oracle's chunked values** (LOBs and long
values in pieces) read a chunk length of up to 255 length bytes, unchecked. A length that came
out negative reached a memory copy as "size is negative". A chunk length now has at most four
bytes and must fit in what was received, otherwise the answer is refused as malformed. The
input is kept as a regression case.

The full campaigns (20 minutes each, about 25 million inputs in all) found three more:
- **SQL Server: a division by zero, and a loop of billions of steps.** A time scale off the
  wire above 18 made the tick divisor overflow to zero, and a `datetimeoffset` with a hostile
  length made the day correction step one day at a time over years of ticks. Scales above 7
  (SQL Server's finest) and time fields outside 3 to 5 bytes are now refused as malformed, and
  the day correction is one `floorDiv`.
- **Oracle: a session that never returned.** A sub-message whose length pointed backwards
  sent the answer walk round the same bytes for ever. The walk now requires every message to
  move forward, which catches this and any other parser that returns a position behind its
  start.
- **MySQL: a broken connection reported as usable.** An error packet whose SQLState was of
  class 08, the server saying the connection itself has failed, left the session open, and a
  pool would have handed it on. It now closes. PostgreSQL passed its 20 minutes (15.6 million
  inputs) without a finding.

To make hangs readable, the session contract now reports **where** the session was stuck: the
stack of the attempt, taken when the deadline passed. The Oracle hang was found with it. A
nightly job continues the search for 15 minutes per decoder.

### A code review, and what it found

A review of the uncommitted work, aimed at security and at doing what JDBC says, reported ten
findings. Each was checked against the code before anything changed. Nine were real:

- **SQL Server's default TLS checked no host name, and ignored `tlsRootCert` and `tlsPin`.**
  TDS 7.4 runs its handshake inside TDS packets and so cannot go through the path every other
  connection takes. It used the JVM's default context without endpoint identification: any
  certificate from a trusted CA passed, for any name. It now keeps the same trust as the
  rest. A `tlsPin` is the trust on its own and is compared after the handshake, even with
  `trustServerCertificate=true`. Otherwise the chain is checked against `tlsRootCert` (or the
  JVM's store) and the certificate has to name the host. `LocalTds74TrustTest` shows all three
  against the real server; before the fix, the wrong pin connected. **A connection to an
  address the certificate does not name is now refused**, as it should always have been.
- **Bearer tokens went to unauthenticated servers.** PostgreSQL's OAUTHBEARER over
  `tls=require`, and Azure SQL's FEDAUTH with `trustServerCertificate=true`. Both now require a
  checked certificate or a pin, and refuse with nothing sent. Proven for PostgreSQL 18 with
  the proof's new third case, and for SQL Server with `LocalAccessTokenTest`.
- **PostgreSQL accepted `AuthenticationOk` too early.** After SCRAM without the server's final
  message, the server never proved it knows the password, and channel binding was never
  checked. After Kerberos before the mutual-authentication reply, the server never proved it
  is the service. Both are refused now. A stub-server test covers SCRAM, and the Kerberos proof
  still logs in.
- **AES-GCM nonce reuse through `snapshot()`.** A copy kept for crash recovery stayed valid
  while the original went on writing. The copy's first record would then repeat a nonce under
  the same key: two ciphertexts on the wire that give away the XOR of their plaintexts and the
  authentication key. A connection with an outstanding copy now writes nothing, not even a
  `close_notify`, until `snapshotReleased()` says no copy can be thawed. The refusal is an
  `IOException`, so a driver closes quietly.
- **Releasing one secret unlocked another.** `munlock` and `MADV_DODUMP` work on whole pages and
  count nothing, so closing one secret put a neighbour on the same page back into swap and core
  dumps. Pages are now reference-counted (`MemoryLockPagesTest`).
- **The pool missed session state.** It missed SQL Server's `EXECUTE AS` and `SETUSER`, and any
  `SET` that was not the first statement of a batch ("select 1; set role admin"). The next
  borrower would have inherited rights or a tenant. Every statement of a batch is checked now.
- **A failed rewritten batch lost its counts.** MySQL batches, rewritten or not, now raise a
  `BatchUpdateException` with a count per row sent, `EXECUTE_FAILED` for the failed ones. The
  batch javadoc now says what really happens: the blocks pipelined with a failing one still
  ran, and the batch stops after them.
- **SQL Server recorded a long error twice** when a packet boundary cut its token after the
  text. The token is now recorded only once it is complete.
- **A double in a `real` bulk or TVP column** lost half its digits. `real` takes only a float
  now, and a column whose sample holds both is typed `float` (`int` and `bigint` likewise).

The tenth, SQL Server error 8152 no longer mapping to 22001, was deliberate. `ErrorCatalogTest`
aligned the states with mssql-jdbc, which reports `S000<state>` for it. The error number is
unchanged, and it is what Spring translates SQL Server errors by.

### Quarkus extension: `seclume-quarkus`

```properties
quarkus.datasource.db-kind=seclume-postgresql
quarkus.datasource.jdbc.url=jdbc:seclume:postgresql://db/app?user=app&provider=file&path=/run/secrets/db
```

Four datasource kinds for Agroal: `seclume-postgresql`, `seclume-mysql`,
`seclume-sqlserver` and `seclume-oracle`, with each driver and XA data source registered.
The secret goes in the URL, as a provider. **`quarkus.datasource.password` on a seclume
datasource fails the build** with the property's name and the alternative, because Agroal
would hold it as a `String` for as long as the application runs.

Tested with Quarkus 3.40 in JVM mode:
- one application with four named datasources, all four servers: each logs in (PostgreSQL
  by SCRAM), and a heap dump of the application afterwards holds none of the four passwords;
- the password property refused at build time.

A native build of a Quarkus application has not been run yet.

**Found on the way:**
- Quarkus runs no build step that produces nothing. The password check, written as a step of
  its own, was silently never executed, and Quarkus said so only at test time. It now runs
  inside the feature step.
- `QuarkusUnitTest` is deprecated for removal in 3.40; the tests use `QuarkusExtensionTest`.

### Semgrep and Trivy: the whole repository scanned, and kept scanned

**Semgrep** (1.177.0, rule sets `p/java`, `p/security-audit`, `p/secrets` and
`p/github-actions`) found 51 things on the first run:
- **41 GitHub Actions referenced by tag** (`actions/checkout@v4`), which a tag move can
  point at other code. Every action is now pinned to its commit SHA, with the version in a
  comment; Dependabot keeps both current.
- **3 `SSLContext.getInstance("TLS")`**. JDK 25 allows only TLS 1.2 and 1.3 there anyway, but
  that is the JDK's default, and a deployment can loosen it. The contexts are now `TLSv1.3`,
  and every engine enables TLS 1.3 and 1.2 explicitly (SQL Server's TDS 7.4 keeps its 1.2).
- **7 accepted on purpose**, each marked in the source with the reason on the line above:
  - the trust-everything manager behind `trustServerCertificate=true`, which is opt-in and
    reported as unsafe by `seclume-verify --migrate`;
  - the application's own statement passed to `sp_describe_undeclared_parameters` as an
    `N'...'` literal with its quotes doubled (T-SQL has no other escape);
  - plain HTTP to a Patroni endpoint configured as `http` (`https` is verified);
  - the loopback servers of the benchmark and the test kit.

A second run finds nothing.

**Trivy** (0.74.0) against a CycloneDX SBOM of the whole build, test and benchmark
dependencies included (57 components; the drivers themselves have none beyond the JDK),
found two HIGH advisories in `micrometer-core` 1.15.4: CVE-2026-40983 and CVE-2026-40984,
denial of service through Micrometer's gRPC and Jetty instrumentation. The starter uses
neither, and Micrometer is an optional dependency that an application brings in its own
version, but the build now declares 1.16.7. A second run finds nothing.

Both run in CI from now on (`security.yml`: on push, pull request and weekly), and fail on
any Semgrep finding or on a HIGH or CRITICAL advisory. **Dependabot** watches Maven and the
Actions weekly.

### Benchmark regressions are flagged; CodeQL and Scorecard

The nightly benchmark job used to keep its numbers and compare nothing. A
threshold on absolute times would fail on every slow runner, so it compares
**ratios**: seclume's time over the vendor driver's, both measured in the same
run on the same runner (`BenchRegression`, baseline in
`seclume-bench/baseline.properties`, from the run recorded in BENCHMARKS.md).
The job fails when
- a ratio is more than 15 % worse than the baseline, or
- a clear lead (more than 5 %) turns into a tie or a loss, since a "faster
  than" in the README would then be false.

A pair the run did not measure is reported, not failed; a new pair is listed.
`BenchRegressionTest` covers the four cases, including a runner 60 % slower
across the board, which must not fail.

Two workflows join CI: **CodeQL** (security-and-quality queries, built with
the project's own Maven build) on pushes, pull requests and weekly, and
**OpenSSF Scorecard** weekly. Both run only once pushed; neither has run yet.


The README now starts with what seclume is for: heap dumps without database
credentials. The drivers are the means. It shows the claim with a run anyone
can repeat: the same application against PostgreSQL and a Vault dev server,
once with pgjdbc (Vault answer as a `String`) and once with seclume, then
`seclume-heapcheck` on both JVMs:
- **pgjdbc:** the database password and the Vault token are both found in the
  heap, after the application dropped its references and asked for a GC;
- **seclume:** neither is found.

The script makes the password and the token for the run and shreds them after
it; the recorded output is in the README and in `demo/heap-dump/README.md`.

### Azure SQL token login (`FEDAUTH`)

```
jdbc:seclume:sqlserver://srv.database.windows.net/app?authentication=token
    &provider=azure-managed-identity&resource=https://database.windows.net/
```

`authentication=token` makes the secret an Entra access token. The pre-login
announces it (FEDAUTHREQUIRED), and LOGIN7 carries no user and no password
but a feature list with FEDAUTH: the security-token library, the server's echo
bit, the token in UTF-16LE (converted from the provider's scope straight into
the send buffer), and the server's nonce if it sent one. mssql-jdbc's
`ActiveDirectoryManagedIdentity`/`ActiveDirectoryMSI` are accepted as names for
the same thing.

**Checked against:** SQL Server 2022 without Entra, which parses the login
and refuses it as a login (18456, 28000) rather than as a broken packet
(`LocalAccessTokenTest`). **Not yet run against a live Azure SQL.**

### PostgreSQL 18 OAuth login (`OAUTHBEARER`)

```
jdbc:seclume:postgresql://db.example/app?user=alice&tls=verify-full&provider=gcp-metadata
```

With `oauth` in `pg_hba.conf`, PostgreSQL 18 offers the SASL mechanism
`OAUTHBEARER` (RFC 7628) instead of SCRAM. The driver answers with
`n,,^Aauth=Bearer <token>^A^A`, the token being whatever the secret provider
returns: a managed identity's, the metadata server's, a file's. It goes from
the provider's scope into the send buffer like a password. There is no device
flow and no browser: a server-side application has its token already.
- **Only to a server that proved who it is.** A bearer token works for
  whoever reads it, and nothing in it is bound to the connection, so the
  driver sends it only with `tls=verify-full` or a `tlsPin`. `tls=require`
  encrypts but would hand it to anybody in the middle, so the driver refuses
  before it reads the token. The proof shows that as a third case.
- **A refused token** gets the server's JSON reason, the one-byte
  acknowledgement RFC 7628 asks for, and then the server's own error.

Shown against PostgreSQL 18 in a container, script in
`seclume-postgresql/proof/oauth.sh`. PostgreSQL ships no validator, so the proof
builds a twenty-line one (`tokenval.c`) that accepts the token in one file:
- **the accepted token:** `logged in as alice (oauth:alice) by oauthbearer`;
- **the control**, another token: "OAuth bearer authentication failed".

A stub-server unit test shows the refusal without TLS, with nothing sent.

### Kerberos for MariaDB (`auth_gssapi`)

```
jdbc:seclume:mariadb://db.example/app?user=alice&provider=none
```

The same library and the same ticket as for PostgreSQL. A user created
`IDENTIFIED VIA gssapi` makes the server switch the login to
`auth_gssapi_client` and name its principal
(`mariadb/db.example@EXAMPLE.COM`); the driver asks GSSAPI for that principal's
tokens and exchanges them as plain packets until the context stands. `Secured`
reports `auth_gssapi_client`. With the Spring starter, `secret.provider:
integrated` now means this for MariaDB and MySQL URLs too.

Shown in `seclume-mysql/proof` like the PostgreSQL one - a KDC, MariaDB 11.4
with the plugin, a JDK 25 client:
- **with a ticket:** `logged in as alice@% by auth_gssapi_client`;
- **the control** without a ticket: refused as a login failure (28000), with
  "No Kerberos credentials available".

A unit test covers the switch against a stub server: without a ticket, or on a
machine without the library, the refusal is 28000 and names Kerberos.

### Kerberos for PostgreSQL: a login with no secret in the process

```
jdbc:seclume:postgresql://db.example/app?user=alice&provider=none
```

This was always the answer the README gave to "where should the password
come from": nowhere. The ticket is the operating system's, in the credential
cache that `kinit`, a keytab or the machine's login filled. When the server
asks for GSSAPI (`gss` in `pg_hba.conf`), the driver asks the system's MIT
GSSAPI library, through FFM (`Gssapi`), to turn that ticket into the tokens
for `postgres@<host>`, and passes them on. No key is ever in Java memory; the
tokens are protocol data. `Secured` reports the method as `gss`.

Linux, 64-bit, with `libgssapi_krb5.so.2`. On Windows, SSPI would be the
library, and it is not supported yet; neither are SQL Server Integrated
Security and Oracle's Kerberos. A server asking for those is refused with a
message naming what does work.

Shown with a KDC (realm `SECLUME.TEST`), PostgreSQL 16 and a JDK 25 client in
containers, script in `seclume-postgresql/proof` (the realm, its master
password and the keytabs are made for the run and shredded after it):
- **with a ticket** from alice's keytab: `logged in as alice by gss`, with no
  password anywhere;
- **the control**, the same client without a ticket: refused, with the
  library's own words, "No Kerberos credentials available".

**Found on the way:** the database container could not read its keytab and
said "Key table entry not found". The cause was SELinux: `:Z` gives a mounted
directory to one container, and the next container's `:Z` took it away. The
script mounts with `:z`.

### Post-quantum key exchange: X25519MLKEM768

"Harvest now, decrypt later" is the case where encrypted traffic is recorded
today and read once a quantum computer exists. A database connection carries
exactly the kind of data that is still worth reading in ten years. seclume's
own TLS stack now offers the hybrid group X25519MLKEM768 (0x11EC): ML-KEM-768
and X25519 together, so the session keys hold as long as either of the two
does.
- **Where it runs:** through OpenSSL 3.5 or later, like P-256. The private
  keys belong to OpenSSL, and the 64-byte shared secret goes into native
  memory (`HybridMlKem`).
- **Fallback:** P-256 is offered beside it. The stack does no
  HelloRetryRequest, so both shares go in the first flight, and a server
  without the hybrid simply picks P-256.
- **Where it does not run:** Windows' CNG has no ML-KEM in the versions
  tested here, and there, as on an older Linux, the ClientHello is exactly as
  before. `-Dseclume.tls.postQuantum=false` switches the hybrid off.
- The connection's description names the group:
  `TLS_AES_256_GCM_SHA384 with X25519MLKEM768`.

Shown against OpenSSL 3.5.8 `s_server` in an Alpine container, script in
`seclume-core/proof`:
- a server offering only the hybrid: the handshake completes with it, through
  the verified Finished, so both sides derived the same secret;
- a server offering only P-256: the client falls back at once;
- **the control:** the hybrid-only server with the hybrid switched off refuses
  with `handshake_failure`, so the first run really used ML-KEM.

**Found on the way:** the native-image check reads downcalls written as
`bind("name", ...)`. Written with the library as the first argument, the new
ones slipped past it, and a native image would have failed at run time. They
are in the recognised form now, and the one new signature is registered.

### The secret classes for other libraries: SECRETS-API.md

What keeps the database password off the heap serves any Java code that holds
a secret. `SECRETS-API.md` shows library authors the pattern: read, use and
wipe the secret in native memory with `SecretProviders`, `SecretScope` and the
`MemorySegment` cryptography. It also names the classes that follow semantic
versioning from 1.0. New for this purpose is `SecretProviders.fromUri("file:/run/secrets/key")`,
the one-line form the Spring starter already had, now in the core. The starter
uses it too, so there is one parser. `LibraryUseTest` is the page's example
run for real: a webhook is signed with an HMAC key that is then searched for
in a heap dump and not found, and the control shows that the same key held as a
String is found.

### Patroni: ask the cluster where its leader is

```
jdbc:seclume:postgresql://db1,db2,db3/app?targetServerType=primary
    &patroni=http://db1:8008,http://db2:8008,http://db3:8008
```

After a switchover a host list learns where the new leader is by trying each
server in turn, and DNS or a load balancer by noticing eventually. With
`patroni=`, the driver asks the cluster's REST API first:
- `GET /cluster` on the first endpoint that answers lists the members and their
  roles;
- for that attempt they replace the URL's hosts, the leader first for
  `primary` and the replicas first for `secondary`, with stopped members left
  out;
- the answer is kept for a second, so a burst of new connections asks once;
- when no endpoint answers, the URL's hosts are used as before;
- the server's own answer to "what are you" is still checked after
  connecting.

The request is plain HTTP, or HTTPS through the JDK's TLS with the host name
checked. It goes through the same code path for all four drivers, and so it is
useful to anything Patroni manages.

`PatroniTopologyTest` reads an answer in the shape Patroni documents, checks
the ordering and the cache, and skips an endpoint that is down.
`PatroniFailoverTest` covers a URL that names only a server that is gone, with
a stand-in answering `/cluster`: the connection reaches the leader it reports,
and without the option it fails. That stand-in is the one limit of the
evidence: it answers in the documented format, but it is not a running Patroni
cluster.

### Testcontainers `@ServiceConnection` and Docker Compose

Both are how a test or development database is wired in Spring Boot today, and
both hand over a `JdbcConnectionDetails`: the container's vendor URL, user and
password. The starter now takes that when no `seclume.datasources` is
configured:
- it translates the URL (`jdbc:postgresql:`, `jdbc:mysql:`, `jdbc:mariadb:`,
  `jdbc:sqlserver:`, `jdbc:oracle:thin:@`) into seclume's;
- it adds what the containers need: a public key over an unencrypted MySQL
  connection, and trust in a SQL Server container's self-signed certificate;
- the result becomes the application's pool.

The password arrives as a String, which is how the containers report it, and
the log says plainly that this path is for tests and development. A production
configuration names a secret provider, and there this does nothing.
`ConnectionDetailsTest` covers the translation of each container's URL, and a
Spring context whose connection details point at the test PostgreSQL, logging
in through the resulting pool.

### Checkpoint and restore: `seclume-crac`

```java
SeclumeCrac.register(pool);
```

CRaC and AWS Lambda SnapStart write the whole process to disk, and they refuse
to while a socket is open. A pool full of connections therefore made the
checkpoint fail outright. Behind that was the next gap after the heap dump:
an image holds every session's keys. The new module `seclume-crac` (on the
`org.crac` API, so the drivers and the pool keep their no-dependency promise)
registers a pool:
- before the checkpoint the pool gives up every connection with the new
  `SeclumePool.suspend()`: idle ones at once, borrowed ones on return, and
  housekeeping opens none;
- after the restore `resume()` lets it fill again, from new logins, with the
  secret fetched anew from its provider.

Shown in a CRaC JDK (`azul/zulu-openjdk:25-jdk-crac`) against a throwaway
PostgreSQL, script in `seclume-crac/proof`:
- **registered:** the checkpoint is taken, the restore queries over a new
  login, and the image holds the password **0 times**;
- **control 1:** the same run with the password held as a String on purpose,
  where the search finds it (2 matches), so the 0 means something;
- **control 2:** the pool not registered, where CRaC refuses the checkpoint
  with `CheckpointOpenSocketException` for both pooled sockets.

`SuspendTest` covers the pool side without a container.

### Coverage-guided fuzzing, and what it found at once

The fuzzing so far was corpus-based: prepared broken frames, replayed. Now
Jazzer searches as well, guided by the code an input reaches. It starts with
the parsers that read every statement an application hands in, where an
exception is an outage rather than a bad input:
- `QueryFingerprint`;
- the placeholder scanner;
- `SessionState`;
- the IN-list rewrite.

An ordinary build replays the saved inputs; `JAZZER_FUZZ=1 mvn test
-Dtest=TextParsersFuzzTest#<target>` searches (30 s per target, some 20 000 to
90 000 inputs a second).

**Found in the first twenty seconds:** the IN-list rewrite took an `in` at the
end of a comment for the operator. On PostgreSQL, `-- in` on the line before
`(?)` turned the placeholder into comment text, and the statement lost its
parameter. The search for `in` now skips comments and strings in both
directions, and a comment between `in` and the bracket is still allowed. The
input that found it stays in the corpus as a regression case, and
`InListsTest` states both cases in words.

**Then the wire.** Each driver's decoder test got a Jazzer target that feeds a
hostile server's answer to a session and holds it to the existing contract:
- a `SQLException` or `IOException` with a message, and nothing else;
- no hang;
- no `OutOfMemoryError`;
- a session that knows whether it is still usable.

The same goes for seclume's TLS client handshake, where everything a server
can send before any key exists was covered (`ServerHelloFuzzTest`). The
corpus-based sweeps had passed all of these. Coverage-guided search found four
more within seconds, each now a regression input:
- **SQL Server: a hang.** A negative length in a FEATUREEXTACK entry walked the
  reading position backwards, and the decoder looped for ever, which in a pool
  is a connection that never comes back.
- **Oracle: `Illegal Capacity`.** A column count off the wire reached an
  `ArrayList` constructor unchecked. It is now bounded by Oracle's own limit of
  4096.
- **Oracle: `NegativeArraySizeException`.** An eight-byte bit-vector length was
  cast to `int`. It is now bounded by the buffer the answer is in.
- **Oracle: an `IllegalStateException`** for a list of batch errors the driver
  does not read. It is now the same broken-connection `SQLException` as any
  other unreadable answer.

All four now end in a `SQLNonTransientConnectionException` that says what was
wrong. `WireBuffer.malformed(...)` is the one way to say so. After the fixes,
PostgreSQL, MySQL, SQL Server and Oracle each ran 60 s (130 000 to 1 100 000
inputs) without a finding, and so did the TLS handshake.

### Release hygiene: an API check against 0.9.0, and an SBOM

- **`mvn -Papicheck verify`** compares every module's jar with the released
  0.9.0 (japicmp) and writes `target/japicmp/`. The internal packages and the
  protocol layers under the JDBC classes are left out: they are exported only
  for the session-moving transport, not for applications. Before 1.0 it reports
  rather than fails.
  - **Found on its first run:** two binary breaks nobody had decided on,
    `Observed.failover(String, String, String)` and the eleven-argument
    `PoolStatistics` constructor. Both are back, delegating to their
    replacements, and the check now reports no incompatible change in any of
    the 13 modules.
- **`mvn -Prelease package`** writes a CycloneDX 1.6 SBOM per module
  (`target/bom.json`). It states the dependency promise in a form a
  procurement check can read: `seclume-core` lists **no** runtime component at
  all, and `seclume-pool` lists only `seclume-core`.

### Oracle: `tnsnames.ora` aliases

```
jdbc:seclume:oracle:tns:ORDERS?user=app&provider=file&path=...&tnsAdmin=/etc/oracle
```

This is how Oracle connections are configured in practice. The alias is looked
up in `tnsnames.ora`, in the directory named by `tnsAdmin`,
`-Doracle.net.tns_admin` or `TNS_ADMIN`, in that order. Its descriptor becomes
the URL the driver already understands:
- every `ADDRESS` (also inside an `ADDRESS_LIST`) becomes a host of the list;
- `SERVICE_NAME` becomes the service;
- `PROTOCOL=TCPS` switches on `verify-full` unless the URL says otherwise.

The file is read as Oracle writes it: comments, several aliases for one entry,
descriptors over many lines. What a descriptor can say beyond that is refused
by name rather than silently ignored: a `SID`, `FAILOVER_MODE`,
`SOURCE_ROUTE`, a protocol other than TCP/TCPS. `seclume-verify --migrate`
translates `jdbc:oracle:thin:@ORDERS` into the `tns:` form. `TnsNamesTest`
covers the parsing, the rewriting, and a real login through an alias against
the test server. (Native Network Encryption followed later - see "Oracle: Native Network
Encryption".)

### A primary and a read replica as one data source: `ReadWriteSplit`

```java
DataSource both = new ReadWriteSplit(primaryPool, replicaPool)
        .readYourWrites(Duration.ofMillis(500));
```

Every Spring application with a replica builds this by hand, out of an
`AbstractRoutingDataSource` and a `LazyConnectionDataSourceProxy`. A connection
from `ReadWriteSplit` chooses when its first statement runs:
- read-only goes to the replica, everything else to the primary. Spring's
  `@Transactional(readOnly = true)` sets read-only after taking the
  connection, so it is known by then;
- a connection taken and given back without a statement opens nothing.

**Read your writes**, for PostgreSQL and MySQL:
- when a writing connection commits or is given back in auto-commit, the
  primary's log position is noted;
- a replica connection first waits until it has replayed that far, up to the
  limit;
- after that the read goes to the primary rather than returning data without
  the caller's own write;
- on MySQL (GTID mode on) the primary's executed GTID set is noted, and the
  replica waits with one `WAIT_FOR_EXECUTED_GTID_SET` call: the server does the
  waiting;
- on other databases the setting is refused, not ignored.

In Spring it is three properties, and the application's `DataSource` is then
the split:

```properties
seclume.read-write-split.primary=main
seclume.read-write-split.replica=reporting
seclume.read-write-split.read-your-writes=500ms
```

`ReadWriteSplitTest` ran against a real PostgreSQL 16 primary and its streaming
replica, in containers set up for the run and removed afterwards. Replay on the
replica was paused where a test needed it behind, so "not yet replicated" is
certain rather than a race. It covers:
- the routing, including Spring's call order;
- the control: without read-your-writes, the own write is missing on the
  replica;
- the fallback to the primary while the replica stands still;
- the wait while it catches up;
- a committed transaction being noted like an auto-commit write.

`ReadWriteSplitMySqlTest` does the same against a MySQL 8.4 primary and its GTID
replica in containers. The replica's applier is stopped where a test needs it
behind: the control, the fallback, and the wait. (Setting it up taught one
thing worth writing down: the database and the user must come to the replica by
replication. Created there too, the replica stops with error 1396.)

### `tlsRootCert=aws-rds`: the RDS CA bundle ships with the driver

The usual answer to "PKIX path building failed" against RDS is to switch the
check off. `tlsRootCert=aws-rds` verifies against Amazon RDS's global bundle
instead: 108 certificates covering every region's roots and intermediates,
taken from `truststore.pki.rds.amazonaws.com` on 25.09.2026 and bundled in
`seclume-core`, including for the native image. Azure Database chains to a
root the JVM already trusts, and Cloud SQL has a CA per instance, so neither
gets a bundle. `AwsRdsBundleTest` checks that every entry is an Amazon CA and
that nearly all of them are valid today, which is the check that fails when
the bundle needs refreshing.

### MySQL `LOAD DATA LOCAL`, without handing the server a file

```java
MyConnection my = connection.unwrap(MyConnection.class);
long rows = my.loadData("load data local infile 'orders.csv' into table orders "
        + "fields terminated by ','", csvStream);
```

The driver deliberately never offered LOCAL INFILE. With that capability a
server may ask the client for any file, and a malicious or taken-over one reads
`/etc/passwd` out of the application container. That stays the default.
`loadDataLocal=true` (URL, or `setLoadDataLocal` on the data source) offers it,
and even then **no file is ever opened by the name the server sends**:
- during `loadData` the server gets the caller's stream, whatever file name the
  statement mentions;
- at any other time it gets an empty file.

A stream that fails to read closes the connection, so the server rolls the
statement back. An empty packet would have ended the file, and the server
would have kept the rows sent so far.

100 000 rows load in 398 ms. `LocalLoadDataTest` needs `local_infile=ON` on the
server and skips itself otherwise; it was run against the test server with the
setting switched on for the run and back off afterwards. It covers:
- a statement naming `/etc/passwd` loads the stream;
- a plain LOAD DATA LOCAL naming an existing file loads nothing;
- without the option, the load is refused;
- a stream that breaks leaves no rows behind.

### SQL Server table-valued parameters

```java
statement = connection.prepareStatement("insert into lines select * from ?");
statement.setObject(1, TableValue.of("dbo.order_lines", rows));
```

A `TableValue` is a whole table in one parameter, for a user-defined table type:
in a statement's `from`, beside other parameters, or as a procedure's
`readonly` argument. 10 000 rows of ten types arrive in about 100 ms.
- **Types:** each column's type comes from its first non-null value, and the
  server converts it into the table type's column (text into `varchar`, a wide
  decimal into `decimal(12,2)`). The type's own constraints still hold.
- **Checked before sending:** the type name must be `type` or `schema.type`,
  plain or in brackets, because it stands in the declaration; rows of different
  widths and a value that does not fit its column are refused.
- **No rows** is an empty table. The server takes that only as the parameter's
  default, so it goes that way.

### SQL Server bulk load: `INSERT BULK`

```java
TdsConnection sql = connection.unwrap(TdsConnection.class);
long loaded = sql.bulkInsert("dbo.orders", new String[] {"id", "label", "total"}, rows);
```

This is the path `bcp` and SSIS use: one bulk-load message carries the column
description and every row, streamed a packet at a time. 100 000 rows of nine
types (int, nvarchar, varchar, decimal, date, datetime2, uniqueidentifier, bit,
varbinary, with NULLs) load in 526 ms against the test server.
- **Types:** each column's type comes from its first non-null value among the
  first thousand rows. Text goes as `nvarchar` and the server converts it into
  a `varchar` column, so no code page is guessed here.
- **A row that does not fit** is refused before a byte of it is sent. The load
  is then cancelled, and nothing of it remains.
- **Unlike `bcp`'s default, check constraints and foreign keys are checked and
  triggers fire.** A bulk load here means what an insert would, only faster.

**Found on the way:**
- A NOT NULL target column has to be described as not nullable, or the server
  answers "Invalid column type from bcp client". The driver reads the target
  columns' nullability first.
- A setting waiting to ride along must go out on its own, because "Insert bulk
  cannot be used in a multi-statement batch".

`LocalBulkInsertTest` covers:
- the 100 000 rows, each value read back exactly;
- a violated check constraint (error 547, nothing loaded);
- a row that does not fit at row 1200 (nothing loaded);
- a rollback taking the load with it.

### PostgreSQL `COPY`: bulk import and export

```java
PgConnection pg = connection.unwrap(PgConnection.class);
long rows = pg.copyIn("copy orders (id, total) from stdin (format csv)", csvStream);
pg.copyOut("copy (select * from orders) to stdout (format csv)", fileStream);
```

The driver knew no CopyIn/CopyData handling at all, and COPY is the import
path: 100 000 CSV rows in 185 ms against the test server.
- **In:** the input is streamed in 64 KB CopyData messages and never held
  whole. A failure reading the caller's stream goes to the server as CopyFail,
  so nothing is copied, and the caller gets the reading failure.
- **Out:** a failure writing to the sink does not stop the reading, because
  the rest of the answer is still on the wire and the session has to get past
  it. The failure is reported at the end.
- **The wrong direction**, a `COPY ... FROM` given to `copyOut`, is named
  rather than hung on.

`LocalCopyTest` covers:
- 100 000 rows with commas, quotes and umlauts, in and out;
- a rollback taking the copied rows with it;
- a failing input stream, a failing sink, and bad data (`22P02`), each
  followed by a check that the connection still works.

### PostgreSQL behind PgBouncer and RDS Proxy: `proxyMode=transaction`

Measured behind PgBouncer 1.25 in transaction mode, with one server connection
for all clients:
- **Prepared statements work** across clients sharing a server session.
  PgBouncer 1.21 and later track protocol-level named statements (with
  `max_prepared_statements` set), and seclume's `seclume_N` plans pass through.
- **`setReadOnly` and `setTransactionIsolation` leaked.** Both went to the
  server as `SET SESSION CHARACTERISTICS`, and the session belongs to another
  client for the next transaction. After `setReadOnly(true)` on one connection,
  the next client's session answered `transaction_read_only = on`, and an
  isolation level travelled the same way.

With `proxyMode=transaction` (URL, or `setProxyMode` on the data source) neither is
ever set on the session. They travel in the transaction's own opening,
`BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY`, which the driver sends with the
first statement anyway, so this costs no round trip. In auto-commit mode they are
hints, as JDBC allows, because there is no transaction of one's own to carry
them. `SessionContext` is refused in this mode with the reason.

`PgBouncerTest` runs against a real PgBouncer with `default_pool_size = 1`:
- prepared statements from three clients, interleaved;
- the control, which shows the leak without `proxyMode`;
- with `proxyMode`, read-only and serializable inside the client's own
  transaction, and read-write and read committed for the next client.

A new CI job, `pgbouncer`, runs it on every push.

### MIGRATING.md: the errors that go away

A page for the move from HikariCP, pgjdbc, Connector/J, mssql-jdbc and ojdbc. It
lists the exact error texts people search for (`column is of type jsonb but
expression is of type character varying`, `cached plan must not change result
type`, `ORA-01795`, the 2100-parameter limit, `Communications link failure`,
`ORA-01000`, `PKIX path building failed`), what happens instead, and the test
that shows it. The silent failures and what is only warned about have tables of
their own, and so does what still fails. Two of those claims had no test of their
own until now and have one: `PgjdbcErrorsTest` (a `setString` into `jsonb` and
`uuid`, and a prepared statement surviving an `ALTER TABLE` under it).

### `seclume-verify --migrate`: an existing configuration, translated

```
java -jar seclume-verify.jar --migrate application.properties
java -jar seclume-verify.jar --migrate "jdbc:postgresql://db/app?sslmode=require"
```

The tool reads pgjdbc, MySQL Connector/J, MariaDB, mssql-jdbc and Oracle thin URLs,
HikariCP's settings and Spring's `spring.datasource.*`, plus every other property
that holds a JDBC URL, each becoming a data source of its own. It prints the
`seclume.datasources.*` properties that mean the same, and names every unsafe
setting it found:
- `sslmode=prefer`/`require`, and a missing `sslmode`;
- `useSSL=false`;
- `trustServerCertificate=true`;
- `NonValidatingFactory`;
- `allowPublicKeyRetrieval=true` without required TLS;
- a password in the file, in the URL or elsewhere (`spring.mail.password`).

Settings with no equivalent are listed as such, and the ones seclume does on its
own (`rewriteBatchedStatements`, `cachePrepStmts`, `sendStringParametersAsUnicode`,
`connection-test-query`) are dropped with the reason. **Password values are never
read**: a property holding one is dropped as the file is loaded and noted by
name, and the translation points at a secret provider instead. Exit code 1
means unsafe settings were found, so it fits a build step. `MigrateTest`
includes the check that every translated URL is accepted by the seclume
drivers.

### The tenant on every borrow: `SessionContext`

The reset on return (below) stops a tenant from leaking to the next borrower.
The other half is setting it reliably in the first place. Row-level security
is usually wired with a statement the application writes itself, and that
statement is forgotten on one code path. Now the pool does it: with
`PoolSettings.setSessionContext(supplier)`, or in Spring a
`SeclumeSessionContext` bean, every borrow asks for the context of the moment
(`Map.of("app.tenant_id", "42")`) and hands it to the connection through the
new `space.seclume.SessionContext`:

| | kept as | read by a policy with | costs |
|---|---|---|---|
| PostgreSQL | `set_config(..., false)` | `current_setting('app.tenant_id')` | nothing: rides with the first statement |
| MySQL | a user variable | `@app_tenant_id` | nothing: rides with the first statement |
| SQL Server | `sp_set_session_context` | `SESSION_CONTEXT(N'app.tenant_id')` | nothing before a plain statement, one round trip before a prepared one |
| Oracle | `client_identifier` only | `SYS_CONTEXT('USERENV', 'CLIENT_IDENTIFIER')` | one round trip |

A value never enters a statement unquoted in a way a server setting could
change: PostgreSQL takes it dollar-quoted, MySQL as a UTF-8 hex literal, and
SQL Server as `N''` (T-SQL has no escape character). Names are letters, digits,
underscores and dots. A connection that cannot take the context is not handed
out, because a request that runs without the tenant it expected is exactly the
failure this is for. Oracle's other application contexts live in a namespace a
DBA creates and only its own package may set, and are refused with that
explanation.

`SessionContextTest` on all four, with one connection in the pool so that
every borrow is the same session:
- the tenant arrives;
- a borrower without one sees nothing;
- a value with `'`, `$seclume$`, `"`, `\` and an umlaut arrives exactly;
- on PostgreSQL and MySQL the query with the context costs exactly one round
  trip.

**Found on the way, both leaks of exactly the kind this is for, and both proved
by switching the fix off:**
- A connection borrowed with a tenant and returned **unused** was never reset,
  because nothing had run on it. The context still waiting to be sent then
  went out with the next borrower's first statement. Now a borrow with a
  context counts as used.
- On SQL Server a context still waiting at the reset rode along with the next
  request, which the RESETCONNECTION bit resets *before* running, so it set
  the old tenant for the new borrower. The same would have happened on MySQL
  after `COM_RESET_CONNECTION`. A reset now drops a context not yet sent.

### SQL Server: `varchar` parameters where the column is `varchar`

The best-known performance trap of Java against SQL Server: every driver sends
text as `nvarchar`, `nvarchar` ranks above `varchar`, and so a `varchar` column
compared with the parameter is converted row by row. Under a SQL collation
that turns an index seek into a scan; the published cases go from seconds to
minutes. The vendor driver's answer is one global switch,
`sendStringParametersAsUnicode=false`, which is wrong for every `nvarchar`
column in the same application.

Now it is decided per parameter. Once per statement text and process, outside
any transaction, `sp_describe_undeclared_parameters` is asked which text
parameters the server would declare `varchar`: those compared with, or written
to, a `varchar` column. Those parameters go as `varchar` **when the value is
plain ASCII**, which is the same byte in every code page SQL Server has, so no
collation can make it mean something else. Anything else stays `nvarchar`, as
before. A statement the server cannot describe keeps `nvarchar` and is not
asked about again. Inside a transaction nothing is asked, because with
`XACT_ABORT ON` a failed question would roll back the caller's work.
`varcharParameters=off` (URL, or `setVarcharParameters` on the data source)
restores `nvarchar` for everything.

`VarcharParametersTest` reads the plan the server cached. With the feature, the
plan shows an index seek with no `CONVERT_IMPLICIT`. The control, the same
statement with `varcharParameters=off`, shows the conversion. The column's
collation still decides (`'ABC'` finds `'abc'`), non-ASCII text still finds its
row, and a statement inside a transaction runs as before.

### A whole list in one placeholder: `where id in (?)`

`setObject(i, List.of(...))` (or an object array) on a placeholder that
stands alone in an `in (...)` binds the whole list as **one value**. Before,
every list length was a statement of its own: its own plan on the server, its
own entry in every cache, and a limit at the end, with SQL Server's 2100
parameters and Oracle's `ORA-01795` at 1000 entries. Now the statement text no
longer depends on the length:

| | `x in (?)` with a list of numbers becomes |
|---|---|
| PostgreSQL | `x = any(cast(? as bigint[]))` |
| MySQL | `x in (select v from json_table(?, '$[*]' columns (v bigint path '$')) as seclume_in)` |
| SQL Server | `x in (select v from openjson(?) with (v bigint '$'))` |
| Oracle | `x in (select v from json_table(?, '$[*]' columns (v number path '$')))` |

The elements decide the type: whole numbers, decimals (declared with the
precision and scale the values need), strings and UUIDs. `not in (?)` works,
and so does the empty list: `in` matches nothing and `not in` everything,
which a literal `in ()` cannot even express. Refused, each with its own
message: a null element (`not in` with a null matches no row, silently), mixed
element types, a list on any other placeholder, and a list in a batch.

`InListTest` on all four servers: every element type, a string with `"`, `'`,
`\`, a comma, braces and an umlaut, `not in`, the empty list, **5000
elements**, and one statement run with lists of three lengths, which on
PostgreSQL leaves exactly one server-side plan. `InListsTest` for the text:
placeholders in comments and strings, `min(?)`, `in (?, 2)`.

**Found on the way:** MySQL's `json_table` gives a typed string column the
connection's collation, which clashes with the compared column's ("Illegal
mix of collations"). Strings therefore go through `json_unquote`, which is
coercible like a parameter and so takes on the column's collation:
`'A' in ('a')` stays true under a case-insensitive collation.

### Shutting down in order: borrowed connections get to finish

`SeclumePool.close()` closed every connection at once, borrowed ones included.
On SIGTERM that cut a scheduled job or a message listener off mid-transaction,
which meant a rollback and an error in the log, or, with a commit in flight, an
outcome nobody knows. Now closing happens in order. Nothing new is lent, and a
borrower waiting for a connection is told the pool is closed at once instead of
at its timeout. Idle connections go immediately. Borrowed ones are closed as
they come back, and only those still out after `shutdownTimeout` are cut and
counted in the log. The default is 10 s, inside the 30 s a container platform
usually allows between SIGTERM and SIGKILL (`seclume.datasources.<name>.pool.shutdown-timeout`,
0 for the old behaviour). `close(Duration)` takes it per call. A handle whose
connection was cut reports `isClosed()`. `ShutdownDrainTest`.

**Found on the way:** a borrower waiting in `getConnection` while the pool
closed could take the permit a retired connection gave back and **open a new
connection in the closed pool**, which nothing would ever close. The wait now
checks for the close, and a connection opened across it is closed at once. The
test proves no connection is opened while closing.

**Also:** `credential-spread` was documented as a starter property and was not
one; `seclume.datasources.<name>.pool.credential-spread` now exists.

### Idle connections kept alive below the server's idle limit

A pool keeps connections idle by design, and a server with an idle limit closes
them by design: MySQL after `wait_timeout`, PostgreSQL after
`idle_session_timeout`, Oracle after a profile's `IDLE_TIME`. The next borrower
then got a connection the server had already closed. The usual remedy is a
keepalive set by hand below the limit, in a second place, and remembered when
the limit changes. The four connections now offer `space.seclume.ServerIdleLimit`
(SQL Server has none and says so), the pool reads it at its first connection,
and when its own `keepaliveTime` is off or longer it keeps idle connections
alive at three quarters of the limit, saying so once in the log.
`IdleLimitTest`: a session limited to 6 s, left idle for 14 s, is still the
same connection; the control, the same session without the pool, is closed by
the server; and with the derivation switched off the pool test fails.

**Found on the way:** the keepalive was measured from the connection's return,
not from the last keepalive, so once an idle connection passed
`keepaliveTime` it was pinged in every housekeeping round, every few seconds.

### The `transport` option, per connection

`Transports` has always said a transport can be chosen by the system property
`seclume.transport` **or the URL option of the same name per connection**. No
driver read the option: `...?transport=x` quietly got a socket, and the only
choice was the property - for every connection in the process at once. Now all
four read it, through the driver and through the data source (`setUrl`, or
`setTransport`), the connection property winning over the URL as for every
other option. `Transports.option(url, properties)` reads it and
`Transports.using(kind, opening)` applies it to the opens on the calling
thread. `TransportOptionTest` asks each of the four, both ways, for a
transport that does not exist and expects to be told so by name.

### `/actuator/seclume`: how every data source is secured

The question an audit asks and an application usually cannot answer. With the
actuator on the class path the starter registers an endpoint (exposed like any
other: `management.endpoints.web.exposure.include=seclume`) that reports, per
pool: the login method as the protocol names it, the TLS protocol, suite and
stack, the certificate the server showed - subject, issuer and **expiry**, the
date that ends in an outage when nobody looks - the server's connection limit
and use, the pool's numbers, and the seclume version. Never a password, a
statement or a value. Against the test server: `scram-sha-256-plus`, `TLSv1.3 /
TLS_AES_256_GCM_SHA384 (seclume)`, the certificate expiring 2027-09-14, 97
connections allowed. `SeclumeEndpointTest`.

### The heap check at a moment of the test's choosing

`NoSecretInHeap` checked after each test (`@ExtendWith`). Where the secret
leaks matters as much as whether: `NoSecretInHeap.assertAbsent(secretFile)`
runs the same check in the middle of a test - right after the login, between
two steps, before the connection closes - with the same rule: the test JVM
holds the path, the search runs in a process of its own. `NoSecretInHeapTest`
(a clean child passes, a leaking one is reported "on the heap at this point").

### Secrets left out of crash dumps

A secret's pages were locked (`mlock`, `VirtualLock`), which keeps them out of
swap - and not out of a core dump, which `MemoryLock`'s own comment claimed it
did. A core file, a crash report sent to a vendor, a checkpoint image are the
process's memory on a disk, the secret with it. Every `SecretScope` is now
also excluded from dumps: `madvise(MADV_DONTDUMP)` on Linux, over the whole
pages it lies on, and `WerRegisterExcludedMemoryBlock` on Windows, registered
off again when the scope closes (Windows keeps at most 512 such blocks; beyond
that the secret is merely locked, as before). `DumpExclusionTest`, and on a
Linux container the kernel's own view of a secret's page:
`VmFlags: rd wr mr mw me lo ac dd sd` - `lo` locked, `dd` not dumped.

### Statements left open are closed on return - and it says where they were made

The pool's leak detection works per connection: held too long. A connection
that came back in time with statements still open was not noticed - each of
them a server cursor on Oracle (`ORA-01000: maximum open cursors exceeded` after
enough of them) and result memory on the others, outliving the request that
forgot them. The four connections now offer `space.seclume.OpenStatements`, and
the pool closes what a borrower left open when the connection comes back - its
own cached prepared statements excepted - and logs it with each statement's
fingerprint: the first ten times, then every thousandth. With
`leak-detection-threshold` set, the statements record where they were made and
the warning shows the caller's frames, not the driver's; without it, a stack
trace per statement is not paid for. Tested on all four in `SessionResetTest`.

### "Too many clients already" - said before it happens

The cause is almost always arithmetic nobody did: instances times pool size
over the server's limit, found the first time the deployment scales out. The
four connections now offer `space.seclume.ServerCapacity` - the connections the
server allows and the ones open now, each asked on its own and `-1` where the
user may not see it (Oracle's `v$session` needs a grant most application users
lack): PostgreSQL's `max_connections` less the superuser reserve and its client
backends, MySQL's `max_connections` and `Threads_connected`, SQL Server's
`@@max_connections` and user sessions. The pool asks once, at its first
connection, and logs a warning when it alone could fill what is left, or when
there is room for only one instance of it; `seclume-verify` prints a
`capacity` line. `CapacityTest` on all four (the real servers answered 97, 151,
32767 and, for Oracle, 322 with the use not visible), `CapacityWarningTest`.

### Which build is running

Every jar carries `Implementation-Title` and `Implementation-Version` in its
manifest now, and `space.seclume.Version.current()` reads it - `0.10.0`, or
`development` for code that did not come from a jar. The first line a support
request needs, and one an application can log at start.

### PostgreSQL 17: direct TLS, one round trip fewer

`tlsNegotiation=direct` (libpq's `sslnegotiation=direct`, which is accepted
too) starts the TLS handshake at once, with ALPN `postgresql`, instead of
asking with an `SSLRequest` first and waiting for its one-byte answer - one
round trip fewer on every connect, which is most of what a pool's warm-up and
a serverless cold start pay. PostgreSQL 17 and later; an older server refuses
it and the connect fails, it does not fall back unnoticed. Both TLS stacks.
`LocalDirectTlsTest` against a PostgreSQL 17 (encrypted session, both stacks)
and a 16 (refused).

**Found on the way:** `PgSession.Settings.at(host)` rebuilds the settings for
every host - also for a single one - and dropped the new component, exactly
as its own comment warns it once dropped the TLS stack. The first test against
PostgreSQL 17 passed anyway, because 17 also answers the classic way; only the
test against 16, which must refuse, showed the option never reached the
connect.

### PostgreSQL: LISTEN / NOTIFY

The driver knew `NotificationResponse` by name and dropped every one. Now they
wait on the session (up to 10 000, the oldest dropping and counted beyond
that) and `PgConnection.notifications()` hands them out, oldest first, as
`PgNotification(processId, channel, payload)` - asking the server with a bare
`Sync` when none has arrived with an earlier answer: one round trip, and not
even the transaction a pending `BEGIN` would start. `notifications(Duration)`
waits for the first, asking every fifty milliseconds, which on a virtual thread
is a sleep and not a thread - cache invalidation and the outbox pattern without
a thread per listener. A `LISTEN` counts as session state for the pool's
reset, so a returned connection stops listening. `LocalNotificationTest`.

### A CA file or a pinned key, per connection - instead of switching the check off

"PKIX path building failed" is what `verify-full` gets from a server whose CA
the JVM does not know, and `trustServerCertificate=true` is what the first
search result says to do about it. Two options that keep the check, on all
four drivers, through the driver and the data source, on both TLS stacks:
`tlsRootCert=/path/ca.pem` names the CA for that connection alone (PEM or
DER, one or more certificates), as libpq's `sslrootcert` does, and leaves the
JVM's trust store and every other connection alone; `tlsPin=sha256/<base64>`
makes the server's public key the trust - compared byte for byte, no chain and
no host name - for a self-signed certificate with no CA to name, in the
notation curl's `--pinnedpubkey` uses. A wrong pin is refused before a byte of
the protocol, naming the pin the server did present.
`seclume-verify --print-pin "<url>"` connects once without checking and prints
the pin with the certificate's subject, issuer and expiry, to compare with the
server's owner. `Secured.serverCertificate()` says which certificate a
connection was shown. `TrustChoiceTest` (both stacks against a CA the JVM does
not know), `PinnedTlsTest` (all four servers, both stacks: refused without a
pin, connected with the right one, refused with a wrong one).

**Found on the way:** Base64 has `+`, which URL decoding turns into a blank -
half the real servers' pins failed to parse until the pin was taken as
written.

### Connections cut on the way: kept alive, and named when they are cut anyway

"Communications link failure", "Got minus one from a read call": a pooled
connection idle for minutes, and a firewall, a NAT or a load balancer on the
way - Azure's after four minutes - forgot the flow without telling either end.
Every connection now has TCP keepalive on, probing after a minute of silence
where the platform lets that be set (`TCP_KEEPIDLE` 60 s, 10 s between probes,
5 probes), which keeps the flow alive in all of them. And a connection that
ends after more than 30 s without traffic says so instead of just ending: "the
connection was cut after 241 s without traffic - that matches an idle timeout
between here and the server (a firewall, a NAT, a load balancer) or the
server's own (wait_timeout, idle_session_timeout)". An end of stream without
the silence before it is an ordinary end, as before. `SocketTransportSilenceTest`.

### A result limit by default, in the Spring starter

The compatibility matrix said it on all eight servers: result limit *off - a
runaway query ends in an OutOfMemoryError*. A missing `where` or a join that
multiplies read rows until the heap was gone, and the error took every other
request with it. A data source the starter makes now gets a limit when its URL
sets none: `maxResultBytes` of a quarter of the heap, at least 16 and at most
256 MB, said in the log at start. That statement then fails with an exception
naming the limit; nothing else notices. A URL that names `maxResultBytes` or
`maxResultRows` keeps its own, and `maxResultBytes=0` switches the limit off.
The drivers themselves are unchanged - a URL given to `DriverManager` still
means exactly what it says. `ResultLimitDefaultTest`.

### Tracing on OpenTelemetry's stable database conventions

The spans carried the attribute names from before the database conventions
were stable - `db.system`, `db.statement`, `db.operation`. Now:
`db.system.name` (`postgresql`, `mysql`, `microsoft.sql_server`,
`oracle.db`), `db.query.text` (the fingerprint, as before), `db.operation.name`,
`db.query.summary` - the operation and its first table, `SELECT orders`, which
is also the span name now instead of the bare operation - and `error.type` on
a failed statement (`_OTHER`: the failure is not described further, for the
reason a status message is not set). `OTEL_SEMCONV_STABILITY_OPT_IN` naming
`database/dup` adds the old names beside the new ones, the switch OpenTelemetry
defines for the move. The fingerprint was already exactly what
`db.query.summary` asks to be summarised from.

### The tenant leak: session state no longer goes to the next borrower

A pool put back what JDBC knows - the transaction, auto-commit, read-only, the
isolation - and nothing a statement set. `SET app.tenant_id = 42` instead of
`set_config(..., true)` handed the tenant of one request to the next request on
that connection: the most common way row-level security breaks in practice.
The same for a `search_path`, a temporary table, a MySQL user variable, a
session-level advisory lock, an Oracle client identifier or package variable.

Now the four drivers note every statement that sets such state as it passes
(`SessionState` - its first word and a handful of calls, erring towards
noting), and the connections offer `space.seclume.SessionReset`. The pool asks
on return and resets only a connection that had one, so the ordinary return
costs nothing:

| | the reset |
|---|---|
| PostgreSQL | one round trip: `CLOSE ALL`, `SET SESSION AUTHORIZATION DEFAULT`, `RESET ALL`, `UNLISTEN *`, `pg_advisory_unlock_all()`, `DISCARD TEMP`, `DISCARD SEQUENCES` - prepared statements stay |
| MySQL | `COM_RESET_CONNECTION`; the pool's cached statements are closed first, the session's cache of prepared plans is cleared with it |
| SQL Server | the RESETCONNECTION bit on the next request - `sp_reset_connection` without a round trip of its own |
| Oracle | package state, client identifier, module and client info; an `ALTER SESSION` cannot be undone, and that connection is closed rather than lent again |

An isolation or read-only setting the connection has is sent again after the
reset when it is not the login's. `SessionResetTest` on all four: a tenant set
by one borrower is gone for the next borrower of the same session, a cached
prepared statement still runs; an altered Oracle session is replaced.

**Found on the way:** `MyConnection.reset()` left the session's cache of
prepared plans in place after `COM_RESET_CONNECTION` had dropped them on the
server - the next use of a cached statement would have named a statement id
that no longer existed.

### `snapshot()` beside `detach()`

The four sessions hand their stream over with `detach()`, which finishes the
session object. `snapshot()` describes the same state and **keeps the session**:
the stream and the encryption it returns are the live ones, to be described,
never used - with the TLS layer's new `TlsLayer.snapshot(out, offset)`, which
writes the keys and record counters as `freeze` does without giving the layer
up. The same refusals as `detach()` (work in flight, open cursors, on SQL
Server an explicit transaction), and a setting waiting for the next statement
is sent first, so the description says what the server has. Taken at a quiet
moment it is exact until the next record - and a copy kept after that fails
its first record rather than being taken for the connection. Also new:
`SecretScope.allocateShared`, a scope one thread writes and another reads.

### Oracle: a refused connection says why

When the listener refuses a connection it says why in the refusal -
`(ERR=12516)` - and the driver dropped that: the message was "the listener
answered with REFUSE instead of ACCEPT", where ojdbc names ORA-12516. Now the
number is the message and the error code (`ORA-12516: the listener refused
the connection - no free server process at the moment`), and the refusals that
pass by themselves - 12516, 12519, 12520, a listener whose count of free server
processes runs behind - are a `SQLTransientConnectionException`, so a pool or a
retry can tell them from a service the listener does not know (12514), which is
final. Found by a test that logs in several thousand times in a few seconds
(`ListenerRefusalTest`).

### Fuzzing

A corpus generator (`seclume-tck`, package `space.seclume.tck.fuzz`) takes a
handful of plausible server answers per protocol and produces the ways a
server can be wrong: every truncation, every length field spoilt, every byte
replaced in turn, messages spliced and repeated, and rubbish. A sample of it
runs in every build; the whole of it runs nightly under the `fuzz` profile.

Two sweeps per driver. The **decoders** are driven through a session that
resumed a scripted transport - what the driver does with a hostile answer.
The **login** is driven through the handshake itself, and the question there
is not what was decoded but whether the credential is still in this process
afterwards: `SecretScope.open()` has to be back where it started after every
single case.

PostgreSQL and MySQL are fuzzed from `open()`, because a script can be the
whole server. SQL Server and Oracle are entered one layer lower - TDS never
carries a password outside TLS, and Oracle's connect sequence would have to be
answered by half a server - so their sweeps drive `Login7`/`LoginResponse` and
`TtcFastAuth`/`TtcLogin` over a scripted channel. That is the code the
credential passes through; what is skipped in front of it holds nothing to
protect.

### Fixed

Everything here was found by the sweeps above, and every one of them is the
same shape: **an unchecked exception reaching the application** where a
`SQLException` was owed.

- `WireBuffer` accepted negative lengths, read past the limit through the
  absolute accessors, and let `limit()` be set beyond the capacity. Four
  fixes in the one class all four drivers read through.
- All four drivers turned a truncated answer into an `IllegalStateException`
  out of `executeQuery`. They now catch `WireBuffer.Truncated` alongside
  `IOException` and report a closed connection.
- SQL Server and Oracle ordered their login catch clauses so that a
  `Truncated` left as itself - anything answering on the port reached the
  parser before a credential was exchanged.
- `TtcParameters` threw a bare `IllegalStateException` on a chunk length that
  did not match the field length, which left `getConnection` unchecked.
- `TtcLogin` handed the server's PBKDF2 round counts straight to the JDK. A
  count of zero came back as "iterations must be at least 1"; a count of two
  billion was a server telling a client to spend an hour on a login. Both are
  now refused with a bound.
- `TtcResult` walked the fields of an Oracle error block past the end of the
  message. A LOB call answers with a shorter block than a statement does, and
  the walk read the wiped remainder of the receive buffer, got zeros, and
  arrived at "no error" by accident. It now stops where the message does - the
  same answer, on purpose. Found because `WireBuffer` began checking its
  bounds - no test had noticed, because the accident produced the right
  number.
- PostgreSQL grew its receive buffer to whatever a length field claimed;
  MySQL read a field-count and a length-encoded integer without bounds;
  Oracle grew its packet buffer past the negotiated SDU.
- A refused PostgreSQL login came back as `SQLException` with no SQLState and
  sometimes no message; it is now `SQLInvalidAuthorizationSpecException` with
  28000.

### The caller in the wrong order

`MisuseContract` (`seclume-tck`) drives twenty-seven JDBC calls made out of
order - a column read before `next()`, a `commit()` with no transaction, a
result set whose statement was closed - against a real server, and after every
one of them asks the connection for a row. A driver that writes a request it
should have refused has put a byte on the wire that the next answer is read
against, and that failure surfaces three calls later in code that did nothing
wrong.

Fixed, all of them found by that contract:

- PostgreSQL and MySQL threw `IllegalArgumentException` for a parameter index
  of 0. Oracle and SQL Server already refused it as a `SQLException`; now all
  four do, with SQLState 07009.
- All four accepted `executeUpdate` on a statement that returned rows. JDBC
  requires a refusal - a caller that gets 0 back from a `select` believes the
  statement ran and changed nothing. The rows are closed before the refusal,
  so the stream is not left mid-answer.
- All four ignored a negative timeout in `isValid`. Now 22023.
- Oracle allowed `commit()`, `rollback()` and `setSavepoint()` while
  auto-commit was on. PostgreSQL had refused these from the start; the
  difference only shows up when the same application is pointed at both.

### Cancellation, and the query timeout that depends on it

`Statement.cancel()` did nothing on any of the four drivers - it threw
`SQLFeatureNotSupportedException`, which is honest and is also a query timeout
nobody keeps. All four do it now, each by the only mechanism its protocol has,
and each proved against a real server by a `LocalCancelTest` that starts a
long statement on one thread and stops it from another.

| | how | what the caller sees |
|---|---|---|
| **PostgreSQL** | a CancelRequest of sixteen bytes down a **second** connection, carrying the process id and secret key from `BackendKeyData` | fails with SQLState `57014` |
| **MySQL** | `KILL QUERY <id>` on a second connection, which therefore costs a full login | **not always a failure** - a killed `SLEEP()` returns 1 instead of 0 and the statement succeeds |
| **SQL Server** | an eight-byte ATTENTION down the **same** socket, while the reader is still blocked on it | fails with SQLState `HY008` |
| **Oracle** | a `!` as **TCP urgent data** and a break MARKER behind it, down the same socket | fails with `ORA-01013` |

`Transport` has a fifth method for the Oracle one: `sendUrgent`. It took a
protocol to justify it. Oracle's server is running the statement and is not
reading the socket at all, so an in-band marker waits in its receive buffer
until the thing it was meant to stop has finished - measured, with the marker
framed exactly as the reset marker that already works elsewhere. Urgent data
is delivered ahead of the queue and raises `SIGURG`, which is what makes the
server look up. Transports that cannot send it say so and the marker goes on
its own, which is right for a listener configured with `DISABLE_OOB=ON`.

Three things that are easy to get wrong and are handled:

- **The acknowledgement.** SQL Server answers an ATTENTION with a message of
  its own, separate from the answer it interrupted. A client that does not
  read it finds it at the head of the next statement's answer and is one
  message behind from then on. It is counted, not flagged: two cancellations
  put two acknowledgements on the wire.
- **The gap between two statements.** A CancelRequest, a `KILL QUERY` and a
  break all name a connection rather than a statement, so one sent when
  nothing is running stops the *next* one - which is what a query-timeout
  thread does every time its query finishes first. All four drivers now check
  whether an answer is outstanding before sending anything. The narrow race,
  where the answer arrives while the cancellation is in flight, remains and is
  documented rather than hidden.
- **A statement that is cancelled and succeeds anyway.** MySQL's is the case;
  a driver that only rewrote exceptions would hand the caller a short answer
  with no sign its deadline had expired.

**`setQueryTimeout` therefore works**, on all four. It used to refuse every
non-zero value on the grounds that accepting a limit it could not enforce
would be a lie; `space.seclume.internal.jdbc.Deadline` enforces it now, on one
shared daemon thread that is created on first use and never at all if no
application sets a timeout. A statement that overruns comes back as
`SQLTimeoutException` whatever its protocol reported, because a retry is
written against the JDBC type and not against four vendor codes - and the
connection is still usable afterwards, which each driver's
`LocalQueryTimeoutTest` checks by running `select 42` on it.

### Seeing a desynchronised stream

`Flight` (`seclume-core`, public API, all four drivers) records the last N
messages a connection sent and received - direction, type, byte count - and
attaches the tail to the exception when the connection breaks.

There is one class of defect in a hand-written protocol driver that is worse
than a crash: a connection that is **one message behind**. Nothing fails when
it goes wrong; three calls later something fails, in code that did nothing,
and the stack trace points at the innocent caller. Several of the defects
fixed in this release had exactly that shape. Nothing that looks at one
statement can see it, because every statement looks fine - what shows it is
the *order*.

**Types and counts, never a payload.** A recorder that kept the bytes would be
a ring buffer holding a password during the handshake and a customer's name
during a query, in the heap, offered to whatever reads a diagnostic.

And one byte count is withheld: the message that carries the credential.
Found by reading the recorder's own first output, where a `PasswordMessage`
stood with a length beside it. Under SCRAM that length is the protocol's;
under cleartext authentication it is the password's length plus a constant,
which is the single most useful fact for anybody about to guess one.

**That question has a different answer in each protocol**, which is why the
four were decided rather than copied:

| | what carries the credential | why its length is withheld |
|---|---|---|
| PostgreSQL | `PasswordMessage` | under cleartext authentication it is the password's length |
| MySQL | the handshake response, and any auth-switch response | `mysql_clear_password` - which LDAP and PAM use - puts the password in it as itself |
| SQL Server | `LOGIN7` | the password is XOR-obfuscated, which is not encryption. That it also travels inside TLS protects it on the wire, not in a ring buffer in this process |
| Oracle | the second O5LOGON message | AES-encrypted and hex-encoded, so its length is the password's to within sixteen bytes - coarser than cleartext, finer than nothing |

The recorder is installed **before** the login on every driver, because a
login that fails is exactly when somebody wants to know what the server said -
and by then there is no session to ask.

Off unless asked for - `-Dseclume.flight=64` - because this sits on the path
of every message of every connection, and a diagnostic every application pays
for so that one of them can debug something is the wrong trade. Process-wide
rather than per connection for now, which is named in the javadoc rather than
left to be discovered.

### Rotating a credential without a gap

The pool has always retired a connection before its dynamic credential
expired. What it did next was retire first and refill afterwards, in that
order and in the same housekeeping round - so for the moment in between, a
cohort that lapsed together left nothing behind. That is not an outage; it is
every caller arriving in that moment paying a full handshake, and with a
dynamic credential an HTTP round trip to fetch the password before the
connection can even be opened. It shows up as an unexplained latency spike on
the hour and is very hard to attribute.

Two changes, and the second is the one that does most of the work:

- **The replacement is opened first.** `prewarm()` runs ahead of the sweep and
  opens one connection per idle entry whose credential has lapsed, so the
  sweep retires them into a pool that already holds their replacements. Only
  into spare capacity - a pool at `maximumPoolSize` has nowhere to put one,
  and taking a permit that is not free would be growing past the size an
  operator set. There it degrades to what it did before, and says so.
  `PoolStatistics.prewarmed()` counts it.
- **The deadlines of a cohort are spread out.** Connections opened in one
  burst by one credential share an expiry to the second, so they reached their
  deadline in one round. Each deadline is now drawn at random from a window
  ahead of the margin - `credentialSpread`, defaulting to the margin, zero for
  the old behaviour. Only ever earlier than the margin, never later.

### Reading a secret out of the database

`Sensitive` (`seclume-core`, public API, implemented by all four result sets)
copies a column straight from the receive buffer into native memory the caller
owns - usually a `SecretScope` - without it ever becoming a `String`.

This library's claim was always about the connection password. **The half
nobody says out loud is that a great many applications store secrets in the
database**: API keys, webhook signing keys, OAuth refresh tokens, TOTP seeds,
the credentials of every third-party system a tenant has connected. Every one
of them was read with `getString`, and from that moment had exactly the
lifetime the connection password had before any of this was written.

The row is already in native memory - it came off a socket - so this hands out
the window instead of copying it twice. What it promises is that the value does
not become a heap object *on the way out of the driver*; it cannot promise
anything about what the caller does next, and does not pretend to. What it
changes is that the careful path exists at all.

Proved the same way the connection password is: a **child JVM** reads the value
natively and dumps its own heap, and the dump must be clean - with a control
run that reads the same value with `getString` and whose dump must contain it.
The first version ran in the test's own JVM and failed, correctly: the value is
a constant in the test class, interned and permanent. A proof about what is in
a heap cannot run in a process that was told the answer.

Each driver supplies only the window - which buffer, what offset, how many
bytes - and the bounds check and the copy are shared. That is the part that can
be wrong per driver and wrong silently, so each one has a test that compares
the **bytes** rather than the length.

`SensitiveParameters` is the other half, and without it the first is half a
feature: an application that reads an API key off the heap has a problem, and
one that **writes** one with `setString` has the same problem in the same
process. Rotating a key, storing a freshly issued refresh token, saving a TOTP
seed at enrolment - every one of those is a parameter. All four drivers now
bind one straight from native memory, and each has a round-trip test: written
from a `SecretScope`, read back into one, never a `String` at either end.

Two decisions worth knowing:

- **SQL Server binds it as `varchar`, not `nvarchar`.** An nvarchar parameter
  is UTF-16 on the wire and the caller's bytes are not; converting them would
  need the buffer this path exists to avoid. The server converts into an
  nvarchar column itself.
- **Nothing is copied.** The driver holds the caller's segment and reads it
  when the statement is sent, so the scope has to still be open then. That is
  the contract a `byte[]` parameter has always had and nobody writes down;
  it is written down here because a closed arena fails louder.

### Finding the N+1

`QueryStorms` (`seclume-core`, public API) watches for **the same statement
shape, repeated, on one thread, inside one moment**, and reports it once -
through a callback and as a `space.seclume.QueryStorm` Flight Recorder event
with a stack trace.

Slow-query logging cannot find this. Two hundred statements of a millisecond
each are the reason a page takes a second, and every one of them is healthy on
its own; nothing that looks at statements one at a time can see the shape. It
is the most common performance defect in applications that use an object
mapper, and not because anybody writes it deliberately - a `for` loop over a
collection and a lazy association look identical in the source.

Each of the three conditions earns its place, and the tests are mostly about
what must **not** be reported:

- **One thread**, because an N+1 is a loop in somebody's method. Counting per
  process would make every busy server a permanent storm report.
- **One shape**, because a hundred different statements are a complicated
  request and a hundred identical ones are a loop.
- **One moment**, because the same statement a hundred times over an hour is a
  cache doing its job.

It carries the fingerprint and nothing else, which is what lets it be on by
default. The stack trace is the other half of the answer: the fingerprint says
*what* is looping, the stack says *where*.

`Observed.listen` still takes one listener - a list would be a plugin system
on the statement path, paid for by every application - so this composes
explicitly with `alongside(...)` and the application decides the order.

### No statement text in an exception message

`QueryFingerprint` exists because the SQL text is the one thing that must not
be recorded - a literal in it can be a password, a card number or a person.
The JFR events were written to that rule from the start. **The exception
messages were not.** Twenty-seven places across five modules read
`"... : " + sql`, and an exception message is more certain to be logged than
any event: it goes into the application's own log, into a stack trace, into a
ticket, into a screenshot.

Every one of them now carries the statement's shape instead. What is lost is a
literal nobody should have had; what is kept is which statement it was, which
is the whole reason the text was in the message.

`NoStatementTextInMessagesTest` checks the source in every module, the same
way `ForbiddenApiTest` does and for the same reason: this is a property one
loses while writing a single line, and every functional test keeps passing
while it is lost. It has a control of its own - the rule has to be shown
capable of failing.

Auditing the rest of the observability surface on the same question found
three more, and left the rest confirmed clean (the JFR events and the tracing
spans carry fingerprints by design, and say so):

- **A wrong JDBC URL was echoed back whole.** A seclume URL carries a provider
  and a path and no credential - that is the design, and it is why nobody
  looked. But the message that names a *wrong* URL is the one that gets handed
  a **vendor's**, and those routinely read `...?user=app&password=...`.
  `JdbcUrl.redact` keeps the shape and replaces every value; the three places
  that print a URL use it.
- `getURL` on a column that does not hold one quoted the JDK's message back,
  and the JDK's message contains the value. That value is a row.
- A malformed PostgreSQL array literal was quoted whole into its exception.
  Also a row. It now reports the length instead.

The last two are the same mistake as the first twenty-seven, one layer down:
**row data is not the driver's to publish either.**

### Retrying a transaction the database asked you to retry

`Retry` (`seclume-core`, public API) runs a block in a transaction and runs it
again when the server says the transaction cannot stand - a serialization
failure or a deadlock, which are not faults but the price of not taking locks
that would have been slower.

The loop is three lines and nobody gets that wrong. **The classification is
where applications get it wrong, in both directions**, so it is public
(`Retry.worthRetrying`) and has a test of its own:

- Retried: SQLState class **40**, transaction rollback, and
  `SQLTransientException`. That is the whole list.
- Not retried: class **08**, because the connection is gone and the block
  would fail identically on it three times while hiding the first cause;
  `SQLTimeoutException`, because a deadline the caller set has already passed;
  `57014`, because somebody asked for this to stop; and everything that will
  simply happen again - constraint violations, syntax, authorisation.

The backoff is jittered, and that is not politeness: two transactions that
deadlock and retry on the same schedule deadlock again on the same schedule.

`LocalRetryTest` proves it against a real PostgreSQL with a deliberate write
skew - two transactions that meet at a barrier between their read and their
write, so the conflict is certain rather than likely. It has a **negative
control**: the same pair is run first without the retry and one of them has to
fail with 40001, because a test in which both happen to succeed proves nothing.

### No stored credential at all: workload identity

Two providers that store nothing, because the database accepts the machine's
own cloud identity:

- `azure-managed-identity` - an Entra ID token from the Instance Metadata
  Service, for Azure Database for PostgreSQL and MySQL
  (`resource=https://ossrdbms-aad.database.windows.net`, optional `client-id`
  for a user-assigned identity);
- `gcp-metadata` - a service account's token from the metadata server, for
  Cloud SQL IAM database authentication.

The SDKs hand the token out as a `String`; here it goes from the socket into
native memory and only `access_token` is copied out. Both also serve as the
`token-` of a vault - `azure-key-vault` with `token-provider=azure-managed-identity`
reads Key Vault with the machine's identity and nothing else configured.

Both endpoints are plain HTTP on the link-local address, which is how they are
meant to be reached. `SecretFetch` now allows plain HTTP **only** to a
link-local or loopback address, checked on the resolved address before
anything is sent; pointing one of these at a real host by mistake fails
instead of handing a token across a network. Expiry is deliberately not
reported to the pool: the token is checked at login only, so a connection
outlives it.

**Not covered:** App Service and Functions (a different endpoint), Azure Arc,
SQL Server's Entra login inside LOGIN7 (`FEDAUTH`), and SPIFFE's JWT-SVIDs.

### Found by the framework suites

Four new suites, each on all four databases, went where the Spring Data tests
never did: **Spring's own JDBC and its transactions** (`REQUIRES_NEW`,
`NESTED`, `readOnly`, isolation, a transaction timeout, `batchUpdate`,
`NamedParameterJdbcTemplate`, `KeyHolder`, `SimpleJdbcInsert`, a script split
by `ScriptUtils`, the JDBC escapes, a streamed read); **Hibernate's edges**
(JSON, LOBs as values and as streams, `@Formula`, bulk HQL); **Liquibase, jOOQ,
MyBatis and Spring Data JDBC** through their own APIs; and **one JTA
transaction over all four** - Atomikos coordinating, Spring's
`JtaTransactionManager` in front: a commit that reaches every database, a
rollback that reaches every database, and a failure in the last that takes back
what the first three had done.

They found this, and every item has a regression test of its own at driver
level unless it says otherwise:

- **The Spring Boot starter dropped almost every URL option.** It copied host,
  port, database and a few flags into the `DataSource` one setter at a time;
  `tls` was not among them. `tls=verify-full` in `application.properties` meant
  `prefer` on PostgreSQL and MySQL - encrypted, server unchecked - and no TLS at
  all on Oracle, without a word. The client certificate, `targetServerType`,
  `hostSelection` and the result limits went the same way. It now hands over the
  whole URL, and every `DataSource.setUrl` takes every setting the URL can carry.
- **PostgreSQL had no savepoints**, so `Propagation.NESTED` did not work at all.
- **MySQL kept one deferred setting, and each replaced the last.** Spring
  prepares a transaction with `setReadOnly`, `setTransactionIsolation` and
  `setAutoCommit(false)`; only `autocommit=0` reached the server. Read-only and
  serializable transactions ran as ordinary ones while the connection said
  otherwise. And the settings did not ride with `COM_STMT_PREPARE`, so the first
  UPDATE after a read-only transaction was refused at prepare time (1792).
- **Oracle's read-only and isolation lasted one transaction** and were sent
  while auto-commit was still on - committed away with themselves. Isolation is
  now `ALTER SESSION`, read-only is sent in front of each transaction.
- **A query timeout inside a transaction did not cancel anything** on PostgreSQL
  and MySQL: the answer to the deferred `BEGIN` / `SET` riding in front made the
  driver believe nothing was running, and the statement ran to its end.
- **A plain `executeUpdate` after a plain `select` on the same PostgreSQL
  connection was refused** as "returned rows" - the last RowDescription was
  never cleared. A pool validating with `select 1` made that every plain update.
- **PostgreSQL lost a prepared statement's Parse** three ways: one slot for the
  owed Parse (a second `prepareStatement` replaced the first's); a Parse counted
  done once sent, so one that failed - on a table not created yet - was never
  sent again; and a rollback discarded owed Parses. All three ended in
  "prepared statement seclume_N does not exist".
- **Oracle kept cursors it must not keep**: one for DDL, so a repeated
  `create table` or `truncate` of the same text did nothing and said nothing;
  and one for a statement that had failed at parse, answering every later run
  with ORA-01003.
- **`prepareCall` refused plain SQL.** pgjdbc, ojdbc and mssql-jdbc accept it and
  Liquibase depends on it for its default schema; it now runs as a query, and
  only OUT parameters are refused.
- **MySQL returned text in a `_bin` collation as `byte[]`** from `getObject` - the
  BINARY flag decided, not the character set.
- **PostgreSQL's prepared `execute()` with generated keys reported `true` and an
  update count of -1**; MyBatis read it as an insert that changed nothing.
- **Generated keys**: PostgreSQL answered `supportsGetGeneratedKeys()` with false
  though it has them; Oracle answered false, which made `SimpleJdbcInsert`
  refuse, and its plain statements ignored a request for keys instead of refusing.
- **JDBC escapes** (`{fn ...}`, `{d}`, `{t}`, `{ts}`, `{escape}`, `{oj}`) were
  refused outright. They are translated now - nothing on SQL Server, which reads
  them itself, only `{escape}` on MySQL, everything on PostgreSQL and Oracle -
  and a brace in a literal, a comment or a dollar quote is left alone.
- **PostgreSQL two-phase commit had never been proven here**: the shared test
  server has `max_prepared_transactions = 0`, and the driver's own XA test skips
  that part when refused. It is proven now against a server of its own.

**Closed since** - every gap the suites named, each with a test of its
own at driver level:

- **Streams, `Blob` and `Clob` as parameters are read and sent as a value** on
  all four. They were refused "so the size stays visible at the call site";
  Hibernate binds a `Blob` or `Clob` from its `LobHelper` with
  `setBinaryStream(index, stream, length)`, where the size is visible, and the
  Oracle driver had accepted streams from the start for exactly that reason.
  The rule is now one rule, in `ParameterSetters` and `StreamValues`: the value
  passes through memory (a stream buys convenience here, not thrift), a length
  that is given is held to - a stream that ends early is an error, not a
  shorter value - and `setUnicodeStream`, deprecated since JDBC 2.0, stays
  refused.
- **PostgreSQL `setBlob`/`setClob` create a large object and bind its oid** -
  what pgjdbc does, and what Hibernate's `@Lob` needs there, since it maps to
  `oid`. This reverses a decision: it was refused because a large object
  outlives the row that points at it. It does, with pgjdbc as well - that is
  PostgreSQL's model, and a database with `oid` columns cleans up with the `lo`
  extension's `lo_manage` trigger or `vacuumlo`. What the driver does decide:
  only inside a transaction, so that the object and the row commit or roll back
  together (a rollback leaves nothing, tested); under auto-commit it is refused
  before anything is created, as pgjdbc refuses it. A Clob is stored as UTF-8;
  `getClob` and `getCharacterStream` on an `oid` column read it back.
- **Oracle: a value past 32 KB followed by other binds was refused** with
  ORA-01461, naming the wrong position. The server takes a bind that wide for
  a `LONG` and reads its value after all the others; the driver wrote it in
  place. A long value as the *last* bind worked, which is why every earlier test
  passed - Hibernate's insert, with LOB columns in alphabetical order and nulls
  behind them, did not. In a batch the row was read out of step (ORA-01483).
  Long values now go last, as python-oracledb sends them.
- **Oracle's native `JSON` type is read as JSON text.** A `JSON` column arrives
  as a temporary LOB locator - 38 bytes, announced by 40 instead of the CLOB's
  114 - and the row reader, looking for 114, read the rest of the row as the
  next columns: the connection broke on the first JSON column selected.
  The locator is read now, and its OSON is decoded (`OracleJson`) into the text
  `json_serialize` would produce - held against the server's own
  `json_serialize` for nested documents, arrays of records with shared field
  ids, more than 255 field names, a tree past 64 KB, strings past 64 KB,
  escapes, surrogate pairs, scalars, dates, timestamps and binary. `getString`,
  `getObject` and `getBytes` (UTF-8) answer with the text.
- **Oracle: a cancellation the server acted on late cancelled the next
  statement.** A PL/SQL block in `dbms_session.sleep` finishes its sleep before
  it takes a break - python-oracledb 4.0.2 against the same server: cancel one
  second into an eight-second sleep, ORA-01013 after eight; a long query,
  ORA-01013 after one. That part is the server's. The driver's part: the
  sleep's answer arrived as a success, and the break's markers and ORA-01013
  behind it were read by the *next* statement, which then failed as
  "cancelled". A query timeout firing late took down an innocent statement.
  The late answer is now the cancelled call's own outcome, as in
  python-oracledb, and a late answer nobody asked for is cleared before the
  next request goes out. The moment a break is sent is locked against the
  moment an answer ends, so neither can slip between the other.

**Limits that are not the driver's**, for the record:

- A string past 32 KB cannot be the *argument of a function* on Oracle
  (`json(?)`, `to_clob(?)`): it is a `LONG` there, and a `LONG` is no function's
  argument. ojdbc has the same limit; a column takes it.
- jOOQ's free edition has no SQL Server or Oracle dialect; that is jOOQ's.
- `Propagation.NESTED` through `JpaTransactionManager` is refused by Spring
  itself (`HibernateJpaDialect` offers no savepoints), with any driver.

### All four in a native image - and the downcalls it had not been told about

The native image had been proven against PostgreSQL only. Built again from the
current jar and run against all four: PostgreSQL, MySQL, SQL Server and Oracle
each answer `everything answers` in `seclume-verify`, over the JDK's TLS and
over seclume's own stack - including TDS 8.0 on SQL Server and TCPS on Oracle.

It did not start that way. With `tlsStack=seclume` the first connection failed
with `MissingForeignRegistrationError`: the TLS stack's P-256 goes through
OpenSSL by the foreign linker, and the image metadata named one downcall -
`mlock`, the only one the first image had reached. The metadata now holds every
signature in the source, twenty-two of them, the Windows APIs included, and
`NativeDowncallMetadataTest` reads them out of the source and holds the file to
it in both directions: a native call added without a registration fails the
build, not an image in production.

### Fixed: three types that broke every column behind them

Found while adding `getSQLXML` and `getRowId`, with a probe against the live
servers; each has a test that also reads a column *behind* the type:

- **SQL Server `xml`** was counted among the four-byte types, so its
  description - a schema flag and names, not a length - was read as a length.
  Every column after it, and the rows, came from the wrong place: the
  connection broke on the first `xml` column selected. It now reads as the
  document, and `getSQLXML` answers for it.
- **Oracle `ROWID`** is five numbers of the protocol's own width, not a
  length-prefixed value. Its leading byte was taken for a length - fourteen,
  where the five take eleven - and the next column lost three bytes. It now
  reads as the eighteen characters Oracle prints (held against
  `rowidtochar`), as `Types.ROWID`, through `getRowId`, and binds back with
  `setRowId`. `getRowIdLifetime()` says `ROWID_VALID_FOREVER`, as ojdbc does.
- **Oracle `XMLType`** is an object, and an object column describes itself
  with an object id, a schema and a type name, each a length and then the
  bytes. Read as bare blocks, the description went out of step and the result
  looked empty. It now reads as the document (held against `getClobVal()`), as
  `Types.SQLXML`, through `getSQLXML`. An XMLType stored as a LOB, and other
  object types, are refused by name.

### Fixed: an Oracle LOB write failed once in 256 calls

`writeLob` - behind `setClob`, `setBlob`, `Clob.setString` and every temporary LOB - sometimes
failed with `a row arrived before its description`, a few times over the months, only in full
builds and never when anybody tried to reproduce it. It was no race. A write or a free is
answered with the locator alone; the parser expected a number behind it, as a read, a length or
a create has, and read the status message that follows as one: its first byte as the count of
digits, four bytes of it as the value - and the walk carried on at the low byte of a counter the
server raises with every call. Mostly that byte is no message type and the walk stopped quietly;
once in 256 calls it is 7, the row message, and the write failed after it had succeeded. (At 4
it would have read garbage as an error, at 8 as a parameter.) A test loop never saw it because
256 is a multiple of its four calls per round: the 7 fell on the same, correctly read, call every
time.

Now the answer is read by what was asked: a number only where the call carried an amount.
`LobAnswerTest` holds the server's own bytes with the counter at every value that matters, and a
stress run of 600 rounds of five calls - so that the 7 fell on writes and frees - passed.

### Fixed: Oracle `TIMESTAMP WITH TIME ZONE` was written and read off by its offset

Oracle keeps the fields of a `TIMESTAMP WITH TIME ZONE` in UTC, with the zone
beside them. seclume wrote the *local* fields of an `OffsetDateTime` and read
the stored fields back as local, so its own round trip agreed - and every
other client saw the value shifted by the offset: `13:14+02:00` was stored as
`15:14+02:00`. `Instant` (offset zero) was not affected. Now both directions
are right and held against ojdbc and the server's `to_char`. **Values written
with a non-zero offset by an earlier seclume are stored shifted**; they read
back shifted now, as they always did for other clients.

Found with it:

- A zone given as a region (`Europe/Vienna`) arrives as the number of the
  region in Oracle's time zone file; it read as an offset of `+113:156` and
  `getTimestamp` threw. The names now come from the server's own
  `v$timezone_names`, asked once per connection when the first one appears.
- `TIMESTAMP WITH LOCAL TIME ZONE` travels in the database's zone and was
  handed out that way; it now reads in the session's zone.
- `getString` on both writes what ojdbc writes (`2024-02-29 13:14:15.5 +2:00`,
  `... Europe/Vienna`); `getObject` is an `OffsetDateTime` and a `Timestamp`.
- A JSON value holding such a timestamp had the same shift.

### Fixed: SQL Server `varchar` in any collation but plain ASCII read wrong

A `char`, `varchar` or `text` column is bytes in the code page of its collation, and the
collation comes with the column description. It was skipped, and every such value read as
Latin-1: Cyrillic, Greek, Hebrew, Arabic, Thai, Chinese, Japanese and Korean text came back as
other characters, and even the default `SQL_Latin1_General_CP1_CI_AS` - code page 1252, not
Latin-1 - lost the euro sign and typographic quotes. No error, the wrong text. Now the collation
is read and the value decoded in its code page, `sql_variant` included; UTF-8 collations as
UTF-8. `SqlServerCollationTest` reads seventeen collations like mssql-jdbc does (`varchar` and
`text`, plain and prepared, SQL Server 2022 and 2025) - 60 columns differed before - and holds
the code page of every one of the ~5 500 collations the server lists to what the server itself
says. A runtime without the extended charsets (a trimmed image) falls back to Latin-1, as
before.

A GraalVM native image carries only the standard charsets, so the SQL Server jar now brings
`-H:+AddAllCharsets` in its own `native-image.properties`. Checked by building a probe twice
(GraalVM CE 25, Linux): with the jar as shipped, Cyrillic, Greek, both Chinese, Japanese, Korean,
Thai, code page 1252 and UTF-8 read right, plain and prepared; with that one file removed from
the jar, every non-Latin code page came back as Latin-1 mojibake.

### Scrollable results, on all four

`createStatement` and `prepareStatement` with `TYPE_SCROLL_INSENSITIVE` threw
`SQLFeatureNotSupportedException` on every driver - while the README listed scrollable results
among the features. That is the type Hibernate's `scroll()` asks for by default and that
reporting tools open their queries with, and all four vendor drivers have it. Now the result is
read whole into the same native block a forward-only one uses - no fetch size, no block cursor,
no pause on SQL Server - and `previous`, `first`, `last`, `absolute` (from either end),
`relative`, `beforeFirst` and `afterLast` move over it; no value is copied onto the heap for it.
`ScrollableResultTest` walks seven rows through seclume and through the vendor's driver, plain
and prepared, with and without a fetch size in an open transaction, and compares every answer,
row number and value; and it goes to the end of 10 000 to 20 000 rows and back, past the
16 384 after which a forward-only SQL Server result pauses. Identical on all four.

Still refused, with a reason: `TYPE_SCROLL_SENSITIVE` (it would have to see later changes) and
`CONCUR_UPDATABLE`. A forward-only result still refuses `previous()` rather than guess.
`getFetchSize()` keeps saying what was asked for; the fetch size simply has no effect on a
scrollable result.

Two silent answers on the way, now refusals or right:

- `prepareCall(sql, type, concurrency)` ignored both on all four and handed back a forward-only
  statement; it now takes them like `prepareStatement` does.
- Oracle's `prepareStatement(sql, int[] columnIndexes)` returned a plain statement, so an
  insert that asked for its key got none and no error. It now refuses with the reason, as the
  PostgreSQL driver already did - name the columns instead.

### `closeOnCompletion()`, on all four

It threw `SQLFeatureNotSupportedException` everywhere; every vendor driver has it. Now a
statement told so closes when the application closes its result. `CloseOnCompletionTest`
compares the stories that matter with the vendor's driver - the flag before and after, open
while reading, closed with its result, still open after the last row until the result is
closed, and nothing happening without the flag - plain and prepared, identical on all four.

One place where the vendors disagree among themselves, and seclume takes the side that breaks
nothing: running the statement again closes its first result, and pgjdbc, ojdbc and mssql-jdbc
count that as the completion - the statement closes under its own second execution, which then
fails. Connector/J keeps it open, and so does seclume on all four; a driver closing its own
result for the next execution is not the application closing it.

The pool does not cache a statement that was told `closeOnCompletion()`: JDBC has no call to
take it back, and the next borrower's result would close a statement it never asked to lose.

### Fixed: a connection on seclume's own TLS stack worked only in the thread that opened it

With `tlsStack=seclume`, the first statement from any thread but the one that opened the
connection failed with `WrongThreadException: Attempted access outside owning thread` - on all
four databases. The record layer kept its AES key schedule in a confined arena, which only the
creating thread may touch. Every connection pool opens connections in one thread and hands them
to others, so the own TLS stack was, in practice, unusable behind a pool; every test ran in one
thread and never saw it. The JDK's stack was not affected. The key now lives in a shared arena -
still off the heap and wiped when the key is closed. `TlsAcrossThreadsTest` opens a connection on
each of the four and uses it from another platform thread, a virtual thread and the first one
again. Found while handing an encrypted session from one gateway process to another.

### Every JDBC method, against the vendor's driver - and what that found

`ApiSurfaceTest` calls every method of `Connection`, `Statement`, `PreparedStatement`,
`CallableStatement`, `ResultSet` and `ResultSetMetaData` - 656 of them - through seclume and
through the vendor's driver, on a fresh object each, and fails wherever the vendor does it and
seclume answers `SQLFeatureNotSupportedException` without a reason on record. The first run found
33 such methods on PostgreSQL, 60 on MySQL, 83 on Oracle and over 90 on SQL Server. Now there are
none; what is still refused is listed in the test with its reason (updatable results, REF,
SQL Server's missing ARRAY and ROWID types, batches of calls, holdability past a commit, keys by
column number, the text-taking methods JDBC forbids on a prepared statement).

Done now, each checked against the vendors:

- **Against the letter of JDBC before:** `setCatalog` on Oracle and `setSchema` on MySQL are
  ignored, as JDBC says for a database without catalogs or schemas; PostgreSQL's `setCatalog`
  and SQL Server's `setSchema` accept the value they already have (a pool putting back what it
  read) and still refuse another, where the vendors silently ignore it. `setCursorName` is the
  no-op JDBC prescribes without positioned updates. `setFetchDirection` is a hint on statements
  and results, and only a value that is no direction is refused. `getObject(i, map)` with an
  empty map is `getObject(i)`. `getTypeMap` returns a mutable map. A `null` through `setArray`,
  `setRowId`, `setRef`, `setSQLXML` and `setURL` is a NULL, as for every setter.
- **`executeLargeUpdate` with generated keys**, on all four.
- **`setObject(i, x, JDBCType.X)`** - JDBC 4.2's form - on all four; it was left to the
  interface's refusing default, so `Types.INTEGER` worked and `JDBCType.INTEGER` did not.
- **`createSQLXML`** on all four: written as text, through a writer, as UTF-8 bytes or a
  `StreamResult`, and bound with `setSQLXML`. `setURL` binds the text - pgjdbc and mssql-jdbc
  have no `setURL` at all. `XmlAndUrlBindTest` writes both into real `xml`/`XMLTYPE` columns.
- **`createClob`, `createBlob`, `createNClob`** on MySQL and SQL Server. `LobCreateTest` makes
  the same edits - write, overwrite in the middle, append by stream - through both drivers.
- **Fixed: Oracle's `createClob`/`createBlob` cut everything behind a write off.**
  `clob.setString(8, "AUS")` on "Grüße aus Wien" left "Grüße aAUS"; JDBC says a write
  overwrites and grows only past the end. All three drivers now share one implementation.
- **OUT parameters** as `getClob`, `getNClob`, `getBlob`, `getCharacterStream`, `getSQLXML`,
  `getURL` and `getRowId`, by index and by name.
- **`getParameterMetaData()`** on all four: the parameter count - with question marks in
  strings and comments not counted - and the mode. The types are refused with the reason: they
  would cost a round trip to ask for. `ParameterCountTest` compares the count; mssql-jdbc itself
  refuses for `select ?`, because it asks the server for types it cannot name.
- **`setMaxFieldSize`** on all four, cutting text by characters and binary by bytes and leaving
  numbers alone. The vendors disagree - pgjdbc does the same, Connector/J and mssql-jdbc cut
  nothing, ojdbc cuts UTF-8 bytes through a character and the digits of a NUMBER - so
  `MaxFieldSizeTest` holds seclume to JDBC and compares with pgjdbc only.
- MySQL's `getSQLXML` reads the text column the XML lives in; MySQL has no XML type.

### `setNetworkTimeout`, on all four - a server that stops answering no longer holds a thread for ever

There was no read timeout at all: `setNetworkTimeout` threw `SQLFeatureNotSupportedException`,
and a server that stopped answering in the middle of a statement - a network partition, a host
frozen by its hypervisor - held the calling thread until the operating system gave up on the TCP
connection, which can take a quarter of an hour. HikariCP calls it around every validation and
close and quietly does without when refused.

Now a connection with a network timeout gives up on a read or write that waits longer, closes
itself, and says why (`SocketTimeoutException`: no answer within the network timeout of N ms).
`NetworkTimeoutTest` runs the same story through seclume and the vendor's driver - the default
0, the value set is the value read, a quick statement undisturbed, a statement sleeping past
the timeout failing near it, the connection closed and invalid afterwards - identical on all
four; and zero waits again. The executor is accepted and not needed.

How it is watched matters for speed: not a timer per read, but one daemon thread for every
connection that has a timeout, looking at when each started to wait a few times a second. A
read costs one `nanoTime` more when a timeout is set and nothing at all when it is not; the
timeout fires up to 50 ms late, which against the seconds such timeouts are set in is noise.

The pool puts a borrower's network timeout back when the connection is returned, as it does
auto-commit, read-only and the isolation level.

### Errors raised like the vendor's driver: SQLState, code and type

An application branches on an error's SQLState, its vendor code or its `SQLException`
subclass - Spring's translators, Hibernate, `catch (SQLIntegrityConstraintViolationException e)`,
a check for 23000. `ErrorCatalogTest` raises thirteen everyday errors on all four (unique,
foreign key, not null, check, too long, division by zero, syntax, no such table or column,
numeric overflow, bad cast, deleting a referenced row, a user-raised error) through seclume and
through the vendor's driver and compares all three, reading every result to the end so that an
error behind the column description counts. PostgreSQL already matched; the other three now do.

| Driver | Before | Now |
|---|---|---|
| Oracle | own states (42S02, 23502, 22018, HY000 by default), always plain `SQLException` | ojdbc's states (42000 for 942/904/1722, 23000 for 1400, 72000 by default, ...) and its JDBC 4 types (`SQLIntegrityConstraintViolationException`, `SQLSyntaxErrorException`, `SQLDataException`, `SQLTimeoutException` for ORA-01013, `SQLRecoverableException` for a lost connection) |
| MySQL | the server's state, always `MyException` | a value that does not fit (1264, 1265, 1365, 1406) is a `java.sql.DataTruncation` with state 22001, as with Connector/J; classes 22/23/28/40/42/0A get their JDBC 4 type; the rest stays `MyException` |
| SQL Server | S0001 for anything unmapped | S0002 for a missing table, 23000 for NOT NULL (515), otherwise `S` and the server's state byte (a missing procedure is S0062), as mssql-jdbc |

Behaviour changes, deliberately:

- Oracle `ORA-12899` (value too large for column) is 72000, not 22001, and `ORA-00942` 42000,
  not 42S02 - what ojdbc says. Code that checks the number is unaffected.
- Oracle `ORA-00060` and `ORA-08177` keep ojdbc's states (61000, 72000) but arrive as
  `SQLTransactionRollbackException`, `ORA-04061`/`04068` as `SQLTransientException` - ojdbc
  throws the base class for them. `Retry` recognises them by that type.
- MySQL: a syntax error, a constraint violation and the like are no longer `MyException`.
  `getErrorCode()` carries the server's number on every one.

### At least as fast as the vendor's driver, on every one of four workloads and four databases

Measured with each vendor driver against the same servers on one LAN: 50 000
rows read with `getObject` and `getString` on every column, best of five.

| | rows | JSON | timestamp with zone | numeric |
|---|---|---|---|---|
| PostgreSQL vs pgjdbc | 54.5 / 54.5 ms | 195 / 200 ms | **25 / 30 ms** | 25.4 / 25.6 ms |
| MySQL vs Connector/J | 48.3 / 49.4 ms | 115 / 116 ms | **54 / 70 ms** | **21.5 / 25.1 ms** |
| SQL Server vs mssql-jdbc | 45.3 / 45.6 ms | 43.1 / 43.5 ms | **71 / 92 ms** | 19.9 / 20.2 ms |
| Oracle vs ojdbc | **55 / 160 ms** | **317 / 454 ms** | **98 / 185 ms** | **43 / 163 ms** |

Where the two are level, both wait for the network and the server; a driver
cannot be faster than the rows arrive. Where they were not level, this is what
it took:

- **SQL Server hands out rows while the rest is arriving.** `executeQuery`
  used to wait for the last packet, and every value was decoded after the
  network was done - the network's time plus the application's. The answer is
  now read packet by packet, `executeQuery` returns with the first rows, and
  `next()` reads on, so the application works while the network does, as with
  mssql-jdbc. Whatever else uses the connection meanwhile - another statement,
  a commit, metadata - finds the rest read in first and the open result intact;
  a result closed half-way has its rest dropped. The receive buffer now holds a
  packet or two instead of the whole answer. `SqlServerPausedResultTest` holds
  all of it, with a second result behind a paused one, an error after the first
  rows, and values of a megabyte and more across dozens of packets.
- **SQL Server asks for 32 KB packets** instead of 4 KB: an eighth of the TLS
  records and server flushes.
- **SQL Server decimals** that fit a `long` - every `decimal(18)` - no longer
  go through text on the way to a `BigDecimal`, and printing one no longer runs
  a regular expression per value.
- **Timestamps with an offset** (`timestamptz`, `datetimeoffset`) are read by
  arithmetic on the characters instead of two java.time parsers per value:
  twice as fast, and held against java.time over 800 000 spellings.
- **Batches.** SQL Server sends the full packets of a batch while the rest is
  still being encoded, so the server runs the first rows meanwhile, and puts up
  to 16 384 calls into one message instead of 1 024; the values go without
  their `@P0` names, bound by position as mssql-jdbc sends them - a third of
  the bytes of a short row. Splitting a message into packets no longer
  allocates a buffer per packet. Oracle encodes a `BigDecimal` from its digits
  instead of its text, a `Timestamp` without the old calendar classes, a whole
  second in seven bytes, and binds each row of a batch as a view instead of a
  copy. 5 000 rows: SQL Server 66.6 against mssql-jdbc's 66.8 ms (was 91),
  Oracle 5.7 against ojdbc's 5.7 ms (was 10.1); `WireBuffer.ensureCapacity`
  is small enough now to be inlined into every write.
- **Fixed on the way:** growing the SQL Server receive buffer dropped the bytes
  of the next packet that had already arrived, and `WireBuffer.getIntLe` did not
  check the valid length the way `getByte` does - found by the first
  `nvarchar(max)` of a megabyte read packet by packet.

### Fixed: Oracle JSON and VECTOR past the first hundred rows - and faster than ojdbc

A native `JSON` or `VECTOR` value comes as a locator to a LOB made for that
fetch, and it lives only until the next one. seclume fetched every block of a
result before handing out the first row, so a result of a hundred rows or more
answered `ORA-24826` from its first value - and a smaller one paid a round trip
per value. A cursor with such a column now gets a define that brings the
values in the row: two round trips once per cursor, none per value after that.
`OracleValueLobTest` reads a thousand rows of JSON and VECTOR next to a CLOB,
a BLOB, a LONG, a ROWID and the national and time types, like ojdbc does.

`VECTOR` (23ai) reads at all now: the column description carries three more
fields for it, one of which was read as a length, and the value is a vector
image, rendered as the server and ojdbc write it (`[1.0E+000,2.5E+000]`,
`-1.00000005E-003` for a `FLOAT32`, `[1,2,3]` for `INT8` and `BINARY`) - in
long arithmetic, held against the exact `BigDecimal` rendering over two million
values.

A result read to its end no longer asks for a fixed hundred rows per round
trip: the fetch doubles from there, as long as a fetch stays near a megabyte by
what the rows weighed. Measured against ojdbc 23.6 on the same LAN:

| | seclume | ojdbc |
|---|---|---|
| 10 000 rows, two columns | 20 ms, 7 round trips | 40 ms, 43 round trips |
| 50 000 JSON documents, `getString` | 133 ms | 221 ms |
| 1 000 vectors of 1536 `FLOAT32`, `getString` | 188 ms | 518 ms |
| 100 000 `TIMESTAMP WITH TIME ZONE`, `getTimestamp` + `getString` | 0.85 s | 6.2 s |

The JSON a server serializes carries a timestamp's fraction to six places
(`.500000`); an OSON value read through seclume does too now.

### Every type on all four, read like the vendor's driver

A catalog test (`TypeCatalogTest` in `seclume-diff`) takes each server's list
of types - `pg_type`, `sys.types`, the manuals for MySQL and Oracle - writes a
NULL and a sample of each, and reads both through seclume and the vendor's
driver, with a column behind to catch a row that went out of step. Every
difference fails the test unless it is listed with its reason (the vendor's
own classes and type codes outside `java.sql.Types`, mostly). What it found:

- **Types that broke the connection or the row:** SQL Server `geography`,
  `geometry` and `hierarchyid` (CLR types - their description has four names,
  and their values are always chunked); Oracle `UROWID` (a length in front of
  the bytes, and logical row ids of index-organized tables print as ojdbc
  prints them) and `BFILE` (a locator, now framed; `getString` answers null,
  as with ojdbc).
- **Types that read as garbage:** Oracle `INTERVAL YEAR TO MONTH` and
  `INTERVAL DAY TO SECOND` now read as `1-2` and `1 2:3:4.5`; MySQL `bit` in a
  plain statement read the raw byte instead of the number.
- **PostgreSQL:** `oid` reads as `BIGINT`/`Long`, `bit` as `BIT`, a one-bit
  value as `Boolean`; `time` and `timetz` as `Time`, with the offset honoured;
  `money` as `DOUBLE`/`Double`; `refcursor` as `REF_CURSOR`; every built-in
  type reports its `pg_type` name.
- **MySQL:** `year` is a `DATE` and reads as `2024-01-01`, `json` is
  `LONGVARCHAR`, `int unsigned` and `mediumint unsigned` are `INTEGER`,
  `bit(1)` a `Boolean` and a wider `bit` its bytes, and `bit`/`year` lose the
  `UNSIGNED` the server flags them with. A `timestamp(3)` read through a
  prepared statement has three digits, not six.
- **SQL Server:** `numeric` is `NUMERIC`, `smalldatetime` and `smallmoney`
  report their own names, a row version is `timestamp`, `sql_variant` hands
  out what it holds, and `smalldatetime` prints as `Timestamp` does.
- **Oracle:** `NCLOB` is `NCLOB`, `BOOLEAN` prints `true`, `XMLType` is named
  `SYS.XMLTYPE`.
- **JSON functions:** `JsonFunctionTest` runs every JSON function each server
  has - 55 on PostgreSQL (operators, `jsonb_path_*`, SQL/JSON where the server
  has it), 34 on MySQL (through the text and the binary protocol), 15 on SQL
  Server (`OPENJSON`, `FOR JSON`, the 2025 `json` type and aggregates), 23 on
  Oracle (`JSON_TABLE`, `JSON_TRANSFORM`, `RETURNING JSON`, dot notation) - and
  compares them the same way. One finding: MySQL answers `json_unquote`,
  `json_value`, `json_type` and `json_quote` in `utf8mb4_bin`, whose BINARY
  flag made them `VARBINARY`; the character set decides now, as it already did
  for the value.

**Behaviour changes**, each to what the vendor's driver answers:

| Where | What | Was | Now |
|---|---|---|---|
| PostgreSQL | `bool` type code | `BOOLEAN` | `BIT` |
| PostgreSQL | `timestamptz` type code | `TIMESTAMP_WITH_TIMEZONE` | `TIMESTAMP` |
| MySQL | `getObject` on `datetime` | `Timestamp` | `LocalDateTime` |
| MySQL | `year` | `SMALLINT`, `2024` | `DATE`, `2024-01-01` |
| SQL Server | `bit` type code | `BOOLEAN` | `BIT` |
| SQL Server | `xml` type code | `SQLXML` | `LONGNVARCHAR` (`getSQLXML` still reads it) |
| SQL Server | `getObject` on `tinyint`, `smallint` | `Integer` | `Short` |
| Oracle | `getObject` on `NUMBER` | `Long` for whole numbers | `BigDecimal` always |
| Oracle | `NUMBER(p≤9)` type code | `INTEGER` | `NUMERIC` |
| Oracle | `TIMESTAMP WITH LOCAL TIME ZONE` type code | `TIMESTAMP_WITH_TIMEZONE` | `TIMESTAMP` |

### The same statement over a table that changed

Each driver keeps something per statement text - Oracle the cursor, PostgreSQL
a named plan - and a table dropped and re-created with other column types, or
given another column, leaves that describing a table that is gone. Oracle
answered `ORA-00932` (a `LONG RAW` where a `VARCHAR2` had been), PostgreSQL
`cached plan must not change result type`. Both now drop what they kept and
parse again, once: Oracle always, as a failed query changed nothing and Oracle
rolls back only the statement; PostgreSQL in auto-commit, while inside a
transaction the error goes out and the retry after the rollback parses afresh.
`StaleStatementTest` runs a chain of types through one column on all four.

### The session starts in the JVM's time zone, as with the vendor's driver

PostgreSQL and Oracle sessions used to start in UTC, while pgjdbc and ojdbc
start them in the JVM's zone. Anything the session zone decides then read
differently through the two drivers: `timestamptz::date`, `date_trunc`, the
text of a `timestamptz`, Oracle's `TIMESTAMP WITH LOCAL TIME ZONE`. Both now
follow the vendor. PostgreSQL gets the zone in the startup message, a
`GMT+05:00` with its sign turned round the way POSIX reads it; Oracle gets it
at login, as the region name where the JVM has one - so daylight saving
follows - and as the offset otherwise. MySQL and SQL Server drivers leave the
zone to the server, and so does seclume.

`SessionTimeZoneTest` holds all four against the vendor's driver, with the
JVM in `Pacific/Auckland`, `GMT+05:00` and `UTC`.

**Behaviour change:** an application whose JVM does not run in UTC now sees
session-zone results in its own zone, as it would with pgjdbc or ojdbc. To
keep UTC, run the JVM with `-Duser.timezone=UTC`.

### The pool lets go of a connection, and takes one in

`SeclumePool.detach(handle)` gives up the connection behind a borrowed handle
without closing it: the handle is closed, the pool's cached statements for it
are closed, and the slot is free at once. `SeclumePool.adopt(connection)`
takes a connection the pool did not open, as borrowed by the caller; the handle
knows what differs from the pool's defaults, so returning it rolls an open
transaction back and resets auto-commit and isolation like any other borrow.
A full pool refuses to adopt rather than grow. `report()` names both when they
happened. `PoolHandOnSeamTest` holds the seam.

### A JDBC connection taken apart at the seam, and put back on the other side

`detach()` and `resume()` hand a driver *session* on. What applications hold
is a `java.sql.Connection`, and it keeps facts of its own that the server
session does not say. The seam now covers that layer on all four drivers:
`XxxConnection.facts()` reads them - auto-commit, read-only, isolation, and the
counters statements and savepoints are named by - and
`XxxConnection.resume(session, facts)` puts a connection on a resumed session
with them (`ConnectionFacts` in `space.seclume.internal.jdbc`). Found by using
it, each with a test at the seam:

- **Without the facts the resumed connection lied.** It reported the default
  isolation where another was in force; and on PostgreSQL its first prepared
  statement was named `seclume_1`, which the server still held - "prepared
  statement seclume_1 already exists".
- **A setting waiting to ride along was lost at the hand-over** on PostgreSQL
  and MySQL: `setAutoCommit(false)` and nothing after it, then `detach()` - the
  BEGIN (or `autocommit=0`) stayed in the object that gave the session up, and
  the other side ran in auto-commit while its connection said it did not.
  `detach()` now sends what is waiting first - one round trip, only when
  something waits. SQL Server refused the hand-over in that case; it sends it
  too now, so the four behave alike.
- **On SQL Server and Oracle a connection whose session had been handed over
  still believed itself open** and reached into buffers already given back:
  `IllegalStateException: Already closed` instead of JDBC's "closed" (08003).
  The channel reports itself closed once released, as on the other two.

### Fixed: Oracle's `releaseCursors()` rolled back the open transaction

`releaseCursors()` - what a session calls before `detach()` - returns cursors
as a piggyback, which needs a call to ride on. The call was a rollback, picked
as the one call that opens no cursor of its own. It also ended the transaction
the session was in: a session detached with an uncommitted row lost it without
a word. Found by handing over a session inside a transaction; every hand-over
tested before had been made between transactions. The piggyback rides on a
ping now (TTC function 147), which changes nothing on the server.
`LocalReleaseCursorsTest` holds it: the same transaction id afterwards, the row
still there, and still invisible to a second connection. Against the old code
it fails.

### A fetch size on every statement

Spring's `JdbcTemplate.setFetchSize`, Hibernate's `hibernate.jdbc.fetch_size`
and MyBatis' `defaultFetchSize` put a fetch size on *every* statement, writes
included. Two drivers did not survive that:

- **SQL Server** opened a server-side cursor for any prepared statement with a
  fetch size, and SQL Server refuses a cursor over an insert, update or delete
  (error 16938) - every write failed. A cursor is now opened only for a
  statement that returns rows (`select`, `with`).
- **MySQL** executed the write with a cursor - the row *was* written - and then
  failed fetching from a cursor that did not exist: an error reported after the
  change had happened. The prepare says how many columns a statement has; one
  with none is executed without a cursor.

And the gap named in the roadmap since 10.09. is closed: **on SQL Server a fetch
size now works with bind values.** It used to read the whole result - an
attempt with `sp_cursorprepexec` had failed with "procedure expects parameter
'params'", and the procedure number used then was 13, which is `sp_prepexec`.
`sp_cursoropen` takes the declaration and the values itself once
`PARAMETERIZED` (0x1000) is in scrollopt, and leaves no prepared handle to give
back. `FetchSizeEverywhereTest` holds all four to it: inserts with and without
bind values, update, delete and a bound query in blocks of three, under
auto-commit and in a transaction.

### No password at all: the client certificate is the login

`provider=none` says, in the configuration, that there is no password - for
PostgreSQL's `cert` method in `pg_hba.conf` and for a MySQL account created
with an empty password and `REQUIRE SUBJECT ... AND ISSUER ...`. Together with
`clientCert`/`clientKey-*`, or `clientCertThumbprint` on Windows, that is a
login in which no secret exists anywhere but the key, and the key does not
have to be in the process either. It is the SPIFFE case: an X.509-SVID the
agent rotates, and nothing else.

It is a word rather than a missing setting, because a missing setting is what
a mistake looks like: a URL that merely forgot the password still fails with
"no secret provider configured". PostgreSQL refuses locally, before anything
is sent, when the server asks for a password anyway - a server that asks has
not been set up for `cert` - and reports `cert` as the authentication method
when it did not ask. MySQL sends the empty answer, because an empty password
is how a certificate-only account is written there.

**A refused certificate now says so.** A server that does not accept the
client certificate sends an alert and closes, but it closes with the client's
Finished unread, the TCP stack answers with a reset, and the reset discards
the alert on the client side. What was left was "connection reset by peer",
which sends everyone looking at the network. Whether the reset meets the end
of the handshake, the first write or the first read is a matter of timing -
the test saw all of them - so all three now add that it came right after the
client certificate was sent and what to check.

Tested against PostgreSQL 16 and MySQL 8.4 in containers of their own, with a
test CA: the right certificate logs in, and the server is asked which one it
saw (`pg_stat_ssl.client_dn`, `current_user()`, `Ssl_version`); a valid
certificate for another name, the right name from a CA the server does not
trust, and no certificate at all are each refused; and `provider=none` where
PostgreSQL wants a password fails here with nothing sent. Repeated three times
for the timing above.

### Picking the server by what was measured about it

Every connection attempt through a host list is now measured, per server and
shared by the whole process: connect time and failure rate as moving
averages, consecutive failures with a back-off (1 s, doubling, at most 30 s),
and the role the server last reported. With `hostSelection=quality` the next
connection goes to the best of them: servers in back-off last - never
skipped, they are still the last resort - the rest by connect time weighted
by failure rate, a server whose last role is not the one asked for behind the
others, and ties in the order written.

A policy that always takes the best-known server never learns that another
one got better, so a figure older than a minute counts as none: that server
is asked once, first, and its new figure **replaces** the old one rather than
being averaged into it. The cost is one connect a minute to a slow or dead
server; the gain is that a node that was slow during a restart gets its
traffic back.

The default stays `ordered`, exactly what a list did before. Measured against
all four databases through `DriverManager`, which parses the URL afresh on
every call, with a dead server first in the list: `ordered` asked the dead
server on both connections, `quality` on the first only.

The figures are readable through `HostQuality.snapshot()`. **Not done:** query
latency (only the open is timed - a statement's time says as much about the
statement as about the server), and weighting by load rather than choosing
the best; `quality` sends every new connection to the best server, which for a
pool is what is wanted and for a fleet of short-lived clients may not be.

### A client key that never leaves Windows - or the TPM

`clientCertThumbprint` (and `clientCertStore=CurrentUser|LocalMachine`) names
a certificate in the Windows certificate store. Its key is used through
**NCrypt, by handle**: the identity asks for a signature and gets one, and
there is no call in it - nor one Windows would answer - that returns the key.
With a non-exportable key in the software provider it cannot be read out even
by the account that owns it; enrolled with the Microsoft Platform Crypto
Provider it is generated inside the TPM and never leaves it.

It needed nothing from the handshake: `ClientIdentity` signs rather than
holding a key, and always has.

Tested by enrolling a non-exportable ECDSA P-256 certificate with PowerShell,
running a real mutual TLS handshake against a JSSE server that trusts exactly
that certificate, asking Windows to export the key (refused), and removing
certificate and key again. The TPM case runs where a TPM is usable and is
skipped where it is not - including on the machine this was written on.

**Not covered:** PKCS#11 tokens and TPM2 on Linux, intermediate
certificates from the store, and a renewed certificate - all three came later,
see above. And **GraalVM native image on Windows**: the
signatures are registered (see "All four in a native image" above), but no
Windows image has been built.

### A rotated client certificate, without a restart

A client identity configured with `clientCert` and `clientKey-*` now follows
its certificate file. When the file changes, the next handshake that is asked
for a client certificate loads the new certificate and key and presents them -
no restart, no new data source, nothing for the application to do.
cert-manager renewals, hourly SPIFFE SVIDs and a replaced Kubernetes secret
all take effect on the next connection.

- **The certificate is the signal.** It is public, so it is compared on every
  handshake that needs it; the key is read through its provider only when the
  certificate has changed.
- **A half-finished rotation breaks nothing.** The certificate often lands a
  moment before its key. That pair cannot sign for each other, the load is
  refused, and the identity that worked goes on working; the refusal is logged
  and recorded as a `space.seclume.CertificateReload` event, and the load is
  tried again a few seconds later.
- **One version per handshake.** The certificate sent and the key signing
  must belong together, so a handshake keeps the version it started with even
  if a rotation lands halfway through (`ClientIdentity.forHandshake()`).
- **The old key is released.** A replaced version is closed after a grace
  period for handshakes still under way, and its key leaves native memory then
  rather than at the next rotation.

Shown with two certificate authorities and a server that trusts only the
second: the handshake with the old certificate is refused, the files are
replaced, and the next handshake on the same identity is accepted.

**Not covered:** the server trust anchors are read from the JVM's trust store
on every handshake, so whether a changed trust store is picked up is the JDK's
behaviour and has not been tested here.

### A commit whose outcome is unknown says so

A commit has three outcomes, and most drivers report two. It succeeded; the
server refused it; or **the answer never came back** - the connection was lost
while the COMMIT was in flight, and the server may have applied it a
microsecond before the network failed.

That third case used to arrive as an ordinary connection failure, which
invites the worst response to it: run the transaction again. It is now
`TransactionResolutionUnknownException`, with SQLState **`08007`** - the state
SQL reserves for exactly this, *transaction resolution unknown* - so code and
frameworks can branch on it by type or by state. `Retry` never repeats one.

All four drivers raise it from `commit()` and from `setAutoCommit(true)` with
a transaction open, which JDBC defines as a commit. A commit the server
**answered** keeps the server's own state: a deferred constraint that fails at
commit is still `23505`, because that outcome is known.

Proven rather than inferred, on all four: a relay in front of the server lets
the COMMIT through and drops the answer, the client gets `08007` - and a
second connection then finds the row. The transaction reported as unknown had
been committed, which is the whole reason it must not be reported as a plain
failure. With the classification switched off the same test fails on all four.

**And a write in auto-commit mode is the same case.** There every statement
commits itself, so a write whose answer is lost is a commit whose outcome is
unknown with the COMMIT left implicit - `08007` as well, from single statements
and from batches alike. Two things are deliberately left alone:

- **A read.** A lost answer to a `select` changed nothing. Whether a statement
  reads is decided by its first keyword, and every doubt goes towards "it may
  write": `select ... into` writes (a table, or a file on MySQL), a `with`
  whose body inserts, updates, deletes or merges writes, and `call`, `exec`, a
  block or anything unrecognised may write. So does **any call to a function
  that is not a known pure built-in** - `select create_order(42)`, which is how
  PostgreSQL code calls a function that does something, and
  `select archive(id) from orders` alike. The built-ins that compute and write
  nothing (aggregates, string, number, date and window functions) stay reads;
  `nextval`, advisory locks and every function somebody wrote do not. The rule
  can only err towards "may write", which costs a needless check.
- **A write inside a transaction.** The transaction dies with the connection
  and the server rolls it back, so that outcome is known.

`ChaosBenchmark` now reports what the client was told as well as what the
server has. On all four, the one write the cut left in doubt was reported as
unknown, and *in doubt and not told so* - the number that has to be zero - is
zero.

### Fixed: MySQL lost a transaction on `setAutoCommit(true)` and `close()`

JDBC says switching auto-commit on during a transaction commits it. The MySQL
driver announced the switch and sent it with the next statement, to save a
round trip - which is right as long as there is a next statement. When there
was not, the server saw the connection go away with a transaction open and
**rolled it back**: `setAutoCommit(false)`, an insert, `setAutoCommit(true)`,
`close()` left zero rows, and nothing anywhere said so.

It commits now, on the spot, whenever the server's own status flags say a
transaction is open, and that commit is classified like any other - a lost
answer is `08007`. With nothing open the switch is still deferred, because
then it has nothing to lose. PostgreSQL, SQL Server and Oracle already sent it;
all four are now checked by the same test.

Found while working out what the deferred switch meant for the outcome of a
commit. The question was about a classification; the answer was a data loss.

### What a credential rotation costs, measured

`RotationBenchmark` in `seclume-bench`: a pool under continuous load across a
lease ending and the next one beginning, with two numbers out the other end -
how long the pool took to turn over, and **how many requests failed while it
did**. The second is what the README claims, and a claim about a rotation
that has never been measured under traffic is a sentence.

| | requests in flight | failed | turnover | first retirement, ahead of the lease |
|---|---|---|---|---|
| PostgreSQL | 4488 | **0** | 475 ms | 2437 ms |
| MySQL | 3822 | **0** | 411 ms | 2437 ms |
| SQL Server | 3570 | **0** | 410 ms | 2459 ms |
| Oracle | 3944 | **0** | 458 ms | 2438 ms |

Six connections, margin two seconds, spread narrowed to 500 ms for the
measurement (the production default is a minute, which is deliberate and
would make the run describe the width of a random window instead of the cost
of a rotation). What is rotated is the **expiry the pool is told about** -
the signal a Vault lease or an IAM token gives it - and not the password in
the database, which no line of the mechanism depends on.

### Fixed: a lapsed credential on a busy pool

Found by that benchmark on its first honest run: six threads on six
connections across an expiry, **four retirements out of six and then nothing
for thirty seconds**.

Every retirement happened in the idle sweep, and the sweep can only retire a
connection it finds sitting in the pool. A pool under load has none sitting -
a returned connection is claimed again long before housekeeping's next round.
So the case where an expired credential matters most, a busy application, was
the one where nothing retired it, and the connection went out again until the
server refused it.

Housekeeping now marks a borrowed connection whose credential has lapsed, and
the mark is honoured where the connection comes back - the same mark a secret
rotation already used, so nothing was added to the return path. Prewarming
counts those connections too, so their replacements are opened before they
go, as it already did for idle ones.

### What a failover costs, not how often one happened

`space.seclume.Failover` is now a **timed** event, and carries the attempt
number. It used to be a bare count, and a count cannot answer the question an
operator has after a switchover: where did the twenty seconds go? A server
that refuses a connection costs a millisecond; a server whose packets are
dropped silently costs the whole connect timeout, spent inside
`getConnection` with nothing to show for it. In a count those two are the
same number.

The clock starts before the attempt rather than when it fails, so what is
recorded is how long that server took to not answer. An attempt that works is
not a failover and commits nothing.

`seclume.failover` in Micrometer changed with it, from a counter to a timer -
a timer carries the count too, so nothing is lost and the distribution is
gained.

### The login, timed on its own

A new Flight Recorder event, `space.seclume.Authentication`, around the login
and nothing else - not the connect in front of it and not the TLS handshake
between them. All four drivers raise it; the seam is different in each
(PostgreSQL's startup message, MySQL's handshake response once the plugin is
known, TDS's LOGIN7, Oracle's second O5LOGON).

**Why it is worth a separate event.** The three phases of an open are slow for
three different reasons - the network, a certificate chain and whatever the
JVM has to look up to trust it, and the directory behind the database - and
`ConnectionOpen` gives an operator one number covering all three. Against the
four local servers here the split is not the same twice:

| | login | whole open |
|---|---|---|
| PostgreSQL (`tls=off`) | 134 ms | 145 ms |
| MySQL (`tls=off`) | 2.8 ms | 5.0 ms |
| SQL Server (TLS) | 4.8 ms | 68 ms |
| Oracle | 160 ms | 177 ms |

Three of them spend most of an open logging in. SQL Server spends most of it
on the handshake. That is the difference between tuning the database's
authentication and tuning the certificate path, and it was not visible before.

The event carries the kind, the server, whether it succeeded, and the method
by the server's own name - `scram-sha-256`, `caching_sha2_password`,
`login7`, `o5logon`. Nothing derived from what was sent back: not the
secret, not its length, not a hash. A test asserts the field list, so a
fifth field added later fails until somebody has thought about it.

### A preflight check a pipeline can read

`seclume-verify` takes `--json` in front of the URL and prints the same report
as one JSON object on stdout and nothing else - for a build step, or for a
readiness probe that wants a field rather than a paragraph.

```
java -jar seclume-verify.jar --json "jdbc:seclume:postgresql://db:5432/app?user=app&provider=file&path=/run/secrets/db"
```

```json
{
  "tool": "seclume-verify",
  "ok": false,
  "status": 1,
  "sections": {
    "seclume_verify": { "url": "...", "driver": "...", "secret": "file, path=/run/secrets/db  (not read here)" },
    "connect": { "failed": "after 4 ms", "state": "08001", "said": "..." }
  },
  "problems": ["..."]
}
```

The exit code does not change and remains the contract: **0** the connection
stands, **1** it does not, **2** the tool was called wrongly. `ok` is that
code said a second time, and it is deliberately **not** "are there problems":
a connection that stands with notes against it exits 0 and reports `ok: true`
with its notes beside it. A tool that turned a note red would teach people to
stop writing notes.

Keys are slugs of the labels in the text report - `round trips counted`
becomes `round_trips_counted` - and values stay the sentence a person would
have read. Typed fields per probe were the alternative and were declined: the
document would change shape every time a probe is added, and every consumer
with it.

And the same rule as everywhere else: **no secret reaches the document.** It
is built from the lines of the text report, which take a password out of the
URL - and that is a test rather than an inference.

### Fixed by reading that tool's own output

A URL carrying `password=` is refused by the driver before any server is
asked, and arrives as a connection failure with SQLState `08001`. Read by
state alone that produced the advice *"the server was not reached at all -
check host, port and firewall"*. All three were fine and nothing had been
dialled. `seclume-verify` now recognises a refused setting and says so: the
option in the URL is what to fix.

### Fixed, and it is what made the above possible

**Oracle reported every statement failure as SQLState 42000**, which means
*syntax error or access rule violation*. A deadlock said 42000. A unique
constraint said 42000. A statement the caller cancelled said 42000. Anything
reading the state - a retry, a duplicate-key branch, a framework's exception
translator - got the wrong answer and got it confidently.

Oracle sends no SQLState of its own, so the error numbers are now mapped the
way SQL Server's already were: the ones a caller branches on (ORA-00001,
ORA-00060, ORA-08177, ORA-01013, ORA-00942, ORA-12899 and the rest) become
their standard states, and anything unclassified is `HY000` - because an
unclassified error is not a syntax error, and saying so was the original
mistake.

### Added

- `Retry` - see above.
- `Secured` - `authenticationMethod()` and `tlsDescription()` for a live
  `Connection`, so an application can state how it authenticated rather than
  assume.
- `FRAMEWORKS.md` and `COMPATIBILITY.md`, generated from the surefire reports
  of an actual run. A server that was not reachable says so instead of
  counting as a pass.
- `BENCHMARKS.md`, recorded by `seclume-bench` from JMH's JSON together with
  the machine and JDK it ran on.
- Nightly workflows for the full fuzz corpus and for the benchmarks.
- `seclume-verify --json` - see above.
- `space.seclume.Authentication` - see above.
- `TransactionResolutionUnknownException` (`08007`) - see above.
- `ClientIdentity.forHandshake()`, and the `space.seclume.CertificateReload` event - see above.
- `azure-managed-identity` and `gcp-metadata` providers; `SecretFetch.sendLinkLocal` - see above.
- `WindowsStoreClientIdentity`, configured by `clientCertThumbprint` - see above.
- `provider=none` (`NoSecretProvider`) for a login by client certificate alone - see above.
- `hostSelection=ordered|quality`, `HostQuality` - see above.
- JDBC escape processing (`JdbcEscapes`); `prepareCall` with plain SQL
  (`QueryAsCallable`); savepoints on PostgreSQL; `DataSource.setUrl(url,
  properties)` on all four - see above.

### Changed

- `space.seclume.Failover` is timed and carries the attempt number, and the
  `seclume.failover` meter is a timer rather than a counter - see above.
- A PostgreSQL connection that fails during startup names the cause in its
  message rather than only in `getCause()`.
- `FRAMEWORKS.md` has rows for Hibernate's edges, Spring JDBC and its
  transactions, Spring Data JDBC, Liquibase, jOOQ and MyBatis, each from a test
  class per server; a class that was partly skipped says "n skipped" instead of
  counting as verified.

## [0.9.0] - 2026-09-22

The first published artifact, and the version number is the point: **0.9.0 is
not 1.0.0, deliberately.** Everything below works and is tested against real
servers, but three things a 1.0 should be able to claim are not true yet, and
they are listed under [Not yet](#not-yet-and-why-this-is-090) rather than
glossed over.

### What this is

Four JDBC drivers and a connection pool for PostgreSQL, MySQL, SQL Server and
Oracle, written from the wire protocol up, with one defining property:

> **A secret never becomes a `String` or a `char[]` on the Java heap.**

Credentials are read from a provider straight into off-heap memory, used where
the protocol needs them, and wiped. A heap dump of an application using these
drivers does not contain the database password, because the password was never
an object that a dump could find. `seclume-heapcheck` exists to prove that on a
running process rather than to assert it in a comment.

No runtime dependency beyond the JDK. Java 25.

### Modules

| | |
|---|---|
| `seclume-core` | secret providers, off-heap buffers, the TLS 1.3 client, the JDBC scaffolding |
| `seclume-postgresql`, `seclume-mysql`, `seclume-sqlserver`, `seclume-oracle` | the four drivers |
| `seclume-pool` | a connection pool that understands credential lifetimes |
| `seclume-spring-boot-starter` | auto-configuration, JFR-to-Micrometer metrics, tracing |
| `seclume-verify` | a preflight command: does this configuration actually connect, and how |
| `seclume-heapcheck` | reads a live heap and reports whether a secret is in it |
| `seclume-bom`, `seclume-tck`, `seclume-bench`, `seclume-diff`, `seclume-spring-test` | dependency management, the shared test kit, benchmarks, the differential harness against the vendor drivers |

### Secrets

- Providers for a file, an environment variable, a Unix domain socket, an
  encrypted file, HashiCorp Vault, AWS Secrets Manager, Azure Key Vault and
  Google Secret Manager - **none of them through a vendor SDK**, so none of
  them drags a dependency or a `String` in with it.
- Vault leases and AWS temporary credentials are understood: a connection is
  retired before its credential expires rather than after it fails.
- `secret-uri` in a JDBC URL, and a guard that refuses a plaintext password in
  one.
- The wipe is proven on the failure paths, not only the happy one - a login
  that is rejected, a connection that dies mid-handshake, a server that is not
  there at all.

### TLS

- Two stacks, chosen per connection with `tlsStack`: the JDK's `SSLEngine`, or
  **seclume's own TLS 1.3 client**, where every traffic secret lives in native
  memory.
- mTLS with a client key that never becomes a Java object.
- Channel binding (SCRAM-SHA-256-PLUS) on both stacks.
- TDS 8.0 for SQL Server, which is the only route by which that driver reaches
  the own stack - and therefore the only route to a client certificate there.
- Oracle over TCPS.
- The own stack is checked against the RFC 8448 vectors, against JSSE, and
  against all four real servers.

### The drivers

- Every driver has `CallableStatement`, named parameters, XA, `DatabaseMetaData`,
  procedures that return rows, and a pipeline block that puts a unit of work in
  one round trip.
- Result rows are read **in place** out of the receive buffer - a thousand rows
  cost a handful of system calls and no copies.
- Statement caching per connection, with an eviction that gives the server its
  cursors back rather than leaking them.
- `targetServerType=primary|secondary` over a host list, with a per-engine probe
  for what a server says it is.
- A `QueryFingerprint` that names a statement's shape and carries none of its
  values.

### Observability

- JFR events for statements, the cache, failover and TLS, with no runtime
  dependency.
- The Spring Boot starter bridges those to Micrometer and to tracing spans.
- `StatementListener`, the one hook in the statement path, for a span that needs
  the caller's thread context.

### Testing

1695 tests. CI runs against PostgreSQL 15 and 18, MySQL 8.4, MariaDB 11.4,
SQL Server 2022 and 2025, Oracle Free 23ai, CockroachDB and YugabyteDB.

The vendor drivers are used as the oracle in a differential harness: the same
statement, the same server, both drivers, and any disagreement is a defect
here. It found eight.

### Also in this release

- **A session can be handed from one holder to another.** `detach()` gives up
  an authenticated stream and `resume()` picks one up, so a login can happen
  once, where the credential is, and whoever receives the stream never needs
  one. On seclume's own TLS stack the encryption goes along with it; on the
  JDK's it cannot, and the refusal says why. What anybody builds on that is
  their business - this library provides the join.
- **`OracleSession.releaseCursors()`.** `detach()` refuses while cursors are
  open and told callers to close them, and nothing here offered a way. Now it
  does, at the cost of one round trip.
- **Fixed:** `close()` on all four channels ignored a channel that had been
  given up, and so closed the socket it had just handed over.

### Not yet, and why this is 0.9.0

| | |
|---|---|
| **The wire parsers are not fuzzed.** | Four protocols are parsed here by hand, and every one of those parsers reads a length and then trusts it. The property tests are good at valid values and at edges; they are not an adversary. A 1.0 for a library whose argument is byte-level correctness should be able to say it has been attacked. |
| **The compatibility matrix is prose, not generated.** | The list of servers above is written by hand next to the run instead of produced by it, so it can drift from it. |
| **The benchmark numbers are not reproducible by a reader.** | The figures in the README are real and were measured, but without the hardware, the server configuration, the warm-up, the repetitions and the raw data beside them they ask to be taken on trust. |

The API may still change before 1.0.0. It changed on the day of this release.

### A note on this registry

GitHub Packages requires a token even to **read** a public package. That is a
property of the registry, not of this project. A dependency that should simply
resolve belongs on Maven Central, and that is where 1.0.0 will go.

[0.15.0]: https://github.com/Seclume/seclume/releases/tag/v0.15.0
[0.14.0]: https://github.com/Seclume/seclume/releases/tag/v0.14.0
[0.13.1]: https://github.com/Seclume/seclume/releases/tag/v0.13.1
[0.13.0]: https://github.com/Seclume/seclume/releases/tag/v0.13.0
[0.12.0]: https://github.com/Seclume/seclume/releases/tag/v0.12.0
[0.11.1]: https://github.com/Seclume/seclume/releases/tag/v0.11.1
[0.11.0]: https://github.com/Seclume/seclume/releases/tag/v0.11.0
[0.10.0]: https://github.com/Seclume/seclume/releases/tag/v0.10.0
[0.9.0]: https://github.com/Seclume/seclume/releases/tag/v0.9.0
