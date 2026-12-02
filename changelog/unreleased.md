# Unreleased

Everything merged since the last release, in full - each pull request adds its entry here. At a release this file becomes `<version>.md` and [CHANGELOG.md](../CHANGELOG.md) gets the summary.

## Upgrading: what changes behaviour

- **TLS records need OpenSSL 3 or CNG.** Where the native AES-GCM could not be used, seclume's
  own TLS fell back to AES-GCM in Java with a warning. (Without either library the key exchange
  was refused already.) It is refused now, with what to install.
  `-Dseclume.crypto.aesGcm=auto` is the old behaviour, `=java` always takes the Java code; both
  are named among the weakened settings, and any other value is refused.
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

- **The machine's identity is chosen from a URL or Properties only where the JVM names it.**
  `provider=azure-managed-identity`, `provider=gcp-metadata`, `credentials=instance`,
  `container` or `web-identity` (for `rds-iam`, the AWS KMSs, Secrets Manager, MongoDB), and a
  Vault login with `auth-method=gcp` or `azure` asked the machine's metadata service for a
  token, and whoever wrote the URL chose the host it went to as the password - and the
  resource or audience it was for, an Azure Resource Manager token, say. They are now treated
  as the providers that read this machine already are: start the JVM with
  `-Dseclume.secret.providers=aws-instance` (or `aws-container`, `aws-web-identity`,
  `azure-managed-identity`, `gcp-metadata`, comma-separated). Built in code they need nothing;
  `SeclumeAws.configure(builder, "credentials=...")` is code and unchanged.
- **An `rds-iam` token is made for the host the connection goes to.** `host` and `port` in the
  URL overrode the connection's own, so a URL to one host could have the machine sign a token
  for the real RDS endpoint and send it there. A different `host` or `port` is refused now;
  through a local tunnel or a proxy, start the JVM with
  `-Dseclume.secret.rds-iam.other-host.allowed=true`.

## Added

- **A misspelt connection option is warned of**, once, by the name that was probably meant
  (`tlsPinn` for `tlsPin`). It had no effect and nobody said so. What was written is not logged.
- **`Driver.getPropertyInfo` lists every option** of the driver, with the values where they are
  few - what DBeaver and IDEs show.
- **`ProcessExposure`: what the JVM's own start-up lets others read or run** - a debug agent,
  remote JMX without a login, agents loaded at run time, no deserialisation filter, routine heap
  dumps, core dumps. In `/actuator/seclume` under `processExposure`; what another machine can
  reach is a warning at start-up.
- **Fresh entropy before every key OpenSSL makes** (`OpenSslRandom.freshen`), so that processes
  started from one snapshot do not draw the same key shares, whether or not `seclume-crac` is
  there to reseed after a restore. CNG is not changed.
- **`seclume.pool.connections.resetting`** (OpenTelemetry: `seclume.pool.connection.resetting`):
  idle connections whose session reset is not answered yet, `SeclumePool.resetsPending()`.
- **CI:** the PostgreSQL 18, MySQL 8.4 and Oracle suites on Linux ARM64, mutation testing of the
  drivers' decoders and logins, and the Windows and macOS driver jobs in the merged coverage.
- **[GUIDES.md](../GUIDES.md), [CONFIGURATION.md](../CONFIGURATION.md) and
  [TROUBLESHOOTING.md](../TROUBLESHOOTING.md).** A test holds the configuration reference to the
  options the drivers read. The quick start names the JVM options it needs.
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
- **[MIGRATING.md](../MIGRATING.md) lists every way a result differs from the vendor driver's**,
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

## Fixed

- **A secret file on a 9p, FUSE or direct-I/O file system is read again with secret pages.**
  Since secret pages (`memfd_secret`) became the default on Linux, a file system that pins the
  pages a read goes into - 9p, as Docker Desktop's bind mounts and Compose secrets on Windows
  are, FUSE, NFS with direct I/O - could not pin them and failed with "Bad address": the
  secret was not read. File, env-file, process and DPAPI secrets now go through a page of
  ordinary native memory in between, wiped after each call, and Shamir shares are written the
  same way.
- **SQL Server: `getDouble`, `getFloat`, `getLong` (and `getInt`, `getShort`, `getByte`) and
  `getBoolean` on a `DECIMAL` or `NUMERIC` column read the value as if its scale were 0.** `decimal(10,1)` 1.5 came back as
  15.0, `numeric(9,3)` -12.345 as -12345.0, and `getLong` on 7.0 as 70; `getBigDecimal`,
  `getString` and `getObject` were right. The same in R2DBC rows and in `sql_variant`. Every
  release up to 0.15.0 had it. The scale is now a required argument of every conversion, so
  none can leave it out; the values match mssql-jdbc's.
- **AWS regions are checked before they become a host name.** Secrets Manager and STS put the
  region into the host unchecked, and KMS took anything of letters, digits and hyphens: with
  `region=s3`, `kms.s3.amazonaws.com` is an S3 bucket's virtual host, its certificate matches,
  and the signed request with its session token went to whoever owns the bucket. A region must
  have the form `eu-central-1` now.
- **Pool: an exception or error at the wrong moment no longer keeps a permit.** A
  `RuntimeException` from a driver's `isValid`, an `Error` while settling a reset, or an
  `Error` from the rollback at return left the connection with no owner and its permit taken,
  until a pool of one never lent again. Such a connection is retired, and the error passed on.
- **Pool: a connection renewed while the pool closes is closed too**, rather than left open
  with a fresh login; and a renewed connection names the pool's handle as its connection, as
  the first one did.
- **The driver channels wipe their buffers when the TLS goodbye fails.** In all four drivers
  an exception from closing TLS left the socket open and the buffers - the login's password
  among them - unwiped until the collector came.
- **A grown buffer gives its old memory back.** Every segment a wire buffer had grown through
  stayed allocated until the connection closed: one that had reached 64 MB held 127 MB. Each
  is wiped and freed when the buffer moves on.
- **MySQL: a packet's announced length no longer sizes the buffer before its bytes arrive.**
  A server announcing 16 MB and sending three bytes had the buffer grow to 16 MB at once.
- **Fewer allocations per value.** MySQL `getDouble` on a binary `DECIMAL`, SQL Server
  `getDouble` on `DECIMAL`, and Oracle `getDouble` on `NUMBER` compute the double from the
  wire's digits where that is exact (bit for bit what `Double.parseDouble` gives), instead of
  through text. Text values reuse one array per result set in MySQL, SQL Server and Oracle,
  and pure ASCII takes the JDK's direct path. 1000 rows: SQL Server 228 KB -> 52 KB, Oracle
  314 KB -> 73 KB, MySQL 200 KB -> 49 KB.
- **`targetServerType`, `hostSelection`, `patroni`, `patroniHosts`, `aurora` and
  `auroraInstanceHost` are read in any case and with hyphens**, as every other option is. Spelt
  otherwise they were ignored.
- **`ConstantTime.equals` uses OpenSSL's `CRYPTO_memcmp` for native memory** where OpenSSL is
  loaded; the Java loop, eight bytes at a time, is what is left elsewhere. The nightly timing
  measurement had flagged the byte loop on two of five nights.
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
- **The pool does not close a session whose reset answer is about to be read.** A borrower that
  had chosen a connection, and a `close()` that came before it began to read, met on the same
  session: it was closed, and then read from. The borrower now says that it reads before it asks
  whether the pool is closed.
- **Code scanning:** a memlock limit that is no number, and a `munmap` or `close` of secret pages
  that fails, are handled where they were assumed away or ignored; the rest of the open findings
  were in tests.
- **R2DBC: the connection factory says which database it is for** (`PostgreSQL`, `MySQL`,
  `Microsoft SQL Server`, `Oracle Database`) where that is known without a connection, as the
  vendors' do. It said `seclume`, and `DatabaseClient.create` and Spring Data refused it with "Cannot determine
  a BindMarkersFactory". Through the starter it is known when the application's `DataSource` is
  the pool or the read-write split. `SeclumePool.sourceType()` is new.
- **Forms for issues**, which ask for what is needed and for no secrets, and point vulnerabilities
  to the private form.
- **Mutation floors for the drivers' decoders and logins**, and vectors for PostgreSQL's MD5 login.
- **seclume's TLS: `close` and a refusal decide under the write lock whether a record may still be
  sent.** They decided before taking it. Against `snapshot` or `freeze` on another thread at that
  moment, the `close_notify` or the alert went out with a record number that was no longer this
  connection's to use: an AES-GCM nonce used twice. `freeze` and `snapshot` check their own
  preconditions under the lock as well. Ordinary connections, which nobody snapshots or freezes,
  were not affected. Found in review.
- **seclume's TLS: a connection closed while it is being frozen is not handed on with its socket
  closed.** A `close` or a refusal that found `freeze` holding the write lock does not wait for
  it, and decided from a `frozen` it read before the freeze had set it: it closed the socket,
  and the freeze then returned as if the connection had been handed on. Whose the socket is is
  now decided in one step: such a freeze is refused, and the state it had written is wiped from
  the caller's memory. Found in review.
- **The nightly constant-time measurement** gives every buffer a cache line of its own and lets
  the input's stores finish before the clock starts. The arena put one class's input in the
  same cache line as the buffer it is copied into, and an operation that does not read the
  input told the classes apart (t = 57 on an EPYC 7763).
