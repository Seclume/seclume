# Moving from HikariCP, pgjdbc, Connector/J, mssql-jdbc or ojdbc

Start with the tool: it translates the configuration you have and names what was unsafe in it.

```
java -jar seclume-verify.jar --migrate application.properties
```

It exits with 0 when the translation is clean, 1 when it named an unsafe setting, and 2 when it
wrote nothing: an input it cannot read, or a translation that did not read back as meant. Every
URL it writes is parsed again the way the driver parses it, and its options and database must
come back exactly as translated. A pool value that is not a number or a duration, and a host,
user name or TNS alias holding a line break or a URL delimiter, are reported instead of copied.

## Standalone HikariCP with pgjdbc

Run `java -jar seclume-verify.jar --migrate hikari.properties` locally. For example,
start with this file (one Hikari pool per file).

```properties
jdbcUrl=jdbc:postgresql://db/shop
username=orders
maximumPoolSize=9
connectionTimeout=1500
dataSource.sslmode=verify-full
dataSource.ApplicationName=cart
```

The output includes `pool.maximum-pool-size=9` and `pool.connection-timeout=1500ms`
under `seclume.datasources.main`. Its URL includes `tls=verify-full` and
`applicationName=cart`. Supply the password through the suggested secret provider.
Use a sanitized file where possible. The Java properties reader loads values into
heap strings before the translator drops passwords.

Spring's `spring.datasource.hikari.jdbc-url` and `hikari.data-source-properties.*`
are supported too. Resolve conflicting URLs or users before switching. For pgjdbc,
a URL option takes precedence over a driver property. Review omitted initialization
SQL and custom certificate or hostname checks manually. A configuration that uses
only `dataSourceClassName` needs a JDBC URL first.

## Errors that go away

Each row names the test that shows it, run against real servers.
Where seclume does not make the error impossible but warns
earlier or says more, the row says that instead. Everything else is in
[FEATURES.md](FEATURES.md).

| The error you know | What happens instead | Evidence |
|---|---|---|
| `column "doc" is of type jsonb but expression is of type character varying` (pgjdbc, unless `stringtype=unspecified`) | A string parameter's type is left to the server, so `setString` fills `jsonb`, `uuid` and enum columns | `PgjdbcErrorsTest.aStringGoesIntoJsonbAndUuidColumns` |
| `ERROR: cached plan must not change result type` after a deployment altered a table | Outside a transaction the plan is replaced and the statement runs again. Inside one, the error goes to the caller, because the transaction is already aborted | `PgjdbcErrorsTest.aPreparedStatementSurvivesTheTableChangingUnderIt` |
| `ORA-01795: maximum number of expressions in a list is 1000`, and SQL Server's `The incoming request has too many parameters. The server supports a maximum of 2100 parameters.` | `where id in (?)` with `setObject(1, list)` binds the whole list as one value, with one plan and no limit | `InListTest` (5000 elements, all four servers) |
| `Communications link failure` / `The last packet successfully received from the server was … ago` on a connection that sat idle in the pool | The pool keeps idle connections alive below the server's own `wait_timeout` / `idle_session_timeout` / `IDLE_TIME`, and TCP keepalive keeps firewalls and load balancers from dropping them | `IdleLimitTest`, with a control that the server does close the session |
| `ORA-01000: maximum open cursors exceeded` from statements a borrower forgot | Statements left open are closed when the connection is returned, and logged with the place they were created | `SessionResetTest.statementsLeftOpenAreClosedOnReturnAndCounted` |
| `password authentication failed for user "v-token-…"` an hour after start, with Vault dynamic credentials | The pool retires connections before their credential expires and opens the replacement first | `CredentialExpiryTest` |
| `PKIX path building failed`, answered with `trustServerCertificate=true` or `sslmode=require` | `tlsRootCert=/path/ca.pem` names the CA for one connection. `tlsPin=sha256/…` pins the server's key. `seclume-verify --print-pin` shows the pin | `TrustChoiceTest`, `PinnedTlsTest` (all four servers) |
| `java.lang.OutOfMemoryError: Java heap space` from a query without a `where` | Data sources made by the starter have a result limit (a quarter of the heap, 16–256 MB, unless the URL sets `maxResultBytes`), and that one statement fails with a message naming the limit | `ResultLimitDefaultTest` |

One error appears that pgjdbc does not give: **`sslmode=verify-ca` checks the host name too.**
seclume reads `verify-ca` as `verify-full`, so a server reached by an IP address, or by a name
its certificate does not carry, is refused where pgjdbc connected. Connect by the name in the
certificate, or pin the server's key with `tlsPin=sha256/…` (`TlsModeDefaultTest`). `TLS.md`
lists every spelling of the mode.

## Failures that were silent and are not any more

These produced no error at all, which is worse than any of the above.

| What happened | What happens instead | Evidence |
|---|---|---|
| The password in a heap dump: `/actuator/heapdump`, `-XX:+HeapDumpOnOutOfMemoryError`, a support upload | It is never a `String` or `char[]`. It lives in locked native memory, is left out of crash dumps, and is wiped | `PgHeapDumpTest`, `MyHeapDumpTest`, `TdsHeapDumpTest`, `OracleHeapDumpTest`, each with a control that must find it |
| `SET app.tenant_id = 42` reaching the next request on the same pooled connection, which is how row-level security usually breaks | Session state is reset on return, and with a `SeclumeSessionContext` bean the pool sets the tenant on every borrow itself | `SessionResetTest`, `SessionContextTest` |
| A commit whose answer was lost, reported as an ordinary failure and retried, so the row exists twice | `TransactionResolutionUnknownException`, SQLState `08007`, never retried | `CommitOutcomeTest` |
| An index scan on a `varchar` column because every Java driver sends text as `nvarchar` (SQL Server) | ASCII text compared with a `varchar` column goes as `varchar`, and the plan shows a seek | `VarcharParametersTest`, which reads the cached plan |
| `setReadOnly(true)` or `setTransactionIsolation(...)` behind PgBouncer in transaction mode reaching *another* client's session (read-only up to PgBouncer 1.25; the isolation level also with 1.26) | With `proxyMode=transaction`, read-only and isolation travel in each transaction's own `BEGIN` | `PgBouncerTest`, with a control that shows the leak |
| A killed MySQL statement that returns a partial answer as success | `setQueryTimeout` turns it into `SQLTimeoutException` | `LocalQueryTimeoutTest` (MySQL) |

## Warned about before it happens

| The error | What seclume does | Evidence |
|---|---|---|
| `FATAL: sorry, too many clients already` after scaling out | At its first connection the pool compares its size with the server's free connections and warns while there is still room. `seclume-verify` prints a `capacity` line | `CapacityTest`, `CapacityWarningTest` |
| `Connection is not available, request timed out after 30000ms` | Still a timeout, but the message names the three connections out the longest, and with leak detection on it says where they were borrowed | `PoolTest` |
| Running transactions cut off by SIGTERM | Closing the pool lets borrowed connections finish for up to `shutdown-timeout` (10 s) | `ShutdownDrainTest` |

## Results that differ from the vendor driver

You replace pgjdbc, MySQL Connector/J, mssql-jdbc or ojdbc with seclume. Does a `SELECT`
still return what it returned before?

For the values themselves, yes, with the exceptions listed below. Every exception is known,
has a reason, and is listed here. For metadata (column types, sizes, class names) there are
more differences. They matter to code that inspects result sets, not to code that reads
values with typed getters.

### How this is checked

The module `seclume-diff` runs seclume and the vendor driver against **the same server** and
treats the vendor driver as the oracle: every disagreement is a failure, unless it is allowed
by name, with a reason, in the test. This page lists every allowed difference. A test,
[`test_migrating_doc.py`](.github/scripts/test_migrating_doc.py), fails when a difference is
allowed in a test and missing from this page.

- **Writes and reads, crossed.** Each value is written through one driver and read through
  the other, and each through itself. This catches a codec that only agrees with itself.
- **Compared for every column of every row:** `getString`, the typed getter, `getObject`,
  `wasNull`, and the `ResultSetMetaData` (type, type name, precision, scale, nullability,
  class name). The catalogue (`DatabaseMetaData.getColumns`) is compared as well.
- **Hand-picked values and generated ones.** Each database has a hand-written corpus and a
  property test that draws values around the boundaries of each type, with a printed seed.
- **Where:** PostgreSQL 18, MySQL 8.4, SQL Server 2022 and Oracle Database Free 23ai, every
  night and on every pull request that changes a driver. Every night also PostgreSQL 14, 15,
  16 and 17, MySQL 8.0 and 9.7, MariaDB 11.4, SQL Server 2019 and 2025, and Oracle Database
  21c Express Edition: the same tests, against the same vendor drivers.

### What your code may notice

Most applications notice nothing. Read values with typed getters (`getTimestamp`,
`getObject(i, LocalDateTime.class)`, `getBigDecimal`) and you are on the safe side
everywhere. The differences that reach application code:

| Where | What changes | What to do |
|---|---|---|
| Oracle `timestamp` | `getObject(i)` returns `java.sql.Timestamp`, not `oracle.sql.TIMESTAMP` | `getTimestamp(i)` or `getObject(i, LocalDateTime.class)`; ojdbc does the same with `oracle.jdbc.J2EE13Compliant=true` |
| SQL Server `datetime` | `getString` prints three fractional digits (`12:34:56.100`), mssql-jdbc trims them (`12:34:56.1`) | compare instants, not strings |
| PostgreSQL `real`, `double precision` | `getString` always gives Java's rendering (`3.4028235E38`); pgjdbc gives that through a `PreparedStatement` and the server's (`3.4028235e+38`) through a `Statement` | `getFloat`, `getDouble` |
| Oracle `binary_double`, `binary_float` | `getColumnType` says `Types.DOUBLE` and `Types.REAL`, ojdbc `101` and `100` (`OracleTypes`) | match the `java.sql.Types` values |
| Oracle `DBMS_SQL.RETURN_RESULT`, `getMoreResults(CLOSE_ALL_RESULTS)` | closes the result being left as well as those kept open before; ojdbc leaves the one being left open | read a result before moving past it, or move with `KEEP_CURRENT_RESULT` |
| Oracle `supportsMultipleResultSets`, `supportsMultipleOpenResults` | `true`: a block's returned cursors are several results, and `KEEP_CURRENT_RESULT` keeps them open. ojdbc answers `false` to both and does both | nothing, unless code branches on the answer |

The remaining differences are in sizes and conventions of the metadata, listed per database
below. Hibernate and Flyway read the catalogue, not these, and validate a schema the same
way with either driver.

### Every allowed difference

The key names a column of the test table and what was compared on it
(`c_datetime.getObject`: the value of a `datetime` column, read with `getObject`). A key
without a column applies to every column.

#### PostgreSQL

| Key | Difference |
|---|---|
| `isNullable` | seclume: `columnNullableUnknown`. pgjdbc: `columnNullable`, found with a catalogue query per result set. PostgreSQL does not send nullability with a result, and seclume does not make that extra round trip. The catalogue (`getColumns`), which Hibernate and Flyway read, answers the same in both. |
| `c_text.precision` | An unbounded `text`: seclume 0 (not specified), pgjdbc `Integer.MAX_VALUE`. |
| `c_bytea.precision` | The same, for `bytea`. |
| `c_text.getColumns.COLUMN_SIZE` | The same, in the catalogue. |
| `c_bytea.getColumns.COLUMN_SIZE` | The same, for `bytea`. |
| `c_real.scale` | seclume 0, pgjdbc 8: JDBC returns 0 where a scale does not apply, as for binary floating point. Precision is the same in both. |
| `c_double.scale` | The same, for `double precision` (pgjdbc 17). |
| `c_real.getColumns.DECIMAL_DIGITS` | The same, in the catalogue. |
| `c_double.getColumns.DECIMAL_DIGITS` | The same, in the catalogue. |
| `c_real.getString` | seclume: Java's rendering (`3.4028235E38`) always. pgjdbc: Java's through a `PreparedStatement`, the server's (`3.4028235e+38`) through a `Statement`. |
| `c_double.getString` | The same, for `double precision`. |

#### MySQL

| Key | Difference |
|---|---|
| `c_datetime6.scale` | seclume 6, Connector/J 0. JDBC defines the scale of a timestamp as its fractional seconds. |
| `getColumns.DECIMAL_DIGITS` | seclume 0 for a type without fractional digits, Connector/J `null`. |
| `c_longtext.precision` | seclume 1073741823 (4294967295 bytes / 4 in utf8mb4), Connector/J 536870911. |

#### SQL Server

| Key | Difference |
|---|---|
| `getColumns.DECIMAL_DIGITS` | seclume 0 for a type without fractional digits, mssql-jdbc `null`. |
| `c_datetime.getString` | seclume prints the three fractional digits a `datetime` has, as SQL Server itself does (`12:34:56.100`). mssql-jdbc prints `Timestamp.toString`, which trims trailing zeros (`12:34:56.1`). The instant is the same. |

#### Oracle

| Key | Difference |
|---|---|
| `c_date.precision` | seclume 19, the printed width. ojdbc 7, the internal byte length of an Oracle `DATE`. |
| `c_ts.precision` | seclume 26, ojdbc 0, for `timestamp(6)`. |
| `c_ts.columnClassName` | seclume: `java.sql.Timestamp`, which `getObject` returns. ojdbc: `oracle.sql.TIMESTAMP`, its own class, which would not be on the class path without ojdbc. |
| `c_double.columnType` | seclume `Types.DOUBLE`, ojdbc 101 (`OracleTypes.BINARY_DOUBLE`). |
| `c_float.columnType` | seclume `Types.REAL`, ojdbc 100 (`OracleTypes.BINARY_FLOAT`). |
| `c_double.getColumns.DATA_TYPE` | The same, in the catalogue. |
| `c_float.getColumns.DATA_TYPE` | The same, in the catalogue. |
| `c_tstz.getObject` | `timestamp with time zone`: seclume returns `java.time.OffsetDateTime`, the JDBC 4.2 type for it; ojdbc `oracle.sql.TIMESTAMPTZ`. `getString` is the same; `getObject(i, OffsetDateTime.class)` works with both. |
| `c_tstz.columnType` | seclume `Types.TIMESTAMP_WITH_TIMEZONE` (2014), ojdbc -101 (`OracleTypes.TIMESTAMPTZ`). |
| `c_tstz.getColumns.DATA_TYPE` | In the catalogue: seclume `Types.TIMESTAMP`, ojdbc -101. |
| `c_tstz.columnClassName` | Follows `getObject`. |
| `c_tstz.precision` | The printed width, as for `timestamp`. |
| `c_tsltz.getObject` | `timestamp with local time zone`: seclume returns a `java.sql.Timestamp` in the session's time zone; ojdbc `oracle.sql.TIMESTAMPLTZ`. `getString` is the same. |
| `c_tsltz.columnType` | seclume `Types.TIMESTAMP`, ojdbc -102 (`OracleTypes.TIMESTAMPLTZ`). |
| `c_tsltz.getColumns.DATA_TYPE` | The same, in the catalogue. |
| `c_tsltz.columnClassName` | Follows `getObject`. |
| `c_tsltz.precision` | The printed width, as for `timestamp`. |
| `c_iym.columnType` | `interval year to month`: seclume `Types.OTHER` (JDBC has no interval type), ojdbc -103 (`OracleTypes.INTERVALYM`). |
| `c_iym.getColumns.DATA_TYPE` | The same, in the catalogue. |
| `c_iym.columnClassName` | seclume `String`, the text `getString` gives and `getObject` returns; ojdbc `oracle.sql.INTERVALYM`. |
| `c_ids.columnType` | `interval day to second`: seclume `Types.OTHER`, ojdbc -104 (`OracleTypes.INTERVALDS`). |
| `c_ids.getColumns.DATA_TYPE` | The same, in the catalogue. |
| `c_ids.columnClassName` | seclume `String`, ojdbc `oracle.sql.INTERVALDS`. |
| `c_number.getString` | `number` far from 1: seclume prints every digit (`BigDecimal.toPlainString()`), ojdbc its own notation, `1.E100` for 10^100. The values are equal. |
| `c_float126.columnClassName` | `float(n)`: seclume names `java.math.BigDecimal`, which both drivers return; ojdbc names `java.lang.Double`. |
| `c_bool.getString` | `boolean` (23ai): for a SQL NULL, seclume returns null, ojdbc `"false"`. |
| `c_json.getObject` | `json` (23ai): seclume returns the JSON text as a `String`; ojdbc refuses with ORA-18722 unless `oracle.jdbc.jsonDefaultGetObjectType` is set. |
| `c_json.wasNull` | Follows `getObject`, which ojdbc refuses. |
| `c_json.columnType` | seclume `Types.OTHER`, ojdbc 2016 (`OracleTypes.JSON`). |
| `c_json.getColumns.DATA_TYPE` | The same, in the catalogue. |
| `c_json.precision` | seclume 0, ojdbc -1. |
| `c_json.columnClassName` | seclume `String`, ojdbc `java.lang.Object`. |

#### Only on one server version

Differences that the other server versions do not show. Each is allowed for that server
alone, so the same difference elsewhere still fails.

| Server | Where | Difference |
|---|---|---|
| MariaDB 11.4 | `ErrorCatalogTest`, `bad cast` | MariaDB raises error 1366 (incorrect integer value) with SQLState `22007`, MySQL with `HY000`. Connector/J turns every server error of class 22 into a `DataTruncation` with `22001`. seclume passes the server's state on, as an `SQLDataException` with `22007`. The vendor code, 1366, is the same in both. |

### Where seclume still differs at default settings

Open differences, not allowed ones: places where the vendor driver, at its defaults, stores
or returns something else, and seclume should follow it.
[`VendorDefaultsTest`](seclume-diff/src/test/java/space/seclume/diff/VendorDefaultsTest.java)
runs each case against both drivers; a case listed here asserts that the difference is still
there, so the list cannot go stale.

None at present. The eight found for 0.15.0 now behave as the vendor driver does, each with
the vendor's own switch to go back:

| Case | Now, as the vendor driver | The vendor's switch back |
|---|---|---|
| MySQL update count of an unchanged row (also `INSERT ... ON DUPLICATE KEY UPDATE`) | The rows matched: 1 (`CLIENT_FOUND_ROWS`). | `useAffectedRows=true`: the rows changed, 0. |
| MySQL `Instant` and `OffsetDateTime` written | The wall clock of the JVM's time zone. | `connectionTimeZone=UTC`, or any zone id. `SERVER` is refused, not guessed. |
| PostgreSQL `DateStyle` changed away from ISO | The session is refused; it starts with `DateStyle=ISO`. | None, as with pgjdbc. |
| PostgreSQL `currentSchema` | Sets the search path, as a startup value: a pool's reset keeps it. | Leave it out. |
| PostgreSQL `autosave` | `never`, `always` and `conservative`, as pgjdbc's: a savepoint ahead of each statement in a transaction, sent with it. | A batch or a pipeline group is taken back as a whole. The savepoint is not released after each statement, as pgjdbc's default `cleanupSavepoints=false`. |
| PostgreSQL `options` | `-c name=value` settings sent in the startup message, as pgjdbc sends them: the session's defaults, kept by a pool's reset. | The driver's own `DateStyle` (ISO output), `client_encoding`, `TimeZone` and `extra_float_digits` win over the same names here, as with pgjdbc. |
| mssql-jdbc `applicationIntent=ReadOnly` | The read-only flag in the login; a routing answer is followed to the server it names. | A routing is followed once; a server that routes again is refused. |
| mssql-jdbc `multiSubnetFailover=true` | Every address of the host name dialled at once, the first to answer taken. | Up to 64 addresses. The connect timeout is the one set; it is not divided between addresses. |
| SQL Server `java.sql.Time` into a `datetime` | Sent as a date and time on 1970-01-01. | `sendTimeAsDatetime=false`: a `time`, 1900-01-01. |
| Oracle `getDate` on a `DATE` | Keeps the time of day in the milliseconds. | `-Doracle.jdbc.DateZeroTime=true`: midnight. |

### Vendor options that change results

A configuration written for the vendor driver often carries one of these. seclume reads them
under the vendor's name and with the vendor's meaning, and
[`VendorDefaultsTest`](seclume-diff/src/test/java/space/seclume/diff/VendorDefaultsTest.java)
gives each one to both drivers and compares what is written and read. A value the vendor
driver would quietly take as its default is refused when connecting (`08001`), so a setting
that does not take effect cannot go unnoticed.

| Option | What it does, in both drivers | Where seclume differs |
|---|---|---|
| Connector/J `connectionTimeZone`, and `serverTimezone`, its older name | A `DATETIME` or `TIMESTAMP` is the wall clock of that zone for everything that is a point in time: an `Instant`, `OffsetDateTime` or `Timestamp` written (`setObject`, `setTimestamp`), and `getTimestamp`, `getObject` of a `TIMESTAMP`, `getObject(i, OffsetDateTime.class)` read. `getDate`, `getTime` and `LocalDateTime` keep the fields. A calendar (`setTimestamp(i, ts, cal)`, `getTimestamp(i, cal)`) names its own zone and wins. If both options are given, `connectionTimeZone` wins. Three-letter ids such as `EST` are read as `java.util.TimeZone` reads them. | `SERVER` is refused, and so is a zone id the JVM does not know (Connector/J would make that one GMT). |
| Connector/J `sessionVariables` | Set at the login, and again behind every session reset - a pool's reset takes session variables back to the server's defaults. A quoted value may hold commas. | A value is a quoted string, a number or a word: an expression or a second statement is refused when connecting, where Connector/J passes it on. A variable the server refuses ends the connection. |
| Connector/J `zeroDateTimeBehavior` | What a date getter makes of `0000-00-00`: `EXCEPTION` (the default) refuses it, `CONVERT_TO_NULL` gives SQL NULL to every temporal getter, `wasNull` included, `ROUND` gives 0001-01-01 00:00:00. `getString` and `getObject(i, String.class)` hand the text on in every mode, and the time of day of a zero date is midnight. `convertToNull` and `round` are taken too. | The refusal is SQLSTATE `22007`, Connector/J's `S1009`. A value other than the three is refused when connecting, as Connector/J does. |
| pgjdbc `stringtype` | `unspecified`: a string parameter has no type, and the server gives it the one its place needs, so `setString` fills `uuid`, `jsonb` and `integer` columns and resolves `coalesce(?, 1)`. | seclume always does this, with or without the option. `varchar`, pgjdbc's default, is refused: seclume has no mode that types a string `character varying`, and a configuration that names it relies on that. |
| ojdbc `oracle.jdbc.J2EE13Compliant` (connection property or system property, the connection's first) | `true`: a `FLOAT` (`float(n)`, `real`, `double precision`) is a `Double` to `getObject` and `Types.FLOAT` with class `java.lang.Double` in the metadata. A `TIMESTAMP` is a `java.sql.Timestamp`. `NUMBER` stays a `BigDecimal`. | A `TIMESTAMP` is a `java.sql.Timestamp` at any setting (see above). A value that is neither `true` nor `false` is refused; ojdbc reads it as `false`. |

### SQL Server: the order of results and update counts

Which update counts a statement hands out, and where among its result sets, follows
mssql-jdbc: `execute`, `executeUpdate`, `executeQuery` and `executeBatch` of plain, prepared
and callable statements, with `SET NOCOUNT`, triggers, DDL, `OUTPUT` clauses, output
parameters, return status and generated keys.
[`SqlServerResultSequenceTest`](seclume-diff/src/test/java/space/seclume/diff/SqlServerResultSequenceTest.java)
walks every result of each shape through both drivers and compares. Where seclume answers
otherwise on purpose:

| Key | mssql-jdbc | seclume |
|---|---|---|
| `sqlserver.errorInTheMiddle` | Raises a server error only when `getMoreResults` reaches it; an application that stops reading early never sees it. | Raises it from `execute`, once the answer is read. |
| `sqlserver.executeUpdateWithoutACount` | `executeUpdate` of a statement without a count (`set`, `declare`) returns -1. | 0, as JDBC says. |
| `sqlserver.generatedKeysThenGetResultSet` | After `execute` with generated keys, `getResultSet` returns the key result set, already closed by `getGeneratedKeys`. | `null`, and the update count: `execute` returned `false`. |
| `sqlserver.batchOfCalls` | Batches a `CallableStatement`. | Refuses `addBatch` on one: its output parameters belong to one execution. |
| `sqlserver.callEscapeInAStatement` | Translates `{call p}` in a plain `Statement`. | Only in `prepareCall`; in a `Statement` the server refuses it as a syntax error. |

### What is not compared yet

So that "the same" does not promise more than was checked:

- **Oracle 19c, older releases and Azure SQL.** The comparison runs against the versions
  listed above. Oracle 19c is not among them: its images are only on Oracle's container
  registry, behind a login, and cannot be pulled by a public CI run. PostgreSQL 13 and older,
  MySQL 5.7, MariaDB other than 11.4 and Azure SQL are not compared either. seclume is tested
  against several of them ([SUPPORTED-VERSIONS.md](SUPPORTED-VERSIONS.md)), but not against
  the vendor driver.
- **The vendor options listed above, and no others.** The switches in the two tables above
  are compared both ways, except `oracle.jdbc.DateZeroTime`, which ojdbc reads once per JVM.
  Other options that change results are compared at their defaults only.
- **Oracle types:** `rowid`, `xmltype` and 23ai's `vector` are compared by type code and
  `getString` only (`TypeCatalogTest`), not written through both drivers. LOBs have a test
  of their own, outside this comparison.
- **Oracle implicit results** (`DBMS_SQL.RETURN_RESULT`) are compared as a sequence of calls -
  what `execute`, `getUpdateCount`, `getResultSet` and `getMoreResults` answer, in each of its
  three modes - in `OracleImplicitResultsTest`, not column by column like the values above.

Found a difference that is not on this page? It is a bug. Please
[open an issue](https://github.com/Seclume/seclume/issues).

## Coming from Spring Boot 3.x

`seclume-spring-boot-starter` is built for Spring Boot 4.x and Spring Framework 7. There is
no starter for Boot 3, and none is planned: Spring Boot 3.5.16 (25.06.2026) was the last open
source release of the 3.x line, and a starter built on it would carry every later
vulnerability in its dependencies with no open source fix to move to
([Spring Boot 3.5.16 available now](https://spring.io/blog/2026/06/25/spring-boot-3-5-16-available-now/)).

**The way that is meant: Boot 4.** Upgrade with Spring's
[migration guide](https://github.com/spring-projects/spring-boot/wiki/Spring-Boot-4.0-Migration-Guide),
then add the starter as in the [quick start](README.md#quick-start). Your
`spring.datasource.*` translates with `seclume-verify --migrate`.

**Until then, without the starter.** The drivers and the pool do not depend on Spring, and
seclume needs Java 25, which Boot 3.5.16 supports
([system requirements](https://docs.spring.io/spring-boot/3.5/system-requirements.html)).
Declare the `DataSource` yourself; Spring Data, Hibernate and Flyway use it as any other:

```java
@Bean(destroyMethod = "close")
SeclumePool dataSource() throws SQLException {
    SeclumeDataSource driver = new SeclumeDataSource();      // space.seclume.postgresql.jdbc
    driver.setUrl("jdbc:seclume:postgresql://db:5432/app?user=app&tls=verify-full"
            + "&provider=file&path=/run/secrets/db-password");
    PoolSettings settings = new PoolSettings();
    settings.setMaximumPoolSize(20);
    return new SeclumePool(driver, settings);
}
```

The secret stays off the heap and the pool resets sessions as with the starter. What is
missing without it: the `seclume.*` properties, the refusal of passwords in the Spring
configuration and the report of plaintext ones, `/actuator/seclume`, the pool's metrics and
health, Testcontainers `@ServiceConnection`, and the beans for mail, Redis, MongoDB,
RabbitMQ, LDAP and the other clients - those modules are usable directly, each with its own
entry point in [FEATURES.md](FEATURES.md). Do not leave `spring.datasource.password` set
next to it: without the starter nothing refuses it.

## Not yet

These still fail with seclume, and it says so rather than pretending otherwise:
- Windows' SSPI, SQL Server Integrated Security and Oracle Kerberos logins. Azure AD
  (`FEDAUTH`) works as `authentication=token` with a token provider, not yet run against a
  live Azure SQL. Kerberos for PostgreSQL and MariaDB on Linux works.
- Oracle Native Network Encryption. TNS aliases from `tnsnames.ora` work: use
  `jdbc:seclume:oracle:tns:ALIAS`.

See "What it does not do yet" in the [README](README.md).
