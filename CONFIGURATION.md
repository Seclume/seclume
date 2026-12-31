# Configuration reference

Every option of the four JDBC drivers, in one place. Where the secret comes from - `provider`
and its settings - is [PROVIDERS.md](PROVIDERS.md); the pool's settings are
[FEATURES.md](FEATURES.md); the JVM-wide switches are at the end of this page.

`ConfigurationReferenceTest` reads every option name the drivers read and fails when one is
missing here, so this list is complete for the code it was built with.

## Where an option goes

The same option, three ways - pick one per data source:

```
jdbc:seclume:postgresql://db:5432/app?tls=verify-full&tlsRootCert=/etc/ssl/db-ca.pem&user=app&provider=file&path=/run/secrets/db
```

```java
Properties properties = new Properties();
properties.setProperty("tlsRootCert", "/etc/ssl/db-ca.pem");
DriverManager.getConnection("jdbc:seclume:postgresql://db:5432/app", properties);
```

```properties
# Spring Boot starter: in the URL, as above
seclume.datasources.main.url=jdbc:seclume:postgresql://db:5432/app?tlsRootCert=/etc/ssl/db-ca.pem
```

Names are case-insensitive. A name close to an option and none itself is warned of at the first
connection, once - it has no effect. **The secure value is the default**; every option that weakens it
is named among the weakened settings at start-up and in `/actuator/seclume`.

## All four databases

| Option | Default | What it does |
|---|---|---|
| `user` | - | The database user. |
| `connectTimeout` | `10000` | Milliseconds to open the socket, and the longest the server may stay silent during the login. The whole login gets three times as long (`-Dseclume.loginBudgetFactor`); once the password has gone out (PostgreSQL's `password`, `ldap`, `pam`, `radius`; MySQL), the server's verdict may take the rest of that - a server checking it elsewhere, such as RDS IAM, can be slow. |
| `applicationName` | `seclume` | Shown by the server: `pg_stat_activity`, `sys.dm_exec_sessions`, `program_name`. |
| `maxResultRows` | `0` (none) | A result with more rows is refused while it is read, so one query cannot fill the heap. |
| `maxResultBytes` | `0` (none) | The same, in bytes of row data. The Spring starter sets this one by default - a quarter of the heap, 16 to 256 MB - unless the URL sets `maxResultBytes` itself (`0` for none); a `maxResultRows` of the URL's own is a bound on top of it. |
| `tlsStack` | `seclume` | `seclume`: seclume's own TLS, keys in native memory. `jsse`: the JDK's - the traffic keys are then on the heap, and the connection cannot move. |

## TLS: who the server is

| Option | Default | What it does |
|---|---|---|
| `tls` | `verify-full` | `verify-full`: TLS, a certificate chaining to a trusted CA and naming the host. `require`: TLS, the certificate not checked (weakened). `prefer`: TLS if the server offers it (weakened). `off`: plain (weakened). `true` means `verify-full`. PostgreSQL, MySQL and Oracle. |
| `tlsRootCert` | the JDK's trust store | A PEM file of CA certificates to trust instead; `aws-rds` for the RDS bundle that ships with the driver. Holds for the secret manager as well, unless one of the two `secret-` options below names another trust. |
| `tlsPin` | - | `sha256/<base64>` of the server's public key: trusted by its key, whatever signed it. `seclume-verify --print-pin` prints it. Checked even with `trustServerCertificate`. |
| `secret-tlsRootCert` | `tlsRootCert` | Whom the secret manager's certificate is checked against, where that is not the database's CA: a PEM file, or `jvm` for the JDK's trust store. |
| `secret-tlsPin` | - | `sha256/<base64>` of the secret manager's public key, trusted by its key. For one server (a Vault), not for a cloud's service, whose keys change. |
| `tlsNegotiation` | `postgres` | PostgreSQL 17+: `direct` starts TLS without the protocol's request first (one round trip less). libpq's `sslnegotiation` is accepted. |
| `trustServerCertificate` | `false` | SQL Server: `true` accepts any certificate (weakened), as mssql-jdbc's option. A SQL login then also needs `allowCleartextOverUnverifiedTls=true` (since 0.17.0); `tlsPin` keeps the check instead. |
| `applicationIntent` | `ReadWrite` | SQL Server: `ReadOnly` says the login only reads, as mssql-jdbc's option - an availability group's listener routes it to a readable secondary. A login the server routes is followed once, with every setting, the certificate checked against the routed server's name; a second routing is refused. |
| `multiSubnetFailover` | `false` | SQL Server: `true` dials every address of the host name at once and takes the first to answer, as mssql-jdbc's option - for a listener across subnets. TLS and the login run on that one connection only. |
| `tds` | `7.4` | SQL Server: `7.4` puts TLS inside the login packets, as every SQL Server since 2016 speaks it; `8.0` (also `strict`) starts with TLS, as SQL Server 2022 offers - the only route to a client certificate. |
| `nativeEncryption` | `accepted` | Oracle: Native Network Encryption on a listener without TCPS - `off`, `accepted` (if the server asks; not inside TLS), `requested`, `required`. Encryption requires a checksum but does not authenticate the server. Use TCPS for server authentication. |

## The login

| Option | Default | What it does |
|---|---|---|
| `allowLegacyHashOverUnverifiedTls` | `false` | A fast hash of the password - PostgreSQL `md5`; MySQL `mysql_native_password`, the `caching_sha2_password` answer, MariaDB `client_ed25519` - sent only to a server whose certificate was checked (`verify-full`) or whose key is pinned. `true` sends it anyway (weakened); a MySQL URL with `tls=prefer`, `require` or `off` needs it since 0.17.0. |
| `allowCleartextOverUnverifiedTls` | `false` | The password itself only to a checked server - MySQL: caching_sha2 full authentication, `sha256_password`, `mysql_clear_password`; SQL Server: a SQL login under `trustServerCertificate=true` (LOGIN7 only scrambles it). `true` relaxes it (weakened). |
| `requireAuth` | any | PostgreSQL: the login methods the server may ask for, as libpq's `require_auth` (`scram-sha-256`, `!md5`, ...); also spelled `require_auth`. |
| `disabledAuthenticationPlugins` | - | MySQL: plugins a login may never use, as Connector/J's option. |
| `allowPublicKeyRetrieval` | `false` | MySQL: take the server's RSA key from the server itself for `caching_sha2_password` without TLS (weakened: a server in the middle hands out its own). |
| `authentication` | `password` | SQL Server: `password`, `kerberos`, `integrated`, `token` (an Entra ID access token from the secret provider), `ActiveDirectoryManagedIdentity`, `ActiveDirectoryDefault`. Oracle: `kerberos` or `nts`. The logins by the operating system need `kerberos` or `nts` in `seclume.secret.providers`. |
| `integratedSecurity` | `false` | SQL Server: log in with the process's Kerberos ticket or Windows identity. |
| `authenticationScheme` | `JavaKerberos` | SQL Server with `integratedSecurity`: `NativeAuthentication` for Windows' SSPI. |
| `serverSpn` | `MSSQLSvc/<host>:<port>` | SQL Server: the service principal, if registered under another name. |
| `legacyVerifier` | - | Oracle: `11g` for Oracle 11g's password verifier. |
| `sessionUser` | - | Oracle: the user every session runs as, opened through the login of `user` (proxy authentication, `GRANT CONNECT THROUGH`). The reset then needs no password. Optional: not set, sessions run as `user` and the database needs no grant. |

## Several servers

| Option | Default | What it does |
|---|---|---|
| `targetServerType` | `any` | With a host list: `any`, `primary` or `secondary`, the names pgjdbc uses. |
| `hostSelection` | in order | `quality`: the best-answering host first, from measured connects. |
| `patroni` | - | A Patroni cluster: ask its REST API which member is the leader. |
| `patroniHosts` | - | The networks Patroni's members may be in (`10.0.0.0/24,fd00::/8`); members elsewhere are not dialled. |
| `aurora` | `false` | An Aurora cluster: learn the instances after the first login and fail over to the new writer. |
| `auroraInstanceHost` | from the cluster endpoint | The instance host pattern, `?.id.region.rds.amazonaws.com`. |
| `proxyMode` | - | `transaction`: behind PgBouncer in transaction mode - no session state kept between transactions. |

## Behaviour the vendor drivers have

Where a vendor driver behaves a certain way by default, seclume does the same; these options
switch it as the vendor's option does ([MIGRATING.md](MIGRATING.md) lists every difference).

| Option | Default | What it does |
|---|---|---|
| `currentSchema` | - | PostgreSQL: the search path to start with, as pgjdbc's. |
| `autosave` | `never` | PostgreSQL: `always` or `conservative`, as pgjdbc's. In a transaction a savepoint goes ahead of each statement, in the same write - no round trip of its own. `always` takes a failed statement back to it and the transaction goes on; `conservative` only a statement whose plan the server no longer runs (a table changed under it), which then runs again. A batch or a pipeline group is taken back as a whole. |
| `options` | - | PostgreSQL: startup settings, `-c name=value ...`, as pgjdbc's: the session's own defaults, which a pool's reset keeps. `DateStyle` output, `client_encoding`, `TimeZone` and `extra_float_digits` stay the driver's. A setting the server refuses fails the login. |
| `replication` | `false` | PostgreSQL: `database` opens a connection for logical replication, read with `PgConnection.startLogicalReplication` (see [FEATURES.md](FEATURES.md#postgresql-only)). `true`, physical replication, is refused. |
| `stringtype` | `unspecified` | PostgreSQL: string parameters leave their type to the server; `varchar` is refused. |
| `statementCacheSize` | `32` | PostgreSQL: prepared statements kept per connection. `0` turns the cache off. |
| `parameterTypes` | `java` | PostgreSQL: numbers, booleans, `byte[]` and UUIDs are announced to the server as what they are, as pgjdbc does. `unspecified` leaves every parameter to the server, as until 0.18: an `int` can then be compared with a `text` column, and `greatest(?, ?)` compares numbers as texts. |
| `rewriteBatchedInserts` | `false` | PostgreSQL, MySQL and SQL Server: a batch of inserts as one or more multi-row inserts, as pgjdbc's and Connector/J's option. PostgreSQL splits a batch into inserts of up to 128 rows (fewer for a wide row) and the rest in falling powers of two, so a statement has few plans, and pipelines them together; on SQL Server blocks of up to 1000 rows and 2098 parameters, each of which succeeds, fails and commits as a whole. A statement-level trigger runs once per insert sent, so more than once for one batch. A statement that cannot be rewritten takes the regular batch path. |
| `useAffectedRows` | `false` | MySQL: an `UPDATE` counts the rows changed instead of the rows matched. |
| `tinyInt1isBit` | `true` | MySQL: `TINYINT(1)` reads as a boolean. |
| `zeroDateTimeBehavior` | `EXCEPTION` | MySQL: `CONVERT_TO_NULL` or `ROUND` for `0000-00-00`. |
| `sessionVariables` | none | MySQL: `name=value` pairs, separated by commas or semicolons, set at the login and again after every session reset, as Connector/J's option - `sql_mode='STRICT_TRANS_TABLES,NO_ZERO_DATE'`, `@tenant='t-1'`. A value is a quoted string, a number or a word; anything else is refused when connecting, and so is a connection whose server refuses one. |
| `connectionTimeZone` | the JVM's zone | MySQL: the zone the server's times are taken to be in, as Connector/J's; its older name `serverTimezone` is read as well. |
| `loadDataLocal` | `false` | MySQL: allow `LOAD DATA LOCAL INFILE` (the server then reads a file of this machine). |
| `sendTimeAsDatetime` | `true` | SQL Server: a `java.sql.Time` goes as a date and time on 1970-01-01, as with mssql-jdbc. |
| `commitOutcome` | `ask` / `off` | What the driver does when the answer to a COMMIT is lost. Either way `commit()` then returns, or says rolled back (`40000`, safe to run again), and `08007` is left for what nobody can find out. `ask`, the default on PostgreSQL and Oracle, asks the server over a second session: PostgreSQL for the state of the transaction, Oracle a Transaction Guard service (`COMMIT_OUTCOME = TRUE`, needs `EXECUTE` on `DBMS_APP_CONT`). `table`, on all four and the only way on MySQL, MariaDB and SQL Server, keeps a table `seclume_commit_outcome` that the driver makes itself in the schema of the connection: a row per connection, changed inside each transaction that wrote. It needs the right to create that table, or the table; on MySQL it costs a round trip per such commit. `off`, the default on MySQL and SQL Server, only reports. Anything else is refused. |
| `oracle.jdbc.J2EE13Compliant` | the system property of that name, else `false` | Oracle: as ojdbc's - `true` makes a `FLOAT` column (`float(n)`, `real`, `double precision`) a `Double` to `getObject` and `Types.FLOAT` in the metadata. Anything but `true` or `false` is refused. |
| `varcharParameters` | `auto` | SQL Server: string parameters as `varchar` where the column is one; `off` sends `nvarchar` always. |

## Always Encrypted (SQL Server)

| Option | Default | What it does |
|---|---|---|
| `columnEncryptionSetting` | `Disabled` | `Enabled` reads Always Encrypted columns as their plain values and sends parameters for them encrypted - see [FEATURES.md](FEATURES.md). The login asks for column encryption and is refused (`08001`) by a server that does not take it. Without it the columns read as their ciphertext, as with mssql-jdbc. |
| `columnMasterKey-provider`, `columnMasterKey-path`, ... | - | The column master key: an RSA private key (PEM or DER, PKCS#8 or PKCS#1) from any secret provider, its settings named with the `columnMasterKey-` prefix, for example `columnMasterKey-provider=file&columnMasterKey-path=/etc/keys/cmk.pem`. Read into native memory and kept there; a column encryption key is taken only if its wrapping is signed by this key. |

## Fast Application Notification (Oracle RAC)

Options of `OracleFan.subscribe(options, pool::drain)`, not of the URL.

| Option | Default | What it does |
|---|---|---|
| `onsNodes` | - | The cluster's ONS daemons, `host:port` separated by commas (the `remoteport` of `ons.config`, usually 6200). Each is followed on its own and dialled again when it drops. |
| `onsTlsPin` | - | `sha256/<base64>` of the key of the cluster's CA, which signs the ONS certificate of every node (the last certificate the ONS sends; `OracleFan`'s documentation shows how to read it). Required unless `onsTls=off`: the certificate names no host, so a key is what is checked, before anything is sent. The key of the ONS certificate itself is taken too, but the ONS makes a new one at each start. |
| `onsTls` | `verify` | `off` subscribes in the clear (weakened: a forged event can close pooled connections, nothing more), for a cluster with `allowunsecuresubscriber`. |

## JVM options

Set with `-D` at start-up, because a URL - which some applications take from their users -
must not be able to change them.

| Option | Default | What it does |
|---|---|---|
| `seclume.secret.providers` | none | Providers that read this machine, or use its identity, and may be chosen from a URL or Properties: `file,env-file,...,aws-instance,azure-managed-identity,gcp-metadata`, and the logins that use an identity of the process: `kerberos`, `nts`, `spiffe-x509`, `windows-store` ([PROVIDERS.md](PROVIDERS.md)). |
| `seclume.kerberos.services` | none | MariaDB, Oracle: Kerberos services a server may name although they are not on the host the URL names, `mariadb/db1.example.com,...` - for an alias, an address or a cluster's common name. |
| `seclume.secret.rds-iam.other-host.allowed` | false | Lets an `rds-iam` token be made for another `host`/`port` than the connection's - a tunnel or a proxy in front of RDS. |
| `seclume.strict` | `false` | `true` holds the heap promise instead of describing it: `tlsStack=jsse` is refused; a secret page that cannot be both locked into RAM and kept out of crash dumps is refused (as `seclume.mlock.required=true`; on macOS, which cannot keep a page out of a core dump, that is every secret page); the process is closed before the first secret or none is made (as `seclume.dumpable=false`). A setting that would weaken it - `seclume.mlock=false`, `seclume.mlock.required=false`, `seclume.dumpable=true`, `seclume.startsProcesses=true`, `seclume.secretmem=false` - is not overridden: the first secret is refused, naming both. So on Windows a strict process cannot start processes, and JFR records no execution samples. With the Spring Boot starter and `seclume.logging.redact=true`, masking that does not work stops the start (`seclume.logging.redact.strict=false` is refused). Rows, bound parameters and the application's own secrets are not covered. `memfd_secret` is used where the kernel has it, but not required: the promise holds without it. On a Linux host that has it (6.5 or later, or `secretmem.enable`), `-Dseclume.strict=true -Dseclume.secretmem=required` adds the stronger guarantee that root and the user cannot read the secret through `ptrace` or `/proc/<pid>/mem`; check that the container runtime lets the call through, and note that the kernel refuses hibernation while secret pages are in use. |
| `seclume.secretmem` | `true` | Linux: secrets in `memfd_secret` pages. `required` refuses without them; `false` uses locked pages only (weakened). |
| `seclume.dumpable` | not set | Not set: before its first secret the process is closed to other processes of its user - Linux not dumpable (no `ptrace`, no `/proc/<pid>/mem`, no core dump; `jcmd` and `heapcheck --pid` still attach), Windows a DACL on the process and its threads, and on processes it starts (no memory reads, no thread registers; no `jcmd` or `heapcheck --pid` either, nor an agent attaching at run time - give Mockito's or Jazzer's with `-javaagent`), macOS `PT_DENY_ATTACH`; a warning where it cannot be done. `false` refuses the first secret where it cannot; `true` leaves the process open (weakened). |
| `seclume.startsProcesses` | `false` | Windows: `true` leaves the token's default DACL as it is, so that the process can start processes - closed, `ProcessBuilder` and `Runtime.exec` fail with `CreatePipe error=5`, and a console program without pipes ends at once (`0xC0000142`). The process and the threads it has at its first secret stay closed; threads made later, and the processes it starts, are open. Closed, JFR's execution sampler is refused too - a closed process records no `jdk.ExecutionSample` (CPU profiles); `true` brings it back for threads made later. A value that is neither is refused at the first secret. |
| `seclume.crypto.aesGcm` | `native` | TLS records through OpenSSL or CNG; `kernel` (Linux) through the kernel's crypto API (AF_ALG), which keeps the key schedule out of the process (the traffic secret stays in a `SecretScope`, as in every mode), refused where the kernel does not offer it; `auto` accepts the Java implementation where theirs cannot be used, `java` always (both weakened). The key exchange needs OpenSSL or CNG in any case. |
| `seclume.crypto.libcrypto` | the system's | The absolute path of OpenSSL 3's libcrypto. |
| `seclume.scram.minIterations` | `4096` | The fewest SCRAM iterations a server may ask for. Lower is weakened. |
| `seclume.oracle.minVerifierRounds` | `4096` | Oracle: the fewest PBKDF2 rounds (`AUTH_PBKDF2_VGEN_COUNT`) a server may name for the 12c verifier - Oracle's own lowest is 4096; a server in the middle asking for 1 makes the answer cheap to guess against. Lower is weakened. |
| `seclume.mysql.allowLegacyHashOverUnverifiedTls`, `seclume.postgresql.…` | `false` | The process-wide default of the URL option above. |
| `seclume.mysql.allowCleartextOverUnverifiedTls`, `seclume.sqlserver.…` | `false` | The process-wide default of the URL option above. |
| `seclume.loginBudgetFactor` | `3` | A login may take this many times `connectTimeout`. |
| `seclume.crac.holdSecrets` | `true` | CRaC: no secret in a checkpoint image ([FEATURES.md](FEATURES.md)). |
