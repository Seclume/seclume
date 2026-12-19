# Changelog

All notable changes to seclume, one short section per release. Versions follow
[Semantic Versioning](https://semver.org/). Before 1.0.0 a minor release may change
behaviour; every such change is listed under **Upgrading** first.

Each release has its full list - every change, with the reason and how to undo it where
that is possible - in [changelog/](changelog/), one file per version. Security fixes are
named in both places.

## [Unreleased]

Full list: [changelog/unreleased.md](changelog/unreleased.md).

## [0.18.0] - 2026-12-19

Full list: [changelog/0.18.0.md](changelog/0.18.0.md).

**Upgrading**:
- A process with a secret is closed to other processes of its user, by default (Linux not
  dumpable, a DACL on Windows, debuggers denied on macOS). On Windows it then cannot start
  processes and JFR records no execution samples: `-Dseclume.startsProcesses=true` allows both,
  `-Dseclume.dumpable=true` leaves the process open (named as weakened).
- Inside an open XA branch, `commit()`, `rollback()`, `setAutoCommit(true)` and `setSavepoint()`
  throw `2D000` on all four drivers.
- What a pooled borrow hands out (`DatabaseMetaData`, large objects, LOBs, unwrapped seclume
  interfaces) refuses after the borrow (`08003`); unwrapping the driver's own objects retires the
  connection on return.
- MongoDB Reactive creates indexes only on positive demand; NATS challenge logins need TLS
  unless `allowPlaintext=true`; Oracle native encryption requires integrity with AES.

**Security**: a kept pooled object ran in the next borrower's session; on Windows the AES-GCM key
schedule of a live TLS connection sat on CNG's heap; a TLS 1.2 downgrade sentinel for TLS 1.1 and
below was accepted (a conformance gap, the random is signed); a rejected session setting could
let dependent writes commit.

**Changed**: `-Dseclume.strict=true` holds the heap promise (refuses `tlsStack=jsse`, unlockable
secret pages, an open process); Flight Recorder events and metrics for refusals and pool handovers;
AES-GCM in the Linux kernel on request; XA branch state can be read and restored; SQL Server
sessions detach with server cursors open; the migration tool reads HikariCP settings.

**Fixed**: PostgreSQL batches, generated keys, requested key columns and `copyIn`; SQL Server
64-bit update counts; Spring pool shutdown on a failed start and health caching; Helidon CDI
cleanup on a failed start; Micronaut `jdbc-url` guarded; field encryption key rings are let go of.

## [0.17.0] - 2026-12-06

Full list: [changelog/0.17.0.md](changelog/0.17.0.md).

**Upgrading** - nothing derived from a password goes to a server that has not proved who it is:
- MySQL/MariaDB: `caching_sha2_password`'s fast path and `client_ed25519` only under
  `verify-full` or `tlsPin`; otherwise 28000 before the password is used
  (`allowLegacyHashOverUnverifiedTls=true` opts out).
- SQL Server: a SQL login under `trustServerCertificate=true` needs
  `allowCleartextOverUnverifiedTls=true` or `tlsPin`.
- Oracle: at least 4096 PBKDF2 rounds for the 12c verifier
  (`-Dseclume.oracle.minVerifierRounds` lowers the floor, named as weakened).
- R2DBC: the login opt-outs are options of their own, refused inside `options`.
- MongoDB: `srvMaxHosts` with `replicaSet` or `loadBalanced=true` is refused.
- SQL Server: `TdsSession.detach()`/`snapshot()` take a session inside an explicit transaction.

**Security**: a frozen TLS connection let go of its traffic keys only at `close()`; SQL Server
trusted login-answer lengths (up to 2 GB allocated before authentication); MongoDB/Kafka seeds
under a public suffix admitted their neighbours; TLS 1.3 client certificates in a scheme the
server did not ask for; Oracle NNE accepted a choice it had not offered; MySQL `LOCAL INFILE`
recursion.

**Fixed**: a slow password check (RDS IAM, LDAP, PAM) no longer fails the login early; prepared
statements and SQL Server cursors are given back; Oracle sessions after a broken send; TLS
fragmentation and alerts; SQL Server `MAX` values in many packets; AWS Secrets Manager JSON
without `field=`.

**Build**: releases are built on Linux from a fresh clone of the tag.

## [0.16.0] - 2026-12-02

Full list: [changelog/0.16.0.md](changelog/0.16.0.md).

**Upgrading** - results now match the vendor drivers where seclume differed:
- `tls=true` means `verify-full`; it meant `prefer`.
- JDBC metadata: PostgreSQL `boolean` and SQL Server `bit` are `Types.BIT` in the catalogue
  too; Oracle `NUMBER` without a scale has scale -127, `BOOLEAN` and `FLOAT` have their own
  types.
- SQL Server update counts are results of their own, chosen as mssql-jdbc does; Oracle
  blocks calling `DBMS_SQL.RETURN_RESULT` have results.
- MySQL: `UPDATE` counts matched rows, `serverTimezone`/`connectionTimeZone` are read,
  `Instant` is written as the JVM's wall clock; PostgreSQL `currentSchema` sets the search
  path, `stringtype=varchar` is refused; Oracle `getDate` keeps the time of day.
- A pooled MySQL connection's reset restores the login's roles, not the default roles.
- seclume's TLS needs OpenSSL 3 or Windows CNG for its records; the fallback to AES-GCM in
  Java is refused (`-Dseclume.crypto.aesGcm=auto` restores it, named as a weakened setting).
- The machine's identity (`aws-instance`, `azure-managed-identity`, `gcp-metadata`, ...)
  is chosen from a URL only where `-Dseclume.secret.providers` names it; an `rds-iam`
  token is made only for the host connected to.

**Security**: seclume's TLS - a `close` or a refusal racing `freeze` or `snapshot` on another
thread could send a record under a record number already given away, an AES-GCM nonce used
twice. This affected only connections during a state transfer or copy.

**Added**: secret pages on Linux (`memfd_secret`) by default, `-Dseclume.dumpable=false`
(opt-in), Oracle implicit results, MySQL `zeroDateTimeBehavior`, vendor options compared
against the vendor drivers, and [MIGRATING.md](MIGRATING.md) listing every remaining
difference.

**Fixed**: **SQL Server `getDouble`/`getLong` on `DECIMAL` ignored the scale** (1.5 read
as 15.0, every release up to 0.15.0); AWS regions checked before they become a host name;
pool permits kept after an error; buffers wiped when the TLS goodbye fails and freed when
they grow; fewer allocations per value in MySQL, SQL Server and Oracle; the pool's borrow
and return back to its earlier cost, MySQL reset after a refusal, R2DBC transaction settings and row types, OUT parameters past a long's range, JWS ECDSA
signatures taken only as OpenSSL writes them, TLS-Anvil failing on any worse result.

## [0.15.0] - 2026-11-28

Full list: [changelog/0.15.0.md](changelog/0.15.0.md).

The third internal security review, worked through (no external audit yet): 903 findings, 796 fixed with a test that fails
without the fix, 29 decided with the reason written down.

**Upgrading**:
- `verify-full` is the default TLS mode for PostgreSQL, MySQL and Oracle; a private CA needs
  `tlsRootCert=` or `tlsPin=`, Oracle without TCPS needs `tls=off`.
- Legacy password hashes (`mysql_native_password`, PostgreSQL `md5`) go only to a verified
  server (`allowLegacyHashOverUnverifiedTls=true` to opt out).
- Hosts with spaces, `@`, `/`, `?` or control characters are refused.
- A login has a budget (`seclume.loginBudgetFactor`); a query that ignores its cancellation
  loses its connection.
- `provider=process`, `provider=file` and PKCS#11 modules from a URL only where the JVM allows
  them.
- No Base64 is decoded with the JDK's intrinsic (CVE-2026-114938).
- A TLS 1.2 connection is closed when its key wears out.

**Security**: passwords a server repeats in its refusal are masked in native memory; discovery
never adds a server a credential could go to; the pool's reset tested live on all four
databases; supply chain pinned by digest and checksum.

## [0.14.0] - 2026-11-18

Full list: [changelog/0.14.0.md](changelog/0.14.0.md).

The largest release: field encryption, keys that never leave a KMS, redacted heap dumps
wherever they land.

**Upgrading**: the password goes only to a server whose certificate was checked; SCRAM
refuses fewer than 4096 iterations; `PoolConfiguration` and Quarkus refuse inline secrets;
`getInt`/`getShort`/`getByte` refuse values that do not fit; JWTs must be canonical; OAuth
tokens are renewed within a day.

**Added**: encrypted columns (JPA, Quarkus, R2DBC, MongoDB, Kafka, Redis, Elasticsearch) with
blind indexes and key rotation; signing keys in Vault transit and the three clouds' KMS;
Shamir shares and SPIFFE; `heapcheck --redact`/`--discover`, `kubectl seclume`, redacted
`/actuator/heapdump` and OOM dumps; an admission webhook; Micronaut and Helidon; an audit log;
a CycloneDX CBOM; OpenTelemetry metrics without Micrometer.

**Security**: credentials bound to the header, command and server they belong to; echoed
passwords masked; stricter TLS alerts and record wiping; protocol bounds on all four drivers.

## [0.13.1] - 2026-10-21

Full list: [changelog/0.13.1.md](changelog/0.13.1.md).

The first release on Maven Central. The `seclume-heapcheck` jar no longer carries the TCK's
test transport.

## [0.13.0] - 2026-10-21

Full list: [changelog/0.13.0.md](changelog/0.13.0.md).

**Added**: MongoDB load balancers, compression, GridFS and search indexes; Vault dynamic
database credentials; Azure App Service and Arc identities; libsecret and Keychain; CNG
signing on Windows; AWS SigV4a; typed Oracle generated keys; SQL Server results in the
server's order.

**Security**: Oracle requires and checks `AUTH_SVR_RESPONSE`; a failed LDAP bind is not sent
twice; MySQL refuses keys it did not ask for; a TLS record that does not authenticate ends
the connection under the write lock.

## [0.12.0] - 2026-10-12

Full list: [changelog/0.12.0.md](changelog/0.12.0.md).

The pool's reset round trip is no longer paid by the next borrower; PostgreSQL
`rewriteBatchedInserts`; SQL Server session recovery; client keys in PKCS#11 tokens and the
Windows store; benchmarks with TLS on both sides or neither.

## [0.11.1] - 2026-10-11

Full list: [changelog/0.11.1.md](changelog/0.11.1.md).

Older servers: Oracle 11g, 18c and 21c, PostgreSQL 9.6-14, SQL Server 2017-2019. P-384 client
certificates; Ed25519, Ed448 and RSA-PSS server certificates; `lz4-java` pinned for
CVE-2026-106451.

## [0.11.0] - 2026-10-06

Full list: [changelog/0.11.0.md](changelog/0.11.0.md).

seclume's own TLS serves every server, TLS 1.2 included; the first signed release. Oracle
Native Network Encryption, Kerberos and NTS; MariaDB `client_ed25519` and `parsec`; clients
for HTTP APIs, mail, LDAP, SSH, the three clouds, Kubernetes, JGit, gRPC, RabbitMQ, Kafka and
Redis. **Security**: two internal reviews' findings fixed - every used pooled session is reset, no TLS
wildcards over public suffixes, no server accepted that never authenticated.

## [0.10.0] - 2026-09-26

Full list: [changelog/0.10.0.md](changelog/0.10.0.md).

Kerberos for PostgreSQL, MariaDB and SQL Server; PostgreSQL 18 OAuth; Azure SQL tokens; RDS
IAM; `seclume-kafka`, `seclume-redis`, `seclume-quarkus`. The four wire parsers fuzzed,
constant-time AES, Base64 and RSA, post-quantum key exchange; seven bugs found against real
AWS and fixed.

## [0.9.0] - 2026-09-22

Full list: [changelog/0.9.0.md](changelog/0.9.0.md).

The first published version: four JDBC drivers written from the wire protocol up, a pool,
secret providers without vendor SDKs, seclume's own TLS 1.3 client, and `seclume-heapcheck`.
