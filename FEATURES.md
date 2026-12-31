# What it does, in detail

The README has the overview, [GUIDES.md](GUIDES.md) the steps for the common starts and
[CONFIGURATION.md](CONFIGURATION.md) every option. This page has the detail on the drivers, the pool, several
servers, and the tools that prove a secret is not on the heap. TLS, observability and secret
providers each have a page of their own: [TLS.md](TLS.md),
[OBSERVABILITY.md](OBSERVABILITY.md) and [PROVIDERS.md](PROVIDERS.md).

## At a glance

Everything below works on all four databases unless the row says otherwise.

| Area | What | More |
|---|---|---|
| **Secrets** | 20 providers plus `none` and `callback`: files, Windows DPAPI/Credential Manager, the Linux and macOS keyrings, Vault, AWS/Azure/GCP vaults, RDS IAM, workload identity (VMs, App Service, Arc, Kubernetes, GCP, SPIFFE JWT-SVIDs) | [PROVIDERS.md](PROVIDERS.md) |
| | Dynamic credentials: the driver logs in as the user Vault created, the lease is renewed and revoked at the end; the pool rotates connections before it runs out, without emptying | [PROVIDERS.md](PROVIDERS.md#what-expires-buys) |
| | Secret columns read and bound off the heap (`Sensitive`, `SensitiveParameters`) | [FEATURES.md](#secrets-in-columns-not-only-in-the-login) |
| | Field encryption: columns encrypted in the application with AES-256-GCM-SIV, randomized or searchable, keys off the heap and best opened by Vault transit or a cloud KMS; the same format on every JDBC driver; JPA converters and a `Sealed` type (`seclume-jpa`), the key ring from `application.properties` | [ENCRYPTION.md](ENCRYPTION.md) |
| **TLS** | `verify-full`, a per-connection CA file (`tlsRootCert`) or a key pin (`tlsPin`) | [TLS.md](TLS.md) |
| | Own TLS 1.3 stack: traffic secrets never become Java objects; post-quantum X25519MLKEM768 with OpenSSL 3.5 or Windows CNG | [TLS.md](TLS.md#which-tls-carries-it-a-separate-question) |
| | Client certificates with the key off the heap, in the Windows store or in a TPM | [TLS.md](TLS.md#mutual-tls-with-the-client-key-off-the-heap-too) |
| | SQL Server strict encryption (TDS 8.0), PostgreSQL 17 direct TLS | [TLS.md](TLS.md) |
| **JDBC** | The full surface: callable statements, named parameters, generated keys, batches, LOBs, scrollable results, XA | [FEATURES.md](#the-jdbc-surface-on-all-four) |
| | Cancellation and timeouts that stop the statement on the server | [FEATURES.md](#the-jdbc-surface-on-all-four) |
| | `where id in (?)` with a whole list: one plan, no 1000/2100 limit | [FEATURES.md](#writing-retrying-and-not-guessing) |
| | SQL Server: `varchar` parameters where the column is `varchar`, so the index is used; bulk load (`INSERT BULK`); table-valued parameters | [FEATURES.md](#sql-server-only) |
| | `Pipeline`: a unit of work in one round trip | [FEATURES.md](#writing-retrying-and-not-guessing) |
| | `Retry` for serialization failures and deadlocks; a lost commit reported as unknown, never retried | [FEATURES.md](#writing-retrying-and-not-guessing) |
| | PostgreSQL: arrays, XML, large objects, LISTEN/NOTIFY, `COPY` bulk import/export, PgBouncer; CockroachDB, YugabyteDB | [FEATURES.md](#postgresql-only) |
| **Pool** | No dependency, virtual threads, statement cache, leak detection | [FEATURES.md](#the-pool) |
| | Session reset on return (the tenant leak), open statements closed | [FEATURES.md](#the-pool) |
| | The tenant set on every borrow for row-level security (`SessionContext`) | [FEATURES.md](#the-pool) |
| **Clusters** | Host lists, `targetServerType=primary`, `hostSelection=quality` | [FEATURES.md](#several-servers-and-which-one-to-take) |
| | Read replicas with `ReadWriteSplit`, read-your-writes on PostgreSQL | [FEATURES.md](#several-servers-and-which-one-to-take) |
| **Frameworks** | Spring Data JPA, Hibernate, Flyway, Liquibase, jOOQ, MyBatis, Spring Data JDBC, all tested on all four | [FRAMEWORKS.md](FRAMEWORKS.md) |
| **MongoDB** | seclume's own driver behind the official `com.mongodb.client` API (sessions, transactions, change streams, replica sets, sharding and load balancers, `mongodb+srv`, compression, GridFS, Search indexes), a reactive API, and Spring Data MongoDB on both; SCRAM, X.509, AWS and OIDC logins off the heap: `seclume-mongodb-driver` | [FEATURES.md](#mongodb) |
| | The official MongoDB driver on a pre-authenticated socket, for code that has to keep it: `seclume-mongodb` | [FEATURES.md](#mongodb) |
| **Spring Boot** | MongoDB, Elasticsearch, OpenSearch, RabbitMQ, NATS and Redis from one property each; Spring Boot's own password settings refused at start: `seclume-spring-boot-starter` | [FEATURES.md](#spring-boot-data-services-from-applicationproperties) |
| **R2DBC** | A reactive driver over the four, with each database's own placeholders; R2DBC's conformance suite passes; over the pool and its reset, Spring Boot's `ConnectionFactory` when it is on the class path: `seclume-r2dbc` | [FEATURES.md](#r2dbc) |
| | Testcontainers `@ServiceConnection` and Docker Compose: the pool comes from the container | [FEATURES.md](#spring-data-and-jpa) |
| **Observability** | JFR events, Micrometer meters, OpenTelemetry spans and metrics (`seclume-opentelemetry`, no Micrometer needed), all without values - for the databases and every module: logins, secrets written into requests, signatures, rotations | [OBSERVABILITY.md](OBSERVABILITY.md) |
| | `/actuator/seclume`: login method, TLS, certificate expiry and server capacity per data source | [OBSERVABILITY.md](OBSERVABILITY.md#actuatorseclume-how-every-data-source-is-secured) |
| | `/actuator/heapdump`: a redacted copy of the heap - the credentials it finds overwritten - never the heap itself | [OBSERVABILITY.md](OBSERVABILITY.md#actuatorheapdump-a-redacted-copy-never-the-heap-itself) |
| | `/actuator/cbom` and `seclume-verify --cbom`: the cryptography the application uses - secrets, keys, TLS sessions, certificates, algorithms with their NIST quantum security level - as a CycloneDX 1.6 CBOM, never a value | [OBSERVABILITY.md](OBSERVABILITY.md#actuatorcbom-the-cryptography-the-application-uses) |
| | An access log of every secret read, key ring built and private key opened - hash-chained, its head signed with a KMS key at intervals, exported through OpenTelemetry, checked with `seclume-verify --audit-verify` | [OBSERVABILITY.md](OBSERVABILITY.md#the-access-log-who-read-which-secret-and-proof-that-nobody-changed-it) |
| | A crypto policy - key sizes, TLS version and forward secrecy, the post-quantum hybrid, certificate lifetimes, where secrets and data keys come from - checked at start-up, in the health check, and on a CBOM in the pipeline (`seclume-verify --policy`, `--cbom-diff`, a GitHub Action); `/actuator/quantum` and `--quantum`: what a quantum computer would break, most urgent first, and what to use instead | [OBSERVABILITY.md](OBSERVABILITY.md#a-crypto-policy-checked-at-start-up-in-the-health-check-and-in-the-pipeline) |
| | N+1 detection (`QueryStorms`), the last messages before a break (`Flight`) | [OBSERVABILITY.md](OBSERVABILITY.md#diagnostics-for-specific-defects) |
| **Tools** | `seclume-verify`: a one-shot connection report, for a ticket or a readiness probe | [OBSERVABILITY.md](OBSERVABILITY.md#seclume-verify) |
| | `seclume-verify --migrate`: your Hikari/pgjdbc/mssql-jdbc configuration translated, unsafe settings named | [OBSERVABILITY.md](OBSERVABILITY.md#seclume-verify) |
| | `NoSecretInHeap`: the heap-dump proof in your own tests; `seclume-heapcheck` for any process |
| | `seclume-heapcheck --redact`: a copy of a heap dump with every credential it finds overwritten, to hand on; the library behind it is `seclume-heapdump` | [DIAGNOSTICS.md](DIAGNOSTICS.md#a-dump-to-hand-on---redact) |
| | Log lines with the application's own secrets masked before they are written - Logback converters for message and stack trace and an encoder for a whole line, the masker holding keyed fingerprints, never a secret: `seclume-logging` | [DIAGNOSTICS.md](DIAGNOSTICS.md#log-lines-the-applications-secrets-masked-before-they-are-written) |
| | `seclume-admission`: a Kubernetes webhook that gives annotated pods a dump folder with a redacting sidecar and the SPIFFE socket | [DIAGNOSTICS.md](DIAGNOSTICS.md#injected-by-annotation-the-admission-webhook) |
| **Your own library** | `seclume-core`'s secret classes for any client that holds a secret: mail, API keys, signing keys | [SECRETS-API.md](SECRETS-API.md) | [FEATURES.md](#proving-there-is-no-secret-on-the-heap-for-any-application) |
| **Kafka** | SASL/SCRAM, PLAIN and OAUTHBEARER with the password or token off the heap, PLAIN and OAUTHBEARER over seclume's own TLS 1.3: `seclume-messaging` | [FEATURES.md](#kafka) |
| **Redis** | Jedis and Lettuce logged in from native memory, over TLS 1.3 with keys off the heap, Cluster and Sentinel included: `seclume-messaging` | [FEATURES.md](#redis) |
| **NATS** | The official client with the NKey seed, `.creds` file, password or token off the heap, over TLS 1.3: `seclume-messaging` | [FEATURES.md](#nats) |
| **Elasticsearch / OpenSearch** | The official clients (Elasticsearch 9/8, OpenSearch 3, Amazon OpenSearch with SigV4) with the API key, token or password written into each request from native memory: `seclume-http` | [FEATURES.md](#elasticsearch-and-opensearch) |
| **Mail** | Sending (SMTP) and reading (IMAP, POP3), logged in with PLAIN, LOGIN or XOAUTH2 from native memory over STARTTLS or implicit TLS 1.3; a Jakarta Mail session for Spring's `JavaMailSender`, Spring Integration and Camel: `seclume-protocols` | [FEATURES.md](#mail) |
| **HTTPS APIs** | API keys, bearer tokens and Basic passwords written from native memory, per request and only to their own origin; standalone or as the request factory for Spring's `RestClient` and `RestTemplate`: `seclume-http` | [FEATURES.md](#https-apis) |
| **Signing keys** | JWTs signed and checked with HMAC keys, signed with RSA or EC keys held by OpenSSL (Linux, macOS) or CNG (Windows); GitHub and Stripe webhook signatures checked: `seclume-http` | [FEATURES.md](#signing-keys-jwt-and-webhooks) |
| **RabbitMQ** | A `ConnectionFactory` for the official client and Spring AMQP; the PLAIN login written from native memory into the handshake over TLS 1.3, also on recovery: `seclume-messaging` | [FEATURES.md](#rabbitmq) |
| **Private keys** | TLS server keys (Tomcat, Netty, any `SSLContext`), client certificates and Spring SSL bundles with the key held by OpenSSL (Linux, macOS) or CNG (Windows), client certificates from Vault's PKI for a key made in OpenSSL, SPIFFE X.509-SVIDs from the Workload API, keys that never leave Vault transit, AWS KMS, Cloud KMS or Key Vault (`kms=`): `seclume-keys` | [FEATURES.md](#private-keys-tls-servers-client-certificates-ssh) |
| **SSH / SFTP** | Public-key logins for Apache MINA SSHD, Spring Integration SFTP and JSch with that key - Ed25519, ECDSA, RSA, also from OpenSSH key files: `seclume-protocols` | [FEATURES.md](#private-keys-tls-servers-client-certificates-ssh) |
| **AWS** | A SigV4 signer for the AWS SDK (S3, SQS, DynamoDB, MinIO ...) with the secret access key in native memory; temporary credentials (EC2, ECS/EKS, IRSA) with the session token off the heap too; presigned S3 URLs; SigV4a for multi-region access points: `seclume-cloud` | [FEATURES.md](#aws) |
| **Azure Storage** | Shared Key signing for Blob, Queue, File and Data Lake with the account key in native memory: `seclume-cloud` | [FEATURES.md](#azure-storage) |
| **Google Cloud** | Service account credentials whose private key stays in OpenSSL, for every Google Cloud library: `seclume-cloud` | [FEATURES.md](#google-cloud) |
| **Kubernetes** | The official Java client with the service account token off the heap, rotation included: `seclume-kubernetes` | [FEATURES.md](#kubernetes-git-and-grpc) |
| **Git** | JGit over HTTPS with the password or token off the heap: `seclume-http` | [FEATURES.md](#kubernetes-git-and-grpc) |
| **gRPC** | Bearer tokens and API keys written into HTTP/2 header blocks from native memory: `seclume-http` | [FEATURES.md](#kubernetes-git-and-grpc) |
| | Any HTTP client that takes an `SSLSocketFactory` (OkHttp, `HttpsURLConnection`): `SeclumeSslSocketFactory` in `seclume-http` | [FEATURES.md](#kubernetes-git-and-grpc) |
| **LDAP / Active Directory** | JNDI, Spring LDAP and Spring Security binds with the password written from native memory over TLS 1.3: `seclume-protocols` | [FEATURES.md](#ldap-and-active-directory) |
| **Rotation** | Passwords, TLS server keys and certificates rotated at their source, taken up without a restart; a JFR event and a metric for each rotation | [FEATURES.md](#rotation-without-a-restart) |
| **Runtime** | GraalVM native image, no flags needed | [FEATURES.md](#graalvm-native-image) |
| | Quarkus, JVM and native: the four drivers as datasource kinds; a password in the configuration fails the build: `seclume-quarkus` | [FEATURES.md](#quarkus) |
| | Micronaut: named pools and the field encryption key ring from `application.yml`, a password in the configuration refused at start-up: `seclume-micronaut` | [FEATURES.md](#micronaut) |
| | Helidon SE (from `Config`) and MP (a CDI extension, from MicroProfile Config): the same pools and key ring, a password in the configuration refused: `seclume-helidon` | [FEATURES.md](#helidon) |
| | CRaC / Lambda SnapStart with `seclume-crac`: the checkpoint image holds no password | [FEATURES.md](#the-pool) |

## What you get without configuring anything

The [quick start](README.md#install) already gives you:

- **No password on the heap**, in a page that is locked against swapping, left out of crash
  dumps, and wiped after use.
- **Expiring credentials handled by the pool.** A Vault lease or an RDS token is replaced
  before it runs out, so nothing fails an hour later.
- **A clean connection for every borrower.** A `SET app.tenant_id`, a temporary table or a
  `LISTEN` from one request does not reach the next one.
- **Statements a borrower forgot are closed** on return, and logged with where they came
  from.
- **A shutdown that lets running transactions finish.** On SIGTERM, borrowed connections get
  up to 10 s to come back before anything is cut.
- **A result limit.** A runaway query fails on its own instead of taking the heap with it.
- **Idle connections that stay alive**, below the server's own idle limit (`wait_timeout`,
  `idle_session_timeout`) and through firewalls. If something cuts one anyway, the error
  names the cause.
- **A warning when the pool could exhaust the server's connection limit**, before the
  scale-out that would find out.
- **A startup report of plaintext passwords elsewhere** in the Spring configuration, naming
  the properties and never the values.

What is left to decide is `tls=`: whether to authenticate the server
([TLS.md](TLS.md)).

**In production, add `-Dseclume.strict=true`.** The defaults warn where the protection cannot be
had. Strict refuses instead: the JDK's TLS (`tlsStack=jsse`), a secret page that cannot be locked
and kept out of crash dumps, a process that cannot be closed to other processes of its user, and
any setting that would weaken these. On macOS that refuses every secret, and on Windows a strict
process cannot start processes ([CONFIGURATION.md](CONFIGURATION.md)). On a Linux host with
`memfd_secret`, `-Dseclume.secretmem=required` adds protection against reads by root and the user.
`seclume-verify --doctor` shows whether strict is on, and whether a connection's settings pass it.

## The JDBC surface, on all four

- `Statement`, `PreparedStatement` and `CallableStatement`, with bind variables of every JDBC
  type.
- OUT parameters and parameters by name, generated keys and batches.
- `ParameterMetaData`: the count only, because types are not asked of the server.
- Scrollable results (`TYPE_SCROLL_INSENSITIVE`), fetch size and block cursors.
- LOB streams, `setNull` and escape functions.
- Query timeouts and row limits.
- **Procedures that return rows**, in the form each server has one. On Oracle it is a
  `SYS_REFCURSOR` output, read with `registerOutParameter(i, Types.REF_CURSOR)`, or the
  cursors a block hands to `DBMS_SQL.RETURN_RESULT` (12c and later), walked with
  `getMoreResults` as with ojdbc - in R2DBC, one `Result` each. On SQL Server
  it is the results a procedure selects, walked with `getResultSet` and `getMoreResults`,
  several of them, and without the driver's own bookkeeping showing up among them.
- Every Java type an application maps, old and new: `BigDecimal`, `UUID`, `LocalDate`,
  `LocalDateTime`, `OffsetDateTime`, `Instant`, `LocalTime`, `Duration`, `Year`, byte arrays,
  `Clob`/`Blob`, enums and booleans. Each is written and read back unchanged, on every server.
- `DatabaseMetaData` far enough for Hibernate's schema validation, Flyway and
  `SimpleJdbcCall` to work from the catalogue alone.
- **Distributed transactions (XA)** in all four, off by default.
- **Cancellation and query timeouts** that actually stop something, each by the mechanism its
  protocol has:

  | Server | How the statement is stopped |
  |---|---|
  | PostgreSQL | a CancelRequest on a second connection |
  | MySQL | `KILL QUERY` |
  | SQL Server | an ATTENTION packet |
  | Oracle | a break sent as TCP urgent data |

  A statement that overruns its deadline comes back as `SQLTimeoutException`, whatever the
  server called it, and the connection is still usable afterwards. **MySQL does not fail a
  cancelled statement**: a killed `SLEEP()` returns 1 and the call succeeds. Code written
  against PostgreSQL's behaviour would accept a partial answer there. `setQueryTimeout`
  handles this; a hand-written `cancel()` has to handle it itself. **MySQL's `KILL QUERY` goes
  over a new connection to the configured host** and names the session by its id: behind a
  router or load balancer with several backends, that connection can land on another server,
  where the same id may be someone else's session of the same user. Point the URL at one
  server, or turn query timeouts off, behind such a balancer.

- **One bulk insert for all four: `Bulk.insert(connection, table, columns, rows)`.** It takes
  each database's fastest way and answers how many rows went in and by which one:

  | Database | Path |
  |---|---|
  | PostgreSQL | `COPY ... FROM STDIN` in CSV, the rows encoded as they are read |
  | MySQL | `LOAD DATA LOCAL` from the rows with `loadDataLocal=true`, batched inserts without |
  | SQL Server | the bulk-load protocol, constraints checked and triggers fired |
  | Oracle | array DML, 1000 rows a batch |

  The rows are read once, so a stream will do. The table and the columns must be identifiers,
  plain or quoted, and anything else is refused (`42602`). A value the fast path cannot carry
  fails the load, and nothing of it is kept. **On MySQL that closes the connection**, because a
  LOCAL stream cannot be broken off half way any other way. LOCAL also turns a duplicate key or
  a value that does not fit into a warning, where an insert would refuse it. So the load runs
  behind a savepoint, or in a transaction of its own in auto-commit. A load with any such
  warning is rolled back to that savepoint and reported (`23000` or `22000`). In auto-commit
  the batched inserts commit batch by batch; open a transaction where that matters.

## Oracle only

- **Fast Application Notification (RAC).** `OracleFan.subscribe(options, pool::drain)` subscribes to the
  cluster's Oracle Notification Service on every node named in `onsNodes`. When an event says a service
  stopped on an instance, an instance or a database went down, or a node failed, the pool drains the
  connections it concerns: the free ones close at once, the lent ones when they come back, never under
  their borrower. Each connection knows its instance, service and host from the login's answer, without
  a round trip (`OraConnection.instance()`). The ONS is reached over TLS with a key pinned (`onsTlsPin`):
  the cluster's certificate names no host, so a key is what is checked, before anything is sent. Pin the
  key of the cluster's CA: the ONS makes a new certificate with a new key each time it starts, signed by
  that CA, so a pin of the node's own key stops matching at the next ONS restart - measured on a RAC
  cluster, where from then on no event arrived. The CA's pin holds only along signatures that verify, and
  a refused certificate is logged as a warning. `onsTls=off` subscribes in the clear instead, on purpose
  only. ONS messages are
  network input: read within limits, refused when malformed, fuzzed (`OnsFuzzTest`). `LocalOracleFanTest`,
  `OracleFanTest`, `FanEventTest`.

- **Anonymous PL/SQL blocks through `prepareCall`.** `begin ? := f(?); end;` and
  `declare ... begin ... end;` take `?` parameters as ojdbc does: inputs are set and outputs registered and
  read as for a `{call}`, including a `REF_CURSOR` the block opens. A `?` inside a literal or a comment is not
  a parameter. Two limits:
  - A block with a q-quoted literal (`q'[...]'`) is refused rather than risk numbering a `?` inside it.
  - Parameters have no names, so asking for one by name is refused.

  `LocalAnonymousBlockTest`.
- **`tnsnames.ora` aliases.** `jdbc:seclume:oracle:tns:ORDERS` looks the alias up in
  `tnsnames.ora` (`tnsAdmin`, `-Doracle.net.tns_admin` or `TNS_ADMIN`). Address lists become the
  host list, `SERVICE_NAME` the service, and TCPS switches on TLS.
- **Native Network Encryption.** Oracle's own encryption and checksums, for listeners that
  require it (`SQLNET.ENCRYPTION_SERVER`, `SQLNET.CRYPTO_CHECKSUM_SERVER`) instead of offering
  TCPS. `nativeEncryption` in the URL or on the data source:

  | Value | What happens |
  |---|---|
  | `accepted` (default) | As Oracle's own client: negotiated when the server asks for it, otherwise nothing changes, not even a round trip. Inside TLS it is not negotiated: name `requested` for a server that wants both |
  | `requested` | Offered in the CONNECT; used when the server agrees |
  | `required` | Offered, and the connection refused without it. A server left at Oracle's defaults agrees, so this encrypts without anyone touching the server |
  | `off` | Never; a server that requires it is refused before the login, saying why |

  - **Algorithms:** AES-256, -192 or -128 in CBC, with SHA-256, -384 or -512 checksums. RC4,
    DES, MD5 and SHA-1 are not offered.
  - **Keys:** agreed by Diffie-Hellman on the group the server sends. The private exponent,
    the shared secret, the AES keys and the checksum keystream all stay in native memory, and
    the exponent is used in constant time.
  - **Not authenticated.** The Diffie-Hellman exchange proves nothing about who answers: anybody
    in the middle can run one exchange with the client and another with the server and read
    everything, as with `tls=require`. The O5LOGON login still does not hand the password over,
    but the session is not private from such a party. Where that matters, use TCPS with
    `tls=verify-full` or `tlsPin`.
  - **A session that moves** to another host is refused under native encryption: its
    checksum keystream cannot leave the process. Use TCPS on seclume's own TLS instead.
  - **Shown** against Oracle Free 23 with both settings REQUIRED (AES256, SHA256,
    `seclume-oracle/proof/nne.sh`, `LocalOracleNneTest`):
    - the server's own `v$session_connect_info` names the AES256 and SHA256 adapters;
    - a 69 000-character CLOB bind and a 200 KB result travel in many sealed packets;
    - failing statements go through the break and reset markers after which both ends derive
      the checksum keys anew;
    - the heap dump holds no password;
    - `required` against a listener at its defaults encrypts as well.
  - **Source:** the protocol follows go-ora (MIT, see [NOTICE](NOTICE) and
    [PROVENANCE.md](PROVENANCE.md)).
- **Kerberos.** `authentication=kerberos` logs in with the ticket the operating system holds.
  There is no user and no password: `kinit` or a keytab through GSSAPI on Linux, the logon
  session through SSPI on Windows. In a URL it needs `-Dseclume.secret.providers=kerberos`.
  - **How:** the exchange runs inside Oracle's advanced negotiation. The server names its
    service and host, and the client answers with an AP-REQ for `service/host`, if that is the
    host it connected to or `-Dseclume.kerberos.services` lists it.
  - **Mutual authentication:** the server's AP-REP is checked, so the login counts only once
    the server has proved it holds the service key.
  - **The database user** is the one the principal maps to (`IDENTIFIED EXTERNALLY AS
    'alice@REALM'`).
  - **Combines with native encryption** (`nativeEncryption=required`).
  - **Shown** with an MIT KDC, Oracle Free 23 and a client, all in containers
    (`seclume-oracle/proof/kerberos.sh`):
    - `SESSION_USER` KALICE, `AUTHENTICATION_METHOD` KERBEROS, `AUTHENTICATED_IDENTITY`
      alice@SECLUME.TEST, also with AES256;
    - without a ticket, refused with the library's reason.
- **Windows-native authentication (NTS).** `authentication=nts` logs in as the Windows user
  the application runs as, against an Oracle database that runs on Windows. There is no user
  and no password: SSPI does NTLM with the logon session's credentials, and the secret never
  enters the process.
  - **How:** NTLM's three messages travel inside Oracle's advanced negotiation.
  - **NTLM proves nothing about the server.** Where there is a domain, prefer Kerberos. NTS is
    only used when the URL asks for it by name and the JVM allows it
    (`-Dseclume.secret.providers=nts`); Kerberos never falls back to NTLM.
  - **The database user** is the Windows account with Oracle's prefix
    (`"OPS$HOST\ALICE" IDENTIFIED EXTERNALLY`).
  - **Combines with native encryption**, and a Windows server encrypts by default.
  - **Windows only**, on both ends.
  - **Shown** with a Windows Server 2022 VM running Oracle Database Free 23.9 for Windows
    (`seclume-oracle/proof/nts.sh`):
    - `SESSION_USER` `OPS$<HOST>\SECLUME`, `AUTHENTICATION_METHOD` OS, encrypted with AES256;
      also with `nativeEncryption=required` and, unencrypted, with `nativeEncryption=off`;
    - a Windows user the database does not know is refused with ORA-01017.

## MySQL only

- **Batches as multi-row inserts**, with `rewriteBatchedInserts=true`. A batch of a plain
  `INSERT ... VALUES (?, ...)` goes as `VALUES (...), (...), ...` in blocks of up to 128 rows.
  Like Connector/J's `rewriteBatchedStatements`, it is off by default, because a block
  succeeds or fails as a whole and the counts per row become `SUCCESS_NO_INFO` when a block's
  affected rows do not add up (`INSERT IGNORE`, `ON DUPLICATE KEY UPDATE`). Statements it
  cannot take apart with certainty run row by row as before.

- **`LOAD DATA LOCAL` from a stream.** `MyConnection.loadData(sql, inputStream)` is MySQL's
  bulk import (100 000 rows in about 0.4 s), switched on with `loadDataLocal=true`. The server
  never gets a file by name: during `loadData` it gets the caller's stream, and at any other
  time an empty file. This closes the classic hole where a malicious server reads client
  files.

- **MariaDB's logins by signature: `client_ed25519` and `parsec`.** The server stores only a
  public key, so a stolen `mysql.global_priv` does not let anyone log in. Nothing to set: the
  server switches the login, and the driver answers.

- **Plugins a login may never use**, with `disabledAuthenticationPlugins` (Connector/J's
  option): `disabledAuthenticationPlugins=mysql_native_password` keeps the single SHA-1 round
  out of every login. When the server proposes a disabled plugin, the first answer goes out
  under `caching_sha2_password` instead, and a server that switches back to the disabled one
  is refused before anything is computed for it. A name the driver does not know is an error.
  - **`client_ed25519`** (MariaDB 10.1.22+): the server's 32 random bytes, signed with Ed25519
    under the key MariaDB expands from the password.
  - **`parsec`** (MariaDB 11.6+): the key's seed is derived with PBKDF2-SHA-512 from the password
    and the salt the server sends, and the signature covers the server's scramble and one of
    the client's own.
  - **On native memory, on every platform:** the Ed25519 signature is seclume's own
    (`crypto/Ed25519`), because no library could take over. MariaDB expands the password
    itself where the standard expands a 32-byte seed, and Windows' CNG has no Ed25519 at all.
    The expanded key, the derived seed and every intermediate value live off the heap and are
    zeroed. Checked against RFC 8032's vectors, against the JDK's Ed25519 for 200 random keys,
    and against the public key MariaDB documents for the password `secret`.
  - **Shown** against MariaDB 11.8 (`seclume-mysql/proof/ed25519.sh`,
    `LocalMariaDbEd25519Test`): both users log in, a wrong password is refused by both, and
    the heap holds no password.

## SQL Server only

- **`varchar` parameters for `varchar` columns.** Text normally goes as `nvarchar`, and a
  `varchar` column compared with an `nvarchar` parameter is converted row by row. Under a SQL
  collation that turns an index seek into a scan. seclume asks the server once per statement
  text (`sp_describe_undeclared_parameters`, inside a transaction too, unless `XACT_ABORT` is on)
  which parameters meet a `varchar` column, and sends those as `varchar` when the value is plain
  ASCII. ASCII is the
  same byte in every code page, so no collation can misread it. Other text stays `nvarchar`.
  `varcharParameters=off` switches this off.

- **Bulk load.** `TdsConnection.bulkInsert(table, columns, rows)` uses SQL Server's own
  bulk-load protocol (`INSERT BULK`): 100 000 rows in about half a second. Unlike `bcp`,
  constraints are checked and triggers fire.

- **`json` and `vector(n)` (SQL Server 2025).** Every login asks for both in their own types.
  A `json` column reports its type as `json` and reads as text. A `vector(n)` column reports
  `vector` with `n` as its precision. `getObject` gives a `float[]`, every bit as stored,
  and `getString` gives the JSON array (`[1.5,2.0,-3.0]`). A `float[]` parameter goes out
  as a `vector(n)`, not as text the server rounds. A server that did not acknowledge vectors
  (2022 and earlier, or a session taken over from elsewhere) is sent no `float[]`: binding one
  is refused with `0A000`. Bind the text form instead.

- **Always Encrypted.** With `columnEncryptionSetting=Enabled` and the column master key
  from a secret provider (`columnMasterKey-provider=file&columnMasterKey-path=...`), encrypted
  columns read as their plain values and report their real types, deterministic and randomized,
  every type Always Encrypted takes but the large-value types it refuses. The master key is read into
  native memory and stays there. A column encryption key is unwrapped there with RSA-OAEP only
  if its wrapping is signed by that key; a value's MAC is checked, in constant time, before
  anything is decrypted. The cell keys never reach the heap; the plain values do, as every value
  a query reads does.

  Parameters for encrypted columns are sent encrypted, from plain Java values: `setString`,
  `setBigDecimal`, `setTimestamp`, `setObject` and the rest, in statements, batches and procedure
  calls. The driver asks the server once per statement text which parameters go to encrypted
  columns (`sp_describe_parameter_encryption`, one round trip, remembered for the process).
  Each value is declared as narrowly as it allows; where the column wants its own type - a
  `decimal` has to match exactly, a `char` column takes no `nvarchar`, a `datetime` is not a
  `datetime2` - the server names that type when it refuses, and it is used from then on. The
  question turns `XACT_ABORT` off within its own call, so a refused declaration never rolls back
  the caller's transaction. A value is put into its column's form in native memory and encrypted
  there; one the column cannot hold exactly (more decimal places, too long, non-ASCII text for a
  `char` or `varchar` column) is refused before it is sent rather than rounded. Deterministic
  values are the same ciphertext as mssql-jdbc's, so lookups and joins on them work across both.
  A statement the server cannot describe is refused, not sent with its parameters in the clear.
  A batch for encrypted columns goes one call per row, not as a multi-row insert. Secure enclaves
  are not there. Shown against SQL Server 2022 both ways: seclume reads what mssql-jdbc wrote and
  mssql-jdbc reads what seclume wrote (`AlwaysEncryptedTest`).

- **Table-valued parameters.** `setObject(i, TableValue.of("dbo.order_lines", rows))` sends a
  whole table as one parameter, for a statement or a procedure's `readonly` argument.

- **Integrated login (Kerberos).** `authentication=kerberos` (or mssql-jdbc's
  `integratedSecurity=true`) logs in with the ticket the process already holds, from `kinit`
  or a keytab. There is no user, no password and no provider. The service principal is
  `MSSQLSvc/<host>:<port>`, or `serverSpn=` if it is registered under another name. The login
  counts only when the server proved it holds the service's key (mutual authentication).
  On Linux through the GSSAPI library, on Windows through SSPI (see below). Shown against SQL Server 2022
  joined to a Samba Active Directory, all in containers (`proof/kerberos.sh`): logged in as
  `SECLUMElice`, with the server reporting `auth_scheme` KERBEROS, and refused without a
  ticket.

- **Kerberos on Windows: SSPI.** The same logins (SQL Server, PostgreSQL `gss`, MariaDB
  `auth_gssapi`) work on Windows through SSPI (`secur32.dll`).
  - **Credentials:** those of the logon session. On a domain member that is the user's own
    logon; outside a domain it is `runas /netonly` or equivalent, where the LSA holds the
    password and the process never does.
  - **Package:** only Kerberos, never Negotiate, so NTLM (a hash a server could relay) is
    never offered.
  - **Mutual authentication** is required.
  - **Shown** from Windows 11 (build 26200) outside any domain, against an MIT KDC and
    PostgreSQL 16 (`seclume-postgresql/proof/sspi-server.sh` and `sspi.ps1`):
    - with alice's network credentials: logged in as alice by `gss`;
    - without them: refused with `SEC_E_NO_CREDENTIALS`.
  - **Shown from a domain member against SQL Server:** a Windows Server 2022 VM joined to
    the Samba AD domain of `seclume-sqlserver/proof/kerberos.sh`, the proof run as
    `SECLUME\alice` (a real domain logon, by the task scheduler with her password). SQL
    Server reported the session as `SECLUME\alice`, `auth_scheme` KERBEROS, encrypted,
    from the VM's address (29.09.2026).
  - **Outside a domain, against Active Directory:** Windows 11 24H2 and later gets the TGT
    from a Samba AD KDC but asks for no service ticket with it, not even for `klist get`.
    This held for Samba 4.17 and 4.22, and matches the reported regression for machines
    outside the domain. From an MIT KDC it gets both. On a domain member (above) it works.

## PostgreSQL only

- **The types only PostgreSQL has.** `getArray` works on any array column, including nested
  ones, and keeps the difference between a null element and the word `NULL`. `getSQLXML`
  works on `xml` and `getRowId` on `ctid`. For large objects, `getBlob` on an `oid` column is a
  real locator that reads in chunks rather than the row's own bytes. `java.sql.Ref` stays
  refused, because none of the four servers has a type it could point at.
- **LISTEN / NOTIFY.** `PgConnection.notifications()` hands out what has arrived, oldest
  first, as `PgNotification(processId, channel, payload)`. If nothing has arrived yet, it asks
  the server with a bare `Sync`: one round trip, without the transaction a pending `BEGIN`
  would start. `notifications(Duration)` waits for the first one. On a virtual thread that
  wait is a sleep, not a blocked thread, which gives you cache invalidation and the outbox
  pattern without a thread per listener.
- **`COPY` for bulk import and export.** `PgConnection.copyIn(sql, inputStream)` and
  `copyOut(sql, outputStream)` stream the data in both directions without holding it whole:
  100 000 CSV rows in under 200 ms. A failure on either side leaves the session usable.
- **Logical replication (change data capture).** A connection opened with
  `replication=database` streams a slot's changes:
  `PgConnection.startLogicalReplication(slot, from, options)` returns a `PgReplicationStream`.
  `read()` hands on each message of the slot's output plugin as it came: `pgoutput`'s binary
  messages, or `test_decoding`'s or `wal2json`'s text. `acknowledge(lsn)` tells the server
  that everything up to that position is safe, so the slot moves on. Keepalives are answered
  while `read()` waits, and the client's position goes out with each acknowledgement and with
  the first message `read()` takes ten seconds or more after the last report; a server with
  nothing to send hears it at its next keepalive. The slot
  name and option names must be identifiers, and option values are sent quoted. The connection
  belongs to the stream until the stream is closed. Physical replication (`replication=true`)
  is refused. `LocalLogicalReplicationTest`, against PostgreSQL 16 with `wal_level=logical`.
- **Behind PgBouncer or RDS Proxy.** Prepared statements work behind PgBouncer 1.21 and
  later in transaction mode. With `proxyMode=transaction`, read-only and the isolation level
  travel in each transaction's own `BEGIN` instead of being set on the shared server
  session, where they would reach the next client. MySQL behind ProxySQL or RDS Proxy and SQL Server behind a
  multiplexing proxy have no such mode: there the session context and session settings of one
  client can reach the next, so pin the connection (`multiplexing=0` in ProxySQL) or keep
  tenants apart in other ways.
- **CockroachDB and YugabyteDB** run on the PostgreSQL driver, each with a password:
  CockroachDB over TLS with SCRAM-SHA-256, YugabyteDB with md5. The tests assert which method
  the server asked for, so neither can quietly stop asking.
- **The login methods the server may ask for**, with `requireAuth` (libpq's `require_auth`,
  under either name). `pg_hba.conf` picks the method; `requireAuth=scram-sha-256` refuses
  every other one, `requireAuth=!md5,!password` refuses just those. A refused method is
  refused before anything of the answer is sent, so a server - or anybody in the middle -
  that asks for an md5 hash gets none. `none` stands for a server that asks for nothing.
- **No cheap SCRAM proofs.** The iteration count is the server's to choose, and the proof the
  client sends is a PBKDF2 of the password with it: a server - or whoever sits between - that
  asks for one iteration gets a proof that costs one hash per guessed password. A count below
  4096 (RFC 7677's floor, and every server's default) is refused before any proof is made, for
  PostgreSQL, Kafka and MongoDB alike. `-Dseclume.scram.minIterations=<n>` lowers the floor for a
  server set below it on purpose (PostgreSQL's `scram_iterations`, a credential made with fewer),
  or raises it.

## Writing, retrying, and not guessing

- **A whole list in one placeholder.** `where id in (?)` with `setObject(1, List.of(...))`
  binds the list as one value. The statement text no longer depends on the list's length, so
  there is one plan however long the list is, and no limit: SQL Server's 2100 parameters and
  Oracle's 1000 list entries do not apply. Whole numbers, decimals, strings and UUIDs;
  `not in (?)` and empty lists work too.

- **`Pipeline`**: the statements of a unit of work share round trips instead of taking one
  each. A driver sends a group when an answer is needed or when the group is full - on
  PostgreSQL at 256 statements or 64 KiB written - so a long block takes a round trip per
  group, not one in all; the commit is its own. Inside the block, writes are
  buffered and answer with `SUCCESS_NO_INFO`, the value JDBC already uses for "done, count
  unknown". Anything that really needs an answer flushes them first: a query, a commit, or a
  requested count. The block only works inside a transaction, so a failure cannot leave half a
  unit of work behind.
  Reads can share the round trip too: `unit.query(preparedStatement)` answers with a
  `Pipeline.Deferred`. On PostgreSQL the query is written into the group like a write, and its
  rows come back with the group's other answers. Three lookups and a write share one round trip,
  and `get()` sends the group if it has not gone yet. A failure before the query is the query's
  answer too, and it names the statement that failed. The result holds all its rows until it
  is closed. On MySQL, SQL Server and Oracle the query runs at once, after what is
  buffered.
- **`Retry`**: runs a transaction again when the server says it has to be, and not otherwise.
  The classification is the point and it is public:
  - retried: SQLState class 40 and `SQLTransientException`;
  - not retried: a dead connection, an expired deadline, a cancellation, and anything that
    will simply happen again.
- **A lost commit is not an ordinary failure.** When the connection breaks while a COMMIT is
  in flight, nobody knows whether it was applied. So the error is
  `TransactionResolutionUnknownException`, SQLState `08007`, and it is never retried. The same
  holds for a write in auto-commit mode, which commits itself. A read, or a write inside a
  transaction, keeps an ordinary failure, because its outcome is known. This is shown on all
  four against a relay that lets the COMMIT through and drops the answer: the client is told
  "unknown", and the row is there.
- **Oracle: a lost commit is asked about, with Transaction Guard.** On a service created with
  `COMMIT_OUTCOME = TRUE`, the server hands out each transaction's logical id before it starts. When
  the answer to `commit()` is lost, the driver opens a second session the same way as the first and
  calls `DBMS_APP_CONT.GET_LTXID_OUTCOME` - on the same database only, which the id names.
  - Committed: `commit()` returns normally.
  - Not committed: `SQLTransactionRollbackException`, SQLState `40000`. Oracle now blocks that
    transaction from ever committing, so running it again does the work once.
  - Anything else stays `08007`, and the message says why. That includes a service without
    `COMMIT_OUTCOME`, where nothing is asked, and no second session.
  - It needs nothing to work as before. A user without `EXECUTE` on `DBMS_APP_CONT` gets `08007` as
    always, and the message says that `GRANT EXECUTE ON DBMS_APP_CONT TO <user>` would let the driver
    find out. On by default; `commitOutcome=off` only reports.
  - The relay tests above, against 23ai Free: the session's first transaction, a later one, one after
    the pool's log-in-again, a COMMIT that never arrived, without the grant. `LocalCommitOutcomeTest`.
- **PostgreSQL: a lost commit is asked about, too.** The number of the transaction comes along with its
  first write, in the same round trip. When the answer to `commit()` is lost, a second session asks
  `txid_status`. A session the server still holds open, waiting for a COMMIT that never comes, is ended
  first. Asked only of the same cluster on the same timeline: a promoted replica may lack the last
  transactions, so there it stays `08007`.
- **All four: `commitOutcome=table`** The only way on MySQL, MariaDB and SQL Server, which keep no record
  of outcomes, and the way across a failover on the other two. The driver keeps a table of its own,
  `seclume_commit_outcome`, with a row per connection, and raises the number in it inside each
  transaction that wrote. After a lost answer a second session looks: raised means committed; not raised
  means it was not, and the row is closed in the same step, so a COMMIT still on its way cannot succeed.
  - The raise travels with the COMMIT; on MySQL it is a round trip of its own.
  - No script to run. The driver creates the table, and clears out rows after two days.
  - It works on CockroachDB and YugabyteDB, too. Those do not keep the state of a transaction the way
    PostgreSQL does, so without the table a lost commit stays `08007` there.
  - Off by default. A write hidden in a function that a `select` calls is not noticed and stays `08007`.
  - `LostCommitTest`: committed and the answer lost, a COMMIT that never arrived, a session left waiting,
    nobody to ask - each compared with what is in the table afterwards.
- **`Retry` with a data source** takes another connection for each attempt. It then also runs a transaction
  again whose connection was lost before the COMMIT was sent, and one that is known not to have been
  applied (`40000`). Never one whose outcome is unknown.

  ```java
  Retry.inTransaction(dataSource, connection -> { ... });
  ```
- **Spring Boot: the same for `@Transactional`, without touching the code.** Off by default, because the
  method runs again as a whole, with whatever else it does. Only the method that began the transaction is
  repeated.

  ```properties
  seclume.transaction-retry.enabled=true
  seclume.transaction-retry.attempts=3
  ```
  ```yaml
  seclume:
    transaction-retry:
      enabled: true
      attempts: 3
      first-wait: 20ms
      longest-wait: 1s
  ```

## Time limits

A server that answers slowly, or a byte at a time, holds a thread for as long as nothing
bounds it - a network timeout counts only silence. Each wait below has a bound of its own,
set by a system property:

| Property | Default | Bounds |
|---|---|---|
| `connectTimeout` (URL option) | per driver | the TCP connect, and each read during the login |
| `seclume.loginBudgetFactor` | `3` | the whole login - TLS handshake, authentication, a secret fetched for it - at its base timeout times this factor (at least once it), however steadily the server dribbles. One factor for every base: a database login's connect timeout, a TLS handshake's network timeout, a mail or LDAP login's read timeout, a secret fetch's own timeout - each counts silence, the factor bounds the whole. A database login stopped by it fails with `SQLTransientConnectionException` (08001) saying it did not finish within its budget of N s, with the factor and the connect timeout |
| `seclume.queryTimeoutGraceSeconds` | the query timeout itself, 2 to 30 s | how long after a query timeout's cancellation the statement may still run before the connection is closed - for a server that ignores the cancellation |
| `seclume.pool.probeSeconds` | `5` | the pool's own questions on a new connection (how many sessions the server allows, its idle limit); a connection whose question ran out of time is closed and not lent |
| `seclume.vault.kvMaxAgeSeconds` | `60` | how old a Vault KV secret, which has no lease, may get before it is read again; a leased secret follows its lease |

The login budget's base is one setting with two meanings: for the drivers it is the connect
timeout; for an HTTPS secret fetch (`timeout-millis`), LDAP and mail it is the read timeout,
which for them also bounds every read after the login.

### A deadline for the whole request

`RequestDeadline.call(Duration.ofMillis(300), () -> ...)` (or `run`) bounds everything inside
it to the time the request has left:

- a borrow from seclume's pool waits at most that long, and a request already past its
  deadline is handed no connection;
- every statement of the four drivers runs with a query timeout of at most that long. When it
  runs out the statement is cancelled through the protocol's own cancellation, and the caller
  gets a `SQLTimeoutException` that names the request's deadline. A statement started after
  the deadline is not sent (`HYT00`).

Nested deadlines keep the earlier one. It is a `ScopedValue`: it holds on the calling thread
and in what it forks with structured concurrency, not in work handed to an ordinary executor.
A new connection's connect and login keep their own timeouts.

## Secrets in columns, not only in the login

**`Sensitive` and `SensitiveParameters`** read a column that holds a secret straight into
native memory, and bind a parameter straight out of it, without either becoming a `String`.
This is for applications that keep API keys, signing keys and refresh tokens in a table,
which until now read every one of them onto the heap. It is proved by a child JVM dumping its
own heap, with a control that must find the value when it is read the ordinary way.

## Field encryption: columns the database cannot read

**`FieldKeys` and `EncryptedColumn`** (`space.seclume.field`, in seclume-core) encrypt a
column's values in the application with AES-256-GCM-SIV, under data keys held in locked
native memory: randomized, or deterministic so that `where ssn = ?`, a unique index and a
join still work. The ciphertext is a binary value any JDBC driver stores, in the same format
on all four databases. Values are written from native memory and read back into it; keys come
from any provider, best as a data key only Vault's transit engine can open
(`provider=vault-transit`) or a cloud KMS (`provider=kms-decrypt`). Rotation runs while the
table is in use. `seclume-jpa` brings JPA converters and a `Sealed` attribute type that stays
ciphertext in the entity; the starter builds the key ring from `seclume.field-encryption.*`. Tested against all four
databases, Vault and OpenBao, with a heap dump that holds neither the value nor the key. The
whole story - modes, keys, rotation, what it does not hide - is in
[ENCRYPTION.md](ENCRYPTION.md).

## Secret memory

A `SecretScope` is native memory that is:

- **locked**, so it is never swapped out;
- **excluded from crash dumps** (`MADV_DONTDUMP` on Linux, `WerRegisterExcludedMemoryBlock`
  on Windows), so a core file or a crash report does not carry the secret to a disk. macOS
  has no way to leave single pages out of a core dump; there, keep core dumps off (the
  default, `ulimit -c 0`);
- **wiped** when it closes.

Locking and dump exclusion are operating system service, and a limit (`RLIMIT_MEMLOCK`,
Windows' 512 excluded blocks) makes them fail. By default that is a warning, once. With
`-Dseclume.mlock.required=true` it is an error instead: a secret whose memory cannot be both
locked and excluded is refused before anything is written into it. `-Dseclume.mlock=false`
switches both off.

On Windows, [VirtualLock](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtuallock)
limits the number of locked pages according to the process's minimum working set.
By default Seclume leaves that limit alone. To allow one increase on Windows
error 1453, set a target such as `-Dseclume.mlock.windowsMinKiB=1024` at JVM
startup. The target must exceed the current minimum and stay below the current
maximum. The change lasts for this process, preserves the maximum and enforcement
flags, and can require additional privileges. Seclume retries the failed lock
once after a successful change. The normal warning or strict refusal still
applies if a page cannot be locked. Size the target for the workload and test
with `-Dseclume.mlock.required=true`.

**A checkpoint image is not a crash dump.** CRaC and SnapStart write the process's memory by
their own means, and dump exclusion is not something to rely on there. What keeps secrets
out of a checkpoint image is `seclume-crac` (see [the pool](#the-pool)): nothing secret is
left in the process when the image is written.

## Native cryptography: which library, on which system

The ephemeral TLS keys (P-256, P-384, X25519, ML-KEM), private keys that sign, native AES-GCM
and PBKDF2 belong to the operating system's cryptography, not to the JVM:

- **Windows:** CNG.
- **64-bit Linux:** OpenSSL 3 or 4, `libcrypto.so.3` and then `libcrypto.so.4`, where the
  dynamic loader finds them.
- **macOS:** OpenSSL 3 or 4 from Homebrew (`brew install openssl@3` or `openssl@4`;
  `/opt/homebrew` on Apple silicon, then `/usr/local`) or MacPorts (`/opt/local/lib`), 3 first
  where both are. macOS has no OpenSSL of its own; its `/usr/lib/libcrypto.dylib` is a
  LibreSSL stub that ends the process that loads it, and seclume never loads it. CI runs the
  native cryptography and TLS tests on macOS on both.

`-Dseclume.crypto.libcrypto=/absolute/path/libcrypto...` names another OpenSSL 3 or 4, on Linux
or macOS. Whatever is loaded must report OpenSSL 3 or later, or it is not used. Where there is
no OpenSSL 3, AES-GCM and PBKDF2 fall back to their constant-time Java versions, and what has
no fallback - the TLS key exchange, signing with a private key - says what it needs.

**PBKDF2 stays in seclume's own code where secret pages are in use** (Linux with `memfd_secret`).
OpenSSL keeps a copy of the password in its HMAC state, in memory of its own, for as long as the
derivation runs. Root can read that memory through `/proc/<pid>/mem`, which secret pages exist to
prevent. The crash job found the password there in 3 of 20 reads during PostgreSQL logins. With secret
pages, the HMAC is seclume's own: the key, its padded blocks, the chaining values and every
intermediate value are in secret pages, and only the compression function is OpenSSL's
(`SHA256_Transform` and its kin), working on that memory. The crash job found nothing in 40 reads, and
logins are as fast as with OpenSSL's PBKDF2.

**The crash job** (`.github/workflows/crash.yml`, weekly and on changes to login and secret code)
covers all four databases.
- **The seclume process is killed in the middle of logins.** Its memory, read 40 times by root, its
  hs_err file, its core dump and its output must not hold the password, in any form a driver could
  leave it in: UTF-8, UTF-16, SQL Server's LOGIN7 scrambling, or XORed into an HMAC key. A positive
  control that holds the password on purpose must be found in memory and in its core dump. The same
  user must not be able to read the process at all.
- **The database server is killed under a client**, in a query and in logins. This must give a
  clean `SQLException` within a minute, no hang, no password in what the client wrote, and a
  working connection once the server is back.

## The pool

`seclume-pool` has no third-party dependency and is fit for virtual threads. It comes with
Micrometer metrics, a health indicator, a statement cache and leak detection. Its timeout
message names the oldest holders. Beyond that, what matters is what a connection brings back:

- **Session state does not go to the next borrower.** An application might run
  `SET app.tenant_id = 42` instead of `set_config(..., true)`. Without a reset, the tenant of
  one request then moves on to the next request on that connection, which is the most common
  way row-level security breaks in practice. The same goes for a `search_path`, a temporary
  table, a MySQL user variable, a session-level advisory lock, or an Oracle client identifier
  or package variable. The pool resets every used Seclume connection, including calls whose
  side effects are hidden inside stored procedures or functions. SQL tracking is diagnostic
  only. Reset failures retire the connection; prepared statement caches are invalidated.

  | | the reset |
  |---|---|
  | PostgreSQL | `DISCARD ALL`, including server and local prepared statement caches |
  | MySQL | `COM_RESET_CONNECTION` |
  | SQL Server | the RESETCONNECTION bit on the next request |
  | Oracle | log off and log in again on the same connection: a new session, the same TCP and TLS connection and server process |

  This adds reset work to each used borrow, made while the connection waits in the pool, not
  by the next borrower. Oracle has no complete reset of its own: neither package
  reinitialisation nor `RESET_STATE` clears the client identifier or `ALTER SESSION`
  settings. A new session clears everything: package state, application contexts, client
  identifier, NLS settings, current schema, roles and temporary table rows
  (`LocalLogInAgainTest`). An open transaction is rolled back first, since a logoff would
  commit it. It costs one login, about 8 ms of which PBKDF2 is most, instead of a new
  connection and server process, which under load ran Oracle out of processes (ORA-12516).
  Kerberos and Windows logins cannot log in again on their connection; those sessions are
  still closed.

  **Oracle: sessions through the login (`sessionUser`).** With `sessionUser=app`, the
  connection logs in as `user` once, and every session on it runs as `app`, opened through
  that login - Oracle's proxy authentication (`ALTER USER app GRANT CONNECT THROUGH login`).
  The reset then logs off the session and opens the next one through the login: a new
  session, cleared as after a login, in one call that carries no credential. The password
  is read for the login and never again (`LocalSessionThroughTest` counts the reads), and
  the reset took 4.2 to 4.8 ms instead of 10 to 10.6 (Oracle Free 23.26, same host, 300
  resets). The server checks the login's session by its id and serial number; nothing of
  the login's key exchange is kept. A `sessionUser` the login may not connect through to is
  refused (`28000`), and nothing ever runs in the login's own session. Off by default. Shown
  with password logins; with Kerberos and Windows logins it also gives those sessions the
  reset, untested so far. Foreign JDBC drivers without `SessionReset` retain JDBC-only cleanup and do not
  receive this isolation guarantee. Migration with `detach()` / `adopt()` preserves the live
  session and its transaction; cleanup occurs only when the adopted borrow is returned.

  **What the Oracle reset costs, and when you see it.** The login starts the moment the
  connection is returned, on a thread of its own, and the pool lends a connection whose login
  is done before one whose is not. So it costs nothing a borrower notices as long as returned
  connections have a few milliseconds before they are wanted again: with requests 10 ms apart
  the median borrow was 0.26 ms against HikariCP's 0.20 ms. It shows when the pool is
  saturated - every connection busy, borrowers waiting for the next one back: 6.5 ms with four
  threads 2 ms apart, 17.4 ms with eight threads and no pause on two cores
  ([BENCHMARKS.md](BENCHMARKS.md)). Most of a login is the client's PBKDF2-SHA512 over the
  password, 4096 rounds as the server asks - about 3 ms of CPU, already through OpenSSL and
  near what the hash allows - and the rest the server making the session. Both are fixed
  costs of a complete reset on Oracle; the only ways round them keep a password-equivalent key
  in the process between logins or leave session state behind, and seclume does neither.

  What helps is room: a pool large enough that a returned connection is not wanted again
  within its login, with `minimum-idle` high enough that the room is there at a burst. Whether
  a pool has it is in `seclume.pool.acquire` ([OBSERVABILITY.md](OBSERVABILITY.md#the-pools-meters)),
  which includes any wait for a login: a p99 in milliseconds on an Oracle pool says the pool
  is too small for its load, not that the database is slow.

- **The tenant on every borrow.** With `PoolSettings.setSessionContext(...)`, or a
  `SeclumeSessionContext` bean in Spring, every borrow gives the connection the context of the
  moment, such as `app.tenant_id` for a row-level security policy, and the reset on return
  takes it off. On PostgreSQL and MySQL it rides with the first statement at no cost. See
  `space.seclume.SessionContext` for where each database keeps it. Under R2DBC the borrowing
  thread is an event loop or a thread of the pool's, so the tenant comes from the Reactor
  context instead: `SeclumeConnectionFactory.withSessionContext(...)`, or a
  `ReactiveSessionContext` bean in Spring.
  **A convenience, not a boundary, on PostgreSQL and MySQL:** the tenant is a session variable
  there (`app.tenant_id`, `@tenant_id`), and any statement of the borrow - an SQL injection
  among them - can set it to another tenant's. SQL Server's is set read-only
  (`sp_set_session_context ..., @read_only = 1`) and cannot be changed within the borrow; Oracle's
  is the client identifier, which a statement can change too. Where a policy must hold against
  the application's own SQL, give each tenant its own database role and log in as it.
- **Another vendor's driver gets a reset of the configuration's choosing.** seclume's drivers
  reset a used session on return; a foreign driver has no such reset, and one borrower's
  `SET ROLE`, settings and temporary tables went to the next. `PoolSettings.setResetSql(...)`
  (`DISCARD ALL`, say) runs on every used connection's return instead; a reset that fails
  closes the connection.
- **Statements left open are closed on return.** Each one is a server cursor on Oracle
  (`ORA-01000` after enough of them) and result memory on the others. They are logged with
  their fingerprint; with `leak-detection-threshold` set, the log also shows where each
  statement was made.
- **What `unwrap` returns belongs to the borrow.** `connection.unwrap(PgConnection.class)` is
  the driver's own connection, not the pool's handle; kept past `close()`, it would run in the
  session of whoever borrows that connection next. Back in the pool, a seclume driver
  connection refuses every call that reaches the server (`08003`). Do not keep it longer than
  the borrow: once the connection is lent again, the driver cannot tell the two apart.
- **Shutting down in order.** On close, as on SIGTERM, nothing new is lent and idle
  connections go at once. Borrowed ones get up to `shutdown-timeout` (10 s) to come back, so
  a running transaction is finished rather than cut. Only stragglers after that are cut, and
  they are named in the log.
- **A login storm does not happen.** After a cold start, or when a database comes back, the pool logs in with
  four connections at a time, doubles that per round while the database answers as fast as usual, and halves
  it when it refuses or slows down. Nothing to configure; where many instances share a small database a limit
  can be set:

  ```properties
  seclume.datasources.main.pool.maximum-concurrent-logins=2
  ```
  ```yaml
  seclume:
    datasources:
      main:
        pool:
          maximum-concurrent-logins: 2
  ```
- **Rotating credentials without an empty pool.** The pool retires a connection before its
  credential expires and opens the replacement first. See [PROVIDERS.md](PROVIDERS.md).
- **A password rotated at its source, taken up on its own.** `pool.watchSecret(provider,
  interval)`, or `seclume.datasources.<name>.pool.secret-watch-interval=30s` in Spring, looks
  at the password's source: a mounted Kubernetes secret, a new Vault version, a replaced file.
  When the password changed, the pool rotates: idle connections go at once, borrowed ones
  when they come back, and new ones use the new password. See
  [Rotation without a restart](#rotation-without-a-restart).
- **Keepalive, at two levels.** Every connection has TCP keepalive on and probes after a
  minute of silence, which keeps an idle pooled connection alive through firewalls, NATs and
  load balancers that forget quiet flows. And the pool reads the server's own idle limit
  (MySQL `wait_timeout`, PostgreSQL `idle_session_timeout`, Oracle `IDLE_TIME`) at its first
  connection. It then keeps idle connections alive at three quarters of that limit, unless a
  shorter `keepaliveTime` is configured.
- **A result limit by default**, for data sources the Spring starter makes. `maxResultBytes`
  is a quarter of the heap, at least 16 and at most 256 MB. A runaway query then fails with an
  exception naming the limit, instead of an `OutOfMemoryError` that takes every other request
  with it. `maxResultBytes` in the URL sets another limit, `maxResultBytes=0` none; a
  `maxResultRows` of the URL's own is a bound on top of the byte limit, not in its place. The
  drivers themselves keep what the URL says.

**Checkpoint and restore (CRaC, Lambda SnapStart).** With Spring Boot and Quarkus, putting
`seclume-crac` on the class path is all it takes: the starter registers the process's part and
every seclume pool in the context, and the Quarkus extension the process's part (its pool is
Agroal). Elsewhere: `seclume-crac` registers a pool so that it
gives up every connection before a checkpoint and logs in afresh after the restore. Without it
CRaC refuses the checkpoint over the pool's open sockets. Any other client on seclume's TLS -
MongoDB, HTTP, Redis - is registered the same way with `SeclumeCrac.register(Suspendable)`
(suspended before, resumed after) or `SeclumeCrac.closeBeforeCheckpoint(client)`; one left
open refuses the checkpoint, naming who opened it. Before the checkpoint it also:

- **waits** until no connection is borrowed and no secret is open, and refuses the checkpoint
  if that does not happen within `seclume.crac.quiesceMillis` (10 s);
- **wipes the cached credentials** - Vault's leased credential, the instance role's AWS keys,
  OAuth access tokens - which are fetched again after the restore;
- **wipes the keys kept for the application's lifetime** - field encryption's data keys and
  every column's and blind index's key derived from them, the subjects' rings, the log
  masker's and the secret watch's keys - which are read or made again at their next use;
- **frees the private keys that can be read again** - a key named by a keySpec (a TLS server's
  or client's, an SSH client's), a service account's from its key file, a JWT or access log
  signing key from its provider - which are read again from their source at the first signature
  after the restore, and must be the same key then; **frees an issued identity's keys** - a
  Vault PKI certificate's, a SPIFFE SVID's, for a database connection or a server - and asks
  Vault or the agent for a new pair at the first use after the restore; and **refuses the
  checkpoint while a private key that cannot be read again is held** - generated, or decoded
  from a provider handed in - naming who made it, since OpenSSL's and CNG's memory is in the
  image like any other;
- **holds new secrets back** from that moment until the restore, so a login that starts in
  between waits instead of landing in the image (`seclume.crac.holdSecrets=false` switches
  this off; `seclume.crac.holdMillis`, 60 s, is the longest a login waits - then it is
  refused, and the hold stays until the restore or the abort, since the image may still be
  being written; `seclume.crac.holdExpiry=release` ends the hold instead, with a warning).
  `seclume-crac/proof/run-hold.sh` shows it on a CRaC JDK with a resource slower than the hold.

After the restore, OpenSSL's random generator is reseeded from the operating system before
any new secret is made: otherwise every instance started from one image would begin with the
same generator state, and draw the same ephemeral key shares. With it the image was searched
and holds no password; `seclume-crac/proof` repeats that search on a CRaC JDK. After the restore
it reseeds OpenSSL's random generator, which makes the TLS key shares and ECDSA nonces: a
snapshot that keeps the process id - a VM snapshot, Lambda SnapStart - would otherwise restore
the generator's state twice and draw the same keys twice. `seclume-crac/proof/run-random.sh`
restores one image twice and compares the bytes drawn (27.11.2026: different with seclume
registered; in a container the pid changes, so OpenSSL also reseeds on its own there).

### Drain: the connections an instance takes with it

`SeclumePool.drain(which)` retires the connections a predicate picks: the free ones at once, the
lent ones when they come back, so no borrower sees a connection close under it. New connections
are not affected; they go where the address sends them. Oracle's Fast Application Notification
uses it (see Oracle only); anything else that learns a server is going away can too. `DrainTest`.

### Lanes: one tenant cannot take the whole pool

A pool shared by tenants, or by a service's web requests and its nightly export, is only as
available as its busiest user lets it be. One slow report can hold every connection while
everybody else waits. `PoolSettings.setLanes(Map.of("report", 3))` gives that lane at most
three connections at once. A borrow beyond that waits, within the connection timeout, for one of
its own lane to come back, even while the pool has others free. The borrower names its lane
with `PoolLane.run("report", ...)`, or `setLane(supplier)` names it, the request's tenant for
instance. `setOtherLaneLimit(n)` gives every lane that is not listed a limit of its own. In
Spring: `seclume.datasources.<name>.pool.lanes.report=3` and `...pool.other-lane-limit=2`.

A wait in a lane is recorded as the JFR event `space.seclume.PoolLaneWait`, with the lane's
name, so a slow request can be told apart from a lane that is full. `lanesInUse()` says what
each lane has borrowed. Without lanes configured, a borrow costs what it did before.
## Several servers, and which one to take

A comma-separated host list fails over while connecting. With `targetServerType`, it also
knows *where* it is going:

```properties
jdbc:seclume:postgresql://db1,db2,db3/app?targetServerType=primary
```

Each server is asked what it is. That takes one statement, and one an ordinary application
account can run. A server of the wrong kind is given back and the next one tried. Without this,
a driver takes whichever node answers first. After a switchover that is a standby: the
connection succeeds and the first write fails, at the moment a cluster is least able to explain
itself. A server that cannot answer is accepted rather than skipped, because refusing to
connect over an unanswered question would turn a working cluster into an outage.

**Or ask the cluster, with `patroni=`.** For a cluster managed by Patroni, the driver asks the
REST API (`/cluster`) where the leader and the replicas are before it connects, instead of
trying hosts until one answers the right way. If no endpoint answers, the URL's hosts are used.
A member is only connected to if it is one of the URL's hosts, or if its address is in a range
named by `patroniHosts=10.0.0.0/24,fd00::/8` (Patroni usually names members by address). An
endpoint without a scheme is asked over `https`. `http://` is used where the URL says so, with a
warning: whoever can write the answer on the way chooses among the URL's servers.

**Aurora, with `aurora=true`.** An Aurora cluster endpoint is a DNS name for the writer. After a
failover it keeps pointing at the old writer for as long as resolvers cache it. Every Aurora
instance knows the whole cluster (`aurora_replica_status()`, `replica_host_status`), so the
driver asks after each login (at most once a second) and remembers the instances. The next
connect tries them directly: the writer first for `targetServerType=primary`, the readers
first for `secondary`, and the cluster endpoint last. Instance names come from the cluster
endpoint in the URL, or from `auroraInstanceHost=?.id.region.rds.amazonaws.com`. The server's
own answer to "what are you" is still checked, so a stale memory costs an attempt and never
sends writes to a reader. PostgreSQL and MySQL. Shown against a stand-in, not a live Aurora
(`seclume-postgresql/proof/aurora.sh`): a primary and a streaming replica with the Aurora
function, the "cluster endpoint" pointing at the primary. The primary is stopped and the
replica promoted. With `aurora=true` the next `primary` connection finds the new writer in
29 ms; without it the connection fails at the dead endpoint. The MySQL side is covered by
unit tests only.

**And the best one first, with `hostSelection=quality`.** Every attempt is measured: connect
time, failures, and the role a server reported. The figures are kept once per process rather
than per URL, so a `DriverManager` user benefits as much as a pool. A server that just failed
is tried last for a back-off period; the rest are tried fastest and most reliable first. A
figure older than a minute is renewed by asking that server again. The default stays the list
as written.

**A primary and a read replica as one data source.** `new ReadWriteSplit(primary, replica)`
sends every connection that is read-only at its first statement to the replica, and everything
else to the primary. That fits `@Transactional(readOnly = true)` without a routing data source
of your own. With `readYourWrites(Duration)` on PostgreSQL and MySQL (GTID mode), a read after a write waits until
the replica has replayed it, or goes to the primary when the replica is too far behind. In Spring:
`seclume.read-write-split.primary`, `.replica` and `.read-your-writes`.

**Testcontainers and Docker Compose.** With `@ServiceConnection` on a database container, or
Spring Boot's Docker Compose support, the starter builds its pool from the container's connection
details. There is nothing to configure in a test.

## Spring Data and JPA

Entities may be shaped any way JPA allows, and are:

- inheritance in all three strategies;
- `@EmbeddedId` and `@IdClass`;
- `@OneToMany`, `@ManyToMany` and `@ElementCollection` with `@OrderBy`;
- `@MapsId`, `@SecondaryTable` and `@NaturalId`;
- every `@GeneratedValue` strategy, `@Version`, auditing, converters and `@Lob`;
- projections, specifications, `@EntityGraph`, `@Lock`, paging and streaming.

This is proven by a running Spring Boot application against all four servers, with
`ddl-auto=validate`, so the schema is compared against the driver's own metadata before a
single test runs. Hibernate, Flyway, Liquibase, jOOQ, MyBatis and Spring Data JDBC are listed
in [FRAMEWORKS.md](FRAMEWORKS.md).

## Jakarta Data

Jakarta Data repositories, as Hibernate's annotation processor implements them, on all four
servers: `@Insert`, `@Update`, `@Delete`, `@Find` and `@Query` over encrypted attributes, a
deterministic attribute found by equality and `in`, and a randomized one through a blind index
with `StringBlindIndex.find` - the candidates the index returns, kept where they match. See
[ENCRYPTION.md](ENCRYPTION.md#jakarta-data-and-blind-indexes).

## Spring Boot: data services from `application.properties`

With `seclume-spring-boot-starter` and the module of the service on the class path, one property
gives Spring Boot seclume's client, and Spring Boot's own configuration steps aside and builds
the rest on it - templates, repositories, listener containers, caches:

| Property | What you get | Built on it by Spring Boot |
|---|---|---|
| `seclume.mongodb.url` | `MongoClient` - seclume's own driver, or the official one on seclume's socket - and the reactive `MongoClient` | Spring Data MongoDB, sync and reactive |
| `seclume.elasticsearch.url` | `Rest5Client` | `ElasticsearchClient`, Spring Data Elasticsearch |
| `seclume.opensearch.url` | `OpenSearchClient` | - |
| `seclume.rabbitmq.url` | Spring AMQP's `CachingConnectionFactory` | `RabbitTemplate`, listener containers, `RabbitAdmin` |
| `seclume.nats.url` | a NATS `Connection` | - |
| `seclume.redis.url` | Spring Data Redis's `LettuceConnectionFactory` (standalone, Sentinel) | `RedisTemplate`, repositories, the cache |

A password in Spring Boot's own settings for the same service - `spring.mongodb.password`,
`spring.elasticsearch.password`, `spring.rabbitmq.password`, `spring.data.redis.password`,
`spring.ldap.password` beside `seclume.ldap.url`, or a
URI with a password in it - stops the application at start: it would be a `String` in the
`Environment` for as long as the application runs, and it would not be used. Jedis is not offered
for Spring Data Redis, which gives Jedis no socket factory; use Lettuce, or `SeclumeRedisSocketFactory`
with Jedis directly.

## R2DBC

`seclume-r2dbc` is an R2DBC driver over the four JDBC drivers, not beside them. Everything
that makes seclume what it is - the protocols, its own TLS, the secret providers, the
password never on the heap, the session reset on every return - is in the JDBC drivers and
the pool, and a reactive application gets all of it. Each connection runs its calls one
after the other, in order, off the application's own threads: a blocked read never holds one
of the few threads a reactive application has. Which thread runs a call is a separate matter.
By default the lanes share up to 128 platform threads (`-Dseclume.r2dbc.platformThreads`),
started on demand and gone after a minute idle; a call that finds every one of them busy runs
on a virtual thread at once instead of waiting, so 128 is no limit on connections at work.
`-Dseclume.r2dbc.platformThreads=0` runs every call on a virtual thread. One connection's
calls may run on different threads from one call to the next, never two at a time.

```
r2dbc:seclume:postgresql://app@db.internal/orders?provider=file&path=/run/secrets/db
```

- **The database's own placeholders**: `$1` on PostgreSQL, `?` on MySQL, `@name` on SQL
  Server, `:name` on Oracle - what each vendor's R2DBC driver takes, so SQL written for one
  of them runs unchanged. String literals, comments and dollar-quoted bodies are left alone.
- **No password in the URL**: `password=` is refused. The secret comes from a provider, as
  everywhere in seclume.
- **Rows as they are asked for**: a result read halfway is left there, and the connection
  carries on.
- **Over the pool**: `SeclumeConnectionFactory.over(pool)`, and with Spring Boot that is the
  application's `ConnectionFactory` as soon as `seclume-r2dbc` is on the class path - over
  the same `seclume.datasources` as the JDBC side, with Spring's `R2dbcTransactionManager`
  and `DatabaseClient` on top. A connection given back is reset like a JDBC one.
- **Transactions, savepoints, isolation, generated keys, batches, BLOB/CLOB, a text of
  several statements** with one result each.
- **Every option of the JDBC driver**, by its name in the URL or as an option of the factory. A
  transaction's `LOCK_WAIT_TIMEOUT` is put back at its end; Oracle has no such setting and refuses it.
- **A statement given up by its caller** runs to its end at the server, and its result is closed.
  `setStatementTimeout` ends it there.
- **A commit that is a rollback fails.** PostgreSQL answers the commit of a transaction in which a
  statement failed with a rollback; the caller gets an `R2dbcRollbackException`.
- **R2DBC's errors**: SQLSTATE classes become `R2dbcBadGrammarException`,
  `R2dbcDataIntegrityViolationException`, `R2dbcTimeoutException` and the rest.

Proven by R2DBC's own conformance suite (`r2dbc-spi-test`, all 34 cases) against each of the
four databases, see [FRAMEWORKS.md](FRAMEWORKS.md). Where a database differs, the case says
how rather than being left out: MySQL refuses a text of several statements on purpose and
Oracle has none, so that case checks the refusal; on Oracle generated keys are asked for by
name, as Oracle requires, and a `NUMBER` is read as the `BigDecimal` it is.

Against r2dbc-postgresql on one connection it is level on `select 1`, 10 % faster on a row
with a bind and 37 % on a thousand rows. Over the pool it is slower, by the session reset
r2dbc-pool does not make - [BENCHMARKS.md](BENCHMARKS.md#r2dbc-on-postgresql-15102026).

## MongoDB

`seclume-mongodb` connects the official MongoDB Java driver (`org.mongodb:mongodb-driver-sync` 5.x)
with the password off the heap:

```java
MongoClient client = SeclumeMongo.client(
        "mongodb://orders@cluster.example.invalid:27017/?authSource=admin&provider=file&path=/run/secrets/mongo");
MongoDatabase db = client.getDatabase("orders");
```

Or on an existing `MongoClientSettings.Builder`:

```java
MongoClientSettings.Builder builder = MongoClientSettings.builder();
SeclumeMongo.configure(builder, url);
MongoClient client = MongoClients.create(builder.build());
```

The official driver given a password keeps it as a `char[]` in its `MongoCredential` and computes
SCRAM on the JVM heap at every connect; over TLS, JSSE copies the plaintext again. Here the driver
is given no credential at all:

- **Pre-authenticated TLS socket:** `SeclumeMongoSocketFactory` opens the connection, runs seclume's
  own TLS 1.3 stack with certificate and host name verification (`tlsRootCert=`, `tlsPin=`), and
  executes SCRAM-SHA-256 (`saslStart`, `saslContinue`) entirely in native memory (`MemorySegment`,
  `space.seclume.internal.Scram`) before handing the already-authenticated socket to the driver.
- **Off-heap secret lifecycle:** The password is read from its `SecretProvider` into a scoped native
  `MemorySegment` and wiped with zeroes immediately after the client proof is calculated. The client
  proof is encoded into BSON binary in native memory and sent over TLS without ever becoming a Java
  `String` or `byte[]`.
- **Driver compatibility:** Standard MongoDB URL parameters (`replicaSet`, multiple hosts, `readPreference`,
  `appName`, `connectTimeoutMS`, `w`, etc.) are preserved and passed to `MongoClientSettings` via
  `applyConnectionString`. The driver issues its subsequent `hello` and commands on the pre-authenticated
  connection without credentials.
- **Strict TLS enforcement:** `tls=false` and `ssl=false` are rejected with `IllegalArgumentException`.
  A password in the URL is strictly refused ("use a provider").
- **Mutual authentication and protocol hardening:**
  - SASLprep is enforced off-heap: passwords with non-ASCII characters are rejected in v1 with a clear
    error message before network traffic.
  - Iteration limits: server-requested iterations below 4096 (RFC 7677) or above 10,000,000 are refused.
  - Server nonce must start with the client nonce.
  - Server signature is verified in constant time in native memory (`Scram.verifyServerFinal`).

Shown against MongoDB 8 (`LocalMongoTlsTest` against `seclume-mongo` with TLS 1.3 requireTLS, and
`ScriptedMongoServerTest` with mock TLS 1.3 fixture):
- Successful SCRAM-SHA-256 authentication and `ping` command execution;
- Both the password and the client proof are proven absent from the JVM heap dump via `NoSecretInHeap.assertAbsent`;
- Refusal on missing SCRAM-SHA-256, low iterations (< 4096, or `seclume.scram.minIterations`), invalid server nonce prefix, wrong server
  signature, premature connection termination, non-ASCII password, and TLS host name mismatch.

The login is part of connecting: the connect timeout bounds TLS and SCRAM, so a server that
answers TCP and then says nothing does not hold the connection. Only SCRAM-SHA-256 is used -
a user the server offers SCRAM-SHA-1 alone is refused, never logged in with the weaker one.
The reactive driver (Netty, `SSLEngine`) is not covered yet.

### seclume's own MongoDB driver (`seclume-mongodb-driver`)

A driver of its own, from the socket to the API: `SeclumeMongoClients.create(url)` returns a
`com.mongodb.client.MongoClient` (the official sync API, `mongodb-driver-sync` 5.13), with
`org.mongodb:bson` and the application's `CodecRegistry` for documents, POJOs and records.
The URL is the same as above.

- **There so far:** `insertOne`/`insertMany` (in batches within the server's limits, the
  documents as an OP_MSG document sequence), `find` with all its options, cursors with
  `getMore` and `killCursors` on an early close, `first` in one batch without a cursor,
  `countDocuments`, `estimatedDocumentCount`, `distinct`, `aggregate` (with `$out`/`$merge`
  and database-level pipelines), `updateOne`/`updateMany` (operators and pipelines),
  `replaceOne`, `deleteOne`/`deleteMany`, `findOneAndUpdate`/`Replace`/`Delete`, the
  collection's `bulkWrite`, indexes, `createCollection`, `createView`, `listCollections`,
  `listDatabases`, `runCommand`, `explain`, read and write concerns.
- **Errors as the official driver raises them:** `MongoCommandException`,
  `MongoWriteException`, `MongoWriteConcernException`, `MongoBulkWriteException` with what got
  through. `LocalSameAsOfficialTest` runs the same operations through both drivers against the
  same server and compares every result and every refusal.
- **Replica sets and mongos:** the set is found from any one member and followed by a
  monitor (`hello` every `heartbeatFrequencyMS`); reads go where the read preference chooses,
  tags and staleness included, within the latency window; a primary that steps down is noticed
  from the error and from `topologyVersion`, and writes go on once the next one is elected.
- **Sessions and transactions:** `startSession`, causal consistency (a secondary read waits
  for the session's own write), `startTransaction`/`commitTransaction`/`abortTransaction`,
  `withTransaction` with its retries, and a session closed with a transaction open aborts it.
  Server sessions are pooled and ended on close.
- **Retryable writes and reads:** a single-document write gets a `txnNumber` and is sent once
  more after a dropped connection or an error the server labels `RetryableWriteError`; the
  server applies it once (`LocalReplicaSetTest`, with the server's `failCommand` fail point).
- **Nothing of one borrower reaches the next:** a pooled connection is not logged in again or
  out through `runCommand` (`saslStart`, `authenticate`, `logout` are refused - the login is
  seclume's); a cursor left open in a session is killed when the session ends, since the
  pooled server session goes on under the same `lsid`; a reused server session starts without
  the last transaction; `maxIdleTimeMS` and `maxLifeTimeMS` retire connections
  (`LocalNothingCarriesOverTest`).
- **Change streams:** `watch` on a collection, a database or the whole deployment, with
  `resumeAfter`, `startAfter`, `startAtOperationTime`, `fullDocument` and pre-images; a stream
  resumes by itself after a network error or an error the server labels resumable, from the
  last resume token it handed out (`postBatchResumeToken` included).
- **The client-level `bulkWrite`** (MongoDB 8): writes to several collections in one
  command, ordered or not, with per-write results when asked for and what got through when
  something fails.
- **Snapshot sessions:** every read in the session sees the data as of the first read's
  `atClusterTime`.
- **Unacknowledged writes (`w: 0`):** sent with `moreToCome` - the server does not answer -
  and refused in a session or a transaction, where they would make no sense.
- **Client-side operation timeouts (`timeoutMS`):** one deadline per operation, on the
  client, the database, the collection or the session; the server is told what is left
  (`maxTimeMS`, less the round trip), and retries, server selection and a pooled connection
  all count against it. Cursors in both of the specification's modes, `CURSOR_LIFETIME` and
  `ITERATION`. Expiry is a `MongoOperationTimeoutException`.
- **`mongodb+srv://`:** the hosts from the SRV record (only under the name's own domain),
  the options from the TXT record (only `replicaSet`, `authSource` and `loadBalanced`, as the
  specification allows); TLS is on regardless.
- **Compression:** `compressors=zlib,snappy,zstd` (the first the server agrees to is used),
  `zlibCompressionLevel`; snappy and zstd through aircompressor, Java without a native library,
  an optional dependency as in the official driver. The replies are
  decompressed with their announced size checked first.
- **Logins besides SCRAM-SHA-256:** `MONGODB-X509` with a client certificate from seclume's
  client identities (the key never on the heap); `MONGODB-AWS` with the workload's role
  (`credentials=instance|container|web-identity`) or an access key from a secret provider,
  signed with SigV4 off the heap; `MONGODB-OIDC` with a token from any secret provider
  (`token-provider=...`), the Kubernetes service account (`ENVIRONMENT:k8s`, with
  `-Dseclume.secret.providers=file`), an Azure
  managed identity (`ENVIRONMENT:azure`, the user as its client id) or a Google service
  account's identity token (`ENVIRONMENT:gcp`), both for the cluster's `TOKEN_RESOURCE` and read
  from the metadata service into native memory; logged in again when the server says the token
  expired.
- **A session carried on by another client** (`SeclumeSessions`): `handOff(session)` lets
  go of a session without ending it and returns its state - the `lsid`, the transaction's
  number, state and options, the causal-consistency times; no credential and no key.
  `takeUp(client, state)` in another process, logged in as the same user, carries the open
  transaction on and commits it.
- **Spring Data MongoDB:** a Spring Boot application gets seclume's client as its
  `MongoClient` bean; repositories, `MongoTemplate` and `@Transactional` run on it, with the
  MongoDB driver version Spring Boot manages (FRAMEWORKS.md).
- **Behind a load balancer** (`loadBalanced=true`, also from a TXT record): mongos routers
  behind one address, as Atlas serverless and private endpoints put them. Nothing is
  monitored; each command borrows a connection, and a cursor or a transaction keeps the one
  it began on until it ends - the router behind it is the only one that knows it. A router
  that does not answer `hello` with a `serviceId` is refused, and a network error distrusts
  only the connections to the same router. Tested against two mongos behind HAProxy, with a
  control that shows the cursors and transactions failing without the pinning.
- **Atlas Search indexes:** `createSearchIndex(es)`, `updateSearchIndex`, `dropSearchIndex`,
  `listSearchIndexes` - the index management specification's commands, for Atlas or a server
  with mongot beside it; checked against the official driver for the same server answers.
- **GridFS:** the official driver's `GridFSBuckets.create(database)` runs on seclume's
  database - upload, download, streams, find, rename, delete - checked against the official
  client's buckets byte for byte.
- `mapReduce` is not offered (deprecated by MongoDB).
- **An APM agent in the process** (`ApmAgentHeapDumpTest`): the OpenTelemetry Java agent with
  its MongoDB instrumentation records the commands of both drivers, and the heap dump of that
  JVM does not hold the password. The control - the official driver given the password itself,
  under the same agent - is found by the same search.
- **The reply parser is strict and fuzzed** (`OpMsgFuzzTest`): it checks every length in a
  reply's documents before the bson library reads them, whose reader allocated whatever a
  length announced.

### The reactive API (`seclume-mongodb-driver`)

`SeclumeMongoReactiveClients.create(url)` returns a
`com.mongodb.reactivestreams.client.MongoClient` (the official Reactive Streams API,
`mongodb-driver-reactivestreams` 5.x) over seclume's own driver: each publisher runs the
blocking operation on a virtual thread once it is subscribed to and asked for something,
and hands documents on only as they are asked for. A cancel ends the operation and closes
its cursor. The publishers pass the Reactive Streams TCK (`PublishersTckTest`); Spring Data
MongoDB reactive - `ReactiveMongoRepository`, `ReactiveMongoTemplate`, transactions through
`ReactiveMongoTransactionManager`, change streams - runs on it (FRAMEWORKS.md).

## Reports: JasperReports, embedded

JasperReports needs nothing of its own: it fills a report from a `java.sql.Connection`, and a
seclume connection is one. Hand it over directly:

```java
try (Connection connection = pool.getConnection()) {       // a SeclumePool, or any seclume DataSource
    JasperPrint print = JasperFillManager.fillReport(report, parameters, connection);
}
```

**Not through JasperReports' JDBC data adapters** (`.jrdax`, `JdbcDataAdapter`). They keep
the password as a `String` and pass it as the connection property `password` - the heap copy
seclume exists to avoid, and a property seclume refuses. A `DataSource` in your application,
a connection per fill, and the adapter left out: that is the whole integration.

`seclume-jasperreports-proof` fills three reports over a pooled seclume connection, keeps the
pool open, dumps the heap and searches it for the password - with a negative control that
puts the password into a report parameter and must be found. JasperReports is LGPL-3.0; it is
a test dependency of that module only, which is neither installed nor published, and no
seclume artifact depends on it.

## Quarkus

`seclume-quarkus` makes the four drivers Quarkus datasource kinds for Agroal:

```properties
# or seclume-mysql, -sqlserver, -oracle
quarkus.datasource.db-kind=seclume-postgresql
quarkus.datasource.jdbc.url=jdbc:seclume:postgresql://db/app?user=app&provider=file&path=/run/secrets/db
```

The secret is named in the URL and read by the driver into native memory at each login.
**`quarkus.datasource.password` fails the build** for a seclume datasource: Agroal would keep
it as a `String` for the life of the application, in every heap dump. The build error names
the property and the URL option to use instead. Named datasources work the same way
(`quarkus.datasource."orders".db-kind=...`). The password is a runtime property, so the same
check runs again at the start, for what only the running application sees:
`QUARKUS_DATASOURCE_PASSWORD` in the environment, `QUARKUS_DATASOURCE__ORDERS__PASSWORD`, a
`config/application.properties` beside the jar.

Shown in JVM mode against all four servers in one application
(`DatasourceTest`): each logs in, and afterwards a heap dump of the application holds none
of the four passwords.

**And as a native image.** `seclume-quarkus/native-it` is the same application as a
`@QuarkusMain`, built with GraalVM 25 (`native.sh` beside it builds and runs it on any Linux
machine with podman). The binary logs in to all four, dumps its own heap, and a search in a
separate process finds none of the four passwords in the dump. As a control, the same search
finds the user name. The extension has the library's classes initialised when the image
runs: Quarkus initialises at build time by default, and the first native build failed on
exactly that, trying to open Windows' `bcrypt.dll` on the Linux build machine.

## Micronaut

`seclume-micronaut` gives a Micronaut application seclume's pool and drivers, and the field
encryption key ring, from its configuration alone:

```yaml
seclume:
  datasources:
    default:                      # the primary DataSource
      url: jdbc:seclume:postgresql://db/app?user=app&provider=file&path=/run/secrets/db
      pool:
        maximum-pool-size: 10
        connection-timeout: 30s
    orders:                       # @Named("orders")
      url: jdbc:seclume:sqlserver://mssql:1433/orders?user=orders&provider=vault&...
  field-encryption:
    keys:
      1:
        uri: kms-decrypt?kms=aws-kms&key=alias/orders&region=eu-central-1&credentials=web-identity
    primary: 1
```

Each `seclume.datasources.<name>` is a `SeclumePool` bean and a `javax.sql.DataSource` bean,
qualified by its name, closed with the context. With Micronaut Data on the class path the
`DataSource` bean is Micronaut's proxy of the pool, whose connections are those of Micronaut's
transactions; Micronaut Data wraps every bean that is a `DataSource` by its class, and a listener
takes the pool back out of the `SeclumePool` bean, so that one stays the pool
(`dataSource.unwrap(SeclumePool.class)` gives it too). Micronaut Data's own settings for the pool
stay where Micronaut Data reads them: `datasources.default.dialect: POSTGRES` for the pool named
`default`. The `pool` keys are `PoolConfiguration`'s,
the same for every framework. The URL names where the secret comes from and the driver reads it into native
memory at each login. The key ring is built when the application starts - a key that cannot be
read stops it - installed for the JPA converters, injectable as `FieldKeys`, and wiped when the
context closes.

**A password in the configuration stops the start**: `datasources.<name>.password` - or one
among the data source's further keys, `data-source-properties.password` - beside a seclume URL
(Micronaut's Hikari would keep it as a `String` for the life of the application),
`seclume.datasources.<name>.password`, or a URL with `password=` in it; as properties and as
environment variables (`DATASOURCES_DEFAULT_PASSWORD`). The message names the property and what
to write instead, never the value.

Tested in an application context with a stub driver - named and primary pools, every pool
setting, a wrong one, the key ring built, installed and wiped, an unreadable key, the password
refusals (`SeclumeMicronautTest`) - and against CI's PostgreSQL: the application logs in, and a
heap dump afterwards holds no byte of the password (`LocalMicronautPostgresTest`), and a
Micronaut Data JDBC repository saves, queries and runs transactions on the pool
(`LocalMicronautDataPostgresTest`).

## Helidon

`seclume-helidon` reads the same keys as `seclume-micronaut`, for Helidon SE and MP:

```properties
seclume.datasources.default.url=jdbc:seclume:postgresql://db/app?user=app&provider=file&path=/run/secrets/db
seclume.datasources.default.pool.maximum-pool-size=10
seclume.datasources.orders.url=jdbc:seclume:oracle://ora:1521/ORDERS?user=orders&provider=vault&...
seclume.field-encryption.keys.1.uri=vault-transit?address=https://vault:8200&key-name=field-data&...
```

- **Helidon SE:** `SeclumeHelidon.create(Config.create())` makes a `SeclumePool` per data
  source and builds and installs the key ring; `close()` closes the pools and wipes the ring.
- **Helidon MP:** `SeclumeCdiExtension` - registered as a CDI extension, so on the class path is
  enough - makes each data source a `DataSource` bean `@Named("<name>")` and
  `@SeclumeDataSource("<name>")`, only `default` also `@Default` (CDI would give a bean with
  nothing but `@Named` the default qualifier as well), and the ring a `FieldKeys` bean, built and installed when the container starts and
  wiped when it stops. MicroProfile Config is read, so `application.yaml`,
  `microprofile-config.properties` and the environment all work.

A password stops the start on both: `seclume.datasources.<name>.password`, Helidon's own
`javax.sql.DataSource.<name>.dataSource.password` beside a seclume URL, or `password=` in the
URL - a deployment error in MP; as environment variables too
(`JAVAX_SQL_DATASOURCE_APP_DATASOURCE_PASSWORD`). Tested with a stub driver on both, the CDI extension inside a real
Helidon MP container (`SeclumeSettingsTest`, `SeclumeHelidonTest`, `SeclumeCdiExtensionTest`,
`SeclumeCdiExtensionOnceTest`),
and against CI's PostgreSQL with a heap dump afterwards (`LocalHelidonPostgresTest`).

## Kafka

`seclume-messaging` (package `space.seclume.kafka`) is SASL/SCRAM for the Kafka client with the password off the heap. The JAAS
configuration names where the password comes from instead of the password:

```properties
security.protocol=SASL_SSL
sasl.mechanism=SCRAM-SHA-512
sasl.jaas.config=space.seclume.kafka.SeclumeScramLoginModule required     username="orders" provider="file" path="/run/secrets/kafka";
```

The options besides `username` are a secret provider's settings, the same ones a seclume
JDBC URL takes (`file`, `vault`, `aws-secrets-manager`, ...). With Kafka's own
`ScramLoginModule` the password sits in `sasl.jaas.config` as a `String`, is copied into the
JAAS subject, and becomes a `char[]` at every login: three copies for the life of the
application. Here the SCRAM client (SHA-256 and SHA-512, the latter being what Amazon MSK uses)
reads the secret into native memory when the broker's first message has arrived, turns it
into the proof, and wipes it before the proof leaves. It is read again at every login, so a
rotated password needs no restart. `password=` in the configuration is refused.

It plugs in through the JDK's SASL interfaces, not Kafka's internals: Kafka's own login module
keeps working beside it in the same JVM, for the logins configured with it. Spring Boot needs
nothing extra, `spring.kafka.properties.sasl.jaas.config` carries the line above.

Shown against Kafka's own SCRAM server in process (both mechanisms, a wrong password, a server
that does not know the password) and against a real broker (`LocalKafkaScramTest`, broker from
`seclume-messaging/proof/kafka/broker.sh`): a producer and a consumer with both mechanisms, a wrong
password refused, and afterwards a heap dump of the test JVM holds no copy of the password.
The same check against Kafka's own login module finds it. Delegation tokens (`tokenauth`) are
not covered: they are secrets Kafka hands out itself.

### PLAIN and OAUTHBEARER

PLAIN sends the password itself, and OAUTHBEARER the token itself, so for these two the secret
has to reach the wire. With Kafka's own modules it passes through Kafka's request buffer and
then the JDK's TLS engine on the way, heap buffers that are never wiped. `seclume-messaging` puts
Kafka's TLS on seclume's own TLS 1.3 stack and gives Kafka a placeholder instead of the secret.
As the SaslAuthenticate request is encrypted, the engine writes the secret in the placeholder's
place from native memory, along with the two lengths that follow from it. It does so only for a
broker in the domains of `bootstrap.servers`, or under a suffix in
`seclume.kafka.allowed-brokers`: the cluster's metadata names every broker the client then logs
in to, and one announced elsewhere gets no password or token.

```properties
security.protocol=SASL_SSL
ssl.engine.factory.class=space.seclume.kafka.SeclumeSslEngineFactory
ssl.truststore.type=PEM
ssl.truststore.location=/etc/kafka/ca.pem
sasl.mechanism=PLAIN
sasl.jaas.config=space.seclume.kafka.SeclumePlainLoginModule required \
    username="orders" provider="file" path="/run/secrets/kafka";
```

```properties
sasl.mechanism=OAUTHBEARER
sasl.jaas.config=space.seclume.kafka.SeclumeOAuthBearerLoginModule required \
    token-url="https://login.example.com/oauth2/token" client-id="orders" scope="kafka" \
    provider="file" path="/run/secrets/client-secret";
```

- **PLAIN** (Confluent Cloud's API key and secret): the password is read from its provider at
  every login.
- **OAUTHBEARER** has two token sources. With `token-url`, it uses the OAuth 2.0 client
  credentials grant of `seclume-http` (same options as `auth=oauth2`; the client secret and
  the token stay in native memory, and the token is fetched again before it expires). Without
  it, the provider names the token itself: a file another process keeps fresh,
  `azure-managed-identity`, or `gcp-metadata`. `extension_<name>="..."` options go to the
  broker as SASL extensions, for example Confluent Cloud's `logicalCluster` and
  `identityPoolId`.
- **The engine factory**, `SeclumeSslEngineFactory`, always checks the broker's certificate and
  host name. It trusts `ssl.truststore.location` (PEM, JKS or PKCS12) or
  `ssl.truststore.certificates` if one is set, and otherwise the JVM's store;
  `seclume.tls.pin=sha256/...` pins the broker's key. It speaks TLS 1.3, and TLS 1.2 with a
  broker that has nothing newer; `ssl.enabled.protocols=TLSv1.3` keeps it to the first, and
  `ssl.cipher.suites` is kept to as well.
  - Turning host name verification off (`ssl.endpoint.identification.algorithm=`) is refused.
  - Client certificates (`ssl.keystore.*`) are refused.
  - SCRAM also works over this engine.
- **Without the engine** (`SASL_PLAINTEXT`, or the JDK's engine), the PLAIN and OAUTHBEARER
  modules refuse to log in rather than send the secret some other way.

Shown in three ways:
- **Kafka's own classes** (`SaslAuthenticateRewriterTest`): Kafka serialises the request in
  every SaslAuthenticate version, the rewrite runs, and Kafka parses it back. The secret sits
  where the placeholder was, and the frame and varint lengths agree, including a token long
  enough to push the varint to a second byte.
- **A real broker** on SASL_SSL (`LocalKafkaSaslSslTest`, broker 4.1 from `proof/broker.sh`):
  PLAIN, OAUTHBEARER and SCRAM each produce and consume, a wrong password is refused by the
  broker, and a broker whose CA is not named is refused by the client. The heap dump holds
  neither the password nor the token.
- **The control** (`-Dseclume.kafka.control=true`): the same search finds the password with
  Kafka's own `PlainLoginModule` on the JDK's TLS.

## Redis

`seclume-messaging` (package `space.seclume.redis`) is a socket factory for Jedis that hands over a connection which is already
logged in:

```java
JedisSocketFactory sockets = SeclumeRedisSocketFactory.of(
        "rediss://cache:6380?user=orders&provider=file&path=/run/secrets/redis");
try (Jedis jedis = new Jedis(sockets)) { ... }
RedisClient pooled = RedisClient.builder().connectionProvider(new PooledConnectionProvider(
        new ConnectionFactory(sockets, DefaultJedisClientConfig.builder().build()))).build();
```

Jedis given a password keeps it as a `String` in its client configuration and writes `AUTH`
from a heap buffer at every connect. Here Jedis gets no password. The factory opens the
connection, sends `AUTH user password` from native memory, reads `+OK` and hands Jedis the
socket. `rediss://` encrypts with seclume's own TLS 1.3 stack, with the certificate and host
name checked (`tlsRootCert=`, `tlsPin=`). It does not use the JDK's TLS, because `AUTH` would
then pass through JSSE's heap buffers. A server without TLS 1.3 gets the small TLS 1.2 profile
([TLS.md](TLS.md)); `-Dseclume.tls.tls12=false` refuses it. A password in the URL is refused.

Shown against Redis 8 (`LocalRedisTest`, server from `seclume-messaging/proof/redis/redis.sh`): an ACL
user over plain TCP and over TLS 1.3 with a CA of its own, one connection and a pool, a wrong
password refused, a certificate the JVM does not trust refused. Afterwards the heap dump of
the test JVM holds no copy of the password. Jedis configured the ordinary way leaves it there,
and the same check finds it.

### Lettuce

```java
// Standalone:
RedisClient redis = SeclumeLettuce.client(
        "rediss://cache:6380?user=orders&provider=file&path=/run/secrets/redis");
try (StatefulRedisConnection<String, String> connection = redis.connect()) { ... }
redis.shutdown();                      // shuts down its client resources as well

// Sentinel (and optional sentinelUser= / sentinel-provider= when Sentinel itself takes a login):
RedisClient sentinel = SeclumeLettuce.client(
        "rediss-sentinel://s1:26379,s2:26379?sentinelMasterId=mymaster"
        + "&user=orders&provider=file&path=/run/secrets/redis");

// Cluster:
RedisClusterClient cluster = SeclumeLettuce.clusterClient(
        "rediss://node-1:6379,node-2:6379?user=orders&provider=file&path=/run/secrets/redis");
```

Lettuce given a password keeps it as a `char[]` in its credentials and encodes it into a Netty
buffer for `AUTH` or `HELLO` at every connect and reconnect. Over TLS, the JDK's engine or
OpenSSL's then copies it once more. `SeclumeLettuce` gives Lettuce a random placeholder instead.
The password is read from its provider into native memory for each of those commands and
written in the placeholder's place, together with its RESP length, just before it leaves:

- over `rediss://` and `rediss-sentinel://`, by a Netty `SslHandler` on seclume's own TLS 1.3
  engine, put in front of the socket as the channel connects to its target node. Lettuce itself
  sees a plain connection. Each node's engine checks that node's own certificate and host name or
  IP address (`tlsRootCert=`, `tlsPin=`) — whether it is a seed node, a cluster shard discovered
  on topology refresh or redirect, a Sentinel, or the master Sentinel resolves — and puts the
  password into the cipher from native memory: for the URL's hosts and those `cluster-hosts=` or
  `master-hosts=` allow (a host, an IP, a `.suffix`, `*` for any). A node discovery names beyond
  them gets the placeholder, and a forged redirect gets no password.
- over `redis://` and `redis-sentinel://`, by the first handler before the socket, which hands the
  socket a direct buffer over the native memory and wipes it once the socket has taken it. A
  Redis Cluster over plain `redis://` is refused unless the URL says `allow-plain-discovery=true`:
  its nodes come from `CLUSTER SLOTS` and `MOVED` answers that anybody on the way can write, and
  with no certificate to check, the data would go where they say.

Only into the password argument of `AUTH` or `HELLO ... AUTH`: the rewriter follows the RESP
commands from the connection's first byte, and a placeholder anywhere else - a value an
application stores, which a heap dump could have handed to whoever chose it - is sent as it is.

When Sentinel nodes take a login of their own, `sentinelUser=` and `sentinel-provider=` (with
`sentinel-path=`, and so on) supply Sentinel's credentials through a second placeholder, also off
the heap.

Shown against Redis 8 (`LocalLettuceTest`) and multi-node TLS 1.3 Cluster and Sentinel topologies
(`SeclumeLettuceTopologyTest`):

- plain TCP and TLS 1.3 both log in over RESP3's `HELLO`;
- Cluster shards and Sentinel-resolved masters whose certificates carry their own host name or IP
  are verified per node, while a discovered shard or master presenting another node's certificate
  is refused before any password is sent;
- when the server kills the connection, Lettuce reconnects and logs in again through the same
  path;
- a wrong password is refused, and so is a server the JVM does not trust;
- the heap dump holds no copy of the Redis or Sentinel password.

With `-Dseclume.redis.control=true`, Lettuce is given the password itself, and the same search
finds it.

## Mail

`seclume-protocols` (package `space.seclume.mail`) sends over SMTP and reads over IMAP and POP3 with the password or the OAuth
token off the heap. For Jakarta Mail, and so for Spring's `JavaMailSenderImpl`, Spring
Integration's mail adapters and Camel, it is one session:

```java
Session session = SeclumeMail.session(
        "smtps://mail.example.com?user=reports&provider=file&path=/run/secrets/mail",
        "imaps://mail.example.com?user=reports&provider=file&path=/run/secrets/mail");

Transport.send(message);                        // smtps, logged in by seclume
Store store = session.getStore();               // imaps
store.connect();                                // no user, no password
Folder inbox = store.getFolder("INBOX");

sender.setSession(session);                     // Spring: no host, no user, no password

// Microsoft 365 with the machine's identity - no stored credential at all
"imaps://outlook.office365.com?user=reports@example.com&auth=xoauth2"
        + "&provider=azure-managed-identity&resource=https://outlook.office365.com"
```

With Spring Boot and `seclume-spring-boot-starter` it is two lines of `application.properties`
and no code: they make the `Session` and a `JavaMailSender` on it, and Boot's own mail sender
steps aside. `spring.mail.properties.*` still reach the session, and `spring.mail.password` is
refused, since it would sit in the `Environment` as a `String` and not be used.

```properties
seclume.mail.send=smtps://mail.example.com?user=reports&provider=file&path=/run/secrets/mail
seclume.mail.read=imaps://mail.example.com?user=reports&provider=file&path=/run/secrets/mail
```

In that session `smtp`, `imap` and `pop3` (and `smtps`, `imaps`, `pop3s`) are served by
seclume under their usual names. Nothing is registered globally: every other session in the
JVM is Jakarta Mail's as before. Without Jakarta Mail, `SeclumeMail.of(url).send(...)` sends
a message and `SeclumeMail.of(url).store()` opens a mailbox.

Jakarta Mail given a password keeps it as a `String` in its `Session` and builds the base64
login argument as another one, and JSSE encrypts it from heap buffers. Here Jakarta Mail gets
no password, and a password handed to it is refused. seclume logs in itself, the argument
built and base64-encoded in native memory and written to its own TLS 1.3 stack:

| Protocol | Logins | TLS |
|---|---|---|
| SMTP | `AUTH PLAIN`, `LOGIN`, `XOAUTH2` | `smtp://` STARTTLS, `smtps://` implicit |
| IMAP | `AUTHENTICATE PLAIN`, `XOAUTH2` (SASL-IR or not), `LOGIN` with the password as a literal | `imap://` STARTTLS, `imaps://` implicit |
| POP3 | `AUTH PLAIN`, `XOAUTH2`, `USER`/`PASS` | `pop3://` STLS, `pop3s://` implicit |

Left out, `auth=` picks PLAIN where the server offers it and the protocol's own login
otherwise; XOAUTH2 is used only when named. A server without STARTTLS is refused, and so are
bytes it sends after its STARTTLS reply and before the handshake: anyone on the path could
have injected them. `tls=none` exists for an SMTP relay without login and never logs in, since
a credential is never sent in the clear. The secret providers are the JDBC drivers': a file,
Vault, a cloud secret manager, or an OAuth token from the machine's Azure or GCP identity.

**Reading.** Folders, search, fetching and flags are Angus Mail's IMAP and POP3 stores,
unchanged, on a socket seclume has already connected, encrypted and logged in. IMAP has a word
for that: the store is greeted with `PREAUTH` and skips its login. POP3 does not, so the
session has the store log in with `USER` and `PASS` alone, and the socket answers both itself.
They carry a placeholder, not the password, and never reach the server. Each connection
Angus opens, pooled ones included, is logged in the same way.

**What is not off the heap: the mail.** Subject, addresses and bodies are the application's
data, written or read by the application. This is the same line the JDBC drivers draw: the
password is not a `String`, the rows are. MIME is Jakarta Mail's.

Shown by `NoCredentialOnTheHeapTest`: SMTP, IMAP and POP3 servers in a JVM of their own make
up a password and a token and write them, and the base64 forms they take on the wire, to
files. This JVM sends with PLAIN, LOGIN and XOAUTH2, reads over IMAP with AUTHENTICATE PLAIN,
LOGIN and XOAUTH2 and over POP3 with USER/PASS and XOAUTH2, alone and through Jakarta Mail.
Then it dumps its heap and searches it for all five: none is found. As a control, the PLAIN
argument read into a `String` on purpose is found. The protocols themselves (every login,
dot-stuffing, partial deliveries, a wrong certificate, the STARTTLS injection, reading a
mailbox through Jakarta Mail, Spring's `JavaMailSenderImpl`) are covered by
`SmtpConnectionTest`, `MailboxLoginTest`, `SeclumeTransportTest`, `SeclumeStoreTest` and
`SpringJavaMailSenderTest`.

## HTTPS APIs

`seclume-http` calls REST APIs with the API key, bearer token or Basic password off the heap:
Elasticsearch and OpenSearch, payment providers, AI APIs, an internal service. On its own, or
below Spring's `RestClient` and `RestTemplate` as their request factory:

```java
SeclumeHttp api = SeclumeHttp.of(
        "https://api.example.com/v1?provider=file&path=/run/secrets/api-token");   // Bearer

RestClient rest = RestClient.builder()
        .requestFactory(new SeclumeHttpRequestFactory(api))
        .baseUrl("https://api.example.com/v1")
        .build();
Order order = rest.get().uri("/orders/{id}", 42).retrieve().body(Order.class);

// Elasticsearch with an API key, from Vault
"https://search.internal:9200?auth=header&header=Authorization&prefix=ApiKey%20&provider=vault&..."
// Basic
"https://registry.internal?auth=basic&user=deploy&provider=file&path=/run/secrets/registry"
// a header of the API's own
"https://api.example.com?auth=header&header=X-Api-Key&provider=..."
```

With Spring Boot and `seclume-spring-boot-starter`, `application.properties` is enough, for as
many APIs as needed. Each has its own server and its own secret:

```properties
seclume.http.clients.payments.url=https://api.payments.example/v2?provider=file&path=/run/secrets/payments
seclume.http.clients.search.url=https://search.internal:9200?auth=header&header=Authorization&prefix=ApiKey%20&provider=vault&...
# optional: an @HttpExchange interface
seclume.http.clients.search.interface=com.example.SearchApi
```

```java
Checkout(@Qualifier("payments") RestClient payments, SearchApi search) { ... }
```

Every name becomes a `RestClient` bean of that name, with the URL's origin and path as its base
URL. With `interface=`, it also becomes an `@HttpExchange` client that can be injected by its
type. Where Boot's `RestClient.Builder` is present, each client starts from it, so message
converters, customizers and observation apply as usual. A client never sends its secret to
another client's server.

The usual way, a token set with `setBearerAuth`, a default header or an interceptor, is a
`String` for as long as the client lives, and JSSE encrypts it from heap buffers again with
every request. Here the application never sets it. For each request the client reads the
secret from the provider, builds the header line in native memory (for Basic, the base64 of
`user:password` as well) and writes it into seclume's own TLS 1.3. After that it is wiped. A
rotated key takes effect with the next request. Providers that fetch over the network (Vault,
the cloud secret managers, a managed identity) keep their own native cache, so they are not
asked on every request.

**OAuth 2.0 client credentials** (Entra ID, Keycloak, Okta, Auth0): with `auth=oauth2` the
client fetches an access token from the token endpoint and sends it as a bearer token:

```properties
seclume.http.clients.graph.url=https://graph.microsoft.com/v1.0?auth=oauth2\
  &token-url=https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token\
  &client-id=<app id>&scope=https://graph.microsoft.com/.default\
  &provider=vault&...
```

Usually both secrets stay on the heap: the client secret as a `String` in the client
registration, and the access token in the cache of authorized clients. Here the client secret
goes from its provider into the token request in native memory. It is form-encoded there, and
base64-encoded for `client-auth=basic` (the default; `post` puts it in the form). Even the
request's `Content-Length` is written there when the secret is in the body, since it would give
away the secret's length. The token endpoint's answer is decrypted by seclume's TLS into native
memory and parsed there. The access token is kept in a locked native segment and written into
each request. It is renewed before it expires (`expires_in`, as a number or as the string older
Entra ID sends), and at once when the API answers 401; the request is then sent again, once.
`scope=`, `resource=` (Entra ID v1, AD FS) and `audience=` (Auth0) are sent when given.
`token-tlsPin=` or `token-tlsRootCert=` apply to the token endpoint, which is usually another
server than the API. A refusal from the token endpoint comes back with its `error` and
`error_description`, for example `invalid_client: AADSTS7000215 ...`.

**Without any client secret: `client-auth=private_key_jwt`** (RFC 7523). The application
signs a short JWT with its private key instead: five minutes, for this token endpoint only,
never twice (`jti`). The key is decoded and held by OpenSSL, never by the JVM (see
[Signing keys](#signing-keys-jwt-and-webhooks)). `assertion-alg=` (RS256 by default; PS256,
ES256 ...), `assertion-kid=`, and `assertion-certificate=` for the certificate whose
SHA-256 thumbprint goes into the header as `x5t#S256` (the SHA-1 `x5t` is not sent). With it, the Entra ID app
registration needs no client secret at all, so there is none to steal.

**A JWT the client signs itself: `auth=jwt`.** GitHub Apps, Google service accounts, Apple,
Zoom and many service meshes take no secret at all. They take a short JWT signed with the
caller's private key:

```properties
seclume.http.clients.github.url=https://api.github.com?auth=jwt&jwt-alg=RS256\
  &jwt-iss=<app id>&jwt-ttl=540&provider=file&path=/run/secrets/github-app.pem
```

The client signs it with the key OpenSSL holds (or with an HMAC key read per use, for HS256)
and sends it as the bearer token. It reuses the token until shortly before it expires, and
signs it afresh after a 401. `jwt-sub=`, `jwt-aud=` and `jwt-kid=` are added when given, and
`iat` is set a minute back for clocks that disagree. The token is a credential while it lasts
and is on the heap as the string it is sent as. The key that makes it is not.

**The credential stays with its origin.** It goes to the scheme, host and port of the URL and
nowhere else. A request for another origin is refused rather than sent without it, redirects
are not followed (a 3xx comes back as it is), and a request that sets the credential's header
itself is refused: its value would be a `String` already. A secret with a line break in it is
not sent, since the break would end the header early. Only `https://`.

HTTP/1.1 with kept connections (`maxIdle`, `idleTimeout`). Responses may be of fixed length,
chunked or delimited by the close. A GET, PUT or DELETE that finds a kept connection closed by
the server is sent again on a new one; a POST is not. `tlsPin=` or `tlsRootCert=` for a CA
the JVM does not know, `connectTimeout=` and `timeout=` in milliseconds.

**What is not off the heap: requests and responses.** Paths, headers and bodies are the
application's data. It is the same line as for the databases and mail.

Shown by `NoCredentialOnTheHeapTest`: three HTTPS servers and an OAuth token endpoint run in a
JVM of their own and make up a token, a password, an API key and a client secret. This JVM calls them with a bearer token on its own, with
Basic through `RestClient`, with a key header through `RestTemplate` and with OAuth client
credentials through `RestClient`, over kept connections. Then it searches its heap dump for
all of them, for the access token that was issued, and for both Basic base64 forms: none is
found, and the control (the token read into a `String` on purpose) is. The protocol (every
way a body ends, connection reuse, the retry, the origin rule, a wrong certificate) is covered
by `SeclumeHttpTest`, `SpringRestClientTest` and `OAuthClientCredentialsTest`.

**A placeholder is not a secret, and not a field for user data.** The placeholder that stands
in for the credential is replaced only in the credential headers (`Authorization`,
`Proxy-Authorization`, `X-API-Key`, `api-key`, `X-Auth-Token`) - never in the request line, a
cookie, a referer or a body. Written anywhere else, it is sent as it is. Keep it to the
credential's place, and out of headers that carry what a user typed.

## Signing keys: JWT and webhooks

`seclume-http` (package `space.seclume.jwt`) signs with a key that stays off the heap. A heap dump holding the key that
signs the application's tokens lets anyone make a token for any user. A webhook secret lets
them fake "payment succeeded".

```java
SeclumeJwt jwt = SeclumeJwt.of("HS256?kid=2026-09&provider=vault&...");
String token = jwt.sign(Map.of("sub", "user-42", "exp", now + 900));
String claims = jwt.verify(token);        // or InvalidTokenException, saying why

SeclumeJwt rsa = SeclumeJwt.of("RS256?kid=app-1&provider=file&path=/run/secrets/key.pem");

SeclumeHmac webhooks = SeclumeHmac.of("SHA256?provider=file&path=/run/secrets/whsec");
webhooks.verifyGitHub(request.getHeader("X-Hub-Signature-256"), body);
webhooks.verifyStripe(request.getHeader("Stripe-Signature"), body, Duration.ofMinutes(5));
```

- **HMAC** (HS256/384/512, and webhook signatures): the key is read from its provider for
  each use, the HMAC is computed in native memory, and the key is wiped. A key shorter than
  the hash is refused (RFC 7518 3.2).
- **RSA and EC** (RS256/384/512, PS256/384/512, ES256/384/512): the PEM or DER key (PKCS#8,
  PKCS#1 or SEC 1) is read into native memory and decoded there by OpenSSL's own decoder. From
  then on it is an `EVP_PKEY` in OpenSSL's memory, and the JVM only ever sees signatures.
  On Windows the same key is imported into CNG (the software key storage provider) and signs
  there. So OpenSSL 3 on 64-bit Linux and macOS or CNG on Windows; HMAC works everywhere.
- **Verifying** tokens signed with this HMAC key takes the algorithm from the key, never from
  the token (`alg: none` and a swapped algorithm are refused). It compares in constant time
  and checks `exp` and `nbf` with a leeway (`leeway=`, 60 seconds by default). A token without
  `exp` is refused unless the spec says `require-exp=false`, and `max-lifetime=` seconds
  bounds `exp - iat`, with both required. Tokens signed
  with a private key are checked with the public key, which is no secret, so any JWT library
  can do that.

What is on the heap is public: the claims, the token, the signature. Shown by
`NoKeyOnTheHeapTest`: the keys are made in a JVM of their own. This JVM signs and verifies
HS256 tokens, signs RS256, PS256 and ES256 tokens, and checks a GitHub webhook. Then it
searches its heap dump for the HMAC key, the webhook secret, both PEMs, both DER encodings
and the RSA private exponent: none is found. The controls, the HMAC key as a `String` and
the EC key's DER as a `byte[]` put on the heap on purpose, are found. `SeclumeJwtTest` and
`SeclumeHmacTest` check every signature against the JDK's own `Mac` and `Signature`.

## RabbitMQ

`seclume-messaging` (package `space.seclume.rabbitmq`) gives the official Java client, and with it Spring AMQP, a
`ConnectionFactory` whose login stays off the heap:

```java
ConnectionFactory factory = SeclumeRabbit.connectionFactory(
        "amqps://mq.example.com/orders?user=app&provider=file&path=/run/secrets/rabbit");
CachingConnectionFactory spring = new CachingConnectionFactory(factory);   // RabbitTemplate, @RabbitListener
```

The client holds a placeholder instead of the password. Its sockets encrypt with seclume's
TLS 1.3 and rewrite one frame, `Connection.Start-Ok`: the SASL PLAIN response, and the lengths
that follow from it, are written from native memory. Everything after the login is the
client's own, so channels, confirms, consumers and automatic recovery work as usual, and every
recovery is logged in the same way. A password set on the client is refused before it is
sent. `amqps://` only. The token of RabbitMQ's OAuth 2 plugin goes in the same place.
Brokers of a cluster that are given to `newConnection(List<Address>)` or to Spring's
`addresses` are named in the URL, `cluster-hosts=mq-2.example.com,mq-3.example.com` (a host, a
`.suffix` or `*`): each is checked by its own name. An address that is not named there is
refused, and gets no password; an IP address with the URL's port is what a resolver made of the
URL's host, and is checked by that name. Without a port, 5671 is meant.
`RabbitBrokerTest` runs against a real broker in CI: publish and receive, Spring AMQP, a wrong
password, recovery after the broker drops the connection, and the heap proof with its control.

## Private keys: TLS servers, client certificates, SSH

`seclume-keys` keeps a private key where the JVM cannot see it. The key file is read by a
secret provider into native memory and decoded by OpenSSL, and the key stays in OpenSSL's
memory. Java gets a `PrivateKey` that holds none of it (`getEncoded()` is `null`, as for a key
in a hardware module). Signatures are made by seclume's JCA provider, which the JDK chooses
by itself for these keys. For all other keys nothing changes.

```java
String key = "provider=file&path=/run/secrets/tls.key";           // any secret provider
SSLContext server = SeclumeKeys.sslContext(Path.of("/etc/tls/chain.pem"), key);
KeyManagerFactory kmf = SeclumeKeys.keyManagerFactory(Path.of("/etc/tls/chain.pem"), key);
SeclumeTomcat.enableHttps(connector, Path.of("/etc/tls/chain.pem"), key);   // embedded Tomcat
```

With Spring Boot:

```properties
seclume.ssl.bundles.web.certificate=/etc/tls/chain.pem
seclume.ssl.bundles.web.key=provider=file&path=/run/secrets/tls.key
# Tomcat: HTTPS with that key
seclume.server.ssl.bundle=web
# server.ssl.bundle=web            # Reactor Netty, and clients that present a certificate
```

Tomcat takes every kind of bundle - files, `vault-pki=`, `spiffe=` - and for the two that renew
themselves it shares the bundle's key manager: one key, one certificate, and a renewed one
served from the next handshake on, the connector untouched. `seclume.server.ssl.client-auth`
(`none`, `want`, `need`) asks clients for a certificate - checked against the trust domain's
bundle for a SPIFFE bundle, so that only its workloads (or those `peer-ids` names) get in, and
for a file or `vault-pki` bundle against `seclume.ssl.bundles.<name>.trust-certificates` (the
clients' CA, PEM), without which the application does not start; never the JVM's `cacerts`.
Without Spring: `SeclumeTomcat.enableHttps(connector, keyManager, trustManager, ClientAuth.NEED)`.

- **Keys:** RSA, EC and Ed25519, as PEM or DER (PKCS#8, PKCS#1, SEC 1), or as OpenSSH's own
  format, which `ssh-keygen` writes. An OpenSSH file is converted in native memory, and RSA's
  CRT values are computed there too, without `BigInteger`. A passphrase-protected OpenSSH key
  is refused with a hint; an encrypted key goes through `provider=encrypted`.
- **Signatures:** TLS 1.3 and 1.2 with RSA-PSS, RSA PKCS#1, ECDSA and Ed25519.
- **Checks:** a certificate chain that does not belong to the key is refused.
- **Platform:** OpenSSL 3 on 64-bit Linux and macOS, or CNG on Windows (RSA and ECDSA; Ed25519 keys sign
  with OpenSSL only - CNG has no Ed25519).

Tests run the JDK's own client against an `SSLServerSocket` and against an embedded Tomcat.
The heap proof searches for the key's DER encoding and for its prime (RSA) or scalar (EC), the
form a `BigInteger` would hold. The control loads the same key the usual way, and the proof
finds it.

**A certificate from Vault's PKI, for a key that was never anywhere else.** The usual way,
`pki/issue`, has Vault make the key and send it back in JSON - where every client turns it
into a `String`, and Vault had it too. Here the key is generated in OpenSSL (or CNG), a
certification request is signed with it there, and `pki/sign/<role>` returns only the
certificate. Once two thirds of the certificate's lifetime have passed, a new key gets a new
certificate, used from the next handshake on; a handshake that already chose the old one keeps
it, and the old key is freed a minute later. A renewal that fails is tried again - a tenth of
the time left, between ten seconds and five minutes - while the certificate in hand still works.

```java
X509ExtendedKeyManager me = SeclumeKeys.vaultPkiKeyManager(
        "address=https://vault:8200&pki-role=client&common-name=orders.svc&ttl=24h"
        + "&auth-method=kubernetes&auth-role=orders");
SSLContext client = SeclumeKeys.vaultPkiSslContext("...");     // the same, as a context
```

```properties
seclume.ssl.bundles.client.vault-pki=address=https://vault:8200&pki-role=client&common-name=orders.svc&auth-method=kubernetes&auth-role=orders
```

- **Settings:** `pki-mount` (`pki`), `pki-role`, `common-name`, and optionally `alt-names`,
  `ip-sans`, `ttl`, `renew-at` (0.67). The Vault token comes exactly as for `provider=vault`:
  a login (`auth-method=kubernetes|jwt|approle|aws|gcp|azure`) or the `token-` settings.
- **Keys:** P-256. The chain is the certificate and its issuing CA - what a peer that trusts
  the root needs from a two-level PKI.
- **Seen:** `SeclumeKeys.managedCertificates()` lists it with its validity, next renewal and
  last failure, as `/actuator/seclume` shows it with a grade, the meters
  `seclume.certificate.expiry` and `seclume.certificate.renewal.failing` count down to its end,
  and every renewal is a `space.seclume.CertificateRenewal` event.
- **Where it goes:** anything that takes a JSSE key manager or a Spring SSL bundle - HTTP and
  gRPC clients, Kafka, Reactor Netty. seclume's own JDBC connections take it as
  `clientCertVaultPki-` settings, for a database login by certificate alone - see
  [TLS.md](TLS.md#mutual-tls-with-the-client-key-off-the-heap-too). Tomcat serves such a
  bundle too (`seclume.server.ssl.bundle`), sharing its key manager: a renewed certificate is
  served from the next handshake on.
- **Tests:** against a stand-in for Vault that checks the request's signature and signs with
  `openssl`, through a TLS 1.3 handshake whose server demands the certificate; and in CI against
  real Vault and OpenBao PKI engines, with the root token and with an AppRole whose policy
  may sign and nothing else.

**An X.509-SVID from SPIFFE, its key straight into native memory.** Where SPIRE (or another
SPIFFE Workload API) hands out workload identities, the SVID is fetched over the agent's Unix
socket - gRPC `FetchX509SVID`, spoken by seclume's own small HTTP/2 client, so no gRPC or
Netty on the class path. The answer is read into locked native memory and parsed there; the
PKCS#8 key goes from that buffer into OpenSSL (or CNG) and the buffer is wiped. The key never
was a Java object, not even for the length of a parse. The trust domain's bundle comes with
the SVID and becomes the trust:

```java
SSLContext mesh = SeclumeKeys.spiffeSslContext(
        "socket=unix:///run/spire/agent.sock&peer-ids=spiffe://example.org/payments");
SeclumeKeys.Spiffe parts = SeclumeKeys.spiffe("...");   // key and trust manager factories
```

```properties
seclume.ssl.bundles.mesh.spiffe=socket=unix:///run/spire/agent.sock&peer-ids=spiffe://example.org/payments
```

- **Settings:** `socket` (else `SPIFFE_ENDPOINT_SOCKET`; `unix://` only - a TCP Workload API
  is refused), `timeout-millis` (10 s), `peer-ids` - the SPIFFE IDs a peer may have, comma
  separated; without it any workload of the workload's own trust domain, and a federated
  domain's only where `peer-ids` names it (a warning at start says so); one that is there and
  empty is refused - `name`, what it
  is listed as (else its SPIFFE ID; a Spring bundle's name), and `stream` (`true`).
- **Served by Tomcat** as well: `seclume.server.ssl.bundle=mesh` with
  `seclume.server.ssl.client-auth=need` is mutual TLS between workloads on the embedded
  Tomcat, the SVID renewed under it.
- **Trust:** a peer's leaf carries exactly one `spiffe://` URI SAN - the SPIFFE ID, which
  `peer-ids` checks - and its chain must lead to the bundle of **that ID's trust domain**: the
  workload's own, or a federated one's. No host names: a workload is who its ID says.
- **Federation:** the bundles of the trust domains the workload federates with come with each
  SVID (`federated_bundles`), so a peer of `spiffe://other.org/...` is checked against
  other.org's CAs - and refused once the agent stops sending that bundle. An SVID from another
  domain's CA that claims to be of this one is refused: its chain does not lead to this
  domain's CAs.
- **Rotation, as it happens:** the `FetchX509SVID` stream stays open, and an SVID or bundle the
  agent pushes is taken the moment it comes - SPIRE pushes at half the SVID's life. The stream
  is opened again when it breaks (after a second, at most half a minute apart), and the
  flow-control window is opened again as it is read, so it outlives any number of rotations.
  Beside it seclume still asks past 55% of the lifetime, in case the stream is down; a new SVID
  (a new serial) is used from the next handshake, the same one again is no renewal, and one
  already replaced that turns up late is not taken back. `stream=false` leaves only the looks.
  Listed, graded and counted down like a Vault PKI certificate (kind `spiffe`), each SVID a
  `space.seclume.CertificateRenewal` event.
- **JDBC:** `clientCertSpiffe=true` (or the socket) gives seclume's own TLS the SVID as the
  database client certificate - see [TLS.md](TLS.md#mutual-tls-with-the-client-key-off-the-heap-too).
  It looks past 55% rather than keeping a stream: a connection presents its certificate once.
- **Keys:** EC, as SPIRE issues them by default, or RSA and Ed25519 for the key manager -
  all held by OpenSSL or CNG. seclume's own TLS (JDBC) takes P-256 and P-384.
- **Tests:** against `FakeWorkloadApi` (seclume-tck), a stand-in agent on a Unix socket that
  speaks the HTTP/2 and gRPC the call takes - one DATA frame or several, padded, with a PING
  on the way, or trailers only, as SPIRE answers a workload it has no entry for - with SVIDs
  `openssl` made for a trust domain of its own: mutual TLS between workloads by SPIFFE ID, a
  rotation taken up, and a TLS 1.3 handshake of seclume's own whose server demands the
  certificate.

**A key in a key management service, which never leaves it - Vault transit, AWS KMS, Cloud
KMS, Key Vault.** Every other key here is in the process - off the heap, in OpenSSL or CNG, but
in its memory. `kms=` in place of `provider=` keeps it out altogether: the key lives in a key
management service, and each signature is a hash sent there and a signature back. The process
holds the public half and a credential.

```java
X509ExtendedKeyManager web = SeclumeKeys.keyManager(Path.of("/etc/tls/web.crt"),
        "kms=vault-transit&address=https://vault:8200&key-name=web-tls"
        + "&auth-method=kubernetes&auth-role=web");
KmsSigningKey key = KmsSigningKey.of(Map.of("kms", "vault-transit", ...));   // a PrivateSigningKey
```

```properties
seclume.ssl.bundles.web.certificate=/etc/tls/web.crt
seclume.ssl.bundles.web.key=kms=vault-transit&address=https://vault:8200&key-name=web-tls&auth-method=kubernetes&auth-role=web
```

| `kms=` | Settings | The credential | Permissions |
|---|---|---|---|
| `vault-transit` | `address`, `key-name`; `transit-mount`, `key-version` (latest when opened, then kept), `namespace` | the Vault token as for `provider=vault` (`token-`, `auth-method=...`) | `read` on `transit/keys/<name>`, `update` on `transit/sign/<name>/*` |
| `aws-kms` | `key` (id, ARN, `alias/...`), `region`; `endpoint` (VPC endpoint) | `credentials=instance\|container\|web-identity`, or `access-key-id` with `key-` and `session-token-` providers - SigV4, the secret key in native memory | `kms:GetPublicKey`, `kms:Sign` |
| `gcp-kms` | `key` (`projects/.../cryptoKeyVersions/<n>`); `endpoint` | a bearer token under `token-`, e.g. `token-provider=gcp-metadata` | `cloudkms.cryptoKeyVersions.viewPublicKey`, `.useToSign` |
| `azure-key-vault` | `vault-uri`, `key-name`; `key-version` (current when opened, then kept) | a bearer token under `token-`, e.g. `token-provider=azure-managed-identity&token-resource=https://vault.azure.net` | key permissions `get`, `sign` (Key Vault Crypto User) |

All four take `verify` and `timeout-millis`.

- **Keys:** EC on P-256 and P-384, RSA from 2048 bits, signed as TLS asks - ECDSA in DER (Key
  Vault's r and s converted here), RSA-PSS with a salt as long as the hash, PKCS#1 v1.5. A
  Cloud KMS key is bound to one algorithm and refuses any other hash or padding, said here
  before the request.
- **Checked when opened:** the public half is read and one signature verified with it, and a
  certificate that is not the key's is refused - a wrong name, version or policy fails in the
  configuration, not in front of a peer.
- **Only the hash travels:** the message - a TLS transcript, a request - is hashed here; Vault
  never sees what it signs.
- **Cost:** one round trip per signature, one `space.seclume.RemoteSignature` event each. Fine
  for long connections and pools; a server making many short ones waits for Vault each time.
- **Where it goes:** JSSE key managers and Spring SSL bundles (Tomcat, Netty, gRPC, Kafka),
  seclume's own JDBC TLS (`clientKey-kms=`), anything that takes a `PrivateSigningKey` - such as
  `CertificationRequest`, so that `VaultPkiIssuer.certify(key)` gets the key its certificate
  from Vault's PKI. Not with `reload-interval`: the key stays where it is.
- **Tests:** against `FakeKms` (seclume-tck), a stand-in that answers as all four services do -
  their paths, their credentials, their answers' shapes - with keys `openssl` holds: P-256,
  P-384 and RSA in each, a JSSE server and seclume's own TLS client, rotated keys, the failures;
  and in CI against real Vault and OpenBao: a transit key certified by the PKI engine logs into
  PostgreSQL.

**SSH and SFTP.** `seclume-protocols` (package `space.seclume.ssh`) gives Apache MINA SSHD, and Spring Integration's SFTP on top
of it, such a key for public-key logins:

```java
SshClient client = SeclumeSsh.withIdentity(SshClient.setUpDefaultClient(),
        "provider=file&path=/run/secrets/id_ecdsa");
```

- **Keys with SSHD:** RSA (`rsa-sha2-256/512`) and ECDSA on P-256, P-384 and P-521, in any
  of the formats above, including OpenSSH's.
- **Bouncy Castle** may be on the class path. SSHD prefers it for every algorithm; with a key of
  seclume's it uses seclume's provider.
- **Ed25519, and JSch:** SSHD signs Ed25519 only with the key classes of `net.i2p` or Bouncy
  Castle, which cannot stand in for a key held by OpenSSL. JSch (the maintained fork, also used
  by Apache Camel's SFTP) takes an identity that signs by itself: `SeclumeJschIdentity.add(jsch,
  "provider=file&path=/run/secrets/id_ed25519")` covers Ed25519, ECDSA and RSA.
- **Passwords:** a password login cannot be protected, because SSHD encrypts it in Java before
  it reaches a socket.
- **Spring Boot:** `seclume.ssh.key` makes a started `SshClient` bean.
  - Host keys are checked against `seclume.ssh.known-hosts`. An unknown server is refused
    unless `seclume.ssh.allow-unknown-hosts=true`, which is named among the weakened settings.
  - With `seclume.sftp.host`, `.port` and `.user` there is also Spring Integration's
    `DefaultSftpSessionFactory` on that client.
- **Tests:** they use SSHD's own SFTP server. Keys come from `ssh-keygen`, and each public key
  seclume derives must be the one `ssh-keygen` exports.

## NATS

`seclume-messaging` (package `space.seclume.nats`) connects the official client (`io.nats:jnats`) with every kind of NATS
credential off the heap:

```java
try (Connection nc = SeclumeNats.connect(
        "tls://nats.example.com:4222?auth=creds&provider=file&path=/run/secrets/user.creds")) {
    nc.publish("orders.created", payload);
}
```

- **NKey and `.creds`** (`auth=nkey`, `auth=creds`): the seed is read into native memory,
  Base32-decoded and CRC-checked there, and the server's nonce is signed with Ed25519 in native
  memory. Only the public key, the user JWT and the signature reach the heap.
  `SeclumeNats.authHandler(...)` gives the same as an `AuthHandler` for your own `Options`.
- **Password and token** (`user=`, `auth=token`): the client is given a placeholder, and the
  secret is written into the `CONNECT` line from native memory on its way into seclume's TLS 1.3.
- **A cluster:** the client learns its servers from the first one. Each needs a certificate for the
  URL's host, or is named in `cluster-hosts=` (a host, a `.suffix` or `*`) and is then checked by
  its own name. The URL's host is checked by its name, also where the client resolved it first.
- **Time limits:** `connectTimeout`, and `timeout` for a read, none by default: the client's pings
  find a dead server.
- The official client keeps the seed as `byte[]`/`char[]` and the password in its `Options` for
  the life of the connection. A heap-dump test shows neither here. Tested against a stand-in NATS
  server; not yet against a live one in CI.

## Elasticsearch and OpenSearch

`seclume-http` (package `space.seclume.elasticsearch`) gives the official clients an API key, token or password they never
hold:

```java
ElasticsearchClient es = SeclumeElasticsearch.client(
        "https://es.example.com:9200/?auth=apikey&provider=file&path=/run/secrets/es-key");
OpenSearchClient os = SeclumeOpenSearch.client(
        "https://app@os.example.com:9200/?auth=basic&provider=file&path=/run/secrets/os");
```

- **Clients:** the typed `ElasticsearchClient` and the low-level `Rest5Client` of
  elasticsearch-java 9 (Apache HttpClient 5), the `RestClient` of elasticsearch-rest-client
  (HttpAsyncClient 4, under Elasticsearch 8's clients), and opensearch-java 3 on
  `ApacheHttpClient5Transport`. The application brings the client versions it uses.
- **How:** the client is given a placeholder in its `Authorization` header. Its connections are
  seclume's TLS 1.3 engine (`SeclumeSslContext`, in seclume-http), which writes the secret in from
  native memory as each request head goes into the cipher - the API key, the token, or
  `base64(user:password)` for Basic. A head the client writes in pieces is held until it is
  whole, so a placeholder split across two writes never goes out unreplaced.
- **The cluster's nodes only:** the secret is written in on connections to the URL's hosts and
  ports, and on no other - a placeholder sent elsewhere goes as the placeholder.
- **Bodies are not touched:** a document that contains a placeholder is stored with the
  placeholder; nor is the request line (or HTTP/2's `:path`), where applications put what their
  users typed. Only the credential header lines of request heads are rewritten - `Authorization`,
  `Proxy-Authorization`, `X-Api-Key`, `Api-Key`, `X-Auth-Token`, and any header named in
  `-Dseclume.http.credential-headers=x-vault-token,...`. Every other header goes with its
  placeholder, over HTTP/1.1 and HTTP/2 alike, so input an application copies into `X-Opaque-Id`
  or a tracing id never carries the secret. The engine follows the HTTP/1.1
  framing (`Content-Length`, chunks) and offers no ALPN, so the clients stay on HTTP/1.1.
- **The URL:** `auth=apikey` (the encoded key, `base64(id:key)`, as Elasticsearch hands it
  out), `auth=bearer`, or `auth=basic` with the user before the `@`; any secret provider;
  `tlsRootCert`/`tlsPin`; several hosts separated by commas. `http://` and a password in the
  URL are refused. OpenSearch's security plugin has no API keys: Basic or a bearer JWT.
- **Tests:** against a local TLS server that accepts only the real credential, every client
  and Basic, with pieces of a byte at a time (`HttpCredentialRewriterTest`); against
  Elasticsearch 9.5 and OpenSearch 3.9 with TLS (`LocalSearchTest`: indexed, read back,
  searched, a wrong key refused by the server); and the key searched for in a heap dump after
  all four clients were used, the server in a JVM of its own (`NoKeyOnTheHeapTest`).
- **Amazon OpenSearch Service and Serverless, signed with SigV4:**
  `SeclumeOpenSearch.awsClient("https://<domain endpoint>/?auth=aws&region=...&access-key-id=...&provider=...")`,
  or `credentials=instance|container|web-identity` for a workload's temporary credentials;
  `service=aoss` for Serverless. opensearch-java's own `AwsSdk2Transport` signs with the SDK's
  signer and offers no way to replace it, so it is given a placeholder key, and its HTTP client -
  `SeclumeAws.resigning`, over seclume's TLS - drops that signature and signs each request again
  from native memory (`AmazonOpenSearchTest`: the signature that arrives is the one the SDK's
  signer makes with the real key; `ResigningTest`: the placeholder's own signature is refused).

## AWS

`seclume-cloud` (package `space.seclume.aws`) signs AWS SDK requests without the secret access key on the heap. The SDK's
signer derives the signing key from a `String` with `javax.crypto.Mac`. seclume's signer
reads the key from a secret provider into native memory for each request, runs the SigV4
derivation there and wipes the key. The SDK only holds a placeholder.

```java
S3Client s3 = SeclumeAws.configure(S3Client.builder(),
        "access-key-id=AKIA...&region=eu-central-1&provider=file&path=/run/secrets/aws-secret-key")
    .build();
// SqsClient, DynamoDbClient, SnsClient ... the same. MinIO, Ceph:
//   .endpointOverride(URI.create("https://minio.internal:9000")).forcePathStyle(true)
```

With Spring Cloud AWS, every client it makes (S3, SQS and its listeners, SNS, DynamoDB, SES
and more) signs this way:

```properties
seclume.aws.access-key-id=AKIA...
# the provider, not the key
seclume.aws.secret-access-key=provider=file&path=/run/secrets/aws-secret-key
# optional
seclume.aws.region=eu-central-1
```

**Temporary credentials**, the way AWS means workloads to get them:

```java
SeclumeAws.configure(S3Client.builder(), "credentials=instance&region=eu-central-1")      // EC2
SeclumeAws.configure(S3Client.builder(), "credentials=container&region=eu-central-1")     // ECS, EKS Pod Identity
SeclumeAws.configure(S3Client.builder(), "credentials=web-identity&region=eu-central-1")  // EKS IRSA
```

- **Where they come from:** the EC2 metadata service, the container credentials endpoint, or
  STS. For STS, the pod's web identity token goes in the body of `AssumeRoleWithWebIdentity`.
  Every secret on the way stays in native memory: the fetch tokens, the secret key and the
  session token.
- **How the session token is sent:**
  - The token is signed in native memory.
  - The SDK's Apache 5 client gets seclume's TLS as its socket, and that socket writes the
    token into each request's header block.
  - The socket follows the HTTP framing, so request bodies are never touched.
  - Credentials are refreshed five minutes before they expire. The last generations are kept,
    so a request signed just before a refresh goes out with its own token.
- **Limits:** only synchronous clients. With Spring Boot, `seclume.aws.credentials=...`
  customizes the synchronous clients only.

**Presigned URLs**, for a browser to upload or download directly:

```java
SeclumeS3Presigner presigner = SeclumeS3Presigner.of("access-key-id=AKIA...&region=eu-central-1&provider=...");
URL download = presigner.presignGet("reports", "2026/q3.pdf", Duration.ofMinutes(10));
```

- **Why not the SDK's own presigner:** `S3Presigner` signs with the SDK's signer and the
  credentials it was given. With a client set up here those are a placeholder, and S3 refuses
  the URLs.
- **Temporary credentials** are refused, because the session token would be part of the URL.

**How it is tested:**
- For thirteen request shapes the signature is compared byte for byte with the SDK's own
  signer: S3 with and without a signed body, CRC32 checksums, queries, non-ASCII, dot
  segments and more.
- The key derivation is checked against AWS's published test vector.
- The S3 and SQS clients, sync and async, run against a local server that checks every
  signature with the SDK's signer. S3 is also tested over HTTPS, where the body goes unsigned
  and the checksum goes in a header.
- A presigned URL is compared with the SDK signer's in query mode. It is also used the way a
  browser would, with a plain PUT and GET.
- Temporary credentials are tested against a container endpoint, STS and S3, all in a process
  of their own, so no secret is ever in the test JVM.
- The heap proofs cover the secret key, the session token, the container token and the web
  identity token. They run in JVMs of their own.

**Limits:**
- SigV4a (S3 multi-region access points) signs with ECDSA P-256 from a key derived from the
  secret key in native memory, as AWS derives it; OpenSSL 3 on 64-bit Linux and macOS or CNG on Windows,
  as seclume's other signing with a private key. Checked on both against AWS's own SigV4a test
  suite (the derived public key, and signatures that verify with it).
- An async client's body is collected in memory before it is signed. This is meant for the
  small bodies of SQS, SNS and DynamoDB. S3 over HTTPS sends its body unsigned, so nothing is
  collected there.

## Azure Storage

`seclume-cloud` (package `space.seclume.azure`) signs Azure Storage requests (Blob, Queue, File, Data Lake) with Shared Key.
The account key, base64 as the portal shows it, is decoded in native memory, and the HMAC is
computed there. The SDK's `StorageSharedKeyCredential` keeps it as a `String` instead.

```java
HttpPipelinePolicy signing = SeclumeAzure.sharedKey("account=mystorage&provider=file&path=/run/secrets/storage-key");
BlobServiceClient blobs = new BlobServiceClientBuilder()
        .endpoint("https://mystorage.blob.core.windows.net").addPolicy(signing).buildClient();
```

- **Equivalence:** five request shapes are compared with the SDK's own credential.
- **End to end:** Blob and Queue run against Azurite, Microsoft's emulator, in a process that
  reads the key from its file. A wrong key gets 403.
- **Heap proof:** it searches for the key as text and as decoded bytes.

## Google Cloud

`seclume-cloud` (package `space.seclume.gcp`) reads a service account's JSON key file into native memory. The `private_key` in
it is unescaped there and decoded by OpenSSL.

```java
GoogleCredentials credentials = SeclumeGcp.credentials(
        "provider=file&path=/run/secrets/service-account.json&scopes=https://www.googleapis.com/auth/cloud-platform");
```

- **Signing:** the auth library signs its JWTs through seclume's JCA provider. The public
  fields (e-mail, key id, project) are ordinary strings.
- **Limits:** the access token it gets back, valid for an hour, is the library's own
  `String`. The key itself, valid until it is deleted, stays in OpenSSL.
- **Test:** a token endpoint checks every assertion against the account's public key.

## Kubernetes, Git and gRPC

`SeclumeSslSocketFactory` (in `seclume-http`) is an `SSLSocketFactory` for HTTP clients that
were not written for seclume. The client gets a placeholder instead of the secret, and builds
its requests with it. The factory's sockets are seclume's TLS 1.3: they check the server's
certificate themselves (the JVM's trust, `tlsRootCert` or `tlsPin`) and write the secret
from native memory where the placeholder stands.

```java
SeclumeSslSocketFactory tls = SeclumeSslSocketFactory.of("tlsRootCert=/etc/ca.pem");
String token = SeclumeSslSocketFactory.placeholder("provider=file&path=/run/secrets/token");
OkHttpClient client = new OkHttpClient.Builder()
        .sslSocketFactory(tls, tls.trustManager()).hostnameVerifier(tls.hostnameVerifier()).build();
// request.header("Authorization", "Bearer " + token)
```

- **One server per placeholder:** its secret is written in only on connections to the host and
  port of the first request that carries it. A client sends credentials where it is led - to
  a redirect's host, a URL from somewhere else - and there the placeholder goes as it is, and
  that server refuses it. `placeholder(spec, List.of("a.example.com:443", "b.example.com:443"))`
  names the servers instead, for a secret several of them take.

- **HTTP/1.1:** the sockets follow the framing (heads, bodies, chunks) and rewrite heads
  only. A placeholder anywhere in a head becomes the secret; `Basic base64(user:placeholder)`
  is decoded and encoded again in native memory. Bodies go through untouched.
- **HTTP/2** (`tls.http2()`): the sockets offer and require `h2`. They decode each header
  block and encode it again for the server. Every field is a literal without indexing, so
  the server's dynamic table stays empty; a field with a secret is *never indexed*. DATA
  frames go through untouched.
- **Rotation:** the secret is read for each request, so a rotated token file is picked up
  at once.
- **Safety:** placeholders carry a random per-process nonce, and an unknown one fails the
  request instead of being sent.

### Kubernetes: `seclume-kubernetes`

```java
ApiClient client = SeclumeKubernetes.inCluster();          // the pod's CA and token
ApiClient client = SeclumeKubernetes.client("https://api.cluster:6443"
        + "?tlsRootCert=/etc/kube/ca.crt&provider=file&path=/etc/kube/token");
```

`ClientBuilder.cluster()` puts the service account token into a `String`, and a new copy
into every request. Here the client holds a placeholder. The token is read from its
projected file for each request, so kubelet's rotations need no restart.

### Admission webhook: `seclume-admission`

A mutating admission webhook wires seclume into pods by annotation.
`seclume.space/redact-dumps: "true"` gives a pod a dump folder, the JVM options that write there,
and a sidecar that redacts every heap dump and recording where it lies, as the application's user.
`seclume.space/spiffe: "true"` mounts the SPIFFE Workload API socket and sets
`SPIFFE_ENDPOINT_SOCKET`. It never refuses a pod, never repeats a value of the pod's, and serves
TLS 1.3 with a key held off the heap (see
[DIAGNOSTICS.md](DIAGNOSTICS.md#injected-by-annotation-the-admission-webhook)).

### Git: `seclume-http`

```java
HttpTransport.setConnectionFactory(SeclumeGit.connections("tlsRootCert=/etc/git-ca.pem"));
Git.cloneRepository().setURI("https://git.example.com/app.git")
        .setCredentialsProvider(SeclumeGit.credentials("deploy",
                "provider=file&path=/run/secrets/git-token", "https://git.example.com/app.git"))
        .call();
```

The password or access token goes into JGit's Basic login as a placeholder. It is written in
native memory when the request leaves - for the remote's host and port only: JGit gives the same
login to a submodule's host and after a redirect, and there the placeholder goes, not the token.
Without the remote URL, the secret is bound to the first server that asks for it.

### gRPC: `seclume-http`

```java
ManagedChannel channel = SeclumeGrpc.channel("api.example.com", 443, "").build();
CallCredentials token = SeclumeGrpc.bearer("provider=file&path=/run/secrets/token",
        "api.example.com:443");
stub.withCallCredentials(token).call(request);
```

- **Transport:** the channel is gRPC's OkHttp transport over the HTTP/2 sockets above.
  `SeclumeGrpc.header("x-api-key", spec, "api.example.com:443")` covers API keys.
- **Bound to its server:** the token goes to the `host:port` named, and only there. The same
  credentials used on a channel to another host send the placeholder, which that host refuses.
  The forms without a server (deprecated) bound the token to whichever server came first.
- **Limits:** the transport must not Huffman-code header strings; gRPC's OkHttp transport
  does not, and a block that does is refused rather than sent. The Netty transport is not
  covered: it does its own TLS.
- **Tests:** a gRPC server in another process checks every call; the tests cover rotation,
  header blocks larger than one frame, and the heap.

## LDAP and Active Directory

`seclume-protocols` (package `space.seclume.ldap`) gives JNDI, and with it Spring LDAP and Spring Security's LDAP support, a
socket factory. JNDI holds a placeholder instead of the service account's password. For
`ldaps://` (default port 636) the socket connects directly with seclume's TLS 1.3; for
`ldap://` (default port 389) it first sends the RFC 4511 StartTLS `ExtendedRequest`
(`1.3.6.1.4.1.1466.20037`), verifies the `ExtendedResponse` (and refuses any trailing
plaintext bytes injected before the handshake), and upgrades the connection to seclume's TLS.
In the bind that carries the placeholder, it either writes the real password and the BER
lengths that follow from it from native memory, or (when `authentication=kerberos` /
`authentication=gssapi` is set) drives the 3-step RFC 4752 SASL `GSSAPI` bind using the
operating system's Kerberos ticket cache (`libgssapi_krb5.so.2` on Linux, `secur32.dll` SSPI
on Windows) with mutual authentication and `NO_PROTECTION` (`0x01`) over the TLS channel.

```java
SeclumeLdap ldap = SeclumeLdap.of("ldaps://ad.example.com/dc=example,dc=com"
        + "?user=svc-app@example.com&provider=file&path=/run/secrets/ldap");
DirContext context = new InitialDirContext(ldap.environment());

// StartTLS on port 389 with Active Directory / Kerberos (SASL GSSAPI)
SeclumeLdap kerberos = SeclumeLdap.of("ldap://ad.example.com/dc=example,dc=com"
        + "?authentication=kerberos");

LdapContextSource source = new LdapContextSource();          // Spring LDAP
source.setUrl(ldap.url()); source.setBase(ldap.base());
source.setUserDn(ldap.user()); source.setPassword(ldap.password());
source.setBaseEnvironmentProperties(ldap.socketFactory());
```

- **StartTLS (`ldap://`):** negotiated inside `LdapSocket.connect` before any bind or directory
  operation leaves JNDI, and verified with the same `tlsRootCert` / `tlsPin` options as
  `ldaps://`.
- **Kerberos / GSSAPI (`authentication=kerberos`):** optional `serviceName=` (default `ldap`),
  `serverSpn=` (explicit SPN such as `ldap/dc1.example.com`), and `user=` / `authorizationId=`
  (RFC 4752 SASL authorization identity). No JAAS config and no keytab in the JVM heap.
- **What passes through unchanged:** binds with any other password. An end user logging in
  through Spring Security binds with what they typed.
- **The placeholder logs in only the application:** it is replaced only in a bind as the
  registration's `user=`, on a connection to the registration's own host and port. Typed into
  a login form for another user - by someone who read it in a heap dump - or sent to another
  registered server, it goes out as it is and the server refuses it; with
  `authentication=kerberos` it starts no Kerberos bind then. It is 144 random bits after a
  fixed prefix, not a counter one could guess.
- **Not even as the service account itself:** a login form whose user name maps to the
  application's own DN (`{0}@example.com` and `svc-app`) binds as that DN, and on the wire such a
  bind looks like the application's. A registration made `serviceBindsOnly()` has its placeholder
  replaced only in binds opened through `SeclumeLdap.asService(() -> new InitialDirContext(env))`;
  the Spring Boot context source opens its own contexts that way, so a user's bind - Spring
  Security's `BindAuthenticator` - goes out with the placeholder and is refused.
- **Spring Boot:** `seclume.ldap.url=ldaps://...` or `ldap://...` makes the
  `LdapContextSource` bean. Boot's `LdapTemplate` and Spring Security's LDAP authentication
  use it.
- **Tests:** they run against UnboundID's directory server (both `--useSSL` and
  `--useStartTLS`) in a process of its own so the password is never in the test JVM, plus
  in-memory SASL `GSSAPI` servers testing mutual authentication and security-layer negotiation.

## GraalVM native image

The library builds as a native image and connects from one to all four databases, with the
JDK's TLS and with seclume's own stack (TDS 8.0 on SQL Server, TCPS on Oracle). It uses no
JNI and no reflection, only FFM. An image has to be told two things, and both ship with
`seclume-core`, so nobody has to find out the hard way:

- the signature of every native call the library makes (`mlock`, `madvise`, OpenSSL's P-256
  for the TLS stack, and the Windows APIs), held to the source by a test;
- shared arena support, which every receive buffer here needs.

Built from the jar with no flags:

```
native-image --no-fallback -jar seclume-verify.jar
```

It starts in three milliseconds, against fifty-eight on the JVM. But once a database
connection is in the picture that difference is noise. The native image is for a process that
starts often, not for one that then talks to a server over a network.

## Rotation without a restart

Passwords, keys and certificates are replaced at their source, and nothing should need a
restart for it. `SecretWatch` (in the core) notices the change:

```java
SecretWatch watch = SecretWatch.start("orders-db", provider, Duration.ofSeconds(30),
        () -> pool.rotateSecret(true));
```

- **How it compares:** it reads the secret into native memory, as for a login, and keeps
  only an HMAC-SHA256 of it under a random key. Both the key and the fingerprint are in native
  memory, so the watch holds neither the secret nor anything a dictionary could turn back
  into it.
- **What is not a change:** a source that cannot be read for a moment (Vault restarting, a
  file mid-swap). The watch keeps what it knew and looks again at the next tick.
- **Rotation is not revocation:** `rotateSecret` makes new logins use the new secret and closes
  the pool's connections - idle at once, borrowed ones on return or after the grace. A
  connection opened with the old secret works until then; ending the old credential's sessions
  at once is the server's part (a Vault role's `revocation_statements`, see PROVIDERS.md).
- **Each rotation** is a `space.seclume.SecretRotation` JFR event with the watch's name and
  whether taking up the new secret worked. With `seclume.metrics.queries=true` it is also the
  Micrometer counter `seclume.secret.rotations{watch, outcome}`.

What uses it:

| | |
|---|---|
| **Pool** | `pool.watchSecret(provider, interval)`; Spring: `seclume.datasources.<name>.pool.secret-watch-interval` |
| **TLS server key and certificate** | `SeclumeKeys.keyManager(chain, keySpec, interval)`, `keyManagerFactory(...)`, `SeclumeTomcat.enableHttps(..., interval)`; Spring: `seclume.ssl.bundles.<name>.reload-interval` |
| **Client certificates** of the drivers | reloaded when the file changes, as before (`CertificateReload` event) |
| **HTTP, gRPC, Kubernetes, JGit, AWS static keys** | read for each request anyway: nothing to watch |

- **Server keys renew as a pair.** cert-manager and certbot replace the key and the
  certificate together, and each file on its own is a change. A new pair is served from the
  next handshake on, and only if the certificate is the key's. A renewal that is only half
  there (the new key, the old certificate) is refused while the old pair keeps serving; the
  second half arriving completes it.
- **In-flight handshakes are safe.** Each generation has an alias of its own, so a handshake
  that chose the old pair gets the old key and chain, and so does a TLS library that caches
  key material by alias. The old key is freed a minute after it was replaced.

## Proving there is no secret on the heap, for any application

- **`seclume-heapcheck`** proves for **any** running Java process whether a given secret is in
  its heap, including applications that do not use this library. For an audit it also:
  - checks a dump that exists already (`--dump app.hprof`, e.g. from
    `-XX:+HeapDumpOnOutOfMemoryError`);
  - checks several secrets at once (`--secret-file` again and again, or `--secret-dir` for a
    mounted Kubernetes secret); a file that is not UTF-8, such as a DER key, is looked for as
    bytes;
  - writes a report (`--report heapcheck.md`, `--report heapcheck.json`): the JVM, the dump's
    size and SHA-256, the method, and for each secret where it was found. Secrets are named by
    their files; the report holds neither a secret nor a hash of one.

  ```
  java -jar seclume-heapcheck.jar --dump app.hprof --secret-dir /run/secrets/app \
          --report heapcheck.md --report heapcheck.json
  ```

  Exit code 0: nothing found; 1: a secret is in the heap; 2: the check could not run.
  - writes a **redacted copy** (`--redact app-redacted.hprof`) for a dump that has to be handed
    on: every named secret in the encodings the search uses (UTF-8, UTF-16 both ways, Base64,
    Latin-1 where it applies), with `--discover` every credential of a known
    shape and its copies and parts where they have no shape, overwritten in place - the dump
    stays a dump - and the `String` hashes of what went cleared. The copy is searched again
    and deleted if anything is left. In `seclume-heapdump`, a library without dependencies -
    which the Spring Boot starter uses to make `/actuator/heapdump` serve such a copy instead
    of the heap itself (see [OBSERVABILITY.md](OBSERVABILITY.md#actuatorheapdump-a-redacted-copy-never-the-heap-itself)).
  - takes a **Flight Recorder recording** the same way (`--dump app.jfr`, `--redact
    app-redacted.jfr`, and `.jfr` files in `--redact-dir`/`--watch` folders): the environment
    variables, system properties and arguments the recording holds under a name that says
    secret are looked for without being named, everything is masked in place, and the copy is
    parsed event by event before it is let out (see
    [DIAGNOSTICS.md](DIAGNOSTICS.md#a-flight-recorder-recording---dump-appjfr)).
- **`seclume-tck`'s `NoSecretInHeap`** runs the same proof in **your own test suite**:
  - `@ExtendWith(NoSecretInHeap.class)` checks after every test.
  - `NoSecretInHeap.assertAbsent(secretFile)` checks at a moment you choose, say right after
    the login.

  The password comes as a file (`-Dseclume.tck.secret-file=/run/secrets/db`), and the search
  runs in a process of its own, because a pattern in the test JVM would be found in the very
  heap it searches. A hit says where the secret was, never what it is. It finds the leaks the
  driver cannot prevent: a configuration object, a log line, a `toString()`.
  - Several secrets: several files in `seclume.tck.secret-file` (separated as in a class
    path), or `-Dseclume.tck.secret-dir=/run/secrets/app` for every file of a directory, as
    Kubernetes mounts a secret. `assertAbsent(first, more...)` takes several files at once.
  - With `space.seclume:seclume-heapdump` on the test classpath, each finding names the class
    and field that hold it - `com.acme.Config.apiKey` rather than a byte offset.
  - `-Dseclume.tck.discover=true`, or `NoSecretInHeap.assertNoKnownCredentials()`, also looks
    for credentials of known shapes nobody named - API tokens, private keys, passwords in
    URLs - the detectors of `seclume-heapcheck --discover`. It needs seclume-heapdump and is
    refused without it, rather than passing without having looked.
