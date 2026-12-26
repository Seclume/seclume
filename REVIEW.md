# Review notes for the open pull request

What this pull request changes, why, and what shows that it works. It is kept up to date while the
pull request is open, and it is rewritten for the next one. The user-facing account is
`changelog/unreleased.md`, the findings are Round 24 in `REVIEWS.md`.

It stands behind #435 and has a commit for each area, to be read one by one. The drivers share
`ConnectionFacts`, `Given`, `Validation`, `AbstractXaResource` and the time limits in
`seclume-core`, so their commits cannot be merged apart.

Tests named `Local...` run against a server; here PostgreSQL 16 and MySQL 8.0, in CI all four. The
others need none.

## Drivers

| Change | Evidence |
|---|---|
| **MySQL**: a plan is found by text, types and database (`MySession`), decimals that do not fit go as text, the reset chooses the database again behind `SET ROLE`. | `LocalSessionStateTest` (14 tests), `ProtocolTest`, `SessionResetTest` in the pool. |
| **MySQL**: messages of several packets are joined (`MyChannel.joined`), a load whose source fails is ended. | `AnnouncedLengthTest`, `LoadSourceTest`. |
| **SQL Server**: a transaction that ended while an answer was skipped is told by the next statement or `commit()`, nulls keep their type, handles know their database. | `ScriptedAnswersTest`, against a scripted server. |
| **PostgreSQL**: a portal for each result with a fetch size, types for numbers, `COPY` refused as a statement, `CancelGate` between a cancellation and the next statement. | `LocalResultsInTurnsTest`, `LocalParameterTypesTest`, `LocalLateCancelTest`, `LocalKeysAndCallsTest`, `LocalSettingsAndCopyTest`. |
| **Oracle**: types over all rows of a batch, split where they do not fit together, counts and the commit of done rows, cursors forgotten after `alter session`. | `ScriptedAnswersTest`, the batch tests of the testkit. |
| **XA**: codes, read-only branches, failed branches, auto-commit. | `XaCodesTest`, `AbstractXaResourceBranchTest`, `LocalXaTest` and its siblings for each driver. |
| **Batches of mixed kinds**: PostgreSQL announces the widest number type, MySQL keeps a plan for each kind (four at most). | `LocalParameterTypesTest`, `LocalKeysAndCallsTest`, `LocalParameterKindsTest` (MySQL). |
| **Session context** on PostgreSQL ends with the transaction it was set in, however that ends (`PgSession.ready`). | `LocalSettingsAndCopyTest`; its test fails on the first version of this pull request. |
| **MariaDB** before 11.1 and after a deadlock in an XA branch. | `XaRefusalTest`, `LocalMyXaTest`; run against 10.11 here, 11.4 and later in CI. |
| **Points in time** by arithmetic (`LocalStamps`), the JDK's way near a change of the offset. | `StampsByArithmeticTest`: every eleven hours from 1969 to 2101 in 14 zones. |
| **Hand-over**: transaction status, limits, options, roles, database, a transaction that has not begun, the server's auto-commit. | `DetachSeamTest`, `LocalSessionStateTest`, `AdoptRefusalTest`; random work on two connections, one of them handed over again and again, by hand. |
| **MariaDB** says when the database of a session changes (`CLIENT_SESSION_TRACK`); the answers of a batch are read together. | `ChangesDatabaseTest`, `MySqlAnswersTest`, `ChannelMechanicsTest`, `TransportsTest`. |
| **Any transport**: `isValid` asks without a limit where a transport has none. | `ValidationTest`, `LeastTransportTest` (pool), PostgreSQL and MySQL over a transport that does the least it must. |
| **MariaDB** behind a failed statement and within a call's results; **MySQL**'s default isolation level is asked for. | `LocalSessionStateTest`, `ChangesDatabaseTest`, `SessionResetTest`. |
| **PostgreSQL** behind a transaction pooler keeps its `BEGIN` over a hand-over; `COPY` in a batch of several rows is refused ahead. | `DetachSeamTest`, `LocalKeysAndCallsTest`. |
| **PostgreSQL**: a prepared text is rewritten once, keys behind a session context, savepoints that are gone, notifications. | `PlanLookupsTest`, `LocalKeysAndCallsTest`, `LocalNotificationTest`. |

## Security and what surrounds the drivers

| Change | Evidence |
|---|---|
| Heap dumps: one search for all secrets, two-byte forms, another try after an error, packed and unfinished dumps. | `DumpFolderTest`, `RedactorEncodingsTest`, `EncodingsTest`, `CommandLineTest` of heapcheck. |
| No password in what a refused URL is answered with. | `HostListTest`, `JdbcUrlRedactSyntaxTest`, `VerifyTest`. |
| Access log: closing waits for the checkpoint, an interrupted thread writes. | `AccessLogTest`, `InterruptedBeforeTest`. |
| HTTP: a kept connection is looked at before it is used, the head of an answer has an end. | `SeclumeHttpTest` (3 new). |
| Vault, AWS, PKCS#11, Patroni. | `VaultSecretProviderTest`, `VaultLoginTest`, `AwsInstanceRoleRefreshTest`, `TemporaryCredentialsRefreshTest`, `Pkcs11ClientIdentityTest` (SoftHSM, CI), `PatroniTopologyTest`. |
| HTTP: one limit for the head, no second request after a time-out, the token kept until the next. | `SeclumeHttpTest`, `OAuthTokenKeptTest`. |
| R2DBC: options, failed commits, lock wait limits, late results, placeholders. | `ProviderTest`, `PlaceholdersTest`, `LocalR2dbcFourDatabasesTest`. |
| Field encryption: `Padding.formerly`; JPA converters follow the ring. | `PaddingTest`, `ConvertersTest`. |
| Mail, metrics, PEM files, DPAPI. | `SmtpConnectionTest`, `PemKeysTest`, `DpapiEntropyTest`, `SeclumeMetricsTest` and `QueryMetricsTest` (CI). |
| Secret memory for what hashes, HMACs, login packets and records work in; blocks that are given back. | `WorkingValuesInSecretMemoryTest` reads the process while each algorithm runs; `KeyMaterialInSecretMemoryTest`, `SecretMemoryTest`, `SecretMemoryArenaTest`, the crash job. |
| Trust: pins at the server's certificate, empty ones refused, limits for a server's RSA key, SCRAM's `m=`. | `MutualTlsTest`, `TrustChoicePinTest`, `ServerKeyLimitsTest`, `ScramNonceTest`. |
| Options of client URLs, of SPIFFE, Vault's PKI and key services that nobody knows are refused (`UrlOptions`, `KnownHosts`, `DriverOptions`). | `UrlOptionsTest`, `SpiffeTest`, `VaultPkiTest`, `KmsKeyTest`, `SearchClientsTest` and `SessionCredentialsTest` (CI), `KnownHostsTest`, `RedisUrlTest`, `KafkaOptionsTest`, `HttpSettingsTest`, `MailSettingsTest`. |
| Messaging: idle connections, blocked writes, addresses, echoed passwords. | `NatsPortTest`, `AmqpStartOkTest`, `GuardedRepliesTest`, `RespReplyHandlerTest`, `RespPasswordSlotTest`. |
| TLS engine and HTTP sockets: contract, versions, upgrades, one record for what was written at once. | `SeclumeSslEngineTest`, `CredentialSocketTest`, `HttpCredentialRewriterTest`, `SessionTokenFramingTest`. |
| Masker and recordings: fingerprints in native memory, digits, second values; what was not looked for stands in the reports; discovery looks at each place once. | `SecretMaskerTest`, `RecordingRedactionTest`, `DiscoveryTest`, `DiscoveryReportTest`. |
| JWT, keys, SSH with Bouncy Castle, Kubernetes. | `StrictTokenTest`, `ServerKeyTest`, `OneProviderTest`, `KubernetesClientTest` (CI). |
| MongoDB. | `LostAnswerTest` (CI); the sharded and the removed server were run against a scripted topology by hand. |
| Tools and switches: exit codes and refusals. | `AuditVerifyTest`, `PolicyTest`, `StrictLogRedactionTest`, `ConnectionDetailsTest`, `ClientAuthTrustTest` (CI). |

## Worth a look

- `parameterTypes`: numbers are announced with their type now. A statement that compared a text column
  with `setInt` is refused by the server, and works again with `parameterTypes=unspecified`.
- `searchTerms` returns twice as many values in a column with a padding, and as many again for each
  padding named with `formerly`.
- `needsReencryption` compares the length with the padding, so a rotation rewrites more rows once.
- R2DBC fails the commit of a failed PostgreSQL transaction; JDBC returns normally, as pgjdbc does.
- While Vault does not answer, a password without a lease is used for as long as that lasts. A rotated
  one is refused by the database then, as it would be without this.
- `SecretScope.fromProviderConfined` takes the caller's own arena only for the file, environment file
  and Vault providers. Another provider may ask a thread of its own, which could not write there.
- `Transports.within`: a borrower waits a second at least for a server that is silent, also when its
  own time is over. A login that answers may finish late, so that a pool whose logins are slower than
  its timeout still fills.
- `UrlOptions` refuses what was dropped before: a client URL with a stray option stops the start of an
  application that ran with it. JDBC URLs only warn, as pools put options of their own there.
- `SeclumeSslEngine` holds what it is made of by a `Cleaner` when nobody closes it; the action has no
  reference to the engine.
- The masker's fingerprints are in native memory, and a line is masked under a read that a refresh
  invalidates: a line that was overtaken twice takes the lock.
