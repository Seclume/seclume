# Code reviews

What has been reviewed in seclume, what was found and where it was fixed - and what was looked
at and found sound. This is a record of **internal** reviews by the maintainers, done with AI
assistance (Claude and Codex). Seclume has had no external audit yet. [AUDIT.md](AUDIT.md)
is the guide for one, and [SECURITY.md](SECURITY.md) says how to report what you find.

**How a review is done here.** A component is read against what it claims (its Javadoc,
[FEATURES.md](FEATURES.md), [THREAT-MODEL.md](THREAT-MODEL.md)) and against the protocol or
format it speaks: the RFC, the wire format, the server's documented behaviour. The questions
are always the same - where can a secret reach the heap, a log, a file, another server; what
does a hostile peer, a hostile value from the application's own users, or a heap dump in the
wrong hands get out of it; where are lengths and bounds believed rather than checked. Every
finding is fixed in a pull request of its own with a regression test, and where it can be
shown, that test fails on the code before the fix. What was looked at and found sound is
listed too, so that the next review knows what has been covered and how.

**Severity** is the reviewers' judgement, not a CVSS score:

- **high** - a secret reaches someone it must not, or an attacker gets something the threat
  model says they must not (a login, another tenant's data), with nothing but what they
  already control;
- **medium** - the same, but only with a further precondition (a heap dump, a misconfiguration,
  a hostile server); or a protection the documentation promises does not hold;
- **low** - robustness: a hostile or broken peer gets an exception instead of a refusal, a
  resource is held too long, a limit is missing;
- **process** - nothing wrong in the shipped code, but a check the documentation counts on
  does not run.

## Round 1 - 6 and 7 November 2026

Scope: the secret sources, the TLS client's record and handshake paths, the drivers' row
decoders, every module that writes a secret into another protocol in place of a placeholder,
the pool's reset, the heap-dump redaction, log masking, the admission webhook, checkpoints.

### Findings

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | LDAP | The placeholder JNDI holds was a counter (`...:1`) and was replaced in **any** simple bind. Typed into a Spring Security login form it bound as the service account; with `authentication=kerberos` the socket ran the service's bind and reported success for any user; one registration's password went to another registered server. | high | #233 |
| 2 | SMTP | Envelope addresses went into `MAIL FROM`/`RCPT TO` unchecked: a recipient with a line break sent further commands in the logged-in session (more recipients, a `DATA` of its own). | high | #237 |
| 3 | Heap-dump redaction | A password beyond ASCII lies in a compact `String` as Latin-1, which was not looked for - it stayed in the "redacted" copy, and the final check passed it. The tests' `NoSecretInHeap` had the same gap. | high | #247 |
| 4 | Pool | `setCatalog`/`setSchema` stayed where the last borrower took them; MySQL's reset keeps the database, a foreign driver resets nothing - the next borrower got another tenant's schema. | high | #239 |
| 5 | HTTP (JGit, Kubernetes, gRPC, Elasticsearch) | A placeholder's secret was written into a request to **any** host: a submodule's host from `.gitmodules`, a redirect's. | high | #243 |
| 6 | Checkpoints (CRaC, SnapStart) | Field key rings, the log masker and secret watches held keys for the application's lifetime: `seclume-crac` refused every checkpoint, and without it the image held the data keys and keyed tags that test password guesses offline. | high | #248 |
| 7 | Redis | The password was written in wherever the placeholder stood, not only in the password argument of `AUTH`/`HELLO` - a value the application stores could carry it into Redis. | medium | #220 |
| 8 | AWS | The session token likewise, outside its `X-Amz-Security-Token` header. | medium | #221 |
| 9 | HTTP | Credentials were written into the request target (path, query), where users' input goes and which servers log and echo. | medium | #222 |
| 10 | NATS | The password went into the first placeholder of the `CONNECT` line - the connection's `"name"`, which the server logs, if it held one. | medium | #234 |
| 11 | SCRAM | The iteration count is the server's to choose; a low one makes the client's proof cheap to brute-force. Now at least 4096 (RFC 7677), configurable. Before that, a count of more than eight digits wrapped. | medium | #223, #213 |
| 12 | JWT | A token was accepted in a form other than the one it is signed in (padded or non-canonical base64url), and an unknown `crit` header was not refused (RFC 7515). | medium | #228 |
| 13 | TLS | A decrypted record stayed in its buffer after it was read; the server's `CertificateRequest` was read leniently. | medium | #216, #217 |
| 14 | MySQL, Oracle | A row's cells (MySQL) and a row (Oracle) were not held to the bounds of the answer they are in. | medium | #219, #225 |
| 15 | Secret sources | `SecretFetch` did not check a chunk's CRLF and took other transfer codings; `HostnameMatch` resolved an IPv6 literal through DNS; Vault transit refused a secret of exactly its maximum length. | medium | #211, #212, #210 |
| 16 | Local secret sources | `provider=process` in its standard-output form deadlocked; a helper or agent that never answered blocked for ever. | medium | #230 |
| 17 | R2DBC | The placeholder rewriting read past PostgreSQL `E'...'` and Oracle `q'[...]'` literals and into identifiers such as `col$1`. | medium | #236 |
| 18 | Admission webhook | Its `JAVA_TOOL_OPTIONS` replaced what a container took from a ConfigMap through `envFrom`. | medium | #238 |
| 19 | Log masking | A secret was found only as itself and its padded Base64 - not in a Basic header, percent-encoded, JSON-escaped or unpadded. | medium | #246 |
| 20 | OAuth | A token's announced lifetime was believed up to overflow; now at most a day. | low | #229 |
| 21 | RabbitMQ | The lengths in `Connection.Start-Ok` were believed: an index exception instead of a refusal, and the socket left open. | low | #232 |
| 22 | SSH | Asked for another key type's algorithm, the JSch identity threw instead of declining. | low | #235 |
| 23 | PostgreSQL | A `DataRow` with more or fewer values than its `RowDescription` has columns was read as far as it went. | low | #252 |

### Reviewed, nothing found

- **Kafka**: the SASL rewriter's framing and its placeholder slot.
- **MongoDB**: `BsonReader` against hostile documents; the handshake's SCRAM.
- **Field encryption**: AES-GCM-SIV with the key commitment, the HKDF derivation per column.
- **OAuth**: the client assertion (`private_key_jwt`).
- **SQL Server**: TDS encryption negotiation - tolerable as documented.
- **Windows**: DPAPI and Credential Manager zero before they free.
- **Mail**: IMAP, POP3 and SMTP login - STARTTLS refuses bytes sent ahead of the handshake, the
  password goes as an IMAP literal, SASL PLAIN and XOAUTH2 are built in native memory.
- **NATS**: NKey seed decoding, CRC and signing.
- **Admission webhook**: its JSON parser and the JSON patch it answers with.
- **Heap dumps**: `DumpFolder` - finished dumps only, the original deleted only after a clean
  copy.

### Accepted residuals

- **macOS Keychain**: the `CFData` holding a secret is released without being zeroed: writing
  through Apple's `const` pointer risks a crash. The copy seclume makes is wiped.
- **LDAP**: whoever has the placeholder (from a heap dump) and can make the application bind as
  the service account's own DN still gets that bind; the wire cannot tell the two apart.
- **Log masking**: in a Basic header, the one or two Base64 characters the password shares with
  its neighbours stay visible.

## Round 2 - 7 November 2026

Scope: the tools around the drivers (`seclume-verify`: the report, `--print-pin`, `--migrate`,
`--split`), the framework integrations' password checks (Spring Boot, Micronaut, Helidon,
Quarkus), `seclume-gcp`, `seclume-azure`, `seclume-opentelemetry`, and the question left open
in round 1: what the drivers send under the default `tls=prefer`.

### Findings

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | `seclume-verify --print-pin` | It connects without checking the certificate, because the key is what it wants to find out - and then logged in: the secret was read and sent to whoever had answered. | high | #256 |
| 2 | PostgreSQL, MySQL | The password itself - PostgreSQL's `password` method (and `ldap`, `pam`, `radius`), MySQL's `caching_sha2_password` full path, `sha256_password`, `mysql_clear_password` - went over TLS that checked no certificate, the default `tls=prefer`; PostgreSQL's even without TLS. A server in the middle asked and got it. Now only with `verify-full` or `tlsPin`; MySQL has an opt-out. | high | #258 |
| 3 | `seclume-verify --migrate` | Printed passwords: Connector/J's `user:password@host` and key-value hosts, a braced mssql-jdbc value split at its `;`, an Oracle password with an `@`, the first 30 characters of an unknown URL. mssql-jdbc property names in another case were not recognised, so `TrustServerCertificate=true` was not called unsafe. The report's URL line kept nested secret settings (`token-value=`). | medium | #253 |
| 4 | Spring Boot, Micronaut, Helidon | The password checks matched property names only; a password in an environment variable (`SPRING_DATASOURCE_PASSWORD`, `DATASOURCES_DEFAULT_PASSWORD`, `JAVAX_SQL_DATASOURCE_..._PASSWORD`) - how containers pass one - was never named. Micronaut's also missed Hikari's `data-source-properties.password`. | medium | #254 |
| 5 | Quarkus | The datasource password was refused only at build time, but it is a runtime property: the environment, a `config/application.properties`, a mounted secret were never checked. | medium | #255 |
| 6 | `seclume-verify --split` | A split that failed at a later file left the earlier shares on disk while saying "no shares written"; on Windows a share took its directory's ACL; the shares were held in memory that is neither locked nor kept out of core dumps. | medium | #257 |
| 7 | `seclume-crac` | Private keys in OpenSSL's or CNG's memory - a TLS server's or client's, a service account's, SSH and JWT signing keys - stayed for the life of the application and were not counted: a checkpoint was taken with them in the image while FEATURES.md said nothing secret was left. | medium | #261 |

### Open

None. The question left here - private keys in a checkpoint image - was decided on
8 November 2026: a key that can be read again from its source is freed before the checkpoint
and read again on first use after the restore; one that cannot makes `seclume-crac` refuse the
checkpoint (#261).

### Reviewed, nothing found

- **GCP**: the service account file is read by a provider into native memory, `private_key`
  unescaped there and decoded by OpenSSL at once; the public fields are bounded.
- **Azure**: the Shared Key policy decodes the account key into native memory per request and
  wipes it; the string to sign matches the SDK's (tested request by request).
- **OpenTelemetry**: the access log exporter and the metrics carry facts, statement shapes and
  counts, never a value.
- **`seclume-keys`**: `SeclumeKeys.privateKey` reads a key once and closes its provider.

## Round 3 - 8 to 12 November 2026

Property and model tests of the parsers that decide where a secret goes, then the modules
the last round named and the rest of the network-facing ones: `seclume-keys`, `seclume-jwt`,
the admission webhook's server, the access log, `seclume-diff`, `seclume-http`,
`seclume-mail`, `seclume-ldap`, `seclume-r2dbc`, `seclume-redis`, `seclume-kafka`,
`seclume-nats`, `seclume-rabbitmq`, `seclume-ssh`, `seclume-elasticsearch`, `seclume-grpc`,
`seclume-jgit`, the cloud providers (`seclume-aws`, `seclume-azure`, `seclume-gcp`), and of
MongoDB the URL, the SRV lookup and the logins, and of its driver the wire, the sessions,
the topology, cursors, change streams and bulk writes. A finding was reproduced by a test
that failed before its fix, with these exceptions, which have a test that passes with the
fix and was not run against the code before it - there are no MongoDB libraries where the
fixes were written: #19 and #20 (#299), #21 and #22 (#300), #26 (#304). #17, #23 and #24
are about time, and were measured before and after.

The first run of the differential tests in CI (#286, run 42982946717) found no difference
between seclume and pgjdbc, mssql-jdbc or ojdbc; MySQL's two failures were a test's own URL.

### Findings

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | `seclume-http` | A chunked body was recognised by `transfer-encoding: chunked` with exactly one space. `chunked` without one, after a tab, or after `gzip,` was taken for no body - and a request-like text in the body for the next head, with the secret written into it: into a document the server stores. Found by a model test. | high | #273 |
| 2 | URLs in messages | `JdbcUrl.redact` hid only `?key=value`: a password in the authority (`app:pw@db`), Oracle's `scott/pw@`, SQL Server's `;password=`, MySQL's `(password=...)` came back verbatim in every "not a seclume URL" message and Spring Boot's diagnosis; `parse` took `user:pw@host` for a host. Found by a property test. | medium | #266 |
| 3 | Admission webhook | The JDK's HTTP server has no request timeout and served on a fixed pool: a few connections that send nothing held every thread, the API server's calls timed out, and with `failurePolicy: Ignore` pods went in unchecked. | medium | #282 |
| 4 | Access log | A log opened again continues its chain, and its next checkpoint signed over entries someone had appended, correctly chained, while the application was down; the verifier called them vouched for. `log.opened` now names the last signed entry and the verifier the ones after it. | medium | #284 |
| 5 | `seclume-keys` | A Vault PKI or SPIFFE key replaced by a renewal was freed by a timer a minute later - and not at all by a checkpoint or a close in that minute: in the image, and in OpenSSL's memory after close. | medium | #263 |
| 6 | `seclume-keys` | A pair pushed by the SPIFFE agent, or renewed on its timer, between a checkpoint and the first use after the restore was installed with its key; the restore then installed another and forgot that one without freeing it. Found by a flaky CI run. | low | #285 |
| 7 | `seclume-jwt` | An EC key on another curve than the algorithm names (P-384 for `ES256`) signed tokens RFC 7518 forbids. | low | #283 |
| 8 | Oracle | `getColumns` said `Y`/`N` for `IS_NULLABLE` and gave a character column's size in bytes. | low | #287 |
| 9 | `seclume-http` | A request head whose secrets came to more than twice the head and 64 KB ended in an `IndexOutOfBoundsException` out of the socket's `write` (bounds-checked; nothing overwritten). | low | #288 |
| 10 | `seclume-r2dbc` | On PostgreSQL a bind index was the i-th placeholder present, so in `$1 ... $3` index 1 bound `$3`, and `$01` and `$1` were two parameters. | low | #289 |
| 11 | PostgreSQL | The application's own `DISCARD ALL` or `DEALLOCATE ALL` dropped every prepared statement on the server, and the driver went on using its cached plans and those of open statements: each failed with `prepared statement "seclume_1" does not exist` until the connection was closed. | low | #291 |
| 12 | `seclume-redis` | A server that does not know a command answers with its arguments: Redis 5 has no `HELLO`, and gave the password of Lettuce's `HELLO 3 AUTH user password` - written in from native memory - back in its error. Lettuce made a `String` of that line, the message of an exception; so did the login for Jedis of a server without `AUTH`. Errors that follow a password are now searched for it before the client reads them. | medium | #293 |
| 13 | `seclume-kafka` | The CA certificates of a JKS or PKCS12 trust store were written to a file in the temporary directory and read again at every connection: a cleaner that removed it ended every reconnect, and a file someone else wrote under that name decided whom the client trusts. | low | #294 |
| 14 | `seclume-nats` | Over `nats://` without TLS the `CONNECT` line, the password written into it in native memory, went to the socket's stream through a heap array that was left as it was. | low | #295 |
| 15 | `seclume-diff` | The differential tests against pgjdbc, Connector/J, mssql-jdbc and ojdbc skip without a server, and no CI job started one: of the module CI ran `PgBouncerTest` alone, while TESTING.md and SECURITY-QUALITY.md said every pull request. Oracle's `getColumns` was never compared, in addition (#8). | process | #286 |
| 16 | `seclume-aws` | A source that answered with temporary credentials already within five minutes of their end - the instance metadata service, until it has the next - was asked again for every request. Each answer was a new generation, three are kept, and the fourth request closed the credentials the first had just been signed with: its head was refused, "credentials are gone". The core's `AwsInstanceRole` asked the metadata service for every use under its lock. | low | #296 |
| 17 | `seclume-aws` | `SessionTokenSocket` copied a request's whole head for each byte of it (241 µs of CPU for 1500 bytes, 4.4 µs now) and wrote a chunked body's framing a TLS record per byte. | low | #296 |
| 18 | `seclume-mail` | The same as #12 for SMTP, POP3 and IMAP: a server that answers a line it did not understand with that line gave the password back, and every reply line became a `String`, a refusal the message of an exception. Lines that follow a credential are now searched for it in native memory, as it was sent and as it is, until the login is over. | medium | #298 |
| 19 | `seclume-mongodb-driver` | The largest reply was whatever the `hello` named as `maxMessageSizeBytes` - answered before the login - and a reply's announced length is allocated once it is below that: a server naming 2 GB had the client allocate 2 GB for a 16-byte header. Capped at the 48 MB of every server. | low | #299 |
| 20 | `seclume-mongodb-driver` | A document named `cursor` inside the application's data was read like the reply's cursor: its `firstBatch` documents came back immutable. | low | #299 |
| 21 | `seclume-mongodb-driver` | The monitor - one thread for all servers - read a `hello` outside its `try`: one with a field of an unexpected type (`tags`, `hosts`, `electionId`, a member that is no address) threw through the thread and ended it. No server was looked at again for the life of the client. | medium | #300 |
| 22 | `seclume-mongodb-driver` | `close()` waited `serverSelectionTimeoutMS` for a server to end its sessions on, when none was known. | low | #300 |
| 23 | `seclume-http` | The same as #17 where every HTTP client goes through: the head collected so far was copied for each byte of it (316 µs for a head of 1491 bytes, 15 µs now), chunk framing went a TLS record per byte. | low | #301 |
| 24 | `seclume-redis` | The follower that finds the password's place looked at every byte a connection writes, a value's too: 351 µs of its own for a `SET` of 64 KiB, 0.5 µs now. | low | #302 |
| 25 | `seclume-mongodb-driver` | A client `bulkWrite` without a session of the application's ran in a server session that was given back with the command's reply; a `getMore` for results that did not fit that reply named no session, and the server refused it (error 13, in the CI with the test alone). | low | #303 |
| 26 | `seclume-mongodb-driver` | A batch too large for one message was encoded whole to find that out, halved, and encoded again - from the limit for every part. | low | #304 |
| 27 | `seclume-mongodb-driver` | `hasNext()` of a change stream looped on a cursor the server had closed - after the `invalidate` that follows a dropped collection - and never returned: a thread spinning on a CPU (the CI jobs with the test alone did not end). | medium | #305 |
| 28 | `seclume-diff`, `seclume-oracle` | The differential run's comparison of the catalogue looked columns up in lower case; Oracle has them in upper case, neither driver had a row, and that counted as agreement. Compared at last, `getColumns` said `VARCHAR` for an `NVARCHAR2` column where the result set's metadata and ojdbc say `NVARCHAR`. | low | #309 |
| 29 | `seclume-mongodb-driver` | Every failed `getMore` was taken as the server's refusal and the cursor's id forgotten. After a lost connection or a timeout on this side the server still held the cursor, and `close()` did nothing: it stayed open there until the idle timeout. | low | #311 |
| 30 | `seclume-mongodb-driver` | An aggregation ending in `{ $merge: "name" }` - the short form - wrote, and then failed reading its results back: only the document form was expected. | low | #311 |
| 31 | `seclume-mongodb-driver` | `dropIndex` and `dropIndexes` passed on the server's NamespaceNotFound for a collection that is not there, where `drop()` does not. | low | #311 |

### Open

- Making `differential.yml` a required check once it has been green for a while (#286).

### Reviewed, nothing found

- **Key files** (`seclume-keys`): OpenSSL's decoder is given no passphrase callback that
  could fall back to a prompt; `NativeKey` wipes what it decoded; the PEM and DER readers are
  fuzzed (`KeyFilesFuzzTest`).
- **JWT verification** (HMAC tokens only - a public key needs no secret handling): the
  header's `alg` must be the key's own, so `none` and another algorithm are refused; `crit`
  is refused; every part must be base64url as RFC 7515 writes it, so one token has one
  spelling; the MAC is compared in constant time (`MessageDigest.isEqual`).
- **Mail**: SMTP, IMAP and POP3 refuse a server without STARTTLS, and bytes it sent after its
  answer to STARTTLS and before the handshake; a login over `tls=none` is refused at
  configuration. Envelope addresses refuse line breaks and angle brackets; DATA makes every
  line end CRLF and doubles a leading dot, so no message ends early (SMTP smuggling). IMAP's
  `LOGIN` sends the password as a literal; POP3's `PASS` refuses one with a line break.
- **LDAP**: StartTLS refuses a refusal and bytes before the handshake; the bind is rewritten
  only for the placeholder's own bind DN on its own server, its BER lengths computed again and
  any length JNDI does not write refused.
- **HTTP**: a placeholder is bound to the certificate-checked `host:port` of its connection;
  the request line and HTTP/2's pseudo-headers are never rewritten; HTTP/2 header blocks are
  encoded again without indexing - a secret never indexed - so the server's dynamic table
  stays empty and cannot drift from the client's; Huffman-coded strings are refused.
- **Redis**: the password is written only into the password argument of `AUTH` or
  `HELLO ... AUTH`, the commands followed from the connection's first byte and stricter than
  the server reads them; a placeholder that comes back as data is never replaced; anything
  that cannot be followed ends the replacing for the connection.
- **Kafka**: a placeholder is replaced only inside the auth bytes of a SaslAuthenticate
  request that is whole in one buffer, both lengths written again, and taken once; PLAIN and
  OAUTHBEARER refuse to run without seclume's TLS; the check of the broker's host name
  cannot be switched off.
- **NATS**: the placeholder is replaced only as the value of `"pass"` or `"auth_token"`
  right after `{` or `,`, JSON-escaped in native memory; a password the application set
  itself is refused; with TLS configured nothing is sent before the handshake.
- **RabbitMQ**: always TLS; the PLAIN response has to be exactly `\0user\0placeholder` or
  nothing is sent; both lengths are written again in native memory.
- **SSH**: signatures are made in OpenSSL; SHA-1 `ssh-rsa` is not offered; the ECDSA
  signature is converted correctly, P-521's long form included.
- **MongoDB**: SCRAM-SHA-256 only, the server's signature checked, proof and command wiped
  once sent; an SRV target has to lie within the URL's domain and be a plain host name, a
  TXT record may set three options and plain values only; TLS and the host name check cannot
  be switched off, however the option is spelled.
- **Elasticsearch, gRPC, JGit**: `https://` only; a placeholder's secret goes to the nodes
  named, or to the first server it is written for - a redirect's host gets the placeholder.
- **AWS**: the secret key is read for one signature and wiped; the session token is hashed
  into the canonical request from native memory and written by the socket into the value of
  the one `X-Amz-Security-Token` header of a request head, never into a body, a trailer, the
  request target or another header; two such headers are refused. The container endpoint is
  asked without TLS only at a link-local or loopback address; STS's refusal is reported by
  its status, not its body. A presigned URL with temporary credentials is refused.
- **Azure**: the account key is decoded and used in native memory for one signature; the
  string to sign is compared with the SDK's by a test.
- **GCP**: the service account file is read into native memory, the key decoded by OpenSSL
  from there; only its public fields become strings.
- **R2DBC**: the `password` option is refused; the SQL lexer leaves literals, comments,
  E-strings, dollar quotes and Oracle's `q'...'` alone.

### Accepted residuals

- `seclume-http`: only the first placeholder in one HTTP/2 field value or one Basic credential
  is replaced; a second goes out as the placeholder, which the server refuses.
- `seclume-http`: a placeholder in any header line is replaced, so a header an application
  fills from user input could carry one a user had seen - a placeholder is not a secret, but
  it is bound to one server and has a random 96-bit nonce per process.
- `seclume-redis`: `redis://` sends `AUTH` without TLS, as Redis does; `rediss://` is for
  anything beyond the loopback.
- MongoDB: a login reply may be 48 MB before it is refused - from a server whose certificate
  was checked; and the wire headers are written in the machine's byte order, right on x86 and
  ARM only.
- `mongodb+srv://`: a host of three labels under a public suffix (`db.co.uk`) lets any name
  under that suffix be a target, as the specification has it; the target's certificate is
  still checked.
- `seclume-aws`: `SeclumeS3Presigner` puts the bucket name into the host unchecked; a name
  with a `/` or `#` gives a URL signed for another host, which S3 never sees. The name comes
  from the application.
- `AwsInstanceRole.use` holds its lock while the caller works with the credentials - a KMS
  or Secrets Manager call - so those calls of one role run one after another.
- `seclume-r2dbc`: the factory provider puts the host and database name into the JDBC URL
  unencoded; both come from the application's configuration.

## Round 4 - 13 November 2026

Scope: the TLS client's trust path again (`ClientHandshake`, `Tls12Handshake`,
`CertificateTrust`, `HostnameMatch` with `PublicSuffixes`, `HandshakeSignature`, `Finished`,
`RecordProtection`, `TrustChoice` and the pin), siblings of earlier fixes in other modules -
the HTTP/1.1 framing of `seclume-http` (#273) against `seclume-aws`'s, the quoting of session
values against that of the catalogue queries - the field encryption's decryption path, the
JWT and webhook HMAC checks, the access log's verifier, the admission webhook's injection,
the heap-dump endpoint and folder, `ProcessSecretProvider`, SCRAM in all its users, and the
drivers' result paths for values that are hard to read. Done with an AI assistant (Claude).
Maven Central could not be reached where it was done: each fix was compiled with `javac
--release 25 -Xlint:all,-restricted -Werror`, and its new tests were run with a minimal
JUnit-API shim, against the fix and - where the API allowed - against the code before it,
where they failed. The database tests added are for CI.

### Findings

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | `seclume-aws` | `SessionTokenSocket` recognised a chunked body only by `transfer-encoding: chunked` with one space - the gap round 3 closed in `seclume-http` (#273). Written `Transfer-Encoding:chunked`, with a tab, `gzip, chunked`, on two lines or next to a `Content-Length`, the chunks were taken for the next head, and the session token was written into an `X-Amz-Security-Token` line in the body and the trailer: into the object S3 stores. | medium | #322 |
| 2 | PostgreSQL | `DatabaseMetaData` quoted names and patterns as `'...'` with the quotes doubled. With `standard_conforming_strings` off, `\'` is an escaped quote, and a pattern `\' or true --` ended its literal: SQL injection through `getTables`, `getColumns` and the rest. | medium | #323 |
| 3 | PostgreSQL | A session value ending in `$seclume` made a dollar-quote tag with the closing tag's first `$`: the quote closed early, and `setSessionContext` failed with a syntax error. Not an injection - the leftover is fixed text. | low | #324 |
| 4 | MySQL, Oracle | Temporal text of the binary protocol, MySQL's `YEAR` as a date, Oracle's zoned timestamp and interval text and the `ORA-nnnnn` numbers were written with `String.format`'s `%d` in the default locale: under `ar-EG` or `th-TH-u-nu-thai` the digits were not ASCII, and `Timestamp.valueOf` refused them. The MySQL text was also ten times slower than it needs to be. | low | #326 |
| 5 | JDBC (all four) | The temporal getters and `getObject(i, Class)` let `IllegalArgumentException` and `DateTimeParseException` out for MySQL zero dates, PostgreSQL's `infinity` and years past 9999, and `UUID.fromString`'s for an unreadable UUID - past `catch (SQLException e)`. | low | #327 |

### Open

- **MD5 and `mysql_native_password` over an unauthenticated connection** (decided and fixed
  in #360: refused unless `allowLegacyHashOverUnverifiedTls=true`, row 81). TLS.md said these
  send "a proof, not the password, and are not affected". But under the default `tls=prefer`
  (or `require`), a server in the middle can answer a SCRAM-configured login by asking for
  `md5`. It then gets `md5(md5(password || user) || salt)` for a salt it chose: one fast hash
  per guess, cheaper to brute-force offline than the SCRAM proof with one iteration that round
  1 refused (#223). `mysql_native_password` is the same with SHA-1. `requireAuth=!md5`
  closes it per URL. Whether `md5` and `mysql_native_password` should, like the cleartext
  methods since #258, need `verify-full` or `tlsPin` unless opted out is a decision with
  compatibility cost (YugabyteDB's default is md5), so it is left here and not changed.

### Reviewed, nothing found

- **TLS 1.3 and 1.2 client**: the flight order is enforced message by message, and
  `requireAuthenticatedServer` holds on both paths. CertificateVerify is checked whether or
  not a trust store is set, with `rsa_pss_rsae`/`rsa_pss_pss` kept to their key types and no
  PKCS#1 in TLS 1.3. The Finished is compared in constant time over the right transcript. The
  downgrade sentinel is checked whenever TLS 1.3 was offered. TLS 1.2 needs secure
  renegotiation, verifies the ServerKeyExchange over both randoms, and refuses a
  HelloRequest. A record's tag is checked before its type is read, and a sequence number
  never wraps.
- **Trust**: `CertificateTrust` uses the JDK's PKIX (EKU included) with the TLS 1.3 key-usage
  type, then `HostnameMatch`. That match uses SAN only, one leftmost whole-label wildcard,
  never over an ICANN public suffix, IP literals only against iPAddress, and nothing
  resolved. A pin replaces chain and name for the connection that names it, on both stacks;
  `--print-pin` stops after the handshake.
- **Field encryption**: the commitment is checked before AES-GCM-SIV, mode and key are taken
  from the header and checked, and a failed tag zeroes the output.
- **JWT and webhook HMACs**: `alg` must match, `crit` is refused, every part is canonical
  base64url, and MACs are compared with `MessageDigest.isEqual`. Stripe's tolerance check
  cannot be passed without a valid signature for the timestamp.
- **Access log verifier**: chain, sequence, the hash as last field, checkpoint signatures by
  the expected key, `vouched` on reopening; the reopening log verifies the last checkpoint's
  signature before it vouches.
- **`ProcessSecretProvider`**: an owner-only temporary directory, `mkfifo -m 600` by
  absolute path, the read end opened first, and the watchdog's timeouts.
- **SCRAM** in PostgreSQL, Kafka and MongoDB: the server nonce must extend ours, at least
  4096 iterations, the server signature is checked before success is believed, and
  PostgreSQL refuses an `AuthenticationOk` that skipped it - and, since the audit, a
  `ReadyForQuery` in place of it (Audit, finding 8).
- **SPIFFE trust manager**: the chain must lead to the bundle of the trust domain the SVID
  names, and exactly one URI SAN is allowed.
- **HTTP/2 rewriting**: padding and priority are bounded, Huffman is refused, every block
  is re-encoded without indexing, and pseudo-headers are never rewritten.
- **Redis password slot** after the skip-ahead of bulk strings: the command name and the
  third element are still read byte by byte, and only `AUTH`'s and `HELLO ... AUTH`'s slot
  is replaced.
- **Pool reset**: the borrow is marked used through `unwrap` too, and catalog, schema,
  network timeout and the driver's session reset are put back at the return.
- **Identifiers in SQL text**: savepoint, schema and catalog names are checked against plain
  identifier patterns on all four drivers. SQL Server and Oracle catalogue literals double
  their quotes (neither has backslash escapes), and MySQL's escape both.

## Round 5 - 13 November 2026 (test quality)

Scope: not a reading of the code against its claims, but of the tests against the code - the
surviving mutants PIT listed for `pool`, `internal`, `secret` and `tls` (run 43416680859), and
for each the question what a test would have to check to notice it. Where that test found the
code wrong, it is a finding here. Done with an AI assistant (Claude). Maven Central and a
JDK 25 could not be reached where it was done: new tests were compiled against the core
built with JDK 21 (`--enable-preview`, the four JDK 22 FFM renames patched in a copy), run on
a minimal JUnit-API shim, and each targeted mutant was applied to a copy of the source to see
the new tests fail on it. PIT in this pull request's CI is the measure.

### Findings

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | JDBC URL redaction | `JdbcUrl.redact` took an `@` before the first `//` for Oracle's `user/password@` and stopped when no `/` came before it, also when it had hidden nothing: `jdbc:oracle:thin:@//app:secret@db:1521/svc` - EZConnect with a login typed into its authority - came back with the password in it, in the message that names a wrong URL. `JdbcUrlPropertyTest` had no such family; it has now, and fails on the code before. | medium | #340 |
| 2 | SCRAM | The class promises an arena "zeroed on close". The `c=` value's source - the GS2 header and the channel binding data, the server certificate's hash - was copied into a buffer no field held, so `close()` could not wipe it and the arena was freed with it in it. Not a credential; the promise did not hold. | low | #340 |

### Reviewed, nothing found

- **Pool return path** (`PooledConnection.restore`/`close`, `adopted`): rollback before
  auto-commit is put back, warnings cleared after a use, leaked statements closed, the statement
  cache emptied by a session reset, the driver told to forget the handle; an adopted session
  keeps its transaction while borrowed (AGENTS.md) and is reset on return, and is not renewed
  under an open transaction. Each now checked to the call with a recording driver.
- **Statement cache**: no statement is handed to two borrowers, and maxRows, query timeout,
  fetch size and direction, max field size, parameters, warnings and batch are put back to the
  driver's defaults - never run before without a server, as the stub's statements refuse every
  getter.
- **`WireBuffer`**: `clear()` wipes the content written or read and not a byte more; growth
  wipes what it leaves.
- **`HostnameMatch`**: an address matches only an iPAddress entry; IPv4-mapped addresses
  compare as what they are; entries that are no name are skipped.

## Audit - November 2026

Scope: the whole repository, read against its claims (THREAT-MODEL.md, FEATURES.md,
ENCRYPTION.md, DIAGNOSTICS.md, the Javadoc), with an AI assistant (Claude). Every finding was
shown with a proof of concept using decoy secrets and stand-in servers that only answer
protocol text or dribble bytes.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | CI security gate | A gated test passed when any single case passed, and the gate read its manifest from the change under review (GHSA-r2cr-rj9g-qrhc). | process | #360 |
| 2 | Build inputs | Container images by tag, the Maven wrapper without `distributionSha256Sum`; a wrong dependency checksum was a warning. | process | #360 |
| 3 | `ForbiddenApiTest` | None of eight evasions was found (double space, fully qualified name, `Charset.decode`, `clone()`, `Scanner`, an allow comment inside a literal or on the line before, a line break). The check reads code now, comments and literals out across lines; seven are reported. A marker on a comment line of its own still frees the line under it - it is as plain in a diff as one at the end of the line. | process | #360 |
| 4 | `ErrorMessageTest` | One of five ways to put a secret into an exception message was found. `apiKey`, `pw`, `bearer` and a message built in a local variable are found now; `key` and `auth` are left out, as they name options far more often than secrets. | process | #360 |
| 5 | Secret providers | `provider=process` in a JDBC URL ran a program; an application that takes URLs or properties from its users ran their commands. | high | #360 |
| 6 | Pool statement cache | A cached statement kept the result set of its last execution: the next borrower read the previous borrower's (tenant's) rows through `getResultSet()`. | low | #360 |
| 7 | Pool renewal | A borrow that had handed out a statement could still be renewed; a session change the driver did not see (`select app.enter_tenant(42)`) was lost and the next statement ran as the login role. | medium | #360 |
| 8 | PostgreSQL | A `ReadyForQuery` during the login ended it as a success: no `AuthenticationOk`, so neither `requireAuth`, nor SCRAM's server signature, nor Kerberos' mutual authentication was checked. Under `tls=prefer`/`require` anybody in the middle was taken for the database with `requireAuth=scram-sha-256` set. Round 4 listed the SCRAM check as sound; it held for `AuthenticationOk` only. | medium | #360 |
| 9 | MySQL quoting | In GBK, Big5 or SJIS a lead byte took the escaping backslash, and a literal became SQL; values beyond ASCII now go as `_utf8mb4 X'...'`. | medium | #360 |
| 10 | Heap dump endpoint | A secret that could not be read was skipped, and the dump went out as redacted with it inside. | high | #360 |
| 11 | HTTP credential placeholders | A placeholder was replaced in every header line; typed into a query, a cookie or `X-Opaque-Id` it went out as the secret. | high | #360 |
| 12 | R2DBC | Host, port and database went into the URL unchecked: a database with a query of its own set the login, the STS endpoint and any other option. | high | #360 |
| 13 | JWT | `crit`, `exp` and `nbf` were looked up in a way that answered "absent" for JSON that could not be read up to the field: an expired token with such a payload passed. | low | #360 |
| 14 | OpenSSL signing key | `close()` freed the key while another thread signed: a use after free (SIGSEGV, heap corruption). | medium | #360 |
| 15 | Pool rotation | A login under way during `rotateSecret()` was kept and lent with the old secret. | medium | #360 |
| 16 | Pool session context | A resolver that threw lost the connection; two such requests emptied a pool of two. | medium | #360 |
| 17 | PostgreSQL startup | A zero byte in user, database or `applicationName` began a startup parameter of its own (`options=-c search_path=...`). | medium | #360 |
| 18 | MySQL handshake | A zero byte in user or database shifted the fields of the HandshakeResponse. | medium | #360 |
| 19 | Oracle descriptor | Service and host went into `(DESCRIPTION=...)` unchecked: a service name added `SERVICE_NAME` or `INSTANCE_NAME` of its own. | medium | #360 |
| 20 | Numbers (PostgreSQL, MySQL, Oracle) | Values beyond a long wrapped silently: 18446744073709551621 read as 5. | medium | #360 |
| 21 | Vault KV | A KV secret without a lease was read once and never again; a rotation in Vault never arrived. | medium | #360 |
| 22 | HTTP placeholders | Placeholders were a shared nonce and a counter: one seen in a log named all others. | medium | #360 |
| 23 | Log masker refresh | A secret that could not be read on refresh was dropped from the masker until the next one. | medium | #360 |
| 24 | AWS temporary credentials | The secret key and session token were not wiped before a CRaC or SnapStart checkpoint. | medium | #360 |
| 25 | Field encryption shredding | A shred while the subject's key was being read let the reader cache the shredded key and read on. | medium | #360 |
| 26 | Access log verify | With a key, a log without a single signed checkpoint passed; anyone who can write the file rebuilds the chain. The library's `Result.vouched()` asks what `seclume-verify audit` asks. | medium | #360 |
| 27 | `seclume-verify migrate` | Option values from the source URL were written unencoded: `applicationName=billing&tls=off` turned TLS off. | medium | #360 |
| 28 | Patroni topology | A member not in the URL, named by the REST answer over plain HTTP, was connected to with the password. The drivers pass the URL's hosts; an answer may reorder them, not add one. | medium | #360 |
| 29 | Redis codec | A ciphertext copied to another key opened there; `encodeValueFor`/`decodeValueFor` bind it to the key, and ENCRYPTION.md says what the codec alone does not. | medium | #360 |
| 30 | SPIFFE trust | Without `peer-ids` any workload of any federated trust domain was trusted as a server (as FEATURES.md said). Only the workload's own trust domain is, now. | medium | #360 |
| 31 | Driver login | A server dribbling bytes held a login, and the pool's thread and permit, without end. | low | #360 |
| 32 | Query timeout | A server that ignores the cancellation held a statement without end; a kill stage closes the connection after a grace, in all four drivers. | low | #360 |
| 33 | Pool probes | The capacity and idle-limit probes had no timeout; a connection closed by the probe's deadline was lent. | low | #360 |
| 34 | Pool error paths | An `Error` (`StackOverflowError`) kept the permit; housekeeping died on one. | low | #360 |
| 35 | Patroni nesting | A nested answer was a `StackOverflowError` out of connect. | low | #360 |
| 36 | PostgreSQL arrays | `{{{{...` was a `StackOverflowError` out of `getArray()`. | low | #360 |
| 37 | SQL Server `sql_variant` | A `sql_variant` holding a `sql_variant` recursed; 8016 bytes were a `StackOverflowError`. | low | #360 |
| 38 | Oracle JSON | Cycles and shared nodes: 17 bytes a `StackOverflowError`, 206 bytes an `OutOfMemoryError`. | medium | #360 |
| 39 | Oracle DH | The server's DH group and an exponent as long as the prime: years of CPU in connect. | low | #360 |
| 40 | PostgreSQL statement | A break while rows arrived swapped released buffers; a `DataRow` without `RowDescription` was taken. | low | #360 |
| 41 | Result set values | Unreadable values of a hostile server escaped as `IllegalStateException` and the like. | low | #360 |
| 42 | Connection assessment | `tls=prefer` and `require` - encrypted, server not authenticated - gave no warning. `Secured.serverAuthenticated()` says which it is, and the grade asks it. | low | #360 |
| 43 | Driver login | A secret provider's `RuntimeException` during the login left the driver as an unchecked exception, past callers that catch `SQLException`. | low | #360 |
| 44 | LDAP | `SeclumeLdap.register` compared the trust choice through `String.valueOf`; with a pin (a `byte[]`) the same registration was refused as different. A functional bug that fails safe. | low | #360 |
| 45 | Result set values | A short Oracle ROWID or DATE, and a SQL Server value cut short, left the getter as an index or state exception. | low | #360 |
| 46 | JDBC URL | A key given twice took its last value: `tls=verify-full&...&tls=off` was off. A key given twice is refused. | medium | #360 |
| 47 | Kafka encryption | A value is bound to its topic, not to its record's key; within a topic it can be copied under another key. Documented, and pinned by a test. | medium | #360 |
| 48 | JGit credentials | The placeholder was bound to the first server that asked, a submodule's host among them. `SeclumeGit.credentials(user, spec, remoteUrl)` binds it to the remote. | medium | #360 |
| 49 | Spring result limit | Whether the URL set a limit was a text search: the word in another option's value meant no limit. | low | #360 |
| 50 | TLS handshake | The handshake had a per-read timeout only; it has a deadline of its own, wherever it runs. | low | #360 |
| 51 | Secret providers' JSON | Vault, Azure Key Vault, the metadata endpoints, SPIFFE, OAuth and Google Cloud read an expiry, a lease or a flag as absent from an answer that could not be read up to it. | low | #360 |
| 52 | LDAP | The service account's placeholder, typed into a login form whose user name maps to the service account's DN, bound as the service account: a user's bind looks like the context source's own. `serviceBindsOnly()` and `asService`; the starter's context source uses them. | medium | #360 |
| 53 | `SensitiveParameters` | A value bound with `setSensitive` came back in the server's error - PostgreSQL's DETAIL, MySQL's and SQL Server's messages - as a String. The receive buffer is masked before it is decoded. Oracle's errors quote no values. | medium | #360 |
| 54 | CNG signing key | Closing a Windows CNG key while another thread signed was an access violation in `ncrypt.dll`; finding 14's fix covered OpenSSL only. | medium | #360 |
| 55 | Log masker | A secret never read left an empty entry, and the next failed refresh took it for one read before: no early retry, the secret never masked. | low | #360 |
| 56 | Pool statements | `statement.getConnection()` answered the driver's connection behind the handle: closed there, it closed under the pool; kept, it outlived the borrow as the next borrower's session. Every statement the pool lends answers the handle. | low | #360 |
| 57 | Redis discovery | Every node a cluster redirect, a topology refresh or a Sentinel named got the password: one forged `-MOVED` or Sentinel answer sent it where it pointed. Discovered nodes need the URL or `cluster-hosts=` / `master-hosts=`; others get the placeholder. | high | #360 |
| 58 | PostgreSQL | A RowDescription claiming binary for a column asked for as text was believed, and the bytes decoded by the binary reader. A format the driver never asks for is refused. | low | #360 |
| 59 | Oracle native encryption | FEATURES.md did not say that its Diffie-Hellman exchange authenticates nobody: a party in the middle reads the session. It does now. | doc | #360 |
| 60 | Keychain | The CFData the keychain returned was freed with the password in it. Zeroed before CFRelease. | low | #360 |
| 61 | DPAPI | CryptUnprotectData ran without CRYPTPROTECT_UI_FORBIDDEN: a blob protected with a prompt waited on a server for nobody. | low | #360 |
| 62 | R2DBC | A borrow cancelled while it waited for a connection got it later and dropped it unclosed: maximumPoolSize cancels - clients hanging up under load - emptied the pool. | medium | #360 |
| 63 | R2DBC | setStatementTimeout and setLockWaitTimeout answered success and set nothing. They take effect now; Oracle's lock timeout is refused. | low | #360 |
| 64 | CRaC | Wiping, the wait for secrets, the hold and OpenSSL's reseed after a restore ran only in a pool's resource: without a seclume pool, clones of an image drew the same TLS key shares and kept keys in the image. A process resource does them now. | high | #360 |
| 65 | CRaC | TLS connections outside the pool - MongoDB, HTTP keep-alive, Redis, Kafka - were not counted before a checkpoint, and their traffic keys went into the image. Open connections of the own stack are counted and refuse the checkpoint. | medium | #360 |
| 66 | TLS | In TLS 1.3 an ECDSA scheme names its curve; a P-384 key's CertificateVerify under `ecdsa_secp256r1_sha256` was accepted. The 1.3 path checks the curve; TLS 1.2, where the code point names only the hash, does not. | low | #360 |
| 67 | SQL Server | A MAX value's announced total was never compared with the chunks that followed; ten bytes announced and four sent read as four. A known total has to match. | note | #360 |
| 68 | R2DBC | The session context was asked on the borrowing thread, which under R2DBC is an event loop or a thread of the pool's; a tenant held in the Reactor context was never seen, and the same request ran with its tenant at low load and without it under load. A ReactiveSessionContext is resolved on the subscriber and handed to the pool by name (`BorrowContext`); the starter wires the bean and warns when only a blocking one is there. | medium | #360 |
| 69 | PostgreSQL | A DataRow before any RowDescription was read against the columns of nothing, or of the statement before. It is a protocol violation now, and a malformed answer is reported as `08P01` rather than as a broken line. | low | #360 |
| 70 | SPIFFE | A CA certificate with a SPIFFE URI, issued by the trust domain's CA, passed as a peer's leaf: the trust manager is seclume's own and checked no key usage. The leaf has to be no CA and, where it says, for digital signatures only (X509-SVID). | medium | #360 |
| 71 | SCRAM | The server's nonce had to be at least as long as the client's and start with it: one that sent the client's nonce back unchanged, with nothing of its own, passed (PostgreSQL, Kafka, MongoDB). It has to extend it now (RFC 5802). Found by the mutation test. | low | #360 |
| 72 | SQL Server | `getBoolean` on a column whose type byte was not what it read as let a `NumberFormatException` out past `catch (SQLException e)`. Found by a new fuzz test that runs every getter over every column of a hostile answer (PostgreSQL and SQL Server). | low | #360 |
| 73 | MySQL cancel | `KILL QUERY <id>` runs on a second connection to the configured host. Behind a load balancer or a router it could reach another backend, where the same id may be another session of the same user, and stop their statement. The session now learns which server it is on (`@@hostname`, `@@port`, `@@server_id`, asked after the login without a round trip of its own) and kills nothing where the second connection says otherwise. | medium | #360 |
| 74 | MongoDB discovery | Every member a hello named got a connection, and with it the SCRAM proof, the AWS signature or the OIDC token; one compromised member or an `rs.reconfig` could bring in a host with a valid public certificate. Members are now held to the seeds' domains and configured suffixes, in seclume's own driver and in the socket the official driver uses. | medium | #360 |
| 75 | Client identities | `ClientIdentities.closeAll()` was documented as safe only while no handshake runs, and did not check: a handshake signing at that moment lost its key half way. Handshakes with an identity are counted, and `closeAll()` waits for them (ten seconds, then a warning). | low | #360 |
| 76 | Heap check report | The Markdown report escaped only `\|` and line breaks; class and field names from the dump, and what the examined JVM said about itself, could form links, images or HTML. All Markdown characters are escaped; a backtick cannot end a code span. | low | #360 |
| 77 | HTTP placeholders | A placeholder this process did not hand out points at an attack and was only refused and logged, sparsely. It is a `space.seclume.PlaceholderRefused` JFR event now, each time, with the count so far. | low | #360 |
| 78 | CRaC | A checkpoint refused for open secrets named no one in the pool's message - the case #58 had nobody to point at. It names where they were opened (`-Dseclume.debug.scopes=true`) or how to find out, as the process's does. | low | #360 |
| 79 | CRaC | `SeclumeCrac.register` took a pool only; the MongoDB, HTTP and Redis clients on seclume's TLS could not be told of a checkpoint. `register(Suspendable)` and `closeBeforeCheckpoint(client)` take any client; one left open still refuses the checkpoint, naming who opened it. | low | #360 |
| 80 | Checkpoint coverage | Nothing caught a class that kept a secret in a field and did not register a wipe for a checkpoint (#58). A source scan now holds every class with a `SecretScope` field to `Checkpoint.register`, or to a list naming why it needs none (per connection, per handshake, covered by `FieldKeys`); a stale entry on the list fails too. | process | #360 |
| 81 | md5, mysql_native_password | Under `tls=prefer` or `require` a server in the middle could ask for `md5` or `mysql_native_password` and take a fast hash of the password for a salt it chose, to guess against offline. Both are answered only to a server that proved who it is (`verify-full`, `tlsPin`); a MySQL login offers `caching_sha2_password` first. Opt-out: `allowLegacyHashOverUnverifiedTls=true`. | medium | #360 |
| 82 | Secret providers | Any provider could be chosen from a URL or Properties - `provider=file&path=...` had the machine read a file of the URL writer's choosing and send it, as the password, to the host the same URL named. Providers that read this machine are chosen from settings only where `-Dseclume.secret.providers` names them. | medium | #360 |
| 83 | Kafka field encryption | A value was bound to its topic, not to its record's key: whoever could write to the broker moved account-17's value under account-99 and the consumer read it there. The key's (de)serializer, wrapped in `KeyBinding`, hands the digest of the key actually sent or received to the value's, which binds the value to it; a header claiming a digest is not read. Unbound writing and the migration read are explicit settings. | medium | #360 |
| 84 | Log masker | Reading character references searched up to 32 characters from every `&`, so lines of many `&` cost far more than others. A length cap was considered and rejected: a line past it would go out unmasked. The search is one pass now (`MarkupReadingTest` holds it to the old reading). | low | #360 |
| 85 | JGit credentials | `SeclumeGit.credentials(user, spec)` named no remote, and its secret went to whichever server asked first - a submodule's host among them. It is refused, pointing to the variant that names the remote. | medium | #360 |
| 86 | LDAP Kerberos | The bind response passed on to JNDI wrote the server's result code into one byte: a result of 256 reached the application as 0, success. It is BER-encoded at its length now (`BindResultCodeTest`). | medium | #360 |
| 87 | Heap dump links | The sidecar took a link named `*.hprof` for a dump and read, redacted and deleted what it pointed to; heapcheck reading a container's dump through `/proc/<pid>/root` followed the container's absolute links into the host's file system. The sidecar skips links; heapcheck resolves each link inside the process's root, as `openat2(RESOLVE_IN_ROOT)` does, and refuses a dump that is no regular file. | medium | #360 |
| 88 | Secret guard | `${DB_PASSWORD:SuperSecret}` - a plain default inside a placeholder - was not reported, nor names ending in `secret-key`, `api-key`, `pwd` or `credentials`. Both are now. | low | #360 |
| 89 | Kafka brokers | The PLAIN password or bearer token went to every broker the cluster's metadata named. It goes only to brokers in the domains of `bootstrap.servers` or under `seclume.kafka.allowed-brokers` now - the rule MongoDB's members follow, one rule in core (`SeedDomains`). | medium | #360 |
| 90 | Login budget | `loggedIn()` only cancelled the budget's task; one already running closed the connection just handed to the driver. Login and task now race for one entry, and the loser does nothing (`LoginBudgetRaceTest`). | low | #360 |
| 91 | CI secrets | Test passwords were written into the scripts as `"${{ secrets.X }}"`: the runner put the value into the script's text before the shell read it, where a quote in it would have been shell syntax. They come in through the step's `env` now and are read as variables. | process | #360 |
| 92 | Terminal output | The Doctor's text report, `--print-pin`'s subject and issuer, and heapcheck's holder names were printed raw; a server's or a dump's control characters drove the terminal. They go through `ServerText.printable` now. | low | #360 |
| 93 | Log masker | A match overlapping one found before was dropped, so the part of a second secret beyond the first stayed in the line. Only matches wholly inside a found one are skipped now; the mask takes the union. | low | #360 |
| 94 | R2DBC threads | The driver's lane and borrow threads were started for one subscriber's task and inherited its `InheritableThreadLocal`s, which then went with every later task they ran. They inherit none now (`LaneTest`). | low | #360 |
| 95 | Migration output | `--migrate` copied pool values and the TNS alias into its output unchecked, listed `sslpassword` as handled, and never checked that the URL it wrote parsed back as meant. Pool values must have their setting's shape, the alias is checked like a host, `sslpassword` is unsafe, and every URL is re-parsed and compared (exit 2 on a mismatch) | `MigrateEncodingTest` | #360 |
| 96 | Azure SharedKey | The finding asked for header values to be trimmed and their whitespace folded, as the REST documentation describes. The Azure SDK's credential, the reference that works against the service, does neither, so neither do we. Comparing with it showed a real defect instead: names were sorted by code point, the SDK and service use a `Collator`, so metadata names with `-` or `_` produced a rejected signature. Sorted as the SDK sorts now; a value with a control character is refused | `SharedKeyEquivalenceTest` | #360 |
| 97 | SPIFFE peers | Without `peer-ids` any workload of the own trust domain was accepted without a word. The trust stays domain-wide, as SPIFFE authorizes by default, and a warning at start names it | `SpiffeTest.withoutPeerIdsTheWideTrustIsWarnedOf` | #360 |
| 98 | Field context | Every column accepted `encrypt` and `decrypt` without a context, and a value written that way opened in any row. `Context.REQUIRED` columns refuse it; Kafka and Redis use them, and Elasticsearch documents can be bound to their id | `RequiredContextTest`, `EncryptedDocumentTest.aFieldWrittenWithItsIdOpensInNoOtherDocument` | #360 |
| 99 | NATS options | `configure()` followed by the builder's own `build()` named seclume's data port without registering it, and the port then connected without pin, root CA or filled login. An unregistered port is refused | `UnregisteredOptionsTest` | #360 |
| 100 | Kerberos budget | A bind that outlived its budget reported the broken write, not the budget. Mapped to "did not finish within N s" as StartTLS is | `LdapBindTest.aKerberosBindPastItsBudgetSaysSo` | #360 |
| 101 | Login budget message | A login the budget stopped was reported as the broken read. The budget now notes the login's thread, and each driver's `openOne` reports a transient 08001 naming the budget, the factor and the connect timeout | `LoginBudgetMessageTest` in all four drivers (`DribblingServer`) | #360 |
| 102 | heapcheck dump-dir | A `--dump-dir` not shared with the process gave a generic missing-file error and deleted the dump there without a word. It now names the cause and the fix, and says the dump was deleted | `DumpDirNotSharedTest` | #360 |
| 103 | Pool health | Every probe borrowed with the pool's full timeout, on a saturated pool too, and reported a busy pool as `DOWN`. A saturated pool is not borrowed from, a pool timeout without a cause is `UNKNOWN`, and the answer is cached for 2 s | `PoolMetricsAndHealthTest` | #360 |
| 104 | Log masker restore | After a restore the secrets were read on the logging thread inside the lock, and a secret missing at start stayed unmasked for the 5-minute interval. Reading runs on its own thread with a 2 s bounded wait (the line is withheld after it), missing secrets are retried every 5 s, and a throwing refresh no longer stops the schedule | `RestoreOffTheLogThreadTest`, `LogRedactionRetryTest` | #360 |
| 105 | TLS key memory | `RecordProtection` kept traffic secret, IV and nonce in a plain arena, and `next()` freed the updated secret unwiped. Both now use `SecretScope`. Counting the keys exposed `TdsChannel.close()` never closing its TLS layer, so the keys of every closed SQL Server connection leaked. Fixed, along with a test that left a detached layer open | `LoginFailureWipeTest`, `TlsNeverFallsBackTest` (SQL Server), `CheckpointCoverageGateTest` | #360 |
| 106 | Deadlines | Direct `nanoTime` comparisons in the pool and the MongoDB topology, and unbounded `millis * 1_000_000` on configured waits. `Deadlines` helper; a source rule (direct comparison, `currentTimeMillis`) in `ForbiddenApiTest` | `DeadlinesTest`, `ClockRuleTest` | #360 |
| 107 | Gate files in PRs | A PR that changed a workflow, the build or a scan test looked like any other. `gates.yml` lists such files in the run summary and labels the PR `touches-gates`; it reads the file list from the API and checks out nothing | `.github/workflows/gates.yml` | #360 |
| 108 | Release rebuild, SLSA | No job rebuilt a release and compared it with Central, and nothing attested provenance. `reproducible.yml` rebuilds each release tag, compares every jar with Central and attests the matching ones. Its first trial on 0.14.0 found all 117 jars different, from CRLF in text resources of the Windows release build. `.gitattributes` (`eol=lf`) fixes that: the Windows and Linux builds of 0.14.0 from an LF checkout are identical | manual rebuild of `v0.14.0` on Windows and Linux, SHA-256 compared | #360 |
| 109 | Dependency integrity | Only `--strict-checksums`, which trusts the repository's own checksum. A SHA-256 lock of 2,514 artifacts and plugins in `.mvn/checksums`, checked in all workflows through Maven Resolver's trusted checksums, recorded with `record-checksums.sh`. Unknown artifacts still pass (`failIfMissing=false`) until the lock covers every workflow | a changed hash in the lock stops the build (tried locally) | #360 |
| 110 | Field length padding | Every value's length showed to the byte. Optional `Padding` (multiples or powers of two), marked by an authenticated flag bit; the length prefix and padding are encrypted. Columns read both forms, rotation pads old values, padding is never removed | `PaddingTest`, `FieldFormatEdgesTest` | #360 |
| 111 | heapcheck keep-dump | `--keep-dump` deleted an existing file at its path before the dump. Refused with exit 2 | `CommandLineTest.keepDumpDoesNotReplaceAFile` | #360 |
| 112 | Pool housekeeping | An Error from a driver's `close()` escaped `retire` and ended the housekeeping thread: no more sweeping or refilling. `retire` swallows it, housekeeping catches every Error | `ErrorPathsTest.housekeepingSweepsOnAfterACloseThrowsAnError` (red before the fix) | #360 |
| 113 | Tests the audit asked for | SCRAM `c=` decoded and compared with GS2 header plus certificate hash, and `y,,`; masking 200,000 `&` stays linear; `loginBudgetFactor=1` gives one second; Shamir magic, CRC 0, mixed thresholds, share count 0/255/256; raw NUL in JSON; `1.2.3.` not an address | `ScramTest`, `LinearMaskingTest`, `LoginBudgetTest`, `ShamirSharesEdgesTest`, `JsonOffRegressionTest`, `HostnameMatchEdgeTest` | #360 |
| 114 | More tests the audit asked for | Unsigned entries after the last checkpoint exit 3; `kvMaxAgeSeconds=5` (now read at use, not at class load); a MySQL catalog pattern beyond ASCII goes as `_utf8mb4 X'...'`; PostgreSQL login fuzzing with ReadyForQuery before AuthenticationOk, and the invariant that no session opens without it | `AuditVerifyTest`, `VaultSecretProviderTest`, `ProtocolTest` (MySQL), `LoginFuzzTest` | #360 |
| 115 | GCM counter, equivalent mutants | The `AesGcm` survivor had been called equivalent below 2^24 blocks. `increment` is tested directly at the byte carries and the 32-bit wrap, so the mutant is killed. TESTING.md states that no mutant is set aside as equivalent without being listed with its reason | `AesGcmTest.theCounterCarriesAcrossItsBytesAndWrapsInItsLow32Bits` | #360 |
| 116 | Source rules, nested modules | The source scans (forbidden APIs, outward messages, checkpoint coverage, statement text) listed only top-level modules, so `seclume-quarkus/runtime` and `/deployment` were never checked. They are walked at any depth now, without the examples and the native test application. No violation was found in them | `ForbiddenApiTest.nestedModulesAreScannedToo` | #360 |
| 117 | NUL in C strings | `WireBuffer.putCString` wrote a NUL inside its text, which ended the field early and made the rest the next field (a PostgreSQL statement, a BSON key). Refused there, and PostgreSQL's eight SQL entry points refuse with 22023 before the message is begun, so the session is untouched | `WireBufferTextTest.aZeroInsideACStringIsRefusedAndNothingWritten`, `LocalJdbcTest.aNulInAStatementIsRefusedAndTheConnectionGoesOn` (live) | #360 |
| 118 | Null trust | `ClientHandshake.connect(..., alpn)` and `(..., alpn, offer)` took a null trust as "no authentication" in silence, while the shorter overloads refuse it. All refuse now, `connectWithoutAuthenticating` has the matching variants, and the drivers' `verify=false` path uses them by name | `NoTrustIsRefusedTest` | #360 |
| 119 | Edge tests | Oracle service through the DataSource is an SQLException 08001; JSON escapes at U+007F, U+07FF and U+0800, a field named by DEL; empty pattern or host matches nothing | `DescriptorValueTest`, `JsonOffRegressionTest`, `HostnameMatchEdgeTest` | #360 |
| 120 | HTTP/2 headers | HTTP/1.1 rewrote only credential headers, HTTP/2 every non-pseudo header, so a placeholder in `x-opaque-id` got the secret. Both use one list now, extended by name with `seclume.http.credential-headers` | `PlaceholderServerTest.overHttp2OnlyACredentialHeaderGetsTheSecret` | #360 |
| 121 | JWT expiry | `verify` checked `exp` only when present, so a token without it was valid for ever. Required by default now (`require-exp=false` to opt out), and `max-lifetime` bounds `exp - iat` | `SeclumeJwtTest.aTokenWithoutExpIsRefusedUnlessSaidOtherwise`, `maxLifetimeBoundsWhatATokenMayClaim` | #360 |
| 122 | Patroni | A scheme-less endpoint went over plain http, unwarned; IP members never matched a URL of host names. https by default, explicit http warned once, other schemes refused; `patroniHosts` CIDR ranges | `PatroniTopologyTest.anEndpointWithoutASchemeIsAskedOverHttps`, `patroniHostsAdmitsMembersByTheirAddress`, `aRangeThatIsNoneIsRefused` | #360 |
| 123 | Redis plain cluster | Over plain `redis://`, forged `CLUSTER SLOTS`/`MOVED` answers steered data to any node, with no certificate check to stop it. Refused unless `allow-plain-discovery=true` | `SeclumeLettuceTopologyTest.clusterOverTlsAndPlainVerifiesEachNodeAndRewritesOnEveryShard` | #360 |
| 124 | Admission hostPath | With `--spiffe-host-path` any annotated pod in any namespace got a hostPath volume. `--spiffe-namespaces` is required with it and limits it; other namespaces get a warning | `InjectionTest` | #360 |
| 125 | Placeholders unrelated (#60) | Kafka's and AWS's placeholders were a process nonce plus a counter, so one named the next. 16 random bytes each, as HTTP's | `SaslPlaceholdersTest`, `TemporaryCredentialsRefreshTest.placeholdersOfTwoGenerationsAreUnrelated` | #360 |
| 126 | Pool schema | A borrower that set a schema on a connection that had none: the connection is closed, not lent on that tenant's schema. It was implemented, the test was missing | `CatalogAndSchemaOnReturnTest.whereNoSchemaWasChosenNoneCanBeChosenAgainAndTheConnectionGoes` | #360 |
| 127 | Policy: authenticated TLS (#61) | The crypto policy could require forward secrecy and hybrid key exchange, but not that the server was authenticated at all. `TlsLayers` records an unauthenticated connection in the inventory, and `tls.require-authentication` fails the policy on it | `CryptoPolicyTest.aConnectionWhoseServerWasNotCheckedFailsWhenAuthenticationIsRequired`, `theInventoryKeepsAnUnauthenticatedConnection` | #360 |
| 128 | Pool tests the audit asked for | A wall-clock jump after the open moves no credential deadline; logins that dribble free both slots and name the budget | `CredentialDeadlineClockTest`, `DribblingLoginTest` | #360 |
| 129 | AES-GCM close race | `OpenSslAesGcm`/`CngAesGcm` freed the native context in `close()` while another thread's `encrypt` still used it (use after free). Encrypt, decrypt and close are synchronized per key; CNG checks for a closed key | `AesGcmCipherTest.aCloseDuringEncryptionIsSafe` | #360 |
| 130 | TLS tests the audit asked for | ALPN selected that was not offered; application data before the server's Finished; TLS 1.2 records retyped on the way (CCS as handshake, Finished as data); a TLS 1.2 CertificateRequest without the key's scheme named; SubjectKeys shred under eight concurrent readers | `ServerFlightStrictnessTest`, `HandshakeFragmentationTest.aTls12RecordWithAnotherTypeIsRefused`, `MutualTlsTest.aTls12RequestWithoutTheKeysSchemeIsNamed`, `SubjectKeysTest.noReadThatBeginsAfterTheShredOpensAValueWrittenBeforeIt` | #360 |
| 131 | Workflow lint | No linter looked at the workflows. zizmor (hash-pinned) runs in `security.yml`; it found 50 checkouts persisting the token and a cache-poisoning path into the release rebuild, all fixed, 0 findings left | zizmor 1.32.0 run on the changed workflows | #360 |
| 132 | R2DBC cancel leak (#63) | For SQL Server and Oracle the R2DBC connection is described on the lane. A cancel before or during that left the borrowed JDBC connection open for good. The task and the cancel now compete for it atomically, and it is closed synchronously when nobody gets it | `R2dbcCancelDescribeTest` (both cases red on the old factory) | #360 |
| 133 | Write in doubt (#62) | An auto-commit UPDATE whose answer never comes and whose cancel is ignored gives 08007 (`TransactionResolutionUnknownException`), and the connection is not used again | `KilledWriteInDoubtTest` (MySQL) | #360 |
| 134 | Security regressions job | The regression tests ran only in their modules' jobs, so a renamed or skipped one went unnoticed. A list file and `security-regressions.sh` run all 33 together and fail on any class that did not run | `.github/scripts/security-regressions.sh` (run locally: 33 of 33) | #360 |
| 135 | CRaC auto-registration | No Spring or Quarkus wiring loaded `SeclumeCrac`: without a pool the process's part was never registered, and Spring pools had to be registered by hand. `SeclumeCracAutoConfiguration` (process and pools) and a Quarkus start-up bean (process); pool registration idempotent | `SeclumeCracAutoRegisterTest`, `CracRegistrationTest` | #360 |
| 136 | Two restores, one image | OpenSSL's DRBG (key shares, ECDSA nonces) is in the checkpoint image. SeclumeCrac reseeds it after a restore - now also in Spring and Quarkus apps without a pool (#135). On Azul's CRaC JDK one image restored twice drew different bytes; the unregistered control did too, because the container gives the restored process a new pid and OpenSSL reseeds on its own. A pid-keeping snapshot (SnapStart) is where only seclume's reseed separates them | `seclume-crac/proof/run-random.sh` (run on Linux with podman) | #360 |
| 137 | Impersonation and open transactions across a return (live) | Live on all four DBs: an open transaction on return is rolled back (`@@trancount` 0 on SQL Server). SQL Server EXECUTE AS / sp_setapprole: the lazy RESETCONNECTION made the server kill the session on the next borrower's first request (error 596). `SessionState.impersonated()`; `TdsConnection.resetSessionState` refuses, the pool closes the session. Dynamic-SQL impersonation remains fail-closed (596) | `SessionResetTest` (3 new, live), `SessionStateTest.impersonationIsNotedApart` | #360 |
| 138 | CRaC hold expiry | `Checkpoint.awaitOpen` released the hold after `holdMillis`. On Azul's CRaC JDK, a resource registered before seclume (notified after it) taking 3 s with holdMillis=1000: a secret was made while the image was still being written. Now fail closed: refused, hold stays; opt-out `seclume.crac.holdExpiry=release` with a warning | `CheckpointHoldTest`, `seclume-crac/proof/run-hold.sh` (refuse: made during checkpoint false; release: true) | #360 |
| 139 | Vault revocation vs open sessions (live) | Vault 1.20 + PostgreSQL 17: default revocation drops the user, new logins fail, the running session finishes (exit 0). With `pg_terminate_backend` in `revocation_statements` it is ended (exit 2). Client side cannot see a revocation before the next renewal, so the role is the place: documented per DB in PROVIDERS.md | `.github/scripts/vault_revocation_proof.sh` | #360 |
| 140 | heapcheck --in-target vs a hostile target | The userland walk (`inRoot`) and the open were two steps: a swapped component became an absolute link the kernel follows from the host root (the check runs as root). `RootedFiles`: `openat2(RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS)`, reads by `/proc/self/fd/N`, `unlinkat` on a pinned parent; FIFO/devices refused; no openat2 = nothing read. Also `leftInProcess` deletion. Live on Linux: plain path read the host file, RootedFiles the container's; host victim kept; end-to-end `--in-target` found the secret, no dump left | `RootedFilesTest` (6/6 on Linux), `seclume-heapcheck/proof/run-rooted.sh` | #360 |
| 141 | PostgreSQL: Kerberos begun and skipped | The refusal existed (ReadyForQuery before AuthenticationOk; OK before mutual authentication) but no test reached it, since a first GSS token needs a ticket. A fake-server test that runs where a token can be made and aborts (not passes) otherwise; with the KDC fixture and a real ticket both skips were refused 28000 | `RequireAuthTest.kerberosBegunAndSkippedIsRefused`, `seclume-postgresql/proof/kerberos.sh` (third run, `KerberosSkipProof`) | #360 |
| 142 | PKCS#11 module from a URL | `clientCertPkcs11` in a URL loaded any library with `SymbolLookup.libraryLookup` - native code from configuration, like `provider=process`. Now an allow-list, `seclume.pkcs11.modules` (normalized paths), checked before the load; code-built identities unchanged | `ClientIdentitiesTest.aPkcs11ModuleFromSettingsMustBeAllowed`, `Pkcs11ClientIdentityTest` (SoftHSM, CI) | #360 |
| 143 | Oracle: logoff commits what autoCommit left open? (live) | `rollback()` before the logoff runs only with autoCommit off. Measured with autoCommit on: PL/SQL block and CALL DML committed at once, DML from a query refused (ORA-14551), SELECT FOR UPDATE leaves a lock-only transaction that ends with the old session (lock free afterwards). No data can be committed by the logoff, so no extra rollback round trip per reset | `LocalLogInAgainTest.anAutoCommitSessionLeavesNoDataOpenAndTheLocksGoWithIt` | #360 |
| 144 | MySQL/MariaDB roles across COM_RESET_CONNECTION (live) | Live: after `SET ROLE ALL` the next borrower had `seclume_reset_role` (MySQL 8.4), and MariaDB 11.4 kept `probe_role` - a privilege leak through the pool. `SET ROLE DEFAULT` pipelined behind the reset (MySQL); MariaDB: login role read with the login's identity query, `SET ROLE <it>`/`NONE`; unknown -> connection closed. sql_mode and SET NAMES were already reset | `SessionResetTest.mysqlRolesModeAndCharsetDoNotReachTheNextBorrower`, `ProtocolTest` (wire order), `seclume-mysql/proof/mariadb-roles.sh` (both directions) | #360 |
| 145 | gRPC placeholder TOFU (P3) | `SeclumeGrpc.bearer/header` registered an unbound placeholder - first server wins. Bound overloads with `host:port`, the unbound ones `@Deprecated(forRemoval)`; Git's was already | `GrpcTest.credentialsForAnotherServerSendNoToken` | #360 |
| 146 | Coverage floors from the PR checkout (G1) | `coverage_gate.py` and `coverage-floors.json` came from the change under review. `trusted_coverage_floors.sh` takes both from the base commit on a pull request, with a warning when the PR changes them; CODEOWNERS covers `/.github/`. The ForbiddenApiTest own-line marker (G2, 8th form) stays as decided in #3: it frees exactly the next line, needs a reason, and 116 call sites use it | `.github/scripts/trusted_coverage_floors.sh` | #360 |
| 147 | Ed25519 vectors (F12) | Wycheproof's `ed25519_test.json` (checked at d17cc89) has verify groups only - no private keys - and seclume's Ed25519 only signs, so it cannot exercise it. RFC 8032 TEST 3 and TEST SHA(abc) added to TEST 1/2; the JDK differential was there | `Ed25519Test` (4 RFC vectors), `Ed25519AgainstJdkTest` | #360 |
| 148 | heapcheck across mount namespaces, as root (#70) | The cross-namespace refusal (`unshare -m`), `--in-target` through the process's root and the dump-dir checks need Linux and root, so they skip in CI. Run as root on a Linux host with the console launcher on a real `-cp` (child JVMs inherit it): ProcessHeapTest, DumpDirNotSharedTest, HeapCheckTest, RootedFilesTest - 26 run, 0 skipped, 0 failed | the four classes, as root | #360 |
| 149 | Server status lines in messages (T132) | `SeclumeHttp` put the status line into exceptions and `Response.reason()` unescaped; IMAP/POP3/SMTP refusals the reply line. All through `ServerText.printable` now (control characters as `\xNN`, length bounded) | `SeclumeHttpTest.theServersStatusLineReachesNoLogRaw` | #360 |
| 150 | Access log: signing removed, another key, unvouched tail (T153-T156) | Unvouched entries and a chain without checkpoints already gave `vouched()==false` and exit 1/3 in `--audit-verify`. New: checked against a key, a log no `log.opened` of which names that key (signing `none` - removed and rehashed - or another key) is refused, naming the line; a log unsigned at first and later opened with the key is unaffected | `AccessLogTest` (4 cases), `AccessLogRestartTest` | #360 |
| 151 | Weakened settings in the actuator (T219) | Only the start-up WARN named them. `SeclumeEndpoint` reports `weakenedSettings` (the same list) | `WeakenedSettingsTest.theEndpointNamesThemToo` | #360 |
| 152 | TLS 1.2 past the AES-GCM key limit (H15) | The client's own KeyUpdate after 2^24 records skipped TLS 1.2, which has none, so a 1.2 connection went on under one key indefinitely. Now closed at the limit (close_notify, IOException), in both directions; the pool reconnects with new keys | `SendingKeyUpdateTest.aTls12ConnectionIsClosedAtTheLimit` | #360 |
| 153 | Native ECDSA/ECDH keys closed during use (H51) | `EcdsaSigner` was already synchronized; `NativeEcdh` is thread-confined by contract. The OpenSSL and CNG backends themselves freed the key in `close()` under a running call. Now a read-write lock: calls share it, close waits and frees alone, calls after close are refused (defence in depth, as AES-GCM got) | `NativeKeyCloseRaceTest` (x20) | #360 |
| 154 | Trivial field keys (H108) | Only 32 zero bytes were refused. Now one repeated byte too (eight bits of choice). Arithmetic sequences are not refused: no key source makes them, and test fixtures do | `FieldKeysTrivialKeyTest`; fixtures in inventory, R2DBC and MongoDB tests changed | #360 |
| 155 | JDK Base64 intrinsic, CVE-2026-114938 (H11) | Attacker-controlled Base64 (JWT parts before the MAC, HMAC signatures, KMS/Vault answers, ES ciphertext, mail) went through `java.util.Base64`. Now `Base64Text` (plain Java, strict); ForbiddenApiTest refuses the JDK decoders in production code (heapcheck's searcher marked); SECURITY.md: Java 25.0.5.1+, `-XX:-UseBASE64Intrinsics` as the stopgap | `Base64TextTest` (JDK-equal over 300 lengths, refusals), `SeclumeJwtTest` | #360 |
| 156 | TLS default (H132, decided 27.11.) | A URL without `tls=` was `prefer` (PG, MySQL) or `off` (Oracle): a server in the middle was taken for the database. Default now `verify-full` for all four (SQL Server already verified); weaker modes only written into the URL, a WARN once per mode without Spring, named in Spring's weakened settings (incl. `trustServerCertificate=true`); container connection details state `prefer`/`off` explicitly; ~140 test classes state the mode their fixtures have | `TlsModeDefaultTest`, `WeakenedSettingsTest`, `ConnectionDetailsTest`; full run 8,242 tests green | #360 |
| 157 | getLong beyond a long, live in all four drivers (T2-16) | The live test found SQL Server answering 22018 for a DECIMAL(30) of 2^64+5, and its float path cast 1e30 to Long.MAX_VALUE silently. `TdsValues`: out-of-range whole numbers and floats are `ArithmeticException`, reported as 22003 | `GetLongBeyondRangeTest` (4 drivers, live), `TdsLongRangeTest` | #360 |

### Mutation testing of the security paths

PIT was unavailable in the review sandbox, so the unchanged core tests (2,398, incl.
Wycheproof; Jazzer fuzz tests excluded) ran under a JUnit-subset shim against source mutants
(negated and boundary comparisons, `&&`/`||`, flipped boolean returns, removed guards, removed
negations).

Score: 357 of 425 mutants killed (84 %). Per class: `AesGcmSiv`, `Base64Off`,
`ChannelBinding` 100 %; `HostnameMatch` 92 %; `AesGcm` 89 % (the survivor is equivalent below
2^24 blocks); `JsonOff` 85 %; `Scram` 83 %; `ShamirShares` 79 %; `SessionState` 68 %;
`ConstantTime` 60 %.

Test gaps to close: SCRAM server nonce not starting with or equal to the client nonce;
channel-binding data in client-final; `ConstantTime.equals` with different lengths;
share-file permissions (POSIX/ACL); share MAGIC, CRC boundary, mixed thresholds; share-count
bounds; `JsonOff` truncated object, raw NUL in strings, zero length; `HostnameMatch` empty
inputs, `"1.2.3."`, `"[]"`; `SessionState` pre-filter negatives; SCRAM iteration-count digit
boundary. CI: pitest-maven on the security packages with `mutationThreshold=85`.

#### Part 2: TLS handshake and pool

Guard-focused mutants (checks followed by throw / return false / close / BROKEN); pool exhaustively, TLS as a fixed random sample of 25 per file. Tests: 37 TLS test classes of seclume-core, 36 of seclume-pool (+ seclume-tck), Jazzer fuzz tests excluded. Pool: 49 of 53 killed (92 %). TLS sample: 53 of 78 killed (68 %)

- ClientHandshake 76 %, RecordProtection 68 %, Tls12Handshake 64 %, Finished 33 %. Most important gap: Finished.verify's length check - a mutant that accepts a Finished of the wrong length survives every test, i.e. nothing pins the one check that proves the handshake was not altered. Gaps to close: Finished of wrong length; unoffered TLS 1.3 suite; unoffered ALPN; HRR session-id echo and version; handshake bytes in a non-handshake record; non-empty renegotiation_info (RFC 5746); missing CCS; compressed/short ECDHE po ints; client-certificate scheme not requested; record_overflow after decryption; tag-only record; all-zero TLS 1.3 inner plaintext; null trust; isClosed() failing during renew; schema set where none was.

#### Part 3: closing TLS gaps

Five new test classes (FinishedLengthTest, RecordLimitsTest, HelloRetryGapsTest, ServerHelloGapsTest, ServerKeyExchangePointTest; all green on the unchanged code) close the gaps they were written for. TLS sample score: 53/78 (68 %) -> 68/78 (87 % ). Finished 100 %, RecordProtection 96 % (remaining mutant equivalent), ClientHandshake 88 %, Tls12Handshake 76 %. Still open then: an unoffered ALPN, record types in the flight and a missing CCS, the client-certificate scheme, and the core gaps listed above.

Judged equivalent and left as they are, each giving the same observable behaviour as the original: the AES-GCM counter carry, SessionState's pre-filters, HostnameMatch lines 160 and 186, JsonOff lines 163 and 209, Tls12Handshake lines 123 and 463, RecordProtection line 208. RecordProtection.open() itself takes up to 16,624 bytes; RecordStream enforces the record limit before it is called, and a hardening would repeat the check in open() as defence in depth. The tests were written to a specification of 25 cases, one per surviving mutant class. Method note: a mutant run is only counted after a baseline run of the same tests on the original code; a test class that fails to load is an error, not a kill.


### Open

- None left from round 4: MD5 and `mysql_native_password` over an unauthenticated connection
  are refused now (row 81).

### Looked at and found sound

- **Logins**: SQL Server refuses a login without LOGINACK, needs the Kerberos context completed
  and refuses a server without encryption; an access token goes only to a server whose
  certificate was checked. Oracle's O5LOGON requires and checks AUTH_SVR_RESPONSE; native
  encryption is AES and SHA-2 only, its checksum compared in constant time. MySQL refuses a
  server without TLS under require and verify-full. No driver but PostgreSQL had a second way
  out of its login.
- **LDAP**: the StartTLS answer is read, plaintext sent after it refused, TLS always verified,
  placeholders random.
- **JWT**: the structure is parsed, not searched; alg must match, crit is refused, only canonical
  base64url, the MAC compared in constant time.
- **Field encryption**, MongoDB's EncryptedFields included: header and context in the AAD, one
  key per column, the commitment checked before GCM-SIV.

The reports the audit grew out of, as they were written; the numbers in them (#37, #53...)
are those reports' finding numbers, not the rows of the table above, and every finding they
name as fixed is fixed in #360.

### Initial audit: login and value decoding

Scope: the TLS client (1.3 and the 1.2 profile), record layer, certificate and host-name checks, AES-GCM / AES-GCM-SIV / HKDF / Shamir against known answers and the JDK, FFM bounds; the login state machines of PostgreSQL, MySQL, SQL Server, Oracle, MongoDB, Kafka and LDAP; JWT; field encryption.

#### Findings

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | PostgreSQL | A `ReadyForQuery` during the login ended it as a success: no `AuthenticationOk`, so neither `requireAuth`, nor SCRAM's server signature, nor Kerberos' mutual authentication was checked. Under `tls=prefer`/`require` anybody in the middle was taken for the database with `requireAuth=scram-sha-256` set. Review round 4 listed the SCRAM check as sound; it held for `AuthenticationOk` only. | medium | #360 |

#### Looked at and found sound
- **Native secret stores** (read, not run on the platform): DPAPI and Credential Manager zero the OS buffer before freeing it; CNG's authenticated-cipher struct matches the x64 layout and a failed tag zeroes the output; PKCS#11 function indices 0-4 3 match the standard, Windows is refused for its 32-bit CK_ULONG; Keychain and libsecret check the length against the target.
- **SecretFetch and the cloud sources** (not run against live endpoints): no line break reaches a request line; chunks and lengths are bounded; plain HTTP only to a resolved link-local or loopback address; Azure Arc reads a challenge only from the agent's token directory, `.key`, 4 KiB at most; Vault refuses http, KMS takes https only.
- **Redis, SSH, HTTP credentials, the heap-dump endpoint, the pool, the admission webhook**: credentials are bound to the host:port the (verified) socket reached; SSH signs with SHA-2 only; an unredacted dump is always deleted; the pool marks unwrap and getMetaData as used; the webhook builds its patch as structured JSON with escaped point ers.

#### The parsers, attacked

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | PostgreSQL, MySQL, Oracle | `getLong`/`getInt` wrapped numbers beyond a long modulo 2^64 (`TextNumber.decimal`, `OracleNumber.toLong`'s first loop, MySQL `BIGINT UNSIGNED` in binary): 18446744073709551621 read as 5. Whoever can write a value chose what the application read. | medium | #360 |
| 2 | Pool | A `java.lang.Error` while opening kept the permit, and killed housekeeping: after `maximumPoolSize` of them the pool never opened a connection again. | medium | #360 |
| 3 | Patroni, PostgreSQL arrays, SQL Server `sql_variant` | Recursion as deep as the answer said: a StackOverflowError out of `connect()` (Patroni over plain HTTP), `getArray()`, `getString()`. | medium/low | #360 |
| 4 | JDBC getters | `IllegalStateException`, `Truncated`, `NumberFormatException` out of `getString`/`getBytes`/`getObject`; Oracle rowid/date cells trusted their inner lengths. | low | #360 |
| 5 | PostgreSQL | The buffer swap in `finally` read a closed buffer after a broken connection and replaced the real `SQLException`; a `DataRow` with no `RowDescription` was an NPE. | low | #360 |

#### The parsers, attacked again

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | Oracle | Native encryption took the server's Diffie-Hellman group at any size up to 65535 bytes, with a private exponent as long as the prime: 2048 bits cost 2.5 s, 4096 bits 21 s, the maximum years of CPU in connect - before any login, and no timeout stops a computation. Now at most 4096 bits and a 256-bit exponent. | medium | #360 |
| 2 | MySQL | `MyRow.parseDigits`, a copy of the `TextNumber` loop above, wrapped modulo 2^64 as well (18446744073709551621 read as 5); it now uses `TextNumber.decimal`. | medium | #360 |
| 3 | TLS | The curve an ECDSA scheme names was not checked against the key's (noted in the code). | low | #360 |

#### Looked at and found sound

- BSON reader of the MongoDB login (2 million mutated documents), the heap-dump redactor on mutated HPROF files (never served one with the secret left), TDS PLP chunks (measured before moved), LDAP BER and Redis RESP lengths, every digit loop outside `TextNumber.decimal`/`OracleNumber.toLong`/`MyRow.parseDigits`.

### Code review: quoting, placeholders, field encryption, JWT, pool

#### quoting, placeholders, field encryption, JWT
- **MY-QUOTE-MB (Medium, conditional, CWE-89/838)** – `MyQuoting.literal` and `MyDatabaseMetaData.literal` escaped for UTF-8 only. With a GBK/Big5/SJIS/CP932/ GB18030 `character_set_client` (SET NAMES, init_connect, skip-character-set-client-handshake) the lead byte of a multibyte character swallowed the escaping backslash: `中\' OR 1=1 -- ` ran as SQL. Values with non-ASCII characters are now written as `_utf8mb4 X'..'`; `enquoteNCharLiteral` no longer prefixes those with `N`. Regression: lexer simulation per client charset.
- **JWT-FAILOPEN (Low, conditional, CWE-636/613)** – `SeclumeJwt.verify` applied exp/nbf/crit only when `JsonOff.has` found them, and `has` answered false for documents it could not read (nesting > 512, non-object payload, missing comma, control ch aracter). A correctly MAC'd token with such a payload never expired. `JsonOff.present` now tells an absent field (`JsonOff.Absent`) from an unreadable document; the verifier refuses the latter.
- Checked without finding: identifier/XID/context quoting (PG, MySQL, TDS, Oracle), IMAP/POP3/SMTP user handling, Redis RESP and HTTP placeholder rewriters, OAuth token reader, EncryptedColumn/BlindIndex/Kafka decryption, AccessLogVerifier (head-truncation and checkpoint-less logs are documented via `first()` / `signedUpTo()`), AMQP Start-Ok rewriting.

- **URL-CFG-EXEC (High, conditional, CWE-78/15)** – every JDBC URL / Properties option reached `SecretProviders.of`, so `provider=process&command=...` in a URL ran a program at login. Applications that accept connection URLs from their users (BI, data-integration, admin tools) were exposed, as with pgjdbc's socketFactory (CVE-2022-21724). `process` now needs `-Dseclume.secret.process.allowed=true`; the check sits in the provider switch, so nested providers are covered too. Follow-up: an allowlist of providers for URL/Properties-sourced settings.
- **DRV-RTE (Low, CWE-248)** – a secret provider's `SecretUnavailableException` left `Driver.connect` unwrapped; it should be a `SQLException` (08001).
- Checked without finding: SPIFFE HTTP/2 and protobuf reader, own Ed25519 (RFC 8032 vector, 3000-case differential test against the JDK), NATS CONNECT rewriting and NKey decoding, admission webhook, SecretMasker, sink search (XXE, deserialization, JNDI, class loading).

- **AUDIT-EXIT (Medium, CWE-347/354)** – `--audit-verify <log> <key>` exited 0 ("the access log holds") for a log rewritten without the signing key: all checkpoints dropped, an entry changed, the SHA-256 chain recomputed. With a key, a log with entries but no checkpoint that holds now exits 1; entries after the last held checkpoint exit 3 instead of 0 (behaviour change, see README).
- Checked without finding: hostname matching and PKIX trust, tlsPin bound to CertificateVerify / ServerKeyExchange in both stacks, no session resumption, MySQL parameter binding and deferred SET, R2DBC placeholders, AWS session-token socket framing , MongoDB OP_COMPRESSED limits, the seclume actuator endpoint (hardening: no exception text, no connection per call).

- **ORA-OSON (Medium, conditional, CWE-674/409/400)** – `OracleJson` followed OSON child offsets recursively with neither a depth limit nor a visit count: a 17-byte value whose array names itself as its child was a StackOverflowError, and 206 bytes of arrays sharing their next level an OutOfMemoryError. Node visits are now limited to the value's length in bytes (a tree visits each node once) and nesting to 256; both raise SQLException 22000. Regression: cycle, doubling DAG, valid tree, scalar.
- Checked without finding: VECTOR decoding, Oracle verifier selection (10g refused, 11g opt-in) and PBKDF2 count limits, seclume-keys rotation (key use and destroy under one lock, chain and key chosen together). Functional, not security: `SeclumeKeyManager.fits` expects "EdDSA" while `NativeKey` reports "Ed25519", so Ed25519 keys are never chosen.

- **POOL-RENEW (Medium, conditional, CWE-269/863)** – after a connection failure (08xxx) the pool silently renewed the connection and repeated the call when SessionState judged the session unchanged. That judgement reads SQL text only: `select app.enter_tenant(42)` or a DO block that sets a role or tenant was not seen, and the borrower's next statement ran as the login role. A borrow that has had any statement handed out is no longer renewed; renewal stays for borrows that have run nothing (a connection dead before first use). Regression: RenewPoc (function-set role, SET ROLE, dead-on-borrow).
- Checked without finding: SeclumeHmac (constant-time compare, Stripe timestamp bound to the MAC), SCRAM channel binding and the 'y' downgrade guard, OAUTHBEARER only to verified servers, reset on every used return (DISCARD ALL / COM_RESET_CONNECTION).

- **POOL-STMT-CACHE (Low, conditional, CWE-226)** – StatementCache.give kept the statement's open result: with a driver that has no SessionReset (the cache then lives across borrows) the next borrower's prepareStatement of the same SQL returned that statement, and getResultSet() before its own execute handed it the previous borrower's unread rows. give() now closes the result and calls getMoreResults(CLOSE_ALL_RESULTS) first, and does not cache a statement for which that fails.
- Checked without finding: no renewal after work since the transaction boundary, savepoints or a previous renewal; seclume drivers' cache emptied on every used return; ReadWriteSplit routes on setReadOnly, binds GTID/LSN.

- **R2DBC-URL-INJ (Medium, conditional, CWE-88/74)** – jdbcUrl() encoded user and every passed-on option but appended HOST, PORT and DATABASE as they were. JdbcUrl splits at the first '?' and the last duplicate wins, so a database option of "tenant_a?user=postgres&x" turned "?user=app" into the key "x?user" and logged in as postgres with the application's secret; any option the application did not set could be added the same way. Host (incl. IPv6 and lists), port and database are now validated before the URL is built. Regression test: JdbcUrlInjectionTest.
- Checked without finding: MongoDB SDAM (members only from this set's primary, stale primaries by electionId/setVersion, topologyVersion), R2DBC refuses a password option.

### Code review: protocol injection, trust and credentials

#### #37 PG-STARTUP-NUL — Medium (CWE-158/CWE-93)

`PgSession.startup()` wrote `user`, `database` and `application_name` with `WireBuffer.putCString()`, which does not refuse an embedded zero byte. JdbcUrl decodes `%00`, so `applicationName=x%00database%00tenant_b` added a second `database` parameter. The server takes the last one, while `getCatalog()` still reported the URL's database. `options` (any `-c` GUC such as `search_path`) and `replication` could be added the same way. Fix: `startupValue()` refuses a zero byte with SQLState 08001. Verified with a local stand-in that only reads the StartupMessage: the injected pairs no longer arrive; normal values are unchanged. Since then `putCString` itself refuses a zero byte, which covers the MySQL handshake as well, and a zero byte in the user, database or application name is refused before a byte is sent (`NulInStartupFieldsTest`, `NulInLoginFieldsTest`). Checked without finding: heapcheck sidecar write path (O_EXCL temp file, link-based publish refuses a planted name, deletes remove the link only); setClientInfo (refused in every driver); TDS Login7 strings (length-prefixed). The sidecar no longer follows symlinks when reading (row 87).

#### #38 MY-HANDSHAKE-NUL — Medium (CWE-158/CWE-93)

`MySession.writeHandshakeResponse()` wrote `user` and `database` with `putCString()`. A decoded `%00` in `user` ended the field early, so the server read attacker-chosen bytes as auth length, database and plugin: `user=app%00%00tenant_b%00x%00` gave `database=tenant_b`, `plugin=x`; the unknown plugin triggered an AuthSwitchRequest that the driver answered with the real login. With `user=app%00` the scramble landed in the database field, which servers echo into errors and logs. Fix: `handshakeValue()` refuses a zero byte (08001) before the packet is written. Verified against a protocol-faithful local stand-in (no auth bytes printed, decoy secret); not run against a real mysqld.

#### #39 ORA-DESC-INJ — Low (CWE-74)

`OracleSession.Settings.connectString()` placed `host` and `service` into the TNS descriptor verbatim; `a)(SERVICE_NAME=b` or `x)(INSTANCE_NAME=…)` added entries. Listener behaviour on such entries was not verifiable here. Fix: compact constructor of `Settings` whitelists service (`[A-Za-z0-9_.$#-]+`) and host; `OraDataSource.getConnection` maps the refusal to SQLException 08001.

#### #40 SPIFFE-FED-DEFAULT — Low–Medium (CWE-1188/863)

SpiffeTrustManager took the trust domain from the peer's URI SAN and accepted any SPIFFE ID whose chain led to that domain's bundle — federated domains included — when no peer-ids were configured (the default). The public doc of spiffeSslContext reads as "the bundle the agent gave". A federation set up for one partner service thus admitted every workload of the partner as mTLS client or server. Shown with two local test CAs (a.org own, b.org federated): both leaves accepted. Fix: without peer-ids only the workload's own trust domain; federated domains only where peer-ids (or trust-domains=) name them. Verified.

#### #41 REDIS-AAD-NOKEY — Medium (CWE-345/639)

EncryptedCodec used one associated-data value ("redis:" + name) for every value, so a ciphertext stored under one key opened under any other: whoever can write to Redis — the party client-side encryption is meant to defend against — copied role:alice's "admin" over role:mallory's "viewer" without a key (local PoC, a map standing in for the server). Lettuce's RedisCodec never passes the key to encodeValue, so the fix is an API beside it: encodeValueFor/decodeValueFor bind the key's bytes into the associated data; a copied value then fails with FieldEncryptionException. Verified. The same column-not-row binding exists by construction in the Kafka serializer (topic) and the JPA converters (column) — the Kafka serializer now binds the record key too (`KeyBinding`), the JPA converters' column binding is documented in ENCRYPTION.md. Checked without finding: RespPasswordRewriter (replaces only the AUTH/HELLO password slot, fails closed on anything it cannot follow), RespReplyGuard, the Jedis socket factory.

#### #42 KAFKA-AAD-NOKEY — Medium (CWE-345/639)

EncryptingSerializer bound a value only to its topic ("kafka-topic:" + topic, column kafka.<topic>.value). Anyone who can write to the broker assembled a record from one record's key ciphertext and another's value ciphertext; the consumer decrypted both (local PoC: account-99 -> "credit 5000", taken from account-17). Kafka's value Serializer never sees the key, so the fix is an interceptor pair: the producer adds the SHA-256 of the serialized key as a header bound into the value's associated data; on the consumer the key deserializer records the digest of the key bytes actually received, and the value deserializer uses that, never the header as sent. 

#### #43 SHRED-RACE — Medium (CWE-362/459)

SubjectKeys.ring() read the wrapped key from the store and unwrapped it outside the lock, then cached the ring without asking whether the subject had been shredded meanwhile; shred() removed only the ring cached at that moment. A read in flight across shred() put the deleted key back: shred() returned true, the store held no key, and the subject's values still decrypted through the cache (local PoC with a store whose load() is held once). Fix: a per-subject shred counter, raised before deletion, compared before caching; a ring opened across a shred is closed and refused. Verified. Open: other instances keep their cached ring until it is evicted. Also: the field format itself checked without finding (GCM-SIV , header in AAD, key commitment before decryption, HKDF separation per mode and for blind indexes); #41/#42 come from integrations passing a constant context; `Context.REQUIRED` now lets a column require one.

#### #44 HTTP-HEADER-ANY — Medium (CWE-201/532)

HttpFraming kept the request line out of the rewrite — the placeholder is no secret, and the target holds what users type — but replaced the placeholder with the secret in every header line; Http2Requests in every non-pseudo header. An application that copies user input into a header (Elasticsearch's X-Opaque-Id, tracing ids, Referer, cookies) sent the real API key there when the input was the placeholder, which is designed to be safe to log. Shown locally with a decoy token: Authorization carried it, as wanted, and so did X-Opaque-Id. Fix: only credential header lines (authorization, proxy-authorization, x-api-key, api-key, x-auth-token, plus a configurable list such as x-vault-token); verified for HTTP/1.1, HTTP/2 to follow. Checked without finding: request line and bodies untouched, digit-only lengths, per-server placeholder binding (sniffed nodes fail closed), SearchUrl.

#### #45 PLACEHOLDER-TOFU — Medium (CWE-522/346)

SeclumeGit.credentials() and SeclumeGrpc.header() registered their placeholder without a server list, so CredentialPlaceholders bound the secret to the first server it was written for. An application that also fetches user-chosen URLs with the same provider sent the real token to whichever host answered 401 first after a start (local check of the binding: the first server gets the secret, the intended one only the placeholder). seclume-kubernetes already binds to its API server; JGit and gRPC get a servers argument, the unbound variants are deprecated.

#### #46 RESULT-LIMIT-SPOOF — Low (CWE-1284/400)

SeclumeDataSources.withResultLimit() skipped the default result limit when the URL text contained "maxResultBytes=" or "maxResultRows=" anywhere — in a database name or an applicationName too (verbatim copy of the method). Fix: look at parsed option keys. Hypotheses checked without finding: #36 does not reach provider=process (the application's provider comes later and wins); TDS Login7 and Oracle AUTH are length-prefixed; RespReplyGuard's 64 KiB bound is moot against Redis's 128-character echo. EncryptedFields: binding exists, the documented example omits it. Note for #44: bind the placeholder to the header it was registered for instead of a fixed allowlist.

#### #47 LDAP-SVC-LOGIN — Medium (CWE-287/1390)

LdapSocket replaced the placeholder in any simple bind whose DN equals the registration's user() on its server (madeFor). On the wire a bind by the context source and an end user's bind with the same DN look alike: with Spring Security's BindAuthenticator on seclume's socket factory (as the Javadoc recommends) and an AD UPN pattern, typing the service account's name and the placeholder — known to whoever read a heap dump, the case the class names — signed in as the service account (with auth entication=kerberos: as the OS ticket's identity). Fix: refuse typed credentials starting with the placeholder prefix (guard registered by the starter) and honour the placeholder only for binds the context source makes for user().

#### #36 addendum

The injected database name sets every option the application does not set itself — TLS options and secret provider options alike (an injected sts-endpoint reaches the web-identity credential source; checked by parsing only, nothing sent). Duplicate options are refused; parsing the security options once, from trusted parts only, is a hardening still to come, as are container credential URI host rules as in the AWS SDKs. seclume-mail checked without finding (own login against the configured host, STARTTLS mandatory).

#### #48 CRAC-TLS-UNCOUNTED — Low–Medium (CWE-226/316)

SeclumeCrac.quiesce() calls the process quiet when registered pools have no borrowed connection, SecretScope.open() is 0 and no unreloadable private key is held. TLS traffic keys and AES-GCM contexts live in plain shared arenas (RecordProtection, RecordStream, TlsConnection, OpenSslAesGcm), not in SecretScopes, and no Checkpoint registration covers live connections — so the MongoDB driver's own pool, SeclumeHttp keep-alives, Lettuce, Kafka, JNDI and R2DBC pools keep their session keys through a checkpoint. On SnapStart, which does not refuse open sockets, the image then holds them. Fix: count live TLS connections (as LiveKeys counts keys), refuse the checkpoint while any is open, and hold new handshakes with new secrets; the traffic keys moved into SecretScopes. Checked without finding: kernel entropy for nonces, OpenSSL reseed before release, the recount under hold(). A catalogue of the security-relevant secret provider options was added (endpoints, audiences, paths, command, trust).

#### #49 SENSITIVE-ERROR-ECHO — Low–Medium (CWE-209/226)

SensitiveParameters promises a value written "without it becoming a String". On the error path it becomes one: PgSession.readError() decodes every ErrorResponse field with readCString() — message into getMessage(), DETAIL into PgException.detail — and MySQL's error text goes into MyException as it is. PostgreSQL echoes bound values in DETAIL ("Key (k)=(...) already exists", "Failing row contains (...)" — every column of the row) and in type errors; MySQL in ER_DUP_ENTRY's message. A secret bound from native memory then sits on the heap and in every log of the exception. Fix: before decoding, overwrite the bytes of each bound sensitive segment in the native receive buffer; skip, don't decode, fields that are discarded. Cross-check of error messages otherwise without finding: no connection secret reaches an exception (MySQL scramble masked, Redis readLine masked, mail and HTTP name host/user only); server text is quoted unfiltered for control characters, DETAIL carries row data into logs.

#### #50 AUDIT-HOLDS-NOCHECKPOINT — Medium (CWE-354/345)

#32 made the AuditVerify command refuse a signed log without checkpoints; the library underneath did not change: AccessLogVerifier.verify(file, key).holds() is true for a log someone rewrote, stripped of every checkpoint line, renumbered and re-hashed — although its log.opened line announces signing and the caller passes the key (local reproduction: holds=true, checkpoints=0, no problems). Fix: with signing announced or a key given, every entry must be covered by a valid checkpoint (an uncovered tail is not "holds", or a separate vouched() callers must check), the opened line's fingerprint must match the key, and an "unsigned" opened line under a key is a downgrade.

#### G2, continued

AccessLogTest's "re-hashed entry is found" holds while a later checkpoint is still in the file; FieldEncryptionTest's "copied" means copied to another column or context. HeapDumpTest's negative control is the model the text-scanning tests lack.

#### #51 PATRONI-REDIRECT — High with http Patroni and public-CA trust, else Medium (CWE-941/319/346)

PatroniTopology took the members of GET /cluster as they came, and HostList.current() used them instead of the URL's hosts; the request goes over plain HTTP whenever the option says http:// — as the Javadoc's example does. Whoever can shape that answer (on the path to port 8008, a compromised member, write access to the DCS) names their own host as leader; verify-full then checks the certificate against that name, which a certificate for the attacker's own domain passes, and refuseUnlessAuth enticated releases a cleartext password to it; with SCRAM the attacker picks salt and iterations; either way the application writes to their database. Local reproduction with a stand-in Patroni: [db.attacker.example:5432, db2:5432]. Fix: an answer may reorder the URL's servers, never add one (members outside the URL's hosts or a patroni-hosts allowlist are ignored; TLS names come from the URL), warn on or refuse plain-HTTP Patroni. Verified: [db2:5432]. The same rule for every ClusterTopology is a hardening still to come. Root-cause sweep of earlier fixes otherwise clean (#28 quoting, #37/#38 C-strings, #33 depth limits); JdbcEscapes under NO_BACKSLASH_ESCAPES and CbomReader's limits were looked at as well.

#### #52 REDIS-DISCOVERY-PASSWORD — High for plain or Sentinel discovery, Medium with TLS (CWE-522/941)

SeclumeLettuce builds a RespPasswordRewriter for whatever host each new channel connects to; its Javadoc says so: every node found on topology refresh or redirect, and the master or replica a Sentinel names, "receives the password from native memory". Only that node's own certificate is checked. A MOVED/ASK injected on a redis:// path, a forged Sentinel answer, or a compromised node naming a host with a valid certificate for its own domain, receives the real password. Elasticsearch (placeholder bound to the configured nodes) and Kubernetes (bound to the API server) already do it the safe way. Fix: discovered targets outside the URL's hosts or an explicit cluster-hosts/master-hosts allowlist get the placeholder only, and plain discovery needs an explicit opt-in.

#### Runtime-discovered connection targets — sweep

Aurora (instance id restricted, fixed AWS domain suffix), SecretFetch and SeclumeHttp (no redirects followed), Elasticsearch sniffing (placeholder bound) checked without finding. Same class as #51/#52, kept as hardening: MongoDB hello.hosts, Kafka advertised listeners; one shared "discovery may reorder, never extend" rule with a contract test.

### Process: gates and tests

#### G1 — process: a pull request is judged by its own gates

security_gate.py and coverage_gate.py are careful (DTD/entities refused, "did not run" is a failure, a skipped security test never passes, renamed modules are noticed) — but both read their manifest and floors from the pull request's own checkout, and the surefire reports its own build wrote; ci.yml even takes the -Dtest list from it. A PR can drop an entry, lower a floor, or cut a security test to one empty case, and stay green: locally, one empty case for each of the 40 core entries gave " 40 of 40 through". "The floors only ever move up" is a comment, not a check. Fix: load gate files and scripts from the base branch, a ratchet job against main (entries, floors, min_cases per entry), mutation testing of changed security-test co de as a gate, a visible "touches gates" label, CODEOWNERS.

#### G2 — two gate tests prove less than the manifest says

ForbiddenApiTest ("no production code puts a secret on the heap without a marked reason") matches source text line by line: run through its own check(), a plain `new String(s)` is found, eight equivalents are not (`new String(`, `new java.lang.String(`, a constructor split over two lines, Charset.decode(...).toString(), ByteBuffer.wrap(byte[]), Scanner, an allow marker inside a string literal, a marker on the line above covering any next line). productionSources() only walks <root>/*/src/main/java, so seclume-quarkus/runtime and /deployment are never scanned (clean today). ErrorMessageTest ("no exception message carries a secret") flags only identifiers named password/secret/passphrase/credential/token placed directly in a throw: 1 of 5 samples caught; runtime echoes (#49)

are out of its reach. Fix: bytecode-level forbidden-call scan with an annotation for exceptions, module list from the reactor, a decoy-secret runtime test over error paths, and manifest wording that matches wh at each test shows until then.

### Cross-cutting reviews

#### Start-up and shutdown failure paths — two findings fixed (#53, #54)

#53 SecretMasker.refresh() rebuilt its index from the secrets readable at that moment: a provider that failed for one refresh (Vault restarting, a network blip) dropped that secret's fingerprints, and log lines carried it in the clear until the next successful refresh — five minutes by default. Fingerprints are now kept per label and reused when a read fails; a secret never read yet (cold start, after a restore) is repo rted by complete() so the refresher retries early. #54 RedactionSecrets.open() skipped a secret it could not read, so a heap dump was redacted without it, reported as redacted, and the original deleted — a dump taken under memory pressure, when a provider call is most likely to fail, could ship with the password in it. An unreadable secret now refuses the redaction and the existing failure path applies. Checked without finding: no silent fallback when a provider is missing or Windows-only; field keys abort start-up on a provider error and are wiped under the write lock before their providers close; JPA without a ring refuses; Checkpoint.wipeAll co ntinues past a failing holder.

#### Secret rotation and concurrency — two findings fixed (#55, #56)

#55 SeclumePool.rotateSecret() marked the entries in a snapshot of the pool; a login under way at that moment — the secret read at its start, the entry added at its end — was not in it, so a connection opened with the old password was lent again until maxLifetime. newEntry() now notes the rotation count before the login and retires the entry on return if it changed by the time the entry is added (the same added-then-checked order close() uses); the count is an AtomicLong. #56 VaultSecretProvider treated a KV secret — no lease — as never stale and served it from its cache until a restart. A password rotated in Vault was not taken up, and a SecretWatch on the same provider, the starter's wiring, never saw the change it is documented to report. A KV secret is now read again after a maximum age (60 s by default). Checked without finding: the AWS, Azure and GCP providers do not cache; the file provider reopens on every read and refuses an empty file; OAuthToken copies the token under its lock; renew() keeps the rotation mark.

#### Tenant separation — isolation holds; one borrow-path finding fixed (#57)

#57 SeclumePool.lend() marked the entry in use and then asked the session context supplier outside the try that hands a failed borrow back: a supplier that threw — a tena nt header that does not parse, an anonymous request — left the connection in use for good, with no borrow counted and no trace, so leak detection saw nothing. As many such requests as the pool has connections, unauthenticated, emptied it until a re start. The supplier is now asked inside its own try; on failure the untouched connection is returned, not retired. Checked without finding: a used session is reset unconditionally; a context not yet sent is dropped before the reset; the deferred DI SCARD ALL is answered before the next borrower's first message and a refusal closes the connection; a failing restore retires; unwrap and adopt count as use; Statement/DatabaseMetaData.getConnection name the pool's handle; the statement cache is cleared with the reset; values are dollar-quoted, hex or N'' and names allow-listed; PostgreSQL refuses a session value behind a transaction pooler.

#### Time and clocks — two checkpoint findings (#58 fixed, #59 designed)

#58 seclume-aws's TemporaryCredentials kept up to three generations of secret key and session token in SecretScopes without registering with Checkpoint. With a pool registered , quiesce() saw them open and refused every checkpoint — SnapStart with seclume-aws could not be used; without one they went into the image. The class now registers and forgets every generation before a checkpoint; a request signed with one fails rather than sends it. #59 seclume-crac's only CRaC resource is the pool's: wiping the registered caches, the open-secret check, the hold and the reseed of OpenSSL's DRBG all run only when a pool is registered. An application using seclume's TLS with out a pool — seclume-keys, -http, -kafka, -jwt — got none of them, and every instance restored from one image drew the same ephemeral key shares. A process-wide resource, registered whenever seclume-crac is present, is to take these over; pools keep suspend and resume. Checked without finding: no TLS resumption; credential deadlines are relative to one local clock and on the nanoTime scale; OAuthToken is invalidated at checkpoints; SeclumeJwt checks exp/nbf with leeway, canonical encoding and crit, and escapes claims correctly.

#### Side channels — timing closed; one placeholder finding fixed (#60)

#60 Credential placeholders were seclume-cred-<nonce>-<n>: one random nonce per process and a counter. Placeholders are public by design and end up in client configuration and debug logs; one seen there named every other one. With a placeholder bound to the first server it is written for (#45) and rewritten in any header (#44), a derived placeholder not yet used could be bound to a server of an attacker's choosing. Each placeholder is now 128 bits of its own randomness, with no shared part; the same for the Kafka SASL and AWS session-token placeholders. Checked without finding: SCRAM compares nonce and server signature in constant time and refuses fewer than 4096 iterations (Kafka included); SeclumeJwt compares MACs in constant time and checks claims only after the signature; HTTP/2 writes secrets never-indexed and refuses Huffman input; bodies are never rewritten; MySQL public-key retrieval is opt-in; the length and equality field encryption reveals are documented.

#### Configuration as attack surface, an inventory of quiet switches — one finding fixed (#61)

#61 The assessment behind /actuator/seclume and the crypto policy graded a connection by "in the clear" and "TLS 1.2" only: Secured reported the TLS version and suite, not whether the server was authenticated, so the default tls=prefer — and require — looked exactly like verify-full. A session a man in the middle could read, and under prefer with TLS stripped relay the login of, showed no finding. Secured is to report serverAuthenticated(); the assessment now warns when it is false, and a policy rule tls.require-authentication lets on-start=fail refuse it. Since 0.15.0 the default is verify-full. Checked without finding: the password itself and OAuth tokens go only to a verified or pinned server; SCRAM over unverified TLS signals channel-binding support, so a relay to a server offering -PLUS fails; the Java AES-GCM fallback is constant time and announces itself; secret fetches use no proxy; tnsnames.ora contributes addresses only and TCPS forces verify-full.

#### Supply chain, build and native libraries — checked, no finding

Native libraries cannot be swapped without rights that would allow anything anyway: libcrypto is looked up by soname through the dynamic loader on Linux and by fixed absolute paths on macOS (Apple's /usr/lib stub refused, the override absolute only) and must report OpenSSL 3 or later; every Windows DLL seclume loads is a System32 one. The repository holds no binaries; the wrapper jar is checked against its SHA-256 in mvnw and in the CI retry script, cache included; workflows are read-only, actions pinned by SHA, no pull_request_target; the OpenSSL tarball for the hybrid test is pinned by SHA-256; builds set outputTimestamp.

#### A hostile server on the receiving side — parsers hold; one timeout finding fixed (#62)

#62 Every bound on waiting counted silence only: the network timeout's watch is armed per read call, a query timeout sent a cancellation and nothing more, and a login was watched like a network timeout. A server that ignored the cancellation and se nt a byte now and then — hung, hostile, or a proxy in between — held a statement past its query timeout (2 s set, 60 s taken) and a login past its connect timeout (3 s set, 37 s taken, no upper bound), and with it a pool's thread and permit. A query timeout now closes the connection when the cancellation has not ended the statement within a grace; a login has a budget of its own, lifted by loggedIn(). Checked without finding: the PostgreSQL buffer grows with the bytes that arrive, not with an announced length; notifications are bounded; an unrequested CopyInResponse is answered with CopyFail; MySQL packets are bounded and split payloads refused; TDS PLP chunks must be there before they are used; quoting does not depend on server parameters.

#### R2DBC — three findings at the seam between Reactor and blocking JDBC (#63–#65)

R2DBC borrows from SeclumePool, so the reset on return, credential expiry, rotation and the fixes for #55, #57 and #62 hold there as well. #63 A borrow that had to wait ran as fromCallable on a virtual thread; a subscriber that cancelled — a client that hung up while the pool was busy — left the thread waiting, and the connection it then got was discarded by Reactor and never closed: one connection lost per such cancellation. The borrow now closes a discarded connection. #64 The session context supplier is asked on the borrowing thread: under R2DBC that is the subscriber's for a free connection and a new virtual thread when the pool has to wait, and Reactor's Context — where a reactive application keeps its tenant — cannot be read at all. A tenant was set under light load and not under load. A reactive context source, resolved on the subscriber and passed to the pool explicitly, is to replace it there. #65 setStatementTimeout and setLockWaitTimeout reported success and set nothing; they are to map to the JDBC query timeout and each database's lock timeout, and to fail where there is none. Checked without finding: closing returns and resets the pooled connection; lanes serialise a connection's calls and refuse work once closed; borrows never run on the shared platform threads; a cancelled login still wipes its secrets; placeholder re writing copies literals, comments and dollar-quoted bodies and never inlines a value.

#### Admin and diagnostic tools — one finding fixed (#66)

#66 seclume-verify --migrate decoded the values of the URL it translates and wrote them into the seclume URL and the properties lines as they were: an application name of billing%26tls%3Doff became a second option tls=off — the one JdbcUrl reads, since a repeated option takes the last value — and %0A started a properties line of its own; SQL Server's {...} values the same. The output ran without TLS while the tool reported nothing unsafe (exit 0). Option names and values are now percent-encoded, the database name too, and host list and user name refused when they hold control or delimiter characters. Checked without finding: no form of a password in a source URL — query, user info, Oracle's user/password@, SQL Server's PWD and braces, sslpassword, password1/2, pwd, the wallet password, percent-encoded — appears in the output; heapcheck starts jcmd by absolute path with an argument array, the dump is written 0600 under a random name, reports name findings by number only; --print-pin does not log in; no Java deserialization in the tools.

#### Cross-check of the fixes #53–#66, one fix corrected — one new finding (#67)

All twelve fixed files compile together and every proof of concept shows the fixed behaviour on the combined tree. A query killed by the deadline's new kill stage reports TransactionResolutionUnknownException (08007) for a write and the pool retires the connection; a login over its budget gives the pool's permit back. #67 The pool's capacity and idle-limit probe ran on the first connection after login, with no query timeout: a server that did not answer it held that connection, its borrower — often the warm-up at start-up — and a permit for good. The probe now has a timeout of its own (seclume.pool.probeSeconds, 5 s), and a connection the probe cost is refused, not lent. #62, corrected: the first version of the kill stage was cancelled with cancel(false), which does not stop a kill already running, and could close a connection after its statement had returned (19 of 40 timed races); kill and close() now exclude each other.

- Checked without finding: mongodb+srv resolution (targets below the host's domain, strict host/port, TXT limited to authSource/replicaSet/loadBalanced), OP_COMPRESSED via aircompressor-v3 (exact announced size), reactive demand handling, Encrypted SecretProvider (AES-GCM verifies before decrypting), Shamir combine (x in 1..255, duplicates and foreign splits refused, embedded SHA-256 check), heapcheck jcmd invocation and JSON/SARIF output.

- Checked without finding: SeclumeJschIdentity (no SHA-1 signatures, ECDSA DER-to-SSH conversion incl. P-521), SearchUrl (https only, no password in the URL, placeholder bound to the listed nodes), EncryptedDocument decryption, SeclumeGit transport (https only, trust not overridable by JGit), Quarkus/ Micronaut/Helidon guards (report names, never values).

- Checked without finding: socket timeouts and truncated messages close the session (no desynchronised stream reaches a pool); PG/MySQL cancel only while an answer is awaited; Oracle break; TDS attention counted before it is written and drained bef ore the next request; MySQL cleartext paths (clear_password, sha256_password, caching_sha2 full auth) only to verified servers, public-key retrieval off by default; Flight records names and lengths only. - Open (needs a real server): TDS cancel while rows are streaming - drainAttention reads one more message per ATTENTION even when the response already carried DONE_ATTN; add a LocalCancelTest case that cancels a large result mid-read.

- Checked without finding: TLS downgrade sentinel (RFC 8446 4.1.3), HRR rules, no renegotiation or resumption, ECDHE+AES-GCM only, EMS and renegotiation_info offered, no IP in SNI, handshake size limits; X25519MLKEM768 share and secret lengths, OpenSSL failures turned into a handshake abort. - New fuzzing: MySQL result-set parser via a fake server, 300,000 mutations over three seeds (LONGLONG unsigned, utf8mb4 strings, DECIMAL, DATETIME(6), JSON, BLOB, BIT through all getters) - only SQLException; mutated handshake/auth-switch/more-data/ERR/OK packets - only SQLException. - Login against a silent server: all four drivers honour connectTimeout during the handshake (2.0-2.2 s for 2 s).

#### Native resources closed while in use — checked, no finding

seclume holds no raw descriptors (NIO SocketChannel throughout), and TLS frees its cipher contexts only under both the read and the write lock. The native crypto primitives themselves (OpenSslSigningKey, OpenSslAesGcm, CNG counterparts) do not guard close() against a concurrent use; every production caller found does (EcdsaSigner synchronized, RenewingClientIdentity and ReloadableSigningKey read/write locks, the JWT SigningKey monitor). Measured what misuse would cost: a sign/close race on the raw key, 3000 rounds × 3, gave glibc "free(): corrupted unsorted chunks" once and two hangs; with a read/write lock in the primitive, 5 of 5 runs clean at the same speed. Both followed: the primitives guard themselves now (AES-GCM synchronized, the ECDSA and ECDH backends behind a read-write lock), and closeAll() waits for a running handshake instead of documenting that none may run.

#### ColumnRotation, BlindIndex — checked, no finding

ColumnRotation validates every identifier before building SQL, binds all values, writes back only where the value is unchanged (conflicts counted), one transaction per batch, resumable and idempotent; Context.ROW_ID gives JDBC the per-row binding the Redis/Kafka integrations lacked (#41/#42)

BlindIndex derives one key per transform, width and name, so indexes of one column do not correlate; terms are truncated HMAC-SHA-256, matches() compares in constant time and wipes.

#### OAuth/JWT bearer sources, MongoDB driver — checked, no finding

OAuthToken: https-only token URL from java.net.URI (no header injection), client secret assembled and encoded in native memory, bounded answers, Bearer only, access tokens with spaces or control characters refused, expires_in bounded with a renewal margin; RFC 7523 assertions with aud, jti, 5 min. MongoDB driver: SCRAM-SHA-256/X.509/AWS/OIDC only, refused before anything is sent; BSON depth and bounds checked; decompressed size checked before inflating; SRV targets within the URL's domain, TXT limited to three options.

#### Time and clocks — checked, no finding

Security-relevant timing uses monotonic time or epochs: OAuthToken renewal (nanoTime, invalidated before a checkpoint), the TLS client offers no PSK, resumes nothing and drops NewSessionTickets, so there is no ticket to expire, snapshot or replay; caches with nanoTime deadlines are all registered for wiping before a checkpoint.

#### Concurrency on shared state — checked, no new finding

FieldKeys guards every use with a read lock and wipe/reload/close with the write lock, re-checking "forgotten" after locking; a half-failed reload wipes again. SecretWatch is synchronized throughout. The pool sends each reset on return and reads its answer before lending; a refused reset closes the connection. Resets: PostgreSQL DISCARD ALL after rollback, Oracle a fresh login (application contexts cannot survive), My SQL COM_RESET_CONNECTION plus the current database, SQL Server RESETCONNECTION on the next request. Answered against real servers since: after EXECUTE AS or sp_setapprole SQL Server kills the session at the reset, so such a session is closed rather than lent; SET ROLE survives COM_RESET_CONNECTION on MySQL and MariaDB, so the reset now puts the login's roles back; user variables, sql_mode and SET NAMES are reset (SessionResetTest). Placeholder first-binding is race-free (the issue is the design, #45).

#### Build, CI, release — checked, no finding

No pull_request_target, workflow_run or comment triggers; fork PRs get no secrets; tokens are read-only (id-token only for the OpenSSF upload, no PR trigger); every third-party action is pinned to a commit SHA; the only event data in scripts are a base SHA and a PR number; composite actions pass inputs through env. Releases are OpenPGP-signed, the key published three ways; outputTimestamp set.

### Reviewed, nothing found: seclume as a server

#### seclume as a server — checked, no finding

The admission webhook serves POST /mutate and GET /healthz only, bounds the request body, sets request/response time limits and parses with a depth limit (earlier round); an anonymous /mutate computes a patch and returns it, nothing else. The patch never replaces or repeats a pod value and is idempotent; the SPIFFE hostPath option is judged by Pod Security admission on the mutated pod, so it grants nothing a namespace's policy would not. The Spring endpoints are read-only and exposed only by configuration.

## Rounds 6 to 16 - November 2026

How these were done: each round read one area against its claims, as above, with an AI
assistant (Claude). Maven Central could not be reached where they were done: fixes were
compiled with `javac -Xlint:all -Werror` against the modules built from this repository, and
new tests were run with a minimal JUnit-API shim, against the fix and against the code before
it, where they failed unless said otherwise. Where a library was needed and not at hand it was
built from its own source (Logback 1.6.6, Spring Boot 4.1.2's two Logback converters, the
Jakarta Persistence `AttributeConverter`). Slow or silent servers were stand-ins that dribble
or answer protocol text; every secret was a decoy. The tests that need a database, a broker or
a library not at hand are for CI. "Fixed in" names the pull request.

## Round 6 - November 2026

Scope: `seclume-heapcheck` - the recording check, `ProcessHeap`'s dump of another process.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | heapcheck | A recording that names no secret, with nothing named and no discovery, searched for nothing and exited 0. | medium | #360 |
| 2 | heapcheck | `ProcessHeap` started the target's local management agent for every dump, falling back to `jcmd` only when JMX failed. The agent stays open (RMI, no authentication, local peers) until the process ends. | medium | #360 |
| 3 | heapcheck | A process in another mount namespace, checked without `--in-target`, wrote the dump into its own `/tmp`: the check did not find it and failed, and the dump of everything in the heap stayed there. | medium | #360 |

## Round 7 - November 2026

Scope: the logins of `seclume-mail` (SMTP, IMAP, POP3) and `seclume-ldap`.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | Mail, LDAP | The read timeout was per read. A server - or anyone on the path before STARTTLS - that sends one byte just before each read would time out held a login, and LDAP's StartTLS and handshake inside JNDI's connect, without end (1 s timeout, still blocked after 20 s). The login now has `seclume.loginBudgetFactor` (3) times the read timeout as a whole. | low | #360 |

### Open

None. The deadline for the TLS handshake itself, wherever it runs, came with the audit
(finding 50).

## Round 8 - November 2026

Scope: `SecretFetch` (Vault, AWS, Azure, GCP, their KMS, the metadata services) and the Redis
socket factory.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | Secret providers | `SecretFetch` passed its timeout to the connect only: a server that took the connection and said nothing held the handshake and the answer for good (`timeoutMillis=1000`, still blocked after 15 s), and every login waiting for that secret with it. | low | #360 |
| 2 | Redis | `SeclumeRedisSocketFactory` set its read timeout after the TLS handshake: a silent `rediss://` server held Jedis's `createSocket` for good. | low | #360 |

## Round 9 - November 2026

Scope: `SeclumeSslSocketFactory` of `seclume-http`.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | HTTP | `createSocket(host, port)` opens the connection and runs seclume's TLS at once; `connectTimeout` bounded the connect only, so a silent server held the handshake for good. The layered `createSocket(socket, ...)` was not affected. | low | #360 |

## Round 10 - November 2026

Scope: `SeclumeS3Presigner` of `seclume-aws`.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | AWS | The bucket went into the host of a virtual-host style URL unchecked: a bucket `evil.example#` made a presigned "link to S3" whose host is `evil.example`. An application that takes the bucket from its user handed out links to wherever the user chose. | medium | #360 |

## Round 11 - November 2026

Scope: `QueryFingerprint` in every dialect.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | Fingerprints | A backslash was taken for an escape in every dialect and quoting form. A run masked too long ends at the quote that opens the next literal, whose contents were then read as words: `VALUES ('C:\data\', 'secret')` gave `values (?secret?`, and a quoted identifier ending in a backslash copied the rest of the statement verbatim - into JFR events, OpenTelemetry spans, Micrometer tags and `lastFingerprint`. About 37,000 leaks in 100,000 random statements before, none in 300,000 after. | high | #360 |

## Round 12 - November 2026

Scope: `JdbcUrl.redact`, the log masker's encodings, `PgSqlRewriter`.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | JDBC URL redaction | Before the query a value ended at any of `; , ( )` - wrong for SQL Server's `;`-separated values, which hold `, ( )`, and the other way round for a `;` in a MySQL key-value password; an Oracle password in quotes with a `//` in it was printed whole. 2,875 of 60,000 random passwords had a half shown before, none of 240,000 after. | medium | #360 |
| 2 | Log masker | A secret was looked for percent-encoded only as RFC 3986 strictly or `URLEncoder` encode it, and JSON-escaped only for `"` `\` and line breaks. `java.net.URI`, Spring and OkHttp encode only what their part of a URL does not allow, and Gson escapes `= ' < > &` as backslash-u: of 2,000 random passwords, 925 and 1,191 went unmasked. | medium | #360 |
| 3 | PostgreSQL | `PgSqlRewriter` did not tell `E'...'` apart: in `E'it\'s ?'` the `?` became `$1` and a real one after it stayed `?`. A refused statement, not an injection. | low | #360 |

## Round 13 - November 2026

Scope: what the heap dump redaction, heapcheck and the TCK look for.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | Heap dumps | A named secret was looked for as UTF-8, UTF-16, Latin-1 and its own Base64. In `Authorization: Basic base64(user:password)` its Base64 begins where the user name leaves it; URL-safe, percent-encoded and JSON-escaped forms were not looked for either. A redacted copy "passed its own check" with twelve Basic headers decoding to the password; heapcheck found nothing in a process that held it only in a header; `/actuator/heapdump` and the TCK's heap tests had the same patterns. One shared list (`SecretEncodings`) now. | high | #360 |

## Round 14 - November 2026

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | Heap dump discovery | Copies of a discovered credential were looked for as its own padded Base64 only: a discovered URL password also held in a Basic value `base64("app:" + pw)`, and a discovered token as URL-safe Base64, stayed in the redacted copy, which passed its own check. Echoes take the encodings list now. | medium | #360 |
| 2 | Discovery detector `http-authorization` | Only `Authorization: Basic <b64>` in one string was found. HTTP clients keep the value apart from its name (Apache `BasicHeader`, the JDK's `HttpClient`, Spring's `HttpHeaders`); `Basic <b64>` alone, in lower case, or the bare Base64 stayed in the copy, decodable. A second detector, `http-credential-value`, takes a bare `Basic` value that decodes to `user:password` and a `Bearer` token of twenty characters or more, in any case. | medium | #360 |

### Open

- Base64 of `user:password` held with neither `Authorization:` nor `Basic` before it is not
  found: without a word to anchor on, every Base64 run of a dump would have to be decoded, and
  most of what decodes to text with a colon in it is no credential (finding 2).

### Reviewed, nothing found

- With round 13's stricter scanner, the heap dump and `NoSecretInHeap` tests that run here
  (19 classes) found nothing they did not before. The module tests that need a database or a
  client library (mail, HTTP, AWS, Kafka, Redis, MongoDB, LDAP, ...) are for CI.

## Round 15 - November 2026

Scope: `seclume-logging`'s Logback, Log4j 2 and java.util.logging adapters.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | Logback | The documented rules replaced `%msg` and `%xEx` only, and a rule replaces the converter of its one word. Spring Boot's patterns write `%m` and `%wEx`, so with `logback-spring.xml` as documented neither message nor stack trace was masked; `%ex`, `%throwable`, `%rEx`, `%message`, the stack trace Logback adds to a pattern without one, and JSON encoders were not either. `redact-rules.xml` registers every word now, and `RedactingEncoder` masks a whole line. | high | #360 |
| 2 | Log masker | `java.util.logging`'s `XMLFormatter` writes `& < >` as entities: a secret with one of them went to the log unmasked, in the message and in the exception. A line with `&` is also read with its character references resolved now. | medium | #360 |

The round's own changes were reviewed once more before they were handed on: a
`RedactingEncoder` with neither a pattern nor an encoder threw out of Logback's configuration
(it reports an error and writes nothing now); `redact-rules.xml` included before Spring Boot's
`defaults.xml` lost `%wex` and `%wEx` without a word (Logback's status warns now); numeric
character references with leading zeros were not read, and non-ASCII digits were.

### Open, since closed (#360)

- With `seclume.logging.redact=true` and no `logback-spring.xml`, nothing is masked by Logback:
  the starter says so at start, and `seclume.logging.redact.strict=true` refuses to start.
- A pattern that cuts the message (`%.20msg` inside `%redact{...}`, a precision in
  `SimpleFormatter`'s format) leaves the start of a secret that is cut through: documented in
  DIAGNOSTICS.md, with the order that works.
- Log4j 2's layout appends a stack trace unmasked where `%redact{...}` has no stack trace word
  in it: its status log says so.
- Spring Boot's structured logging in its own `base.xml` appenders cannot be wrapped in
  `RedactingEncoder`: DIAGNOSTICS.md shows the appender of the application's own.

### Reviewed, nothing found

- java.util.logging with `SimpleFormatter`; Log4j 2's `%redact` masks the whole inner pattern,
  Spring Boot's `%xwEx` included (read, not run - Log4j 2 was not at hand).

## Round 16 - November 2026

Scope: `seclume-kubernetes` and `seclume-jpa`.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | JPA | `EncryptedStringConverter` and `EncryptedBytesConverter` encrypt without a context - a converter is not told its entity - so whoever can write to the table can copy a value into another row of the same column, and it is read there as that row's own: one's own bank account, entered through the application, into another customer's row. ENCRYPTION.md promised the binding for the JDBC API and said nothing of the converters; it does now, with `Sealed` sealed with the row's id. | low | #360 (documentation) |

### Reviewed, nothing found

- **Kubernetes**: the token's placeholder is bound to the API server's `host:port`, compared
  in lower case with IPv6 in brackets; a client pointed elsewhere, or a redirect, sends the
  placeholder.
- **JPA converters**: the plaintext length is exact, the buffer of a `String` attribute is
  wiped, a value that does not authenticate leaves nothing in the target; the ring is taken
  at the first value and kept, as the documented rotation (a new key in the ring, then a
  restart) expects.

## Round 17 - November 2026

Scope: `seclume-ssh`, `seclume-admission`, the HTTP/2 header rewriting in `seclume-http`
(`Http2Requests`), and the starter's health grade and R2DBC wiring - read against the two
promises: no secret on the heap, no way into the host for whoever controls what seclume reads.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | Admission | The dump folder is an `emptyDir` without a `sizeLimit` unless `--dump-size-limit` is given: a dump the size of the heap, or several, fills the node's ephemeral storage for every pod on it. No way into the host, but a way to disturb it. Documented in DIAGNOSTICS.md with the size to give. | low | #360 (documentation) |

### Reviewed, nothing found

- **SSH**: the private key stays in OpenSSL; only public values (the exponent and modulus, the
  EC point) and the session hash to be signed are on the heap. `ssh-rsa` with SHA-1 is not
  signed; the DER-to-SSH conversion only reads the signer's own output. Host key checking is
  the SSH library's, as the module's documentation says.
- **Admission**: a host directory is mounted only from the operator's `--spiffe-host-path`,
  never from an annotation, only into the namespaces `--spiffe-namespaces` names, and
  read-only. `secret-volumes` reaches only volumes the pod already has, and none of the
  webhook's own. The sidecar has no capabilities, no privilege escalation and a read-only root
  file system; its image and command are the operator's. An AdmissionReview is bounded in size
  (413) and the JSON in depth; the patch is built from indices, never from names.
- **HTTP/2 rewriting**: placeholders are replaced only in credential headers, the same set as
  over HTTP/1, never in a pseudo-header (`:path`, `:authority`) or in DATA; a placeholder whose
  secret does not go to this server is sent as it is.
- **Starter health grade and R2DBC wiring**: the grade is read from the driver behind the
  pool's wrapper (`AssessmentWiringTest`); R2DBC with only a blocking session context gets no
  context and a warning, never one read on an event loop (`R2dbcSessionContextWiringTest`).

## Round 18 - 30 November 2026

Scope: what changed on 27 November between the last green and the first red nightly benchmark
run - the MySQL reset that puts the login's roles back (ac6610b), `verify-full` as the default
TLS mode (ff3883e) - and the vendor options of #377 and #382.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | MySQL | `MyConnection.reset()` owes two answers (the reset, the `SET ROLE`). Refused at the first, it threw before reading the second and left the session open: the next command read the `SET ROLE`'s answer as its own. A refused `SET ROLE` kept cached plans whose statements the reset had dropped; on MariaDB with the login's role unknown, half the reset stayed in the write buffer. | medium | #390 |
| 2 | MySQL | The reset set `SET ROLE DEFAULT`, which is not what a login activates under `activate_all_roles_on_login`: a pooled connection had fewer privileges after its first return than when new. | medium | #390 |
| 3 | TLS | `tls=true` parsed as `prefer`: no certificate check, and the clear wherever the server, or whoever stands in front of it, offers no TLS. | medium | #390 |
| 4 | TLS | `verify-ca` is taken as `verify-full` and checks the host name, which pgjdbc's does not - stricter, but undocumented, and a connection that worked with pgjdbc is refused. Documented and said once in the log. | low | #390 (documentation) |
| 5 | Oracle | A failed TLS start against the plain listener said only what the handshake ran into, not that the URL names no mode and verify-full is the default. | low | #390 |
| 6 | Benchmarks | `BenchDatabase` set no TLS mode for Oracle: from the change of the default on, the nightly job failed before measuring, three nights unnoticed. `BenchRecord` swallowed the same failure on MySQL. | process | #390 |

### Reviewed, nothing found

- **#382, `CLIENT_FOUND_ROWS`**: the changed update count is in the changelog under "Upgrading",
  with `useAffectedRows=true` as the way back.
- **The deferred reset** (`resetConnectionLater`, `settleReset`): both answers are read, and a
  refusal of either closes the session before anything of the next borrower goes out.

## Round 19 - 5 December 2026

Scope: a review loop over 0.16.0 in three parallel parts - seclume's own TLS, the MySQL,
SQL Server and Oracle wire protocols, and the MongoDB driver with the shared parsers - each
fix shown failing against the old code by its test first, then the drivers run against live
servers in Docker (MySQL 8.4, SQL Server 2022, Oracle 23).

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | SQL Server | `FEATUREEXTACK` and `SESSIONSTATE` lengths in the login answer were trusted: up to 2 GB allocated before any authentication, by the server or anybody in front of an unchecked one. | high | #399 |
| 2 | MySQL | The fast path of `caching_sha2_password` - and `client_ed25519` - answered a server that had not proved who it is: the same offline guess `mysql_native_password` was refused for. Refused now, opt-out `allowLegacyHashOverUnverifiedTls`. | medium | #399 |
| 3 | Oracle | `AUTH_PBKDF2_VGEN_COUNT` had no floor: a server in the middle of a connection without TCPS could ask for one round. At least 4096 now, `seclume.oracle.minVerifierRounds`. | medium | #399 |
| 4 | SQL Server | The measuring pass over a `MAX` value walked every chunk again at every packet - quadratic (80,000 chunks: 5.3 s, now 0.3 s). | medium (performance) | #399 |
| 5 | MongoDB, Kafka | The seed-domain rule admitted hosts under a public suffix (`db.co.uk` admitted `attacker.co.uk`, also `duckdns.org` from the private section, and every EC2 public name beside a seed that is one, by the wildcard `*.compute-1.amazonaws.com`). | medium | #399 |
| 6 | TLS | A TLS 1.3 client certificate was signed in its key's scheme whether or not the CertificateRequest listed it. | medium | #399 |
| 7 | OAuth | A token answer that broke after `access_token` left the token off-heap, unreleased: CRaC blocked, the token fetched again in a loop. | low-medium | #399 |
| 8 | SQL Server | `trustServerCertificate=true` sent a SQL login's password, merely scrambled, into TLS that ended at whoever answered. Refused now, opt-out `allowCleartextOverUnverifiedTls`, or `tlsPin`. | low (documented opt-in before) | #399 |
| 9 | Oracle | Native Network Encryption: the server's algorithms were not checked against the offer - AES without a checksum under `nativeEncryption=required`. | low | #399 |
| 10 | MySQL | `LOCAL INFILE` requested again and again: recursion into a `StackOverflowError`, the session open. | low | #399 |
| 11 | TLS | A HelloRetryRequest cookie over one record: `IllegalArgumentException` from the record layer; no cookie bound. Fragmented now, at most 32 KiB. | low | #399 |
| 12 | TLS | Wrong or missing alerts: a bad server Finished (now `decrypt_error`), records after the handshake that are not application data, data inside a fragmented post-handshake message, an overlong peer message (now `unexpected_message`). | low | #399 |
| 13 | MongoDB | `maxWriteBatchSize` 0 - or a fraction, NaN - looped every write for ever; `srvMaxHosts` ignored on rescans and with `replicaSet`/`loadBalanced`. | low | #399 |
| 14 | Keys | OpenSSH RSA: a prime of 0 or 1, and large primes that wrote past the `maxDerLength` buffer - an `IndexOutOfBoundsException`, not the refusal the API promises. | low | #399 |
| 15 | MongoDB | A cursor namespace without a dot (`StringIndexOutOfBoundsException`); the set of refused members unbounded. | nit | #399 |
| 16 | MySQL | A switch to `mysql_clear_password` on an unencrypted line was answered with an empty packet instead of the refusal the first answer gives. | nit | #399 |
| 17 | SQL Server | A login refused for its certificate said only that it failed, not why (found against SQL Server 2022 over a real network). | nit | #399 |
| 18 | AWS Secrets Manager | A JSON `SecretString` read without `field=` was sent whole as the password (found against the real service). | low | #399 |
| 19 | Session hand-over | A handed-over session left its prepared statements on the server: MySQL up to 64 per hand-over against a server-wide limit (every client of that server refused after a few minutes of hand-overs), PostgreSQL idle plans for the session's life, Oracle cursors waiting to be given back (found by a load run). | medium | #399 |
| 20 | SQL Server cursors | Closing a result set or statement read through a server cursor (fetch size) never sent `sp_cursorclose`: the server kept every cursor and its rows for the session's life; a session that had one open once could never be handed over again; closing a cursor counted off a prepared handle (found writing a test, 05.12.2026). | medium | #399 |
| 21 | TLS freeze | A frozen connection kept its cipher state and traffic keys in native memory, and in the checkpoint count, until a `close()` nobody handing the state on had a reason to call: enough of them exhaust the heap. | medium | #399 |
| 22 | Oracle send | A send broken off by the network left the message in the send buffer: the session counted as mid-call for good, and `detach()`/`snapshot()` refused it as busy (transient) instead of closed. | low | #399 |
| 23 | Login verdict wait | After the password went out, the wait for the verdict was bounded by `connectTimeout` like any silence, not by the login's budget (3x): a cold RDS IAM check took longer than 10 s and both IAM logins failed (found against AWS). | low | #399 |

### Reviewed, nothing found

- **seclume's TLS** beyond findings 6, 11 and 12: nothing critical, high or medium.
- **The MySQL, SQL Server and Oracle wire protocols and the MongoDB driver** beyond the
  findings above: nothing further found in this round.

A second pass over the fixes found the first version of finding 2 too coarse - it refused
the first answer outright, and with it `parsec` and RDS IAM accounts, which never send a fast
hash - and a CI job without the opt-out; both corrected before the merge, the first shown
against MySQL 8.4 and MariaDB 11.8 (parsec, native, ed25519 accounts).

Open from this round: the Javadoc of `CredentialPlaceholders` and its unused fields, and the
copies `OpMsg.decompress` makes - neither a defect.

## Round 20 - 15 December 2026

The review followed session setup and reset through the drivers and pool,
including Spring configuration and reactive callers. Live tests counted
committed rows after a rejected setting and exercised objects kept past return.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | RDS IAM | A second endpoint, Aurora instance pattern or Patroni range could escape the credential target check. | medium | #405 |
| 2 | PostgreSQL, MySQL | Work could commit after a failed session setting. Drivers now confirm setup before dependent work, and the pool confirms context at checkout. | medium | #405 |
| 3 | Pool | A retained statement on a third-party driver could run in the next borrow. | medium | #405 |
| 4 | JDBC drivers and pool | Metadata, LOBs and unwrapped objects could regain access when another borrower checked out the connection. | medium | #405 |
| 5 | Windows | Thread and default token ACLs used process access rights. | low | #405 |
| 6 | PostgreSQL | A COPY direction mismatch could leave unread responses on the connection. | low | #405 |
| 7 | R2DBC | PostgreSQL question-mark operators could become bind parameters. | low | #405 |
| 8 | JDBC URLs | Inline password rejection missed spelling variants and SQL Server integrated logins. | low | #405 |
| 9 | Reactive MongoDB | Cancellation could interrupt subscriber code and leave a cursor open. | low | #405 |
| 10 | TLS | The record sequence setter was public. The state restoration contract also needed to explain single use. | advisory | #405 |
| 11 | Pool and CRaC | A replica could leave read-only mode. Suspension could miss a login or return during checkpoint preparation. | advisory | #405 |
| 12 | NATS and HTTP | Challenge authentication could use cleartext, and the one-argument HTTP placeholder trusted the first server. | advisory | #405 |
| 13 | Heap dumps | A second open by path could follow a link after the file check. | advisory | #405 |
| 14 | Oracle | The TCPS authentication warning already existed. Native AES negotiation now requires integrity as well. | advisory | #405 |
| 15 | Documentation | Corrected the signature curve check, kernel AES-GCM option and field padding flag descriptions. | advisory | #405 |

SQL Server already guarded dependent batch work after setup errors. The live
regressions retain that behavior. PostgreSQL still shares a Sync between a
standalone BEGIN and the first prepared statement, with a rollback test for
the case where the server refuses BEGIN.

## Round 21 - 17 to 19 December 2026

The review read the release path against its claims: which JARs the release comparison and
the local Linux release build select, which pool cases CI requires for each database, which
security tests the gate manifest names, and which build inputs the trusted checksums cover.
It then read the protections at run time: memory locking, process hardening, the TLS stack
choice and log redaction, and what an operator can see of them. Path tests ran against every
module of the tree. Each manifest was checked against the Java test sources and against real
Surefire report names.

| # | Area | Finding | Severity | Fixed in |
|---|------|---------|----------|----------|
| 1 | Release comparison | The comparison and the local export took 117 of the 123 JARs to be published. The two Quarkus submodules were left out, and the deployment module would have been compared under the wrong artifact ID. A fetch that failed was skipped, and the attestation did not require a full match. Both now read one list from the module tree. The comparison counts same, different, not built, not on Central and fetch failed separately, and attests only a complete match. | process | #412 |
| 2 | Release build | `trustedChecksums.failIfMissing` was off, so a build input without a checksum entry was still accepted. The release build and the comparison now refuse it before any Maven call. Every explicitly versioned plugin and its dependencies now have an entry. | process | #412 |
| 3 | Pool CI | 22 required pool cases. `UnwrapAfterReturnTest` is now required as well: 13 cases on PostgreSQL, 7 on MySQL, 7 on SQL Server and 9 on Oracle, 36 in all. Each database's job fails unless all of its cases ran and passed. | process | #412 |
| 4 | Security gate | Six security test methods (memory lock, crypto inventory, converters, channel binding) and ten regression classes were not in the manifests, so removing them failed no check. | process | #412 |
| 5 | Memory and process | Locking secret pages, keeping the process closed and avoiding the JDK's TLS (which keeps session keys and decrypted data on the heap) were separate opt-ins. A contradicting setting had no defined winner. `seclume.strict=true` now turns them all on and refuses a contradiction, naming both settings, before any secret is made. On macOS it refuses every secret, because the process cannot be closed there. | advisory | #413 |
| 6 | Operations | Nothing showed which protections were in force. `seclume-verify doctor` now reports for each connection the strict profile, contradicting settings, the TLS stack, the process state and the kind of secret pages. Refusals and pool handovers are counted as metrics by rule, setting name, pool and direction, and never carry a value. | advisory | #413 |
| 7 | Doctor | Found in the second reviewer's reading of #413, before the merge. Doctor said PASS for an unknown `tlsStack` that the login refuses, and ON with no problem for `seclume.strict=yes`, which refuses every secret. It now parses `tlsStack` as the driver does, keeps the configured stack apart from the negotiated one, and reports an invalid strict value as a problem without repeating it. | low | #413 |
| 8 | Micronaut | The password guard read the data source's URL from `url` alone. Micronaut's Hikari takes it from `jdbc-url` as well, so a password next to a seclume URL there did not stop the start and stayed on the heap. | medium | #414 |

Also read in this round: `seclume-micronaut` as a whole, which no earlier round had covered.
Closing the field key ring uninstalls it, a failed warmup closes the pool, and the bean that
must stay the pool unwraps only data source wrappers and names the bean, never a value.

Looked at and found sound: the pool-report check refused all 88 broken variants of the
report set and accepted the four complete ones. The 41 JAR modules match the BOM. The
public key fingerprint is consistent. All external GitHub Actions are pinned by commit hash,
except the three recorded test images.

### Open

- The rule for protected branches still needs an independent second reviewer for critical
  files, and CODEOWNERS and the critical-file workflow still need to name the same files.
- Every claim in the security matrix still has to be mapped to a job and a test report.
  Logging, masking and macOS come first.
- The difference between the CI inventory and the module SBOMs is not documented yet.
- The container images still need a fixed digest for each matrix entry in release tests.
- No independent review of the TLS stack and the native memory handling has been done yet.
- `CryptoInventoryTest.aPrivateKeyIsItsAlgorithmAndSize` fails against libssl3 3.0.2
  (Ubuntu 22.04). It passes against 3.0.13 and on Windows.

## Round 22 - 19 to 22 December 2026

This round checked framework startup and cleanup, reactive demand and JDBC statement
reuse and update counts. The table links the proposed changes. Each regression failed
on the preceding implementation and passed with the corresponding change.

| Component | Finding | Severity | PR |
|---|---|---|---|
| Helidon CDI | Failed pool setup or rejected bean registration could leave a field key ring, pools or the active extension behind. Startup now shares cleanup with shutdown. | low | [#415](https://github.com/Seclume/seclume/pull/415) |
| MongoDB Reactive | The list publisher could create indexes before receiving valid demand. It now waits for a positive request before issuing the command. | low | [#416](https://github.com/Seclume/seclume/pull/416) |
| PostgreSQL | After a plain batch failed, reusing the statement could repeat updates that had already committed. The driver now takes the batch off the statement before executing it. | medium | [#418](https://github.com/Seclume/seclume/pull/418) |
| SQL Server | The key-option overloads of `executeLargeUpdate` capped a count of 2,147,483,648 at 2,147,483,647. They now preserve the long count and reject replacement SQL on prepared statements. | low | [#419](https://github.com/Seclume/seclume/pull/419) |
| Spring Boot | A rejected secret watch interval left the pool housekeeper running after context startup failed. The supplier now closes the pool if setup fails before Spring takes ownership. | low | [#420](https://github.com/Seclume/seclume/pull/420) |
| PostgreSQL | Asking for an empty set of generated keys reset the current query's buffer or advanced its portal. Earlier keys also survived statement reuse. An empty result now has no portal, and the next execution discards earlier keys. | medium | [#422](https://github.com/Seclume/seclume/pull/422) |
| PostgreSQL | Plain updates ignored requested key names and narrowed large counts through an int. Both methods now use the named projection and preserve the long count until an int is requested. | medium | [#423](https://github.com/Seclume/seclume/pull/423) |
| Spring Boot | A slow pool health check could expire before the next waiting probe read it. Its two seconds now start when the answer is available. | low | [#424](https://github.com/Seclume/seclume/pull/424) |

Helidon SE already closed its key ring on pool setup failure. All 23 Helidon tests
passed in the original Windows run with PostgreSQL. The reactive tests confirmed
cursor cancellation and one command for successive single-item requests. A static
comparison of 377 direct calls to the synchronous driver found no method name,
argument order or session forwarding mismatch in the matched methods. Four MongoDB
fixture tests and seven TCK cases were skipped.

The PostgreSQL regression recorded commands across two batches. The SQL Server
test supplied a synthetic long count. Neither required a live server. The Spring
test started a real application context and checked for the pool thread after a
failed refresh. Across these three modules 501 tests passed and 392 were skipped
on Windows. Live database coverage, the other starter integrations and the remaining
driver paths still need review.

The follow-up used a local PostgreSQL 15 instance for buffered and streaming results,
statement reuse, column selection and rejection of a query through the update API.
A synthetic command tag checked the count above the signed 32-bit limit. The Spring
test advanced a clock during connection creation and checked expiry at two seconds.
The combined run passed 97 PostgreSQL, ten Spring and two core tests. Six MySQL
tests selected by the same class name were skipped.

## Round 23 - 24 December 2026

The whole repository was read once more for vulnerabilities and for speed: the TLS stack and
transports, secrets and field encryption, the pool, the five drivers with R2DBC, the HTTP,
messaging, mail and LDAP ends, the cloud clients, the command line tools and the Spring Boot
starter. Unlike the rounds before, it ran the drivers against other implementations: every
getter in both formats, each vendor's driver beside ours on PostgreSQL 16 and MySQL 8, and
scripted servers for what a real one says only with another configuration.

Each finding was shown on the code as it was and has a test that fails there. All are fixed in
[#435](https://github.com/Seclume/seclume/pull/435).

| # | Area | Finding | Severity |
|---|------|---------|----------|
| 1 | PostgreSQL | A prepared statement reads its integer, float, boolean and numeric columns in binary from the second execution on, and the getters of another type read those bytes as they lay: `getDouble` of an `int` was 4.9E-324, `getInt` of a `real` 1.5 was 1069547520, `getBoolean` of a 1 was false. Every getter now goes by the column's type in either format. | high |
| 2 | PostgreSQL, all drivers | A `timestamp` in the hour the clocks skip came back an hour late as `LocalDateTime`, and `setTimestamp` and `COPY` stored the second of two equal hours in autumn an hour late in a `timestamptz`. `LocalTime` lost its fraction, years before 1 and after 9999 were read as others, and `setObject(..., scale)` ignored the scale. | high |
| 3 | PostgreSQL | `bytea` under `bytea_output=escape` was handed out as the bytes of its escaped text. | medium |
| 4 | SQL Server | `commit()` returned without a word to the server when an isolation level or a session context had been set after the writes. The writes went with the connection. | high |
| 5 | SQL Server | A statement run again with a fetch size over a result left half read gave no rows. The error at the end of a result read while it arrives was thrown by whichever statement used the connection next, and the result ended as if complete. | high |
| 6 | SQL Server | A row refused in a batch left a half-written request that the next one continued. A failed batch threw a plain `SQLException` with no counts. A result over the configured limit lost sight of the transaction its answer had begun. Decimals with more than 30 places were rounded, dates past 9999 stored as others, an `OUT DECIMAL` without a scale rounded to a whole number, and `setBytes(null)` was refused by the server. | medium |
| 7 | Oracle | Cursor and "more rows" were kept per session. An inner query for each row ended an outer result with a fetch size after its first block, without an error, and two results read in turns got each other's rows. | high |
| 8 | Oracle | `commit()` and `rollback()` sent nothing after `SELECT ... FOR UPDATE`, a query over a database link or in a serializable session: the rows stayed locked for as long as the connection was in the pool. | high |
| 9 | Oracle | An output of more than 252 bytes came back cut and shifted what followed it. `DATE` and `TIMESTAMP` outputs failed. Numbers from 1E126 on and dates past 9999 were stored as others. CLOBs of a database with a single-byte character set were read as UTF-16. `RETURNING` over several rows returned one key. A repeated value could be taken over into a row that had none. | high |
| 10 | MySQL | A procedure that returns results answers several times, and only the first was read: each statement after a `CALL` got the answer of the one before it, on that connection and for every later borrower of it. | high |
| 11 | MySQL | The next block of a cursor was read with the columns of whatever query had run in between, which broke the connection or ended the result. A cursor closed early stayed open at the server. | high |
| 12 | MySQL | The server was taken to be configured as it comes. Told to use REPEATABLE READ on one set to READ COMMITTED, the driver sent nothing. On one with `autocommit=0`, nothing was committed. | high |
| 13 | MySQL | Bytes that arrived in the clear before the TLS handshake were read as if they had come through it. They are refused now. | high |
| 14 | MySQL | `BigDecimal` parameters went as text and were compared as doubles. The keys of a batch were not reported, and every `getGeneratedKeys` cost a query. | medium |
| 15 | TLS | A server could present a chain of any length, and checking a hundred certificates took a minute of CPU before the login. Ten at most. | medium |
| 16 | TLS | `SeclumeSslEngine` accepted TLS 1.2 where only TLS 1.3 was enabled, and its session said 1.3. | medium |
| 17 | Secrets | A secret with a character past U+00FF could carry a line break into a request to a secret manager. | low |
| 18 | Secrets | `Authorization` values for Azure and Google key services and the intermediate AWS signing keys were freed without being wiped. | low |
| 19 | LDAP, Kafka | The mask that hides an echoed password ran over everything a server sent for 64 KB. It changed data that happened to match and thereby said so. It now covers the answer to the login alone. | high |
| 20 | Access log | A checkpoint signed by a key service could never be verified, and could wait for ever for a thread that was waiting for the log. | high |
| 21 | Field encryption | A subject's key ring was closed once a minute under whoever was encrypting with it. `ColumnRotation` rewrote padded values without their padding. | medium |
| 22 | Pool | Lanes of credentials no longer used were kept until the pool closed. | low |
| 23 | HTTP | `verifyStripe` computed one HMAC for each signature a caller put into the header. | low |
| 24 | seclume-verify | `--policy` ended with 0 when there was no connection to check. It ends with 2. | medium |
| 25 | Spring Boot | A password in an environment variable passed the start's check. Protections switched off in YAML were not named, or not switched off. | medium |
| 26 | Cloud | While one thread renewed temporary AWS credentials, all others waited, though theirs were good for minutes. | low |
| 27 | heapcheck | `--watch` looked for the secrets as they were when it started, also after a rotation. | medium |
| 28 | R2DBC | `Result.flatMap` read 32 rows ahead, and a mapping that answers later got another row than its own. | high |
| 29 | Drivers | A write beside a waiting read, as a cancellation is, took the read's network timeout away. Every metadata call left a statement open until the connection closed. | medium |
| 30 | Secret manager | `tlsRootCert` held for reading a password during a login only. The pool's watch for a rotated password reads on its own thread, checked a Vault with a private CA against the JVM's trust store, and never read anything: a rotation went unnoticed. Closing a provider did the same, so the token of a login and a leased user were not revoked. | medium |
| 31 | Secret manager | The database's CA was the only one for the secret manager too. A database with a private CA could not take its password from a cloud's secret manager, and to trust both, one had to vouch for the other. One CA for both is still the default; `secret-tlsRootCert` and `secret-tlsPin` name another. | low |
| 32 | Secrets | A password file was read through a page of ordinary memory, wiped after the copy. For that moment root could read the password in `/proc/<pid>/mem`, secret pages or not; the crash job found it in 1 of 40 reads during SQL Server logins. The file is now read straight into secret memory, and the page is used only where the file system cannot do that (9p, FUSE, NFS with direct I/O). | low |

Most of the driver findings share one cause. Something that belongs to a result was kept by the
session: the cursor, its columns, whether rows are left, the error at its end, the count of
answers still to come. With one statement at a time that is the same thing, and the tests ran
one statement at a time.

### Speed

Time against pgjdbc on the same PostgreSQL 16, before and after - one run each on a machine with two
cores, so good for the order of size and no more:

| PostgreSQL | before | after |
|---|---|---|
| reading by column name, 101 columns | 3.2 times | 1.2 times |
| reading `bytea`, 1 MB values | 5.4 times | 1.3 times |
| writing `bytea`, 1 MB values | 4.2 times | 1.7 times |
| `timestamptz` to `OffsetDateTime` | 4.8 times, ten times the memory | 2.0 times, the same memory |
| `LocalDate` | 1.9 times | 1.6 times |

On MySQL, `getGeneratedKeys` no longer costs a round trip. On Oracle, `setMaxRows` ends the
fetching instead of discarding what comes.

### Open

- `getTime` and `setTime` drop milliseconds, as documented. The vendors' drivers keep them.
- After `ALTER TABLE ... TYPE`, a PostgreSQL connection that prepared a statement before goes on
  sending the parameter in the old type.
- PostgreSQL's isolation level is still assumed to be READ COMMITTED, whatever
  `default_transaction_isolation` says. An isolation level set as SQL text is not noticed by any
  driver, and SQL Server's pool reset does not undo it.
- SQL Server sends a parameter that was skipped in the middle as NULL.
- MySQL reports the results of a procedure after the first one only as a warning. A cancellation
  that arrives late can hit the next statement.
- Oracle's array DML says how many rows it changed in all, not for which set: the counts of such a
  batch are 1 each when the sum fits, and unknown otherwise. A cancellation during a LOB read can
  disturb the next call.
- MongoDB's monitor connection has no read timeout, and a change stream can end without saying so.
- Closing a RabbitMQ or NATS connection can wait for a server that no longer answers.
- A data source configured only by `SECRET_URI` in the environment is not expanded by the starter.

Not covered: the Oracle and SQL Server fixes were checked against scripted servers here and against
real ones in CI only. Windows and macOS paths were read and not run.

### Reviewed, nothing found

- TLS: message order, `Finished` and `CertificateVerify`, the downgrade sentinel, host name matching,
  SCRAM with channel binding.
- PostgreSQL and MySQL: lengths a server announces, parameter counts and sizes, `LOAD DATA`, the
  protocol of a refused login.
- SQL Server: PLP lengths, wiping of the login packet, the certificate check behind a routing
  answer. Oracle: the server's proof at login, notification limits, refused redirects.
- HTTP: which host a placeholder is bound to, plaintext behind STARTTLS, the S3 bucket check.
- Admission: JSON limits. SPIFFE: bounds of what the workload API sends. Masker: every encoding.
- `Indexes`, `Bsons`, `SeclumeDatabase` and `EncryptedFields` of the MongoDB driver, and the changes
  of #433.

## Round 24 - 24 to 26 December 2026

The changes of round 23 were read again, and with them the whole repository in six parts, each by a
reader of its own: the core with round 23's changes, PostgreSQL beside pgjdbc, the other drivers with
XA, the integrations with MongoDB, the TLS stack with pool and failover, and the tools with the CI.
A finding counted once it had been run: against PostgreSQL 16 and MySQL 8, a scripted server, or the
class itself.

The fixes were then read by three more, one for the drivers beside pgjdbc and the MariaDB driver, one
for the rest of the changes with field encryption and R2DBC, and one for the modules read least, the
platform code and the workflows. What they found is numbered 41 to 69. Seven of those came in
with the first fixes and were never released: 41, 42, 43, 45, 46, 53 and 57.

Four more read what had not been read, and the fixes again: the algorithms and the key exchange
against other implementations, messaging with mail and SSH, the TLS engine with the HTTP parts and the
tools, and the drivers with the hand-over. What they found is numbered 70 to 101. 74 came in with
this round and was never released.

The fixes and all other changes were then read a last time by two more, and tried with a transport
that does no more than `Transport` asks for. What that found is numbered 102 to 118. 102, 104, 105,
110 and 117 came in with this round, 112, 113 and the times of 114 in part, and none of it was released.

All are fixed in [#436](https://github.com/Seclume/seclume/pull/436), each with a test; 68 and 69 are a
workflow and a text.

| # | Area | Finding | Severity |
|---|------|---------|----------|
| 1 | MySQL | A statement's plan was kept under its text alone. Bound to a number first, a parameter stayed one: a text bound later was compared as a number, and `'007'` found the row of `7`. After a change of database the statement went on in the one before. | high |
| 2 | MySQL | A `BigDecimal` beyond 65 digits was cut: `1E100` was stored as `1E65`, `1E-100` as 0. | high |
| 3 | MySQL | The pool's reset puts the login's roles back. On MySQL 8.0 that takes the rights granted on a database away until the database is chosen again, and the second borrower of a connection was refused. | high |
| 4 | MySQL | Auto-commit switched on after a failed statement did not end its transaction. An insert of several rows had one key, a call no count, and outputs not the type they were registered with. Statements the server cannot prepare lost their parameters, and a value of 16 MB and more broke the connection. | medium |
| 5 | SQL Server | A transaction the server ended while the rest of an answer was being skipped, as after a deadlock, was not told: `commit()` returned and the work was gone. | high |
| 6 | SQL Server | A null without a type went as text. Long outputs were cut at 4000 characters. A prepared statement ran in the database it was prepared in. Statements that write and return rows were opened as cursors. | medium |
| 7 | PostgreSQL | All results with a fetch size shared the one unnamed portal: an inner query ended the outer result without an error, and two results read in turns got each other's rows. | high |
| 8 | PostgreSQL | Numbers were sent without their type, so `greatest(?, ?)` compared them as texts, and `? is null or n = ?` was refused. | high |
| 9 | PostgreSQL | A `COPY` run as an ordinary statement waited for good. A stream that failed during one left the connection out of step. | high |
| 10 | PostgreSQL | A cancellation that came late hit the next statement. The reason of a fatal error was lost, and a host that was starting or full was not skipped in a list of hosts. | medium |
| 11 | PostgreSQL | Keys after a batch, `executeUpdate` with rows, a parameter that was left out, functions called with `{call f()}`, typed arrays, infinity and JDBC escapes did not do what they say. An isolation level set within a transaction changed nothing, and a session context did not outlive a rollback. | medium |
| 12 | Oracle | The types of a batch were taken from its last row: a null there made texts of the numbers before it. A batch that failed said neither which rows were done nor committed them. After `setSchema` a statement went on in the schema before. | high |
| 13 | XA | A PostgreSQL transaction that had failed was answered as prepared, though the server had rolled it back. Every error had the same code, so a transaction manager gave up what it should have asked for again. A MySQL connection was unusable after a deadlock, and auto-commit was not put back. | high |
| 14 | Hand-over | A MySQL transaction handed over was not known to be one: `commit()` sent nothing. Result limits, options and the network timeout were lost, or stayed with the wrong borrower. | high |
| 15 | Drivers | `isValid(timeout)` did not keep to its time, and a pool hung with a server that had stopped answering. The query timeout had no effect on batches and calls. A write that was done as its time ran out was reported as cancelled. | medium |
| 16 | Drivers | A load whose rows are read from the same connection waited for good on both sides, and one whose source failed left the server waiting. | medium |
| 17 | Heap dumps | The thread that redacts a dump after an `OutOfMemoryError` died of the next one, and the dump stayed as it was. | high |
| 18 | Heap dumps | Base64, percent and JSON forms of a secret were looked for with one byte to a character only. A `String` that is not Latin-1 has two, and the dump was said to hold none. | high |
| 19 | Heap dumps | A dump the JVM had packed (`HeapDumpGzipLevel`) or not finished was passed over, or searched as it was and found clean. While a secret file could not be read, `--watch` looked for the old secret alone and deleted the original. | medium |
| 20 | Access log | Closing the log interrupted its checkpoint, and a thread that had been interrupted closed the file under everybody: nothing was recorded from then on, and nothing said so. | high |
| 21 | Drivers, secrets | A thread that came with its interrupt flag set lost its connection, or could not read the password. | medium |
| 22 | URLs | A URL in another vendor's form (`;password=...`) was refused with a message that quoted it. `seclume-verify` printed it in its report. | high |
| 23 | seclume-verify | An access log that had been emptied held, with the key given. An inventory of nothing met every policy and was fully quantum-safe. | medium |
| 24 | HTTP | An answer nobody had asked for was taken for the one to the next request, and each request after it got the answer to the one before. A `POST` failed on a connection the server had closed. Interim answers without end held the caller. | high |
| 25 | MongoDB | The answer to the first statement of a transaction was lost, and the commit returned without asking a server. | high |
| 26 | MongoDB | A commit sent again went to the router that had gone. A server that was not there was waited for twice, and a command to a secondary for a primary. Connections to servers that had left the set stayed open. | medium |
| 27 | Vault | The advice of a KV version 1 secret was taken for a lease, and a rotated password was not seen for sixteen days. While Vault restarted, no connection could be opened, though the password in hand was good. A login could go to another port than the request after it. | medium |
| 28 | AWS | All requests with an instance's or a container's role waited for each other, over the network. `seclume-cloud` did not know the address ECS gives. A path beginning with two slashes was signed as another, and a presigned URL of a bucket with a dot in its name did not match S3's certificate. | medium |
| 29 | PKCS#11 | Closing one identity, or mistyping the label of one, logged all others on the token out. A session the token had lost was kept, and no connection could be opened until the next start. | medium |
| 30 | Failover | Each connection waited for each Patroni endpoint that was silent, and for one that sent a byte now and then for good. | medium |
| 31 | TLS | A host with an underscore in its name or a dot at its end could not be connected to. | medium |
| 32 | Inventory | A replaced certificate stayed and failed the policy for its expiry. Turning the server check off was no step back in a comparison, and an RSA key for PSS alone had no size. | medium |
| 33 | Field encryption | In a column that was given a padding later, a search did not find the rows written before. | medium |
| 34 | Read-write split | A write in auto-commit was not noted when the connection became read-only or began a transaction before it was given back. The next read could miss it. | medium |
| 35 | Pool | A server that says nothing was waited for as long as the connect timeout, whatever the pool's own said. | medium |
| 36 | Spring Boot | `redact=on`, `secret-guard=error` and half a read-write split were a quiet no. The actuator's own port took client certificates of any public CA. Of two data sources with one name, one password was looked for. Options of connection details were dropped without a word. | medium |
| 37 | Kafka | `bind-to-key=yes` was a quiet no: values a broker can move between keys. | low |
| 38 | Drivers | Each statement with a query timeout stayed in the timer's queue, its connection with it, until its time would have been up. | low |
| 39 | Secrets | A token of more than 8 KB could not be sent. After a few restarts of a SPIFFE agent a new certificate was seen half a minute late. | low |
| 40 | CI | What came from the mirror of Maven Central was not checked against the recorded checksums. | process |
| 41 | PostgreSQL | A tenant's context set in a transaction that ended as text (`commit`) was kept in the driver. A rollback of the next borrower's set it again: he read the rows of the tenant before. | high |
| 42 | PostgreSQL | When the first run of a batch with generated keys failed, the next one read its keys with the columns of another statement. | high |
| 43 | Oracle | A batch refused before it was sent gave the counts of the batch before, as if its rows had been written. | high |
| 44 | PostgreSQL | An `Integer` in one row of a batch and a `Long` in another were compared as texts, and so was everything under `rewriteBatchedInserts`. | high |
| 45 | PostgreSQL | With auto-commit off, `isValid` and a description of a statement opened the transaction. HikariCP could not start with an isolation level. | medium |
| 46 | PostgreSQL | A batch with generated keys kept its plan through `ALTER TABLE`, and each later one failed. | medium |
| 47 | PostgreSQL | A fetch size or a row limit cut the count and the keys of a write. A `COPY` as a prepared statement cost the connection. | medium |
| 48 | PostgreSQL | `with ... select ... for update` was taken for a write, functions could not be called in a batch, dates and times had no type in `values`, and NaN was refused for a `real`. | low |
| 49 | SQL Server | Number 15 held for batches only: a single write that was done was still reported as cancelled. | medium |
| 50 | MySQL | An insert of several rows had one key where a value held the word `select`. | low |
| 51 | MariaDB | Before 11.1, `setReadOnly` and the isolation level failed: those servers know the variables by their old names only. After a deadlock a branch of a transaction could not be given up there. | medium |
| 52 | heapcheck | `--dump` with an empty, a cut or another file said that nothing was found, and ended with 0. | medium |
| 53 | Heap dumps | A redacted copy that was packed afterwards was taken for a raw dump, and deleted with `--delete-unredactable`. | medium |
| 54 | HTTP | The head of an answer could take twice its limit, and after a time-out on a kept connection the request went out a second time. | medium |
| 55 | HTTP | The token in hand was given up before the next was there. | low |
| 56 | Vault | Number 27 did not hold where a login has ended: with Vault sealed, no connection could be opened. All waited while one asked. | medium |
| 57 | AWS, inventory | Credentials asked for before a checkpoint were kept after it. Of two servers behind one name the one with the old certificate was forgotten at each connection to the other. | low |
| 58 | Field encryption | A deterministic column whose padding was changed no longer found the rows written before, and a rotation called them current. | medium |
| 59 | R2DBC | 38 options, `requireAuth` and `maxResultBytes` among them, were dropped without a word. | medium |
| 60 | R2DBC | The commit of a transaction that had failed was reported as done. `LOCK_WAIT_TIMEOUT` of a transaction had no effect. | medium |
| 61 | R2DBC | The result of a statement whose caller had given up stayed open until the connection closed. Counts of writes that return rows were missing. Comments within comments, `]]` and `$` in names were read otherwise than by the servers. | low |
| 62 | JPA | The converters kept the first ring of keys for good. | low |
| 63 | Mail | After a message that was refused, each further one on the connection was. | medium |
| 64 | Mail | The login's time limit stayed on the connection and cut an IMAP `IDLE`, while `getSoTimeout` said there was none. | medium |
| 65 | Metrics | Beside another flight recording every statement counted as slow. | low |
| 66 | DPAPI | `raw()` lost the entropy, and the blob could not be opened. | low |
| 67 | Keys in PEM files | A key behind another block, as `openssl ecparam -genkey` writes it, was refused as encrypted. | low |
| 68 | CI | A gate that was renamed was not named as changed. | process |
| 69 | Admission chart | That a chart rendered without the cluster makes a new CA each time was written nowhere. | low |
| 70 | Secrets | The blocks an algorithm works in, the pads of an HMAC key, the packet of a login and a record before its encryption lay in ordinary native memory for a moment. Root could read a password there although it was kept in secret pages; the crash job did, in one run of many. All of it is secret memory now. | medium |
| 71 | Trust | An empty `tlsPin` or `tlsRootCert`, as a placeholder that resolved to nothing leaves it, counted as not given: with `tls=require` the server was not authenticated. It is refused. | medium |
| 72 | HTTP, Redis, Kafka, NATS, RabbitMQ, mail | A misspelt option was dropped without a word. With `tls-pin=` a request with its token went to any server with a public certificate, `redis://` with a pin sent the password in the clear, and with `token-url` misspelt Kafka's broker got the client secret. Unknown, empty and repeated options are refused now, by their place and never by what was written. | medium |
| 73 | TLS | With a pin the client's certificate and a signature of its key went out before the pin was compared. It is compared at the server's certificate now. | low |
| 74 | PostgreSQL | A batch with generated keys behind a session context read its keys with the column of the `set_config` before it and lost the connection. | high |
| 75 | MariaDB | A change of database by dynamic SQL was not noticed. The pool's next borrower was in the other tenant's database, and kept plans went on in the one before. | high |
| 76 | Hand-over | A connection adopted from a server with `autocommit=0` committed nothing after its first return to the pool. An empty pool took the level of the first session it adopted for its default. On PostgreSQL the taker could not choose a level when auto-commit was off, and did not know its database. | high |
| 77 | PostgreSQL | After a rollback to a savepoint of the transaction before, the work that followed committed by itself with auto-commit off. | medium |
| 78 | PostgreSQL | Notifications a borrower had listened for were there for the next one. | medium |
| 79 | Read-write split | With `readYourWrites` and auto-commit off, `commit()` left a new transaction open. | medium |
| 80 | HTTP | A token endpoint that took connections and said nothing stopped every request, though the token in hand was good; number 55 did not cover it. | medium |
| 81 | RabbitMQ, NATS | An idle RabbitMQ connection was closed after 15 seconds, a quarter of the heartbeat, and a quiet NATS connection after a minute. Closing a NATS connection waited for a write nobody took. | high |
| 82 | NATS, RabbitMQ, Lettuce | A password the server repeats in its error reached the heap, the exception and the log. With Lettuce the password stayed in a buffer that Netty used again. | medium |
| 83 | Messaging, HTTP | TLS 1.2 was taken where only 1.3 was allowed, and the socket said 1.3. | medium |
| 84 | Redis, NATS, RabbitMQ, mail | A host completed from the search list got no password, as in Kubernetes. NATS did not go on to a server with a certificate of its own. RabbitMQ and the mail stores ignored the address the application named. With Jedis' client-side cache changed values were still served. | medium |
| 85 | SSH | With Bouncy Castle on the class path no login through Apache SSHD worked. | medium |
| 86 | Log masking | The number the fingerprints of the secrets are made with lay on the heap beside them, so a guess could be checked against a heap dump. Both are in native memory. | medium |
| 87 | Flight recordings | A redacted copy still held secrets made of digits only, the second value of an argument given twice, and `--name value` with a blank, and was said to hold none. | medium |
| 88 | TLS engine | An engine nobody closed kept its keys and 50 KB for good. Clients rely on the garbage collector there, the JDK's own among them. | medium |
| 89 | seclume-verify | A password behind `;`, or with a `/` in it, was printed in the first line of the report. | medium |
| 90 | HTTP | A secret with a line break went into the head of a request as it was. A WebSocket hung after the upgrade. A chunked body was cut into a record for each piece, and waited 45 ms for the last. | medium |
| 91 | MySQL | A server could send an RSA key of any size: encrypting the password with it took 40 seconds. | low |
| 92 | Secret memory | A Diffie-Hellman exchange held 270 KB of it where 2 KB do. A block was lost when its arena refused, and free chunks of one size were of no use to another, so that `seclume.secretmem=required` could refuse with room left. | low |
| 93 | TLS engine | An answer that is no TLS was waited on until the time-out, the alert for a refused certificate never left, and only the first of several buffers was filled. | low |
| 94 | SCRAM, JWT, keys | SCRAM answered a mandatory extension it did not know. The JWT check took a name twice, a name with escapes and text behind the token. A client key as `openssl ecparam -genkey` writes it was refused. The client's certificate went to servers that asked for another authority's. | low |
| 95 | Drivers | `MariaDB Enterprise` was not known as MariaDB. A `COPY` in a prepared batch cost the PostgreSQL connection. After a failure in a transaction begun as text, the reason was hidden behind `25P02`. | low |
| 96 | Pool | An `Error` out of a listener left the connection borrowed for good. | low |
| 97 | TLS | Closing a connection that had been handed on waited for a reader. | low |
| 98 | Field encryption | A rotation took the padding off where the column no longer named it, and with it hid nothing of the length. | low |
| 99 | Kubernetes, Kafka | The path of the API server's address was dropped, and a password in it kept. A `client.id` beginning with `seclume-kafka-` failed every login. | low |
| 100 | Heap dumps, logs | The search for unknown secrets cut long tokens and passed over letters outside ASCII. Log4j's `%wEx` was judged as unmasked. A very long line was withheld where secret memory was short. | low |
| 101 | Frameworks, tools | A misspelt setting of a key ring was dropped in Helidon, Micronaut and Quarkus. `--audit-verify` said of an empty log that it holds. The Kerberos client left memory behind after a failure. | low |
| 102 | PostgreSQL, MySQL | `isValid(timeout)` closed a connection whose transport has no network timeout, as one that a program brings of its own may not: it was taken for a server that did not answer. | high |
| 103 | MariaDB | A procedure that changed the database and then failed was not noticed, as an error does not say where the session is: the pool's next borrower was in the other database. | high |
| 104 | MariaDB | The rows of a call into another database counted as a change of it. All plans were prepared again, and a login without a database was closed at each return. | medium |
| 105 | MySQL | A pool that adopted a connection before it had one of its own put it on `REPEATABLE READ` for good, whatever the server's level is. | medium |
| 106 | PostgreSQL | Handed over behind a transaction pooler, a connection lost its isolation level and read-only and went on saying that it has them. | medium |
| 107 | Trust | `&tlsPin` without a `=` was no pin and nobody was told, in JDBC URLs and in those of the search clients, where of an option given twice the last one counted. A `Properties` value that is no `String` was passed over. | medium |
| 108 | PostgreSQL | A `COPY FROM STDIN` in a prepared batch of two rows or more still cost the connection. After a hand-over, `isValid` ended the time in which a transaction's level can be set. | low |
| 109 | Messages | A password with a `?` and a later `=` in it was shown up to there in the message for a refused URL. | low |
| 110 | Options | `provider=vault-transit` was refused in every client URL, and `tlsRootCert` beside `secret-tlsRootCert`. | medium |
| 111 | Options | Dropped without a word where no secret provider follows: a misspelt `peer-ids` for SPIFFE let the whole trust domain in, with the general warning only. The same for Vault's PKI, keys in a key service and the AWS clients with a role. | low |
| 112 | NATS | `cluster-hosts=*` locked the client out of the URL's own server, which was checked by its address. A password with `PONG` in it could not log in. | medium |
| 113 | RabbitMQ | An address without a port was refused, as the client took the port without TLS for it. Another broker named by its IP address was replaced by the URL's. | medium |
| 114 | Heap dumps | The search for unknown secrets took a scan of up to 60 000 characters for each `://` and each `bearer`; 16 KB made for it kept it busy for a minute. Long tokens in two-byte strings were cut or missed at a window's edge. | medium |
| 115 | Recordings | A setting called secret but too short to look for was named on the terminal only: a report said `NOT_FOUND`, and a folder's redaction said nothing. A JVM option with a path in it was taken for a secret. | medium |
| 116 | HTTP | A connection stayed open after a secret with a line break was refused, half a request ahead of the next. An OAuth token went out for up to five seconds past its end. | low |
| 117 | TLS engine | While a login's answers are masked, each record closed a shared arena, with 300 idle threads 120 µs instead of one. | low |
| 118 | Log masking | The masker said that it knows every secret a moment before the new list was in use. | low |

Three causes stand out. In the drivers, something that depends on more than the statement's text - the
types bound, the database, the schema, the role - was kept under the text alone. In the tools,
"not looked at" was reported as "nothing found". And an option nobody knew was dropped without a
word, so that what it should have protected went without.

### Speed

One run each on a machine with two cores:

| | before | after |
|---|---|---|
| Redacting a dump of 197 MB, five secrets | 55.9 s | 2.3 s |
| The same with one secret | 8.4 s | 1.2 s |
| Masking a log line with `&` or `%` in it, five secrets | 149 µs | 10 µs |
| Writing a credential into a request header, 200 idle threads beside it | 215 µs | 16 µs |
| MySQL batch of 1000 rows, texts and numbers mixed, 1 ms away | 1519 ms | 23 ms |
| MySQL, choosing the database it is in already, 20 times with five statements | 220 round trips | 120 |
| PostgreSQL, allocated for 10 000 rows with a timestamp | 3.4 MB | 2.0 MB |
| MySQL, the same | 3.0 MB | 1.8 MB |
| MySQL batch of 1000 rows over TLS on the same machine | 22.8 ms | 12.4 ms |
| PostgreSQL, the same, allocated | 979 KB | 890 KB |
| HTTP, a chunked body of two pieces written at once | 46 ms | 0.6 ms |
| Memory held by 200 TLS engines that were dropped | 10 MB | none |
| `--discover` in 4 MB of JSON with URLs | 28.4 s | 0.3 s |

Everything else was measured against the state before the round, seven runs in turns: login, a
prepared statement with and without its preparation, a plain statement, 5000 rows by typed getters
and by `getObject`. PostgreSQL and MySQL are level or faster in all of them. A login
allocates a quarter less, although what it works in is secret memory now.

The third and the fourth closed a shared arena for each call, which makes every thread of the process
stop for a moment. The batch of 1000 rows took 58 ms before this round: the fix of number 1 made it slow.

### Open

- `commit()` on a PostgreSQL transaction that has failed returns normally, although the server rolls
  back. pgjdbc 42.7.2 does the same.
- MySQL's cancellation ends the row of a batch that is running. The batch is ended by closing the
  connection, about three seconds later.
- PostgreSQL notifications that have arrived but were not taken are lost when a session is handed over.
- PostgreSQL's metadata does not know every type. A result closed by another thread can fail with an
  exception that is no `SQLException`.
- R2DBC: `$1` used twice in a statement goes as two parameters, and `declare @n` is taken for one.
- MySQL: the keys of an insert of several rows are asked for before another insert, or there is one only.
- PostgreSQL allocates 300 to 400 bytes more for each execution than before this round, for the types of the
  parameters. No difference in time could be measured.
- A secret that is written to the log in two calls, a half with each, is not masked.
- A JDBC URL's unknown options are warned of and not refused, as pools and frameworks put their own
  beside them. A client's URL is strict.
- TLS keys inside OpenSSL's own structures are in ordinary memory, as before
  ([THREAT-MODEL.md](THREAT-MODEL.md), A5).
- The TLS stack reads the header and the body of a record with a call each. Reading ahead took ten
  thousand rows from 180 calls to 37 and little off the time; a hand-over would have to know what was
  read ahead.
- Oracle: a CLOB output registered as a number, limits on a `REF CURSOR`, and a `DESCRIPTION_LIST` in
  `tnsnames.ora`. MySQL: the target type of `setObject`, and a call costs six round trips.
- A subject's ring that falls out of the cache of `SubjectKeys` is closed, also under who is using it,
  as documented.
- Field encryption uses Java's AES also where OpenSSL's is loaded. A trial was three to five times as
  fast.
- A recording or a dump with a setting that was not looked for still ends with 0: it is named in every
  report, and is no finding.
- `--discover` has no detector for `password=` in a text, nor for `IDENTIFIED BY`.

### Reviewed, nothing found

The first six readers did not write down what they found sound. The ones after them did. Run, not
only read:

- PostgreSQL beside pgjdbc: 84 forms of statements and 1922 combinations of `setObject`, results with a
  fetch size in turns with failures and savepoints between, keys in batches and out of them, XA with
  one phase and two, and hand-overs with open results.
- Cancellations from another thread for four seconds: 825 statements, no neighbour hit.
- MySQL beside the MariaDB driver: keys, plans by type and database, and values of 20 MB.
- The search for secrets in a dump against a plain one: 6000 files, 295 273 hits, no difference; and the
  forms of 20 000 secrets.
- `seclume-keys` with a certificate and a key exchanged in either order, and with half a file.
- The admission server at the size of the chart, with 10 000 connections that say nothing.
- The algorithms beside the JDK, Bouncy Castle and OpenSSL: 500 000 comparisons, no difference. The
  key exchange against a scripted server that is no part of seclume: 374 cases of versions,
  groups, key shares, order and repetition of messages, signatures and records, none accepted
  that had to be refused. 4.9 million records with writers, readers and hand-overs at once: no nonce twice.
- Certificate chains beside `openssl verify` and JSSE, host names beside the JDK's check.
- Hand-overs: 31 000 random operations on two connections, one of them moved 6000 times, on
  PostgreSQL, MySQL and MariaDB. What differed is fixed above.
- Session contexts: 845 random walks with commits and rollbacks in every form, compared with the server.
- Heap and memory after logins with Jedis, Lettuce, NATS, RabbitMQ, IMAP and POP3: none of eight
  passwords in the heap dump or in the 311 MB of the process that can be read, but for Lettuce's (82).
- 15 000 SSH signatures and 5400 tokens checked by the JDK; 24 certificate rotations under load.
- 6000 random values through the field encryption, altered and moved to other columns and contexts.

- The last reading: 5000 random request sequences through the HTTP socket and 1500 through HTTP/2 beside a
  model, 800 connections of the TLS engine against the JDK's with one to five buffers, 792 000 blocks
  of secret memory with two limits, 44 provider texts as [PROVIDERS.md](PROVIDERS.md) has them, and every spelling
  of a wrong pin.

By reading: confined scopes and their 37 callers, the access log, PKCS#11, the MongoDB changes, field
encryption in documents and JPA, LDAP and the mail logins, the Kafka, Redis, NATS and RabbitMQ parts,
the Windows calls against their signatures, and triggers, permissions and pinned actions of the
workflows.

### Not covered

- Windows and macOS were not run here. SQL Server, Oracle and MongoDB were checked against scripted
  servers, and against real ones in CI only; so were the starter's and the metrics' changes.
- No broker was run: the messaging clients, the mail stores and SSH spoke to scripts and to
  SSHD's own server. Kafka's client was not built here; its login modules were driven directly.
- PKCS#11, the certificate store and the kernel's AES were read. OkHttp, gRPC, JGit, Logback,
  Quarkus and Micronaut run in CI only.
- The long workflows were searched for the points above, not read line by line.

## Follow-up to round 24, 26 December 2026

The [pull request](https://github.com/Seclume/seclume/pulls?q=is%3Apr+head%3Afix%2Fsensitive-reads-masking-r2dbc)
covers these findings from the comparison with v0.18.0. All three regression tests
failed before the fixes. Each case was also checked against PostgreSQL 15 with synthetic data.

- **High** — Masking sensitive parameters must cover all matching ranges before an error
  becomes text. `SensitiveEchoTest` checks both parameter orders in UTF-8 and UTF-16LE.
- **High** — Rejecting a conflicting R2DBC transaction definition rolled back pending work.
  `ConnectionTest` checks that the original transaction and its settings survive.
- **Medium** — Reading a sensitive column retired the physical connection on return.
  `ResultSetsNameTheViewTest` checks reuse and the lifetime of the reader.

The PostgreSQL handover and pool adoption tests passed, including the checks for
session state and pending work. No reset was added to either migration path.

## JDBC transaction outcomes and XA, 27 December 2026

The [pull request](https://github.com/Seclume/seclume/pulls?q=is%3Apr+head%3Afix%2Fjdbc-xa-transaction-outcomes)
covers six findings. The regression tests reproduced each on the previous code.

- **High** — Repeating `setAutoCommit(false)` after adoption let the pool retry a lost
  commit and report success on a new session. `RenewBrokenConnectionTest` covers both
  explicit and implicit commits and verifies the renewal count.
- **High** — A branch ended with `TMFAIL` could still prepare or commit. `XaCodesTest`
  checks the driver calls, including a failed rollback, a rejoin and a handover.
- **High** — Replacing the XA resource lost the mode to restore. `XaBranchContract`
  checks PostgreSQL and Oracle, with a second session observing the rows. It also
  caught PostgreSQL failing to start the next manual transaction after prepare.
- **Medium** — Each XA recovery continuation repeated the full scan. `XaCodesTest`
  checks two branches and counts the scans across continuations and restarts.
- **Medium** — Some auto-commit writes looked safe to retry. `ReadOnlyStatementTest`
  checks the SQLState after a lost reply and keeps ordinary reads as controls.
- **Medium** — Comparing Xids through a server name could prevent rollback.
  `XaCodesTest` and `LocalXaTest` cover full XA identifiers and the PostgreSQL limit.

The PostgreSQL 15 checks preserved pending work and session settings across pool
detach and adoption. The XA tests replace the resource over a live session. Transport
of the branch description between processes is outside these tests.

## Round 25 - 27 December 2026

A round of comparison more than of reading. Every getter and setter of the PostgreSQL driver was run beside pgjdbc
42.7.2 - 101 values through 42 getters, 632 ways to bind a value into 28 types of column - and MySQL's two protocols beside each
other, on a JVM in Berlin, a session in New York and calendars in UTC. **In CI all three are UTC**, where most of what is
below looks right. The suites of the core, the four drivers and the pool were run once with a JVM in
St. John's and in Turkish: nothing.

| # | Component | Finding | Severity |
|---|---|---|---|
| 1 | PostgreSQL | `setTimestamp(i, value, calendar)` stored another time in a `timestamp` column, and looked for another, whenever the session's zone was not the calendar's. The type said with a parameter since round 24 made the server convert what it had taken as it stood. Not in a release. | high |
| 1a | SQL Server and Oracle | A timestamp with a calendar did not match the same local fields in a column without a zone. Both real servers returned zero matches before #458 and one afterwards. | medium |
| 2 | PostgreSQL | A `Timestamp` before October 1582, `0001-01-01` for one, ended the connection and its transaction as it was sent. | medium |
| 2a | JDBC failover test | Reading events in file order could reverse two failover attempts on the ARM64 runner. Check both file orders against the recorded start times and attempt numbers (#474). | low |
| 3 | All four drivers | A `java.sql.Date` before Christ was sent as one after: the JDK's `toLocalDate` leaves out the era. PostgreSQL and Oracle stored it. | medium |
| 4 | SQL Server | `getBoolean` was true for `N`, `no` and `FALSE`, and not for 0.5. | medium |
| 5 | MySQL, Oracle | `getLong` of a binary float past the longs was `Long.MAX_VALUE`, of a NaN 0. SQL Server and PostgreSQL refuse it. | medium |
| 6 | MySQL | The two protocols answered differently: `getBoolean` of `Y` and of 0.1, `getDouble` of an unsigned long, `getInt` of 1.1, all numbers of a `bit`. | medium |
| 7 | All four drivers | An output parameter left the calendar aside it was asked for with. | medium |
| 8 | PostgreSQL | `infinity` with a calendar threw an unchecked exception, `-infinity` was a day in the far future. A day before Christ came back as one after, and the day of a `timestamptz` was the JVM's in the calendar's zone. | low |
| 9 | Oracle | `getBoolean` of a `BINARY_DOUBLE` of 5 was false. | low |
| 10 | PostgreSQL, MySQL, Oracle, output parameters | `getLong` and `getDouble` on a text put the text into the message or its cause, which are logged. | low |
| 11 | Pool | Connections opened in one burst ran out in one: a login and a call to the secret source for each, in the same second. | low |
| 12 | HTTP/2 | A first frame with priority fields and a full piece of headers was five bytes past what a server must take. | low |
| 13 | JDBC | `getAsciiStream` made another character of one outside of Latin-1, a line feed or a quote among them. | low |
| 14 | PostgreSQL | `setTime` without a calendar let the session choose the offset of a `timetz`. Use the JVM offset at the given instant (#457). | medium |

Each has a test that fails without the fix. `LocalCalendarTest` sets a zone of its own for the JVM and the
session, so that it says the same in CI.

### Speed

Beside pgjdbc 42.7.2 and MariaDB's driver 2.7.6 on the same servers, TLS on both sides, two cores - the best of
eight runs each, good for the order of size:

| | before | after |
|---|---|---|
| PostgreSQL: writing `bytea`, 1 MB values | 1.7 times | 0.96 times |
| PostgreSQL: a batch of 100 rows with 10 KB of `bytea` | 1.8 times | 1.1 times |
| MySQL: `getObject`, 20 000 rows of seven columns | 27 ms, 37 MB | 15 ms, 4.6 MB |

As fast or faster: one row by its key, a batch of 1000 inserts, MySQL's rows. Slower are PostgreSQL's
large results, 1.2 to 1.4 times, and `timestamptz` as an `OffsetDateTime`, 2.0 times: nearly all of it is the server
writing dates and decimals as text. pgjdbc asks for them in binary.

### Open at the end of round 25

The follow-up below tracks the real-server checks in #457 and #458.

- SQL Server and Oracle are sent `setTimestamp` with a calendar as a type with an offset. A column without one takes the
  calendar's clock, which is right; a comparison with such a column is made with the offset, on Oracle in the session's
  zone. By the documentation of both, not run here.

### Reviewed, nothing found

- Pool: borrowing, returning, renewal, adoption, lanes, credential times and housekeeping, line by line.
- HTTP/1.1 framing, placeholders and HPACK, line by line, but for number 12.
- The changes since round 24 (#440 to #444 and the XA outcomes).
- The admission webhook's server: limits, time-outs, what it logs. The RabbitMQ socket's login.

### Not covered

- SQL Server and Oracle ran in CI only. Windows and macOS code was not looked at.
- MongoDB, the rest of messaging and admission, the framework modules and the tools were not read in this round.

## Round 26 - 27 December 2026

What round 25 had left: messaging, admission, Kubernetes, cloud, keys, the protocols, both MongoDB modules, logging,
heap dumps, R2DBC, the Spring Boot starter and `seclume-verify`, read line by line. Beside that passwords with every
sign a URL has a use for were put into the URLs these modules read, and looked for in what they print and throw.

| # | Component | Finding | Severity |
|---|---|---|---|
| 1 | All four drivers | `tlsPin` and `tlsRootCert` behind a `#` were dropped, while the drivers take a `#` for a part of its value. With `user=app#1&tls=require&tlsPin=...` the connection was one to anybody. `--print-pin` and the list of weakened settings read the URL the same way. | medium |
| 2 | Clients: NATS, RabbitMQ, LDAP, mail, HTTP, search, Kubernetes | The same with everything behind a `#`, a pin among it. | medium |
| 2a | AWS regional endpoints | China and European Sovereign Cloud used the commercial DNS suffix for regional service hosts and S3 presigned URLs. Explicit endpoints still take precedence (#472). | medium |
| 3 | The same, Redis, MongoDB, secret URIs | The JDK's message for a URL it cannot read is the URL: a `%` or `^` in a password left in it put it into the log. Ports, times and providers that are none were quoted too, in the JDBC drivers `provider=file;password=...`. | medium |
| 3a | MongoDB bulk writes | A successful operation that matched no documents disappeared from the partial result after a write error. Tested with ordered, unordered and split batches (#468). | low |
| 4 | LDAP | The answer to a second bind on a connection was not searched for the password: JNDI's reader waits in its read before that bind goes out. | medium |
| 4a | Quarkus tests | An absolute PostgreSQL fixture path on Windows stopped the test class during initialization. Resolving the path against each candidate directory preserves absolute paths (#473). | low |
| 5 | SPIFFE | `peer-ids=` with nothing behind it, as a placeholder leaves it, let in every workload of the trust domain. | medium |
| 5a | MongoDB change streams | Saving a resume token after `hasNext()` could skip an unread event. A replica set test checks the token before and after both ways of consuming the event (#469). | high |
| 6 | Admission webhook | No bound on containers and names: one request of 270 KB, without a login, took the 192 MB heap the chart gives, one of 370 KB 35.6 s. | medium |
| 6a | Tracing | A listener throwing from the end of a span could turn a successful statement into a failure or replace its exception (#460). | medium |
| 7 | Tracing | A statement with a capital dotted I in a quoted name ended in an exception after it had run: a place found in the lower-cased text, which is longer, was used in the other. | medium |
| 7a | R2DBC | Scanning 12,000 statements copied 649 MB of suffixes at semicolons. Scan the whitespace after the first separator in place (#459). | low |
| 8 | R2DBC | The `options` string could set `endpoint=` and the like, which say where a secret is asked for. | low |
| 8a | R2DBC | Repeated occurrences of a bound Blob or Clob subscribed to the same stream twice. Read once per binding (#456). | low |
| 9 | MongoDB | A password was taken where its option was spelt `Password=`, `pwd=` or `token=`, and went into the driver's connection string. | low |
| 9a | MongoDB | The driver received a misspelt TLS option and could ignore it. Unknown TLS and SSL options now fail during URL parsing (#465). | low |
| 10 | Starter | A password in Spring Boot's own address beside seclume's URL was passed over without a scheme, as RabbitMQ writes it, or as a list in YAML; `spring.ldap.password` always. | low |
| 10a | Reactive MongoDB | Invalid demand left a blocked cursor waiting for data before it could close and signal the error. Tests cover opening, reading and subscriber callbacks (#470). | low |
| 11 | `seclume-verify`, all drivers | A password not escaped in a vendor's URL was printed from its own `@` (Oracle), `&` or `?` on. | low |
| 11a | AWS | With payload signing enabled a presigned GET without a body disagreed with the SDK (#463). | low |
| 12 | Log masking | An `OutOfMemoryError` at one reading ended the schedule: no rotated secret was looked for after it. | low |
| 12a | Heap dump | Gson HTML escaping of an equals sign hid a sample from the search. Include all five HTML escapes in the native patterns and both reference encoders (#461). | medium |
| 13 | Mail, LDAP, MongoDB | A line break in what a server says began a line of its own in the log. | low |
| 13a | JDBC | On a refused URL, an ambiguous flag after a password could be part of the password. The diagnostic now stops there (#466). | low |
| 14 | MONGODB-AWS | The host a server names was signed with whatever was in it, line breaks included. | low |
| 14a | AWS | An error response could return request data to the SDK. With a session token the SDK now receives only the error status (#462). | medium |
| 15 | Starter | No pool for a container without a password (PostgreSQL with `trust`), and none for a URL with a `#`: the limit on results was put in front of it. | low |
| 15a | Jedis | The AUTH failure included arbitrary server text. The login now returns fixed reasons and shares the native RESP password framing (#464). | low |
| 16 | Starter | `allowPublicKeyRetrieval=true`, documented as weakened, was not named at the start, nor was `seclume.ssh.allow-unknown-hosts=true`. | low |
| 17 | LDAP | A second Kerberos bind could wait indefinitely while JNDI read its answer. Refused before starting GSSAPI (#454). | low |

Each has a test that fails without the fix. Those of the starter, R2DBC and Kubernetes ran here against small stand-ins for
Spring, `r2dbc-spi` and the Kubernetes client, which this machine did not have; CI is the first to run them as they are.

### Speed

Redacting a heap dump looks for further places of every token found. Tokens of one issuer begin alike, and each was compared
with each: 32,000 of them took 38.3 s a pass, and there are two. Sorted, it is 1.2 s.

### Open at the end of round 26

See the follow-up below for the status of the separate pull requests.

- **R2DBC:** a subscriber that cancels while a new connection is given its `lockWaitTimeout` or `statementTimeout` leaves that
  connection open. A `Blob` or `Clob` bound to a parameter that stands in the statement twice is read twice. Both by reading:
  Reactor was not here.
- **AWS:** endpoints outside of `amazonaws.com` (China, the European Sovereign Cloud) have to be named. A presigned request
  that signs its payload and has none is signed as `UNSIGNED-PAYLOAD`.
- **Refused URLs:** what stands behind a `&`, `;`, `,` or `)` of a password that is not escaped is still shown by the drivers. An
  option without a value looks the same, and those are shown on purpose.
- **MongoDB:** outside the TLS and SSL namespaces, driver extensions still pass through. There is no general option check.
- **Kafka:** a consumer whose key deserializer is not wrapped reads the values of records without a key under any key.

### Follow-up

- **R2DBC, low (#455).** Cancellation while applying a lock timeout left the connection borrowed.
  A test blocks the JDBC call, cancels and checks that the pool receives its connection.
  The repeated parameter case has a separate regression in #456.

### Reviewed, nothing found

- Messaging: the AMQP, NATS and RESP writers, the reply guards, all Kafka classes. Admission: the server and its JSON.
- Cloud: signing, credential sources, presigning, Azure's and Google's keys. Keys: all but number 5.
- Protocols: SMTP, IMAP and POP3, SASL, SSH. MongoDB: the whole of `seclume-mongodb`; of the driver `Indexes`, `Bsons`,
  `EncryptedFields`, `SeclumeDatabase` and the DNS lookup.
- `SecretMasker` and the logging adapters. Heap dumps: redaction, discovery, attribution, recordings, the watched folder.
- R2DBC: statements, results, rows, lanes. `seclume-verify`: the report, `--doctor`, `--policy`, `--split`, `--audit-verify`.

### Not covered

- Of the MongoDB driver `Topology`, `OpMsg`, `ServerPool`, `LogicalSession` and the reactive classes; of the starter
  `SeclumeProperties` and the smaller configurations; the first half of `Migrate`, and `FrameworkMatrix`.
- No broker, mail server, directory, cloud or cluster was run. The clients spoke to scripts.
- Micronaut, Quarkus, Helidon, JPA and `seclume-heapcheck` were not read in this round.

### Follow-up on 28 December 2026

- **Framework matrix, medium (#471).** A class with zero tests appeared as verified. When
  multiple reports mapped to one cell, a passing report could hide another report's failure.
  The tests cover an empty class and two reports in different packages for the same cell.

## Reviews of 31 December 2026

Three reviews by others, each with its own question - the logins as a server or somebody in the middle sees them, what is
reachable before a login, and how the settings work together - and one of the whole tree that came with failing tests. In
this repository they named 39 places, findings 1 to 20 here. A fifth, of `eedc37b`, looked at memory, concurrency and the
benchmarks: 21 to 24. Each was reproduced or read to its end before it was changed. The fixes are in #490 unless another
pull request is named; it also has the parts the largest classes were split into, with #485 and #486.

**Severity** is what it takes and what it gives: *high* is a credential for somebody on the network path.

| # | Component | Finding | Severity |
|---|---|---|---|
| 1 | SQL Server | Bytes in the clear between the greeting and TLS counted as the answer to the login (SECLUME-2026-007). | high |
| 2 | PostgreSQL, MariaDB | A server could turn a password login into a Kerberos login (SECLUME-2026-008). | high |
| 3 | MariaDB, Oracle | The service a server named for its ticket was not compared with the host connected to (SECLUME-2026-008). | high |
| 4 | URLs | A URL chose the process's Kerberos ticket, Windows session, SPIFFE certificate, Windows store or pod token without the JVM's leave. | medium |
| 5 | Drivers, trust | Cancel requests of PostgreSQL and MySQL did not know the connection's pin or CA. `tlsPin` with `tls=prefer` compared nothing with a server that offers no TLS. | medium |
| 6 | Starter, data sources | A secret provider set beside `authentication=kerberos` replaced it without a word; one set for a token login sent the token as a password. | medium |
| 7 | JDBC URLs | One option in two spellings, in the URL and in the Properties: which won depended on the spelling. | medium |
| 8 | PostgreSQL, MySQL | Login messages were taken in any order and more than once; the full password exchange for a plugin that has none. | medium |
| 9 | Oracle | Native Network Encryption was offered inside TLS too, where its key exchange adds a decoder and no protection. | low |
| 10 | SQL Server, MySQL | A length field before the login decided how much was allocated, up to 16 MiB. | low |
| 11 | SPIFFE, NATS | Data ahead of the answer's headers; data between the greeting and TLS, refused so far by the library beneath only. | low |
| 12 | RDS IAM | A token was made for a provider under another one, and sent to that. The connection's address did not reach the providers of SQL Server and Oracle. | medium |
| 13 | TLS | `seclume.tls.tls12=false` had no effect on SQL Server's `tds=7.4`. | low |
| 14 | Starter | `client-auth` without a bundle asked nobody for a certificate. An empty inventory passed the crypto policy without a word, and so did a database connection without TLS. | medium |
| 15 | Heap dump redaction | The JVM's own dump, where no path is set, was not found. | medium |
| 16 | `Retry` | After a rollback that was not confirmed, auto-commit was turned back on - which commits - and the work ran again. | high (data) |
| 17 | Starter | `@SeclumeTransactionRetry` repeated a method whose transaction had committed. | high (data) |
| 18 | `ReadWriteSplit` | With `synchronous_commit=off` the position asked for could be the one before the write, and the replica's older rows were returned; a rest of the time below a millisecond meant no limit on MySQL. | medium (data) |
| 19 | R2DBC | A commit that was done could be reported as failed. `rowsUpdated` of a statement that returns rows was wrong, and a result could be taken twice. | medium (data) |
| 20 | Pool | A connection adopted during the shutdown could be left open, and a statement kept over the end of a borrow could close one of the next borrower. | medium |
| 21 | Core | `SecretScope.open()` counted wrongly under concurrent use, down to negative numbers (#488). | low |
| 22 | Pool | Its own report: a borrow without leak detection was out for the clock's age, a wait named every borrow there had been as the connections in use, and settings changed after the start took effect in part. | low |
| 23 | Benchmarks | The pool benchmark could measure logins, and a run without a result passed as "no regression". | low |
| 24 | Documentation | Promises about the heap that went further than the code (#488). | low |

**Left as it is.** MySQL's connection id and server version come from the greeting, which is in the clear by the protocol.
Somebody in the middle can change them. The id names the connection a cancel request ends, on a server that asks for the login
again, and proxies hand out numbers of their own, so a comparison after TLS would refuse those that are right. What is left is
a cancel that does not arrive.

**Found while the fixes were tested** (#490), all of them in the fixes themselves:

- PostgreSQL noted every connection as one without TLS, since it looked before TLS had begun. Finding 14 would have failed
  the policy of an application that does everything right.
- `secret.provider=integrated` refused to start with SQL Server and Oracle, which finding 6 had just opened to it.
- `Retry` left auto-commit off when the time was up before the first attempt.
- The test for the statements of finding 20 passed without the fix. The mutation run showed it, and 19 more places in new or
  moved lines where no test noticed a fault. Each has a test now that fails with the fault put in.
- `DhGroupTest` timed the exponent, first by the clock and then by the thread's CPU time; a slow runner took 13 s for the
  right one. It works the public value out again instead.

**How it was checked.** Findings 1 to 3 against real servers through a proxy that did what the finding says: the released
driver followed, this one refuses. The login suites and all others ran against PostgreSQL, MySQL, SQL Server and Oracle.

## The next review

### Follow-up to rounds 25 and 26, 28 December 2026

These are pull requests with local regression tests. Their links track the status of CI and merge.

| Area | Work |
|---|---|
| JDBC | PostgreSQL time offset (#457), calendar comparisons on Oracle and SQL Server (#458), JDBC URL diagnostics (#466) and a three-zone PostgreSQL CI check (#467) |
| LDAP and R2DBC | Repeated bind (#454), cancellation while applying timeouts (#455), repeated LOB bindings (#456) and placeholder parsing (#459) |
| Cloud and clients | AWS response handling (#462), presigning (#463), regional endpoints (#472), Jedis diagnostics (#464) and MongoDB URL options (#465) |
| MongoDB driver | Bulk results (#468), change stream checkpoints (#469), reactive cursor demand (#470) and session pool shutdown (#476) |
| Diagnostics and testing | Listener failures (#460), Gson escapes (#461), framework counts (#471), Windows fixture paths (#473) and JFR event order (#474) |

**MongoDB session pool, low (#476).** A closed client could start another session.
A return during `endSessions` could also refill the pool after shutdown had drained it.
Two tests reproduced this on the base commit. One calls `startSession()` after close.
The other holds the connection for `endSessions` open while a second session returns.

The combined MongoDB run passed 98 cases, including session hand-off, change streams
and the reactive API on a local three-member replica set. Seven optional reactive TCK
cases were skipped. The code review sampled server selection, pooling,
session lifecycle and message handling. The generated reactive forwarding methods were
compared with their synchronous targets. The starter checks covered data sources, pool
metrics, CBOM and CRaC registration. The PostgreSQL checks included Helidon SE and Helidon MP.
All six Quarkus datasource tests passed on Windows with PostgreSQL, MySQL, SQL Server
and Oracle in Docker, including the heap check after all four logins.
The JPA converters, migration and framework reporting tests ran locally.
All 24 selected heap-check cases passed in a Linux container, including seven skipped
by the Windows run.

The CRaC module passed its 23 tests and the four process tests it repeats with
secret holding disabled and scope tracing enabled. The tests drive the resource
callbacks in a running JVM.

A local Spring test replaced a two-day certificate with a sixteen-day certificate,
then replaced the key. During the mismatch, Micrometer and OpenTelemetry kept the
old expiry and reported renewal failure. Both reported the new expiry and cleared
the failure once the matching key arrived.

**Closed on 31 December 2026 (#490).** The ordinary-buffer control in
`WorkingValuesInSecretMemoryTest`, which failed on Linux ARM64 in #456 and again in #483: the
buffer was there for 0.2 ms at a time, and whether a search met it was up to the scheduler. It
stays now until it has been looked at.

### Open

- Kafka record binding still depends on the consumer's key deserializer configuration.
  Verify the keyless case with a real consumer before changing compatibility behaviour.
- JDBC URL diagnostics still show option names. A fragment that looks like a complete
  `name=value` option remains ambiguous. MongoDB extensions outside TLS and SSL still
  pass through to the underlying driver.
- Run a real JVM checkpoint and restore with a CRaC-enabled runtime.
- AWS endpoint tests used no live service.

### Earlier backlog

`SeclumeCollection`, `Iterables` and `BatchCursor` of `seclume-mongodb-driver` have been
read line by line since (findings 29 to 31, each shown failing in the build by its test
before the fix), except the overloads of `find`, `aggregate`, `distinct` and `watch` that
only pass their arguments on. `Indexes`, `Bsons`, `SeclumeDatabase` and `EncryptedFields` of
that driver were read in round 26. A
round adds a section here, findings and the sound alike.

After round 16: the open items of rounds 7, 14 and 15 above, and the modules not read in any
round yet - `seclume-micronaut`, `seclume-helidon`, `seclume-mongodb-reactive`, the Spring
Boot starter as a whole, and most of the SQL Server and PostgreSQL drivers. Round 21 read
`seclume-micronaut`, round 26 most of the starter.
