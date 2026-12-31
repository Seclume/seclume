# Architecture

How seclume is put together: the layers, the path a password takes, what each module is for, and
where the promises are checked. For what it does, see the [README](README.md); for every feature
in detail, [FEATURES.md](FEATURES.md).

## The one rule

**A secret never becomes a heap object.** No `String`, `char[]` or `byte[]` holds a password, a
token, a private key or a TLS traffic secret, at any point between its source and the wire. A
heap object cannot be wiped reliably (the collector copies it, strings are interned, a dump
writes it out), so the secret lives in native memory that seclume allocates, locks, and zeroes
before it is released.

Everything below follows from that rule. The protocols are written from scratch because a
vendor driver takes the password as a `String`. TLS is seclume's own because JSSE copies the
plaintext through short-lived heap arrays. The core has no dependencies because every library
it pulled in would be one more place a secret could land.

## Layers

```
 application
   │
   ├─ framework integration   seclume-spring-boot-starter, -quarkus, -micronaut, -helidon
   │
   ├─ pool                    seclume-pool (and seclume-crac for checkpoint/restore)
   │
   ├─ drivers                 seclume-postgresql, -mysql, -sqlserver, -oracle   (JDBC)
   │                          seclume-r2dbc (over the JDBC drivers), seclume-mongodb-driver
   │
   ├─ integrations            seclume-http, -messaging, -protocols, -cloud, -kubernetes,
   │                          -mongodb, -keys, -jpa, -logging, -opentelemetry
   │
   └─ seclume-core            secret sources, native memory, cryptography, TLS 1.3/1.2,
        │                     the transport, the JDBC scaffolding the drivers share
        │
        └─ the JDK (FFM) and the OS: memfd_secret, mlock, MADV_DONTDUMP, OpenSSL or CNG
```

Each layer depends only on the ones below it. `seclume-core` requires JDK modules only (its
`module-info.java` says so, and the release SBOM shows it). The drivers and the pool depend on
the core and nothing else. An integration's client library (the AWS SDK, Kafka, JSch, ...) is
`provided` or `optional`: the application brings its own version, and seclume never adds one
to its class path.

## The path of a password

What happens when a driver opens a connection, PostgreSQL over TLS 1.3 as the example:

1. **The source is named, not the value.** The URL or configuration says
   `provider=vault&path=...` (or `file`, `aws-secrets-manager`, `azure-key-vault`, ...).
   `SecretProviders` builds the `SecretProvider` for it. There is no option that takes a
   password.
2. **A scope is opened.** `SecretScope` is the only way to get memory a secret may live in. It
   allocates in a shared arena, in `memfd_secret` pages where the kernel offers them
   (`SecretMemory`: out of the kernel's direct map, unreadable by `ptrace` and `/proc/<pid>/mem`),
   otherwise in pages `MemoryLock` pins and excludes from core dumps.
3. **The provider writes into the scope.** `SecretProvider` has no method that returns a value.
   A Vault or cloud provider reads the answer through seclume's TLS into native memory and
   takes the field out there (`JsonOff`, `Base64Off`); a file provider reads with `OffHeapIo`.
4. **TLS is set up with keys off the heap.** `SeclumeTls` (package `space.seclume.tls`) does the
   handshake. The key exchange (`HybridMlKem`, `NativeEcdh`), the key schedule (`Hkdf`) and the
   record protection (`AesGcm`, through OpenSSL, CNG or a Java fallback) keep every
   secret in native segments. The certificate is checked (`CertificateTrust`, `HostnameMatch`)
   before anything secret is sent.
5. **The login is computed in native memory.** `ScramSha256` (in the driver's `auth` package)
   runs PBKDF2 and HMAC over the native password and writes only the proof into the outgoing
   record. MySQL, SQL Server and Oracle do the same with their own schemes; Kerberos and OAuth
   logins hold no password at all.
6. **The scope closes and is zeroed.** The secret existed for the length of the handshake. The
   provider is asked again on the next physical connect, which is what lets a rotated secret take
   effect without a restart.

After the login, the connection carries ordinary data. Query text and parameters are the
application's; seclume does not treat them as secret, but keeps statement text out of its own
error messages (`ErrorMessageTest`, `NoStatementTextInMessagesTest`).

## seclume-core, by package

| Package | What is in it |
|---|---|
| `space.seclume` | The small public surface every driver shares: session context and reset, retries, round-trip counts, the pipeline API. |
| `space.seclume.secret` | `SecretProvider`, `SecretScope`, and every built-in source: files, environment files, OS stores (DPAPI, Keychain, libsecret, Credential Manager), Vault, AWS, Azure, GCP, SPIFFE, Shamir shares, external processes. |
| `space.seclume.crypto` | AES-GCM and AES-GCM-SIV, SHA-1/2, HMAC, HKDF, PBKDF2, ECDH and ECDSA on P-256, Ed25519, RSA verification, hybrid ML-KEM; OpenSSL and CNG backends through FFM with Java fallbacks; private keys that stay in the backend (`PrivateSigningKey`, `LiveKeys`). |
| `space.seclume.tls` | seclume's own TLS client: 1.3, and a small 1.2 profile (ECDHE, AES-GCM, extended master secret) for servers without 1.3. Client certificates from files, PKCS#11, the Windows store, Vault PKI or SPIFFE. |
| `space.seclume.field` | Field encryption: values encrypted in the application, blind indexes, key rotation, keys off the heap. |
| `space.seclume.inventory` | The cryptography the process uses, as a CycloneDX CBOM; crypto policy and quantum readiness. |
| `space.seclume.audit` | The hash-chained access log of every secret read and key opened, and its verifier. |
| `space.seclume.jfr` | Flight Recorder events: logins, handshakes, secret reads, slow statements. |
| `space.seclume.internal` | Building blocks for the other modules, not a contract for applications: `Transport` and `SocketTransport`, the TLS layer seam (`TlsLayer`), off-heap I/O and parsing, `SecretMemory` and `MemoryLock`, `ProcessHardening`, SCRAM, GSSAPI/SSPI. |
| `space.seclume.internal.jdbc` | JDBC scaffolding the four drivers share: URL options, TLS mode and stack, host lists and topology (Patroni, Aurora), XA, LOBs, result sets, SQL error mapping. |

## The drivers

Each JDBC driver has the same shape:

- `wire`: the database's protocol, message by message, read from and written to buffers.
- `auth`: the login schemes, computed in native memory.
- `jdbc`: `java.sql` on top: `SeclumeDriver`, `SeclumeDataSource`, connections, statements,
  result sets, metadata, XA.
- A session class (`PgSession` and its equivalents) that owns one connection: transport, TLS,
  login, and the reset that returns it to a clean state for the pool.
  What such a session does once or seldom stands in package-private classes beside it: for
  PostgreSQL the login (`PgLogin`), `COPY` (`PgCopy`), the replication stream (`PgReplication`)
  and the cancellation (`PgCancel`). What a hand-over needs - `resume`, `detach`, `snapshot`,
  `replaceTransport` - stays in the session.

Underneath, every driver writes into a buffer and reads from one through `Transport`. It is
blocking on purpose: virtual threads unmount on it, and nothing in the drivers needs a selector.
`TlsLayer` sits between the protocol and the transport, so the protocol code does not know which
TLS stack carries it. The default is seclume's own; JSSE is used only when asked for by name.

## Module map

| Module | Role | Depends on (seclume) |
|---|---|---|
| `seclume-core` | Secrets, memory, crypto, TLS, transport | nothing |
| `seclume-postgresql`, `-mysql`, `-sqlserver`, `-oracle` | JDBC drivers | core |
| `seclume-pool` | Connection pool, virtual-thread friendly | core |
| `seclume-crac` | Checkpoint/restore for pools | pool |
| `seclume-r2dbc` | R2DBC over the JDBC drivers | core, drivers (optional) |
| `seclume-mongodb-driver` | seclume's own MongoDB driver, sync and reactive API | core, mongodb |
| `seclume-mongodb` | The official MongoDB driver on a seclume login | core |
| `seclume-keys` | Private keys held by OpenSSL, as a JCA provider | core |
| `seclume-http` | HTTPS client; JWT, gRPC, Elasticsearch/OpenSearch, JGit | core |
| `seclume-messaging` | Kafka, RabbitMQ, NATS, Redis | core |
| `seclume-protocols` | SSH, mail, LDAP | core, keys |
| `seclume-cloud` | AWS, Azure, GCP SDK credentials | core, keys |
| `seclume-kubernetes` | The Kubernetes client's service-account token | http |
| `seclume-jpa` | Field encryption for JPA entities | core |
| `seclume-logging` | Masks the application's secrets in log output | core |
| `seclume-opentelemetry` | JFR events as OpenTelemetry metrics | core |
| `seclume-spring-boot-starter`, `-quarkus`, `-micronaut`, `-helidon` | Framework integration | core, pool, the rest optional |
| `seclume-heapdump` | Finds and redacts credentials in a heap dump | nothing |
| `seclume-heapcheck` | Checks any running JVM or dump for a secret | heapdump, tck |
| `seclume-tck` | The heap-dump harness and shared integration tests | core |
| `seclume-verify`, `seclume-admission` | Tools: a pre-flight report; a Kubernetes webhook (GitHub release only) | drivers; keys |
| `seclume-bench`, `seclume-diff`, `seclume-tls-anvil` | Measurement and test instruments, not published | - |

## Where the promises are checked

A rule like "no secret on the heap" is lost by one line of code that still works. So each
promise has a check that fails the build:

| Promise | Check |
|---|---|
| No secret passes through a heap object | `ForbiddenApiTest` scans the production source for `new String(...)`, `getBytes()`, `readAllBytes()` and the like; every exception carries a written reason. |
| None is in the heap at run time | The TCK takes real heap dumps after real logins and searches them (`HeapDumpScanner`), with a negative control that must find a planted secret. |
| None is in an error message | `ErrorMessageTest` and `SecretInMessageTest`. |
| The security tests keep running | `.github/security-gate.json`: named tests, minimum case counts, platforms. `gate_ratchet.py` lets the gate only get stricter unless a change says why. |
| The protocols stay correct | Integration tests against real servers (four databases, several versions each), `seclume-diff` against the vendor drivers, TLS-Anvil, parser fuzzing, mutation testing. |
| A release is what the tag builds | `reproducible.yml` rebuilds each release and compares every jar byte for byte. |

[TEST-STRATEGY-REPORT.md](TEST-STRATEGY-REPORT.md), [TESTING.md](TESTING.md) and
[SECURITY-QUALITY.md](SECURITY-QUALITY.md) describe the tests in full;
[THREAT-MODEL.md](THREAT-MODEL.md) says what an attacker is assumed to have.

## Design decisions

- **No dependencies in the core.** A dependency is code that sees the secret. The core uses the
  JDK and calls OpenSSL or CNG through FFM; a module that needs a third-party library is a module
  of its own, with that library `provided`.
- **Fail closed.** A weaker setting (an unverified certificate, a legacy hash, JSSE, no
  `memfd_secret`) is never chosen silently. It is refused, or allowed only by a named option,
  and listed among the weakened settings at start-up.
- **Blocking I/O on virtual threads.** Simpler protocol code, no selector, and the same code
  serves R2DBC by running each connection's calls in order off the application's threads - on
  a shared set of platform threads, or a virtual thread when all of those are busy.
- **Own TLS.** Needed to keep traffic secrets off the heap; JSSE stays available by name for a
  server that speaks neither profile.
- **Same classes, few artifacts.** Integrations that share a dependency profile live in one
  module (`seclume-messaging` holds Kafka, RabbitMQ, NATS and Redis, each in its own package).
  The vendor library decides at run time which parts are active.
