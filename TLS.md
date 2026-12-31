# TLS

> **In short.** Nothing to do when the server's certificate comes from a CA the JVM trusts:
> `tls=verify-full` is the default. A private CA: `tlsRootCert=/etc/ssl/db-ca.pem`. RDS:
> `tlsRootCert=aws-rds`. A self-signed server: `tlsPin=` with what
> `seclume-verify --print-pin '<url>'` prints. Anything weaker (`tls=require`, `prefer`, `off`)
> is a choice in the URL, and named among the weakened settings.

Everything about encryption and server authentication: the four modes, trusting a CA the JVM
does not know, the two TLS stacks, SQL Server's strict encryption, PostgreSQL 17's direct
TLS, and client certificates with the key off the heap.

## The mode, and the difference said out loud

```properties
jdbc:seclume:postgresql://db:5432/app?tls=verify-full
```

| `tls` | What it does |
|---|---|
| `off` | no encryption |
| `prefer` | encrypt if offered — stops a listener, not a man in the middle |
| `require` | encrypt or refuse; still no certificate check |
| `verify-full` | encrypt **and** check the certificate against the trust store and the host dialled - **the default** |

Other spellings: `false`, `disable` and `disabled` are `off`; `allow` is `prefer`; `true`,
`full` and `verify-ca` are `verify-full` (`true` was `prefer` up to 0.15.0). `verify-ca` is
pgjdbc's mode that checks the chain and not the name: seclume checks the name as well, says
so once in the log, and refuses a server reached by an address its certificate does not
name - give the name the certificate carries, or pin the key with `tlsPin`.

**`verify-full` is what a URL without `tls=` gets** - PostgreSQL, MySQL and Oracle (over TCPS)
alike; SQL Server always encrypts and checks the certificate unless `trustServerCertificate=true`.
A weaker mode is a choice written into the URL, and it is named among the weakened settings
(the start-up line and `/actuator/seclume` in Spring Boot). A server whose certificate the JVM
does not trust is refused until it does - `tlsRootCert`, `tlsPin` or the JVM's trust store,
below - or until the URL says `tls=require` (or `prefer`, `off`) on purpose.

Only `verify-full` authenticates the server. A driver that offers the first three and calls
the result secure is lying by omission. On PostgreSQL the login is additionally bound to the
connection (SCRAM-SHA-256-PLUS), and when the server offers no binding the client says so
rather than staying silent.

**The password itself goes only to a server that has proved who it is** - `verify-full`, or
`tlsPin` (below). Some logins send it as it is: PostgreSQL's `password` method (and `ldap`,
`pam`, `radius` in `pg_hba.conf`), MySQL's `caching_sha2_password` full path - the first login
after a server restart, or after `FLUSH PRIVILEGES` - `sha256_password` and
`mysql_clear_password` (RDS IAM tokens). Under `prefer` or `require` the certificate is not
checked, so a server in the middle that terminates TLS itself and asks for the password gets
it; such a login is refused with SQLSTATE 28000 before a byte of the password leaves (an
OAuth token was refused the same way already). SQL Server's LOGIN7 belongs here as well: it
carries the password merely scrambled (a nibble swap and an XOR with 0xA5), so under
`trustServerCertificate=true` a SQL login is refused too - unless the server's key is pinned
with `tlsPin`. MySQL and SQL Server have an opt-out for whoever cannot check the certificate
yet: `allowCleartextOverUnverifiedTls=true` in the URL (or the DataSource property), or
`-Dseclume.mysql.allowCleartextOverUnverifiedTls=true` /
`-Dseclume.sqlserver.allowCleartextOverUnverifiedTls=true` for the whole process. Kerberos
and Entra tokens are not affected (a token already needed a checked server).

**Fast hashes of the password too.** Some logins send a proof, not the password - but a
proof the server in the middle can guess against at billions of tries a second, because it
is a fast, unsalted hash over a salt or scramble the server chose: PostgreSQL's `md5`, and on
MySQL `mysql_native_password` (SHA-1), the fast path of `caching_sha2_password` (three
SHA-256 - the answer every MySQL 8 login sends first) and MariaDB's `client_ed25519` (one
SHA-512). They are answered only to a server that has proved who it is; otherwise the login
is refused with SQLSTATE 28000 and nothing derived from the password is sent (the first
answer is then an empty one, so that the server names the account's plugin - one round trip
more). Under the default `verify-full` nothing changes; a MySQL URL that weakens TLS
(`tls=prefer`, `require`, `off`) needs the opt-out from 0.17.0 on. The opt-out is `allowLegacyHashOverUnverifiedTls=true` in the URL (PostgreSQL and
MySQL), or `-Dseclume.postgresql.allowLegacyHashOverUnverifiedTls=true` /
`-Dseclume.mysql.allowLegacyHashOverUnverifiedTls=true` for the process. Not affected: SCRAM
and MariaDB's `parsec` (salted, iterated - a guess costs thousands of hashes), Kerberos, and
an account with an empty password, which has nothing to guess.

**Revocation is not checked.** As with the JDK's default, a server certificate is checked
against its CA and its name, not against OCSP or a CRL: a revoked certificate whose key leaked
is accepted until it expires. Keep server certificates short-lived where that matters.

**Silence and deadlines are different things.** The network timeout ends a read that hears
nothing; a server that sends a byte now and then never trips it. The login budget
(`seclume.loginBudgetFactor`) and the query timeout's grace (`seclume.queryTimeoutGraceSeconds`)
are deadlines on the whole exchange - see [FEATURES.md](FEATURES.md#time-limits).

## A CA the JVM does not know, without switching the check off

A server whose CA the JVM does not know (an internal CA, a cloud provider's, a self-signed
certificate) fails `verify-full` with "PKIX path building failed". The answer usually found is
to switch the check off. Two ways that keep it:

```properties
# the CA for this connection alone, as libpq's sslrootcert - the JVM's trust store untouched
jdbc:seclume:postgresql://db:5432/app?tls=verify-full&tlsRootCert=/etc/tls/db-ca.pem
# the server's key itself: no CA, no chain, no host name - compared byte for byte
jdbc:seclume:postgresql://db:5432/app?tls=verify-full&tlsPin=sha256/<base64>
```

**Amazon RDS needs no file at all:** `tlsRootCert=aws-rds` uses RDS's global CA bundle, which
ships with seclume (108 certificates, every region, fetched 25.09.2026). Azure Database chains to
a root the JVM already trusts. Cloud SQL has a CA per instance, which you download from the
console and name as a file.

`java -jar seclume-verify.jar --print-pin "<url>"` connects once without checking and prints
the pin, with the certificate's subject, issuer and expiry. The connection ends with the TLS
handshake: no login, and the secret is not read - whoever answers an unchecked connection gets
nothing but a ClientHello. Compare it with what the server's
owner says before it goes into the URL. Both options work on all four drivers and both TLS
stacks, SQL Server's TDS 7.4 handshake included (until 25.09.2026 it ignored them and checked
no host name). A pin is the trust on its own, even with `trustServerCertificate=true`. A wrong
pin is refused before a byte of the protocol, naming the pin the server did present, and before a
client certificate goes out. `tlsPin=` or `tlsRootCert=` with nothing behind it, as a placeholder
that resolved to nothing leaves it, is refused too.

### The secret manager's certificate

A Vault or a cloud's secret manager is another server with a certificate of its own. **By default
the connection's trust holds for both**: with `tlsRootCert` set, the secret manager has to chain
to that CA too; without it, both are checked against the JVM's trust store. `tlsPin` never holds
for the secret manager - it is the database's key. To keep the two apart:

```properties
# another CA for the secret manager
...&tlsRootCert=/etc/tls/db-ca.pem&secret-tlsRootCert=/etc/tls/vault-ca.pem
# a private CA for the database, a public one for the secret manager (AWS, Azure, Google)
...&tlsRootCert=/etc/tls/db-ca.pem&secret-tlsRootCert=jvm
# the Vault by its key
...&tlsRootCert=/etc/tls/db-ca.pem&secret-tlsPin=sha256/<base64>
```

Worth doing where the database's CA is run by other people than the Vault's: whoever can issue
certificates from a shared CA can pose as either server, and the secret manager is sent a token.
The options work wherever a secret provider is configured - all drivers, the pool, the Spring
starter's `secret.settings`, HTTP, messaging - and for a client key in a key service
(`clientKey-kms`) or a certificate from Vault's PKI. Outside the JDBC drivers the server's
`tlsRootCert` has never held for the secret manager, and does not now: there the JVM's trust store
is the default, and `secret-tlsRootCert` names another CA. A nested provider can have a choice of
its own under its prefix, `token-secret-tlsRootCert`.

## Which TLS carries it: a separate question

```properties
jdbc:seclume:postgresql://db:5432/app?tls=require&tlsStack=seclume
```

| `tlsStack` | What provides the encryption |
|---|---|
| `auto` | the default, and the same as `seclume` |
| `seclume` | this project's own TLS client: TLS 1.3, and a small TLS 1.2 profile for a server without it |
| `jsse` | the JDK's `SSLEngine`, what every JDBC driver does - only when asked for by name |

**The own stack is used for every server**, and nothing changes stack behind the caller's back.
A server with TLS 1.3 gets TLS 1.3. A server limited to TLS 1.2 - SQL Server on TDS 7.4 or on
Windows Server 2019, PostgreSQL 9.6 to 11 built with an older OpenSSL, any server held to it
by configuration (`ssl_max_protocol_version`, `--tls-version`, `SSL_VERSION`) - gets a
deliberately small TLS 1.2 profile:

| Part | TLS 1.2 profile |
|---|---|
| key exchange | ECDHE on X25519, P-256 or P-384 - no static RSA key exchange, so forward secrecy always |
| records | AES-128-GCM or AES-256-GCM - no CBC, no MAC-then-encrypt |
| master secret | the extended master secret (RFC 7627) whenever the server has it |
| renegotiation | secure renegotiation (RFC 5746) required of the server; this client never renegotiates |
| downgrade | a TLS 1.3 server's downgrade marker (RFC 8446 section 4.1.3) is refused |
| left out | resumption, session tickets, compression, CBC, RC4, 3DES, static RSA, finite-field DHE |

Those left out are the parts of TLS 1.2 whose history is padding oracles and Lucky13; what is
left has the same record protection and the same key exchange group as TLS 1.3. A server that
speaks neither - CBC or static RSA only - is refused with a message that names `tlsStack=jsse`,
the one way to reach it, at the cost of the password passing through the heap.
**Finite-field DHE is left out on purpose**, too: it would mean Diffie-Hellman over primes the
server chooses, with the checks against weak and malicious parameters that Logjam and the
small-subgroup attacks made necessary - a field of known mistakes, for servers old or unusual
enough to offer DHE and no ECDHE. Such a server is reached with `tlsStack=jsse` as well.
`-Dseclume.tls.tls12=false` keeps the own stack to TLS 1.3. SQL Server's `tds=7.4` is TLS 1.2 by
its protocol and refused then; `tds=8.0` is TLS 1.3.
A TLS 1.2 server without the extended master secret - Oracle 18c and 21c among them - is
accepted, and the master secret derived as RFC 5246 does: what RFC 7627 closes is the triple
handshake, which needs resumption or renegotiation, and the own stack does neither.
`-Dseclume.tls.requireExtendedMasterSecret=true` refuses such a server.

Every mode above works on either stack, so this is a capability setting, not a security one.
The own stack gives up resumption. Its key exchange groups are X25519, P-256 and P-384, all
in the operating system's crypto library, and, where the operating system has ML-KEM, the
post-quantum hybrid **X25519MLKEM768** in front of them: OpenSSL 3.5 or later on 64-bit Linux and macOS,
CNG on Windows 11 with the post-quantum update (tested on build 26200.9457), against traffic
recorded now and decrypted later. Key shares go with the hybrid, X25519 and P-256, so nearly
every server answers at once; a server limited to P-384 - FIPS and CNSA configurations - asks
for it with a HelloRetryRequest, which is followed once and checked strictly (a group that was
offered without a share, the suite kept). `-Dseclume.tls.postQuantum=false` switches the hybrid
off. A CI job proves the hybrid end to end against OpenSSL 3.5's `s_server`
(`HybridHandshakeTest`); the CNG path is checked against the JDK's own ML-KEM and X25519
(`HybridMlKemTest`). Only the key exchange is post-quantum; certificates and signatures are
classical, as everywhere in TLS today. In return
it gains two things JSSE cannot offer at any price: **the traffic secrets never become Java
objects**, and the encryption state can be frozen and taken up elsewhere, which is what a
connection that survives moving host needs. Since the review of 30.09.2026 (SEC-04)
that is why it is tried first. The traffic secrets, IVs and nonces are held in `SecretScope`s
like every other key: locked in RAM, kept out of core dumps, counted by `SecretScope.open()`
and wiped when the connection closes or a KeyUpdate replaces them.

**Where each key lives.** Not every key is in memory seclume owns. Some are kept by the
operating system's crypto library, and that memory is the library's: wiped when it is freed,
but neither locked, nor kept out of core dumps, nor in secret pages.

| Key | Lives in | For how long |
|---|---|---|
| Traffic secrets (TLS 1.2: the key and the salt), IVs, nonces | a `SecretScope` | the connection, or until a KeyUpdate |
| AES-GCM key schedule, Windows (CNG) | the same `SecretScope`: CNG's key object is put in memory seclume hands it | the connection |
| AES-GCM key schedule, Java AES (`aesGcm=java` or `auto`) | the same `SecretScope` | the connection |
| AES-GCM key schedule, Linux and macOS (OpenSSL) | **OpenSSL's own memory** (`EVP_CIPHER_CTX`), which has no way to take a buffer | the connection |
| AES-GCM key schedule, Linux with `-Dseclume.crypto.aesGcm=kernel` | the kernel (AF_ALG); what it is made from stays in the `SecretScope` of the first row, as in every mode | the connection |
| Ephemeral key exchange keys (X25519, P-256, P-384, ML-KEM) | the library's memory; the shared secret is copied into a `SecretScope` at once | the handshake, milliseconds |
| Client key from a file or secret provider | the library's memory (`EVP_PKEY`, a CNG key handle) | until the identity is closed |
| Client key by thumbprint or PKCS#11 | the certificate store, TPM, smart card or HSM | not in the process |

The rows in the library's memory are what is left for an attacker who can read the process's
memory: another process of the same user through `ptrace` or `/proc/<pid>/mem`, root, a core
dump or swap. [THREAT-MODEL.md](THREAT-MODEL.md#a5---another-unprivileged-process-on-the-same-host)
says what closes the same-user case. For a client key, a key that never enters the process -
thumbprint, PKCS#11 - is the one that is not there to be read.

**All four drivers are proven on it against real servers**, with TLS 1.3 and with servers held
to TLS 1.2: PostgreSQL and MySQL, Oracle over a TCPS listener, and SQL Server on both `tds=7.4`
and `tds=8.0` (see below).

**What the own stack is, and what it is not.** It is new code, and it has not been through an
independent review. That is why it keeps the risky parts small:

- The **server certificate** is checked by the JDK: its `X509TrustManager`, and `Signature`
  for CertificateVerify - RSA (PSS, and PKCS#1 for a TLS 1.2 ServerKeyExchange), ECDSA on
  P-256, P-384 and P-521, Ed25519 and Ed448, and RSA keys restricted to PSS.
- The **key exchange** runs in the operating system's crypto library: P-256 and ML-KEM
  through OpenSSL on Linux and CNG on Windows.
- **AES-GCM** for the records goes through the same libraries, which is constant time and
  hardware-accelerated. A platform without them is refused, saying what to install: the
  Java AES written here is branch- and table-free and measured to be constant time, but the JIT
  promises nothing and it is hundreds of times slower. `-Dseclume.crypto.aesGcm=auto` accepts it
  where the library's AES-GCM cannot be used, `=java` always; both are weakened settings. The
  key exchange needs the library either way, so neither makes TLS work without one.

**Key sizes.** The own stack's keys are fixed and none is below 128-bit security: key exchange
on X25519, P-256 or P-384 (and the ML-KEM hybrid), records with AES-128-GCM or AES-256-GCM.
The server's key is whatever its certificate carries, and that is the JDK's path validation to
judge - so `jdk.certpath.disabledAlgorithms` applies to the own stack as it does to JSSE. Its
defaults refuse RSA below 1024 bits; a security properties file with

```
jdk.certpath.disabledAlgorithms=<the JDK's list>, RSA keySize < 2048, EC keySize < 256
```

(`-Djava.security.properties=...`) switches smaller keys off completely. `KeyLengthPolicyTest`
starts a JVM with such a policy and checks that a 1536-bit server key is refused and a
2048-bit one accepted.

Written here, in Java, are the handshake state machines, the HKDF key schedule and the TLS 1.2
PRF, the record framing and the transcript. Everything a server can send before a key exists is fuzzed
(`ServerHelloFuzzTest`).

## SQL Server: `tds=7.4` and `tds=8.0`

SQL Server's ordinary handshake (`tds=7.4`, the default) runs *inside* TDS packets and is
TLS 1.2 by construction: TLS 1.3 moves handshake messages past the point where that nesting
would have to invert. The own stack carries it with its TLS 1.2 profile - the handshake inside
the pre-login packets, the records on the socket afterwards - so SQL Server 2016 to 2022 log in
without the password touching the heap.

TDS 8.0 (Microsoft calls it strict encryption) puts TLS around the whole connection from the
first byte instead, and with it TLS 1.3:

```properties
jdbc:seclume:sqlserver://db:1433/app?tds=8.0
```

Proven against SQL Server 2025. **SQL Server 2022 on Linux does not accept strict encryption
at all**, and Microsoft's own driver fails against it the same way. So `tds=7.4` stays the
default.

## PostgreSQL 17: direct TLS, one round trip fewer

```properties
jdbc:seclume:postgresql://db:5432/app?tls=verify-full&tlsNegotiation=direct
```

The handshake starts at once, with ALPN `postgresql`, instead of first sending an
`SSLRequest` and waiting for its one-byte answer. That is one round trip fewer on every
connect, which is most of what a pool's warm-up and a serverless cold start pay. libpq's
spelling, `sslnegotiation=direct`, is accepted too. It needs PostgreSQL 17 or later. An older
server refuses it and the connect fails; it does not quietly fall back. Both stacks.

## Mutual TLS, with the client key off the heap too

A password held carefully protects nothing while the private key that authenticates the
*same* connection sits in an unwipeable `PrivateKey`: whoever has that key does not need the
password. So seclume signs the client `CertificateVerify` with a P-256 or P-384 key that never
becomes a Java object - P-384 with SHA-384, as FIPS and CNSA configurations issue it.
The key file goes through a secret provider into native memory,
`EcPrivateKeyFile` picks the scalar out of the PKCS#8 or SEC1 structure in place, and CNG or
OpenSSL keeps it from there. Only the certificate chain and the signature, both public, are
ordinary objects.

Two settings say it, in a URL or in `application.properties`:

```properties
jdbc:seclume:postgresql://db:5432/app?tls=verify-full&tlsStack=seclume&clientCert=/etc/tls/client.crt&clientKey-provider=file&clientKey-path=/etc/tls/client.key
```

The certificate is a path because it is public. The key is a **provider**: the same
`clientKey-`-prefixed block accepts `vault`, `dpapi`, `encrypted` or anything else that works
for a password, so the key can arrive the way the rest of your secrets do. Or hand one in
directly, when the application builds it itself:

```java
try (ClientIdentity me = new EcClientIdentity(Path.of("/etc/tls/client.crt"),
                                              SecretProviders.of(Map.of(
                                                  "provider", "file",
                                                  "path", "/etc/tls/client.key",
                                                  "max-length", "4096")))) {
    dataSource.setClientIdentity(me);
}
```

The identity is built **once per configuration** and shared. A pool of fifty connections
loads one key, because loading it is what puts it in native memory, and there it stays until
the identity is closed.

**A rotated certificate is picked up without a restart.** The configured identity follows its
certificate file: when cert-manager renews it or a SPIFFE agent writes a new SVID, the next
handshake loads the new pair. A certificate that lands before its key is refused by the pair
check and the working identity carries on; the replaced key leaves native memory after a
short grace period.

**Or a key that never enters the process at all.** On Windows, `clientCertThumbprint=...`
names a certificate in the certificate store, and its key is used through CNG by handle (from a
URL only with `windows-store` in `-Dseclume.secret.providers`). With
a non-exportable key not even the owning account can read it out, and enrolled with the
Microsoft Platform Crypto Provider it lives in the TPM and never leaves it. On Linux,
`clientCertPkcs11=/usr/lib/softhsm/libsofthsm2.so` (with `clientCertPkcs11Token` and
`clientCertPkcs11Key`) uses a key in a PKCS#11 token - a smart card, an HSM, a TPM. The module
is native code that runs in this process, so a URL or Properties may name only one the JVM is
started to allow: `-Dseclume.pkcs11.modules=/usr/lib/softhsm/libsofthsm2.so` (several separated
by the path separator). Any other is refused before it is loaded. Built in code
(`new Pkcs11ClientIdentity(...)`), the module needs no such line.

**Or a certificate from Vault, for a key made in the process.** `clientCertVaultPki-` settings
replace the two files. The key is generated by OpenSSL or CNG, a certification request is
signed with it there, and Vault's `pki/sign/<role>` returns the certificate. The key has never
existed anywhere else, and Vault never has it:

```properties
jdbc:seclume:postgresql://db:5432/app?user=orders.svc&tls=verify-full&tlsStack=seclume&provider=none&clientCertVaultPki-address=https://vault:8200&clientCertVaultPki-pki-role=db-client&clientCertVaultPki-common-name=orders.svc&clientCertVaultPki-auth-method=kubernetes&clientCertVaultPki-auth-role=orders
```

The Vault login takes the same settings as `provider=vault` (`auth-method=kubernetes|jwt|
approle|aws|gcp|azure` or a `token-` provider). Optional settings are `pki-mount`, `ttl`,
`alt-names` and `renew-at` (0.67). Once two thirds of the certificate's lifetime have passed,
a new key gets a new certificate, and the next handshake presents it. A handshake already
under way keeps the old one, and the old key leaves native memory a minute later. A renewal
that fails is tried again while the certificate in hand still works.

Each issue and renewal is a `space.seclume.CertificateRenewal` event. CI logs into PostgreSQL
this way, by certificate alone, against real Vault and OpenBao PKI engines.

**Or the workload's SPIFFE identity.** `clientCertSpiffe=true` fetches the X.509-SVID from
the SPIFFE Workload API at `SPIFFE_ENDPOINT_SOCKET` - or name the socket,
`clientCertSpiffe=unix:///run/spire/agent.sock` - and presents it. In a URL it needs `spiffe-x509`
in `-Dseclume.secret.providers`. The answer is read into
native memory and parsed there; its PKCS#8 key goes from there into OpenSSL or CNG. SPIRE
rotates the SVID; past 55% of its lifetime seclume asks again, and a new one is presented from
the next handshake on, the old key freed a minute later, as with Vault:

```properties
jdbc:seclume:postgresql://db:5432/app?user=orders&tls=verify-full&tlsStack=seclume&provider=none&clientCertSpiffe=true
```

The database checks the certificate against the trust domain's CA. PostgreSQL's `cert` method
maps a client certificate by its common name, and an SVID's identity is its URI SAN - so
SPIRE has to give it a CN (a registration entry's `dns_names`), or `pg_ident.conf` maps it.
`clientCertSpiffe-timeout-millis` (10 s) bounds each call to the agent.

**Or a key that is not in the process at all - on Linux too.** `clientKey-kms=vault-transit`
in place of `clientKey-provider=` leaves the key in Vault's (or OpenBao's) transit engine. The
certificate stays a file; each handshake hashes its transcript here and has transit sign the
hash, so the key exists only in Vault, and a dump of the whole process holds nothing but a
token that expires:

```properties
jdbc:seclume:postgresql://db:5432/app?user=orders.svc&tls=verify-full&tlsStack=seclume&provider=none&clientCert=/etc/tls/client.crt&clientKey-kms=vault-transit&clientKey-address=https://vault:8200&clientKey-key-name=pg-client&clientKey-auth-method=kubernetes&clientKey-auth-role=orders
```

`key-name` names the key; `transit-mount` (`transit`) and `key-version` are optional - the
version is the latest when the connection is configured, and then that one, so that a key
rotated in Vault does not part from its certificate. The token comes as for `provider=vault`
and needs `read` on `transit/keys/<name>` and `update` on `transit/sign/<name>/*`. When the
key is opened, its public half is read, checked against the certificate, and one signature is
made and verified - a wrong name, version or policy fails there, not in a handshake. Each
signature is one round trip to Vault and a `space.seclume.RemoteSignature` event: cheap for
pooled connections, which shake hands once.

`clientKey-kms=aws-kms`, `gcp-kms` and `azure-key-vault` do the same with a key in AWS KMS,
Google Cloud KMS or Azure Key Vault, with that cloud's workload credentials - see
[FEATURES.md](FEATURES.md) for their settings.

The certificate for such a key comes from anywhere that signs a request:
`VaultPkiIssuer.certify(key)` has the PKI engine certify it, the request signed in transit.
CI logs into PostgreSQL that way against real Vault and OpenBao.

**And no password at all.** `provider=none` with a client certificate is a login by the
certificate alone: PostgreSQL's `cert` method, or a MySQL account with an empty password and
`REQUIRE SUBJECT`. The only credential left is the key, and it need not be in the process.

Two things are refused rather than worked around:

- **P-256 or P-384 only.** An RSA client certificate would mean the JCA, and the JCA means the
  key on the heap. P-521 is not offered: no database client certificate uses it.
- **`tlsStack=seclume` is required.** Presenting a certificate through the JDK's TLS needs a
  `KeyManager`, which hands out a `PrivateKey`. So that combination fails with a message
  saying so, instead of connecting quietly without the certificate the configuration asked
  for.

All four drivers can present a client certificate with the key off the heap - over TLS 1.3 and
over the TLS 1.2 profile alike. Oracle needs a TCPS listener for it, for the reasons above.
