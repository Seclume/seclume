# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities privately through
[GitHub's Report a vulnerability form](https://github.com/Seclume/seclume/security/advisories/new).
Private vulnerability reporting is enabled for this repository.

Include the affected version or commit, relevant module, prerequisites,
expected and observed behavior, and a minimal reproduction using synthetic
credentials. Explain the potential security impact, including any effect on
credential handling or session isolation.

Do not include real credentials, TLS traffic secrets, heap dumps containing
secrets, or other sensitive application data.

Use a private report for security-sensitive details rather than a public issue
or pull request. Public issues remain suitable for ordinary bugs that do not
expose a vulnerability or sensitive data.

## Security advisories

Fixed weaknesses that touch credentials, encryption or the separation of sessions, newest first and all in
one form. None of them has a CVE, and no use of one is known to the project.
The ranges say "before" the fix: when a fault came in was not traced for each. The full list of fixes per
release is in the [changelog](CHANGELOG.md).

### SECLUME-2026-008: A server could ask for a Kerberos ticket that was not meant for it

| | |
|---|---|
| Affected versions | before 0.19.0 |
| Fixed version | 0.19.0 |
| Affected modules | `seclume-postgresql`, `seclume-mysql`, `seclume-oracle` |
| Impact | A PostgreSQL or MariaDB server could ask for Kerberos although a password was configured, and a process that held a Kerberos ticket logged in with it. MariaDB and Oracle servers name the service the ticket is for, and any name was accepted. A malicious server, or one in the middle under `tls=require` or `off`, could so be given a ticket for another service. Processes without a Kerberos ticket are not affected. |
| Remediation | Update. Kerberos needs `provider=none`, `-Dseclume.secret.providers=kerberos`, and a service on the host connected to ([PROVIDERS.md](PROVIDERS.md)). Until then, set `requireAuth` on PostgreSQL and `disabledAuthenticationPlugins=auth_gssapi_client` on MariaDB, and keep `tls=verify-full`. |
| Verification | `mvn dependency:tree -Dincludes=space.seclume` shows the version in use. |

### SECLUME-2026-007: SQL Server: data sent in the clear before TLS counted as the server's answer

| | |
|---|---|
| Affected versions | before 0.19.0 |
| Fixed version | 0.19.0 |
| Affected modules | `seclume-sqlserver` |
| Impact | Somebody on the network path could put an answer of their own in front of the encrypted login's, and with it send the client, and its password, to another server. |
| Remediation | Update. Until then, use `tds=8.0`, `tlsPin`, or `tlsRootCert` with a CA of your own; none of the three is affected. |
| Verification | 0.19.0 refuses anything that arrives between the greeting and TLS. `mvn dependency:tree -Dincludes=space.seclume` shows the version in use. |

### SECLUME-2026-006: A rejected session setting let dependent writes commit

| | |
|---|---|
| Affected versions | before 0.18.0 |
| Fixed version | 0.18.0 |
| Affected modules | `seclume-postgresql`, `seclume-mysql` |
| Impact | If the server refused a pending session setting, such as a tenant context, the statement after it could still run and commit. The unread answer could reach the next call or the next borrower of the connection. |
| Remediation | Update. |
| Verification | 0.18.0 waits for the server to confirm the setting before it sends dependent work. `mvn dependency:tree -Dincludes=space.seclume` shows the version in use. |

### SECLUME-2026-005: Windows: the AES-GCM key schedule of a live TLS connection was in ordinary memory

| | |
|---|---|
| Affected versions | before 0.18.0, on Windows |
| Fixed version | 0.18.0 |
| Affected modules | `seclume-core` |
| Impact | CNG kept the key object on its own heap: not locked against swap and not kept out of crash dumps. Reading it takes access to the process's memory, its page file or a crash dump. It was not on the Java heap. |
| Remediation | Update. Until then, treat native crash dumps as sensitive. |
| Verification | [TLS.md](TLS.md) lists where each key is. `mvn dependency:tree -Dincludes=space.seclume` shows the version in use. |

### SECLUME-2026-004: A cluster seed under a public suffix admitted its neighbours

| | |
|---|---|
| Affected versions | before 0.17.0 |
| Fixed version | 0.17.0 |
| Affected modules | `seclume-mongodb`, `seclume-kafka` |
| Impact | With a seed such as `db.co.uk` or `mydb.duckdns.org`, a server list naming any other host under that suffix was accepted, and the login was sent there. Anybody can register such a name and get a valid certificate for it. |
| Remediation | Update. If the login may have gone to a foreign host, rotate the credential. |
| Verification | 0.17.0 refuses such a member unless `allowedHosts` names it. `mvn dependency:tree -Dincludes=space.seclume` shows the version in use. |

### SECLUME-2026-003: SQL Server: up to 2 GB allocated before the login was authenticated

| | |
|---|---|
| Affected versions | before 0.17.0 |
| Fixed version | 0.17.0 |
| Affected modules | `seclume-sqlserver` |
| Impact | A server, or somebody in front of one whose certificate is not checked, could exhaust the client's memory with a length in the login answer. |
| Remediation | Update. Keep `tls=verify-full`, the default. |
| Verification | 0.17.0 checks the length against the answer and caps a session state at 1 MiB. `mvn dependency:tree -Dincludes=space.seclume` shows the version in use. |

### SECLUME-2026-002: Oracle Native Network Encryption accepted AES without a checksum

| | |
|---|---|
| Affected versions | before 0.17.0, with `nativeEncryption=required` |
| Fixed version | 0.17.0 |
| Affected modules | `seclume-oracle` |
| Impact | A server or somebody on the path could choose encryption without integrity. Bits could then be changed in transit unnoticed. |
| Remediation | Update, or use TCPS. |
| Verification | 0.17.0 refuses a choice that was not offered. `mvn dependency:tree -Dincludes=space.seclume` shows the version in use. |

### SECLUME-2026-001: An AES-GCM nonce could be used twice while a TLS connection was handed over

| | |
|---|---|
| Affected versions | before 0.16.0, only while a connection was frozen or copied |
| Fixed version | 0.16.0 |
| Affected modules | `seclume-core` |
| Impact | A `close` or a refusal on one thread, at the moment another thread froze or copied the connection, could send a record under a number already given away. Connections nobody hands over were not affected. |
| Remediation | Update. |
| Verification | 0.16.0 decides under the write lock whether a record may still be sent. `mvn dependency:tree -Dincludes=space.seclume` shows the version in use. |

## Verifying a release

From 0.11.0 on, every release tag and every published file (jar, sources,
javadoc, POM and SBOM) is signed with this OpenPGP key - on Maven Central
(from 0.13.1) and in GitHub Packages alike. From 0.19.0 the runnable jars of
`seclume-verify` and `seclume-admission` are only attached to the GitHub
release, each with its `.asc`, and the release has one SBOM, attached to
`seclume-parent`:

```
seclume <dev@seclume.space>
ed25519  F232 56B6 5A0A 24B7 082A  FEE6 5A49 F7C9 2B09 AFF5
```

The public key is on `keys.openpgp.org` and `keyserver.ubuntu.com`, and in
[`KEYS`](KEYS) in this repository. To check a downloaded file:

```
gpg --recv-keys F23256B65A0A24B7082AFEE65A49F7C92B09AFF5
gpg --verify seclume-core-0.11.0.jar.asc seclume-core-0.11.0.jar
git verify-tag v0.11.0
```

Compare the full fingerprint, not just the name or the short key id.

Next to each file and its signature, Central carries an MD5 and a SHA-1 checksum - what it
requires, and from 0.14.0 on no more: the checksums say a download is complete, the
signature says who made it. A signature file gets no checksum of its own.

## What is proven, and how

Claims about secrets in memory are easy to make. These are the ones the test suite proves,
each with a negative control that has to fail (see [TESTING.md](TESTING.md#proving-the-promises-not-only-the-paths)):

- **No password in a heap dump** (`HeapDumpTest`), and **none anywhere in the process**
  after a TLS login with SCRAM, with the connection closed or still open
  (`ProcessMemoryTest`, Linux: every readable region through `/proc/<pid>/mem`, about 400 MB).
  While a login runs, the password is in native memory for that moment; that moment is not
  what these tests cover.
- **No timing leak** in the comparisons of server proofs and TLS Finished, in the Java AES-GCM
  tag check, or in the Java AES (`ConstantTimeLeakageTest`, dudect's method).
- **No session state handed to the next borrower** (`SessionResetTest` on all four databases,
  and the pool as a state machine, single- and multi-threaded).
- **The own TLS agrees with OpenSSL, GnuTLS, Go, rustls and JSSE**, and refuses what it must
  (`TlsInteropTest`, and TLS-Anvil weekly).

What is not proven here is listed in the README under *What it protects, and what it does
not*.

Who is defended against, and who is not, attacker by attacker: [THREAT-MODEL.md](THREAT-MODEL.md).
seclume has had no external security review yet; [AUDIT.md](AUDIT.md) is the guide for one - the
cryptography implemented here rather than taken from a library, the decoders of hostile input
and their fuzz targets, and the open questions. The internal code reviews - what was read, what
was found and fixed where, what was found sound - are recorded in [REVIEWS.md](REVIEWS.md).

Every claim with its test, method, result, limits and platform:
[SECURITY-VERIFICATION.md](SECURITY-VERIFICATION.md). The tests that carry the claims are a
release gate: CI fails when one of them is missing, skipped or failed, on Linux x86_64 and ARM64
and on Windows. How the test strategy got here and what it still lacks:
[TEST-STRATEGY-REPORT.md](TEST-STRATEGY-REPORT.md).

## The JDK underneath

On unpatched JVMs with AVX-512 VBMI, CVE-2026-114938 makes `java.util.Base64`'s decoder - an
intrinsic - exploitable with crafted input. seclume decodes no Base64 with it any more: a JWT's
parts, signatures, keys and servers' answers go through its own decoder (`Base64Text`, or
`Base64Off` into native memory), and a source rule keeps it that way. The application around it
may still use the JDK's decoder, so run **Java 25.0.5.1 or later** (or your vendor's build with
the fix). Until the update is in, `-XX:-UseBASE64Intrinsics` turns the intrinsic off.
