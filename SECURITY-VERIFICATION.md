# Security verification matrix

Every security property seclume claims, with:
- the attacker it is against ([THREAT-MODEL.md](THREAT-MODEL.md));
- the test that checks it, and how;
- the result, the platforms it holds for, and what the test cannot show.

A claim without a row here is not a claim.

**How the result column is kept honest.** The `Security gate` steps compare their jobs'
test reports with [`.github/security-gate.json`](.github/security-gate.json) and give every
listed test one status:

| Status | Meaning | Lets the build through |
|---|---|---|
| PASS | ran with no failures and only explicitly permitted skips, if any | yes |
| FAIL | a case failed, a method the manifest lists did not pass, or the test did not run at all | **no** |
| SKIPPED | every case was skipped | **no** |
| INCONCLUSIVE | some cases ran, some were skipped | **no** |
| NOT APPLICABLE | the test is not for this platform | yes, and says so |

Each entry lists the test methods that carry the claim (`methods`, written from the test sources
by [`gate_methods.py`](.github/scripts/gate_methods.py), which the `core` job also runs with
`--check`). Each listed method must pass unless the platform has a declared skip allowance. On a pull
request the gate runs with the manifest and the gate script of the base branch
([`trusted_gate.sh`](.github/scripts/trusted_gate.sh)), so a change that weakens a test cannot
relax the gate in the same commit. A test or a method leaves the gate by a change to the manifest
alone, merged before the change that deletes it. The workflow file is part of a pull request as
well; this holds where changes under `.github/` need a code owner's review.

A completely skipped class blocks the build. A declared skip allowance applies
to a whole class on the named platform. Check the skipped methods in the XML and the reason
in the job summary before claiming coverage for that platform. A method that
is absent from the report still fails the gate.

## Finding the evidence

The results below are historical observations, primarily on Linux x64. For a
specific revision, open its [CI run](https://github.com/Seclume/seclume/actions/workflows/ci.yml)
and match the commit, job, platform and database version. Record the job URL
and retain the corresponding reports for release review. A green workflow
alone cannot confirm that an optional case ran.

For each Java class in the Test column, look up its fully qualified name and
module in [the manifest](.github/security-gate.json). The group is the
[CI job](.github/workflows/ci.yml) on Linux x64. Its **Security gate** summary
reports the verdict. The underlying file is
`<module>/target/surefire-reports/TEST-<fully-qualified-class>.xml` on the
runner. Distinguish identically named driver tests by module. Live tests in the four driver
groups require their matching servers. The `core` group also runs in
`security-platforms` within the platform limits below.

**Logging.** On Linux x64, `core` checks `SecretMaskerTest`, `LogbackCoverageTest`
and `LogbackRedactionTest` in `seclume-logging`. The `postgresql` job checks
`LogRedactionTest` in `seclume-spring-boot-starter`. The manifest requires all
27 methods, including the text, JSON and stack trace checks on written output.
The [security regressions](.github/workflows/security.yml) job checks class
execution separately. The method checks run in the regular jobs.

### Evidence outside the method manifest

Use the same Surefire path for Java tests below. Check the individual case
and skip counts in the report or Maven log. Paths describe runner output,
which may no longer be available after the job ends.

| Test or check | Job and module on Linux x64 | Prerequisite or additional evidence |
|---|---|---|
| `NoCredentialOnTheHeapTest`, `NoKeyOnTheHeapTest` | `core`, respectively HTTP/mail/NATS and Elasticsearch/JWT | Heap dumps in the module test JVMs |
| `ProcessMemoryTest`, `LocalTlsTest` | `postgresql`, `seclume-postgresql` | First has a dedicated TLS server and requires Linux procfs. Check skips for the second when no TLS endpoint is configured |
| `MutualTlsTest`, `DigestTest`, `AesTest`, `GhashTest`, `Ed25519Test` | `core`, `seclume-core` | Module test reports |
| `HostnameMatchFuzzTest`, `ServerHelloFuzzTest`, `EncryptedValueFuzzTest`, decoder fuzz targets | `core` for the core samples and [fuzz](.github/workflows/fuzz.yml) for the extended runs | Match the target to the corpus or coverage-guided job log |
| `TlsInteropTest`, TLS-Anvil | [interop](.github/workflows/tls-interop.yml), `seclume-core`, and [client](.github/workflows/tls-anvil.yml), `seclume-tls-anvil` | External TLS stacks and the separate Anvil run |
| `ConstantTimeLeakageTest` | [corpus](.github/workflows/fuzz.yml), `seclume-core` | Constant time step with `seclume.constantTime=true` |
| `LocalVaultTransitFieldKeyTest` | `brokers`, `seclume-postgresql` | Check both Vault and OpenBao steps |
| `JpaFieldEncryptionCase` | Driver jobs, `seclume-spring-test` | Concrete reports for `JpaFieldEncryptionOnPostgresTest`, `JpaFieldEncryptionOnMySqlTest`, `JpaFieldEncryptionOnSqlServerTest` and `JpaFieldEncryptionOnOracleTest` |
| `BrokenDumpTest` | `core`, `seclume-heapdump` | Module test report |
| `validate-cbom.mjs` | `core`, CBOM validation step | Schema validator output for both generated samples and release fixtures |

## Secrets in memory

| Security property | Attacker | Test | Methodology | Result | Limitations | Platform |
|---|---|---|---|---|---|---|
| No credential in a heap dump after a login | A1 heap dump | `HeapDumpTest` (tck) with a negative control; `NoCredentialOnTheHeapTest`, `NoKeyOnTheHeapTest` (per module) | a random canary of 24+ bytes is the secret; the JVM dumps its own heap, which is searched in UTF-8, UTF-16 (both orders), Latin-1 and Base64, raw and per object. The control puts the canary on the heap and must be found | PASS (linux-x64) | one moment, one process: a secret the *application* copies to the heap is outside the library | linux-x64 (CI); linux-arm64, windows-x64 (security-platforms) |
| No credential anywhere in the process after a TLS login | A1, A5 | `ProcessMemoryTest` (postgresql job) | every readable mapping of `/proc/<pid>/mem` (~400 MB) searched for the canary, with a control | PASS | Linux only; memory the kernel holds (socket buffers) is not readable this way | linux-x64 |
| A secret scope is zero after close | A1, A5 | `SecretScopeTest`, `AsyncSecretScopeTest` | the arena belongs to the test, so the segment stays readable after `close()` and is read back byte by byte | PASS | shows the wipe of seclume's own memory; copies made by OpenSSL or CNG inside their calls are theirs (both wipe key material they free) | all three |
| Errors leave nothing open or unwiped | A1, A5 | `SecretLifecycleRegressionTest`, `WipeOnFailureTest`, `LoginFailureWipeTest` (MySQL, SQL Server, Oracle), `ConnectFailureWipeTest` (PostgreSQL) | providers that throw, stack overflows, failed logins and refused connections, with the buffers read back afterwards | PASS | a JVM killed with `SIGKILL` wipes nothing; locked pages then go back to the kernel, which zeroes them before reuse | linux-x64 (all); core tests also linux-arm64, windows-x64 |
| Received bytes are wiped once read | A5 | `ReceiveBufferWipeTest` (all four drivers) | a server answer holding a canary passes through the receive buffer, which is read back | PASS | the kernel's socket buffer is outside the process | linux-x64 |
| Secret pages are locked and kept out of core dumps | A5, crash dumps | `MemoryLockPagesTest`, `MemoryLockRegressionTest`, `DumpExclusionTest` | `/proc/self/smaps` flags (`lo`, `dd`) of the very pages, under limits and concurrency; on Windows the registration call's result | PASS | locking fails quietly under a tight `RLIMIT_MEMLOCK` unless `-Dseclume.mlock.required=true`; Windows' exclusion applies to WER reports, not to a debugger's full dump | linux-x64, linux-arm64; windows-x64 with the smaps cases declared |
| No production code puts a secret on the heap | A1 | `ForbiddenApiTest` | every `src/main/java` of every module scanned for `new String(`, `getBytes`, `char[]`, `BigInteger`, readers, JCA `byte[]` APIs; each exception carries a reason (`seclume-allow:`) | PASS | a static rule: it finds the constructs, not every path to the heap. The heap tests above are the dynamic side | all |

## Logs, exceptions, debugging

| Security property | Attacker | Test | Methodology | Result | Limitations | Platform |
|---|---|---|---|---|---|---|
| No exception message carries a secret | A2 logs | `ErrorMessageTest` | every thrown message in production code parsed; concatenations of secret-named variables refused | PASS | static; a message built elsewhere and passed in is not seen | all |
| A failed login's exception and log hold no secret | A2 | `LoginFailureWipeTest`, and the driver and provider tests that search a refused login's messages for the canary | the canary in a refused login; message, cause chain and captured log records searched | PASS | loggers the application adds are its own | linux-x64 |
| The application's secrets are masked in its log lines | A2 | `SecretMaskerTest`, `LogbackRedactionTest`, `LogbackCoverageTest`, `LogRedactionTest` | a real Logback configuration, every message and stack trace word and Spring Boot's patterns, `RedactingEncoder` around a pattern and a JSON encoder; the file written is searched; the masker's heap is dumped and searched for the secret | PASS | only output that goes through the converters; a secret split across log calls is not one match | linux-x64 gate |
| Debugging | A5 | - | **not tested.** A debugger attached to the JVM (JDWP) or the process (`ptrace`) can read native memory too | - | out of scope ([THREAT-MODEL.md](THREAT-MODEL.md#out-of-scope)) | - |

## TLS

| Security property | Attacker | Test | Methodology | Result | Limitations | Platform |
|---|---|---|---|---|---|---|
| An untrusted, expired, mismatched or wrongly used certificate is refused | A3 network | `CertificateTrustTest`, `Tls12RefusedCertificateTest`, `LocalTlsTest`, `MutualTlsTest` | certificates made for the test with each defect; the handshake must fail | PASS | validation is the JDK's PKIX; seclume's part is passing the right inputs and refusing on failure | all (core); linux-x64 (live) |
| Host names match as RFC 6125 says | A3 | `HostnameMatchTest`, `HostnameMatchFuzzTest` | wildcards, IDNs, public suffixes, IP addresses; fuzzed boundaries | PASS | - | all |
| No downgrade below the configured version | A3 | `TlsVersionRefusedTest`, the TLS 1.2 sentinel in `ClientHandshake` | servers offering only lower versions, and a TLS 1.2 ServerHello carrying the downgrade sentinel | PASS | TLS 1.2 is allowed where configured; its cipher suites are then the server's choice among those offered | all |
| No connection without an authenticated server | A3, A4 | `ServerHelloFuzzTest`, `EncryptedFlightSampleTest` | a server that holds the handshake key and seals fuzzed flights; none may end in a connection | PASS | coverage-guided search nightly and per PR; a finite search | all |
| The key schedule is the standard's | A3 | `Rfc8448VectorsTest`, `TlsInteropTest`, TLS-Anvil (weekly) | RFC 8448 vectors; handshakes against OpenSSL, GnuTLS, Go, rustls, JSSE; TLS-Anvil's test suite | PASS | interop proves agreement with five stacks, not correctness against an attacker - that is what the vectors and Anvil are for | linux-x64 |
| Primitives computed here are correct | A3 | `WycheproofTest`, `DigestTest`, `AesTest`, `GhashTest`, `Ed25519Test` | Wycheproof suites (AES-GCM, HMAC, HKDF, PBKDF2, ECDH), FIPS and RFC vectors | PASS | correctness, not timing | all |
| Comparisons and AES do not leak through timing | A3, A5 | `ConstantTimeLeakageTest` (nightly) | dudect's method (Welch's t over two input classes) with a negative control that must leak | PASS (nightly) | a measurement on one machine with one JIT, not a proof; C2 gives no constant-time guarantee | linux-x64 |

## Field encryption

| Security property | Attacker | Test | Methodology | Result | Limitations | Platform |
|---|---|---|---|---|---|---|
| The database holds only ciphertext | A8 database | `LocalEncryptedColumnTest` (all four drivers) | values written through `EncryptedColumn` are read back raw from the server and searched for the plaintext; their length is the plaintext's plus 34 | PASS | the length of each value, NULL-ness and, in deterministic columns, equality are visible by design ([ENCRYPTION.md](ENCRYPTION.md#what-it-does-not-hide-and-does-not-do)) | linux-x64 |
| Neither the value nor the key is in a heap dump after a read | A1 heap dump | `LocalEncryptedColumnTest#neitherTheValueNorTheKeyIsInAHeapDump` | a child JVM builds the ring from a key file, reads the value with `readInto`, dumps its heap; searched for the value and for the key in raw and Base64. The control reads it as a `String` and must be found | PASS | `setString`/`getString` are the heap path by name | linux-x64 |
| An altered, copied or foreign value does not decrypt | A8 | `FieldEncryptionTest`, `FieldEncryptionPropertyTest`, `EncryptedValueFuzzTest`, `LocalEncryptedColumnTest` | every flipped bit and cut of a value; values from another column, mode, row context or key; thousands of random cases and coverage-guided fuzzing; a value copied between rows in a real table | PASS | a value replaced by an older value of the *same* row and context decrypts - that needs a context that changes, such as a version column | all three |
| The format is the one documented | - | `FieldEncryptionTest#theFormatIsTheOneAnotherImplementationWrites` | vectors produced by a separate implementation (Python, `cryptography`) are written and read | PASS | - | all three |
| AES-GCM-SIV is RFC 8452 | A3, A8 | `WycheproofTest` (202 vectors), `AesGcmSivTest` | Wycheproof, RFC 8452's own vector; a repeated nonce shown to reveal equality only; every altered byte refused with the output wiped | PASS | built on seclume's AES and GHASH, whose timing `ConstantTimeLeakageTest` measures; the tag check is `ConstantTime.equals` | all three |
| A data key opened by Vault transit reaches native memory only | A1, A4 | `VaultTransitSecretProviderTest`, `LocalVaultTransitFieldKeyTest` (Vault and OpenBao) | a stand-in Vault answering every malformed shape; real Vault and OpenBao with a token that may open one key and no other | PASS | the token's own protection is the token provider's | linux-x64 (Vault); all three (stand-in) |
| A data key opened by a cloud KMS reaches native memory only | A1, A4 | `KmsDecryptSecretProviderTest` | stand-ins for AWS KMS, Cloud KMS and Key Vault: the request, the plaintext decoded off-heap (Base64 and Base64url), every refusal and malformed answer | PASS | no live cloud in CI | all three |
| A `Sealed` JPA attribute is never plaintext on the heap; a `String` one is kept from the database | A1, A8 | `JpaFieldEncryptionCase` (Hibernate, four databases), `ConvertersTest` | a child JVM loads the entity with Hibernate, opens the sealed token into native memory and dumps its heap: the token and the key are not found, the `String` attribute is (control); the server's bytes are searched for every plaintext | PASS | `String` and `byte[]` attributes are on the heap by design | linux-x64 |
| The Spring Boot ring is wiped when the context closes, and a bad configuration leaves nothing | A1 | `FieldEncryptionAutoConfigurationTest` | open `SecretScope`s counted before and after; six misconfigurations refused at start | PASS | - | linux-x64 |

## Inventory

| Security property | Attacker | Test | Methodology | Result | Limitations | Platform |
|---|---|---|---|---|---|---|
| The CBOM holds no secret | A2 | `CryptoInventoryTest`, `InventoryEndToEndTest`, `CbomEndpointTest` | secrets read through providers - a canary, a Vault token, a data key opened over TLS - and the inventory and the CBOM searched for each | PASS | a provider's own description is in it: providers describe locations, never values | all three (core); linux-x64 (endpoint) |
| The CBOM is valid CycloneDX 1.6 | - | `CycloneDxCbomTest`, `InventoryEndToEndTest`, `validate-cbom.mjs` | an asset of every kind and an application's real inventory, checked against the official JSON schema | PASS | - | linux-x64 |

## Hostile input

| Security property | Attacker | Test | Methodology | Result | Limitations | Platform |
|---|---|---|---|---|---|---|
| Every decoder of a server's bytes ends in a value or an `IOException` | A4 hostile server | the fuzz targets ([AUDIT.md](AUDIT.md#fuzzing)) | Jazzer, coverage-guided; a deterministic sample in every build, a minute per target per PR, the corpus nightly | PASS | finite search; a crash input becomes a regression test | linux-x64 |
| A broken heap dump or recording is an `IOException`, not an allocation | A6 hostile files | `BrokenDumpTest`, `RecordingRedactionTest` | seeded mutations of a dump through attribution, redaction and the scanner; a length claiming 2 GB | PASS | the JDK's own JFR parser reads recordings | all |

## Platforms

What the protection is on each platform. "Supported" means the gate runs there in CI.

| | Linux x86_64 | Linux ARM64 | Windows x64 | macOS ARM64 |
|---|---|---|---|---|
| Secrets off the heap (`SecretScope`) | yes | yes | yes | yes |
| Locked pages | `mlock` | `mlock` | `VirtualLock` | `mlock` |
| Excluded from crash dumps | `MADV_DONTDUMP` | `MADV_DONTDUMP` | `WerRegisterExcludedMemoryBlock` (WER reports) | **not done** |
| Private keys outside the JVM | OpenSSL | OpenSSL | CNG | OpenSSL when available |
| Gated in CI | `core` job and the database jobs | `security-platforms`; the PostgreSQL 18, MySQL 8.4 and Oracle jobs | `security-platforms`, `postgresql-platforms`, `mysql-platforms` | `security-platforms`, `postgresql-platforms`, `mysql-platforms` |

On macOS ARM64 the core gate runs with three class-level skip allowances.
`MemoryLockRegressionTest` cannot inspect Linux `/proc/self/smaps`.
`DumpExclusionTest` cannot assert per-page exclusion from a macOS core dump.
`HeapCheckTest` cannot use Linux `/proc/<pid>/root` for in-target access.
Page locking and wiping still apply. The private key backend depends on
[`PrivateSigningKey.available()`](seclume-core/src/main/java/space/seclume/crypto/PrivateSigningKey.java).
Check each platform job's summary for the cases that actually ran. Platform
jobs do not extend every Linux-only check to macOS.

## What no test here can show

seclume does not protect against:
- **Root, the kernel, a hypervisor.** They read any memory.
- **A compromised OpenSSL, CNG or JDK.** seclume trusts the platform's cryptography and its
  certificate validation.
- **Swap**, where locking failed under the limits and `seclume.mlock.required` was not set.
- **Hardware attacks:** cold boot, DMA, Rowhammer, and speculative execution beyond what the
  timing tests measure.
- **A debugger or Java agent attached to the process.**

Each of these is listed in [THREAT-MODEL.md](THREAT-MODEL.md#out-of-scope). None is a
property this matrix claims.

## What has been checked, and by whom

**There has been no external security audit.** Nobody independent has reviewed the TLS client
or the cryptography written here, and tests written by the same hands as the code can share its
mistakes. So this separates what others' work checks from what is this project's own:

| Checked against work by others | Checked by this project | Checked by nobody yet |
|---|---|---|
| [Project Wycheproof](https://github.com/C2SP/wycheproof)'s vectors, and the RFCs' own (RFC 8448, RFC 5903) - every build | Heap dumps and process memory searched for a random canary after real logins, each with a control that must be found | The TLS client and the primitives, by an independent reviewer |
| [TLS-Anvil](https://github.com/tls-attacker/TLS-Anvil), a TLS conformance suite - weekly, against recorded results; a result that gets worse fails | Mutation testing, coverage-guided fuzzing, OpenSSL under sanitizers | Constant time, as a proof: it is measured, and a JIT promises nothing |
| TLS servers by others: OpenSSL, GnuTLS, Go, rustls, the JDK - weekly | Internal reviews, done with an AI assistant; every finding with its test ([REVIEWS.md](REVIEWS.md)) | |
| The vendor drivers' results, value by value, and R2DBC's conformance suite | The security gate: a security test that is skipped fails the build ([SECURITY-VERIFICATION.md](SECURITY-VERIFICATION.md)) | |
| CodeQL, Semgrep, OpenSSF Scorecard | Figures linked to the CI run they came from ([SECURITY-QUALITY.md](SECURITY-QUALITY.md)) | |

Running somebody else's suite is not the same as that somebody reviewing the code. For whoever
does review it, [AUDIT.md](AUDIT.md) says where to start, and
[THREAT-MODEL.md](THREAT-MODEL.md) what is promised.
