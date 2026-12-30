# Threat model

What seclume defends against, how, and where the proof of each defence is.
What it does not defend against is listed with the same care at the end: a
reader deciding whether to rely on it needs both. The audit guide
([AUDIT.md](AUDIT.md)) turns this into a scope for a review.

## What is protected

| Asset | Examples | Where it lives in seclume |
|---|---|---|
| **Credentials** | database passwords, API keys and tokens, Vault tokens, cloud keys, SASL secrets | locked native memory (`SecretScope`), read there by a secret provider; never a `String`, `char[]` or `byte[]` |
| **Private keys** | TLS client and server keys, SSH keys, JWT signing keys, SPIFFE SVID keys | OpenSSL 3 or Windows CNG, imported from native memory; a key in a KMS never leaves it |
| **Derived secrets** | SCRAM salted passwords, TLS traffic keys, session keys of Oracle's O5LOGON | native memory of the operation, zeroed when it ends |
| **Column values** | national IDs, tokens, notes an application chooses to encrypt | ciphertext in the database ([field encryption](ENCRYPTION.md)); plaintext in native memory when read with `readInto` |
| **Data in transit** | queries and results, secret manager answers | seclume's own TLS 1.3 (and 1.2 where a server needs it), or the platform's |

## Who attacks, and what seclume does about it

### A1 - Somebody with a heap dump

The commonest leak: `-XX:+HeapDumpOnOutOfMemoryError`, `/actuator/heapdump`, a dump
attached to a support ticket, a profiler snapshot.

- **Defence:** no secret seclume handles - a password, key or token it reads from a provider and
  sends - is ever on the Java heap, so no heap dump has one of them. The rule is enforced
  by `ForbiddenApiTest` over every module's production source. `new String(`, `getBytes`,
  `char[]`, `BigInteger`, readers and JCA `byte[]` APIs need a marked reason.
- **Proof:** `HeapDumpTest` and `NoCredentialOnTheHeapTest` dump the heap after real logins and
  search it as UTF-8, as UTF-16 in both byte orders, as Base64 and, where it applies, as
  Latin-1 - binary secrets as they are and as Base64 - each with a negative control that must
  find the secret. A search that finds nothing holds for that dump and those encodings; what
  else a dump carries - the application's data, its own secrets - is the residual below.
  `ProcessMemoryTest` searches all of the process's readable memory on Linux.
- **For other people's code:** `seclume-heapcheck` proves the same for any JVM. `--redact`,
  `--watch`, the starter's folder watch and the admission webhook overwrite what a dump or a
  Flight Recorder recording holds before it leaves.
- **Residual:** secrets the *application* puts on the heap (a password it builds into a URL, a
  token in a log line) are outside the library. heapcheck finds them, the redaction removes
  what it knows, and `seclume-logging` masks log lines. `NoSecretInHeap` catches them in the
  application's own tests, before release: every secret of a mounted directory, credentials of
  known shapes nobody named, and - with seclume-heapdump on the test classpath - the class and
  field that hold each one.

### A2 - Somebody who reads logs, metrics or traces

- **Defence:**
  - Error messages never carry a secret. `ErrorMessageTest` checks that no message concatenates
    a secret-named variable.
  - JFR events and metrics name things, never values.
  - `seclume-logging` masks the application's own secrets in Logback output. The masker holds
    keyed fingerprints and HMAC tags, never the secret.
- **Residual:** a logger that formats a secret before seclume sees it, or one that is not wired
  to the masker.

### A3 - A network attacker

The attacker sits between the application and its database, secret manager, KMS or broker.

- **Defence:**
  - seclume's TLS 1.3 client validates the certificate chain with the JDK's `X509TrustManager`
    (PKIX) or a pinned key (`tlsPin`), and matches host names itself (`HostnameMatch`, public suffix aware).
  - Extensions are checked strictly (`StrictExtensions`).
  - A downgrade to TLS 1.2 happens only where configured, with the RFC 8446 downgrade sentinel
    checked.
  - SCRAM uses channel binding (`tls-server-end-point`) where the server offers it, so a proxy
    that terminates TLS cannot relay the login.
  - X25519MLKEM768 is offered where the platform has ML-KEM.
- **Proof:**
  - RFC 8448 vectors.
  - Interop against OpenSSL, GnuTLS, Go, rustls and JSSE (`TlsInteropTest`).
  - TLS-Anvil weekly.
  - `ServerHelloFuzzTest`, plus `EncryptedFlight`: no fuzzed flight may produce a connection to a
    server nobody authenticated.
- **Residual:** a CA the deployment trusts that issues a certificate for the server's name, and
  opt-outs a deployment chooses (`trustServerCertificate=true`, `sslmode=require`) - which some
  integrations refuse unless a `tlsPin` names the key.

### A4 - A hostile or compromised server

The attacker controls a database, a secret manager, a KMS, a SPIFFE agent or a broker that
answers seclume.

- **Defence:**
  - Every decoder of an answer treats it as hostile: lengths are bounded by what has arrived, and
    nothing is allocated off a length taken from the wire.
  - A broken answer ends in an `IOException`.
  - A KMS's public key is checked with a signature before the key is used.
  - A SPIFFE SVID's key must match its certificate.
  - A secret manager's answer is read in place (`SecretFetch`, `JsonOff`) and only the requested
    value is copied, into native memory.
- **Proof:** a fuzz target for every decoder ([AUDIT.md](AUDIT.md#fuzzing)). The ordinary build
  replays a deterministic sample, the nightly job runs the corpus in full, and CI runs short
  coverage-guided searches.
- **Residual:** a server that is entitled to the secret receives it. seclume cannot stop the real
  database from misusing the password it was sent.

### A5 - Another unprivileged process on the same host

- **Defence:**
  - On Linux with `memfd_secret` (5.14 on, by default from 6.5), secrets live in secret pages:
    removed from the kernel's direct map, they are locked, in no core dump, and not readable
    through `ptrace`, `/proc/<pid>/mem` or `process_vm_readv` - by another process of the same
    user, and by root without a kernel exploit. `seclume.secretmem` is `true` by default;
    `required` refuses a secret it cannot put there, `false` is named among the weakened
    settings. Where the kernel has none, that is said once, and the next two points apply.
    A secret file on a file system that cannot read into such pages (9p as in Docker Desktop's
    bind mounts, FUSE, NFS with direct I/O) passes through a page of ordinary memory, wiped
    after the copy; anywhere else it does not. What a login works in is there as well: the
    blocks of a hash, the pads of an HMAC key, the packet with the password and the TLS record
    before its encryption. The crash job reads the process forty times during logins and looks
    for the password: as it is, as SQL Server is sent it, and in an HMAC's pads.
  - Otherwise secret pages are locked (`mlock`/`VirtualLock`) so they do not go to swap, and
    marked `MADV_DONTDUMP` so they stay out of core dumps.
  - By default, before its first secret, the process is closed to other processes of the same
    user. Linux: not dumpable - `ptrace`, `/proc/<pid>/mem`, `/proc/<pid>/maps` and core dumps
    are refused; the JVM's attach mechanism is a socket and still answers, so `jcmd` and
    `seclume-heapcheck --pid` keep working (measured on JDK 25). Windows: a process DACL leaves the
    user only ending and querying the process - no `ReadProcessMemory`, no injected thread, and so
    no `jcmd` or `heapcheck --pid` either - and its threads get the same DACL: the ones there, and
    through the token's default DACL every later one and every process started from it. No thread
    is suspended, its registers neither read nor set (with that right another process of the user
    steers a thread to read the memory the process DACL closes). The price: a closed process cannot
    start processes - the pipe the JVM makes for a child is closed to the JVM too, and a console
    program without pipes ends at once - and JFR's execution sampler, which suspends a thread to
    read its stack, is refused the same right another process would need: a closed process has
    no `jdk.ExecutionSample` events (measured 12.12.2026: 0 against 281 in 3 s; allocation and
    other events are unaffected). `-Dseclume.startsProcesses=true` leaves the token's default
    alone: processes start, threads made later are sampled again, and they and the processes
    started are open (the process and the threads it had stay closed, and unsampled). macOS: `PT_DENY_ATTACH`. Where it cannot be done that
    is said once; `-Dseclume.dumpable=false` refuses the first secret instead, `=true` leaves the
    process open and is named among the weakened settings (`ProcessHardeningTest` reads a child's
    memory both ways).
  - Secrets are zeroed when their scope closes.
  - heapcheck never takes a secret on its command line, where every process could read it.
- **Residual:** opened up with `seclume.dumpable=true`, or where the process could not be
  closed, same-user processes with `ptrace` or `/proc/<pid>/mem` access read native memory as
  well as the heap. On Linux and macOS the JVM's attach mechanism stays open to them either way:
  it dumps the heap - where seclume puts no secret - and, unless the JVM is started with
  `-XX:-EnableDynamicAgentLoading`, loads an agent that runs code in the process.
  `-XX:+DisableAttachMechanism` closes it (`ProcessExposure` names both).
- **Residual - keys in the crypto library's memory:** secret pages protect what seclume
  allocates. Three kinds of key live in memory the operating system's crypto library allocates
  instead ([TLS.md](TLS.md) lists them): the AES-GCM key schedule of a live TLS connection on
  Linux and macOS, where OpenSSL keeps it in its own `EVP_CIPHER_CTX`; the ephemeral key
  exchange keys, for the milliseconds of a handshake; and a client key loaded from a file or
  secret provider, for as long as its identity is open. That memory is wiped when freed but not
  locked, not kept out of core dumps and not in secret pages. Closing the process keeps other
  processes of the user from it; root, an administrator, swap or a core file taken anyway can
  still find these keys even where secret pages are in use. On Windows the AES-GCM key schedule
  is not among them: CNG's key object is put in a `SecretScope`.

### A6 - Hostile files handed to the tools

Heap dumps from a support case, Flight Recorder recordings, key files, configuration.

- **Defence:** the HPROF readers (attribution, redaction, heapcheck's scanner), the key file
  readers and the recording reader end a broken file in an `IOException`. A redacted copy is
  checked again and read back before it gets its name. A copy that is not clean is deleted, and
  an existing file is never overwritten.
- **Proof:** `BrokenDumpTest`, `KeyFilesFuzzTest`, `RecordingRedactionTest`.

### A7 - The supply chain

- **Defence:**
  - The runtime dependency is the JDK alone. Integrations bring their client library as
    `provided`.
  - Releases and tags are signed (SECURITY.md) and carry a CycloneDX SBOM per module.
  - CI runs CodeQL, Semgrep, Trivy and OpenSSF Scorecard.
  - Actions and the webhook's base image are pinned by digest.

### A8 - Somebody with the database, not the application

A database administrator, a stolen backup, a replica handed to analytics, a log of statements,
an SQL injection in another application on the same database that can read but not run code
here.

- **Defence:** columns the application encrypts with [field encryption](ENCRYPTION.md) are
  AES-256-GCM-SIV ciphertext on the server. The keys are in the application's locked native
  memory, best opened by Vault transit at start-up. Each column has its own derived key, and a
  context can bind a value to its row, so a value moved between columns or rows does not
  decrypt.
- **Proof:** `LocalEncryptedColumnTest` on all four databases reads the stored bytes back and
  finds no plaintext, and dumps the heap after a read. `FieldEncryptionPropertyTest` and
  `EncryptedValueFuzzTest` cover altered and foreign values.
- **Residual:** lengths, NULLs, and equality in deterministic columns are visible, and with few
  distinct values equality is the values. An older value of the same row and context can be
  put back (a replay). Columns the application does not encrypt are plaintext as before.

## Out of scope

- **The kernel, the hypervisor, physical access, and root with a kernel exploit or a debugger
  the process lets in.** Secret pages keep a secret from root's ordinary ways of reading another
  process (`/proc/<pid>/mem`, `ptrace`); they do not keep it from the kernel itself. Short-lived
  credentials (Vault, IAM, SPIFFE) and keys that never leave a KMS limit what such an attacker
  takes, and for how long.
- **Code running inside the JVM:** a Java agent, a deserialization gadget, a malicious
  dependency. It can call into native memory as seclume does. seclume narrows what such code
  finds lying around, but it is not a sandbox.
- **Micro-architectural side channels beyond what is measured.** Comparisons, AES and the GCM tag
  check are measured with dudect's method (`ConstantTimeLeakageTest`). The JIT is not a
  constant-time compiler, so these are measurements, not proofs.
- **The JDK and the platform libraries themselves:** PKIX validation, OpenSSL, CNG.
- **What the application does with a secret** after it asks seclume for it on purpose (an
  `ExpiringCredentials` value it copies, a token it logs).

## What it protects, and what it does not

seclume makes one artefact safe: **the heap dump**. Heap dumps are taken routinely, by
`-XX:+HeapDumpOnOutOfMemoryError`, by an Actuator endpoint left open, by a support engineer.
They are copied to buckets, tickets and laptops. Today they carry the database password
wherever they go. With seclume they do not carry the password, and they do not carry a
token, a Vault token read by a seclume provider, or a client certificate's private key either.

It does **not** make the process a vault:

- **Your data is still on the heap.** Rows you read and parameters you bind are Java objects,
  as with any driver. Columns that hold secrets can be read and bound off the heap
  (`Sensitive`, `SensitiveParameters`), but that is opt-in, per column.
- **Every server gets seclume's own TLS, never the JDK's by surprise.** TLS 1.3 where the
  server has it, and a small TLS 1.2 profile (ECDHE, AES-GCM, the extended master secret where
  the server offers it) where it
  does not - SQL Server's TDS 7.4, PostgreSQL 9.6 to 11 on an older OpenSSL, any server held
  to TLS 1.2. A server that speaks neither is
  refused; `tlsStack=jsse` reaches it, and then the session keys are on the heap, and so,
  briefly, is what JSSE decrypts: the JDK's AES-GCM passes direct buffers through short-lived
  heap arrays, which matters for a login that goes in clear text inside TLS (PostgreSQL
  `password`, MySQL's full `caching_sha2_password`, SQL Server's Login7). The own stack is
  newer and has had less scrutiny than JSSE. See
  [TLS.md](TLS.md#which-tls-carries-it-a-separate-question).
- **Other secrets in your application are yours.** An API key in `application.yml` is on the
  heap whatever driver you use. The starter warns about plaintext passwords it can see, and
  `seclume-heapcheck` finds any secret you name in a running process.
- **Someone who can read the process's memory, or the secret's source, has the secret.**
  On Linux with `memfd_secret` (by default from 6.5), seclume keeps secrets in secret pages
  that neither another process nor root reads through `ptrace` or `/proc/<pid>/mem`. And by
  default, before its first secret, the process is closed to other processes of its user: on
  Linux it is not dumpable, on Windows the DACL of the process and its threads refuses memory
  reads and access to thread registers, on macOS debuggers are
  denied (`-Dseclume.dumpable=true` opens it; on Windows a closed process cannot start processes,
  `-Dseclume.startsProcesses=true` lets it and leaves the threads made later open). Root, and an administrator on Windows, still read
  native memory, and the kernel always can. What seclume does narrow
  is *when*: once a login is done, the password is nowhere in the process - not in the heap
  and not in native memory, which `ProcessMemoryTest` checks by reading all of it. During a
  login it is. Someone who can read
  `/run/secrets/db` or the Vault token does not need a dump. seclume closes the leak through
  the dump, not a compromised host.

Where you can, log in **without a secret at all**: Kerberos (PostgreSQL, MariaDB, SQL Server, Oracle),
Oracle's Windows-native login (NTS), short-lived
IAM or Entra tokens, or PostgreSQL 18 OAuth. seclume supports those too. And lock down the
heap-dump endpoints anyway.
