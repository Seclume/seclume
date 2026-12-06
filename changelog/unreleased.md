# Unreleased

Everything merged since the last release, in full - each pull request adds its entry here. At a release this file becomes `<version>.md` and [CHANGELOG.md](../CHANGELOG.md) gets the summary.

## Upgrading: what changes behaviour

- **MySQL: no fast hash of the password to a server that has not proved who it is.** The first
  answer of every MySQL 8 login - `caching_sha2_password`'s fast path - is three SHA-256 over
  the password and a scramble the server chooses; MariaDB's `client_ed25519` is one SHA-512.
  A server in the middle of `tls=prefer`, `require` or `off` took the answer and guessed the
  password offline at billions of tries a second, as with `mysql_native_password`, which was
  refused there already. All three now go only to a server checked by `verify-full` (the
  default) or `tlsPin`; otherwise the login is refused with SQLSTATE 28000 before anything
  derived from the password is sent, and the message names the way out. To learn the
  account's plugin without such an answer, the first one is empty, under a plugin name no
  server has, and the server names the account's own - one round trip more, only over
  unchecked TLS. A URL that weakens TLS on purpose needs `allowLegacyHashOverUnverifiedTls=true`
  (or `-Dseclume.mysql.allowLegacyHashOverUnverifiedTls=true`). Not affected: `parsec`
  (salted PBKDF2, shown against MariaDB 11.8), `mysql_clear_password` for RDS IAM (it has its
  own rule), Kerberos, an empty password, and the Spring Boot
  connection details for MySQL/MariaDB containers, which set the opt-out already.
- **SQL Server: no SQL login under `trustServerCertificate=true` without a second yes.** LOGIN7
  carries the password scrambled, not hashed - a nibble swap and an XOR with 0xA5 - and that
  TLS ends at whoever answered: a server in the middle read the password itself. A SQL login
  under it is refused with SQLSTATE 28000 before a server is even dialled, unless
  `allowCleartextOverUnverifiedTls=true` says otherwise (URL, `TdsDataSource`, or
  `-Dseclume.sqlserver.allowCleartextOverUnverifiedTls=true`) or the server's key is pinned
  with `tlsPin` (`seclume-verify --print-pin`). Kerberos and Entra tokens are not affected;
  the Spring Boot connection details for SQL Server containers set the opt-out,
  and `seclume-verify migrate` says when a migrated URL needs it.
- **Oracle: at least 4096 PBKDF2 rounds for the 12c verifier.** A server - or one in the middle
  of a connection without TCPS - could name a single round and get an answer that is cheap to
  guess against. Fewer than Oracle's own lowest, 4096, are refused before the password is used;
  `-Dseclume.oracle.minVerifierRounds=<n>` lowers the floor (named as weakened).
- **R2DBC: the login opt-outs are options of their own.** `allowPublicKeyRetrieval`,
  `allowCleartextOverUnverifiedTls` and `allowLegacyHashOverUnverifiedTls` are passed on by
  name, like `tls`, and refused inside the raw `options` string, where an application might
  put tuning it takes from elsewhere: `?allowPublicKeyRetrieval=true` instead of
  `?options=allowPublicKeyRetrieval%3Dtrue`.
- **MongoDB: `srvMaxHosts` together with `replicaSet` or `loadBalanced=true` is refused**, as
  the seedlist specification says; a negative value too.

- **SQL Server: `TdsSession.detach()` and `snapshot()` take a session inside an explicit
  transaction.** They used to refuse it. The transaction's descriptor, which every request in it
  has to quote, is now part of `TdsSession.Detached` (`transactionDescriptor()`), and
  `TdsSession.resume(Detached)` continues the session in the same transaction. A resume that
  leaves the descriptor out is refused by the server (error 3989), so nothing runs outside the
  transaction by mistake. Still refused: a session enlisted in a distributed (XA) transaction,
  whose coordinator talks to the process that enlisted it.

## Security

- **A frozen TLS connection kept its traffic keys.** `freeze()` writes the connection's keys out
  for whoever carries it on, and the connection is spent - but its own cipher state, keys
  included, stayed in native memory, and in the count a checkpoint refuses on, until `close()`,
  which a caller handing the state on had no reason to call. A process handing sessions over all
  day kept every one of them: 20,000 after ten minutes under load, and the heap with them. The
  state now goes with the freeze, once no read or write is using it; the socket stays open.
- **SQL Server: a 2 GB allocation before the login.** A `FEATUREEXTACK` or `SESSIONSTATE` token
  in the login answer had its length trusted: a server - or anybody in front of an unchecked
  one - made the client allocate up to 2 GB before any authentication. Lengths are now checked
  against the answer, and a session state is at most 1 MiB.
- **MongoDB and Kafka: a member under a public suffix admitted its neighbours.** A seed such as
  `db.co.uk` or `mydb.duckdns.org` let every host under `co.uk` or `duckdns.org` - anybody can
  register one, with a valid certificate - join the cluster and receive the login. The rule
  that admits the seed's domain stops at public suffixes now, the private section of the list
  (dynamic DNS, hosting platforms) included; a suffix named in `allowedHosts` stays allowed.
- **TLS 1.3: a client certificate only in a scheme the server asked for.** The client signed its
  CertificateVerify with its key's scheme whether or not the CertificateRequest listed it; it is
  refused now with `handshake_failure`, before anything is signed.
- **Oracle Native Network Encryption: the server's choice is checked against the offer.** Under
  `nativeEncryption=required` a server that chose AES without a checksum was taken at its word -
  CBC without integrity, open to bit flips on the path. A choice that was not offered is refused.
- **MySQL `LOCAL INFILE`: one file per statement.** A server asking again and again (only with
  `loadDataLocal`) drove a recursion into a `StackOverflowError` with the session left open; the
  second request now closes the connection.

## Fixed

- **A slow password check no longer fails the login early.** Once the password had gone out, the wait
  for the server's verdict was bounded by `connectTimeout` like any silence, although the login as a whole
  may take three times that. A server that checks the password elsewhere - RDS IAM, LDAP, PAM - can take
  longer: the first IAM login to RDS after a quiet period failed with "no answer within the network
  timeout of 10000 ms" (PostgreSQL) or "the connection broke during authentication" (MySQL). The verdict
  now has the rest of the login's budget; every wait before it keeps the silence bound.
- **Oracle: a session whose connection broke during a send stayed "busy".** The message that
  could not be sent stayed in the send buffer, so the session counted as being in the middle of a
  call for as long as it lived: `detach()` and `snapshot()` refused it as busy (25000, try
  again) rather than closed. The buffer is now wiped and emptied when a send fails, and a closed
  session says so (08003).
- **TLS:** a HelloRetryRequest cookie larger than one record had the second ClientHello written
  as one record over 16 KiB, an `IllegalArgumentException`; handshake messages are fragmented
  now, and a cookie over 32 KiB is refused with `illegal_parameter`. A server Finished that does
  not verify is answered with `decrypt_error`, a non-application record after the handshake and
  application data inside a fragmented post-handshake message with `unexpected_message`, an
  overlong handshake message from the peer with a TLS alert instead of an internal error.
- **SQL Server:** a `MAX` value arriving in many packets was measured from its first chunk at
  every packet - quadratic: 80,000 chunks took 5.3 s, now 0.3 s.
- **OAuth (seclume-http):** a token answer that broke after `access_token` left the token in
  native memory, unreleased - it blocked a CRaC checkpoint and was fetched again in a loop.
- **MongoDB:** a `maxWriteBatchSize` of 0 (or a fraction, a negative number, NaN) in the hello
  had every write loop for ever; it is kept between 1 and 100,000. `srvMaxHosts` holds for the
  SRV rescans of a sharded cluster too, keeping the hosts in use. A cursor namespace without a
  dot is a driver error, not a `StringIndexOutOfBoundsException`; the members refused for being
  outside the seeds' domains are remembered up to 1,000, not without bound.
- **OpenSSH RSA keys:** a prime of 0 or 1 is refused; a key of large primes no longer writes past
  the buffer `maxDerLength` sized (now one and a half times the file plus 256).
- **SQL Server:** a login refused for its certificate (or any I/O failure during the login)
  said only "the login to <host> failed"; it now gives the reason, as the other drivers do.
- **A session handed over left its prepared statements on the server.** The taker of a
  detached or snapshotted session starts with an empty plan cache, and nobody closed the plans
  the giver held. MySQL: up to 64 statements per hand-over, and `max_prepared_stmt_count` is one
  limit for the whole server - found under load, where after a few minutes no client
  of that server could prepare anything. PostgreSQL: the connection's idle plans stayed on the
  backend for the life of the session. Now `MySession.Detached.plans()` and the `idlePlans`
  option of `ConnectionFacts` name them, and the taker closes them with its first command (no
  extra round trip). Oracle: `detach()` and `snapshot()` also refuse while cursors are only
  waiting to be given back - `releaseCursors()` sends them. SQL Server keeps no plans between
  statements and was not affected.
- **SQL Server: a server cursor was never given back.** A fetch size makes the server keep the
  rows behind a cursor; closing the result set, closing the statement or running it again did not
  send `sp_cursorclose`, so the server kept every such cursor, with its rows, until the session
  ended - on a pooled connection, until the pool closed it. Each is now closed when its rows are
  done with (one round trip, as for a prepared handle at statement close). The same session also
  counted a closed cursor as still open and could never be handed over again, and counted it off
  its prepared handles, which could let a session with one still prepared be put on a new
  connection by the automatic recovery.
- **AWS Secrets Manager:** a secret whose `SecretString` is a JSON object, read without
  `field=`, went to the database whole - username and password as one password. It is refused
  now, with a pointer to `field=` (usually `field=password`), naming nothing of the secret.

## Build

- **Releases are built on Linux from a fresh clone of the tag** (`release-in-linux.sh`), so
  that the jars on Maven Central are byte for byte what `reproducible.yml` rebuilds. Up to
  0.16.0 releases were built on Windows: their contents rebuild identically, but the files a
  jar takes straight from the source tree (license texts, `pom.xml`, the sources jars) carry
  the executable bit (0755) where a Linux build gives 0644, so their rebuild reports them as
  different. The rebuild's report now names a differing file mode.
