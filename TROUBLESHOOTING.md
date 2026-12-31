# Troubleshooting

seclume refuses rather than guesses: a connection that would send a password to a server it
could not check, or read a secret from where it was not told to, stops with a message that
names the setting and the way out. This page goes from that message to the fix. Search it for
a few words of the message you see.

Every way out that weakens a default is a choice written into the URL or the JVM's options,
and it is named among the weakened settings - in the start-up log and in
`/actuator/seclume` ([OBSERVABILITY.md](OBSERVABILITY.md)).

`java -jar seclume-verify.jar --doctor '<your JDBC URL>'` connects once and says what it
found: TLS, the certificate, the login method, the server's limits
([DIAGNOSTICS.md](DIAGNOSTICS.md)). Start there when the message below is not enough.

## The server's certificate

**`the certificate is valid, but not for "<host>"`**, or the TLS handshake ends with
`certificate_unknown` / `unknown_ca`.
Since 0.15 the default is `tls=verify-full` on all four databases: the server's certificate
has to chain to a trusted CA **and** name the host in the URL.
- A private CA: `tlsRootCert=/etc/ssl/db-ca.pem` (a file of PEM certificates).
- AWS RDS: `tlsRootCert=aws-rds` - the RDS bundle ships with the driver.
- The message names the *secret manager*: `tlsRootCert` holds for it as well. If its certificate comes from
  another CA, name that with `secret-tlsRootCert=/path/ca.pem`, or `secret-tlsRootCert=jvm` for a public one.
- A self-signed server certificate: pin its key. `java -jar seclume-verify.jar --print-pin
  '<URL>'` prints it; then `tlsPin=sha256/...`.
- The URL names an address the certificate does not: use the name the certificate has.
- To accept an unchecked server on purpose: `tls=require` - a weakened setting
  ([TLS.md](TLS.md)).

**`the server's key is not the pinned one - tlsPin is ...`**
The server presents another key than the pin. Certificates are often renewed with a new
key: print the pin again with `--print-pin` and compare. A pin and `trustServerCertificate`
together still check the pin.

**Oracle: the connection is refused before TLS starts, or "TLS to ... failed".**
`verify-full` needs a TCPS listener (port 2484 by convention). An Oracle server without TCPS
needs `tls=off` - a weakened setting.

## The login

**`... (allowLegacyHashOverUnverifiedTls=true allows it anyway)`** - PostgreSQL `md5` or MySQL
`mysql_native_password` over a connection whose server was not checked.
These hashes can be replayed by whoever sits in between. Check the server (above) and the
login goes through. Better still, move the account to `scram-sha-256` (PostgreSQL) or
`caching_sha2_password` (MySQL).

**`caching_sha2_password full authentication` ... `tls=prefer`** - MySQL 8 after a server
restart.
MySQL's fast path sends a hash; after a restart its cache is empty and it asks for the
password itself. seclume sends it only to a server whose certificate was checked: use
`tls=verify-full` (with `tlsRootCert` or `tlsPin`). `allowCleartextOverUnverifiedTls=true` is
the opt-out.

**A SCRAM login refused for its iteration count (RFC 7677's 4096).**
The server's account was made with a weak SCRAM setting. Recreate the password with the
default iterations; `-Dseclume.scram.minIterations` lowers the floor (a weakened setting).

**`... ms (seclume.loginBudgetFactor x the network timeout) - the server ...`**
A login took longer than three times the connect timeout. Usually a server under load or a
network path that drops packets. Raise `connectTimeout`, or `-Dseclume.loginBudgetFactor`.

## Where the secret comes from

**`... is chosen from a URL or Properties only where the JVM is started to allow it: start it
with -Dseclume.secret.providers=...`**
Providers that read this machine - `file`, `env-file`, `unix-socket`, `process`, `dpapi`,
`credential-manager`, `libsecret`, `keychain`, `shamir`, `spiffe-jwt` - are allowed only by
the JVM's start-up options, because whoever writes a URL also picks the host the secret goes
to. Add the provider the message names: `-Dseclume.secret.providers=file`
([PROVIDERS.md](PROVIDERS.md#providers-that-read-this-machine-named-at-start-up)). A provider
built in code is not affected.

The same message names `kerberos`, `nts`, `spiffe-x509` or `windows-store` where the URL logs in with
the process's own identity instead of a secret. Add that word to the list.

**`the server names the Kerberos service ..., which is not one of the host this connection was
made to`**
The host in the URL and the one in the server's principal differ: an alias, an address, or a
cluster's common name. Connect by the name in the principal, or list the service at start-up:
`-Dseclume.kerberos.services=mariadb/db1.example.com`.

**`password=` (or `secret=`, `value=`) is refused.**
A secret is never a setting: it would be a `String` on the heap for the life of the
application. Name where it lives instead - `secret-uri=file:/run/secrets/db` with the Spring
Boot starter, `provider=file&path=...` in a URL ([PROVIDERS.md](PROVIDERS.md)).
`java -jar seclume-verify.jar --migrate application.properties` rewrites an existing
configuration ([MIGRATING.md](MIGRATING.md)).

**Quarkus stops at start-up: a datasource password is refused.**
The same rule, including `QUARKUS_DATASOURCE_PASSWORD` and mounted configuration. Use a
provider in the URL.

## The host

**`"..." is not a host name or an address - character N`**
Spaces, `@`, `/`, `?` and control characters are refused in every host - the first one, a
failover one, or one a topology announces. An international host name goes in its `xn--` form.

## Native code

**`there is no native AES-GCM here: ...`** (0.16)
seclume's own TLS encrypts records with OpenSSL 3 (Linux, macOS) or CNG (Windows). Install
OpenSSL 3 - on Alpine `apk add libcrypto3`, on macOS `brew install openssl@3` - or name its
library with `-Dseclume.crypto.libcrypto=/path/to/libcrypto.so.3`. Without a
library there is no key exchange either, so `-Dseclume.crypto.aesGcm=auto` (the Java AES, a
weakened setting) helps only where the library is there and its AES-GCM is refused.

**`WARNING: A restricted method in java.lang.foreign.Linker has been called`**
Start the JVM with `--enable-native-access=ALL-UNNAMED`, or in a module setup with the
seclume modules' names.

## The pool

**Borrows wait, `active` equals the pool size, and the log says a connection was forgotten.**
A connection borrowed and never closed. The pool names the stack that borrowed it after
`leakDetectionThreshold` (off by default - set it, a few seconds longer than the longest
transaction); close the connection in a `try`-with-resources.

**Oracle: borrows are slow under steady load.**
Every used Oracle session is reset by logging off and on again - the only complete reset Oracle
has - and the login is milliseconds of PBKDF2 on the server. The pool does it in the
background and lends sessions whose reset is done; under a load that never pauses, keep a few
more connections than are busy (`minimumIdle`), so a reset session is always ready
([BENCHMARKS.md](BENCHMARKS.md)).

## Still stuck

Open an issue at <https://github.com/Seclume/seclume> with the message, the
seclume version and the database version - never the password, and not the URL if it names
one. Security problems go the private way in [SECURITY.md](SECURITY.md).
