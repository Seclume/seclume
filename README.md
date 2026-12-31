# seclume

**Java heap dumps without secrets.**

[![Maven Central](https://img.shields.io/maven-central/v/space.seclume/seclume-core)](https://central.sonatype.com/namespace/space.seclume)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15186/badge)](https://www.bestpractices.dev/en/projects/15186)
[![OpenSSF Scorecard](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fapi.scorecard.dev%2Fprojects%2Fgithub.com%2FSeclume%2Fseclume%3Fsource%3Dbadge&query=%24.score&label=openssf%20scorecard&color=green)](https://scorecard.dev/viewer/?uri=github.com/Seclume/seclume)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

Every heap dump of a Java application contains the credentials it logs in with: the database
password, the OAuth token, the API and signing keys. `jmap`, `-XX:+HeapDumpOnOutOfMemoryError`,
the Actuator's `/heapdump`, the file attached to a support ticket. It does not matter that the
password came from Vault: the moment a client library turns Vault's answer into a `String`, it
is on the heap, and the heap is what gets dumped.

seclume is a set of JDBC drivers and clients that log in from native memory instead, so the
credential never becomes a heap object - and a tool that shows you whether yours do.

## Is your password in your heap? A minute to find out

For any running JVM application, whatever driver it uses:

```sh
curl -LO https://repo1.maven.org/maven2/space/seclume/seclume-heapcheck/0.18.0/seclume-heapcheck-0.18.0.jar
java -jar seclume-heapcheck-0.18.0.jar --pid <pid> --secret-file /run/secrets/db-password
```

```
FOUND - the secret is in the heap of process 4711, 2 time(s):
  raw file: UTF-8 match of 31 bytes at 8175627
  byte[] 30308835136: UTF-8 match of 31 bytes at 132
```

It attaches to the JVM, takes a dump, searches it for the secret - as UTF-8, UTF-16 in both byte
orders, Base64 and, where it applies, Latin-1 - and deletes the dump again. Nothing found holds
for that dump and those encodings. The secret is read from a file, never from the command line,
and never printed. The same tool audits existing dumps, finds secrets nobody named by their
shape (`--discover`), writes a redacted copy of a dump that has to leave the house
(`--redact`), runs inside a Kubernetes pod (`kubectl seclume heapcheck <pod>`) and reports as
SARIF for CI - all in [DIAGNOSTICS.md](DIAGNOSTICS.md).

Try it on a dump you already have, in CI, or as a sample report: [seclume.space/heapcheck](https://seclume.space/heapcheck.html).

## Install

```xml
<dependency>
  <groupId>space.seclume</groupId>
  <artifactId>seclume-spring-boot-starter</artifactId>
  <version>0.18.0</version>
</dependency>
<dependency>
  <groupId>space.seclume</groupId>
  <artifactId>seclume-postgresql</artifactId>   <!-- or -mysql, -sqlserver, -oracle -->
  <version>0.18.0</version>
</dependency>
```

```properties
seclume.datasources.main.url=jdbc:seclume:postgresql://db:5432/app?tls=verify-full
seclume.datasources.main.username=app
seclume.datasources.main.secret-uri=file:/run/secrets/db-password
```

And two JVM options, because a secret that comes from a file of this machine is only read
where the JVM is started to allow it, and seclume reaches OpenSSL through the FFM API:

```sh
java -Dseclume.secret.providers=file --enable-native-access=ALL-UNNAMED -jar app.jar
```

That is the whole integration. Spring gets a pooled `DataSource`, and Spring Data, Hibernate
and Flyway work on it as they would on any other. Without the first option the start stops
with a message naming it ([PROVIDERS.md](PROVIDERS.md#providers-that-read-this-machine-named-at-start-up));
without the second the JVM prints a warning for every library that calls native code.

The groupId and package root of every module are `space.seclume`, and `seclume-bom` keeps their
versions in step. Take one driver: `seclume-postgresql`, `seclume-mysql` (MariaDB too),
`seclume-sqlserver` or `seclume-oracle`. Java 25; the server's certificate and name are checked by
default. Without Spring it is a JDBC URL:

```java
String url = "jdbc:seclume:postgresql://db:5432/app"
           + "?user=app&provider=file&path=/run/secrets/db-password";
try (Connection c = DriverManager.getConnection(url)) {
    // plain JDBC from here
}
```

A URL may name `provider=file` only if the JVM allows it: start it with `-Dseclume.secret.providers=file`.
Whoever writes the URL also picks the host the secret goes to.

- **Try it first:** [examples/getting-started](examples/getting-started) runs PostgreSQL and Vault in
  Docker and compares the heap dumps of the usual way and of seclume.
- **Secret from Vault, a cloud vault or a managed identity:** [PROVIDERS.md](PROVIDERS.md) has all 20
  providers. `password=` is refused.
- **Coming from HikariCP or a vendor driver:** `java -jar seclume-verify.jar --migrate
  application.properties` translates the configuration ([MIGRATING.md](MIGRATING.md)).
- **Quarkus, Micronaut, Helidon, Kubernetes, Kafka, Redis, MongoDB and more:** [GUIDES.md](GUIDES.md)
  for the steps, [FEATURES.md](FEATURES.md#at-a-glance) for what there is.

Releases are on [Maven Central](https://central.sonatype.com/namespace/space.seclume) from 0.13.1 on, signed with the key in
[SECURITY.md](SECURITY.md#verifying-a-release).

> **This page describes `main`.** Some modules have other names in release 0.18.0: `seclume-messaging`,
> `seclume-http`, `seclume-protocols` and `seclume-cloud` are still split there, as `seclume-kafka`, `seclume-redis`,
> `seclume-mail`, `seclume-aws` and others. The drivers, the pool and the starter are named the same.
> Documentation for the release: [seclume.space/docs](https://seclume.space/docs/) or the
> [v0.18.0 tag](https://github.com/Seclume/seclume/tree/v0.18.0).

## Limits

seclume keeps the credentials **it handles** out of the heap dump. It does not make a dump harmless, and
it does not protect a compromised host. The promise covers the built-in providers and seclume's own TLS;
[SECURITY-VERIFICATION.md](SECURITY-VERIFICATION.md) names the combinations tested, how, and what each test
cannot show. A provider you write answers for the secret until it has handed it over.

- **A dump still holds your data:** customer data, query results, bound parameters. It also holds tokens
  another library keeps, and passwords in configuration that seclume does not manage. Treat every
  dump as sensitive.
- **Native memory is protected as far as the platform allows.** Off the heap holds on Linux, Windows
  and macOS. Locking against swap depends on the memlock limit, and macOS cannot keep memory out of a
  core dump. By default seclume warns where a protection cannot be had.
- **In production, add `-Dseclume.strict=true`.** Then it refuses the secret instead of warning. On
  macOS that refuses every secret, and on Windows a strict process cannot start other processes
  ([CONFIGURATION.md](CONFIGURATION.md)).
- **The JDK's TLS weakens it.** seclume's own TLS is the default. `tlsStack=jsse` puts session keys, and for some
  logins briefly the password, on the heap.
- **Whoever can read the process's memory or the secret's source has the secret.** On Linux,
  `memfd_secret` narrows that, even for root through `ptrace`.
- **There has been no external security audit.** The TLS client and cryptography here are newer and have had less
  scrutiny than the JDK's.

`java -jar seclume-verify.jar --doctor "<jdbc url>"` checks these on your machine. After release 0.18.0,
`--profile production` also says whether they are enough for production.
In detail: [THREAT-MODEL.md](THREAT-MODEL.md#what-it-protects-and-what-it-does-not).

## Evidence

Don't take our word for it. [`demo/heap-dump`](demo/heap-dump) runs the same small application twice
against PostgreSQL and Vault, once with pgjdbc and once with seclume, and searches both heaps:

![The demo: pgjdbc's heap holds the password and the Vault token, seclume's holds neither](demo/heap-dump/heap-dump.gif)

| Question | Where |
|---|---|
| Which test proves which claim, on which platform? | [SECURITY-VERIFICATION.md](SECURITY-VERIFICATION.md) |
| Who checked what, and what has nobody checked? | [SECURITY-VERIFICATION.md](SECURITY-VERIFICATION.md#what-has-been-checked-and-by-whom) |
| Is it fast enough? | [BENCHMARKS.md](BENCHMARKS.md): every run with machine and JDK, the slower rows included; [as charts](https://seclume.space/benchmarks.html) |
| Which database versions work? | [SUPPORTED-VERSIONS.md](SUPPORTED-VERSIONS.md) |
| Where does the protocol knowledge come from? | [PROVENANCE.md](PROVENANCE.md): the four JDBC drivers contain, wrap and need no vendor driver |
| Which vulnerabilities were fixed? | [SECURITY.md](SECURITY.md#security-advisories) |

## Documentation

| You want to | Read |
|---|---|
| Follow steps: check an application, move Spring Boot, Quarkus or Kubernetes over | [GUIDES.md](GUIDES.md) |
| See everything it does | [FEATURES.md](FEATURES.md) |
| Set an option | [CONFIGURATION.md](CONFIGURATION.md), [TLS.md](TLS.md) |
| Fix a refusal | [TROUBLESHOOTING.md](TROUBLESHOOTING.md) |
| Diagnose, redact dumps, check in CI | [DIAGNOSTICS.md](DIAGNOSTICS.md) |
| Understand how it works | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Build, test, contribute | [CONTRIBUTING.md](CONTRIBUTING.md), [TESTING.md](TESTING.md) |
| Know what support to expect | [SUPPORT.md](SUPPORT.md): one maintainer, no company, no support contract |

**Moving live sessions between servers** is a separate, commercial product built on these drivers:
[seclume Mobility](https://seclume.space/mobility.html), in early access. What was measured, with raw
data and limits: [2,750 sessions, one crash each](https://seclume.space/failover-measured.html).

## Licence

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). seclume Mobility is not part of this
repository and is not covered by it.
