# Guides

Four ways in, by where you start. Each is a list of steps; the why behind every step is in the
page it links to.

- [Which artifact](#which-artifact) - and what stable and preview mean.
- [Check an application you already run](#check-an-application-you-already-run) - nothing
  changes in it.
- [Move a Spring Boot application off HikariCP and the vendor driver](#move-a-spring-boot-application-off-hikaricp-and-the-vendor-driver)
- [Quarkus](#quarkus)
- [Kubernetes, with the password in Vault](#kubernetes-with-the-password-in-vault)

When something is refused on the way, [TROUBLESHOOTING.md](TROUBLESHOOTING.md) goes from the
message to the fix.

## Which artifact

All are `space.seclume:<artifact>`; `seclume-bom` keeps their versions in step.

| You want | Artifacts | Status |
|---|---|---|
| A JDBC driver | `seclume-postgresql`, `seclume-mysql`, `seclume-sqlserver`, `seclume-oracle` (each brings `seclume-core`) | stable |
| A pool | `seclume-pool` | stable |
| Spring Boot | `seclume-spring-boot-starter` + a driver | stable |
| Quarkus, Micronaut, Helidon | `seclume-quarkus`, `seclume-micronaut`, `seclume-helidon` + a driver | stable |
| To check a running JVM or a dump | `seclume-heapcheck` (a runnable jar); `seclume-heapdump` in tests | stable |
| To check a configuration | `seclume-verify` (a runnable jar, attached to each [GitHub release](https://github.com/Seclume/seclume/releases)) | stable |
| R2DBC | `seclume-r2dbc` + a driver | preview |
| MongoDB | `seclume-mongodb-driver` (its own driver, sync and reactive), or `seclume-mongodb` (the official driver on a seclume login) | preview |
| Brokers and stores | `seclume-messaging` (Kafka, RabbitMQ, NATS, Redis), `seclume-http` (Elasticsearch, OpenSearch) | preview |
| Other credentials | `seclume-http` (HTTPS, JWT, gRPC, JGit), `seclume-protocols` (SSH, mail, LDAP), `seclume-cloud` (AWS, Azure, Google Cloud), `seclume-keys`, `seclume-kubernetes` | preview |
| Field encryption with JPA, log masking, metrics | `seclume-jpa`, `seclume-logging`, `seclume-opentelemetry` | preview |
| Operations | `seclume-crac`, `seclume-admission` (the Kubernetes webhook) | preview |

**Stable** means: a change of behaviour comes with an entry under *Upgrading* in the
[CHANGELOG](CHANGELOG.md) and, where it can, a way back; public API is deprecated for a release
before it goes. **Preview** is tested as thoroughly - against real servers, with the same heap
checks - but its API may still change in a minor release. Before 1.0 both may change; the
difference is how much warning there is. `seclume-tck` is the shared test kit, not for
applications.

## Check an application you already run

Whatever driver it uses. You need a JDK on the machine and the password in a file only you can
read (it is read from the file, never from the command line, and never printed).

1. Download the tool:
   ```sh
   curl -LO https://repo1.maven.org/maven2/space/seclume/seclume-heapcheck/0.15.0/seclume-heapcheck-0.15.0.jar
   ```
2. Find the application's process id: `jcmd -l`. On Windows an application on seclume is
   closed to other processes by default and does not show up there; start it with
   `-Dseclume.dumpable=true` for the check, or check a dump it wrote itself
   (`/actuator/heapdump`) with `--dump`. On Linux the check works on a closed process as long as
   it runs in the same container or on the same host; across containers (`--in-target`) the
   kernel shows a closed process's files only to root - run the check as root there, or start
   the application with `-Dseclume.dumpable=true` for it.
3. Search its heap for the password - the tool takes a dump, searches it in every encoding, and
   deletes it again:
   ```sh
   java -jar seclume-heapcheck-0.15.0.jar --pid <pid> --secret-file /run/secrets/db-password
   ```
   It takes the dump with `jcmd`, so it needs a JDK, not a bare JRE; it never connects to an
   address the application names. Stopped with Ctrl-C or SIGTERM, it still deletes the dump; one
   killed with SIGKILL leaves it until the next check, which removes its own leftover dumps older
   than an hour.
4. And for credentials nobody named, by their shape (tokens, keys, passwords in URLs):
   ```sh
   java -jar seclume-heapcheck-0.15.0.jar --pid <pid> --discover
   ```

`FOUND` is what an `OutOfMemoryError` dump, `/actuator/heapdump` or a support ticket would hand
out. In Kubernetes: `kubectl seclume heapcheck <pod>`. In CI: `--report heapcheck.sarif`.
[DIAGNOSTICS.md](DIAGNOSTICS.md) has every option.

## Move a Spring Boot application off HikariCP and the vendor driver

Spring Boot 4.x, PostgreSQL, MySQL/MariaDB, SQL Server or Oracle.

1. Translate the configuration - it reads `spring.datasource.*` and HikariCP's settings and
   writes the seclume ones, without printing a password:
   ```sh
   java -jar seclume-verify.jar --migrate src/main/resources/application.properties
   ```
2. Replace the driver dependency with two (the database's and the starter; the starter brings
   the pool):
   ```xml
   <dependency>
     <groupId>space.seclume</groupId>
     <artifactId>seclume-spring-boot-starter</artifactId>
     <version>0.15.0</version>
   </dependency>
   <dependency>
     <groupId>space.seclume</groupId>
     <artifactId>seclume-postgresql</artifactId>   <!-- or -mysql, -sqlserver, -oracle -->
     <version>0.15.0</version>
   </dependency>
   ```
   Remove `com.zaxxer:HikariCP` and the vendor driver if nothing else uses them.
3. Move the password out of the configuration. `spring.datasource.password` is refused; name
   where the secret lives instead:
   ```properties
   seclume.datasources.main.url=jdbc:seclume:postgresql://db:5432/app
   seclume.datasources.main.username=app
   seclume.datasources.main.secret-uri=file:/run/secrets/db-password
   ```
4. Start the JVM with the provider allowed and native access on:
   ```sh
   java -Dseclume.secret.providers=file --enable-native-access=ALL-UNNAMED -jar app.jar
   ```
5. The server's certificate is checked by default (`tls=verify-full`). A private CA:
   `?tlsRootCert=/etc/ssl/db-ca.pem` on the URL; RDS: `?tlsRootCert=aws-rds`.
6. Check it: `GET /actuator/seclume` shows each data source's login method, TLS and
   certificate, and any weakened setting; the heap check above shows the password gone.

Where a result differs from the vendor driver's, and the option that changes it, is
[MIGRATING.md](MIGRATING.md). Spring Data, Hibernate, Flyway, Liquibase, jOOQ and MyBatis run
on the data source as on any other ([FRAMEWORKS.md](FRAMEWORKS.md)).

## Quarkus

Quarkus 3, with Agroal.

1. The extension and a driver:
   ```xml
   <dependency>
     <groupId>space.seclume</groupId>
     <artifactId>seclume-quarkus</artifactId>
     <version>0.15.0</version>
   </dependency>
   <dependency>
     <groupId>space.seclume</groupId>
     <artifactId>seclume-postgresql</artifactId>
     <version>0.15.0</version>
   </dependency>
   ```
2. The datasource, the secret named in the URL:
   ```properties
   quarkus.datasource.db-kind=seclume-postgresql
   quarkus.datasource.jdbc.url=jdbc:seclume:postgresql://db/app?user=app&provider=file&path=/run/secrets/db
   ```
3. Remove `quarkus.datasource.password` - it fails the build, and at start-up from the
   environment (`QUARKUS_DATASOURCE_PASSWORD`) too.
4. Start with `-Dseclume.secret.providers=file --enable-native-access=ALL-UNNAMED`.

Native images work the same way ([FEATURES.md](FEATURES.md#quarkus)).

## Kubernetes, with the password in Vault

The pod logs in to Vault with its service-account token; no Vault token is mounted, and
neither the token nor the password becomes a Java object.

1. In Vault: the Kubernetes auth method, and a role `app` bound to the pod's service account
   with a policy that may read the secret (or `database/creds/app` for a dynamic user).
2. The data source:
   ```properties
   seclume.datasources.main.url=jdbc:seclume:postgresql://db:5432/app?tlsRootCert=/etc/ssl/db-ca.pem
   seclume.datasources.main.username=app
   seclume.datasources.main.secret.provider=vault
   seclume.datasources.main.secret.address=https://vault.internal:8200
   seclume.datasources.main.secret.path=secret/data/app
   seclume.datasources.main.secret.auth-method=kubernetes
   seclume.datasources.main.secret.auth-role=app
   ```
   The service-account token is read from its usual path,
   `/var/run/secrets/kubernetes.io/serviceaccount/token`.
3. The JVM options in the container - the token is a file of this machine:
   ```yaml
   env:
     - name: JAVA_TOOL_OPTIONS
       value: "-Dseclume.secret.providers=file --enable-native-access=ALL-UNNAMED"
   ```
4. With `database/creds/app`, every login gets a user Vault made, renewed while the pool uses
   it and revoked when the pool closes ([PROVIDERS.md](PROVIDERS.md#vault)).
5. For dumps the pod writes itself, the admission webhook adds a redacting sidecar
   (`seclume.space/redact-dumps: "true"`, [DIAGNOSTICS.md](DIAGNOSTICS.md)).
