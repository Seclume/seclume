# Diagnose an installation

```sh
java --enable-native-access=ALL-UNNAMED -Dseclume.secret.providers=file -jar seclume-verify.jar \
  --doctor --pool-size 20 \
  'jdbc:seclume:postgresql://db:5432/app?user=app&provider=file&path=/run/secrets/db&tls=verify-full'
```

Use the network JDBC URL and JVM options used by the application. The doctor opens
one connection, authenticates through its provider and checks the negotiated TLS
stack, configured certificate verification, certificate validity when exposed,
and database connection headroom. It also allocates a temporary native page to
test memory locking and crash-dump exclusion in **the doctor's own process**.
It does not read application.properties, expand Spring placeholders, inspect an
existing application's pool, or prove that every credential stays off its heap.
Oracle TNS aliases should first be resolved to a network JDBC URL.

`--pool-size` is the application's configured maximum, supplied explicitly. It is
compared with the currently free database connections; the doctor's connection is
included in the server's in-use count. This is a conservative snapshot, not a
reservation. Allow headroom for all replicas. Without the option the pool check
says `NOT CHECKED`; without access to server capacity it says `UNKNOWN`.

The report never prints the JDBC URL, provider values, certificate subject, user,
or underlying exception text. Inline `password`/`pwd` settings are rejected.
It gives corrective settings without changing them or weakening TLS verification.
A JSSE connection is reported as lacking the native-memory TLS guarantee, even
when it successfully negotiated TLS 1.3. A pin is a separately verified public
key, not a substitute for checking who supplied it.

## Protection profiles: `--profile`

In the releases after 0.18.0; 0.18.0 has `--doctor` without it.

```sh
java --enable-native-access=ALL-UNNAMED -Dseclume.strict=true \
  -Dseclume.secret.providers=file -jar seclume-verify.jar \
  --doctor --profile production '<jdbc url>'
```

A profile is a fixed list of conditions, and the report ends with a summary of them. Each profile
asks for everything the one above it does. With `--profile` the exit code says only whether the
profile is met: 0 if it is, 1 if not. A condition that could not be checked is not met.

| Profile | Adds these conditions | What makes the application refuse without them |
|---|---|---|
| `development` | the login works through a secret provider; seclume's own TLS was negotiated, so no session key or password is on the heap | nothing: seclume warns |
| `standard` | the server certificate is verified and valid; native memory is locked | `tls=verify-full` (the default) refuses an unverified server. A page that cannot be locked is a warning |
| `production` | native memory is kept out of crash dumps; the process is closed to other processes of its user; strict mode is on and no setting contradicts it | `-Dseclume.strict=true`: the secret is refused, and with it the login |
| `high-assurance` | secrets are in `memfd_secret` pages, and required to be | `-Dseclume.strict=true -Dseclume.secretmem=required` |

`production` cannot be met on macOS, which cannot keep memory out of a core dump. `high-assurance`
needs Linux 6.5 or later. The doctor checks its own process, so give it the JVM options and the
machine the application has. It changes nothing: the application is only held to a profile by the
options in the last column.

```
protection report
  Profile                   Production
  Heap protection           PASS
  Secret provider           PASS
  Certificate validation    PASS
  Certificate validity      PASS
  Native memory locking     PASS
  Dump exclusion            PASS
  Process protection        PASS
  Strict mode               PASS
  Secret memory pages       not asked for by this profile
  Overall status            MET - for this process and this connection
  Enforced in the app by    -Dseclume.strict=true
```

Add `--json` for the existing verify JSON envelope (`ok`, `status`, `sections`,
`problems`). Exit codes for **doctor**: 0 completed without actionable findings,
1 connection failure or actionable findings (or an unmet `--profile`), 2 invalid invocation/configuration.
`UNKNOWN` and `NOT CHECKED` remain visible even with exit 0; that exit code is not
a security certification. Ordinary verify keeps its existing exit-code contract.

# Heapcheck in CI

```sh
java --enable-native-access=ALL-UNNAMED -jar seclume-heapcheck.jar \
  --dump app.hprof --secret-dir /run/secrets/app \
  --report heapcheck.json --report heapcheck.md --report heapcheck.sarif
python3 seclume-heapcheck/ci/compare.py previous.json heapcheck.json
```

`--report heapcheck.html` writes one page to open in a browser: what was found, what holds it, and what the
result does not say. It loads nothing and runs no script. Release 0.18.0 does not have it yet and writes Markdown
under that name; the releases after it do. For a history over many builds, keep their JSON
reports in one directory:

```sh
python3 seclume-heapcheck/ci/history.py reports/ > history.html
```

A row is one source file, as text or as bytes. Give a secret the same path in every build: under another path it
is another secret, and the page shows the old one as "not checked" from then on.

### In a Maven or Gradle build

Write the dump in an integration test, after the login and with test credentials:

```java
Path dump = Path.of(System.getProperty("heap.dump"));
Files.createDirectories(dump.getParent());
Files.deleteIfExists(dump);
ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class).dumpHeap(dump.toString(), true);
```

The build then checks it and fails on a finding. Add `--secret-dir` for a password of no known shape;
`--discover` does not recognise one.

**Maven.** Set `heap.dump` to `${project.build.directory}/heapcheck/app.hprof` in Surefire's or Failsafe's
`systemPropertyVariables`. With Failsafe, declare its plugin before these two:

```xml
<plugin>
  <artifactId>maven-dependency-plugin</artifactId>
  <version>3.9.0</version>
  <executions><execution>
    <id>heapcheck-jar</id><phase>pre-integration-test</phase><goals><goal>copy</goal></goals>
    <configuration>
      <artifactItems><artifactItem>
        <groupId>space.seclume</groupId><artifactId>seclume-heapcheck</artifactId><version>0.18.0</version>
        <destFileName>heapcheck.jar</destFileName>
      </artifactItem></artifactItems>
      <outputDirectory>${project.build.directory}/heapcheck</outputDirectory>
    </configuration>
  </execution></executions>
</plugin>
<plugin>
  <groupId>org.codehaus.mojo</groupId><artifactId>exec-maven-plugin</artifactId>
  <version>3.6.2</version>
  <executions><execution>
    <id>heapcheck</id><phase>verify</phase><goals><goal>exec</goal></goals>
    <configuration>
      <executable>java</executable>
      <arguments>
        <argument>--enable-native-access=ALL-UNNAMED</argument>
        <argument>-jar</argument><argument>${project.build.directory}/heapcheck/heapcheck.jar</argument>
        <argument>--dump</argument><argument>${project.build.directory}/heapcheck/app.hprof</argument>
        <argument>--discover</argument>
        <argument>--report</argument><argument>${project.build.directory}/heapcheck/heapcheck.json</argument>
      </arguments>
    </configuration>
  </execution></executions>
</plugin>
```

**Gradle** (Kotlin DSL):

```kotlin
val heapcheck by configurations.creating
dependencies { heapcheck("space.seclume:seclume-heapcheck:0.18.0") { isTransitive = false } }

val dump = layout.buildDirectory.file("heapcheck/app.hprof")
tasks.test {
    systemProperty("heap.dump", dump.get().asFile.path)
    outputs.file(dump)
}
val heapcheckTask = tasks.register<JavaExec>("heapcheck") {
    dependsOn(tasks.test)
    classpath = heapcheck
    mainClass = "space.seclume.heapcheck.HeapCheck"
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    args("--dump", dump.get().asFile.path, "--discover",
        "--report", layout.buildDirectory.file("heapcheck/heapcheck.json").get().asFile.path)
}
tasks.check { dependsOn(heapcheckTask) }
```

Gradle does not run a test again whose inputs are the same. The dump of the last run is checked then.

### Installed on a machine

[`install.sh`](seclume-heapcheck/install.sh) installs the released jar for the current user and a command
`heapcheck`. It checks the signature against the release key and installs nothing if that fails. Read it, then:

```sh
sh seclume-heapcheck/install.sh
heapcheck --dump app.hprof --discover --report heapcheck.md
```

### GitLab and containers

For GitLab CI there is a job to extend, [`heapcheck.gitlab-ci.yml`](seclume-heapcheck/ci/heapcheck.gitlab-ci.yml).
To run heapcheck in a container without a network, build [the image](seclume-heapcheck/Dockerfile) from the
jar; no image is published yet.

## Credentials nobody named: `--discover`

```sh
java --enable-native-access=ALL-UNNAMED -jar seclume-heapcheck.jar \
  --dump app.hprof --discover --report discover.json --report discover.md
java -jar seclume-heapcheck.jar --list-detectors
```

`--secret-file` answers whether *this* secret is in the heap. `--discover` answers what
*else* is: it goes through every run of printable text in the dump - as single bytes and as
UTF-16 in both byte orders, the way a `String`, a `byte[]` and a `char[]` lie in an HPROF
file - and holds it against 18 credential shapes: private keys in PEM, signed JWTs, AWS,
Vault/OpenBao, GitHub, GitLab, Slack, Stripe, Google, npm and AI-provider keys, Azure Storage
keys and SAS signatures, passwords in URLs and URL parameters, and `Authorization` header
values. It runs alone or together with named secrets.

A report names the detector, numbers the distinct values it found (#1, #2 - meaningless
outside that report), counts how often each occurs and gives the first positions. It never
holds a value, a part of one or a hash. In JSON the result is a `discovery` object with its
own `verdict`; the top-level `verdict` keeps meaning the named secrets, so `compare.py` and
other readers of the existing format are unaffected (`compare.py` compares named secrets only
and needs at least one). SARIF gets one rule per detector (`SECLUME-HEAP-DISCOVER-<ID>`) and
one result per distinct value. Exit code 1 when anything is found, named or discovered.

What it does not do: a credential without a recognisable shape - a plain password, a key
without a prefix - looks like any other string; name it with `--secret-file`. A match has the
shape of a credential and can still be a test key, an expired token or an example a library
carries; templates (`${...}`), masks (`****`) and the word `password` itself are left out.
`--ignore <detector>` leaves a detector out when its findings are understood; an unknown id is
an error, not a filter that filters nothing. It reads about 40 MB of dump a second.

Named secrets are found in dumps over 2 GB too: there the search goes through the file in
overlapping windows, which finds what the search array by array would. In `--secret-dir`, every
entry not starting with a dot is a secret; outside `--in-target`, an entry that is not a readable
file - a sub-directory included - stops the check with exit code 2 instead of being skipped.

What is searched has to be whole. A heap dump or a recording that was cut short, an empty file and
one that is neither are refused with exit code 2: "nothing found" in half a dump says nothing of
the other half.

## What holds it

An offset says a credential is in the dump; an audit needs the line of code. So for every
finding in the dump file - named or discovered - heapcheck works out what holds it:

```
FOUND - the secret from /run/secrets/api is in the heap dump, 2 time(s):
  raw file: UTF-8 match of 40 bytes at 81234567 - held by String in com.acme.Config.apiKey
DISCOVERED - a JSON Web Token (signed) (`jwt`, value #1) is in the heap dump, 1 time(s):
  raw file: ASCII match of 612 bytes at 90311002 - held by String in static com.acme.TokenCache.current
```

It finds the `byte[]` or `char[]` the match lies in, then what refers to that array, and where
the array is the value of a `String`, what refers to the `String`: an instance field (named by
the class that declares it, inherited fields included), a static field, or an element of an
object array (`as element of java.lang.Object[]` - a list or a map behind it). Up to three
holders are named per finding. `unreferenced` is garbage the collector had not reclaimed when
the dump was taken - a dump with `live=false` keeps it, and so does an attacker's copy of the
file. `outside any object` is a match in the dump's own bookkeeping or memory no object owns.

Reports carry it as `heldBy` per finding in JSON, a column in Markdown and a sentence in the
SARIF message; only class and field names, never a value. It takes three more passes over the
dump, reading it in windows, so dumps over 2 GB work too; `--no-attribution` leaves it out.
A dump whose structure cannot be read still gets its report, without holders.

## The dumps nobody asked for: `--redact-dir`, `--watch`

`-XX:+HeapDumpOnOutOfMemoryError` writes everything the JVM holds, every secret included, to
`-XX:HeapDumpPath`. There the dump outlives the container, gets copied into a ticket, and is
the most common way a heap dump leaves. These two commands redact such dumps where they lie:

```sh
java -jar seclume-heapcheck.jar --redact-dir /dumps --discover --secret-dir /run/secrets/app
java -jar seclume-heapcheck.jar --watch /dumps --discover --secret-dir /run/secrets/app
```

`--redact-dir` handles every finished dump in the folder once - and every finished Flight
Recorder recording (`.jfr`, see [below](#a-flight-recorder-recording---dump-appjfr)), which
becomes `<name>-<time>.redacted.jfr`. `--watch` keeps watching until it is stopped, for example
as a sidecar sharing the folder with the application:

```yaml
containers:
  - name: app
    env: [{name: JAVA_TOOL_OPTIONS, value: "-XX:+HeapDumpOnOutOfMemoryError -XX:HeapDumpPath=/dumps"}]
    volumeMounts: [{name: dumps, mountPath: /dumps}]
  - name: redact-dumps
    image: eclipse-temurin:25-jre
    command: [java, -jar, /opt/seclume-heapcheck.jar, --watch, /dumps, --discover,
              --secret-dir, /run/secrets/app]
    volumeMounts: [{name: dumps, mountPath: /dumps}, {name: app-secret, mountPath: /run/secrets/app}]
```

How it works:

- **A copy, then the original goes.** Each dump is redacted as `--redact` does it (named
  secrets, the shapes and their echoes, String hashes). The copy goes next to the dump as
  `java_pid1-20261030T001500Z.redacted.hprof`, stamped with the dump's time, so the next dump
  of a process with the same pid finds its name free. Then the original is deleted.
- **Only finished dumps.** A dump counts as finished when it ends with the `HEAP DUMP END`
  record HotSpot writes last, a recording when every chunk in it is marked finished and the
  last one ends where the file does. `--watch` also waits until the size has not changed
  between two looks (`--interval`, 10s).
  One that has not grown for a minute and still has no end is named: what wrote it has probably
  ended, and what it holds it holds.
- **Not packed ones.** `-XX:HeapDumpGzipLevel` makes the JVM write a `.hprof.gz`. Nothing is found
  in a packed file, so it is named as not redacted, and `--dump` refuses one with exit 2. The
  starter warns of the option when the application starts. A redacted copy you pack yourself
  (`.redacted.hprof.gz`) is left alone, and `--delete-unredactable` waits a minute before it takes a
  packed one for finished.
- **Out of memory.** The redaction itself needs some heap. When there is none it is tried again on
  the next looks, up to ten times.
- **A secret file that cannot be read** makes `--watch` leave the dumps as they are until it can:
  looked for with the secrets known before, one that had been rotated would stay in the copy.
- **Partial copies.** Copies left by a redaction that died are removed after an hour.
- **When a dump cannot be made clean.** It stays, and the failure is reported once, not on
  every look. `--delete-unredactable` deletes it instead, which loses the dump but not the
  secrets. `--redact-dir` exits 2 if any dump failed, or has no end.

**In the application itself.** The Spring Boot starter does the same in the application's own
JVM. It watches wherever the JVM writes its dumps, if it writes any:

- `HeapDumpPath` - a folder, or the file it names (`%p` and a `.1` suffix included) - or the working
  directory when that is not set;
- `seclume.heapdump.oom.folder` names another folder;
- `seclume.heapdump.oom.interval` sets how often it looks (default 30s);
- `seclume.heapdump.oom.redact=false` turns it off and is named among the weakened settings; any value
  other than `true` or `false` stops the start. The application's own secrets stay in
  `/actuator/heapdump` and the log masker either way.

A dump from before a restart is redacted once the application is up again. A JVM that exits on
the error (`-XX:+ExitOnOutOfMemoryError`) leaves the dump to that next start. The starter looks for
the shapes and for the application's own secrets, each data source's password and
`seclume.heapdump.secrets.*`, without a copy of them on the heap (see
[OBSERVABILITY.md](OBSERVABILITY.md#actuatorheapdump-a-redacted-copy-never-the-heap-itself)).

## Injected by annotation: the admission webhook

`seclume-admission` is a Kubernetes mutating admission webhook that sets up the sidecar above,
and the SPIFFE Workload API socket, for every pod that asks by annotation:

```yaml
metadata:
  annotations:
    seclume.space/redact-dumps: "true"     # dump folder, JVM options, redacting sidecar
    seclume.space/secret-volumes: app      # volumes whose files the sidecar looks for too
    seclume.space/spiffe: "true"           # the Workload API socket and SPIFFE_ENDPOINT_SOCKET
    seclume.space/containers: app          # only these containers (all by default)
```

```sh
./mvnw -pl seclume-admission,seclume-heapcheck -am package -DskipTests
seclume-admission/deploy/build-image.sh registry.example/seclume-admission:0.18.0   # then push it
SECLUME_IMAGE=registry.example/seclume-admission:0.18.0 seclume-admission/deploy/install.sh
kubectl label namespace shop seclume.space/inject=enabled
```

Or with Helm, with cert-manager or a CA the chart makes and keeps
([the chart](seclume-admission/helm/seclume-admission)):

```sh
helm install seclume-admission seclume-admission/helm/seclume-admission \
  --namespace seclume-system --create-namespace \
  --set image.repository=registry.example/seclume-admission --set tls.mode=certManager
```

What a pod gets with `redact-dumps`:

- **A folder for dumps.** An `emptyDir` named `seclume-dumps` at `/seclume/dumps` in each
  container, and `-XX:+HeapDumpOnOutOfMemoryError -XX:HeapDumpPath=/seclume/dumps` as
  `JDK_JAVA_OPTIONS`, read by the `java` launcher. `JAVA_TOOL_OPTIONS` is left to the image. A
  container that sets `JDK_JAVA_OPTIONS` already gets a warning and no options - and so does one
  with `envFrom`, since a ConfigMap or Secret may set it there, out of the webhook's sight, and an
  `env` entry would win over it (likewise for `SPIFFE_ENDPOINT_SOCKET`). Nothing the pod sets is
  replaced, and the patch never repeats a value of the pod's. A `-XX:HeapDumpPath` on the command
  line still wins over the injected one.
- **Only where the sidecar can read the dump.** Every container that gets the dump folder must
  have a known `runAsUser` - its own or the pod's - and they must all share it. Otherwise the pod
  gets nothing for `redact-dumps` (no folder, no options, no sidecar) and a warning: a dump the
  sidecar cannot read would stay unredacted on the node, and it would not exist without the
  webhook.
- **A sidecar, `seclume-redact-dumps`.** It runs `seclume-heapcheck --watch /seclume/dumps
  --discover` with `--secret-dir` for each volume in `secret-volumes`, mounted read-only. Every
  finished heap dump and Flight Recorder recording is redacted next to itself and the original
  deleted. To have recordings redacted too, write them there:
  `-XX:StartFlightRecording:dumponexit=true,filename=/seclume/dumps/`.
- **The sidecar's own settings.** It runs as the application's user (the shared `runAsUser`,
  with `runAsNonRoot` unless that is 0), because HotSpot writes a dump readable by its owner only,
  and with `--delete-unredactable`, so a dump it cannot clean does not outlive the attempt. Its
  root file system is read-only, it holds no capabilities, it has the `RuntimeDefault` seccomp
  profile (or the pod's own, unless that is `Unconfined`), and its memory is limited
  (`--sidecar-memory`, 256Mi). `--native-sidecar` makes it an init container with
  `restartPolicy: Always` (Kubernetes 1.29+), so it does not keep a Job's pod from completing.
- **Set `--dump-size-limit`.** The dump folder is an `emptyDir` on the node's disk, and without
  a `sizeLimit` - the default - a dump as large as the heap, or several in a row, fills the
  node's ephemeral storage for every pod on it. A little more than the largest heap
  (`-Xmx`) of the annotated pods is enough: a dump is about the size of the heap in use.

With `spiffe`, the SPIFFE CSI driver's volume (`--spiffe-csi-driver`, `csi.spiffe.io`) is mounted
read-only at `/spiffe-workload-api`. `--spiffe-host-path` mounts a host directory instead - only
into pods of the namespaces `--spiffe-namespaces` names, and the webhook does not start with the
one and without the other: a host directory added to any pod that asks would also reach
namespaces where Pod Security does not forbid `hostPath`. Pods elsewhere get a warning and no
volume.
`SPIFFE_ENDPOINT_SOCKET` names the socket, which `spiffe=` bundles read when they are given no
`socket=`.

The webhook never stands in a pod's way:

- It answers every review with *allowed*.
- What it cannot do comes back as a warning that `kubectl` prints.
- Its configuration has `failurePolicy: Ignore`.
- A second pass changes nothing: what was injected is recorded in `seclume.space/injected`.
- Only namespaces labelled `seclume.space/inject=enabled` are sent to it.

Its TLS key is read by seclume-keys into native memory, and a key and certificate renewed by
cert-manager are taken up within a minute without a restart. `deploy/install.sh` makes a
certificate authority of its own with openssl; with cert-manager, issue `seclume-admission-tls`
for `seclume-admission.seclume-system.svc` and let its CA injector set `caBundle`. CI runs the
whole path on kind: an application that runs out of memory, its dump redacted in the pod, and
the copy checked clean of the mounted credential.

## Inside a Kubernetes pod: `kubectl seclume heapcheck`

```sh
cp seclume-heapcheck/kubectl/kubectl-seclume seclume-heapcheck.jar ~/bin/   # any directory on PATH
kubectl seclume heapcheck orders-7d9f -n shop --secret-dir /run/secrets/db --format json > report.json
kubectl seclume heapcheck orders-7d9f -n shop --discover
```

Copying a heap dump out of a pod to check it would be the leak the check looks for. So the
check goes to the dump instead. An ephemeral container (`kubectl debug --target`) joins the
application container's process namespace, and seclume-heapcheck runs in it with `--in-target`:

- **Finding the JVM.** It is the `java` process of the application's container. Pass
  `--pid` if there is more than one.
- **The dump.** The JVM writes it into its own file system (`--dump-dir`, default `/tmp`).
  The check reads it through `/proc/<pid>/root` and deletes it there.
- **Secrets.** `--secret-dir` and `--secret-file` are paths in the application's container.
  They are read there, inside the pod.
- **What comes out.** The report goes to stdout (Markdown, JSON or SARIF), the check's own
  lines go to stderr, and the exit code is the check's.
- **Same reports as before.** Secrets are named by their paths as given, so reports compare
  across runs with `compare.py` as before.
- **A hostile application cannot lead it out.** The check usually runs as root, and through
  `/proc/<pid>/root` the kernel follows an absolute link from the *host's* root. So every file
  of the application - dump, secrets - is opened by the kernel inside the application's root
  in one step (`openat2` with `RESOLVE_IN_ROOT`, `RESOLVE_NO_MAGICLINKS`), then read by its
  descriptor. Deletion goes through the directory opened the same way, so a link is removed,
  never followed. A FIFO or device in place of the dump is refused. Needs Linux 5.6 or later;
  without `openat2` nothing is read. `seclume-heapcheck/proof/run-rooted.sh` plants such links
  in a container: the plain path reads the host's file, the check reads the container's.

**A dump that has to leave the pod.** For a memory leak or a vendor's support case, `redact`
makes the dump the same way and redacts it inside the pod with `--redact`. Only the redacted
copy comes out:

```sh
kubectl seclume redact orders-7d9f -n shop -o orders.hprof --secret-dir /run/secrets/db --discover
```

- **What goes.** The named secrets and the shapes discovery knows, with their echoes, are
  overwritten. The copy is searched again inside the pod.
- **When it comes out.** Only when that search comes back clean. Otherwise the command exits
  2 and nothing is copied.
- **On your side.** The copy is owner-only, and an existing file is never overwritten.
- **The original.** The dump itself is deleted where the JVM wrote it.

Requirements:

- **Kubernetes.** Ephemeral containers (1.25+) and `kubectl debug --profile=general`, which
  gives the debug container `SYS_PTRACE`. Reading another user's `/proc/<pid>/root` needs it.
- **The debug image.** A JDK 25 with `jdk.attach` and `tar`. The default is
  `eclipse-temurin:25-jdk`; choose another with `--image` or `SECLUME_HEAPCHECK_IMAGE`.
  `kubectl cp` puts the JAR into the debug container, so no image of seclume's own is needed.
- **The application's JVM.** Any HotSpot JVM. The attach mechanism accepts a root caller from
  another container.

Each run leaves an exited ephemeral container in the pod's status, because Kubernetes does
not remove them. A namespace whose policy forbids ephemeral containers or `SYS_PTRACE`
(Pod Security `restricted`) forbids this too. Use `--dump` on a dump the JVM writes itself
(`-XX:+HeapDumpOnOutOfMemoryError`), or `--redact` before it leaves the pod.

The CI job `kubectl-heapcheck` runs this against a kind cluster with three pods: a JVM as an
unprivileged user with the credential from a mounted secret, one without it, and one with a
token for `--discover`. The leak must be found, the clean pod must pass, the token must be
discovered. `redact` copies of the leaking and the token pod must pass a check with the
credential itself, and a second `redact` to the same file must be refused. Afterwards no
`.hprof` file may be left in any pod and no report may hold the credential.

## A dump to hand on: `--redact`

```sh
java --enable-native-access=ALL-UNNAMED -jar seclume-heapcheck.jar \
  --dump app.hprof --secret-dir /run/secrets/app --discover --redact app-redacted.hprof
```

A heap dump is needed - for a memory leak, for a vendor's support ticket - and it carries
every credential the process held. `--redact` writes a copy with each of them overwritten:

- **What goes:** every occurrence of each named secret, in every encoding it can lie in
  (UTF-8, UTF-16 in both byte orders, Base64, percent-encoded as `URLEncoder` and as RFC 3986
  strictly write it, hex digits in either case, as a JSON string and as `.properties` write it,
  each with one byte to a character and with two; a binary secret as its bytes and as Base64),
  and with `--discover` the value of every credential of a known shape - the password of a
  URL rather than the URL, all of a PEM block.
- **Echoes too:** what discovery found is then looked for where it has no shape - the URL's
  password in a configuration field of its own, a JWT's payload a library split off, a key's
  line, a token's body without `ghp_` or `xoxb-`. A whole value of at least 8 characters,
  a part of at least 16: anything shorter would match by chance in the dump's own records.
- **How:** with `*` in the occurrence's own encoding (`00 2A` in a `char[]`), or zero bytes
  for a binary secret. Nothing moves: a `String` keeps its length, the dump stays a dump that
  analysers open. The `hash` field of every `String` whose text went is cleared as well - a
  32-bit hash of a password confirms a guess.
- **Checked:** the copy is searched again the same way before it gets its name. If anything is
  still found, it is deleted and the run fails with exit 2 - a half-redacted dump is worse than
  none, because it is trusted. The copy is readable by its owner only, written next to its
  destination and renamed into place; an existing file is never overwritten.

Exit 0 means the copy is written and checked, whatever the original held - the reports, if
asked for, still describe the original. What it does not reach: a credential named by nobody
and of no known shape, one split across objects, compressed or encrypted. Nor these forms of a
named one:

- **Partly percent-encoded.** A URI builder that encodes only what its component forbids -
  Spring's `UriComponentsBuilder`, `java.net.URI`'s multi-argument constructors - leaves `!`,
  `*` or `@` as they are where the strict form encodes them. Every subset of a password's
  characters is a form of its own, so they cannot all be looked for.
- **XML and HTML character references, JSON's `\uXXXX`.** A secret that went through an XML or
  JSON writer can be in a dump in that form. Each character can be written several ways
  (`&#64;`, `&#x40;`, `&commat;`), so the forms multiply with the length.
- **Encoded twice.** `%2540` for `@`, a Base64 of a Base64, a percent-encoded Base64. Every
  combination would be a search of its own over the whole dump.

Each search is a full pass over a dump of gigabytes, and the forms above multiply instead of
adding up. The log masker reads these forms (see below): a line is short, a dump is not. The
check proves that what was looked for is gone, not that nothing else is there; name what you
know.

The redaction itself is in `seclume-heapdump`, a library without dependencies
(`space.seclume.heapdump.Redactor`), together with the discovery and the object attribution.

## A Flight Recorder recording: `--dump app.jfr`

```sh
java -jar seclume-heapcheck.jar --dump app.jfr                       # what it holds
java -jar seclume-heapcheck.jar --dump app.jfr --discover --redact app-redacted.jfr
```

A recording goes to a vendor's support as readily as a heap dump, is opened in more tools,
and is just as full of credentials. Every recording starts with the process's environment
(`jdk.InitialEnvironmentVariable`), its system properties (`jdk.InitialSystemProperty`) and
its command line (`jdk.JVMInformation`), so `DB_PASSWORD=...` and
`-Dspring.datasource.password=...` are in each one, and any event may have recorded a string
holding a token.

`--dump` and `--redact` take a `.jfr` as they take an `.hprof` - the file's first bytes decide,
not its name - and a recording needs no secret named:

- **The recording names its own.** A value whose name says secret - `password`, `passwd`,
  `pwd`, `passphrase`, `secret`, `token`, `credential`, `authorization`, `bearer`, an API,
  access, private, client, signing, encryption or master key - is looked for as a named
  secret. That covers the environment, the system properties and the arguments `-Dname=value`,
  `--name=value` and `--name value`, each value of one given twice; the check reports it as `environment variable DB_PASSWORD (in the recording)`,
  never with its value. A name that says where a secret is (`..._FILE`, `..._PATH`, `..._DIR`,
  `..._URL`, `..._NAME`, ...) is not one, nor are `PWD` and `OLDPWD`, nor is
  a value `true`, `false`, `none` or masked already. A value shorter than 4 characters, or a number
  shorter than 6 digits, would be found all over the file: it is not looked for, and is named as
  `NOT LOOKED FOR`, in the reports as well and for each file of `--redact-dir` - it stays in a redacted
  copy too. The exit code does not change for it.
- **Everything else as in a dump.** Named secrets and `--discover` find what an event recorded
  - a token in an exception's message, a password in a JDBC URL - anywhere in the file.
- **In place.** Each occurrence becomes `*` of the same length, so every chunk keeps its size
  and every offset stays right. There are no `String` hashes and no holders in a recording;
  attribution is skipped.
- **Read back.** Before the copy gets its name it is searched again, its chunks are walked to
  the end and every event is parsed by the JDK's own `jdk.jfr.consumer.RecordingFile`. A copy
  that does not read is deleted and the run exits 2.

The masked settings are still there, by name: `jfr print --events jdk.InitialEnvironmentVariable
app-redacted.jfr` shows the event with `key = "DB_PASSWORD"` and `value = "************"`. `--redact-dir` and `--watch` take the
recordings in their folder the same way, so the sidecar above also covers
`-XX:StartFlightRecording:dumponexit=true,filename=/dumps/`.

## Log lines: the application's secrets masked before they are written

A password that reaches a log line is on the heap already; what is left to stop is the line
reaching a file, a collector, a support ticket. `seclume-logging` looks for the application's
own secrets in every message and stack trace and writes `[redacted:<label>]` instead:

**Logback** - include the rules after Spring Boot's own, which register `%wex` and `%wEx`
for themselves; the rule included last is the one used, by the appenders above it as well.
Included before them, Logback's status warns that the stack traces are not masked:

```xml
<!-- logback-spring.xml -->
<configuration>
  <include resource="org/springframework/boot/logging/logback/base.xml"/>
  <include resource="space/seclume/logging/logback/redact-rules.xml"/>
</configuration>
```

`redact-rules.xml` masks every word a message (`%m`, `%msg`, `%message`) or a stack trace
(`%ex`, `%exception`, `%throwable`, `%xEx` and its long forms, `%rEx`, `%rootException`,
Spring Boot's `%wex` and `%wEx`) is written with; it needs Logback 1.5 or later. A rule
replaces the converter of its one word: a rule for `%msg` alone leaves Spring Boot's `%m` as
it was. What no rule reaches - the stack trace Logback adds to a pattern that has no stack
trace word, the MDC (`%X`), key-value pairs, a JSON or other structured encoder - is masked
by `RedactingEncoder`, which masks the whole line; one with neither a pattern nor an
encoder, or both, reports an error and writes nothing:

```xml
<encoder class="space.seclume.logging.logback.RedactingEncoder">
  <pattern>%d %-5level %logger - %msg%n</pattern>
</encoder>

<encoder class="space.seclume.logging.logback.RedactingEncoder">
  <encoder class="ch.qos.logback.classic.encoder.JsonEncoder"/>
</encoder>
```

**Log4j 2** - `%redact{...}` masks what the pattern in its braces writes. Put the message and
the stack trace inside, and the layout writes the stack trace once, masked:

```xml
<!-- log4j2-spring.xml -->
<PatternLayout pattern="%d %-5level %logger - %redact{%msg%n%throwable}"/>
```

The plugin is in Log4j's own index in the jar; no `packages` attribute is needed. A
`%redact{...}` with no stack trace word inside leaves the stack trace to the layout, which
appends it after the converter, unmasked; Log4j's status log warns about it.

**Spring Boot's structured logging** (`logging.structured.format.console=ecs` and the like)
is written by the appenders of Spring Boot's own `base.xml`, whose encoders cannot be wrapped
from outside. Give the format an appender of your own and wrap its encoder:

```xml
<!-- logback-spring.xml -->
<configuration>
  <include resource="org/springframework/boot/logging/logback/defaults.xml"/>
  <include resource="space/seclume/logging/logback/redact-rules.xml"/>
  <appender name="JSON" class="ch.qos.logback.core.ConsoleAppender">
    <encoder class="space.seclume.logging.logback.RedactingEncoder">
      <encoder class="org.springframework.boot.logging.logback.StructuredLogEncoder">
        <format>ecs</format>
      </encoder>
    </encoder>
  </appender>
  <root level="INFO"><appender-ref ref="JSON"/></root>
</configuration>
```

**Cut lines are masked as cut.** A pattern that shortens the message before the masker sees it
- `%.20msg` inside Log4j 2's `%redact{...}`, a precision in the format of the formatter
`RedactingFormatter` wraps - can cut a secret in two, and the masker only recognises a secret
whole: the part that is left is written. Cut after masking (`%.20redact{%msg}`) or not at all.
Logback's `%.20msg` is cut after the rule's converter has masked it, and is safe.

**Is anything masked?** With `seclume.logging.redact=true`, the starter checks at start every
output of the backend SLF4J writes through, and warns about each that does not mask - the switch
alone installs the masker and masks no line. Logback: every appender, through async ones, needs
seclume's message and stack-trace converters (and a stack-trace word in its pattern) or a
`RedactingEncoder`; other appenders cannot be vouched for. Log4j 2: a `PatternLayout` with the
message and the throwable inside `%redact{}`. java.util.logging: a `RedactingFormatter` on every
root handler. `seclume.logging.redact.strict=true` refuses to start instead, and so it does for a
backend it cannot check.

A closed masker withholds the lines it is asked for rather than pass them through; with the
starter it stays installed after the context closes, so a failed start is reported masked.

**java.util.logging**, and `System.Logger`, which writes there unless something else is
installed - `RedactingFormatter` masks what another formatter makes of a record:

```properties
# logging.properties
java.util.logging.ConsoleHandler.formatter=space.seclume.logging.jul.RedactingFormatter
space.seclume.logging.jul.RedactingFormatter.delegate=java.util.logging.SimpleFormatter
```

In code, `handler.setFormatter(new RedactingFormatter(myFormatter))`, or
`RedactingFormatter.wrap(handler)` around the formatter the handler has.

```properties
# with seclume-logging on the class path
seclume.logging.redact=true
# a secret of the application's own, besides every data source's password
seclume.heapdump.secrets.api.provider=file
seclume.heapdump.secrets.api.path=/run/secrets/api-key
# read again, so a rotated one is looked for
seclume.logging.refresh-interval=5m
```

**To look for a secret, the masker does not keep it.** A filter configured with the password
holds the password - a `String` on the heap for as long as the application runs. Here each
secret is read once into locked native memory and kept as two numbers: a rolling fingerprint
of its characters and an HMAC-SHA-256 tag, both keyed with 32 random bytes. All of it, the
fingerprints included, stays in locked native memory. A heap dump of the process holds neither
the secret nor a hash anybody could guess against; the tests prove the first with a heap dump. A log line is scanned with the
fingerprint over every window as long as a secret, and a window that matches is confirmed by
its tag.

- **What is found:** the secret itself and the forms it takes on its way into a line, anywhere
  in the message or in an exception's message and stack trace: its Base64, standard or
  URL-safe, padded or not, and inside a longer Base64 text - `Authorization: Basic
  base64(user:password)` whatever the user, the one or two characters the password shares with
  its neighbours left; percent-encoded, as in a JDBC URL or a form; JSON-escaped; with XML's
  and HTML's character references, as an XML formatter or layout writes it. Secrets
  shorter than six characters are not looked for: they would mask ordinary words. Nor is a
  secret found that is written in parts, one half with this call and the other with the next.
- **What it costs:** a line is scanned once as it stands, and once more decoded for each
  encoding it shows a sign of - a `%` or `+`, a backslash, an `&`. Each reading is linear in
  the line, and none is free: warmed up, a line of 200,000 `&` takes about 3.6 ms where one of
  200,000 letters takes 2.4. No line is too long to be masked - a length past which a line went
  out unread would let a secret through just there - so a logger that writes a whole document
  per message pays for it on every line.
- **Which secrets:** every data source's password and `seclume.heapdump.secrets.<label>.*` -
  the same the heap dump redaction looks for. Read again once every bean is made, and then every
  `seclume.logging.refresh-interval` - every 5 seconds instead while one of them could not be
  read, so a vault that was not reachable at start is not missing from the masks for minutes.
- **After a CRaC restore:** the masker's key and fingerprints were wiped before the checkpoint.
  The secrets are read again on a thread of their own, not on the thread that logs. A line waits
  up to 2 seconds for that; one that cannot be checked by then is written as
  `[seclume: line withheld - ...]` instead of unmasked.
- **Other loggers:** `SecretMasker.maskInstalled(text)` is the whole of it - a Log4j2 rewrite
  policy or a JUL formatter can call it; `new SecretMasker(providers)` works without Spring.

## Reports and baselines

`.sarif` and `.sarif.json` select SARIF 2.1.0. Each leaked credential has one
`SECLUME-HEAP-001` result with a logical location identifying its source file;
heap addresses and duplicate encodings do not create extra alerts. SARIF does not
include credential values, hashes, lengths, heap offsets, or a dump checksum.
It describes a runtime finding, so it does not invent a source-code line.
See the [SARIF specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html).
The CI action retains SARIF as an artifact; it does not promise source-line
annotations in [GitHub code scanning](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support).

The Python 3 comparison uses the existing JSON format, with no dependencies. It
reports `new`, `persistent`, `resolved`, `not_checked` and `added` source names.
Source names must be stable across runs (prefer the same relative paths).
Changing a source's binary/text kind makes the old check `not_checked`.
Removing a secret from the scan never counts as resolving its leak. The tool
compares presence by source and kind, not credential identity or finding count.
It cannot detect that a credential file's contents changed between runs.

With `--discover` in either report, a `discovery` object compares by detector - value
numbers are counted per report and mean nothing across two: `new`, `persistent`,
`resolved` and `not_checked` detector ids, and `more_values` for a detector that found more
distinct values than before. A detector left out with `--ignore`, or a run without
`--discover`, makes the old findings `not_checked`, not `resolved`. A report with discovery
and no named secret is a valid scope.

Exit 0 means the current report is clean and all previous sources were checked;
1 means a current leak or incomplete coverage; 2 means invalid/unreadable input.
**A baseline never suppresses a known leak.** Keep baselines from a trusted
previous run. An invalid baseline fails the comparison instead of being ignored.

After checking out this repository, building the heapcheck JAR, and producing a
dump of your application after login or rotation, use the composite action:

```yaml
- uses: ./.github/actions/heapcheck
  with:
    jar: seclume-heapcheck/target/seclume-heapcheck-0.18.0.jar
    dump: app.hprof
    secret-directory: /run/secrets/app   # optional with discover
    discover: 'true'                       # optional: credentials nobody named
    ignore: 'jwt'                          # optional, space-separated detector ids
    baseline: previous.json # optional
    artifact-name: heapcheck # change if calling twice in one job
```

The action needs a JDK 25, Bash and Python 3 on the runner. It writes a job summary,
retains only reports for seven days, and fails on leaks, incomplete comparisons or
scanner errors. Reports contain source file names; choose artifact access
accordingly. Neither credential files nor heap dumps are uploaded. Supplied
`--dump` files remain caller-owned: delete them after the step, including failures.
The repository's `heapcheck-action` job tests both a clean process and a leaking
negative control using disposable credentials, and the same with `discover`: the clean
process must stay clean, a token nobody named must be found, and ignoring its detector
must let it pass.
