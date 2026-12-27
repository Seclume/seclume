# Running the tests

`./mvnw test` works on a bare clone. Everything that needs no database runs; everything that
needs one **skips itself** and says why. A green run on an empty machine therefore proves less
than it looks like it does, and this page is about closing that gap.

Modules build in parallel, one thread per core (`-T 1C` in `.mvn/maven.config`): the four
drivers depend only on the core, so they run side by side, and so do the modules above them.
The full build against all four servers went from 4:43 to 2:32 minutes with the same 2020 tests
and the same results. This is safe because every module talks to its own database or uses
tables no other module touches, the fake servers take ephemeral ports, and the tests that look
at sessions look only at their own. `-T 1` restores the serial build for a run that has to be
read in order.

Inside `seclume-core`, `seclume-postgresql`, `seclume-oracle` and `seclume-diff` the test
**classes** run side by side as well (`junit-platform.properties`); the methods of one class stay
in order. A class that touches something global - the `SecretScope` counters, system properties,
security providers, JFR, the clock, a heap dump - carries `@Isolated` and runs with nothing
beside it: a heap dump taken while another class holds a control password would find that
password. In `seclume-oracle` so does every class that calls `OracleTestSchema.clean`, which
drops the other classes' tables too. A new test of either kind needs the annotation.
`seclume-pool` keeps its classes in order, because most of them measure time; only
`IdleLimitTest`, which waits for the servers' idle limits, runs beside them, its two waits at
once. The test certificates come from the JDK's own keytool called inside the test JVM
(`TestCertificates`, `--add-exports` in the root POM) instead of a process per step.

Together, 30.09.2026: `seclume-core` 86 -> 26 s, `seclume-postgresql` 54 -> 32 s,
`seclume-pool` 35 -> 20 s, `seclume-oracle` 34 -> 25 s, `seclume-mail` 88 -> 17 s, with the
same tests and the same results. The whole build went from 235 to 133-153 s. The rest of it:

- the modules build side by side, so what counts is the longest chain, not the sum - found by
  timestamping the build (`-Dorg.slf4j.simpleLogger.showDateTime=true`) and reading when each
  module starts its tests and when it is installed. `seclume-core` runs alone at the start, so
  it gets twelve classes at a time;
- `seclume-mail` was on that chain at 88 s, nearly all of it reverse DNS lookups (see the
  CHANGELOG), and then `seclume-diff`, where `ApiSurfaceTest` made two logins per JDBC method -
  Oracle's listener takes them one at a time. A Connection method still gets a login of its
  own; the objects made from a connection share one per driver, handed on only after a check
  that it is as a login leaves it. 49 -> 9 s, the verdicts on all 656 methods the same;
- the 3 905 flights of `ServerFlightOrderTest` run side by side.

## What runs without anything installed

The cryptography against the published vectors, the wire protocols against known answers, the
pool mechanics, the heap-dump proof with its negative control, and the rule that no forbidden
API call slips into production code. That is most of the suite.

The published vectors come from two directions. The RFC vectors and the comparisons with the
JDK show that each primitive computes what it should. Project Wycheproof's cases
(`space.seclume.crypto.WycheproofTest`, about 1,800 of them) show that it refuses what it should: a
tag altered by one bit, an HKDF output one byte past its limit, a P-256 peer point that is not
on the curve. They were written by people collecting the bugs other libraries had, which is a
list no one writes about their own code. The files and the commit they come from are in
`seclume-core/src/test/resources/wycheproof`.

## Which code the tests ran: coverage

```bash
./mvnw -Pcoverage -pl seclume-core -am test
python3 .github/scripts/coverage_report.py . --json coverage.json
```

JaCoCo's agent runs in each test JVM; each module's report lands in `target/site/jacoco`, and
the script sums them up per module and for the security-critical packages named in
`.github/coverage-critical.json`. CI's `core` job runs this for its 25 modules on every pull
request; the job summary has the tables and the `coverage` artifact the reports. Nothing is
excluded. Coverage says a line ran, not that a test checked it - the mutation profile says that
- but a line no test runs is a line no test checks.

The core job's numbers are those of the tests that need no server, and most of a driver's code
runs only with one. So `postgresql (18)`, `mysql (mysql:8.4, …)`, `sqlserver` (2022) and
`oracle` run their tests with the agent too and upload what it recorded, with the classes it
was recorded against, as `coverage-exec-<job>-attempt-<n>`; the `coverage` job merges all of them - every
job's and every module's data - with JaCoCo's command line (`.github/scripts/coverage_merge.py`)
and writes each module's report from that: the `coverage-merged` artifact. Code of one module
that another module's tests run counts as run - the core's TLS client under the drivers' tests,
the Vault PKI issuer under `seclume-keys'` - as it is checked there. Each row
shows the counts beside the percentage, and the last one sums every module with a report.

## The wipe, and the paths where it gets lost

The heap-dump proof covers a login that works. Wipes are not usually lost there - they are
lost on the way out of a failure, where a method leaves early and the cleanup was attached to
the end. Three classes cover that, none of them needing a server:

- `space.seclume.secret.WipeOnFailureTest` - the shapes, one layer down: a source that dies
  mid-write, one that lies about the length, an exception or an `Error` thrown while the
  credential is in hand, an interrupted thread, a timeout, nested scopes, and a forged
  ciphertext that must leave the caller's segment untouched.
- `space.seclume.postgresql.ConnectFailureWipeTest` - the same against a socket: a rejected
  password, a connection dropped mid-login, a server that stops answering while the client is
  interrupted, and a refused TLS handshake, which must not read the secret at all.
- `space.seclume.mysql.LoginFailureWipeTest` - the second handshake, which shares nothing with
  the first but `SecretScope`, plus an unreachable server that must not cost a secret read.

Two different things are measured, and the difference matters. `SecretScope.open()` says
whether the scope was closed - it is counted rather than read back, because after a real close
the memory is released and reading it would mean reading freed pages. That closing leaves
zeroes is shown separately, in an arena the test owns so the segment stays mapped.

### Property tests: the same laws over random cases

The classes above pick their cases by hand. Two more check the same laws over thousands of
generated ones:

- `space.seclume.secret.SecretScopeModelTest` - random sequences of what code does with a
  secret (allocate in its own arena or another's, let a provider fill it or fail in four ways,
  write, set the length, read, close once, twice, from two threads at once, from the wrong
  thread) against a model. After every step the scope agrees with the model, a closed one
  refuses every accessor and its memory is zero or no longer readable, and `SecretScope.open()`
  is the model's count. Seven hand-made faults in `SecretScope` - no zeroing, no close after a
  failed provider, no closed check, either length check gone, the arena not freed, the wrong
  thread let through - each turn it red.
- `space.seclume.internal.JdbcUrlPropertyTest` - JDBC URLs in every vendor's spelling of a
  password, and arbitrary strings: `JdbcUrl.redact` leaves no piece of the password, and
  `JdbcUrl.parse` ends in a result or an `IllegalArgumentException` whose message has none.
  Its first run found both leaking.

Both are seeded the way `FieldEncryptionPropertyTest` and the `seclume-diff` corpus are: a
failure names its round and seed, `-Dseclume.scope.seed=` / `-Dseclume.url.seed=` replays it
and `-Dseclume.scope.rounds=` / `-Dseclume.url.rounds=` runs longer. There is no property-test
library: jqwik, the one maintained for the JVM, runs on the JUnit Platform 1.x only, and these
tests run on JUnit 6 - a seeded `Random` and a model is all they need.

## The vendor drivers as the oracle

`seclume-diff` runs the same values through seclume and through pgjdbc or Connector/J, against
the same server, and reports every disagreement. It is the only module that depends on anybody
else's code, it is never published, and it exists because a hand-written test can only check
what its author thought of — and the author of a driver is the worst person to guess what he
got wrong.

Every value is written by one driver and read by both, in both directions, and through a
`Statement` **and** a `PreparedStatement` — text and binary are different wire protocols
decoded by different code, and a driver can be right in one and wrong in the other. Compared:
`getString`, `getObject`, `wasNull`, the whole `ResultSetMetaData`, and
`DatabaseMetaData.getColumns`, which is what Hibernate and Flyway read before they will run at
all.

Where it runs: `.github/workflows/differential.yml`, one job per database, on every pull
request that changes a driver, the core or the harness, and nightly. Until 11.11.2026 no CI
job started a server for this module - its tests skip without one, and CI ran `PgBouncerTest`
alone, so the runs below were made on developers' machines. Each job now fails when a test
skipped for want of its server (`require_servers.py`), and its summary lists per class what
passed, failed and was skipped (`differential_summary.py`).

All four drivers now have an oracle. The runs have found **nineteen** real defects so far,
none of which any existing test had caught:

| Where | What was wrong |
|---|---|
| PostgreSQL | `getObject` on a `smallint` returned `Short`; JDBC 4.3 table B-3 and every other driver say `Integer` |
| PostgreSQL | `getColumns` computed sizes differently from `ResultSetMetaData` — one driver, two answers about the same column |
| PostgreSQL | `getColumns.TYPE_NAME` returned `character varying(64)`, the declaration, where a type name belongs |
| MySQL | `bigint unsigned` read 18446744073709551615 back as **−1** — the wrong value, no exception |
| MySQL | integer precision counted the minus sign: 11 for `int`, where JDBC means 10 digits |
| MySQL | `getColumns.TYPE_NAME` returned `varbinary(32)` and dropped `UNSIGNED` |
| MySQL | `getString` on a `float` gave `0` through one protocol and `0.0` through the other |
| MySQL | `getColumns.COLUMN_SIZE` was 0 for every date and datetime |
| MySQL | `getString` on a `datetime(6)` whose fraction was zero differed between the two protocols |
| SQL Server | `getPrecision` answered with the wire width — an `int` was 4, a `bigint` 8, on seven types at once |
| SQL Server | `getScale` was 0 for `money` and `datetime`, which have four and three decimal places |
| SQL Server | `getString` on a `varbinary` decoded the bytes as characters and returned mojibake |
| SQL Server | a `uniqueidentifier` came back in lower case |
| SQL Server | `nvarchar` was reported as `Types.VARCHAR` |
| SQL Server | `getColumns` gave no size for a bit, a date or a uniqueidentifier |
| **Oracle** | **every `NVARCHAR2` value came back corrupted** — sent in AL16UTF16, decoded as UTF-8 |
| Oracle | `nvarchar2` was reported as `VARCHAR2` |
| Oracle | `getString` on a `raw` decoded bytes as characters, and `getObject` contradicted `getColumnClassName` |
| Oracle | `getPrecision` was 0 for every date, timestamp and raw |
| Oracle | `getColumnClassName` answered `String` for everything that was not a number |

Three of those are one mistake made four times: **the catalogue and the result set answering
the same question differently**. It appeared in every driver, and in each one the two halves
had been written months apart. Worth remembering when the fifth driver's metadata is written.

The Oracle one is the most serious thing the module has found. `NVARCHAR2` is not exotic — it
is what anyone stores a name in — and the value came back as `\0g\0r…` with no error,
no warning and no test noticing, because every test that touched it had been written against
the same wrong decoder. The column had been carrying its character set since the driver was
written; nothing had ever asked it.

Two findings went the other way and are recorded as such: pgjdbc answers `getString` on a
`bytea` with `[B@3af37506` through a `PreparedStatement`, and ojdbc cannot bind a `Double`
beyond the `NUMBER` range even into a `binary_double`. And on one question the two vendor
oracles disagree with **each other** — `getObject` on a `smallint` is an `Integer` to pgjdbc
and a `Short` to mssql-jdbc — where the specification breaks the tie.

Differences that remain are listed in the tests one at a time, and the two kinds are kept
apart on purpose: `allow(...)` is a place where two drivers may honestly disagree and seclume
has decided, with the reason; `knownDefect(...)` is a place where seclume is wrong and the fix
has not happened yet. Mixing them would turn the list into somewhere bugs go to be forgotten.

### Generated values, not hand-written ones

The same comparison runs over a generated corpus (`*PropertyTest`). E1 asked whether the two
drivers agree about the values somebody thought of; this asks the harder half — whether they
agree about the values nobody did. The distinction earns its keep: the worst fault E1 found was
a `bigint unsigned` at the top of its range, and no hand-written corpus contains
18446744073709551615 because nobody sits down and decides to try it.

Each type gets its **boundaries** first — a random draw almost never lands on `Integer.MIN_VALUE`
— and then draws around them. The text corpus carries a combining mark, a surrogate pair and a
right-to-left mark; the byte corpus carries a leading zero byte and deliberately invalid UTF-8.
`ValuesTest` asserts that all of those are still in there, because a corpus that quietly stops
searching stays green while it stops looking.

Everything comes from one seeded `Random`, and the seed is printed on every run and repeated in
the failure:

```bash
./mvnw -pl seclume-diff test -Dtest=MySqlPropertyTest -Dseclume.diff.seed=438376928460100
./mvnw -pl seclume-diff test -Dtest=PostgresPropertyTest -Dseclume.diff.rows=400
```

The first generated run found a ninth defect, of the same family as two of the eight above: on a
`datetime(6)` whose fractional part happens to be zero, MySQL sends `.000000` in the text
protocol and omits the field entirely in the binary one, so seclume answered
`00:00:00.000000` through a `Statement` and `00:00:00` through a `PreparedStatement` — the same
stored value, two strings. After the fix, three seeds at 400 rows are clean on both databases.

All four drivers have both runs. After the fixes above, three seeds at 400 rows are clean on
every one of them — roughly 19,000 value comparisons per database, through both protocols and
in both write directions.

That the generated run would still catch something was checked rather than assumed: putting the
Oracle character-set fault back turns `OraclePropertyTest` red with **218** findings where the
hand-written corpus produced two. A test suite that has never been shown to fail is a suite
nobody has measured.

## Sessions that break

`FaultInjectionTest` puts a proxy between each driver and its real server and then breaks the
connection part way through a working session. Three modes, one of them the control: relay
unchanged, relay one byte per write, and cut.

The property worth more than the rest is **a truncated stream must never look like a finished
one**. A driver that raises on a broken connection is merely correct; one that hands back the
rows it managed to read, with `next()` answering false as though that were the end, has
silently lost data — and the short answer goes into a report or a ledger and nobody finds out.
So the assertion is two-sided: raising is required, and ending quietly is forbidden.

Byte-at-a-time relaying is the other half. A reassembler that works only because the operating
system usually hands over a whole message at once fails under load, on a slow link, or behind
any proxy — where it gets blamed on the network.

**This test taught its author something before it tested anything.** The first version passed
on all four drivers and proved nothing: the cut landed during `executeQuery`, before a single
row had reached the application, so there was never a partial result to mis-report. It now
insists that rows arrived first, and getting them to arrive turned up the finding below.

### What a fetch size does, and where

`FetchSizeProbe` measures how many bytes cross the wire before the tenth row of a
twenty-thousand-row result, with `setFetchSize(50)` and autocommit off. The following
measurements describe the earlier implementation, before plain statements supported
fetching in blocks; they are not measurements of the current driver:

| | seclume | pgjdbc |
|---|---|---|
| `PreparedStatement` | 2 990 bytes | 2 957 bytes |
| `Statement` | **1 188 987 bytes** | 2 957 bytes |

The current PostgreSQL driver fetches rows in blocks for both `Statement` and
`PreparedStatement` when the fetch size is positive and autocommit is off. PostgreSQL
provides a row limit through the extended protocol, so `PgStatement` routes a plain
statement through that protocol under these conditions. It uses an unnamed statement
and portal and the same block-fetching code as a prepared statement, without keeping
a named prepared plan for reuse.

With a fetch size of zero or autocommit on, a plain statement continues to use the
simple protocol and collects the whole result. The portal needed for block fetching
must remain inside a transaction. The earlier difference from pgjdbc shown above
has therefore been addressed; updated byte counts require a new probe run.

## Servers that misbehave

`HandshakeFuzzTest` points each driver at a server that answers with bytes no real one would
send — lengths of 2^31-1 and -1 behind every plausible tag, frames cut off mid-header, and
noise — and then closes the connection, so a lying length is a lie rather than a wait.

It is the handshake that is fuzzed, deliberately. That is the part of each protocol that runs
**before any authentication**, so it is what anything able to answer on the port, or to stand
in the middle of the connection, reaches first with no credential at all. Four protocols
written from scratch means four parsers that had until now only ever met a server that behaved.

Passing is not "it works" — none of this input can work. It is failing the way a library
fails: a `SQLException`, which is what callers catch; promptly, so a bad length cannot hang
anyone; and with no `OutOfMemoryError`, which is what a length taken off the wire and handed
to an allocator produces.

It found one defect. An empty MySQL packet made the greeting parser run off the end of the
buffer and throw `IllegalStateException` — not a type any caller is written to handle, and
about nothing the caller did. `WireBuffer` now throws its own `Truncated` for a message that
stops early, and the MySQL handshake turns that into a `SQLException`. The separate type is
the point: catching `RuntimeException` at a protocol boundary would have hidden *our* bugs
inside "the peer sent nonsense", and our bugs are the ones worth finding. The other three
drivers were already clean.

No database and no password are needed — the drivers never get far enough to want one.

## The corpus: every way a server can be wrong

`HandshakeFuzzTest` above is a handful of hand-written hostile greetings. This is the same
idea taken to its end, and it lives in `seclume-tck`, package `space.seclume.tck.fuzz`.

`ByteCorpus` is given a few *plausible* server answers per protocol — a result set, a refusal,
a login that succeeds — and produces the ways each of them can be wrong: cut at every byte,
every length-shaped field replaced with a spoilt one, every byte replaced in turn with one of
a set chosen for this job (`00 01 5a 80 fb fc fd fe ff` — the four at the end are MySQL's
length-encoded markers, and adding them is what found a real defect that the first, narrower
set did not). Then messages spliced together, repeated, degenerate and pure rubbish.

Two sweeps per driver, and they ask different questions.

| | how it is driven | what is asserted |
|---|---|---|
| **decoders** | a session that `resume()`d a scripted transport | the failure is a `SQLException` a caller can act on, the session is closed if the SQLState says so, and neither the thread nor the heap goes with it |
| **login** | the handshake itself | **`SecretScope.open()` is back where it started** after every single case |

The second is the one that carries the exercise. A refused login is expected and
uninteresting; a scope still open is a password still in the process, on a path nobody wrote
a test for because nobody thought of it.

**How each driver is reached.** PostgreSQL and MySQL talk in the clear until the login is
done, so a script can be the whole server: `ScriptedTransportProvider` registers under the
name `scripted`, a test leaves a script for its thread, and `PgSession.open` connects to it
believing it is a socket. SQL Server and Oracle cannot be reached that way — TDS never
carries a password outside TLS, and Oracle's connect sequence would need most of a server
before the first credential moves — so their sweeps enter one layer lower, at
`Login7`/`LoginResponse` and `TtcFastAuth`/`TtcLogin` over a channel built with `over()`.
What is skipped in front of those calls holds nothing to protect.

**Two sizes, and both are needed.** Every build runs a deterministic sample of about 220
cases per seed set, which costs seconds. The whole corpus — tens of thousands of cases per
driver — runs under `-Pfuzz`, nightly:

```
./mvnw -Pfuzz test                  # the full corpus, no database needed
./mvnw test -Dseclume.fuzz.full=true -Dtest=OracleLoginFuzzTest
```

Three of the defects found so far were green in the sample and red in the full run. The
sample is there so a regression is caught in the build that caused it; the nightly is there
because the sample is not the corpus.

**Every sweep has a control.** A run in which no script ever reached the driver — a wrong
transport name, a seed the reader rejects at its first byte — would "pass" every case by
failing identically, and the report would look the same. So each class also asserts that the
unspoilt seed gets all the way through and does what it says: a login that logs in, a refusal
that comes back as 28000 carrying the server's own words.

No database and no password are needed for any of it.

**seclume's own TLS client is searched the same way**, coverage-guided every night with the
four decoders, in four places:

| Target | What the input controls | What must hold |
|---|---|---|
| `ServerHelloFuzzTest#aHostileServerHello…` | everything before the key: records, ServerHello or HelloRetryRequest, alerts | an `IOException`, nothing else |
| `ServerHelloFuzzTest#aHostileEncryptedFlight…` | the encrypted flight, by a server that holds the key (`EncryptedFlight`) | no connection to a server nobody authenticated |
| `TlsRecordFuzzTest#recordsAfterTheHandshake` | the records after it, sealed under the application key: data, alerts, KeyUpdate, NewSessionTicket, unknown types, a key rotated without a KeyUpdate (`PostHandshakeRecords`) | an `IOException` or the end of the stream, no spinning - and what the application receives is exactly a prefix of the data records, never a byte of anything else |
| `TlsRecordFuzzTest#aFrozenConnection` | a connection's written-down state with a right checksum and every field chosen (`FrozenConnections`) | an `IllegalArgumentException`, and a rebuilt key never wraps its sequence number |

The last one found a defect on its first run, 30.09.2026: a frozen connection could carry
the last sequence number, 2^64 - 1, and after one record the key went on at 0 - a repeated
nonce under the same AES-GCM key. `decode` now refuses sequence numbers of 2^63 and more, and
a key refuses its last number rather than use it (RFC 8446 section 5.3: rekey or close, never
wrap). The deterministic samples of all four run in every build (`EncryptedFlightSampleTest`,
`TlsRecordFuzzSampleTest`), each with a control that shows the harness reaches what it is for.

## The caller in the wrong order

The corpus above asks what happens when the server is wrong. `MisuseContract`
(`seclume-tck`, package `space.seclume.tck.misuse`) asks the other half, and it is the half
that happens in production every day: a column read before `next()`, a `commit()` with no
transaction open, a result set whose statement somebody else closed, a `cancel()` from a
timeout thread that arrives after the query already finished.

Twenty-seven such calls, the same list for all four drivers, each against a **real** server —
which is the point. A scripted server cannot tell whether the stream is still in step; it
answers whatever the script says next either way. So after every case the connection is asked
for a row, and it has to produce one. That is the requirement that matters: a driver which
writes a request it should have refused has put a byte on the wire that the *next* answer
will be read against, and the failure then surfaces three calls later in code that did
nothing wrong.

Three outcomes are allowed, and each case names the one it expects:

| | |
|---|---|
| `REFUSED` | a `SQLException` — not an `IllegalStateException`, not an `ArrayIndexOutOfBoundsException`. The caller's `catch` is written against the JDBC signature |
| `ACCEPTED` | completes. Closing twice, `getMoreResults()` before anything ran — the calls a `finally` block makes, and a driver that throws on them turns a clean shutdown into a stack trace |
| `ACCEPTED_OR_DECLINED` | either, where JDBC lets a driver say `SQLFeatureNotSupportedException`. Declining is an answer; failing some other way is not |

It found six defects on its first run across the four drivers, all of them shared or nearly
so: two drivers threw `IllegalArgumentException` for a parameter index of 0, all four
accepted `executeUpdate` on a `select` and a negative `isValid` timeout, and Oracle allowed
`commit()`, `rollback()` and `setSavepoint()` while auto-commit was on — which PostgreSQL had
refused since the beginning. The last one is the kind of difference that only appears when
the same application is pointed at two of these drivers in turn.

`LocalCancelTest` then asks the question the contract cannot: **does `cancel()` stop
anything.** A driver satisfies "harmless when nothing is running" by doing nothing at all,
and a query timeout is then a promise nobody keeps. So a long statement is started on one
thread, cancelled from another, and three things are checked — that it ends early, that it
ends the way that protocol ends a cancelled statement, and that **the connection still works
afterwards**, which is asked by running `select 42` on it and requiring 42.

One per driver, and the four differ in ways worth knowing:

| | the statement | the outcome |
|---|---|---|
| PostgreSQL | `select pg_sleep(30)` | fails with `57014` |
| MySQL | `select sleep(30)` | **succeeds**, returning 1 instead of 0 — a killed `SLEEP()` is not an error in MySQL, so code written against PostgreSQL's behaviour will silently accept a partial answer here |
| SQL Server | `waitfor delay '00:00:30'` | fails with `HY008` |
| Oracle | a cross join over `ALL_OBJECTS` | fails with `ORA-01013` |

**The Oracle row cost an afternoon and the lesson is about test statements, not protocols.**
The first version used `dbms_session.sleep(30)`, and it never stopped. That looked exactly
like a cancellation that did not work, and the break mechanism was rewritten twice on the
strength of it — first with an in-band MARKER packet, then with TCP urgent data. The urgent
byte was genuinely needed. But `dbms_session.sleep` is **not interruptible**: the break
arrives, the server takes it, and the sleep runs to its end regardless. A CPU-bound query
checks for a break while it runs; a sleeping one does not. A `CONNECT BY` long enough to last
thirty seconds runs out of memory first (ORA-30009), which is why it is a cross join.

`LocalQueryTimeoutTest` is the layer above, one per driver. `setQueryTimeout` used to refuse
every non-zero value — accepting a limit the driver could not enforce would have been a lie —
and now it enforces one. Four questions each: that an overrunning statement is stopped in
about the time asked for rather than in its own; that it arrives as `SQLTimeoutException`
whatever the protocol reported, because a retry is written against the JDBC type and not
against four vendor codes; that **the connection survives its own timeout**, which in a pool
is the difference between a slow query and a lost connection; and that a statement finishing
well inside its limit is left entirely alone, checked by running five of them and then waiting
past the deadline to see whether a leaked timer reaches the next one.

## The rule that is checked in the source

Two tests read the production source of **every** module rather than running anything.
Both exist for the same reason: they pin down a property that is lost by writing one line,
and that every functional test keeps passing while it is lost.

- `ForbiddenApiTest` - no `new String(`, no `char[]`, no JCA, no heap buffer on a path a
  secret takes. Where a construct demonstrably touches no secret, the line carries
  `// seclume-allow: <reason>`, so every exception is visible and justified rather than the
  rule being watered down.
- `NoStatementTextInMessagesTest` - no SQL text in an exception message. `QueryFingerprint`
  was written because the statement text must not be recorded, and the JFR events obeyed that
  from the start; the **exception messages did not**, in twenty-seven places across five
  modules. An exception message is the more certain of the two to be logged.

Both have a control: the rule is shown to be capable of failing. A source check that can only
pass is decoration.

## A conflict made on purpose

`RetryClassificationTest` needs no server: whether a failure is worth retrying is a decision
about exceptions, and the two ways of getting it wrong — too narrow, so a deadlock reaches a
user who did nothing; too wide, so a dead connection is retried on itself — are both decided
there.

`LocalRetryTest` is the other half, and it has the same shape as everything else here: a
**negative control first**. Two transactions read each other's row and write their own under
`serializable`, which is the textbook write skew, and they meet at a barrier between the read
and the write so the conflict is certain rather than likely. Run without the retry, one of
them has to fail with `40001` — if that ever stops happening, every assertion about the retry
becomes meaningless, because the two transactions would no longer be in conflict. Run with
it, both get through, the block has to have run more than twice, and the sum of the two rows
has to be exactly 2: each transaction landed once, not zero times and not twice.

A third case checks the other direction: a duplicate key is run **once** and not three times.

## The TLS client against TLS-Anvil

`.github/workflows/tls-anvil.yml` runs seclume's own TLS 1.3 client against
[TLS-Anvil](https://tls-anvil.com) (Ruhr University Bochum, Paderborn University, Hackmanit;
Apache-2.0). TLS-Anvil plays the server and runs several hundred tests derived from RFC 8446 -
reordered, repeated and malformed messages, wrong extensions and alerts, bad signatures - each
in many combinations, and judges what the client does. It is built from its source at a pinned
commit; `seclume-tls-anvil` is the client it drives, one connection per trigger.

It runs weekly, by hand, and on pull requests that touch `tls/` or `crypto/`, and takes the
better part of an hour. The results are the job summary, a comment on the pull request, and an
artifact. `tls-anvil/expected-results-default.json` and `-tls12.json`, one per offer, are the
baseline, and every test is held to its result there. Worse turns the run red: strictly to
conceptually succeeded, succeeded to partially or fully failed, partially to fully failed, a
new test that does not strictly succeed, and a test that ran and is now disabled or gone - a
test that no longer checks anything is how a dropped feature would hide a broken one. Better
is only a note in the summary, but the baseline should follow, or a later fall back to the old
result would pass unnoticed. A missing baseline file is red, not a run that reports only. The
baselines were taken on 21.10.2026 from a run that six runs in a row had matched test for test
(437 tests per offer, no result changing between runs) and still matched on 28.11.2026, so a
red run means a change and not noise. `python3 -m unittest discover -s tls-anvil` tests the
comparison itself, in the `core` job of every pull request.

To update a baseline after a reviewed change of behaviour, or when the summary asks for it:
download the run's `tls-anvil-results-<offer>` artifact
(`gh run download <run id> --repo Seclume/seclume -n tls-anvil-results-<offer>`), copy its
`anvil-out/actual-results.json` over `tls-anvil/expected-results-<offer>.json`, and read the
diff - every line that moves is a test whose result changed. The job writes that file with
the old baseline's `_accepted` notes carried over; a result that is accepted although it
fails gets its reason there, and the `CommittedBaselinesTest` in `tls-anvil/test_summarize.py`
fails if a failing result has none.

One result is expected to fail and says nothing about the client:
`Fragmentation.recordFragmentationSupported` (TLS 1.2 offer). It relies on the scanner's
`SUPPORTS_RECORD_FRAGMENTATION`, and the scanner's probe runs a handshake template without a
ServerKeyExchange. The client offers ECDHE only, so it refuses the template already at the full
record size of 16384 ("ServerHelloDone where ServerKeyExchange was due" in the client log), and
the smaller sizes are never tried. `HandshakeFragmentationTest` checks the property itself: the
server's handshake records are cut into pieces of 50 and of 1 byte, for TLS 1.2 and 1.3, and the
handshake completes.

The client runs without a trust store, because TLS-Anvil makes its certificates up per test:
what is measured is how the protocol is handled. How certificates are trusted is the JDK's
PKIX and is tested in `CertificateTrustTest` and `HostnameMatchTest`.

## The drivers on our own TLS

`LocalOwnTlsStackTest` (PostgreSQL) and `LocalMyOwnTlsStackTest` (MySQL) run the same login,
the same query and the same certificate refusal over `tlsStack=seclume` instead of the JDK's
`SSLEngine`. Both need the TLS server on the address the properties above name — PostgreSQL on
its TLS port, MySQL on the certificate it generates for itself at first start.

The default stack is checked twice over. `TlsVersionRefusedTest` in the core reaches a JDK
server held to TLS 1.2 on the own stack and sends data both ways, shows the same server refusing
a client kept to TLS 1.3, and runs the own stack against servers that refuse it (a foreign group,
a listener that hangs up) and against one whose certificate is untrusted, which must not count
as a refusal. `Tls12ServerHelloTest` holds the TLS 1.2 profile to its rules (extended master
secret, secure renegotiation, the downgrade marker, the suites).

### No mode falls back

`TlsNeverFallsBackTest` (PostgreSQL and MySQL, no server needed) holds every TLS mode, over both
stacks, against a fake server that makes TLS fail in each way it can be made to: it says it has none,
it says yes and sends bytes that are not TLS, it hangs up in the handshake, it sends a fatal
alert, or it finishes the handshake with a certificate `verify-full` must refuse (self-signed;
from a trusted CA for another host; from it and expired). A refusal has to be SQLSTATE 08 and
leave no trace of the login: the server is checked for a startup message in the clear and for
a second connection, the password source for a read and `SecretScope.open()` for a scope left
open. `tls=prefer` against a server without TLS goes on in the clear - the one documented case,
checked so that it stays the only one. Removing the `require` check, carrying on after a failed
handshake, or not verifying under `verify-full` each turns it red, in either driver. The
servers after their yes are `space.seclume.tck.HostileTls`. SQL Server's test holds TDS 7.4 to
sending nothing more to a server whose PRELOGIN refuses encryption, and TDS 8.0 to the same
seven servers with and without `trustServerCertificate`; Oracle's holds TCPS to them under
`require` and `verify-full`. Each test also checks that the client sent a ClientHello where one
belonged, not its login in the clear (`HostileTls.lastPlaintext`).

### Servers held to TLS 1.2

The TLS 1.2 profile is proven against real servers that cannot speak anything newer. Each is
optional; without it the test skips.

| Server | How it is held to TLS 1.2 | Test |
|---|---|---|
| PostgreSQL | `-c ssl=on -c ssl_max_protocol_version=TLSv1.2` (`seclume.pgtls12.host` / `.port`, default 5439, password in `.local-pgtls-password`) | `LocalTlsStackAutoTest` |
| MySQL 8.4 | `--tls-version=TLSv1.2` (`seclume.mytls12.host` / `.port`, default 127.0.0.1:3310, password in `.local-mytls12-password`) | `LocalMyTls12Test`, with a heap dump: the full `caching_sha2_password` login sends the password inside TLS |
| SQL Server | the default `tds=7.4` is TLS 1.2 by construction; for `tds=8.0`, `network.tlsprotocols = 1.2` in `mssql.conf` | the ordinary SQL Server suite |
| Oracle | `SSL_VERSION = 1.2` in `listener.ora` and `sqlnet.ora` of the TCPS listener below | `LocalOracleTlsTest` |

Two details in there are worth knowing before changing them.

**The stack has to be named in what it reports.** Both stacks negotiate TLS 1.3 with the same
cipher suite against the same server, so an assertion on `TLSv1.3` proves encryption and
nothing about who provided it. `SeclumeTls` therefore appends `(seclume)` to its description
and the tests assert on that. Take it away and the tests keep passing while the feature is
gone — which is exactly what happened on the first run: `Settings.at(...)`, which rebuilds the
settings for the chosen host, silently dropped the new component, so every connection fell
back to JSSE and every assertion still held.

**The MySQL login is itself the proof.** Without `allowPublicKeyRetrieval`, `caching_sha2_password`
only sends the password over a channel the server considers encrypted. A test that logs in at
all has already shown more than any assertion in the file.

Oracle is wired the same way and has no test here, because these machines run no TCPS
listener. SQL Server cannot use this stack at all: its handshake lives inside TDS packets and
is TLS 1.2 by construction.

## The client certificate, and what proves it arrives

Three test classes, each answering a different question, and none of them overlapping:

- **`MutualTlsTest`** (core) — does the certificate work? A JSSE server with
  `needClientAuth` builds the transcript itself and verifies our `CertificateVerify`, so a
  signature over the wrong bytes ends as a refused handshake rather than as a test agreeing
  with itself. Two of its cases go through `TlsLayers`, which is the path a driver takes.
- **`ClientIdentitiesTest`** (core) — do two settings build one? And, more to the point, does
  asking twice give back the **same** identity: building a second would load the private key
  into native memory a second time with nobody to release it.
- **`ClientCertificateWiringTest`** (PostgreSQL, MySQL, Oracle) — does it survive the journey?
  URL to settings, settings to the chosen host, settings to the handshake.

That third one needs no key and no certificate file, which is what makes it cheap enough to
have in all three drivers:

- a URL naming `clientCert` without `clientKey-provider` is refused, and the complaint comes
  before anything is read — so the assertion proves the URL reaches the identity builder;
- a stand-in identity that cannot sign is carried through `Settings.at(...)` — the method that
  rebuilds the record for the chosen host, and the one that silently dropped `tlsStack` when
  that was added;
- and `tlsStack=jsse` with an identity is refused **inside the handshake step**, after the
  server has agreed to TLS. A driver that lost the identity earlier would connect happily, so
  the refusal is the proof that it travelled the whole way.

Each of those was checked by breaking it: removing the identity from `at(...)` and from
`startTls` turns two of the four red, which is the only way to know a wiring test is wired.

## The events, and the one assertion that matters in them

Two test classes, and only one of them is about whether the feature works.

`QueryFingerprintTest` has twelve cases, and eleven of them are readability: does the shape
survive, do two executions of one statement group, does `in (?, ?, ?)` collapse. The twelfth
is the point - a marker planted in every literal position of every quoting form of every
dialect, asserted not to come out the other end. The list of forms **is** the test: a quoting
form added to the fingerprinter without being added there is how the property quietly stops
holding.

`JfrEventsTest` records real events against a real PostgreSQL and then walks **every field of
every event** looking for the marker, rather than checking the fields it expects to be
dangerous. The fields somebody adds later are exactly the ones nobody would remember to
check, and that is the case the walk is for.

Both were verified by breaking them: putting the raw SQL into the event, and stopping the
fingerprinter from skipping quoted runs, each turns its own test red with the value printed
in the failure message.

**Why the second one is worth its weight.** A recording is written to a file, kept for weeks
and handed to whoever is debugging. That is a longer life and a wider audience than a heap
dump - so a value reaching a JFR event is worse than one reaching the heap, and the heap is
what this whole library is about.

## Closing out the security goal

Three pieces landed together and each is tested in a different place, which is worth knowing
before looking for them.

**ALPN and TDS 8.0.** `AlpnTest` in the core runs both TLS stacks against a JSSE server that
selects `tds/8.0`, and — the case that matters — against one that selects nothing. A client
that offers a protocol and is answered with silence must refuse, because the alternative
failure is not an error but a **hang**, each side waiting for the other. Both stacks are
checked, because a check on one would pass while the other quietly carried on.

`LocalTds8Test` is the end-to-end half and **skips on the machines here**. Strict encryption
needs a certificate provisioned through `mssql-conf` (`network.tlscert`, `network.tlskey`);
the certificate a container generates for itself serves the nested 7.4 handshake and not this
one. The test asks the server with a plain `SSLSocket` first, so the skip says what is
missing rather than reporting a driver fault. What still runs there: 7.4 is unchanged and
still the default, the option parsing, and that a client certificate reaches the URL layer.

**The AWS session token.** `CanonicalRequestTest` checks the builder against the string
concatenation it replaces — the old way is the oracle, because anything else would be the
class agreeing with itself — and that closing wipes. `CloudVaultProvidersTest` gained two
cases: one with a token, one without. The expected `Authorization` is recomputed
independently and compared, which is the only assertion that can tell "signed" from merely
"sent": a signature over a canonical request one character out is a perfectly well-formed
signature that AWS rejects with nothing useful in the answer.

**The without-a-token case earned its place immediately.** Both cases failed on the first
run, and because the control covers the unchanged path it was clear within a minute that the
test's reconstruction was wrong rather than the provider: `SecretFetch` sends `Host` without
the port, and the signature has to match what goes on the wire.

Each of the three was verified by breaking it — the ALPN extension removed from the
ClientHello, the token left out of the canonical request while still being sent, the quoted
runs no longer skipped — and each turned its own test red.

## TDS 8.0: a second SQL Server, and why

`LocalTds8Test` runs against a **separate container on port 1435**, not the shared fixture,
and the reason is the finding that cost the afternoon:

**SQL Server 2022 on Linux does not accept strict encryption.** Whatever certificate it is
given it refuses a TLS-first connection on 1433 and writes:

```
Error: 17821 - A valid TLS certificate is not configured to accept strict
(TDS 8.0 and above) connections. The connection has been closed.
```

**SQL Server 2025 accepts it immediately**, with the same certificate, the same
configuration and no further coaxing - TLS 1.3, ALPN `tds/8.0`.

That is worth the eight experiments it took, because every one of them looked like a
certificate problem and none of them was. What was tried on 2022, each verified rather than
assumed: a certificate provisioned through `mssql-conf` (loads, strict still refuses); a leaf
certificate rather than the `CA:TRUE` one `openssl req -x509` makes by default; a certificate
whose SAN matches the container's own hostname; a certificate signed by a CA installed in the
container's trust store; the private key as PKCS#8 and as PKCS#1; `network.forceencryption 1`;
the configuration written **before** the first start rather than after; and a fresh container
rather than the running one. All eight: error 17821.

**The measurement that should have come first:** Microsoft's own `mssql-jdbc` with
`encrypt=strict` fails against 2022 identically and works against 2025. Thirty seconds, and
it settles whose problem it is. Two of the eight experiments were also outright mistakes worth
remembering - the key under `/etc/ssl/private`, which is `drwx------ root` and which the
server (uid 10001) cannot traverse, so it shuts down with error 49940; and `network.tlsprotocols`,
which only accepts 1.0, 1.1 and 1.2 - it does not enable strict encryption, but on 2025 it does
limit it: with `tlsprotocols = 1.2` a strict connection is TLS 1.2, which is how the TLS 1.2
profile is tested against it.

### Bringing the second server up

```
cd <a directory for this>
# a leaf certificate - CA:FALSE matters, openssl req -x509 does not do it by default
openssl req -x509 -nodes -newkey rsa:2048 -days 730 -keyout mssql.key -out mssql.pem   -subj '/CN=tds8host'   -addext 'basicConstraints=critical,CA:FALSE'   -addext 'subjectAltName=DNS:tds8host,DNS:localhost,IP:<this host>,IP:127.0.0.1'   -addext 'extendedKeyUsage=serverAuth'   -addext 'keyUsage=critical,digitalSignature,keyEncipherment'
mkdir -p certs && mv mssql.pem mssql.key certs/
printf '[network]
tlscert = /certs/mssql.pem
tlskey = /certs/mssql.key
' > certs/mssql.conf
# the server runs as uid 10001 and has to be able to read them
chown -R 10001:10001 certs && chmod 644 certs/mssql.pem certs/mssql.conf && chmod 600 certs/mssql.key

# the same SA password the rest of the suite uses, so one password file serves both
printf 'ACCEPT_EULA=Y
MSSQL_PID=Developer
MSSQL_SA_PASSWORD=%s
' "$(cat .local-mssql-password)" > env
chmod 600 env

# MSSQL_TLS_CERT is not a thing; the configuration has to be in place before sqlservr starts,
# which is what the entrypoint does here
podman run -d --name seclume-mssql8 --hostname tds8host --env-file env   -p 1435:1433 -v "$PWD/certs:/certs:Z,ro"   --entrypoint /bin/bash mcr.microsoft.com/mssql/server:2025-latest   -c 'mkdir -p /var/opt/mssql && cp /certs/mssql.conf /var/opt/mssql/mssql.conf       && exec /opt/mssql/bin/sqlservr'
```

`-Dseclume.mssql8.port=` moves it; without a server the three strict cases skip, and the skip
message names what is missing rather than reporting a driver fault. The test asks with a plain
`SSLSocket` before anything else, so that distinction is never guesswork.

The 7.4 case in that class runs against the same 2025 server, which is deliberate: it shows
the old nesting still works there, so `tds=8.0` is a choice and not a migration.

## Oracle with Native Network Encryption

`LocalOracleNneTest` needs a listener that **requires** Oracle's native encryption and
checksums. `seclume-oracle/proof/nne.sh up` starts Oracle Free 23 on port 1525 and adds
`SQLNET.ENCRYPTION_SERVER` and `SQLNET.CRYPTO_CHECKSUM_SERVER = REQUIRED` (AES256, SHA256) to
its `sqlnet.ora`. It writes the app user's password to a file on that machine; copy that
file unread to `.local-ora-nne-password`. Point the test at the host with
`-Dseclume.oracle.nne.host=...`. `nne.sh down` removes the container and shreds the files.
One case also uses the ordinary Oracle fixture, to show that `required` encrypts against a
listener at its defaults.

**Oracle Kerberos** has its own fixture, all of it in containers on one network:
`seclume-oracle/proof/kerberos.sh up` starts an MIT KDC, an Oracle Free with
`SQLNET.AUTHENTICATION_SERVICES = (KERBEROS5)` and a keytab, a database user identified
externally as `alice@SECLUME.TEST`, and a client with MIT Kerberos.
`kerberos.sh run <dir with seclume-core.jar and seclume-oracle.jar> [URL options]` runs
`KerberosProof` with a ticket for alice and then without one; `nativeEncryption=required` as
the option adds encryption. `kerberos.sh down` removes everything.

**Oracle NTS** exists only on a database server running Windows, so its fixture is a VM:
`seclume-oracle/proof/nts.sh up <dir with the two jars>` starts a Windows Server 2022 VM
(`dockurr/windows`, needs `/dev/kvm` and about 40 GB of disk - it lives under `/home`, not
`/tmp`) with Oracle Database Free for Windows, installed unattended. Inside, `nts/setup.ps1`
creates the database user for the local Windows user `seclume` and a second Windows user the
database does not know; `nts/proof.ps1` logs in with `NtsProof` as `seclume` - as it comes,
with `nativeEncryption=required` and with `off` - and as the stranger. `nts.sh wait` prints
the result after about 20 minutes, `nts.sh run <dir>` runs it again with new jars, and
`nts.sh down` removes the VM and its disk.

## Oracle over TCPS

`LocalOracleTlsTest` needs a **TCPS listener**, which the ordinary fixture has not got, so it
runs against a second container on port 2484. Oracle is unlike PostgreSQL and MySQL here:
there is nothing to negotiate. A TCPS listener expects the handshake as the first thing on
the socket and never speaks the protocol in the clear; a TCP listener never speaks TLS. So
there is no way to test this without a second listener, and until there was one the Oracle
TLS path was written the same way as the other two and unproven.

**It was unproven and it was broken**, which is the argument for building fixtures rather
than reasoning about them. Two defects, both reachable only over TCPS:

1. The listener answers the first `CONNECT` with **`RESEND`**, and the driver treated that as
   a failure. It is the ordinary course of events there - the listener's own log says
   `establish * FREEPDB1 * 0`, a success - and it means the socket has been handed to a
   server process.
2. That server process brings up **a TLS session of its own**. Resending the packet through
   the old one gets a plaintext fatal alert, because the new peer is waiting for a
   ClientHello and is being sent application data.

The two wrong readings each fail in a way that names itself, and both were tried: resending
without a new handshake gives the alert; opening a fresh TCP connection gives `RESEND` again,
because a new connection starts at the listener. The fix is a second handshake on the same
socket and then the same `CONNECT` again.

A third thing fell out of it. Replacing the TLS layer on a live socket needs a **release that
does not close the transport**: `SSLEngine` never owned the socket, our own `TlsConnection`
does, and `close()` on it took the socket down under the successor's ClientHello. Hence
`TlsLayer.discard()`.

**The measurement that pointed at all of this:** Oracle's own `ojdbc` connects to the same
listener without complaint. One probe, and it says the listener is fine and the driver is not
- the same thirty seconds that settled the SQL Server question in the other direction.

### Bringing the TCPS listener up

The slim image has neither a JRE nor the Oracle PKI libraries, so `orapki` cannot run in it,
and Oracle will not read an OpenSSL wallet - it wants an auto-login `cwallet.sso`, which only
`orapki` writes. The way round is to fetch the PKI jar, which is on Maven Central and is one
file:

```
podman run -d --name seclume-ora-tcps -p 1522:1521 -p 2484:2484   -e ORACLE_PASSWORD="$ADMIN" -e APP_USER=seclume_test -e APP_USER_PASSWORD="$PW"   gvenzl/oracle-free:23-slim
# wait for "DATABASE IS READY TO USE!"

podman exec -u 0 seclume-ora-tcps microdnf install -y java-17-openjdk-headless
curl -sSfLO https://repo1.maven.org/maven2/com/oracle/database/security/oraclepki/23.26.3.0.0/oraclepki-23.26.3.0.0.jar
podman cp oraclepki-23.26.3.0.0.jar seclume-ora-tcps:/tmp/oraclepki.jar

podman exec seclume-ora-tcps bash -c '
  J=/usr/lib/jvm/jre/bin/java; P=/tmp/oraclepki.jar
  C=oracle.security.pki.textui.OraclePKITextUI
  mkdir -p /opt/oracle/wallet
  $J -cp $P $C wallet create -wallet /opt/oracle/wallet -pwd "'"$ADMIN"'" -auto_login
  $J -cp $P $C wallet add -wallet /opt/oracle/wallet -pwd "'"$ADMIN"'"      -dn "CN=oratcps" -keysize 2048 -self_signed -validity 730'
podman exec -u 0 seclume-ora-tcps chown -R oracle:oinstall /opt/oracle/wallet
```

Then `listener.ora` and `sqlnet.ora` in `$ORACLE_HOME/network/admin`:

```
LISTENER =
  (DESCRIPTION_LIST =
    (DESCRIPTION = (ADDRESS = (PROTOCOL = TCP)(HOST = 0.0.0.0)(PORT = 1521)))
    (DESCRIPTION = (ADDRESS = (PROTOCOL = TCPS)(HOST = 0.0.0.0)(PORT = 2484)))
  )
WALLET_LOCATION =
  (SOURCE = (METHOD = FILE)(METHOD_DATA = (DIRECTORY = /opt/oracle/wallet)))
SSL_CLIENT_AUTHENTICATION = FALSE
```

`lsnrctl stop && lsnrctl start`, then `alter system register;` as sysdba so the services show
up. `-Dseclume.oracle.tcps.port=` moves it; without a listener the class skips and says so.

## Proving the promises, not only the paths

The tests above check that the code does what it should. These check the promises seclume
makes, each with a negative control: the same check run against something deliberately
broken has to fail, or a green run only means that the check cannot see.

**The pool, as a state machine.** `PoolStateMachineTest` drives a pool through random,
reproducible sequences: borrows, returns, statements left open, broken connections, resets
answered late or refused, suspend and resume. After every step it checks that no connection
is lent while its reset is unconfirmed, that one whose reset was refused is never lent again,
that none is lent twice at once, that `activeCount()` matches the handles held, and that
closing the pool closes everything. `ConcurrentPoolStateMachineTest` does the same with four
borrowers and a thread answering and refusing resets, and closes the pool mid-run. A failure
names the seed. Controls: reading no reset answer before lending fails 150 of 150 sequences;
ignoring a refused reset fails 109 of 150; closing a session under a borrower reading its
reset answer fails 160 of 200 concurrent ones. The CI runs 150 and 25 sequences, the nightly
fuzz job 20 000 and 2 000.

**No password anywhere in the process.** `ProcessMemoryTest` (Linux) starts a second JVM
that logs in to PostgreSQL over TLS with SCRAM, runs a query, and then waits while this test
reads every readable region of its memory through `/proc/<pid>/mem` - heap, native memory,
OpenSSL's allocations, stacks, about 400 MB - and searches it for the password in UTF-8 and
UTF-16. With the connections closed and with one still open, it finds nothing. Control: a
child that keeps the password as a `String` is found. The CI's PostgreSQL job runs it
against a server with TLS of its own and fails if it was skipped.

**An APM agent in the process.** Agents like OpenTelemetry's instrument JDBC by rewriting
bytecode and record what passes through it. `ApmAgentHeapDumpTest` starts a JVM with the
real OpenTelemetry Java agent, has it export every span, logs in to PostgreSQL six times and
runs prepared statements, then searches a heap dump for the password: nothing. The test
fails, rather than passing quietly, if the agent produced no JDBC span - an agent that did
not run proves nothing. Control: a probe that reads the password into a `String` is found.

**The own TLS against other people's.** `TlsInteropTest` connects to servers started by
`tls-interop/run.sh`: OpenSSL, GnuTLS, Go's crypto/tls, rustls and the JDK's JSSE, TLS 1.3
and 1.2, ECDSA and RSA keys, P-256, P-384 (a HelloRetryRequest), X25519 and, with OpenSSL 3.5,
X25519MLKEM768 - each handshake verified against a CA, not pinned. And servers that must be
refused, each for its own reason: an expired certificate, the wrong name, a stranger's CA,
TLS 1.1, static RSA, CBC, ChaCha20 only. The `tls-interop` workflow runs it weekly and on
every change to the TLS code, and fails if an implementation is missing - the post-quantum
group in a Fedora container of its own, since the Ubuntu runner's OpenSSL 3.0 has no ML-KEM.

**Constant time.** `ConstantTimeLeakageTest` times what handles secrets the way dudect does:
two classes of input interleaved at random, prepared outside the clock in the same memory,
the slowest samples cropped, Welch's t-test between them, a leak beyond |t| = 4.5. Measured:
`ConstantTime.equals` (the SCRAM server proof, TLS Finished) for a difference in the first
against the last byte, the Java AES-GCM refusing a tag forged in its first against its last
byte, and the Java AES on a fixed against random blocks. Control: a comparison that returns
at the first difference reaches |t| around 1 500. Too noisy for every build, so it runs with
`-Dseclume.constantTime=true` and in the nightly fuzz job. Its first versions found three
leaks, all of them in the test: random input made while the clock ran, two buffers at two
addresses, and a store to one cache line or another just before the measurement. On a shared
runner a neighbour's burst is a t beyond 4.5 too - the nightly job failed on two of four nights
in its first week - so each measurement takes up to three rounds, each with its own order of
the classes: code leaks when every round says so, the control has to be seen in one; every
round's t is in the message (`ConstantTimeVerdictTest` checks the rule without timing
anything). A failing test of any nightly job is an annotation on the run
(`surefire_errors.py`), so the message is readable without the log.

**A fresh Oracle session on the same connection.** `LocalLogInAgainTest` sets every kind of
state an Oracle session carries - client identifier, application context, package variable,
NLS, current schema, roles, temporary table rows - and checks each at its default after the
pool's reset, a logoff and login on the same connection; and that an open transaction is
rolled back, not committed by the logoff.

**The tests themselves, by mutation.** PIT puts one small fault at a time into the code
(a comparison flipped, a call left out, a constant changed) and the tests have to fail on
each. A fault that survives marks a line the tests run without checking what it does. Not
part of a build, a package at a time:

```bash
./mvnw -Pmutation -pl seclume-core test-compile org.pitest:pitest-maven:mutationCoverage \
    -DtargetClasses='space.seclume.crypto.*' -DtargetTests='space.seclume.crypto.*'
```

The report lands in `target/pit-reports`. Tests that need a server skip there too, so their
code counts as untested. Read the survivors, not only the score. Its first run made one test
sharper: the OpenSSH key reader was checked only for producing something (46 % of mutants
killed). Now `KeyFilesFuzzTest` reads what `ssh-keygen` writes (Ed25519, ECDSA P-256 and
P-521, RSA), signs with the converted key and verifies with the public key `ssh-keygen` wrote,
and compares RSA byte for byte with `ssh-keygen -m PKCS8`. That last check is needed because
the JDK signs correctly even with wrong CRT values: it checks the result and falls back. That
brought the score to 90 %; most of the rest change nothing that can be observed.

Where it stands (21.10.2026, Windows; Linux adds the OpenSSL paths): `tls` 82 % of 2206
mutants killed, 91 % of those the tests reach; `crypto` 66 % and 88 %; `secret` 58 % and 76 %,
most of the gap in cloud and keyring paths no local test reaches. The second round raised
`NativePbkdf2` and `RsaPublicKey` from 39 % to 88 %. The PBKDF2 test had assumed the native
path away when it answered no, so a broken one only made the test skip. It now has to be taken
where OpenSSL or CNG offers it (CNG leaves SHA-384 and SHA-512 to the Java code on purpose).
`EnvFileModelTest` checks the env-file reader against a model written with strings, over 3000
random files, and `SecretWatchTest` checks that an unreadable source is logged once and its
return once, not at every tick.

**The native PBKDF2 against the own.** `NativePbkdf2Test` derives the same keys through
OpenSSL or CNG and through seclume's own code, for SHA-1, SHA-256, SHA-384 and SHA-512, one
round and 4096, shorter and longer than one hash.

## What needs a server

Every test class whose name begins with `Local`, plus the Spring Data suite. They look for two
things and skip unless both are there:

- **a password file** beside the project, one per database;
- **a server** answering on the address they were told about.

Nothing is read out of those files by the tests. The path goes into the driver's configuration
and the driver fetches the secret straight into native memory — the same path an application
uses, which is the point of the library.

**Redis** (`seclume-messaging`, `LocalRedisTest` for Jedis, `LocalLettuceTest` for Lettuce) runs
only when `seclume.redis.host` is set.
`seclume-messaging/proof/redis/redis.sh up <address>` starts Redis 8 with an ACL user `orders`, a plain
port (16379) and a TLS 1.3 port (16380) with a certificate from a CA of its own. Copy its
`password` and `ca.pem` unread to `.local-redis-password` and `.local-redis-ca.pem`.

**Kafka** (`seclume-messaging`, `LocalKafkaScramTest`, `LocalKafkaSaslSslTest`) runs only when
`seclume.kafka.host` is set. `seclume-messaging/proof/kafka/broker.sh up <address>` starts a single KRaft
broker: SASL_PLAINTEXT on 19092 with SCRAM-SHA-256 and SCRAM-SHA-512, and SASL_SSL on 19093
(TLS 1.3, a certificate from a CA of its own) with SCRAM, PLAIN and OAUTHBEARER. It writes a
random password for the user `orders`, an unsigned token for OAUTHBEARER, and the CA to files on
the broker's machine. Copy them unread to `.local-kafka-password`, `.local-kafka-token` and
`.local-kafka-ca.pem`. `broker.sh down` removes the broker and shreds the files.

Both have a control, run on its own: `-Dseclume.kafka.control=true` and
`-Dseclume.redis.control=true` log in the vendor's way, and the heap search has to find the
password.

## The four databases

Any container runtime will do; `docker` and `podman` take the same arguments here. Choose your
own passwords and write each one into the file named beside it.

```bash
# PostgreSQL
podman run -d --name seclume-pg -p 5432:5432 \
  -e POSTGRES_USER=seclume_test -e POSTGRES_DB=seclume_test \
  -e POSTGRES_PASSWORD="$PW" -e POSTGRES_HOST_AUTH_METHOD=scram-sha-256 \
  postgres:18
printf '%s' "$PW" > .local-pg-password

# MySQL — MariaDB works too, and exercises the other authentication plugin
podman run -d --name seclume-mysql -p 3306:3306 \
  -e MYSQL_ROOT_PASSWORD="$ROOT" -e MYSQL_DATABASE=seclume_test \
  -e MYSQL_USER=seclume_test -e MYSQL_PASSWORD="$PW" \
  mysql:8.4
printf '%s' "$PW" > .local-mysql-password

# SQL Server
podman run -d --name seclume-mssql -p 1433:1433 \
  -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD="$PW" \
  mcr.microsoft.com/mssql/server:2022-latest
printf '%s' "$PW" > .local-mssql-password
# The XA tests enlist per database, so master will not do:
#   create database seclume_test

# Oracle
podman run -d --name seclume-ora -p 1521:1521 \
  -e ORACLE_PASSWORD="$ADMIN" -e APP_USER=seclume_test -e APP_USER_PASSWORD="$PW" \
  gvenzl/oracle-free:23-slim
printf '%s' "$PW" > .local-oracle-password
```

The Spring Data suite additionally wants a schema per dialect; Flyway creates it on the first
run from `seclume-spring-test/src/main/resources/db/migration`.

**MariaDB's signature logins** have their own fixture: `seclume-mysql/proof/ed25519.sh up`
starts MariaDB 11.8 on port 3309 with `auth_ed25519` and `auth_parsec`, and the users
`ed_user` and `parsec_user` with one generated password in a file on that machine; copy it
unread to `.local-mariadb-ed25519-password`. `LocalMariaDbEd25519Test` then logs in with both
and checks the refusal and the heap (`-Dseclume.mariadb.ed25519.host=...` when the host is not
the usual one). `ed25519.sh down` removes the container and shreds the files.

## When they are not on this machine

The tests ask `space.seclume.tck.TestHosts` where to look, and it answers from the first of
these that says anything:

| | |
|---|---|
| `-Dseclume.test.host=…` | this run |
| `SECLUME_TEST_HOST` | this shell |
| `.local-test.properties` | this machine |
| otherwise | `localhost` |

PostgreSQL has three of its own, because it is the one that usually runs somewhere other than
the rest: `seclume.pg.host`, `seclume.pg.port` and `seclume.pg.passwordFile` — the last names
*which* file to read, so a second instance can be tested without disturbing the first.

CockroachDB and YugabyteDB are described the same way, each under a key of its own, and each
is only tried when its `host` is set — a machine that has one and not the other simply says
so. The user, the database and the password file all default to
`seclume_test` / `seclume_test` / `.local-<key>-password`.

Nothing matching `.local-*` is checked in:

```properties
seclume.test.host=db.example.invalid
seclume.pg.host=db.example.invalid
seclume.pg.port=5433
seclume.pg.passwordFile=.local-pgtls-password
seclume.crdb.host=db.example.invalid
seclume.crdb.port=26257
seclume.yb.host=db.example.invalid
seclume.yb.port=5433
```

### Bringing those two up

Both have to be started **with authentication**, or the tests prove nothing and say so.

CockroachDB has no unencrypted port, so its certificates are made before the node starts.
The image's entrypoint refuses a listen address that is not loopback — a limitation of that
wrapper script, not of the server — so the binary is called directly:

```
podman volume create crdb-certs
img=cockroachdb/cockroach:v24.1.5
certs="--certs-dir=/certs --ca-key=/certs/ca.key"
podman run --rm -v crdb-certs:/certs:Z $img cert create-ca $certs
podman run --rm -v crdb-certs:/certs:Z $img cert create-node localhost 127.0.0.1 0.0.0.0 <this host> $certs
podman run --rm -v crdb-certs:/certs:Z $img cert create-client root $certs
podman run -d --name seclume-crdb -v crdb-certs:/certs:Z -p 26257:26257   --entrypoint /cockroach/cockroach $img start-single-node   --certs-dir=/certs --listen-addr=0.0.0.0:26257 --store=/tmp/crdb
podman exec seclume-crdb /cockroach/cockroach sql --certs-dir=/certs --host=localhost:26257   -e "create user seclume_test with password '…'; create database seclume_test;
      grant all on database seclume_test to seclume_test;"
```

PostgreSQL 17's direct TLS (`LocalDirectTlsTest`) needs a PostgreSQL 17 or later with TLS
beside the ordinary one, which stays a 16 so the test can also show that a server before 17
refuses the option. The same certificates and the same password as the TLS fixture:

```
podman run -d --name seclume-pg17 -p 5438:5432 --env-file <file with POSTGRES_USER=seclume_test,
  POSTGRES_DB=seclume_test, POSTGRES_PASSWORD> -v <certificate directory>:/certs:ro,z postgres:17 \
  -c ssl=on -c ssl_cert_file=/certs/server.crt -c ssl_key_file=/certs/server.key
```

and `seclume.pg17.host` / `seclume.pg17.port=5438` in `.local-test.properties`.

YugabyteDB needs one flag, and its YSQL listens on the container's own address rather than on
loopback. Give the container a **fixed address**: yugabyted writes the address into its data
on the first start, and after a restart with a new one it cannot bind, exits with 137 and says
so only in its own log (`/root/var/logs/yugabyted.log`). That went unnoticed for a day on
30.09.2026, while the YugabyteDB tests skipped themselves.

```
podman run -d --name seclume-yb --ip 10.88.200.50 -p 5434:5433 yugabytedb/yugabyte:2024.1.3.0-b105   bin/yugabyted start --daemon=false --ysql_enable_auth=true
podman exec -e PGPASSWORD=yugabyte seclume-yb bin/ysqlsh -h 10.88.200.50 -U yugabyte -d yugabyte   -c "create user seclume_test with password '…'"   -c "create database seclume_test owner seclume_test"
```

## CI

`.github/workflows/ci.yml` runs the same tests against real servers on every pull request,
and on a push to main whose files are not exactly those a pull request's green run has just
tested (`ci-main.yml`, `ci_tested.py`: same tree or the whole run) —
PostgreSQL 15 and 18, MySQL 8.4 and MariaDB 11.4, SQL Server 2022, Oracle Free 23ai, and
CockroachDB 24.1 and YugabyteDB 2024.1 for the claim that the PostgreSQL driver serves them
too. Those two demand a password like the rest, and the tests assert which method the server
asked for — SCRAM-SHA-256 over TLS for CockroachDB, md5 for YugabyteDB — so a server that
quietly stopped asking would fail the job rather than pass it.

If a run of yours has no server, it stays green and proves less. That is deliberate: a suite
that fails on a laptop teaches people to ignore it.

**Flaky is a finding, not a re-run.** `flake-hunt.yml` runs the whole of `ci.yml` three times at
once on one commit - by hand, and on Saturday night. A job that fails in one run and passes in
the others depends on timing, ordering or a server's mood; `summarize_flakes.py` writes each
such job as a warning, with the runs and the steps that failed, and a job that failed in every
run as an error. A job that failed and never passed while some of its runs were cancelled,
skipped or unfinished is neither, and is an error of its own: a flake takes a success and a
failure seen, "every run" takes three failures. The list is worked through: the cause is found and fixed, the test is not
retried until it passes.

The one thing that is retried is the runner, not the code: `mvnw-retry.sh` runs Maven again,
up to three more times, when it fails before it has built anything, or when its errors are a
transfer that did not come through - HTTP 429 or 5xx, a reset or timed-out connection - and
nothing else: beside a failing test or a compiler error the failure is passed on the first time,
as is an artifact that does not exist. Each retry says so in a warning with Maven's errors. The
pauses grow and carry a random part, so that the three copies of a job the flake hunt starts at
once do not ask Maven Central again in the same second, and from the second attempt on the
wrapper fetches Maven from Google's mirror of Maven Central. The wrapper is a script without a
jar, and the Maven it fetches is checked against the SHA-256 `maven-wrapper.properties` names,
wherever it comes from.

## The boundary to OpenSSL, under sanitizers

`sanitizers.yml` builds libcrypto from OpenSSL's sources (3.5.9, the commit checked) with
AddressSanitizer and UndefinedBehaviorSanitizer, preloads the sanitizer runtimes and runs the
tests of `seclume-core` and `seclume-keys`, and the JWT and SSH tests of `seclume-http` and `seclume-protocols`, against it with
`-Dseclume.crypto.libcrypto=`. With the runtime preloaded every `malloc` is ASan's, the JVM's
own for `Arena.allocate` included, so a read or write past what seclume handed OpenSSL, a use
after free or a double free is a report, and the report stops the JVM. Nightly, by hand, and
on pull requests that touch `crypto`, `tls`, `internal` or `seclume-keys`.

Two checks keep a green run from meaning nothing. `SanitizedOpenSslTest` fails unless the
sanitized library is the one loaded - and drives the boundary from eight threads at once with
keys made, used, closed twice and used after closing, and AES-GCM at every length around its
blocks with forged tags. `SanitizerControl` makes a call that reads 64 bytes of an 8-byte
allocation; the job fails unless AddressSanitizer stops it with `heap-buffer-overflow`.

```bash
# libcrypto built as in sanitizers.yml, into ~/openssl-asan
export ASAN_OPTIONS=detect_leaks=0:handle_segv=0:handle_sigbus=0:allow_user_segv_handler=1:use_sigaltstack=0
export LD_PRELOAD="$(gcc -print-file-name=libasan.so):$(gcc -print-file-name=libubsan.so)"
lib=~/openssl-asan/lib/libcrypto.so.3
./mvnw -pl seclume-core test -Dseclume.test.argLine="-Dseclume.crypto.libcrypto=$lib -Dseclume.sanitizer.libcrypto=$lib"
```

The JVM catches SIGSEGV itself, for null checks, so ASan must not (`handle_segv=0`). Leak
detection is off: the JVM does not free what it allocated at exit, and LeakSanitizer would
report all of it. seclume's own native memory is counted in Java instead -
`SecretScope.open()`, `PrivateSigningKey.held()`. ThreadSanitizer needs every library in the
process instrumented, the JVM included, and is not run.

## Mutation testing of the security core

Line coverage says a test ran a line; it does not say a test checked what the line does. PIT
puts small faults into the code one at a time - a comparison flipped, a call to `fill` removed,
a constant changed - and the tests have to notice each. `mutation.yml` runs it on the packages
that keep secrets off the heap and encrypt columns - `crypto`, `secret`, `field`, `audit` - on
pull requests that touch them, by hand and on Saturday night. `pit_report.py` writes the score
as a notice and every surviving mutant, class by class with line, method and what was changed,
as warnings on the pull request. The own TLS client (`tls`), native memory, locking and
transports (`internal`) and the pool (`seclume-pool`) are under it too since 8 November 2026.
A package with a measured score has a floor in `mutation.yml` - its score then, rounded down,
less a point for the variation between runs - and a run below it fails.

On a pull request CI calls `mutation.yml` itself (job `mutation` in `ci.yml`) once its `core`
job is done, so that CI's own jobs get their runners first; `pit_trigger.py` decides, from the
same paths the workflow's own trigger used to name, whether the pull request touches anything
under mutation, and `pit_inputs.py`, as before, which packages. A long package runs in shards:
`pit_shard.py` gives each class to the shard with the least so far, by the minutes it cost in a
past run (`.github/pit-shards.json`, from `pit_weights.py`), and a class without such a figure
by its size. A class too long for one shard is split by mutator - `SeclumePool` and
`ClientHandshake` into four shards, `OpenSslAesGcm` into three (the `split` entries of
`.github/pit-shards.json`) - whose mutators together are PIT's defaults, each mutant in exactly
one of them. The weights only move classes between shards: every class is mutated in every run,
with every default mutator, and `test_pit_shard.py` checks that against the repository's
`mutation.yml`. When a class grows slow the shards grow uneven, not incomplete; the weights
are refreshed from a weekly run with
`pit_weights.py <downloaded artifacts> <minutes per shard> .github/pit-shards.json`.

Mutants on lines no test runs are counted apart: those are mostly paths that need a server, a
KMS or Windows, which run in their own CI jobs and not under PIT. The survivors are the list:
each is a line whose effect no test checks, and the answer is a test that would fail without
it - not a lower bar.

A survivor counts against its package's score whatever its line says: no mutant is taken out
of a score as equivalent. The one marker there is, `// mutation-equivalent: <why>` at the end of
a line, does one thing only: it exempts that line from the pull-request check of survivors on
changed lines (`pit_report.py`, `on_changed_lines`). It covers every mutant on the line, so it
belongs on a line whose mutants all are equivalent, with the reason for each; a line where one
mutant is equivalent and another is not gets a test for the other, not the marker. The markers
are found with `git grep -n "mutation-equivalent:" -- '*.java'`, and a pull request that adds
one says why in its description. Where a mutant could be killed by a test it is:
`AesGcm.increment`'s carry, which no encryption reaches below 2^24 blocks, is killed by testing
the counter directly at `00ffffff` and `ffffffff`
(`AesGcmTest.theCounterCarriesAcrossItsBytesAndWrapsInItsLow32Bits`).

Code that calls into a native library has an edge of its own. A mutant that negates the guard
in front of a downcall hands the library a pointer or a length it must never see, and the test
JVM dies instead of a test failing: PIT reports `RUN_ERROR`, and the JVM leaves an
`hs_err_pid*.log` in the module directory - the mutant's crash, not a bug; delete the file. Where
the guard's edge can be tested apart from the downcall it is: `NativePbkdf2.fitsAnInt`,
`OpenSslSigningKey.signatureLength` and the `OSSL_PARAM` layout in `OpenSslSigningKey.utf8` are
package private for that, so that their edges are checked at the edge and not by a crash. What
is left is one mutant, `NativePbkdf2.derive` negating the length guard on the output: it passes
a 2 GiB view of address 0 to OpenSSL or CNG, and dies whenever
`lengthsAnIntCannotSayAreRefused` meets it before a test that fails on it.

`mutation.yml` runs on Linux, where OpenSSL 3 is: `OpenSslSigningKey`'s decoding, signing and
closing run under PIT there and only there, and the CNG half of `NativePbkdf2` never does - its
tests, the RFC 6070 and RFC 7914 vectors among them, run in `security-platforms (windows-x64)`
with the rest of seclume-core, not under mutation. A local run on
Windows shows `OpenSslSigningKey`'s native methods as without coverage, and the check of
`LibCrypto.available()` in `available()` as surviving: on Windows the lookup behind it throws and
is caught, so both branches answer false.

## Required pool isolation and migration coverage

The PostgreSQL, MySQL/MariaDB, SQL Server and Oracle CI jobs run
`SessionResetTest` against their provisioned database. PostgreSQL also runs
`PoolHandOnSeamTest`, including transaction and tenant preservation across
pool detach/adopt. `.github/scripts/require_pool_tests.py` checks the Surefire
reports and fails the job if a required case is absent, skipped or failed.
Other databases may be skipped in that job; its own database may not.

For a local run against the servers configured in `.local-test.properties`:

```sh
./mvnw -pl seclume-pool -am test \
  -Dtest=UnconditionalSessionResetTest,SessionResetTest,PoolHandOnSeamTest \
  -Dsurefire.failIfNoSpecifiedTests=false
python3 .github/scripts/require_pool_tests.py PostgreSQL
```

Pass `-Dseclume.mysql.port=3306` when using the CI MySQL port (the local pool
tests default to 3307). Missing local servers remain explicit skips; a green
local build with skips is not a completed database verification.
