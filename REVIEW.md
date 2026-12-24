# Review notes for the open pull request

What this pull request changes, why, and what shows that it works. It is kept up to date while the
pull request is open, and it is rewritten for the next one. The user-facing account is
`changelog/unreleased.md`, the findings are Round 23 in `REVIEWS.md`.

A counter-check means the test was run once more with the change taken out, and it failed there.

It is one pull request with a commit for each area, to be read one by one. The drivers share the
result set, the parameters and the output getters in `seclume-core`, so they cannot be merged apart.

## Values (`seclume-core`, `seclume-postgresql`)

| Change | Evidence |
|---|---|
| **Getters go by the column's type** in both formats (`PgResultSet`). `bytea` is read and sent in binary, and its escaped text is understood (`ByteaText`). | `BinaryResultsTest.everyGetterAgreesInBothFormats`, `ByteaTextTest`, `PgArrayTextTest`. |
| **Date and time fields are read as fields** (`TemporalText`, `ReadOnlyResultSet`) and sent with the offset they mean (`PostgresTime`). | `TemporalTextTest`, `PostgresTimeTest`, `UnreadableTemporalTest`. Counter-check: 6 tests fail. |

## Security and what surrounds the drivers

| Change | Evidence |
|---|---|
| Ten certificates at most; `SeclumeSslEngine` names the version there is and refuses TLS 1.2 where it is off. | `ServerCertificateShapeTest`, `Tls12ServerCertificateAlertTest`, `SeclumeSslEngineTest.aServerOfTls12IsNotSaidToBeOfTls13`. |
| LDAP and Kafka mask the answer to the login and nothing else. | `LdapAnswersTest`, `SaslAuthenticateRewriterTest` (CI). |
| The access log signs outside its lock and puts what happens meanwhile behind the checkpoint. | `AccessLogTest` (2 new). Counter-check: both fail. |
| Key rings, credentials, `--watch` and the read timeout beside a write. | `SubjectKeysTest`, `TemporaryCredentialsRefreshTest`, `DumpFolderTest`, `SocketTransportBusyTest`. |
| `ColumnRotation` keeps the padding or refuses. | `ColumnRotationTest.aPaddedColumnIsRotatedWithItsPaddingOrNotAtAll`. |
| `Result.flatMap` asks for one row at a time. | `ResultTest.aMappingThatAnswersLaterReadsItsOwnRow` (CI). |

## Drivers

| Change | Evidence |
|---|---|
| **Oracle**: a result owns its cursor and the last row sent (`OracleSession.Reading`), a statement asks for no more than `maxRows`, commit after a locking query, outputs, numbers, dates, CLOBs. | `ScriptedAnswersTest` against a scripted server. Counter-check: 10 of 11 fail; the eleventh keeps a plain query from costing a commit. |
| **SQL Server**: commit with a setting waiting, late failures kept for their result, `BatchUpdateException`, decimals, dates. | `ScriptedAnswersTest`, `CommitReachesTheServerTest`. Counter-check: 12 of 13 fail; the thirteenth keeps an empty commit free. |
| **MySQL**: a cursor owns its plan and columns (`MySession.Cursor`), all answers of a `CALL` are read, the server's defaults, keys without a query, no bytes from before TLS. | `LocalCursorsAndDefaultsTest`, `LocalCallResultsTest`, `AnnouncedLengthTest`. Counter-check on MySQL 8: the first six of `LocalCursorsAndDefaultsTest` fail. |

## Worth a look

- The CLOB's character set is taken from a bit of its locator, as python-oracledb does. Two recorded locators
  of an AL32UTF8 database have it set; a database without it was not at hand.
- Handed-over sessions: MySQL's `ConnectionFacts` carry two more options (`defaultIsolation`,
  `isolationSet`). Facts written by an older version are read as before. An open cursor is given back when its
  session is handed over, on Oracle and MySQL alike, and reading on in it is an error rather than an early end.
