# Review notes for the open pull request

What this pull request changes, why, and what shows that it works. It is kept up to date while the
pull request is open, and it is rewritten for the next one. The user-facing account is
`changelog/unreleased.md`, the findings are Round 25 in `REVIEWS.md`.

Tests named `Local...` run against a server; here PostgreSQL 16 and MySQL 8.0, in CI all four. The
others need none. Each was seen to fail on the code before.

| Change | Evidence |
|---|---|
| **Dates and times**: the fields of `java.sql.Date` and `Timestamp` come from `JdbcDates` in all drivers, the era and the calendar of before 1583 included. | `JdbcDatesTest` (20,000 random moments beside the JDK's own answer), `PostgresTimeTest`, `TdsBooleanTest.aDateBeforeChristIsRefused`, `LocalSameInBothProtocolsTest`. |
| **PostgreSQL**: `setTimestamp` and `setTime` with a calendar leave the type to the server again, as pgjdbc does. | `LocalCalendarTest`: JVM in Berlin, session in New York, calendar in UTC. |
| **Reading with a calendar**: infinity, days before Christ, the day and the time of a value with an offset. | `CalendarAndColumnZoneTest`, `LocalCalendarTest`. |
| **Output parameters** with a calendar. | `OutParametersTest`, `LocalCalendarTest.anOutputIsReadAsAColumnIs`. |
| **MySQL**: getters go by the column's type and not by the protocol. | `LocalSameInBothProtocolsTest`. |
| **SQL Server, Oracle**: booleans, floats past the longs. | `TdsBooleanTest`, `OraNumberGettersTest`. |
| **Messages**: no value in them, nor in their cause. | `UnquotedCauseTest`, `OutParametersTest`, `OraNumberGettersTest`. |
| **Pool**: a share of its own of `maxLifetime` for each connection. | `LifetimeSpreadTest`. |
| **HTTP/2**: no frame past 16384 bytes. | `Http2FrameSizeTest`. |
| **PostgreSQL**: `bytea` parameters in binary where the plan announced a `bytea`, in text everywhere else. | `ByteaParameterTest` (the bytes on the wire), `LocalByteaTest`: one by one, in batches, rewritten, mixed with texts, without types. |
| **MySQL**: `getObject` from the row's fields. | `LocalSameInBothProtocolsTest.anObjectIsTheSameInBoth`; 6552 reads beside MariaDB's driver were the same before and after. |

## Worth a look

- `OutParametersTest` said that a calendar changes nothing on an output parameter, `ZonedTimestampTest` that a
  `timestamptz` of before 1583 is java.time's instant. Both are changed here: the first lost the caller's zone, the
  second did not come back as it was written.
- `getBoolean` on SQL Server is false for texts that were true: `2`, `on`, `x`. The other drivers read them so.
- `getLong` of an empty text on MySQL is 0 in both protocols now, as with Connector/J. PostgreSQL refuses it, as pgjdbc does.
- The hand-over of a session and the pool's `detach` and `adopt` are not touched. What an output parameter remembers of
  its type lives in the statement.
