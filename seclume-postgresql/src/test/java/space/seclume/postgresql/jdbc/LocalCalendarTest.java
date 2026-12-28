package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.Date;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Time;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.Calendar;
import java.util.GregorianCalendar;
import java.util.TimeZone;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.parallel.Isolated;

/**
 * Dates and times with a calendar, in a session whose zone is neither the calendar's nor the
 * JVM's, as every Hibernate with {@code hibernate.jdbc.time_zone} has it. In UTC all of it
 * looked right: the expected values are pgjdbc's.
 */
@Isolated("sets the JVM's default time zone")
@Timeout(120)
class LocalCalendarTest {

    private static String url;

    private final Calendar utc = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
    private TimeZone before;
    private Connection connection;

    @BeforeAll
    static void findTheServer() {
        url = LocalServer.url();
    }

    @BeforeEach
    void connect() throws SQLException {
        before = TimeZone.getDefault();
        TimeZone.setDefault(TimeZone.getTimeZone("Europe/Berlin"));
        connection = DriverManager.getConnection(url);
        try (Statement statement = connection.createStatement()) {
            statement.execute("set time zone 'America/New_York'");
            statement.execute("create temp table seclume_when (d date, t time, tz timetz, "
                    + "ts timestamp, tsz timestamptz)");
        }
    }

    @AfterEach
    void close() throws SQLException {
        TimeZone.setDefault(before);
        connection.close();
    }

    @FunctionalInterface
    private interface Bind {
        void to(PreparedStatement statement) throws SQLException;
    }

    /** What {@code column} holds after an insert, as text, and the row read by {@code read}. */
    private String stored(String column, Bind bind) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute("truncate seclume_when");
            try (PreparedStatement insert = connection.prepareStatement(
                    "insert into seclume_when (" + column + ") values (?)")) {
                bind.to(insert);
                insert.executeUpdate();
            }
            try (ResultSet row = statement.executeQuery("select " + column
                    + "::text from seclume_when")) {
                row.next();
                return row.getString(1);
            }
        }
    }

    /** Stored as 06:00, the clock of the session's zone, since parameters had a type. */
    @Test
    void aTimestampIsStoredAsTheCalendarsClockShowsIt() throws Exception {
        Timestamp at = Timestamp.from(Instant.parse("2024-06-01T10:00:00.5Z"));
        assertEquals("2024-06-01 10:00:00.5", stored("ts", s -> s.setTimestamp(1, at, utc)));
        assertEquals("2024-06-01 06:00:00.5-04", stored("tsz", s -> s.setTimestamp(1, at, utc)));
        assertEquals("2024-06-01", stored("d", s -> s.setTimestamp(1, at, utc)));
        Timestamp late = Timestamp.from(Instant.parse("2024-06-01T23:30:00Z"));
        assertEquals("2024-06-01", stored("d", s -> s.setTimestamp(1, late, utc)));
        assertEquals("22:30:00+00", stored("tz", s -> s.setTime(1, Time.valueOf("23:30:00"), utc)));
        assertEquals("22:30:00", stored("t", s -> s.setTime(1, Time.valueOf("23:30:00"), utc)));
    }

    @Test
    void aTimeWithoutACalendarCarriesTheJvmOffsetEvenInAnotherSessionZone() throws Exception {
        Time value = Time.valueOf("13:45:00");
        assertEquals("13:45:00+01", stored("tz", s -> s.setTime(1, value)));
        assertEquals("13:45:00", stored("t", s -> s.setTime(1, value)));
        Time summer = new Time(Instant.parse("2024-07-01T11:45:00Z").toEpochMilli());
        assertEquals("13:45:00+02", stored("tz", s -> s.setTime(1, summer)));
    }

    /** And found again: a comparison took the session's clock as well. */
    @Test
    void whatWasStoredIsFoundAndReadBack() throws Exception {
        Timestamp at = Timestamp.from(Instant.parse("2024-06-01T10:00:00Z"));
        stored("ts", s -> s.setTimestamp(1, at, utc));
        try (PreparedStatement query = connection.prepareStatement(
                "select ts, ts::date from seclume_when where ts = ?")) {
            query.setTimestamp(1, at, utc);
            try (ResultSet row = query.executeQuery()) {
                assertEquals(true, row.next());
                assertEquals(at, row.getTimestamp(1, utc));
                assertEquals(Instant.parse("2024-06-01T00:00:00Z").toEpochMilli(),
                        row.getDate(2, utc).getTime());
            }
        }
    }

    @Test
    void threeDifferentNonUtcZonesKeepClockAndInstantSeparate() throws Exception {
        assertEquals("Europe/Berlin", TimeZone.getDefault().getID());
        try (Statement query = connection.createStatement();
             ResultSet zone = query.executeQuery("show time zone")) {
            assertEquals(true, zone.next());
            assertEquals("America/New_York", zone.getString(1));
        }
        Calendar calendar = Calendar.getInstance(TimeZone.getTimeZone("Asia/Kathmandu"));
        Timestamp at = Timestamp.from(Instant.parse("2024-06-01T10:00:00Z"));
        assertEquals("2024-06-01 15:45:00", stored("ts", s -> s.setTimestamp(1, at, calendar)));
        try (PreparedStatement query = connection.prepareStatement("select ts from seclume_when where ts = ?")) {
            query.setTimestamp(1, at, calendar);
            try (ResultSet row = query.executeQuery()) {
                assertEquals(true, row.next());
                assertEquals(at, row.getTimestamp(1, calendar));
            }
        }
        assertEquals("2024-06-01 06:00:00-04", stored("tsz", s -> s.setTimestamp(1, at, calendar)));
    }

    /** 0001-01-01, a usual "no date", ended the connection; 44 BC was stored as the year 44. */
    @Test
    void anOldDateIsStoredAndReadAsItIs() throws Exception {
        Timestamp first = Timestamp.valueOf("0001-01-01 00:00:00");
        assertEquals("0001-01-01 00:00:00", stored("ts", s -> s.setTimestamp(1, first)));
        Date ides = Date.valueOf(LocalDate.of(-43, 3, 15));
        assertEquals("0044-03-15 BC", stored("d", s -> s.setDate(1, ides)));
        for (LocalDateTime fields : new LocalDateTime[] {LocalDateTime.of(-43, 3, 15, 1, 2, 3),
                LocalDateTime.of(1, 1, 1, 0, 0), LocalDateTime.of(1500, 3, 1, 10, 0)}) {
            Timestamp at = Timestamp.valueOf(fields);
            for (String column : new String[] {"ts", "tsz"}) {
                for (Calendar calendar : new Calendar[] {null, utc}) {
                    stored(column, s -> s.setTimestamp(1, at, calendar));
                    try (Statement statement = connection.createStatement();
                         ResultSet row = statement.executeQuery("select " + column
                                 + " from seclume_when")) {
                        row.next();
                        assertEquals(at, row.getTimestamp(1, calendar), column + " " + fields);
                    }
                }
            }
        }
    }

    /** Refused as it is bound; the connection and its transaction go on. */
    @Test
    void aDayNoServerHasLeavesTheConnectionAlone() throws Exception {
        connection.setAutoCommit(false);
        stored("ts", s -> s.setTimestamp(1, Timestamp.valueOf("2024-06-01 10:00:00")));
        Date none = new Date(new GregorianCalendar(1500, Calendar.FEBRUARY, 29).getTimeInMillis());
        try (PreparedStatement insert = connection.prepareStatement(
                "insert into seclume_when (d) values (?)")) {
            assertEquals("22008", assertThrows(SQLException.class,
                    () -> insert.setDate(1, none)).getSQLState());
        }
        assertFalse(connection.isClosed());
        connection.commit();
    }

    @Test
    void anOpenEndIsOneWithACalendarToo() throws Exception {
        for (String end : new String[] {"infinity", "-infinity"}) {
            try (PreparedStatement query = connection.prepareStatement(
                    "select ?::timestamp, ?::timestamptz, ?::date")) {
                for (int i = 1; i <= 3; i++) {
                    query.setString(i, end);
                }
                try (ResultSet row = query.executeQuery()) {
                    row.next();
                    assertEquals(end,
                            stored("ts", s -> s.setTimestamp(1, row.getTimestamp(1, utc), utc)));
                    assertEquals(end,
                            stored("tsz", s -> s.setTimestamp(1, row.getTimestamp(2, utc), utc)));
                    assertEquals(end, stored("d", s -> s.setDate(1, row.getDate(3, utc), utc)));
                }
            }
        }
    }

    /** An output with a calendar is what the same value in a row is. */
    @Test
    void anOutputIsReadAsAColumnIs() throws Exception {
        try (Statement statement = connection.createStatement()) {
            statement.execute("create function pg_temp.seclume_when_out(out d date, out t time, "
                    + "out ts timestamp, out tsz timestamptz) language sql as $$ select "
                    + "date '2024-06-01', time '23:30', timestamp '2024-06-01 00:30', "
                    + "timestamptz '2024-06-01 00:30+02' $$");
        }
        try (CallableStatement call = connection.prepareCall(
                "{call pg_temp.seclume_when_out(?, ?, ?, ?)}")) {
            call.registerOutParameter(1, Types.DATE);
            call.registerOutParameter(2, Types.TIME);
            call.registerOutParameter(3, Types.TIMESTAMP);
            call.registerOutParameter(4, Types.TIMESTAMP);
            call.execute();
            assertEquals("2024-06-01T00:00:00Z",
                    Instant.ofEpochMilli(call.getDate(1, utc).getTime()).toString());
            assertEquals("1970-01-01T23:30:00Z",
                    Instant.ofEpochMilli(call.getTime(2, utc).getTime()).toString());
            assertEquals("2024-06-01T00:30:00Z", call.getTimestamp(3, utc).toInstant().toString());
            assertEquals("2024-05-31T22:30:00Z", call.getTimestamp(4, utc).toInstant().toString());
            assertEquals(Instant.ofEpochMilli(call.getDate(4, utc).getTime()).toString(),
                    "2024-05-31T00:00:00Z");
        }
    }
}
