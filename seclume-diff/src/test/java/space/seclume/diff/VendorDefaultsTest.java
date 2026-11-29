package space.seclume.diff;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Time;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Map;
import java.util.Properties;
import java.util.TimeZone;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.parallel.Isolated;

/**
 * What the vendor driver does at its default settings, where {@link Differential}
 * does not look: what a write stores, what an update count says, what a
 * getter's object carries beyond its printed form, and what happens to a
 * vendor option given to seclume.
 *
 * <p>Each case runs both drivers against the same server and compares. A
 * difference that is known and not fixed yet is in {@link #KNOWN}, with what
 * is wrong; for those the case asserts that the difference <b>is still
 * there</b>, so that the day seclume agrees the entry has to go - from here
 * and from MIGRATING.md - rather than linger as a promise of a difference
 * that no longer exists.
 *
 * <p>Isolated: one case changes the JVM's default time zone, which the other
 * classes of this module read, and all of them share the servers' connection
 * settings with the differential tests.
 */
@Isolated
@Timeout(300)
class VendorDefaultsTest {

    /** seclume differs from the vendor driver here, at default settings, and should not. */
    static final Map<String, String> KNOWN = Map.of(
            "mysql.updateCountOfAnUnchangedRow",
            "Connector/J asks for CLIENT_FOUND_ROWS unless useAffectedRows=true, so an UPDATE "
                    + "counts the rows it matched; seclume does not ask, and counts the rows "
                    + "it changed - 0 for a row set to the values it has.",
            "mysql.upsertCountOfAnUnchangedRow",
            "the same, for INSERT ... ON DUPLICATE KEY UPDATE on a row that stays as it is.",
            "mysql.instantStored",
            "Connector/J stores an Instant as the wall clock of the JVM's zone; seclume as "
                    + "the wall clock in UTC.",
            "mysql.offsetDateTimeStored",
            "Connector/J turns an OffsetDateTime into the JVM's zone before it stores it; "
                    + "seclume stores its own fields and drops the offset.",
            "postgresql.dateStyleChanged",
            "pgjdbc refuses a session whose DateStyle stops being ISO; seclume goes on, and "
                    + "getString prints dates in the server's other style.",
            "postgresql.currentSchema",
            "pgjdbc's currentSchema sets the search path; seclume does not read it.",
            "sqlserver.timeIntoDatetime",
            "mssql-jdbc sends a java.sql.Time as a datetime on 1970-01-01 "
                    + "(sendTimeAsDatetime=true); seclume sends a time, which SQL Server puts "
                    + "on 1900-01-01.",
            "oracle.getDateKeepsTheTime",
            "ojdbc's getDate on a DATE keeps the time of day in the java.sql.Date's "
                    + "milliseconds (unless -Doracle.jdbc.DateZeroTime=true); seclume's is "
                    + "midnight.");

    private static void same(String key, Object seclume, Object vendor) {
        // Said either way, so a run's log shows what each driver did.
        System.out.println(key + ": seclume " + seclume + ", vendor " + vendor);
        if (KNOWN.containsKey(key)) {
            assertNotEquals(vendor, seclume, key + ": seclume agrees with the vendor driver "
                    + "now - take it out of KNOWN and MIGRATING.md");
        } else {
            assertEquals(vendor, seclume, key + ": seclume differs from the vendor driver");
        }
    }

    // --------------------------------------------------------------- MySQL --

    @Test
    void mysqlCountsWhatAnUpdateMatched() throws Exception {
        MySqlDifferentialTest.findTheServer();
        same("mysql.updateCountOfAnUnchangedRow",
                updateUnchanged(MySqlDifferentialTest.seclume(), "update vd_rows set v = 7 where id = 1"),
                updateUnchanged(MySqlDifferentialTest.vendor(), "update vd_rows set v = 7 where id = 1"));
        same("mysql.upsertCountOfAnUnchangedRow",
                updateUnchanged(MySqlDifferentialTest.seclume(),
                        "insert into vd_rows values (1, 7) on duplicate key update v = 7"),
                updateUnchanged(MySqlDifferentialTest.vendor(),
                        "insert into vd_rows values (1, 7) on duplicate key update v = 7"));
    }

    private static int updateUnchanged(Connection connection, String update) throws SQLException {
        try (connection; Statement statement = connection.createStatement()) {
            statement.execute("drop table if exists vd_rows");
            statement.execute("create table vd_rows (id int primary key, v int)");
            statement.execute("insert into vd_rows values (1, 7)");
            int count = statement.executeUpdate(update);
            statement.execute("drop table vd_rows");
            return count;
        }
    }

    /**
     * Only seen with a JVM outside UTC - CI runners are in UTC - so the zone is
     * set here, before either driver connects: Connector/J reads it then.
     */
    @Test
    void mysqlStoresAnInstantAndAnOffsetDateTime() throws Exception {
        MySqlDifferentialTest.findTheServer();
        TimeZone before = TimeZone.getDefault();
        TimeZone.setDefault(TimeZone.getTimeZone("Europe/Berlin"));
        try {
            Instant instant = Instant.parse("2026-07-01T10:00:00Z");
            same("mysql.instantStored", stored(MySqlDifferentialTest.seclume(), instant),
                    stored(MySqlDifferentialTest.vendor(), instant));
            OffsetDateTime offset = OffsetDateTime.parse("2026-07-01T10:00:00+05:00");
            same("mysql.offsetDateTimeStored", stored(MySqlDifferentialTest.seclume(), offset),
                    stored(MySqlDifferentialTest.vendor(), offset));
        } finally {
            TimeZone.setDefault(before);
        }
    }

    /** What the server holds after the driver bound the value - read as text on the server. */
    private static String stored(Connection connection, Object value) throws SQLException {
        try (connection; Statement statement = connection.createStatement()) {
            statement.execute("drop table if exists vd_instant");
            statement.execute("create table vd_instant (v datetime(6))");
            try (PreparedStatement insert = connection.prepareStatement(
                    "insert into vd_instant values (?)")) {
                insert.setObject(1, value);
                insert.executeUpdate();
            }
            String text = text(statement, "select cast(v as char) from vd_instant");
            statement.execute("drop table vd_instant");
            return text;
        }
    }

    // ---------------------------------------------------------- PostgreSQL --

    @Test
    void postgresKeepsDatesInIso() throws Exception {
        PostgresDifferentialTest.findTheServer();
        same("postgresql.dateStyleChanged", afterDateStyle(PostgresDifferentialTest.seclume()),
                afterDateStyle(PostgresDifferentialTest.vendor()));
    }

    private static String afterDateStyle(Connection connection) throws SQLException {
        try (connection; Statement statement = connection.createStatement()) {
            statement.execute("set datestyle = 'German, DMY'");
            return text(statement, "select date '2026-11-28'");
        } catch (SQLException refused) {
            return "refused";
        }
    }

    @Test
    void postgresTakesCurrentSchema() throws Exception {
        PostgresDifferentialTest.findTheServer();
        try (Connection setup = PostgresDifferentialTest.vendor();
             Statement statement = setup.createStatement()) {
            statement.execute("create schema if not exists vd_schema");
        }
        Properties schema = new Properties();
        schema.setProperty("currentSchema", "vd_schema");
        try (Connection seclume = PostgresDifferentialTest.seclume("&currentSchema=vd_schema");
             Connection vendor = PostgresDifferentialTest.vendor(schema);
             Statement mine = seclume.createStatement();
             Statement theirs = vendor.createStatement()) {
            same("postgresql.currentSchema", text(mine, "select current_schema()"),
                    text(theirs, "select current_schema()"));
        }
    }

    // ---------------------------------------------------------- SQL Server --

    @Test
    void sqlServerStoresATimeInADatetime() throws Exception {
        SqlServerDifferentialTest.findTheServer();
        same("sqlserver.timeIntoDatetime", storedTime(SqlServerDifferentialTest.seclume()),
                storedTime(SqlServerDifferentialTest.vendor()));
    }

    private static String storedTime(Connection connection) throws SQLException {
        try (connection; Statement statement = connection.createStatement()) {
            statement.execute("drop table if exists vd_time");
            statement.execute("create table vd_time (v datetime)");
            try (PreparedStatement insert = connection.prepareStatement(
                    "insert into vd_time values (?)")) {
                insert.setTime(1, Time.valueOf("10:00:00"));
                insert.executeUpdate();
            }
            String text = text(statement, "select convert(varchar(23), v, 121) from vd_time");
            statement.execute("drop table vd_time");
            return text;
        }
    }

    // -------------------------------------------------------------- Oracle --

    @Test
    void oracleGetDateKeepsTheTimeOfDay() throws Exception {
        OracleDifferentialTest.findTheServer();
        same("oracle.getDateKeepsTheTime", dateMillis(OracleDifferentialTest.seclume()),
                dateMillis(OracleDifferentialTest.vendor()));
    }

    /** What getDate's java.sql.Date carries, to the millisecond. */
    private static String dateMillis(Connection connection) throws SQLException {
        try (connection; Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("select to_date('2026-11-28 13:45:10', "
                     + "'yyyy-mm-dd hh24:mi:ss') from dual")) {
            rows.next();
            return new Timestamp(rows.getDate(1).getTime()).toString();
        }
    }

    // ------------------------------------------------------------- helpers --

    private static String text(Statement statement, String query) throws SQLException {
        try (ResultSet rows = statement.executeQuery(query)) {
            rows.next();
            return rows.getString(1);
        }
    }
}
