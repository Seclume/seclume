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

    /**
     * seclume differs from the vendor driver here, at default settings, and
     * should not. Empty: the eight differences found in 0.15.0 are gone; one
     * found again goes here, and on MIGRATING.md, until it is fixed.
     */
    static final Map<String, String> KNOWN = Map.of();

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

    /** {@code useAffectedRows=true}, given to both: the rows changed, 0. */
    @Test
    void mysqlCountsWhatAnUpdateChangedWhenAsked() throws Exception {
        MySqlDifferentialTest.findTheServer();
        Properties affected = new Properties();
        affected.setProperty("useAffectedRows", "true");
        same("mysql.updateCountWithUseAffectedRows",
                updateUnchanged(MySqlDifferentialTest.seclume("&useAffectedRows=true"),
                        "update vd_rows set v = 7 where id = 1"),
                updateUnchanged(MySqlDifferentialTest.vendor(affected),
                        "update vd_rows set v = 7 where id = 1"));
        same("mysql.upsertCountWithUseAffectedRows",
                updateUnchanged(MySqlDifferentialTest.seclume("&useAffectedRows=true"),
                        "insert into vd_rows values (1, 7) on duplicate key update v = 7"),
                updateUnchanged(MySqlDifferentialTest.vendor(affected),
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

            // connectionTimeZone=UTC, given to both: the wall clock in UTC.
            Properties utc = new Properties();
            utc.setProperty("connectionTimeZone", "UTC");
            same("mysql.instantStoredInUtc",
                    stored(MySqlDifferentialTest.seclume("&connectionTimeZone=UTC"), instant),
                    stored(MySqlDifferentialTest.vendor(utc), instant));
            same("mysql.offsetDateTimeStoredInUtc",
                    stored(MySqlDifferentialTest.seclume("&connectionTimeZone=UTC"), offset),
                    stored(MySqlDifferentialTest.vendor(utc), offset));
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
        // sendTimeAsDatetime=false, given to both: a time, on 1900-01-01.
        Properties asTime = new Properties();
        asTime.setProperty("sendTimeAsDatetime", "false");
        same("sqlserver.timeIntoDatetimeAsTime",
                storedTime(SqlServerDifferentialTest.seclume("&sendTimeAsDatetime=false")),
                storedTime(SqlServerDifferentialTest.vendor(asTime)));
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

    /**
     * {@code -Doracle.jdbc.DateZeroTime=true}: midnight, as ojdbc gives it
     * then. ojdbc reads the property once, so only seclume is asked here.
     */
    @Test
    void oracleGetDateIsMidnightWhenAsked() throws Exception {
        OracleDifferentialTest.findTheServer();
        System.setProperty("oracle.jdbc.DateZeroTime", "true");
        try {
            assertEquals("2026-11-28 00:00:00.0", dateMillis(OracleDifferentialTest.seclume()));
        } finally {
            System.clearProperty("oracle.jdbc.DateZeroTime");
        }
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
