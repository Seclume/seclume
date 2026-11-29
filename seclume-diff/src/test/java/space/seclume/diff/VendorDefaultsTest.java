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

    /**
     * Connector/J's {@code connectionTimeZone} and its older name
     * {@code serverTimezone}, given to both. They make a {@code DATETIME} or
     * {@code TIMESTAMP} the wall clock of that zone for everything that is a
     * point in time - an {@code Instant}, an {@code OffsetDateTime}, a
     * {@code Timestamp} written or read - while a calendar still names its
     * own zone and {@code getDate}, {@code getTime} and a
     * {@code LocalDateTime} keep the fields. Without either, the JVM's zone,
     * which is set here to one that is neither UTC nor whole hours.
     */
    @Test
    void mysqlReadsAndWritesInTheConnectionTimeZone() throws Exception {
        MySqlDifferentialTest.findTheServer();
        TimeZone before = TimeZone.getDefault();
        TimeZone.setDefault(TimeZone.getTimeZone("Asia/Kolkata"));
        try {
            String[][] options = {
                {},
                {"serverTimezone", "UTC"},
                {"connectionTimeZone", "UTC"},
                {"serverTimezone", "America/New_York"},
                // Both given: connectionTimeZone wins.
                {"serverTimezone", "UTC", "connectionTimeZone", "Europe/Vienna"},
            };
            for (String[] option : options) {
                String key = "mysql.zone" + String.join("=", option);
                same(key, zoneProfile(MySqlDifferentialTest.seclume(urlOptions(option))),
                        zoneProfile(MySqlDifferentialTest.vendor(properties(option))));
            }
        } finally {
            TimeZone.setDefault(before);
        }
    }

    /** What each kind of value is stored as, and what each getter reads back. */
    private static String zoneProfile(Connection connection) throws SQLException {
        String table = unique("vo_zone");
        StringBuilder profile = new StringBuilder();
        try (connection; Statement statement = connection.createStatement()) {
            statement.execute("create table " + table
                    + " (k varchar(20), dt datetime(3), ts timestamp(3) null)");
            try {
                Timestamp stamp = Timestamp.valueOf("2026-07-01 10:00:00");
                java.util.Calendar utc =
                        java.util.Calendar.getInstance(TimeZone.getTimeZone("UTC"));
                Object[][] writes = {
                    {"instant", Instant.parse("2026-07-01T10:00:00Z")},
                    {"offset", OffsetDateTime.parse("2026-07-01T10:00:00+05:00")},
                    {"timestamp", stamp},
                    {"local", java.time.LocalDateTime.parse("2026-07-01T10:00:00")},
                };
                try (PreparedStatement insert = connection.prepareStatement(
                        "insert into " + table + " values (?, ?, ?)")) {
                    for (Object[] write : writes) {
                        insert.setString(1, (String) write[0]);
                        insert.setObject(2, write[1]);
                        insert.setObject(3, write[1]);
                        insert.executeUpdate();
                    }
                    insert.setString(1, "setTimestamp");
                    insert.setTimestamp(2, stamp);
                    insert.setTimestamp(3, stamp);
                    insert.executeUpdate();
                    insert.setString(1, "utcCalendar");
                    insert.setTimestamp(2, stamp, utc);
                    insert.setTimestamp(3, stamp, utc);
                    insert.executeUpdate();
                    insert.setString(1, "jvmCalendar");
                    insert.setTimestamp(2, stamp, java.util.Calendar.getInstance());
                    insert.setTimestamp(3, stamp, java.util.Calendar.getInstance());
                    insert.executeUpdate();
                }
                statement.execute("insert into " + table
                        + " values ('literal', '2026-07-01 10:00:00', '2026-07-01 10:00:00')");
                try (ResultSet rows = statement.executeQuery("select k, cast(dt as char), "
                        + "cast(ts as char) from " + table + " order by k")) {
                    while (rows.next()) {
                        profile.append(rows.getString(1)).append(": ").append(rows.getString(2))
                                .append(" / ").append(rows.getString(3)).append("; ");
                    }
                }
                String query = "select dt, ts from " + table + " where k = 'literal'";
                for (boolean prepared : new boolean[] {false, true}) {
                    try (PreparedStatement select = connection.prepareStatement(query);
                         ResultSet rows = prepared ? select.executeQuery()
                                 : statement.executeQuery(query)) {
                        rows.next();
                        for (int column = 1; column <= 2; column++) {
                            int c = column;
                            profile.append(prepared ? "ps" : "st").append(column)
                                    .append(" ts=").append(read(() -> rows.getTimestamp(c)))
                                    .append(" utc=").append(read(() -> rows.getTimestamp(c, utc)))
                                    .append(" jvm=").append(read(() -> rows.getTimestamp(c,
                                            java.util.Calendar.getInstance())))
                                    .append(" date=").append(read(() -> rows.getDate(c)))
                                    .append(" time=").append(read(() -> rows.getTime(c)))
                                    .append(" object=").append(read(() -> rows.getObject(c)))
                                    .append(" local=").append(read(() -> rows.getObject(c,
                                            java.time.LocalDateTime.class)))
                                    .append(" offset=").append(read(() -> rows.getObject(c,
                                            OffsetDateTime.class)))
                                    .append("; ");
                        }
                    }
                }
            } finally {
                statement.execute("drop table " + table);
            }
        }
        return profile.toString();
    }

    /**
     * Connector/J's {@code zeroDateTimeBehavior}, given to both: what each
     * getter makes of {@code 0000-00-00} in a {@code DATE}, a
     * {@code DATETIME} and a {@code TIMESTAMP} - refused, NULL or
     * 0001-01-01 - through a Statement and a PreparedStatement.
     * {@code getString} hands the text on in every mode. A value it does
     * not know is refused by both.
     */
    @Test
    void mysqlReadsAZeroDateAsAsked() throws Exception {
        MySqlDifferentialTest.findTheServer();
        String table = unique("vo_zero");
        try (Connection setup = MySqlDifferentialTest.vendor();
             Statement statement = setup.createStatement()) {
            // Only a server that lets them in has zero dates to read.
            statement.execute("set session sql_mode = ''");
            statement.execute("create table " + table
                    + " (d date, dt datetime, ts timestamp null)");
            statement.execute("insert into " + table
                    + " values ('0000-00-00', '0000-00-00 00:00:00', '0000-00-00 00:00:00')");
        }
        try {
            String[][] options = {
                {},
                {"zeroDateTimeBehavior", "EXCEPTION"},
                {"zeroDateTimeBehavior", "ROUND"},
                {"zeroDateTimeBehavior", "CONVERT_TO_NULL"},
                {"zeroDateTimeBehavior", "convertToNull"},
                {"zeroDateTimeBehavior", "bogus"},
            };
            for (String[] option : options) {
                String key = "mysql.zeroDate" + String.join("=", option);
                same(key, zeroProfile(() -> MySqlDifferentialTest.seclume(urlOptions(option)),
                                table),
                        zeroProfile(() -> MySqlDifferentialTest.vendor(properties(option)),
                                table));
            }
        } finally {
            try (Connection setup = MySqlDifferentialTest.vendor();
                 Statement statement = setup.createStatement()) {
                statement.execute("drop table " + table);
            }
        }
    }

    private static String zeroProfile(Opener opener, String table) throws SQLException {
        Connection connection;
        try {
            connection = opener.open();
        } catch (SQLException refused) {
            return "refused to connect";
        }
        StringBuilder profile = new StringBuilder();
        String query = "select d, dt, ts from " + table;
        try (connection; Statement statement = connection.createStatement();
             PreparedStatement select = connection.prepareStatement(query)) {
            for (boolean prepared : new boolean[] {false, true}) {
                try (ResultSet rows = prepared ? select.executeQuery()
                        : statement.executeQuery(query)) {
                    rows.next();
                    for (int column = 1; column <= 3; column++) {
                        int c = column;
                        java.util.Calendar utc =
                                java.util.Calendar.getInstance(TimeZone.getTimeZone("UTC"));
                        profile.append(prepared ? "ps" : "st").append(column)
                                .append(" string=").append(read(() -> rows.getString(c)
                                        + "/" + rows.wasNull()))
                                .append(" date=").append(read(() -> rows.getDate(c)))
                                .append(" time=").append(read(() -> rows.getTime(c)))
                                .append(" ts=").append(read(() -> rows.getTimestamp(c)))
                                .append(" utc=").append(read(() -> rows.getTimestamp(c, utc)))
                                .append(" object=").append(read(() -> rows.getObject(c)
                                        + "/" + rows.wasNull()))
                                .append(" localDate=").append(read(() -> rows.getObject(c,
                                        java.time.LocalDate.class)))
                                .append(" localDateTime=").append(read(() -> rows.getObject(c,
                                        java.time.LocalDateTime.class)))
                                .append(" localTime=").append(read(() -> rows.getObject(c,
                                        java.time.LocalTime.class)))
                                .append(" offset=").append(read(() -> rows.getObject(c,
                                        OffsetDateTime.class)))
                                .append(" text=").append(read(() -> rows.getObject(c,
                                        String.class)))
                                .append("; ");
                    }
                }
            }
        }
        return profile.toString();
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

    /**
     * pgjdbc's {@code stringtype=unspecified}, given to both: a string
     * parameter's type is left to the server, so it fills a {@code uuid}, a
     * {@code jsonb} and an {@code integer} column and resolves an overload -
     * which is what seclume does at any setting. pgjdbc's default,
     * {@code varchar}, refuses those; seclume does not have it and says so
     * when connecting, and a value neither knows is refused by both.
     */
    @Test
    void postgresTakesStringtypeUnspecified() throws Exception {
        PostgresDifferentialTest.findTheServer();
        String table = unique("vo_stringtype");
        try (Connection setup = PostgresDifferentialTest.vendor();
             Statement statement = setup.createStatement()) {
            statement.execute("create table " + table + " (u uuid, j jsonb, i integer)");
        }
        try {
            Properties unspecified = new Properties();
            unspecified.setProperty("stringtype", "unspecified");
            same("postgresql.stringtypeUnspecified",
                    untypedStrings(PostgresDifferentialTest.seclume("&stringtype=unspecified"),
                            table),
                    untypedStrings(PostgresDifferentialTest.vendor(unspecified), table));
            java.sql.SQLException varchar = org.junit.jupiter.api.Assertions.assertThrows(
                    java.sql.SQLException.class,
                    () -> PostgresDifferentialTest.seclume("&stringtype=varchar").close());
            assertEquals("08001", varchar.getSQLState());
            Properties bogus = new Properties();
            bogus.setProperty("stringtype", "bogus");
            same("postgresql.stringtypeBogus",
                    zeroProfile(() -> PostgresDifferentialTest.seclume("&stringtype=bogus"),
                            table).startsWith("refused"),
                    zeroProfile(() -> PostgresDifferentialTest.vendor(bogus), table)
                            .startsWith("refused"));
        } finally {
            try (Connection setup = PostgresDifferentialTest.vendor();
                 Statement statement = setup.createStatement()) {
                statement.execute("drop table " + table);
            }
        }
    }

    /** setString into columns that are not text, and into expressions, read back as text. */
    private static String untypedStrings(Connection connection, String table)
            throws SQLException {
        StringBuilder profile = new StringBuilder();
        try (connection; Statement statement = connection.createStatement()) {
            statement.execute("delete from " + table);
            try (PreparedStatement insert = connection.prepareStatement(
                    "insert into " + table + " values (?, ?, ?)")) {
                insert.setString(1, "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11");
                insert.setString(2, "{\"a\": 1}");
                insert.setString(3, "5");
                insert.executeUpdate();
            }
            profile.append(text(statement, "select u::text || ' ' || j::text || ' ' || i::text "
                    + "from " + table));
            String[] expressions = {"select ?", "select coalesce(?, 1)", "select ? + 1",
                "select count(*) from " + table + " where i = ?"};
            for (String expression : expressions) {
                try (PreparedStatement select = connection.prepareStatement(expression)) {
                    select.setString(1, "5");
                    try (ResultSet rows = select.executeQuery()) {
                        rows.next();
                        profile.append("; ").append(expression).append(" -> ")
                                .append(rows.getMetaData().getColumnTypeName(1)).append(' ')
                                .append(rows.getString(1));
                    }
                }
            }
        }
        return profile.toString();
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

    /**
     * ojdbc's {@code oracle.jdbc.J2EE13Compliant=true}, as a connection
     * property and as a system property, given to both: a {@code FLOAT} -
     * {@code float}, {@code float(10)}, {@code real}, {@code double
     * precision} - is a {@code Double} and {@code Types.FLOAT}, a
     * {@code TIMESTAMP} a {@code java.sql.Timestamp}; a {@code NUMBER} stays
     * a {@code BigDecimal}. ojdbc reads both per connection, the
     * connection's first.
     */
    @Test
    void oracleTakesJ2ee13Compliant() throws Exception {
        OracleDifferentialTest.findTheServer();
        String table = unique("vo_j2ee");
        try (Connection setup = OracleDifferentialTest.vendor();
             Statement statement = setup.createStatement()) {
            statement.execute("create table " + table + " (fl float, f10 float(10), re real, "
                    + "dp double precision, n number, n52 number(5,2), ts timestamp(3), d date)");
            statement.execute("insert into " + table + " values (3.5, 6.5, 4.5, 5.5, 42, 3.14, "
                    + "timestamp '2026-11-28 13:45:10.123', "
                    + "to_date('2026-11-28 13:45:10', 'yyyy-mm-dd hh24:mi:ss'))");
        }
        String option = "oracle.jdbc.J2EE13Compliant";
        try {
            Properties on = new Properties();
            on.setProperty(option, "true");
            same("oracle.j2ee13Compliant",
                    floatProfile(OracleDifferentialTest.seclume("&" + option + "=true"), table),
                    floatProfile(OracleDifferentialTest.vendor(on), table));
            System.setProperty(option, "true");
            try {
                same("oracle.j2ee13CompliantSystemProperty",
                        floatProfile(OracleDifferentialTest.seclume(), table),
                        floatProfile(OracleDifferentialTest.vendor(), table));
                // The connection's false wins over the system property's true.
                Properties off = new Properties();
                off.setProperty(option, "false");
                same("oracle.j2ee13CompliantOffOverSystemProperty",
                        getObjectClasses(OracleDifferentialTest.seclume(
                                "&" + option + "=false"), table),
                        getObjectClasses(OracleDifferentialTest.vendor(off), table));
            } finally {
                System.clearProperty(option);
            }
            // ojdbc reads a value it does not know as false; seclume refuses it.
            java.sql.SQLException refused = org.junit.jupiter.api.Assertions.assertThrows(
                    java.sql.SQLException.class,
                    () -> OracleDifferentialTest.seclume("&" + option + "=yes").close());
            assertEquals("08001", refused.getSQLState());
        } finally {
            try (Connection setup = OracleDifferentialTest.vendor();
                 Statement statement = setup.createStatement()) {
                statement.execute("drop table " + table + " purge");
            }
        }
    }

    /** getObject's class and value, getColumnType and getColumnClassName, for each column. */
    private static String floatProfile(Connection connection, String table) throws SQLException {
        StringBuilder profile = new StringBuilder();
        try (connection; Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("select * from " + table)) {
            rows.next();
            java.sql.ResultSetMetaData meta = rows.getMetaData();
            for (int column = 1; column <= meta.getColumnCount(); column++) {
                Object value = rows.getObject(column);
                profile.append(meta.getColumnName(column)).append('=')
                        .append(value.getClass().getName()).append(':').append(value)
                        .append(" type=").append(meta.getColumnType(column))
                        .append(" class=").append(meta.getColumnClassName(column)).append("; ");
            }
        }
        return profile.toString();
    }

    /**
     * getObject's classes only: at ojdbc's default a FLOAT's class name says
     * Double while getObject returns a BigDecimal - an allowed difference.
     */
    private static String getObjectClasses(Connection connection, String table)
            throws SQLException {
        StringBuilder profile = new StringBuilder();
        try (connection; Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("select fl, f10, re, dp, n from " + table)) {
            rows.next();
            for (int column = 1; column <= 5; column++) {
                profile.append(rows.getObject(column).getClass().getName()).append(' ');
            }
        }
        return profile.toString();
    }

    // ------------------------------------------------------------- helpers --

    /** A connection to be made inside the comparison, whose refusal is a result too. */
    private interface Opener {
        Connection open() throws SQLException;
    }

    /** A getter's answer: its class and value, or that it refused - not with which SQLSTATE. */
    private interface Read {
        Object get() throws SQLException;
    }

    private static String read(Read getter) {
        try {
            Object value = getter.get();
            if (value instanceof java.util.Date date) {
                // The milliseconds too: toString does not show the zone.
                return value.getClass().getSimpleName() + ":" + value + "@" + date.getTime();
            }
            return value == null ? "null" : value.getClass().getSimpleName() + ":" + value;
        } catch (SQLException refused) {
            return "refused";
        }
    }

    /** {@code {"name", "value", ...}} as URL options for seclume: {@code &name=value...}. */
    private static String urlOptions(String[] option) {
        StringBuilder url = new StringBuilder();
        for (int i = 0; i + 1 < option.length; i += 2) {
            url.append('&').append(option[i]).append('=').append(option[i + 1]);
        }
        return url.toString();
    }

    /** The same as connection properties for the vendor's driver. */
    private static Properties properties(String[] option) {
        Properties properties = new Properties();
        for (int i = 0; i + 1 < option.length; i += 2) {
            properties.setProperty(option[i], option[i + 1]);
        }
        return properties;
    }

    /**
     * A table name of this run's own: other runs use the same servers at the
     * same time, and a shared name is dropped under them.
     */
    private static String unique(String prefix) {
        return prefix + "_" + ProcessHandle.current().pid() + "_"
                + Long.toHexString(System.nanoTime() & 0xffffff);
    }

    private static String text(Statement statement, String query) throws SQLException {
        try (ResultSet rows = statement.executeQuery(query)) {
            rows.next();
            return rows.getString(1);
        }
    }
}
