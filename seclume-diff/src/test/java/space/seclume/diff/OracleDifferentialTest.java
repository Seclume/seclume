package space.seclume.diff;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Date;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.List;
import java.util.Properties;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.tck.TestHosts;

/**
 * seclume against ojdbc, on the same Oracle, over the same values.
 *
 * <p>The fourth oracle and the one least like the others. Oracle has a single
 * numeric type - {@code NUMBER} carries integers, decimals and floats alike
 * and its precision is declared rather than implied by a width - its
 * {@code DATE} has a time of day in it, and an empty string is a null. None of
 * that has a counterpart in the other three, so none of the shared code has
 * been exercised on it.
 *
 * <p>The empty string is worth its own note: writing {@code ''} into a
 * {@code varchar2} stores a null, and reading it back gives null. That is
 * Oracle's own behaviour and not a driver's - the point of having it in the
 * corpus is that <b>both</b> drivers have to report it the same way.
 */
@Timeout(300)
class OracleDifferentialTest {

    private static final String HOST =
            System.getProperty("seclume.oracle.host", TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.oracle.port", 1521);
    private static final String USER =
            System.getProperty("seclume.oracle.user", "seclume_test");
    private static final String SERVICE =
            System.getProperty("seclume.oracle.service", "FREEPDB1");

    private static String seclumeUrl;
    private static String vendorUrl;

    @BeforeAll
    static void findTheServer() throws Exception {
        Path file = locate();
        Assumptions.assumeTrue(file != null, "no .local-oracle-password");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException unreachable) {
            Assumptions.abort("no Oracle listener on " + HOST + ":" + PORT);
        }
        seclumeUrl = "jdbc:seclume:oracle://" + HOST + ":" + PORT + "/" + SERVICE
                + "?tls=off&user=" + USER + "&provider=file&path="
                + file.toString().replace('\\', '/');
        vendorUrl = "jdbc:oracle:thin:@//" + HOST + ":" + PORT + "/" + SERVICE;
    }

    static Connection seclume() throws SQLException {
        return DriverManager.getConnection(seclumeUrl);
    }

    static Connection vendor() throws SQLException {
        return DriverManager.getConnection(vendorUrl, vendorProperties());
    }

    private static Properties vendorProperties() throws SQLException {
        Properties properties = new Properties();
        properties.setProperty("user", USER);
        properties.setProperty("password", password());
        return properties;
    }

    /** seclume with more URL options, {@code "&name=value"}. */
    static Connection seclume(String more) throws SQLException {
        return DriverManager.getConnection(seclumeUrl + more);
    }

    /** The vendor's driver with more connection properties. */
    static Connection vendor(Properties more) throws SQLException {
        Properties properties = new Properties();
        properties.putAll(more);
        properties.putAll(vendorProperties());
        return DriverManager.getConnection(vendorUrl, properties);
    }

    // ----------------------------------------------------------- the corpus --

    /**
     * {@code NUMBER}, in the three shapes it takes.
     *
     * <p>Declared without precision it is whatever was put in it, which is
     * where two drivers most easily disagree about what to hand back.
     */
    @Test
    void numbersAgree() throws Exception {
        run("diff_ora_num", List.of(
                Differential.Column.of("c_int", "number(10)",
                        0, -1, Integer.MIN_VALUE, Integer.MAX_VALUE, null),
                Differential.Column.of("c_long", "number(19)",
                        0L, -1L, Long.MIN_VALUE, Long.MAX_VALUE, null),
                Differential.Column.of("c_dec", "number(20,6)",
                        new BigDecimal("0.000000"), new BigDecimal("-1.500000"),
                        new BigDecimal("12345678901234.123456"), null),
                // The range stops at what ojdbc can bind, not at what the
                // column can hold. setObject on a Double routes through
                // NUMBER in ojdbc whatever the target type is, so anything
                // past about 1e125 throws IllegalArgumentException
                // "Overflow" before it reaches the server - even into a
                // binary_double, which holds it comfortably. seclume takes
                // Double.MAX_VALUE without complaint; there is simply no
                // oracle to check it against.
                Differential.Column.of("c_double", "binary_double",
                        0.0d, -0.0d, 1.0d / 3.0d, 1.0e120d, null),
                Differential.Column.of("c_float", "binary_float",
                        0.0f, -0.0f, 1.5f, null)));
    }

    @Test
    void textAgrees() throws Exception {
        run("diff_ora_text", List.of(
                Differential.Column.of("c_varchar", "varchar2(64)",
                        " ", "trailing ", "quote'double\"", null),
                Differential.Column.of("c_nvarchar", "nvarchar2(64)",
                        "grüß", "€ 中文", null),
                Differential.Column.of("c_char", "char(8)", "abc", "12345678", null)));
    }

    /**
     * {@code DATE} carries a time of day, which surprises everyone once.
     *
     * <p>So a {@code java.sql.Date} written into one and read back is not
     * obviously the same thing, and the two drivers have to agree about what
     * it became.
     */
    @Test
    void temporalsAgree() throws Exception {
        run("diff_ora_time", List.of(
                Differential.Column.of("c_date", "date",
                        Date.valueOf("2026-09-21"), Date.valueOf("1970-01-01"), null),
                Differential.Column.of("c_ts", "timestamp(6)",
                        Timestamp.valueOf("2026-09-21 12:00:00"),
                        Timestamp.valueOf("2026-09-21 12:00:00.123456"), null)));
    }

    /**
     * What only Oracle has: a {@code NUMBER} without precision, which holds
     * whatever it is given, {@code FLOAT} with a binary precision, time zones
     * kept in the value or turned into the session's, and the two intervals.
     */
    @Test
    void oracleTypesAgree() throws Exception {
        run("diff_ora_types", List.of(
                Differential.Column.of("c_number", "number",
                        new BigDecimal("0"), new BigDecimal("-1.5"),
                        new BigDecimal("12345678901234567890.123456789"),
                        new BigDecimal("1E+100"), new BigDecimal("1E-100"), null),
                Differential.Column.of("c_float126", "float(126)",
                        new BigDecimal("0.1"), new BigDecimal("-3.25"), null),
                Differential.Column.of("c_tstz", "timestamp(6) with time zone",
                        Timestamp.valueOf("2026-09-21 12:00:00"),
                        Timestamp.valueOf("1999-12-31 23:59:59.999999"), null),
                Differential.Column.of("c_tsltz", "timestamp(6) with local time zone",
                        Timestamp.valueOf("2026-09-21 12:00:00"),
                        Timestamp.valueOf("2026-03-29 02:30:00"), null),
                Differential.Column.of("c_iym", "interval year(3) to month",
                        "+002-03", "-001-11", null),
                Differential.Column.of("c_ids", "interval day(3) to second(6)",
                        "+001 02:03:04.500000", "-000 00:00:01.000001", null)));
    }

    /** Oracle 23 on: {@code BOOLEAN} and {@code JSON} as types of their own. */
    @Test
    void newerTypesAgree() throws Exception {
        try (Connection probe = seclume()) {
            Assumptions.assumeTrue(probe.getMetaData().getDatabaseMajorVersion() >= 23,
                    "BOOLEAN and JSON columns are Oracle 23's");
        }
        run("diff_ora_new", List.of(
                Differential.Column.of("c_bool", "boolean", true, false, null),
                Differential.Column.of("c_json", "json",
                        "{\"a\":1}", "[1,\"two\",null]", null)));
    }

    @Test
    void binaryAgrees() throws Exception {
        run("diff_ora_bytes", List.of(
                Differential.Column.of("c_raw", "raw(32)",
                        new byte[] {0},
                        new byte[] {0, 1, 2, (byte) 0xff, (byte) 0x80}, null)));
    }

    // --------------------------------------------------------------- running --

    private void run(String table, List<Differential.Column> columns) throws Exception {
        try (Connection mine = seclume(); Connection theirs = vendor()) {
            Differential differential = new Differential(mine, theirs, table);
            allowTheKnownAndHonestDifferences(differential);
            differential.run(columns);
            List<String> unused = differential.unusedAllowances(columns);
            assertTrue(unused.isEmpty(), () -> "seclume and ojdbc agree now where a "
                    + "difference is allowed - take it out here and from MIGRATING.md: " + unused);

            List<Differential.Finding> findings = differential.findings();
            assertTrue(findings.isEmpty(),
                    () -> "seclume and ojdbc disagree in " + findings.size() + " place(s):\n  "
                            + String.join("\n  ", findings.stream().map(Object::toString)
                                    .toList()));
        }
    }

    /**
     * Written after the first run, never before it.
     *
     * <p>That run produced findings in seven classes. Five were seclume bugs
     * and are fixed, and the first of them is the worst thing this whole
     * module has turned up:
     *
     * <ul>
     *   <li><b>Every {@code NVARCHAR2} value came back corrupted.</b> Oracle
     *       sends the national types in AL16UTF16 and seclume decoded them as
     *       UTF-8, so "gr&uuml;&szlig;" arrived as {@code \u0000g\u0000r} and two
     *       replacement characters. The column had been saying which
     *       character set it was in since the driver was written; nothing
     *       asked it. Silent text corruption, on ordinary text.
     *   <li><b>{@code nvarchar2} was reported as {@code VARCHAR2}</b> -
     *       Oracle sends one wire type for both and only the character set
     *       separates them.
     *   <li><b>{@code getString} on a {@code raw} decoded the bytes as
     *       characters</b>, and {@code getObject} returned that string while
     *       {@code getColumnClassName} promised {@code [B}.
     *   <li><b>{@code getPrecision} was 0 for every date and timestamp</b>,
     *       and for a {@code raw}.
     *   <li><b>{@code getColumnClassName} answered String for everything
     *       that was not a number</b> - raw, date, timestamp, float, boolean
     *       alike.
     * </ul>
     *
     * <p>The two below are conventions, and both are places where ojdbc
     * answers with something only ojdbc can use.
     */
    static void allowTheKnownAndHonestDifferences(Differential differential) {
        differential
                .allow("c_date.precision",
                        "ojdbc answers 7 for a DATE and 0 for a TIMESTAMP - 7 being the "
                        + "internal byte length of an Oracle date, which is not a number of "
                        + "characters and not something a caller can lay out a column with. "
                        + "seclume answers the printed width, 19 and 26, which is what its "
                        + "other three drivers answer for the same shape of value.")
                .allow("c_ts.precision", "the same.")
                .allow("c_ts.columnClassName",
                        "ojdbc names oracle.sql.TIMESTAMP, its own class. seclume names "
                        + "java.sql.Timestamp, which is what it returns and what any other "
                        + "driver would name. Matching would mean promising a class that is "
                        + "not on the class path unless ojdbc is.")
                .allow("c_double.columnType",
                        "ojdbc answers 101 and 100 for binary_double and binary_float - "
                        + "OracleTypes constants, outside java.sql.Types. seclume answers "
                        + "DOUBLE and REAL. A caller switching on java.sql.Types sees nothing "
                        + "it recognises in the vendor codes.")
                .allow("c_float.columnType", "the same.")
                .allow("c_double.getColumns.DATA_TYPE", "the same, in the catalogue.")
                .allow("c_float.getColumns.DATA_TYPE", "the same, in the catalogue.")
                // What only Oracle has. The values agree - getString is the
                // same for every one of them; what differs is what ojdbc
                // names them and hands back as an object.
                .allow("c_tstz.getObject",
                        "ojdbc returns oracle.sql.TIMESTAMPTZ, its own class; seclume returns "
                        + "java.time.OffsetDateTime, the type JDBC 4.2 names for a timestamp "
                        + "with time zone. getString is the same, and "
                        + "getObject(i, OffsetDateTime.class) works with both.")
                .allow("c_tstz.columnType",
                        "ojdbc answers -101 (OracleTypes.TIMESTAMPTZ); seclume answers "
                        + "TIMESTAMP_WITH_TIMEZONE (2014), the java.sql.Types code for it.")
                .allow("c_tstz.getColumns.DATA_TYPE", "the same, in the catalogue: 93 there.")
                .allow("c_tstz.columnClassName", "follows getObject.")
                .allow("c_tstz.precision", "the printed width, as for c_ts.")
                .allow("c_tsltz.getObject",
                        "ojdbc returns oracle.sql.TIMESTAMPLTZ; seclume returns a "
                        + "java.sql.Timestamp in the session's time zone. getString is the same.")
                .allow("c_tsltz.columnType",
                        "ojdbc answers -102 (OracleTypes.TIMESTAMPLTZ); seclume TIMESTAMP (93).")
                .allow("c_tsltz.getColumns.DATA_TYPE", "the same, in the catalogue.")
                .allow("c_tsltz.columnClassName", "follows getObject.")
                .allow("c_tsltz.precision", "the printed width, as for c_ts.")
                .allow("c_iym.columnType",
                        "ojdbc answers -103 (OracleTypes.INTERVALYM); java.sql.Types has no "
                        + "interval, so seclume answers OTHER.")
                .allow("c_iym.getColumns.DATA_TYPE", "the same, in the catalogue.")
                .allow("c_iym.columnClassName",
                        "ojdbc names oracle.sql.INTERVALYM; seclume returns the interval as "
                        + "the String getString gives, and names String.")
                .allow("c_ids.columnType", "-104 (OracleTypes.INTERVALDS), as for c_iym.")
                .allow("c_ids.getColumns.DATA_TYPE", "the same, in the catalogue.")
                .allow("c_ids.columnClassName", "oracle.sql.INTERVALDS, as for c_iym.")
                .allow("c_number.getString",
                        "ojdbc prints a NUMBER far from 1 in its own notation - 1E+100 as "
                        + "\"1.E100\"; seclume prints "
                        + "BigDecimal.toPlainString(), every digit. The values are equal.")
                .allow("c_float126.columnClassName",
                        "ojdbc names java.lang.Double for a FLOAT and returns a BigDecimal "
                        + "from getObject; seclume names the BigDecimal it returns.")
                .allow("c_bool.getString",
                        "ojdbc answers \"false\" for a SQL NULL in a BOOLEAN; seclume "
                        + "answers null, as getString does for a NULL of any other type.")
                .allow("c_json.getObject",
                        "ojdbc refuses getObject on JSON unless "
                        + "oracle.jdbc.jsonDefaultGetObjectType is set (ORA-18722); seclume "
                        + "returns the JSON text as a String.")
                .allow("c_json.wasNull", "the getObject ojdbc refuses comes first.")
                .allow("c_json.columnType",
                        "ojdbc answers 2016 (OracleTypes.JSON); seclume OTHER.")
                .allow("c_json.getColumns.DATA_TYPE", "the same, in the catalogue.")
                .allow("c_json.precision", "ojdbc answers -1, seclume 0: no width either way.")
                .allow("c_json.columnClassName",
                        "ojdbc names java.lang.Object; seclume the String it returns.");
    }

    static Path locate() {
        for (Path candidate : List.of(Path.of(".local-oracle-password"),
                Path.of("..", ".local-oracle-password"))) {
            if (Files.exists(candidate)) {
                return candidate.toAbsolutePath().normalize();
            }
        }
        return null;
    }

    /**
     * Read from the file on every call, not kept: other classes connect
     * through here while this one runs or after it ended, and a field this
     * class cleared at its end left them a null password.
     */
    private static String password() throws java.sql.SQLException {
        try {
            return Files.readString(locate()).trim();
        } catch (java.io.IOException unreadable) {
            throw new java.sql.SQLException("the Oracle password file cannot be read", unreadable);
        }
    }
}
