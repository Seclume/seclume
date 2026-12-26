package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.tck.TestHosts;

/**
 * The binary result format, and the two things that make it safe.
 *
 * <p>PostgreSQL will send a fixed-width value as its bytes rather than as a
 * run of digits, if the client asks per column in {@code Bind}. The saving is
 * real and small - an {@code int4} is four bytes instead of up to ten, and no
 * parse on the way in - and the risk is not small at all: <b>a value asked for
 * in binary and decoded as text is a wrong number, not an exception.</b> This
 * suite found that the hard way, with "column 1 is not an integer: *".
 *
 * <p>So two things are pinned here. The first is that it is actually used -
 * a green suite is entirely consistent with a switch that never fires, and
 * this whole feature would then be dead code that looks alive. The second is
 * that both formats give the same answers, checked value by value against the
 * same statement run with the format turned off.
 *
 * <p><b>The first execution is text by design.</b> The column types are not
 * known until the server has described them, and asking for binary on a type
 * this driver does not decode would be the wrong-number case. So the decision
 * is made from the second execution on - which is the shape that matters
 * anyway, because a framework prepares once and executes many times.
 */
@Timeout(180)
class BinaryResultsTest {

    /** Types the driver reads in binary, and one of each that does not. */
    private static final String SQL =
            "select cast(? as int4) as a, cast(? as int8) as b, cast(? as int2) as c, "
            + "cast(? as float8) as d, cast(? as float4) as e, cast(? as bool) as f, "
            + "cast(? as text) as g, cast(? as numeric) as h";

    private String url;

    @BeforeEach
    void findTheServer() throws Exception {
        String host = TestHosts.postgres();
        int port = TestHosts.postgresPort();
        Path password = null;
        for (Path candidate : List.of(Path.of(TestHosts.postgresPasswordFile()),
                TestHosts.inParent(TestHosts.postgresPasswordFile()))) {
            if (Files.isReadable(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no PostgreSQL password file");
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(host, port), 2000);
        } catch (IOException unreachable) {
            Assumptions.abort("no PostgreSQL on " + host + ":" + port);
        }
        url = "jdbc:seclume:postgresql://" + host + ":" + port + "/seclume_test"
                + "?user=seclume_test&tls=off&provider=file&path="
                + password.toString().replace(java.io.File.separatorChar, '/');
    }

    /**
     * It is on, and only for the types that can be decoded.
     *
     * <p>Read out of {@code ResultSetMetaData}, which reports the format the
     * server actually sent - not what was asked for. The two agree, and asking
     * the answer is what makes this a test rather than a restatement.
     */
    @Test
    void theSecondExecutionComesBackBinaryWhereItCan() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
                PreparedStatement statement = connection.prepareStatement(SQL)) {
            bind(statement);
            statement.executeQuery().close();          // the first is text: see the class comment
            bind(statement);
            try (ResultSet rows = statement.executeQuery()) {
                assertTrue(rows.next());
                List<String> formats = formats(connection);
                assertEquals(List.of("a=binary", "b=binary", "c=binary", "d=binary",
                                "e=binary", "f=binary", "g=text", "h=text"), formats,
                        "either nothing was asked in binary, or something was asked for "
                        + "that this driver cannot decode");
            }
        }
    }

    /** And every value reads the same either way. */
    @Test
    void bothFormatsGiveTheSameValues() throws Exception {
        List<String> binary = readAll(true);
        List<String> text = readAll(false);
        assertEquals(text, binary,
                "the two formats disagree, which is the failure this feature can have that "
                + "produces no exception anywhere");
        assertTrue(binary.contains("a=-2147483648"), "the corpus lost its edge values: " + binary);
    }

    /**
     * The control that the switch is what decides it.
     *
     * <p>With it off the same statement comes back in text, second execution
     * and all. Without this the test above would be consistent with the server
     * having decided, or with the format never having been asked for.
     */
    @Test
    void withTheSwitchOffItStaysText() throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            connection.unwrap(space.seclume.postgresql.PgSession.class).setBinaryResults(false);
            try (PreparedStatement statement = connection.prepareStatement(SQL)) {
                bind(statement);
                statement.executeQuery().close();
                bind(statement);
                try (ResultSet rows = statement.executeQuery()) {
                    assertTrue(rows.next());
                    for (String one : formats(connection)) {
                        assertTrue(one.endsWith("=text"),
                                "a column came back binary with the switch off: " + one);
                    }
                }
            }
        }
    }

    private List<String> readAll(boolean binaryOn) throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            if (!binaryOn) {
                connection.unwrap(space.seclume.postgresql.PgSession.class)
                        .setBinaryResults(false);
            }
            try (PreparedStatement statement = connection.prepareStatement(SQL)) {
                bind(statement);
                statement.executeQuery().close();      // make the second one the binary one
                bind(statement);
                try (ResultSet rows = statement.executeQuery()) {
                    assertTrue(rows.next());
                    List<String> values = new ArrayList<>();
                    values.add("a=" + rows.getInt("a"));
                    values.add("b=" + rows.getLong("b"));
                    values.add("c=" + rows.getShort("c"));
                    values.add("d=" + rows.getDouble("d"));
                    values.add("e=" + rows.getFloat("e"));
                    values.add("f=" + rows.getBoolean("f"));
                    values.add("g=" + rows.getString("g"));
                    values.add("h=" + rows.getBigDecimal("h"));
                    // getString on every one of them too: that is the path that
                    // has to render the bytes rather than hand them over.
                    for (int i = 1; i <= 8; i++) {
                        values.add("s" + i + "=" + rows.getString(i));
                    }
                    return values;
                }
            }
        }
    }

    /**
     * Every getter on every type, not only the one that suits it.
     *
     * <p>The test above reads an integer with {@code getInt} and a double with
     * {@code getDouble}. Read the other way round the bytes were taken for the other kind
     * of number: {@code getDouble} of a 1 was 4.9E-324, {@code getInt} of a 1.5
     * 1069547520, {@code getBoolean} of a 1 false - from the second execution on, and
     * without an error.
     */
    @Test
    void everyGetterAgreesInBothFormats() throws Exception {
        String sql = "select 1::int2, 1::int4, 1::int8, 300::int4, (-7)::int8, 1.5::float4, "
                + "2::float4, 2.5::float8, 1e20::float8, 9007199254740993::int8, true, false, "
                + "0::int4, 'NaN'::float8, '\\x00ff5c78'::bytea, '\\x'::bytea, null::int4";
        List<String> binary = everyGetter(sql, true);
        assertEquals(everyGetter(sql, false), binary);
        assertTrue(binary.containsAll(List.of("1 double 1.0", "2 double 1.0", "3 double 1.0",
                "1 boolean true", "2 boolean true", "3 boolean true", "4 boolean true",
                "13 boolean false", "2 decimal 1", "7 decimal 2", "7 long 2", "5 decimal -7",
                "10 decimal 9007199254740993", "10 double 9.007199254740992E15",
                "11 long 1", "12 long 0", "6 long 22018", "6 float 1.5",
                "15 bytes [0, -1, 92, 120]", "15 string \\x00ff5c78", "15 raw \\x00ff5c78",
                "16 bytes []", "16 raw \\x", "5 raw -7", "4 raw 300", "11 raw t",
                "17 double 0.0 null")), binary.toString());
    }

    /**
     * {@code bytea_output=escape} is a setting of the server, the database or the role, and
     * its text was handed out as the value: other bytes than the ones stored.
     */
    @Test
    void byteaInTheEscapeFormatIsItsBytes() throws Exception {
        byte[] stored = new byte[256];
        for (int i = 0; i < 256; i++) {
            stored[i] = (byte) i;
        }
        String literal = java.util.HexFormat.of().formatHex(stored);
        try (Connection connection = DriverManager.getConnection(url);
                java.sql.Statement statement = connection.createStatement()) {
            statement.execute("set bytea_output = 'escape'");
            try (ResultSet rows = statement.executeQuery("select '\\x" + literal
                    + "'::bytea, array['\\x" + literal + "'::bytea]")) {
                assertTrue(rows.next());
                org.junit.jupiter.api.Assertions.assertArrayEquals(stored, rows.getBytes(1));
                org.junit.jupiter.api.Assertions.assertArrayEquals(stored,
                        ((byte[][]) rows.getArray(2).getArray())[0]);
            }
        }
    }

    /** What every getter says about every column: the value, or the error's SQLState. */
    private List<String> everyGetter(String sql, boolean binaryOn) throws Exception {
        List<String> said = new ArrayList<>();
        try (Connection connection = DriverManager.getConnection(url)) {
            connection.unwrap(space.seclume.postgresql.PgSession.class).setBinaryResults(binaryOn);
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.executeQuery().close();
                try (ResultSet rows = statement.executeQuery();
                        java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
                    assertTrue(rows.next());
                    java.lang.foreign.MemorySegment raw = arena.allocate(64);
                    for (int i = 1; i <= rows.getMetaData().getColumnCount(); i++) {
                        int column = i;
                        say(said, rows, i + " long ", () -> rows.getLong(column));
                        say(said, rows, i + " int ", () -> rows.getInt(column));
                        say(said, rows, i + " double ", () -> rows.getDouble(column));
                        say(said, rows, i + " float ", () -> rows.getFloat(column));
                        say(said, rows, i + " decimal ", () -> rows.getBigDecimal(column));
                        say(said, rows, i + " boolean ", () -> rows.getBoolean(column));
                        say(said, rows, i + " bytes ", () -> java.util.Arrays.toString(
                                rows.getBytes(column)));
                        say(said, rows, i + " raw ", () -> {
                            space.seclume.Sensitive memory =
                                    rows.unwrap(space.seclume.Sensitive.class);
                            int length = memory.readInto(column, raw);
                            assertEquals(memory.length(column), length);
                            StringBuilder text = new StringBuilder();
                            for (int b = 0; b < length; b++) {
                                text.append((char) raw.get(
                                        java.lang.foreign.ValueLayout.JAVA_BYTE, b));
                            }
                            return text;
                        });
                    }
                    // Not getString of the floats: PostgreSQL writes 2 and Java 2.0.
                    for (int i : new int[] {1, 2, 3, 4, 5, 10, 11, 12, 13, 15, 16}) {
                        say(said, rows, i + " string ", () -> rows.getString(i));
                    }
                }
            }
        }
        // The raw text of a binary float is Java's, for the same reason.
        said.removeIf(line -> line.matches("(6|7|8|9) raw .*"));
        return said;
    }

    private interface Getter {
        Object get() throws Exception;
    }

    private static void say(List<String> said, ResultSet rows, String what, Getter getter)
            throws Exception {
        String value;
        try {
            value = String.valueOf(getter.get()) + (rows.wasNull() ? " null" : "");
        } catch (java.sql.SQLException refused) {
            value = refused.getSQLState();
        }
        said.add(what + value);
    }

    /** Edge values, because the middle of a range never catches a sign error. */
    private static void bind(PreparedStatement statement) throws Exception {
        statement.setInt(1, Integer.MIN_VALUE);
        statement.setLong(2, Long.MIN_VALUE);
        statement.setShort(3, (short) -1);
        statement.setDouble(4, 1.0d / 3.0d);
        statement.setFloat(5, -0.5f);
        statement.setBoolean(6, true);
        statement.setString(7, "text stays text");
        statement.setBigDecimal(8, new java.math.BigDecimal("12345.6789"));
    }

    /** Each column as {@code name=binary} or {@code name=text}. */
    private static List<String> formats(Connection connection) throws Exception {
        List<space.seclume.postgresql.PgSession.Field> fields =
                connection.unwrap(space.seclume.postgresql.PgSession.class).fields();
        List<String> out = new ArrayList<>();
        for (space.seclume.postgresql.PgSession.Field field : fields) {
            out.add(field.name() + "=" + (field.format() == 1 ? "binary" : "text"));
        }
        return out;
    }
}
