package space.seclume.mysql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.Connection;
import java.sql.Date;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.LocalDate;
import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * One value read through a {@code Statement} and through a {@code PreparedStatement}: the two
 * protocols of MySQL, and one answer. A flag in a {@code char(1)} was refused where the
 * statement was prepared, 1e300 was {@code Long.MAX_VALUE} there, and 0.1 false.
 */
@Timeout(120)
class LocalSameInBothProtocolsTest {

    private static String url;

    @BeforeAll
    static void findTheServer() {
        url = LocalMySqlServer.url();
    }

    @FunctionalInterface
    private interface Read {
        Object from(ResultSet row) throws SQLException;
    }

    private static String answer(ResultSet row, Read read) throws SQLException {
        row.next();
        try {
            return String.valueOf(read.from(row));
        } catch (SQLException refused) {
            assertFalse(refused.getMessage().contains("hunter2"), refused.getMessage());
            assertFalse(String.valueOf(refused.getCause()).contains("hunter2"));
            return "refused";
        }
    }

    @Test
    void theTwoProtocolsGiveOneAnswer() throws Exception {
        Map<String, String[]> expected = new LinkedHashMap<>();
        //                                    getBoolean, getLong, getDouble
        expected.put("cast('Y' as char(1))", new String[] {"true", "refused", "refused"});
        expected.put("cast('n' as char(1))", new String[] {"false", "refused", "refused"});
        expected.put("cast('true' as char(4))", new String[] {"true", "refused", "refused"});
        expected.put("cast('0' as char(1))", new String[] {"false", "0", "0.0"});
        expected.put("cast('hunter2' as char(7))", new String[] {"refused", "refused", "refused"});
        expected.put("''", new String[] {"false", "0", "refused"});
        expected.put("1e300", new String[] {"true", "refused", "1.0E300"});
        expected.put("0.1e0", new String[] {"true", "0", "0.1"});
        expected.put("0e0", new String[] {"false", "0", "0.0"});
        expected.put("-2.5e0", new String[] {"true", "-2", "-2.5"});
        expected.put("0.5", new String[] {"true", "refused", "0.5"});
        expected.put("cast(18446744073709551615 as unsigned)",
                new String[] {null, "refused", "1.8446744073709552E19"});
        expected.put("cast(9223372036854775809 as unsigned)",
                new String[] {null, "refused", "9.223372036854776E18"});
        try (Connection connection = DriverManager.getConnection(url);
             Statement plain = connection.createStatement()) {
            Read[] reads = {row -> row.getBoolean(1), row -> row.getLong(1), row -> row.getDouble(1)};
            for (Map.Entry<String, String[]> one : expected.entrySet()) {
                String sql = "select " + one.getKey();
                for (int i = 0; i < reads.length; i++) {
                    if (one.getValue()[i] == null) {
                        continue;
                    }
                    try (ResultSet row = plain.executeQuery(sql)) {
                        assertEquals(one.getValue()[i], answer(row, reads[i]), sql + " text " + i);
                    }
                    try (PreparedStatement prepared = connection.prepareStatement(sql);
                         ResultSet row = prepared.executeQuery()) {
                        assertEquals(one.getValue()[i], answer(row, reads[i]), sql + " binary " + i);
                    }
                }
            }
        }
    }

    @Test
    void aBitIsItsNumberInBoth() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Statement plain = connection.createStatement()) {
            plain.execute("create temporary table seclume_bits (b bit(12))");
            plain.execute("insert into seclume_bits values (b'101010101010')");
            String sql = "select b from seclume_bits";
            try (ResultSet text = plain.executeQuery(sql);
                 PreparedStatement prepared = connection.prepareStatement(sql);
                 ResultSet binary = prepared.executeQuery()) {
                for (ResultSet row : new ResultSet[] {text, binary}) {
                    row.next();
                    assertEquals(2730.0, row.getDouble(1));
                    assertEquals(new java.math.BigDecimal(2730), row.getBigDecimal(1));
                }
            }
        }
    }

    /** getObject reads the fields and no text of them; the values are what they were. */
    @Test
    void anObjectIsTheSameInBoth() throws Exception {
        String sql = "select cast('2024-03-31 02:30:00.123400' as datetime(6)), "
                + "cast('2024-06-01 10:00:00' as datetime), cast('2024-06-01 10:00:00' as datetime(6)), "
                + "cast('0001-01-01 00:00:00' as datetime), cast(-12.340 as decimal(10, 3)), "
                + "cast('99999999999999999999.5' as decimal(30, 1)), timestamp '2024-06-01 10:00:00.5', "
                + "date '2024-02-29'";
        Object[] expected = {java.time.LocalDateTime.parse("2024-03-31T02:30:00.1234"),
                java.time.LocalDateTime.parse("2024-06-01T10:00"),
                java.time.LocalDateTime.parse("2024-06-01T10:00"),
                java.time.LocalDateTime.parse("0001-01-01T00:00"),
                new java.math.BigDecimal("-12.340"),
                new java.math.BigDecimal("99999999999999999999.5"),
                java.time.LocalDateTime.parse("2024-06-01T10:00:00.5"), Date.valueOf("2024-02-29")};
        try (Connection connection = DriverManager.getConnection(url);
             Statement plain = connection.createStatement()) {
            plain.execute("create temporary table seclume_stamps (s timestamp(3) null)");
            plain.execute("insert into seclume_stamps values ('2024-06-01 10:00:00.125'), (null)");
            try (ResultSet text = plain.executeQuery(sql);
                 PreparedStatement prepared = connection.prepareStatement(sql);
                 ResultSet binary = prepared.executeQuery()) {
                for (ResultSet row : new ResultSet[] {text, binary}) {
                    row.next();
                    for (int i = 0; i < expected.length; i++) {
                        assertEquals(expected[i], row.getObject(i + 1), "column " + (i + 1));
                    }
                }
            }
            String stamps = "select s from seclume_stamps order by s is null";
            try (ResultSet text = plain.executeQuery(stamps);
                 PreparedStatement prepared = connection.prepareStatement(stamps);
                 ResultSet binary = prepared.executeQuery()) {
                for (ResultSet row : new ResultSet[] {text, binary}) {
                    row.next();
                    assertEquals(java.sql.Timestamp.valueOf("2024-06-01 10:00:00.125"), row.getObject(1));
                    row.next();
                    assertEquals(null, row.getObject(1));
                }
            }
        }
    }

    /** MySQL has no days before Christ. It was given one in the year 44. */
    @Test
    void aDayBeforeChristIsNotStoredAsAnother() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Statement plain = connection.createStatement()) {
            plain.execute("create temporary table seclume_days (d date)");
            try (PreparedStatement insert = connection.prepareStatement(
                    "insert into seclume_days values (?)")) {
                insert.setDate(1, Date.valueOf(LocalDate.of(-43, 3, 15)));
                assertThrows(SQLException.class, insert::executeUpdate);
            }
        }
    }
}
