package space.seclume.oracle.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;
import space.seclume.oracle.net.OracleColumn;
import space.seclume.oracle.net.TtcRow;

/**
 * A {@code BINARY_DOUBLE} read as a long and as a boolean: 1e300 was {@code Long.MAX_VALUE},
 * what is no number 0, and 5.0 false, its text beginning with no 1.
 */
class OraNumberGettersTest {

    @FunctionalInterface
    private interface Check {
        void of(ResultSet row) throws SQLException;
    }

    private static void row(int type, byte[] value, Check check) throws SQLException {
        OracleColumn column = new OracleColumn("T", type, 4000, 0, 255, 255, 873, true);
        try (WireBuffer in = new WireBuffer(value.length + 3)) {
            in.putByte((byte) value.length);
            for (byte b : value) {
                in.putByte(b);
            }
            TtcRow cells = new TtcRow(in, List.of(column));
            cells.read(0, null);
            try (OraResultBlock block = new OraResultBlock(List.of(column))) {
                block.append(cells);
                try (OraResultSet rows = new OraResultSet(block, null)) {
                    assertTrue(rows.next());
                    check.of(rows);
                }
            }
        }
    }

    /** As Oracle writes one: the sign bit of what is not negative set, a negative one flipped. */
    private static byte[] binaryDouble(double value) {
        long bits = Double.doubleToRawLongBits(value);
        return ByteBuffer.allocate(8).putLong(bits < 0 ? ~bits : bits | Long.MIN_VALUE).array();
    }

    @Test
    void aBinaryDoubleIsTrueUnlessItIsZero() throws Exception {
        for (double value : new double[] {5.0, 0.1, -3, 1, 1e300, 0}) {
            row(OracleColumn.TYPE_BINARY_DOUBLE, binaryDouble(value), rows -> {
                assertEquals(value, rows.getDouble(1));
                assertEquals(value != 0, rows.getBoolean(1), "" + value);
            });
        }
    }

    @Test
    void aBinaryDoublePastTheLongsIsRefused() throws Exception {
        for (double value : new double[] {1e300, -1e300, Double.NaN, Double.POSITIVE_INFINITY}) {
            row(OracleColumn.TYPE_BINARY_DOUBLE, binaryDouble(value), rows ->
                    assertEquals("22003", assertThrows(SQLException.class,
                            () -> rows.getLong(1)).getSQLState(), "" + value));
        }
        row(OracleColumn.TYPE_BINARY_DOUBLE, binaryDouble(-7.9),
                rows -> assertEquals(-7, rows.getLong(1)));
    }

    /** Neither the message nor the cause that is logged with it has the column's text. */
    @Test
    void aTextThatIsNoNumberIsNotQuoted() throws Exception {
        row(OracleColumn.TYPE_VARCHAR, "hunter2".getBytes(StandardCharsets.US_ASCII), rows -> {
            for (SQLException refused : new SQLException[] {
                    assertThrows(SQLException.class, () -> rows.getLong(1)),
                    assertThrows(SQLException.class, () -> rows.getDouble(1))}) {
                assertEquals("22018", refused.getSQLState());
                assertFalse(refused.getMessage().contains("hunter2"), refused.getMessage());
                assertFalse(String.valueOf(refused.getCause()).contains("hunter2"));
            }
        });
    }
}
