package space.seclume.oracle.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.MemorySegment;
import java.math.BigDecimal;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;
import space.seclume.oracle.net.OracleColumn;
import space.seclume.oracle.net.OracleDate;
import space.seclume.oracle.net.OracleNumber;
import space.seclume.oracle.net.TtcRow;

/**
 * {@code getObject} on a DATE, a TIMESTAMP and a NUMBER, taken from the bytes
 * and not from their text: the value that text gave, and its refusal where it
 * was refused.
 */
class OraObjectValuesTest {

    private interface Check {
        void on(OraResultSet rows) throws SQLException;
    }

    private static void read(int type, byte[] value, Check check) throws SQLException {
        OracleColumn column = new OracleColumn("C", type, 0, 0, 22, 22, 873, true);
        try (WireBuffer in = new WireBuffer(64);
             OraResultBlock block = new OraResultBlock(List.of(column))) {
            in.putByte((byte) value.length);
            in.putBytes(MemorySegment.ofArray(value));
            TtcRow row = new TtcRow(in, List.of(column));
            row.read(0, null);
            block.append(row);
            try (OraResultSet rows = new OraResultSet(block, null)) {
                assertTrue(rows.next());
                check.on(rows);
            }
        }
    }

    private static byte[] date(int year, int... rest) {
        byte[] bytes = new byte[2 + rest.length];
        bytes[0] = (byte) (year / 100 + 100);
        bytes[1] = (byte) (year % 100 + 100);
        for (int i = 0; i < rest.length; i++) {
            bytes[i + 2] = (byte) rest[i];
        }
        return bytes;
    }

    private static void sameAsItsText(int type, byte[] value) throws SQLException {
        Timestamp expected = Timestamp.valueOf(OracleDate.toText(
                nativeCopy(value), 0, value.length));
        read(type, value, rows -> assertEquals(expected, rows.getObject(1)));
    }

    private static MemorySegment nativeCopy(byte[] value) {
        MemorySegment copy = java.lang.foreign.Arena.ofAuto().allocate(value.length);
        copy.copyFrom(MemorySegment.ofArray(value));
        return copy;
    }

    @Test
    void aDateIsTheTimestampOfItsText() throws SQLException {
        sameAsItsText(OracleColumn.TYPE_DATE, date(2024, 2, 29, 14, 14, 15));
        sameAsItsText(OracleColumn.TYPE_DATE, date(1, 1, 1, 1, 1, 1));          // Julian days
        sameAsItsText(OracleColumn.TYPE_DATE, date(1582, 10, 4, 24, 60, 60));
        sameAsItsText(OracleColumn.TYPE_DATE, date(9999, 12, 31, 24, 60, 60));
        for (int hour = 1; hour <= 24; hour++) {
            // The hour the JVM's zone skips, in Vienna and in New York.
            sameAsItsText(OracleColumn.TYPE_DATE, date(2024, 3, 31, hour, 31, 1));
            sameAsItsText(OracleColumn.TYPE_DATE, date(2024, 3, 10, hour, 31, 1));
        }
        sameAsItsText(OracleColumn.TYPE_TIMESTAMP,
                date(2024, 5, 6, 8, 9, 10, 0x3b, 0x9a, 0xc9, 0xff));     // .999999999
        sameAsItsText(OracleColumn.TYPE_TIMESTAMP, date(2024, 5, 6, 8, 9, 10, 0, 0, 0, 1));
        read(OracleColumn.TYPE_DATE, new byte[0], rows -> assertNull(rows.getObject(1)));
    }

    /** A year before Christ and a day there is not: refused, as the text was. */
    @Test
    void whatTheTextRefusedIsRefused() throws SQLException {
        read(OracleColumn.TYPE_DATE, new byte[] {99, 57, 3, 15, 1, 1, 1},
                rows -> assertThrows(SQLException.class, () -> rows.getObject(1)));
        read(OracleColumn.TYPE_DATE, date(2023, 2, 30, 1, 1, 1),
                rows -> assertThrows(SQLException.class, () -> rows.getObject(1)));
        read(OracleColumn.TYPE_DATE, new byte[] {120, 124, 1},
                rows -> assertThrows(SQLException.class, () -> rows.getObject(1)));
    }

    @Test
    void aNumberKeepsItsValueAndScale() throws SQLException {
        for (String text : new String[] {"0", "7", "-7", "1200", "12.5", "-0.05",
                "99999999999999999999999999999999999999"}) {
            try (WireBuffer out = new WireBuffer(64)) {
                OracleNumber.encodeText(out, text);
                byte[] value = new byte[out.getByte(0)];
                for (int i = 0; i < value.length; i++) {
                    value[i] = out.getByte(i + 1);
                }
                read(OracleColumn.TYPE_NUMBER, value, rows -> {
                    assertEquals(new BigDecimal(text), rows.getObject(1));
                    assertEquals(new BigDecimal(text), rows.getBigDecimal(1));
                    assertEquals(text, rows.getString(1));
                });
            }
        }
        read(OracleColumn.TYPE_NUMBER, new byte[] {(byte) 0xc1, 2, 0}, rows -> {
            SQLException refused = assertThrows(SQLException.class, () -> rows.getBigDecimal(1));
            assertEquals("22018", refused.getSQLState());
            assertEquals("22018", assertThrows(SQLException.class,
                    () -> rows.getObject(1)).getSQLState());
        });
        read(OracleColumn.TYPE_NUMBER, new byte[0], rows -> assertNull(rows.getBigDecimal(1)));
    }
}
