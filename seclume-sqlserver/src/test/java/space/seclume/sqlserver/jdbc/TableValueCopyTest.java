package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

/** A table value is a copy of the rows as they were when it was made. */
class TableValueCopyTest {

    @Test
    void theCallersObjectsCanChangeAfterwards() throws SQLException {
        byte[] bytes = {1, 2};
        java.sql.Date date = java.sql.Date.valueOf("2026-12-01");
        java.sql.Timestamp at = java.sql.Timestamp.valueOf("2026-12-01 10:00:00.123456");
        Object[] row = {1, bytes, date, at};
        TableValue value = TableValue.of("dbo.lines", List.<Object[]>of(row));
        bytes[0] = 9;
        date.setTime(java.sql.Date.valueOf("2027-01-01").getTime());
        at.setNanos(999_000_000);
        row[0] = 2;
        Object[] kept = value.rows().get(0);
        assertEquals(1, kept[0]);
        assertArrayEquals(new byte[] {1, 2}, (byte[]) kept[1]);
        assertEquals(java.sql.Date.valueOf("2026-12-01"), kept[2]);
        assertEquals(123_456_000, ((java.sql.Timestamp) kept[3]).getNanos());
    }

    /** One array reused for every row - a reader loop - still gives distinct rows. */
    @Test
    void oneArrayReusedForEveryRow() throws SQLException {
        Object[] reused = new Object[2];
        byte[] buffer = new byte[1];
        List<Object[]> rows = new ArrayList<>();
        Iterable<Object[]> source = () -> new java.util.Iterator<>() {
            private int n;

            @Override
            public boolean hasNext() {
                return n < 1001;
            }

            @Override
            public Object[] next() {
                n++;
                buffer[0] = (byte) n;
                reused[0] = n;
                reused[1] = buffer;
                return reused;
            }
        };
        source.forEach(r -> rows.add(r));
        TableValue value = TableValue.of("dbo.lines", source);
        assertEquals(1001, value.size());
        assertEquals(1, value.rows().get(0)[0]);
        assertEquals((byte) 1, ((byte[]) value.rows().get(0)[1])[0]);
        assertEquals(1000, value.rows().get(999)[0]);
        assertEquals((byte) 1001, ((byte[]) value.rows().get(1000)[1])[0]);
    }

    @Test
    void aNullRowIsRefusedWithItsNumber() {
        SQLException refused = assertThrows(SQLException.class, () -> TableValue.of("dbo.lines",
                Arrays.asList(new Object[] {1}, null)));
        assertTrue(refused.getMessage().startsWith("row 2 "), refused.getMessage());
        assertEquals("22023", refused.getSQLState());
    }
}
