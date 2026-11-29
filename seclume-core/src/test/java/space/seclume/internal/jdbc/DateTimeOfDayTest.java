package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.LocalDateTime;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * getDate keeps the time of day in the {@code java.sql.Date}'s milliseconds
 * where the driver says so (Oracle's DATE, as ojdbc does), and gives midnight
 * where it does not.
 */
class DateTimeOfDayTest {

    private static final LocalDateTime VALUE = LocalDateTime.of(2026, 11, 28, 13, 45, 10);

    @Test
    void theTimeOfDayIsKeptWhereTheDriverSaysSo() throws Exception {
        try (OneStamp rows = new OneStamp(true)) {
            assertTrue(rows.next());
            assertEquals(Timestamp.valueOf(VALUE).getTime(), rows.getDate(1).getTime());
            assertEquals("2026-11-28", rows.getDate(1).toString(), "still printed as the day");
        }
    }

    @Test
    void midnightOtherwise() throws Exception {
        try (OneStamp rows = new OneStamp(false)) {
            assertTrue(rows.next());
            assertEquals(Timestamp.valueOf(VALUE.toLocalDate().atStartOfDay()).getTime(),
                    rows.getDate(1).getTime());
        }
    }

    @Test
    void aDriverThatSaysNothingGivesMidnight() throws Exception {
        try (OneStamp rows = new OneStamp(null)) {
            assertTrue(rows.next());
            assertEquals(Timestamp.valueOf(VALUE.toLocalDate().atStartOfDay()).getTime(),
                    rows.getDate(1).getTime());
        }
    }

    /** One row, one column holding {@link #VALUE} as fields; null keeps the default answer. */
    private static final class OneStamp extends ReadOnlyResultSet {
        private final Boolean keepsTime;

        OneStamp(Boolean keepsTime) {
            super(null);
            this.keepsTime = keepsTime;
        }

        @Override protected boolean dateKeepsTimeOfDay(int column) {
            return keepsTime == null ? super.dateKeepsTimeOfDay(column) : keepsTime;
        }
        @Override protected LocalDateTime localDateTimeAt(int column) { return VALUE; }
        @Override protected int rowCount() { return 1; }
        @Override protected int columnCount() { return 1; }
        @Override protected void moveTo(int row) { }
        @Override protected boolean isNullAt(int column) { return false; }
        @Override protected String stringAt(int column) { return "2026-11-28 13:45:10"; }
        @Override protected long longAt(int column) { throw new UnsupportedOperationException(); }
        @Override protected double doubleAt(int column) { throw new UnsupportedOperationException(); }
        @Override protected byte[] bytesAt(int column) { throw new UnsupportedOperationException(); }
        @Override protected boolean booleanAt(int column) { throw new UnsupportedOperationException(); }
        @Override protected Object objectAt(int column) { return Timestamp.valueOf(VALUE); }
        @Override protected int columnIndexOf(String label) { return label.equals("d") ? 0 : -1; }
        @Override protected ResultSetMetaData metaData() throws SQLException {
            return new ListResultSet(new String[] {"d"}, new int[] {Types.TIMESTAMP},
                    new String[] {"date"}, List.of()).getMetaData();
        }
        @Override protected void release() { }
    }
}
