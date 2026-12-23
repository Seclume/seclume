package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.SQLException;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * Column types for bulk loads and table-valued parameters: never narrower
 * than a value that has to go in (found in review, 25.09.2026 - a double in a
 * column typed real from a float before it lost half its digits).
 */
class TdsBulkTest {

    /** A row shorter than the columns says nothing of those it lacks; check() refuses it as it is sent. */
    @Test
    void aShortRowInTheSampleIsNoFailure() throws Exception {
        List<TdsBulk.Column> columns = TdsBulk.columns(new String[] {"a", "b"},
                List.of(new Object[] {1}, new Object[] {2, 3L}), null);
        assertEquals(TdsBulk.Kind.BIGINT, columns.get(1).kind());
    }

    @Test
    void aDoubleAfterAFloatMakesTheColumnFloat() throws SQLException {
        List<Object[]> sample = List.of(new Object[] {1.5f}, new Object[] {0.1234567890123d});
        List<TdsBulk.Column> columns = TdsBulk.columns(new String[] {"x"}, sample, null);
        assertEquals(TdsBulk.Kind.FLOAT, columns.get(0).kind());
        TdsBulk.check(columns, sample.get(1), 2);
    }

    @Test
    void aLongAfterAnIntMakesTheColumnBigint() throws SQLException {
        List<Object[]> sample = List.of(new Object[] {1}, new Object[] {1L << 40});
        assertEquals(TdsBulk.Kind.BIGINT,
                TdsBulk.columns(new String[] {"n"}, sample, null).get(0).kind());
    }

    @Test
    void aDoubleIsRefusedInARealColumnRatherThanCut() throws SQLException {
        List<TdsBulk.Column> columns = TdsBulk.columns(new String[] {"x"},
                List.<Object[]>of(new Object[] {1.5f}), null);
        assertEquals(TdsBulk.Kind.REAL, columns.get(0).kind());
        SQLException refused = assertThrows(SQLException.class,
                () -> TdsBulk.check(columns, new Object[] {0.1234567890123d}, 1001));
        assertEquals("22005", refused.getSQLState());
    }

    private static void refused(Object sample, Object value, String because) throws SQLException {
        List<TdsBulk.Column> columns = TdsBulk.columns(new String[] {"at"},
                List.<Object[]>of(new Object[] {sample}), null);
        SQLException refused = assertThrows(SQLException.class,
                () -> TdsBulk.check(columns, new Object[] {value}, 7), String.valueOf(value));
        assertEquals("22008", refused.getSQLState(), refused.getMessage());
        org.junit.jupiter.api.Assertions.assertTrue(refused.getMessage().startsWith("row 7, column at: ")
                && refused.getMessage().contains(because), refused.getMessage());
    }

    private static void taken(Object sample, Object value) throws SQLException {
        List<TdsBulk.Column> columns = TdsBulk.columns(new String[] {"at"},
                List.<Object[]>of(new Object[] {sample}), null);
        TdsBulk.check(columns, new Object[] {value}, 7);
    }

    /** What the three bytes of days or whole minutes of offset cannot hold is refused, not wrapped. */
    @Test
    void aDateTheTypeCannotHoldIsRefused() throws SQLException {
        java.time.LocalDate day = java.time.LocalDate.of(2026, 12, 23);
        refused(day, java.time.LocalDate.of(47961, 6, 8), "year 47961");
        refused(day, java.time.LocalDate.of(0, 12, 31), "year 0");
        refused(day, java.sql.Date.valueOf(java.time.LocalDate.of(10000, 1, 1)), "year 10000");
        taken(day, java.time.LocalDate.of(1, 1, 1));
        taken(day, java.time.LocalDate.of(9999, 12, 31));
        taken(day, java.time.LocalDate.of(2024, 2, 29));

        java.time.LocalDateTime at = java.time.LocalDateTime.of(2026, 12, 23, 12, 0);
        refused(at, java.time.LocalDateTime.of(10000, 1, 1, 0, 0), "year 10000");
        taken(at, java.time.LocalDateTime.of(9999, 12, 31, 23, 59, 59, 999_999_900));

        java.time.OffsetDateTime moment = java.time.OffsetDateTime.of(at, java.time.ZoneOffset.UTC);
        refused(moment, java.time.OffsetDateTime.of(2026, 12, 23, 12, 15, 0, 0,
                java.time.ZoneOffset.ofHoursMinutesSeconds(1, 0, 30)), "has seconds");
        refused(moment, java.time.OffsetDateTime.of(2026, 12, 23, 12, 0, 0, 0,
                java.time.ZoneOffset.ofHours(-15)), "fourteen hours");
        // Locally in 9999, already in 10000 in UTC.
        refused(moment, java.time.OffsetDateTime.of(9999, 12, 31, 23, 0, 0, 0,
                java.time.ZoneOffset.ofHours(-2)), "year 10000");
        // Locally in year 1, still in year 0 in UTC.
        refused(moment, java.time.OffsetDateTime.of(1, 1, 1, 0, 30, 0, 0,
                java.time.ZoneOffset.ofHours(1)), "year 0");
        taken(moment, java.time.OffsetDateTime.of(2026, 12, 31, 23, 30, 0, 0,
                java.time.ZoneOffset.ofHoursMinutes(-14, 0)));
        taken(moment, java.time.OffsetDateTime.of(2026, 1, 1, 0, 30, 0, 0,
                java.time.ZoneOffset.ofHoursMinutes(5, 45)));
    }
}
