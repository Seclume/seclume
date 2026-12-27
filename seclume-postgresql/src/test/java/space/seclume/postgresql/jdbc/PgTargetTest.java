package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.sql.SQLException;
import java.sql.Types;

import org.junit.jupiter.api.Test;

/** What {@code setObject(i, value, type)} sends - pgjdbc's values. */
class PgTargetTest {

    @Test
    void aNumberBecomesTheTypeAskedFor() throws SQLException {
        assertEquals((short) 5, PgTarget.of(5.7, Types.SMALLINT));
        assertEquals((short) -5, PgTarget.of("-5", Types.TINYINT));
        assertEquals(5, PgTarget.of(new BigDecimal("5.7"), Types.INTEGER));
        assertEquals(1, PgTarget.of(true, Types.INTEGER));
        assertEquals(0L, PgTarget.of(false, Types.BIGINT));
        assertEquals(12L, PgTarget.of(" 12 ", Types.BIGINT));
        assertEquals(1.5f, PgTarget.of(1.5, Types.REAL));
        assertEquals(Float.NaN, PgTarget.of(Float.NaN, Types.REAL));
        assertEquals(Float.NaN, PgTarget.of(Double.NaN, Types.REAL));
        assertEquals(Float.NEGATIVE_INFINITY, PgTarget.of(Double.NEGATIVE_INFINITY, Types.REAL));
        assertEquals(2.5f, PgTarget.of(" 2.5", Types.REAL));
        assertEquals(1f, PgTarget.of(true, Types.REAL));
        assertEquals(1.5, PgTarget.of(1.5f, Types.DOUBLE));
        assertEquals(Double.POSITIVE_INFINITY, PgTarget.of(Double.POSITIVE_INFINITY, Types.FLOAT));
        assertEquals(2.5, PgTarget.of("2.5", Types.DOUBLE));
        assertEquals(new BigDecimal("7"), PgTarget.of(BigInteger.valueOf(7), Types.NUMERIC));
        BigDecimal exact = new BigDecimal("1.10");
        assertSame(exact, PgTarget.of(exact, Types.DECIMAL));
    }

    @Test
    void aTruthIsReadFromWhatStandsForOne() throws SQLException {
        for (Object yes : new Object[] {true, 1, "1", "t", "TRUE", " yes ", "on", 'y', 1.0}) {
            assertEquals(true, PgTarget.of(yes, Types.BOOLEAN), String.valueOf(yes));
        }
        for (Object no : new Object[] {false, 0, "0", "f", "false", "No", "off", 'n', 0.0}) {
            assertEquals(false, PgTarget.of(no, Types.BIT), String.valueOf(no));
        }
        SQLException neither = assertThrows(SQLException.class,
                () -> PgTarget.of("perhaps", Types.BOOLEAN));
        assertEquals("22023", neither.getSQLState());
    }

    @Test
    void textIsTextAndOtherTypesAreLeft() throws SQLException {
        assertEquals("5", PgTarget.of(5, Types.VARCHAR));
        assertEquals("true", PgTarget.of(true, Types.CLOB));
        java.time.LocalDate day = java.time.LocalDate.of(2024, 1, 2);
        assertSame(day, PgTarget.of(day, Types.VARCHAR));
        assertEquals("2024-01-02", PgTarget.of("2024-01-02", Types.DATE));
    }

    /** What does not fit is refused, and what it was is not said. */
    @Test
    void whatDoesNotFitIsRefused() {
        Object[][] cases = {{40_000, Types.SMALLINT}, {3_000_000_000L, Types.INTEGER},
            {new BigInteger("9223372036854775808"), Types.BIGINT}, {"secret", Types.INTEGER},
            {"secret", Types.DOUBLE}, {Double.NaN, Types.NUMERIC}};
        for (Object[] c : cases) {
            SQLException refused = assertThrows(SQLException.class,
                    () -> PgTarget.of(c[0], (int) c[1]), String.valueOf(c[0]));
            assertEquals("22003", refused.getSQLState());
            assertFalse(refused.getMessage().contains(String.valueOf(c[0])), refused.getMessage());
        }
    }

    /** Turned into a whole number first, it was one of a billion digits. */
    @Test
    void aNumberWithAHugeExponentIsRefusedForEveryNumericType() {
        for (int type : new int[] {Types.SMALLINT, Types.INTEGER, Types.BIGINT, Types.NUMERIC}) {
            for (Object huge : new Object[] {"1e999999999", new BigDecimal("-1e999999999"),
                    "1e-999999999"}) {
                assertEquals("22003", assertThrows(SQLException.class,
                        () -> PgTarget.of(huge, type)).getSQLState(), huge + " as " + type);
            }
        }
    }
}
