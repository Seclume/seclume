package space.seclume.oracle.net;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.SQLException;

import org.junit.jupiter.api.Test;

/** A value no bind carries is refused as it is bound, not half way through writing the call. */
class TtcBindsCheckTest {

    @Test
    void anUnknownTypeIsRefusedWhenBound() {
        SQLException refused = assertThrows(SQLException.class,
                () -> TtcBinds.check(new Object()));
        assertEquals("HY004", refused.getSQLState());
        assertDoesNotThrow(() -> TtcBinds.check(null));
        assertDoesNotThrow(() -> TtcBinds.check("text"));
        assertDoesNotThrow(() -> TtcBinds.check(java.time.LocalDate.EPOCH));
    }

    /** How far one description fits: a null has any type, and a row what it has been given. */
    @Test
    void theRowsOfABatchAreAlikeUpToAnotherType() throws SQLException {
        java.util.List<Object[]> rows = java.util.List.of(new Object[] {null, "a"},
                new Object[] {1, null}, new Object[] {2, "b"}, new Object[] {"3", "c"},
                new Object[] {null, "d"});
        assertEquals(3, TtcBinds.alike(rows, 0));
        assertEquals(5, TtcBinds.alike(rows, 3));
        assertEquals(5, TtcBinds.alike(rows, 4));
        java.util.List<Object[]> uneven = java.util.List.of(new Object[] {1, "a"},
                new Object[] {1}, new Object[] {1, "a", 7});
        assertEquals(3, TtcBinds.alike(uneven, 0));
    }

    /** A billion digits, were it written out to be measured. */
    @Test
    void aDecimalWithAHugeExponentIsRefusedAsItIsBound() {
        org.junit.jupiter.api.Assertions.assertEquals("22003",
                org.junit.jupiter.api.Assertions.assertThrows(SQLException.class, () ->
                        TtcBinds.check(new java.math.BigDecimal("1e999999999"))).getSQLState());
    }

    /** The 29th of February 1500 is a day of the old calendar's, and of no server's. */
    @Test
    void aDayNobodyHasIsRefusedAsItIsBound() {
        long day = new java.util.GregorianCalendar(1500, java.util.Calendar.FEBRUARY, 29)
                .getTimeInMillis();
        assertEquals("22008", assertThrows(SQLException.class,
                () -> TtcBinds.check(new java.sql.Date(day))).getSQLState());
        assertEquals("22008", assertThrows(SQLException.class,
                () -> TtcBinds.check(new java.sql.Timestamp(day))).getSQLState());
        assertDoesNotThrow(() -> TtcBinds.check(java.sql.Date.valueOf("1500-03-01")));
    }

    /** The shorter forms write what the whole one does. */
    @Test
    void theDescriptionIsTheSameHoweverItIsAskedFor() throws SQLException {
        assertEquals(described(null), described(TtcDataTypes.FIELD_VERSION));
        org.junit.jupiter.api.Assertions.assertNotEquals("", described(null));
    }

    private static String described(Integer version) throws SQLException {
        TtcBinds binds = new TtcBinds();
        binds.setAll(new Object[] {7, "text"});
        long[] sizes = new long[2];
        binds.measure(sizes, new Object[2]);
        try (space.seclume.internal.WireBuffer out = new space.seclume.internal.WireBuffer(4096)) {
            if (version == null) {
                binds.putDescriptors(out, sizes);
            } else {
                binds.putDescriptors(out, sizes, null, version);
            }
            StringBuilder written = new StringBuilder();
            for (int i = 0; i < out.position(); i++) {
                written.append(Integer.toHexString(out.getByte(i) & 0xff)).append(' ');
            }
            return written.toString();
        }
    }
}
