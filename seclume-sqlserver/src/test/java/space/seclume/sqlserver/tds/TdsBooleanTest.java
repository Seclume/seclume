package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.sql.Date;
import java.sql.SQLDataException;
import java.sql.Timestamp;
import java.time.LocalDate;
import java.time.LocalDateTime;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;

/**
 * What is true. Every text but "0" and "false" was, the 'N' of a flag in a char(1) among
 * them, and a half was not.
 */
class TdsBooleanTest {

    private static boolean text(String value) {
        try (WireBuffer in = new WireBuffer(64)) {
            for (byte b : value.getBytes(StandardCharsets.UTF_16LE)) {
                in.putByte(b);
            }
            return TdsValues.asBoolean(in, TdsTypes.NVARCHAR, 0, in.position(), 0);
        }
    }

    @Test
    void aTextIsTrueAsInTheOtherDrivers() {
        for (String yes : new String[] {"1", "t", "T", "true", "TRUE", "y", "Y", "yes", " Y "}) {
            assertEquals(true, text(yes), yes);
        }
        for (String no : new String[] {"0", "f", "F", "false", "FALSE", "n", "N", "no", "off", "",
                " ", "2", "-1", "x"}) {
            assertEquals(false, text(no), no);
        }
    }

    @Test
    void aFloatIsTrueUnlessItIsZero() {
        for (double value : new double[] {0.1, -0.5, 1, 1e300, Double.NaN, 0, -0.0}) {
            try (WireBuffer in = new WireBuffer(8)) {
                long bits = Double.doubleToRawLongBits(value);
                in.putIntLe((int) bits);
                in.putIntLe((int) (bits >>> 32));
                assertEquals(value != 0, TdsValues.asBoolean(in, TdsTypes.FLTN, 0, 8, 0), "" + value);
                assertEquals(value != 0, TdsValues.asBoolean(in, TdsTypes.FLT8, 0, 8, 0), "" + value);
            }
        }
    }

    @Test
    void aDecimalIsTrueUnlessItIsZero() {
        // decimal(5,1): a sign byte, then the unscaled number.
        for (int unscaled : new int[] {5, 0, 15}) {
            try (WireBuffer in = new WireBuffer(8)) {
                in.putByte((byte) 1);
                in.putIntLe(unscaled);
                assertEquals(unscaled != 0,
                        TdsValues.asBoolean(in, TdsTypes.DECIMALN, 0, 5, 1), "" + unscaled);
            }
        }
    }

    /** SQL Server's dates begin with the year 1. One of 44 BC was stored as one of the year 44. */
    @Test
    void aDateBeforeChristIsRefused() throws Exception {
        for (Object value : new Object[] {Date.valueOf(LocalDate.of(-43, 3, 15)),
                Timestamp.valueOf(LocalDateTime.of(-43, 3, 15, 1, 2))}) {
            TdsParameters parameters = new TdsParameters();
            parameters.set(1, value);
            assertEquals("22008", assertThrows(SQLDataException.class,
                    parameters::declaration).getSQLState());
        }
        TdsParameters first = new TdsParameters();
        first.set(1, Date.valueOf("0001-01-01"));
        first.declaration();
    }
}
