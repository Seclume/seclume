package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

/** A value that cannot be read is in no message, nor in the cause that is logged behind one. */
class UnquotedCauseTest {

    @Test
    void whatTheJdkQuotesIsLeftOut() {
        List<RuntimeException> all = new ArrayList<>();
        try {
            Long.parseLong("hunter2");
        } catch (NumberFormatException quoting) {
            all.add(quoting);
        }
        try {
            Double.parseDouble("hunter2");
        } catch (NumberFormatException quoting) {
            all.add(quoting);
        }
        try {
            LocalDate.parse("hunter2");
        } catch (java.time.format.DateTimeParseException quoting) {
            all.add(quoting);
        }
        assertEquals(3, all.size());
        for (RuntimeException quoting : all) {
            assertTrue(quoting.getMessage().contains("hunter2"), quoting.getMessage());
            RuntimeException bare = SqlErrors.unquoted(quoting);
            assertFalse(bare.toString().contains("hunter2"), bare.toString());
            assertArrayEquals(quoting.getStackTrace(), bare.getStackTrace());
            assertInstanceOf(IllegalArgumentException.class, bare);
            assertSame(bare, SqlErrors.unquoted(bare));
        }
    }

    @Test
    void whatQuotesNothingStays() {
        NumberFormatException own = new NumberFormatException("not a digit");
        assertSame(own, SqlErrors.unquoted(own));
        NumberFormatException silent = new NumberFormatException();
        assertSame(silent, SqlErrors.unquoted(silent));
        IllegalArgumentException other = new IllegalArgumentException("For input string: of its own");
        assertSame(other, SqlErrors.unquoted(other));
    }

    /** The low byte of a character with two was a character of its own: a quote, a line feed. */
    @Test
    void anAsciiStreamMakesNoOtherCharacterOfOne() throws Exception {
        assertEquals("a\u00e9\u00ff???b", new String(Lobs.asciiStream("a\u00e9\u00ff\u0127\u010a\u20acb").readAllBytes(),
                java.nio.charset.StandardCharsets.ISO_8859_1));
    }

    @Test
    void aBinaryFloatPastTheLongsIsRefused() {
        assertEquals(-1, TextNumber.whole(-1.9));
        assertEquals(Long.MIN_VALUE, TextNumber.whole(-0x1p63));
        for (double value : new double[] {1e300, -1e300, 0x1p63, Double.NaN,
                Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY}) {
            assertThrows(NumberOutOfRange.class, () -> TextNumber.whole(value), "" + value);
        }
    }
}
