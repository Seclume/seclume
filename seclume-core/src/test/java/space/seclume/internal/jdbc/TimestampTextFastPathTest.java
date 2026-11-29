package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;

import org.junit.jupiter.api.Test;

/**
 * The two fast paths {@link ReadOnlyResultSet} reads a timestamp's text by,
 * on their own: {@link ReadOnlyResultSet#localTimestamp} for one without an
 * offset, {@link ReadOnlyResultSet#zonedTimestamp} for one with.
 *
 * <p>Through a getter a fast path that answers {@code null} is hidden: the
 * general way behind it reads the same text to the same value. Here every
 * shape they take is read to the value java.time reads it to, and every
 * shape just outside is left to the general way ({@code null}) - one
 * character, one field, one boundary at a time.
 */
class TimestampTextFastPathTest {

    private static Timestamp local(String text) {
        return ReadOnlyResultSet.localTimestamp(text);
    }

    private static Timestamp zoned(String text) {
        return ReadOnlyResultSet.zonedTimestamp(text);
    }

    /** What java.time makes of the text without an offset, in the JVM's zone. */
    private static Timestamp localAsJavaTime(String text) {
        return Timestamp.valueOf(LocalDateTime.parse(text.replace(' ', 'T')));
    }

    private static final DateTimeFormatter OFFSET = DateTimeFormatter.ofPattern(
            "uuuu-MM-dd HH:mm:ss[.SSSSSSSSS][.SSSSSS][.SSS][.S][ ][XXX][XX][X]");

    /** What java.time makes of the text with an offset: the instant it names. */
    private static Timestamp zonedAsJavaTime(String text) {
        return Timestamp.from(OffsetDateTime.parse(text.replace('T', ' '), OFFSET).toInstant());
    }

    // ---- localTimestamp --------------------------------------------------

    @Test
    void localReadsEveryLengthItTakes() {
        for (String text : new String[] {"2026-09-24 13:14:15", "2026-09-24T13:14:15",
                "2026-09-24 13:14:15.1", "2026-09-24 13:14:15.12", "2026-09-24 13:14:15.123456",
                "2026-09-24 13:14:15.12345678", "2026-09-24 13:14:15.123456789"}) {
            assertEquals(localAsJavaTime(text), local(text), text);
        }
        assertEquals(123_456_789, local("2026-09-24 13:14:15.123456789").getNanos());
        assertEquals(500_000_000, local("2026-09-24 13:14:15.5").getNanos());
        assertEquals(10_000_000, local("2026-09-24 13:14:15.01").getNanos());
        assertEquals(9, local("2026-09-24 13:14:15.000000009").getNanos());
    }

    @Test
    void localLeavesOtherLengthsToTheGeneralWay() {
        for (String text : new String[] {"2026-09-24 13:14:1", "2026-09-24 13:14:15.",
                "2026-09-24 13:14:15.1234567890", "2026-09-24", ""}) {
            assertNull(local(text), text);
        }
    }

    @Test
    void localLeavesEveryOtherSeparatorToTheGeneralWay() {
        String good = "2026-09-24 13:14:15.5";
        for (int at : new int[] {4, 7, 10, 13, 16, 19}) {
            for (char c : new char[] {'/', 'x', '0'}) {
                String text = good.substring(0, at) + c + good.substring(at + 1);
                assertNull(local(text), text);
            }
        }
    }

    @Test
    void localLeavesAFieldThatIsNoNumberToTheGeneralWay() {
        // One field at a time, the others valid: a check that only looks at
        // all of them together would let one through.
        for (String text : new String[] {"20x6-09-24 13:14:15", "2026-0x-24 13:14:15",
                "2026-09-2x 13:14:15", "2026-09-24 1x:14:15", "2026-09-24 13:1x:15",
                "2026-09-24 13:14:1x", "/026-09-24 13:14:15", ":026-09-24 13:14:15"}) {
            assertNull(local(text), text);
        }
    }

    @Test
    void localReadsEachFieldUpToItsLimitAndNoFurther() {
        for (String text : new String[] {"2026-01-01 00:00:00", "2026-12-31 23:59:59",
                "2024-02-29 12:00:00", "2026-04-30 12:00:00", "0001-01-01 00:00:00",
                "9999-12-31 23:59:59.999999999"}) {
            assertEquals(localAsJavaTime(text), local(text), text);
        }
        for (String text : new String[] {"2026-00-10 12:00:00", "2026-13-10 12:00:00",
                "2026-09-00 12:00:00", "2026-09-31 12:00:00", "2025-02-29 12:00:00",
                "2026-01-32 12:00:00", "2026-09-24 24:00:00", "2026-09-24 13:60:00",
                "2026-09-24 13:14:60"}) {
            assertNull(local(text), text);
        }
    }

    @Test
    void localLeavesAFractionThatIsNoNumberToTheGeneralWay() {
        for (String text : new String[] {"2026-09-24 13:14:15,5", "2026-09-24 13:14:15.5a",
                "2026-09-24 13:14:15.a5", "2026-09-24 13:14:15.5/", "2026-09-24 13:14:15.5:",
                "2026-09-24 13:14:15.5+02"}) {
            assertNull(local(text), text);
        }
    }

    // ---- zonedTimestamp --------------------------------------------------

    @Test
    void zonedReadsEverySpellingOfTheOffset() {
        for (String text : new String[] {"2026-09-24 13:14:15+02", "2026-09-24 13:14:15+02:00",
                "2026-09-24 13:14:15+0200", "2026-09-24 13:14:15 +02:00",
                "2026-09-24 13:14:15-03", "2026-09-24 13:14:15-03:30", "2026-09-24 13:14:15+0530",
                "2026-09-24 13:14:15+00", "2026-09-24T13:14:15.123456+02",
                "2026-09-24 13:14:15.1 +00:00", "2026-09-24 13:14:15.123456789-11:45"}) {
            assertEquals(zonedAsJavaTime(text), zoned(text), text);
        }
        assertEquals(123_456_000, zoned("2026-09-24 13:14:15.123456+02").getNanos());
        assertEquals(123_456_789, zoned("2026-09-24 13:14:15.123456789+02").getNanos());
        assertEquals(500_000_000, zoned("2026-09-24 13:14:15.5+02").getNanos());
        // A zero in the fraction is a digit like any other, first and last.
        assertEquals(50_000_000, zoned("2026-09-24 13:14:15.05+02").getNanos());
        assertEquals(0, zoned("2026-09-24 13:14:15.000+02").getNanos());
        assertEquals(900_000_000, zoned("2026-09-24 13:14:15.90 +02:00").getNanos());
    }

    /** A fraction that runs to the end of the text has no offset after it: not this path's. */
    @Test
    void zonedReadsNoFurtherThanTheTextGoes() {
        for (String text : new String[] {"2026-09-24 13:14:15.123456", "2026-09-24 13:14:15.1234",
                "2026-09-24 13:14:15.000000", "2026-09-24 13:14:15.12 ", "2026-09-24 13:14:15   "}) {
            assertNull(zoned(text), text);
        }
    }

    @Test
    void zonedCountsDaysOnEitherSideOfTheEpochAndOfFebruary() {
        for (String text : new String[] {"1970-01-01 00:00:00+00", "1969-12-31 23:59:59+00",
                "2000-02-29 12:00:00+00", "2000-03-01 00:00:00+00", "1900-02-28 12:00:00+00",
                "1900-03-01 00:00:00+00", "2026-01-31 12:00:00+00", "2026-02-01 12:00:00+00",
                "1600-01-01 00:00:00+00", "2100-12-31 23:59:59+00"}) {
            assertEquals(zonedAsJavaTime(text).getTime(), zoned(text).getTime(), text);
        }
    }

    @Test
    void zonedReadsEachFieldUpToItsLimitAndNoFurther() {
        for (String text : new String[] {"2026-01-01 00:00:00+02", "2026-12-31 23:59:59+02",
                "2026-01-31 12:00:00+02"}) {
            assertEquals(zonedAsJavaTime(text), zoned(text), text);
        }
        for (String text : new String[] {"2026-00-10 12:00:00+02", "2026-13-10 12:00:00+02",
                "2026-09-00 12:00:00+02", "2026-09-32 12:00:00+02", "2026-09-24 24:00:00+02",
                "2026-09-24 13:60:00+02", "2026-09-24 13:14:60+02"}) {
            assertNull(zoned(text), text);
        }
    }

    @Test
    void zonedLeavesEveryOtherShapeToTheGeneralWay() {
        for (String text : new String[] {
            "2026-09-24 13:14:15", "2026-09-24 13:14:15.5", "2026-09-24 13:14:1+02",
            "2026-09-24 13:14:15+2", "2026-09-24 13:14:15+02:0", "2026-09-24 13:14:15+02:00x",
            "2026-09-24 13:14:15+020", "2026-09-24 13:14:15+0x", "2026-09-24 13:14:15+02:x0",
            "2026-09-24 13:14:15.1234567890+02", "2026-09-24 13:14:15  +02",
            "2026-09-24 13:14:15Z", "2026/09-24 13:14:15+02", "2026-09/24 13:14:15+02",
            "2026-09-24_13:14:15+02", "2026-09-24 13.14:15+02", "2026-09-24 13:14.15+02",
            "20x6-09-24 13:14:15+02", "2026-0x-24 13:14:15+02", "2026-09-2x 13:14:15+02",
            "2026-09-24 1x:14:15+02", "2026-09-24 13:1x:15+02", "2026-09-24 13:14:1x+02",
            // The offset's digits would run past the end of the text.
            "2026-09-24 13:14:15.5+2", "2026-09-24 13:14:15.5 +", "2026-09-24 13:14:15.5-"}) {
            assertNull(zoned(text), text);
        }
    }
}
