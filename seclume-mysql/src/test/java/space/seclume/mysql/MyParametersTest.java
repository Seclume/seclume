package space.seclume.mysql;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;

/**
 * Which plan takes which values. MySQL decides what a parameter is by the values it has seen,
 * and turns the later ones into that: after a number, {@code "007"} is 7.
 */
class MyParametersTest {

    private static MySession.Prepared plan(Object... sent) throws SQLException {
        MySession.Prepared plan = new MySession.Prepared(1, 1, List.of());
        for (Object value : sent) {
            write(plan, value);
        }
        return plan;
    }

    /** The type tag that went out. */
    private static int write(MySession.Prepared plan, Object value) throws SQLException {
        MyParameters parameters = new MyParameters(1);
        parameters.set(1, value);
        try (WireBuffer out = new WireBuffer(64)) {
            parameters.write(out, plan);
            return out.getByte(2) & 0xff;                   // null bitmap, "types follow", type
        }
    }

    private static boolean fits(MySession.Prepared plan, Object value) throws SQLException {
        MyParameters parameters = new MyParameters(1);
        parameters.set(1, value);
        return parameters.fits(plan);
    }

    @Test
    void aPlanThatSawANumberTakesNoText() throws SQLException {
        for (Object number : new Object[] {7L, 7, true, 1.5, new BigDecimal("1.5"),
                BigInteger.TEN}) {
            MySession.Prepared plan = plan(number);
            for (Object text : new Object[] {"007", new byte[] {'7'}, new Timestamp(0)}) {
                assertFalse(fits(plan, text), number.getClass() + " then " + text.getClass());
            }
            assertTrue(fits(plan, null), "NULL is NULL to any plan");
            assertTrue(fits(plan, number));
        }
    }

    @Test
    void aPlanThatSawTextOrNothingTakesEverything() throws SQLException {
        for (Object value : new Object[] {"007", 7L, 1.5, new BigDecimal("1.5"), null}) {
            assertTrue(fits(plan(), value));
            assertTrue(fits(plan("a"), value));
            assertTrue(fits(plan((Object) null), value));
        }
    }

    /** A double keeps 53 bits: what was a long or a decimal would be rounded in it. */
    @Test
    void aPlanThatSawADoubleTakesNoOtherNumber() throws SQLException {
        assertFalse(fits(plan(1.5), 9007199254740993L));
        assertFalse(fits(plan(1.5), new BigDecimal("9007199254740993.1")));
        assertTrue(fits(plan(7L), 1.5), "upwards the server goes by itself");
        assertTrue(fits(plan(7L), new BigDecimal("1.5")));
        assertTrue(fits(plan(new BigDecimal("1.5")), 7L), "a decimal holds every long");
        assertFalse(fits(plan(1.5, 7L), 7L), "what it was once, it stays");
    }

    /** MySQL's decimal has 65 digits, 30 behind the point; what is larger became 65 nines. */
    @Test
    void aDecimalGoesAsOneAsLongAsItsDigitsFit() throws SQLException {
        for (String exact : new String[] {"1.5", "0", "1E64", "-1E64", "1E-30",
                "12345678901234567890123456789012345.123456789012345678901234567890"}) {
            assertEquals(MyTypes.NEWDECIMAL, write(plan(), new BigDecimal(exact)), exact);
        }
        for (String larger : new String[] {"1E65", "-1E90", "1E-31", "1E-100",
                "123456789012345678901234567890123456.123456789012345678901234567890"}) {
            assertEquals(MyTypes.VAR_STRING, write(plan(), new BigDecimal(larger)), larger);
        }
        assertEquals(MyTypes.NEWDECIMAL, write(plan(), BigInteger.TEN.pow(64)));
        assertEquals(MyTypes.VAR_STRING, write(plan(), BigInteger.TEN.pow(65)));
    }

    @Test
    void aDecimalWithAHugeExponentIsRefusedAsItIsBound() {
        assertEquals("22003", org.junit.jupiter.api.Assertions.assertThrows(SQLException.class,
                () -> new MyParameters(1).set(1, new BigDecimal("1e999999999"))).getSQLState());
    }

    /** Half a command cannot be sent, and the next one must not go out behind it. */
    @Test
    void aValueThatFailsWhileItIsWrittenEndsTheConnection() throws SQLException {
        MyParameters parameters = new MyParameters(1);
        parameters.set(1, new Number() {
            private static final long serialVersionUID = 1L;

            @Override
            public String toString() {
                throw new IllegalStateException("no text");
            }

            @Override
            public int intValue() {
                return 0;
            }

            @Override
            public long longValue() {
                return 0;
            }

            @Override
            public float floatValue() {
                return 0;
            }

            @Override
            public double doubleValue() {
                return 0;
            }
        });
        try (MySession session = MySession.resume(
                space.seclume.tck.fuzz.HostileTransport.of(new byte[0]), 0, 1)) {
            assertTrue(session.isOpen());
            org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class,
                    () -> session.executePrepared(new MySession.Prepared(1, 1, List.of()),
                            parameters, row -> { }));
            assertFalse(session.isOpen());
        }
    }
}
