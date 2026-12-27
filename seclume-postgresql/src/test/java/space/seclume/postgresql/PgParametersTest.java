package space.seclume.postgresql;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.sql.SQLException;
import java.util.Map;

import org.junit.jupiter.api.Test;

import space.seclume.tck.fuzz.HostileTransport;

/** What a parameter that cannot be written does to the connection: nothing, or its end. */
class PgParametersTest {

    @Test
    void aDecimalWithAHugeExponentIsRefusedAsItIsBound() {
        assertEquals("22003", assertThrows(SQLException.class,
                () -> new PgParameters(1).set(1, new BigDecimal("1e999999999"))).getSQLState());
    }

    /** Half a message cannot be sent, and the next one must not go out behind it. */
    @Test
    void aValueThatFailsWhileItIsWrittenEndsTheConnection() throws SQLException {
        PgParameters parameters = new PgParameters(1);
        parameters.set(1, new Unwritable());
        try (PgSession session = PgSession.resume(HostileTransport.of(new byte[0]), Map.of(),
                1, 2)) {
            assertTrue(session.isOpen());
            assertThrows(IllegalStateException.class, () -> session.bindAndExecute("s1",
                    parameters, 0, row -> { }, null));
            assertFalse(session.isOpen());
        }
    }

    private static final class Unwritable extends Number {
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
    }
}
