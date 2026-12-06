package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.ByteBuffer;

import org.junit.jupiter.api.Test;

/**
 * {@link Transports#awaitingVerdict}: the silence bound is lifted only where a
 * login budget watches the transport - the budget is what bounds the wait
 * then. A transport nobody watches keeps the timeout it has.
 */
class AwaitingVerdictTest {

    /** A transport that only remembers its network timeout. */
    private static final class Timed implements Transport {
        int timeout;

        @Override
        public int read(ByteBuffer into) {
            return -1;
        }

        @Override
        public int write(ByteBuffer from) {
            return 0;
        }

        @Override
        public boolean isOpen() {
            return true;
        }

        @Override
        public void close() {
        }

        @Override
        public void networkTimeout(int millis) {
            timeout = millis;
        }

        @Override
        public int networkTimeoutMillis() {
            return timeout;
        }
    }

    @Test
    void underABudgetTheSilenceBoundGoes() throws IOException {
        Timed watched = new Timed();
        watched.networkTimeout(1_000);
        Transports.watch(watched, 60_000);
        try {
            Transports.awaitingVerdict(watched);
            assertEquals(0, watched.timeout);
        } finally {
            Transports.loggedIn(watched);
        }
    }

    @Test
    void withoutABudgetTheTimeoutStays() throws IOException {
        Timed unwatched = new Timed();
        unwatched.networkTimeout(1_000);
        Transports.awaitingVerdict(unwatched);
        assertEquals(1_000, unwatched.timeout);
    }
}
