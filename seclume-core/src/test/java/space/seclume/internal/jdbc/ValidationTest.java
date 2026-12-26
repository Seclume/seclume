package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.internal.Transport;

/** {@code isValid(timeout)} waits for as long as it was told, and leaves nothing behind. */
class ValidationTest {

    /** A connection whose network timeout is all there is to it. */
    private static final class Line implements Transport {

        private final List<Integer> set = new ArrayList<>();
        private int timeout;
        private boolean open = true;
        private boolean refuses;

        Line(int timeout) {
            this.timeout = timeout;
        }

        @Override
        public int networkTimeoutMillis() {
            return timeout;
        }

        @Override
        public void networkTimeout(int millis) throws IOException {
            if (refuses && !set.isEmpty()) {
                throw new IOException("closed under it");
            }
            set.add(millis);
            timeout = millis;
        }

        @Override
        public int read(ByteBuffer target) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int write(ByteBuffer source) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean isOpen() {
            return open;
        }

        @Override
        public void close() {
            open = false;
        }
    }

    @Test
    void theShorterOfTheTwoLimitsHoldsForTheQuestion() {
        for (int[] c : new int[][] {{0, 2, 2_000}, {30_000, 2, 2_000}, {1_000, 2, 1_000},
            {2_000, 2, 2_000}, {30_000, 0, 30_000}, {0, 0, 0}, {0, Integer.MAX_VALUE, Integer.MAX_VALUE}}) {
            Line line = new Line(c[0]);
            assertTrue(Validation.answers(line, c[1], () -> assertEquals(c[2], line.timeout)));
            assertEquals(c[0], line.timeout, "put back");
            assertEquals(c[2] == c[0] ? 0 : 2, line.set.size(), "set only where it is shorter");
        }
    }

    @Test
    void aFailureIsNoAnswer() {
        Line line = new Line(5_000);
        assertFalse(Validation.answers(line, 1, () -> {
            throw new SQLException("no");
        }));
        assertEquals(5_000, line.timeout);
        assertTrue(line.isOpen(), "whether it can go on is for the session to say");
    }

    @Test
    void aClosedConnectionIsLeftAlone() {
        Line line = new Line(5_000);
        assertFalse(Validation.answers(line, 1, () -> {
            line.close();
            throw new SQLException("no answer in time");
        }));
        assertEquals(List.of(1_000), line.set);
    }

    /** One that has no time limit is asked all the same, and what it says counts. */
    @Test
    void aTransportWithoutATimeoutIsAskedWithoutOne() {
        boolean[] asked = new boolean[1];
        boolean[] open = {true};
        Transport carried = new Transport() {
            @Override
            public int read(ByteBuffer into) {
                throw new UnsupportedOperationException();
            }

            @Override
            public int write(ByteBuffer from) {
                throw new UnsupportedOperationException();
            }

            @Override
            public boolean isOpen() {
                return open[0];
            }

            @Override
            public void close() {
                open[0] = false;
            }
        };
        assertTrue(Validation.answers(carried, 5, () -> asked[0] = true));
        assertTrue(asked[0]);
        assertTrue(open[0], "closed for want of a timeout");
        assertFalse(Validation.answers(carried, 5, () -> {
            throw new SQLException("gone");
        }));
    }

    @Test
    void oneThatCannotHaveItsTimeoutBackIsNotKept() {
        Line line = new Line(5_000);
        line.refuses = true;
        Validation.answers(line, 1, () -> { });
        assertFalse(line.isOpen());
    }
}
