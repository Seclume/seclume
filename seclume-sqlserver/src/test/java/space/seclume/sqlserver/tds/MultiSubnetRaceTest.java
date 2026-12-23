package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.ConnectException;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.internal.Transport;

/**
 * The race of multiSubnetFailover: the first address to connect wins, a
 * failure decides nothing while another address may still connect, and an
 * address that hangs does not hold up the one that answered.
 */
@Timeout(30)
class MultiSubnetRaceTest {

    /** A transport that carries nothing and says whether it was closed. */
    private static final class Line implements Transport {
        final AtomicBoolean closed = new AtomicBoolean();

        @Override
        public int read(ByteBuffer into) {
            return -1;
        }

        @Override
        public int write(ByteBuffer from) {
            int n = from.remaining();
            from.position(from.limit());
            return n;
        }

        @Override
        public boolean isOpen() {
            return !closed.get();
        }

        @Override
        public void close() {
            closed.set(true);
        }
    }

    @Test
    void aFailureDecidesNothingWhileAnotherAddressMayConnect() throws Exception {
        Line line = new Line();
        TdsChannel late = TdsChannel.over(line);
        TdsChannel won = MultiSubnet.race("listener", 1433, List.of("10.0.0.1", "10.0.1.1"),
                address -> {
                    if (address.equals("10.0.0.1")) {
                        throw new ConnectException("refused");        // at once
                    }
                    try {
                        Thread.sleep(300);                              // the primary's subnet, later
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return late;
                });
        assertSame(late, won, "the address that connected, after the other one failed");
        won.close();
    }

    @Test
    void anAddressThatHangsDoesNotHoldUpTheOneThatAnswered() throws Exception {
        CountDownLatch hang = new CountDownLatch(1);
        Line hung = new Line();
        Line answered = new Line();
        TdsChannel first = TdsChannel.over(answered);
        try {
            long began = System.nanoTime();
            TdsChannel won = MultiSubnet.race("listener", 1433, List.of("10.0.0.1", "10.0.1.1"),
                    address -> {
                        if (address.equals("10.0.0.1")) {
                            try {
                                hang.await();                           // a dead subnet
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                            }
                            return TdsChannel.over(hung);
                        }
                        return first;
                    });
            assertSame(first, won);
            assertTrue(TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - began) < 10,
                    "the winner did not wait for the hanging address");
            won.close();
        } finally {
            hang.countDown();
        }
        for (int i = 0; i < 200 && !hung.closed.get(); i++) {
            Thread.sleep(10);
        }
        assertTrue(hung.closed.get(), "the loser that connected late is closed");
    }

    @Test
    void whenEveryAddressFailsEachFailureIsKept() {
        IOException none = assertThrows(IOException.class, () -> MultiSubnet.race("listener", 1433,
                List.of("10.0.0.1", "10.0.1.1", "10.0.2.1"), address -> {
                    throw new ConnectException("refused by " + address);
                }));
        assertTrue(none.getMessage().contains("none of the 3 addresses of listener"), none.getMessage());
        assertEquals(3, none.getSuppressed().length);
    }
}
