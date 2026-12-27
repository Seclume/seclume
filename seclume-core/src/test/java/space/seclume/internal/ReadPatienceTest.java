package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * A client library's SO_TIMEOUT: "nothing came in that time", and the connection goes on. As
 * the network timeout, which ends it, it closed every RabbitMQ connection that was quiet for a
 * quarter of the heartbeat.
 */
@Timeout(60)
class ReadPatienceTest {

    private record Pair(ServerSocketChannel listener, SocketTransport client, SocketChannel server)
            implements AutoCloseable {

        static Pair open() throws IOException {
            ServerSocketChannel listener = ServerSocketChannel.open();
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            SocketTransport client = SocketTransport.wrap(
                    SocketChannel.open(listener.getLocalAddress()));
            return new Pair(listener, client, listener.accept());
        }

        @Override
        public void close() throws IOException {
            client.close();
            server.close();
            listener.close();
        }
    }

    @Test
    void aReadGivesUpAndTheConnectionGoesOn() throws Exception {
        try (Pair pair = Pair.open()) {
            pair.client().readPatience(100);
            ByteBuffer into = ByteBuffer.allocateDirect(10_000);
            for (int i = 0; i < 3; i++) {
                long begun = System.nanoTime();
                assertThrows(SocketTimeoutException.class, () -> pair.client().read(into));
                long took = (System.nanoTime() - begun) / 1_000_000;
                assertTrue(took >= 90 && took < 20_000, "gave up after " + took + " ms");
                assertTrue(pair.client().isOpen());
                assertEquals(0, into.position());
            }
            // Bytes that are there are taken as they are, and more than one array of them.
            byte[] sent = new byte[9000];
            for (int i = 0; i < sent.length; i++) {
                sent[i] = (byte) (i ^ (i >>> 8));
            }
            pair.server().write(ByteBuffer.wrap(sent));
            while (into.position() < sent.length) {
                assertTrue(pair.client().read(into) > 0);
            }
            byte[] got = new byte[sent.length];
            into.flip().get(got);
            assertArrayEquals(sent, got);

            // One that comes while it waits.
            into.clear();
            Thread later = Thread.ofVirtual().start(() -> {
                try {
                    Thread.sleep(150);
                    pair.server().write(ByteBuffer.wrap(new byte[] {42}));
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            pair.client().readPatience(20_000);
            assertEquals(1, pair.client().read(into));
            assertEquals(42, into.get(0));
            later.join();

            // And its end is an end.
            pair.server().close();
            assertEquals(-1, pair.client().read(into));
            assertEquals(0, pair.client().read(ByteBuffer.allocate(0)));
        }
    }

    /** Taken back, a read waits again; and it says nothing of a write, or of the network timeout. */
    @Test
    void withoutItAReadWaitsAndTheNetworkTimeoutStillEndsTheConnection() throws Exception {
        try (Pair pair = Pair.open()) {
            pair.client().readPatience(50);
            pair.client().readPatience(0);
            pair.client().networkTimeout(300);
            assertThrows(IOException.class, () -> pair.client().read(ByteBuffer.allocate(4)));
            assertTrue(!pair.client().isOpen());
        }
    }
}
