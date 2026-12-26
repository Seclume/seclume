package space.seclume.postgresql.wire;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.internal.WireBuffer;

/**
 * What the channel does between the messages: moving an unread remainder to
 * the front without changing a byte of it, wiping what was consumed, letting
 * go of both buffers on close, and knowing when an answer is still owed.
 * Mutation testing showed each of these could be broken without a test
 * noticing - the compaction with a remainder, the close of the buffers, the
 * count of ReadyForQuery messages.
 */
@Timeout(30)
class ChannelMechanicsTest {

    private static final String MARKER = "CONSUMED-ROW-7f3e91-NOT-TO-BE-KEPT";

    /** A pair of loopback sockets: the test plays the server. */
    private record Pair(ServerSocketChannel listener, SocketChannel client, SocketChannel server)
            implements AutoCloseable {

        static Pair open() throws IOException {
            ServerSocketChannel listener = ServerSocketChannel.open();
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            SocketChannel client = SocketChannel.open(listener.getLocalAddress());
            return new Pair(listener, client, listener.accept());
        }

        void send(byte[] bytes) throws IOException {
            ByteBuffer out = ByteBuffer.wrap(bytes);
            while (out.hasRemaining()) {
                server.write(out);
            }
        }

        /**
         * Sends the last bytes and ends the stream: a channel that miscounts
         * then fails at once on the end of the stream instead of waiting for
         * bytes that never come - a fault seen as a failure, not a timeout.
         */
        void sendLast(byte[] bytes) throws IOException {
            send(bytes);
            server.shutdownOutput();
        }

        @Override
        public void close() throws IOException {
            server.close();
            client.close();
            listener.close();
        }
    }

    private static byte[] message(char tag, byte[] payload) {
        ByteBuffer out = ByteBuffer.allocate(5 + payload.length);
        out.put((byte) tag).putInt(4 + payload.length).put(payload);
        return out.array();
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    private static WireBuffer field(PgChannel channel, String name) throws Exception {
        Field field = PgChannel.class.getDeclaredField(name);
        field.setAccessible(true);
        return (WireBuffer) field.get(channel);
    }

    private static byte[] take(WireBuffer buffer, int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = buffer.getByte();
        }
        return bytes;
    }

    private static String whole(WireBuffer buffer) {
        byte[] all = buffer.segment().toArray(java.lang.foreign.ValueLayout.JAVA_BYTE);
        return new String(all, StandardCharsets.ISO_8859_1);
    }

    /**
     * A first message that fills the buffer nearly to the end, and the next
     * one already behind it: reading the next forces a compaction with a
     * remainder. The remainder arrives at the front unchanged; the consumed
     * message is nowhere in the buffer.
     */
    @Test
    void aCompactionKeepsTheRemainderExactAndWipesTheRest() throws Exception {
        try (Pair pair = Pair.open()) {
            PgChannel channel = PgChannel.wrap(pair.client());
            int capacity = field(channel, "in").capacity();
            byte[] big = (MARKER + "x".repeat(capacity - 300 - MARKER.length()))
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] row = new byte[200];
            for (int i = 0; i < row.length; i++) {
                row[i] = (byte) (i * 7 + 3);
            }
            pair.sendLast(concat(message('D', big), message('D', row), message('C', new byte[] {0})));

            assertEquals((byte) 'D', channel.nextMessage());
            assertArrayEquals(big, take(channel.message(), big.length));
            channel.endMessage();

            assertEquals((byte) 'D', channel.nextMessage());
            assertArrayEquals(row, take(channel.message(), row.length),
                    "the remainder moved to the front was not the bytes that arrived");
            channel.endMessage();
            assertFalse(whole(field(channel, "in")).contains(MARKER),
                    "the consumed message is still in the receive buffer after the compaction");
            assertEquals((byte) 'C', channel.nextMessage());
            channel.endMessage();
        }
    }

    /** close() lets go of both buffers - wiped and freed, not left to the collector. */
    @Test
    void closeReleasesBothBuffers() throws Exception {
        try (Pair pair = Pair.open()) {
            PgChannel channel = PgChannel.wrap(pair.client());
            WireBuffer in = field(channel, "in");
            WireBuffer out = field(channel, "out");
            channel.close();
            assertThrows(IllegalStateException.class, () -> in.segment().get(
                    java.lang.foreign.ValueLayout.JAVA_BYTE, 0), "the receive buffer outlived close()");
            assertThrows(IllegalStateException.class, () -> out.segment().get(
                    java.lang.foreign.ValueLayout.JAVA_BYTE, 0), "the send buffer outlived close()");
        }
    }

    private static boolean isSecret(WireBuffer buffer) throws Exception {
        Field secret = WireBuffer.class.getDeclaredField("secret");
        secret.setAccessible(true);
        return secret.getBoolean(buffer);
    }

    private static void assertGone(WireBuffer buffer) {
        assertThrows(IllegalStateException.class, () -> buffer.segment().get(
                java.lang.foreign.ValueLayout.JAVA_BYTE, 0), "a buffer outlived it");
    }

    /**
     * An answer to the server's login - a password under cleartext authentication, a bearer
     * token - is written in secret memory, which is gone once it is sent; what comes behind goes
     * through the ordinary buffer again.
     */
    @Test
    void anAnswerToTheLoginIsNeverInOrdinaryMemory() throws Exception {
        try (Pair pair = Pair.open()) {
            PgChannel channel = PgChannel.wrap(pair.client());
            WireBuffer ordinary = channel.begin((byte) 'Q');
            channel.end();
            channel.flush();
            assertFalse(isSecret(ordinary));
            assertEquals(null, field(channel, "plainOut"));

            WireBuffer secret = channel.begin((byte) 'p');
            assertTrue(isSecret(secret));
            for (int i = 0; i < 3000; i++) {
                secret.putByte((byte) 'w');            // longer than the buffer begins with
            }
            channel.end();
            channel.flush();
            assertGone(secret);

            WireBuffer behind = channel.begin((byte) 'Q');
            assertTrue(behind == ordinary, "another buffer than before");
            channel.end();
            channel.begin((byte) 'p');                 // with something ahead of it: in its place
            channel.end();
            channel.flush();
            byte[] all = new byte[5 + 5 + 3000 + 5 + 5];
            ByteBuffer into = ByteBuffer.wrap(all);
            while (into.hasRemaining()) {
                assertTrue(pair.server().read(into) > 0);
            }
            assertEquals('Q', all[0]);
            assertEquals('p', all[5]);
            assertEquals(3004, ByteBuffer.wrap(all, 6, 4).getInt());
            for (int i = 10; i < 3010; i++) {
                assertEquals('w', all[i]);
            }
            assertEquals('Q', all[3010]);
            assertEquals('p', all[3015]);
            channel.close();
        }
    }

    /** A login broken off half way leaves neither buffer behind, however the channel ends. */
    @Test
    void anAnswerNeverSentIsFreedWithTheChannel() throws Exception {
        for (boolean release : new boolean[] {false, true}) {
            try (Pair pair = Pair.open()) {
                PgChannel channel = PgChannel.wrap(pair.client());
                WireBuffer secret = channel.begin((byte) 'p');
                WireBuffer ordinary = field(channel, "plainOut");
                assertTrue(isSecret(secret));
                assertFalse(isSecret(ordinary));
                if (release) {
                    channel.release();
                } else {
                    channel.close();
                }
                assertGone(secret);
                assertGone(ordinary);
            }
        }
    }

    /**
     * Two Syncs in one flush owe two ReadyForQuery: after the first the
     * statement behind it is still running and a cancellation has something
     * to stop; after the second nothing is owed.
     */
    @Test
    void anAnswerIsOwedUntilTheLastReadyForQueryOfTheFlush() throws Exception {
        try (Pair pair = Pair.open()) {
            PgChannel channel = PgChannel.wrap(pair.client());
            assertFalse(channel.isAwaitingAnswer(), "nothing was sent yet");
            channel.begin((byte) 'S');
            channel.end();
            channel.begin((byte) 'S');
            channel.end();
            channel.begin((byte) 'H');                   // a Flush owes no ReadyForQuery
            channel.end();
            channel.flush();
            assertTrue(channel.isAwaitingAnswer());

            pair.send(concat(message('Z', new byte[] {'I'})));
            assertEquals((byte) 'Z', channel.nextMessage());
            channel.endMessage();
            assertTrue(channel.isAwaitingAnswer(), "the second Sync's answer is still owed");

            pair.send(concat(message('Z', new byte[] {'I'})));
            assertEquals((byte) 'Z', channel.nextMessage());
            channel.endMessage();
            assertFalse(channel.isAwaitingAnswer(), "every ReadyForQuery has arrived");

            // One more than was asked for does not make the count negative.
            pair.send(concat(message('Z', new byte[] {'I'})));
            assertEquals((byte) 'Z', channel.nextMessage());
            channel.endMessage();
            channel.begin((byte) 'Q');
            channel.end();
            channel.flush();
            pair.sendLast(concat(message('Z', new byte[] {'I'})));
            assertEquals((byte) 'Z', channel.nextMessage());
            channel.endMessage();
            assertFalse(channel.isAwaitingAnswer(), "a surplus ReadyForQuery was counted ahead");
        }
    }

    /** A TLS layer that only counts what is asked of it - and may fail its close. */
    private static final class CountingTls implements space.seclume.internal.TlsLayer {
        final java.util.concurrent.atomic.AtomicInteger closes = new java.util.concurrent.atomic.AtomicInteger();
        final boolean failClose;

        CountingTls(boolean failClose) {
            this.failClose = failClose;
        }

        @Override
        public void write(ByteBuffer plain) {
            plain.position(plain.limit());
        }

        @Override
        public int read(ByteBuffer target) {
            return -1;
        }

        @Override
        public java.security.cert.X509Certificate peerCertificate() {
            return null;
        }

        @Override
        public String description() {
            return "counting";
        }

        @Override
        public boolean movable() {
            return false;
        }

        @Override
        public void replaceTransport(space.seclume.internal.Transport replacement) {
        }

        @Override
        public void discard() {
        }

        @Override
        public void close() {
            closes.incrementAndGet();
            if (failClose) {
                throw new IllegalStateException("a goodbye that could not be written (decoy)");
            }
        }
    }

    /** The layer handed in is the one handed out, and says the channel is encrypted. */
    @Test
    void aChannelOverTlsSaysSoAndHandsItsLayerOn() throws Exception {
        try (Pair pair = Pair.open()) {
            CountingTls tls = new CountingTls(false);
            PgChannel channel = PgChannel.over(
                    space.seclume.internal.SocketTransport.wrap(pair.client()), tls);
            assertTrue(channel.isEncrypted());
            assertTrue(channel.tlsLayer() == tls);
            assertEquals("counting", channel.tlsDescription());
            PgChannel plain = PgChannel.wrap(pair.client());
            assertFalse(plain.isEncrypted());
            channel.close();
            assertEquals(1, tls.closes.get(), "close() did not say goodbye on the TLS layer");
        }
    }

    /**
     * A TLS layer whose close fails - a goodbye that cannot be written to a
     * dead socket - must not keep the buffers: they held rows and, a moment
     * ago, the password.
     */
    @Test
    void aFailingTlsCloseStillReleasesTheBuffers() throws Exception {
        try (Pair pair = Pair.open()) {
            PgChannel channel = PgChannel.over(
                    space.seclume.internal.SocketTransport.wrap(pair.client()), new CountingTls(true));
            WireBuffer in = field(channel, "in");
            WireBuffer out = field(channel, "out");
            assertThrows(IllegalStateException.class, channel::close);
            assertThrows(IllegalStateException.class, () -> in.segment().get(
                    java.lang.foreign.ValueLayout.JAVA_BYTE, 0), "the receive buffer outlived close()");
            assertThrows(IllegalStateException.class, () -> out.segment().get(
                    java.lang.foreign.ValueLayout.JAVA_BYTE, 0), "the send buffer outlived close()");
            assertFalse(pair.client().isOpen(), "the socket outlived close()");
        }
    }

    /** The flight recording's tail names what crossed; without a recording there is none. */
    @Test
    void theFlightTailNamesTheMessages() throws Exception {
        try (Pair pair = Pair.open()) {
            PgChannel channel = PgChannel.wrap(pair.client());
            assertEquals(null, channel.flightTail());
            channel.recordFlight(space.seclume.internal.FlightRecorder.of(8));
            channel.begin((byte) 'Q');
            channel.message();
            channel.end();
            channel.flush();
            String tail = channel.flightTail();
            assertTrue(tail != null && !tail.isEmpty(), "the recording's tail was empty: " + tail);
        }
    }

    /** A message of the smallest legal length - ParseComplete - is read, not refused. */
    @Test
    void aMessageWithAnEmptyBodyIsRead() throws Exception {
        try (Pair pair = Pair.open()) {
            PgChannel channel = PgChannel.wrap(pair.client());
            pair.sendLast(concat(message('1', new byte[0]), message('Z', new byte[] {'I'})));
            assertEquals((byte) '1', channel.nextMessage());
            assertEquals(0, channel.messageRemaining());
            channel.endMessage();
            assertEquals((byte) 'Z', channel.nextMessage());
        }
    }

    /**
     * The answer boundary reads all four bytes of the length: a body of 70 000
     * bytes has a length with its third byte set, and one of 16 MB and a bit
     * its second. Getting a shift wrong ends the answer in the middle of a row.
     */
    @Test
    void theBoundaryReadsEveryByteOfTheLength() {
        for (int size : new int[] {300, 70_000, (1 << 24) + 5}) {
            byte[] body = new byte[size];
            Arrays.fill(body, (byte) 'Z');               // a body full of the tag it must not see
            byte[] answer = concat(message('D', body), message('Z', new byte[] {'I'}));
            PostgresAnswers boundary = new PostgresAnswers();
            assertEquals(answer.length, boundary.endOfAnswer(answer, 0, answer.length),
                    "the answer with a body of " + size + " bytes ended in the wrong place");
        }
    }

    /** A length of exactly four is a message, three is not. */
    @Test
    void theBoundaryTakesALengthOfFour() {
        byte[] answer = concat(message('1', new byte[0]), message('Z', new byte[] {'I'}));
        assertEquals(answer.length, new PostgresAnswers().endOfAnswer(answer, 0, answer.length));
        byte[] broken = {'1', 0, 0, 0, 3};
        assertThrows(IllegalStateException.class,
                () -> new PostgresAnswers().endOfAnswer(broken, 0, broken.length));
    }
}
