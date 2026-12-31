package space.seclume.mysql.wire;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.internal.WireBuffer;

/**
 * The receive buffer grows with the bytes that arrive, not with the length a
 * header announces: a server saying "16 MB follow" and sending three bytes
 * cost the client the 16 MB at once - and with every grow kept in the arena
 * until the connection closed, three times that.
 */
@Timeout(30)
class AnnouncedLengthTest {

    private static WireBuffer in(MyChannel channel) throws Exception {
        Field field = MyChannel.class.getDeclaredField("in");
        field.setAccessible(true);
        return (WireBuffer) field.get(channel);
    }

    /**
     * Nothing comes between the greeting and the handshake. Whoever is on the line could put
     * packets there - an OK, rows - and they were read as if TLS had brought them.
     */
    @Test
    void whatCameInTheClearIsNotReadAsIfTlsHadBroughtIt() throws Exception {
        try (ServerSocketChannel listener = ServerSocketChannel.open()
                .bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
                SocketChannel client = SocketChannel.open(listener.getLocalAddress());
                SocketChannel server = listener.accept();
                MyChannel channel = MyChannel.wrap(client)) {
            // The greeting's packet, and behind it an OK with the number the login's has.
            send(server, new byte[] {1, 0, 0, 0, 10, 7, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0});
            channel.nextPacket();
            IOException refused = assertThrows(IOException.class, () -> channel.startTls(
                    "localhost", 3306, false, space.seclume.internal.jdbc.TlsStack.SECLUME));
            assertTrue(refused.getMessage().contains("11 bytes in the clear"),
                    refused.getMessage());
        }
    }

    /** Two packets that arrived together: who reads the first one ends where it ends. */
    @Test
    void aReaderDoesNotRunIntoTheNextPacket() throws Exception {
        try (ServerSocketChannel listener = ServerSocketChannel.open()
                .bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
                SocketChannel client = SocketChannel.open(listener.getLocalAddress());
                SocketChannel server = listener.accept();
                MyChannel channel = MyChannel.wrap(client)) {
            send(server, new byte[] {2, 0, 0, 1, 7, 8, 1, 0, 0, 2, 9});
            assertEquals(7, channel.nextPacket());
            assertEquals(2, channel.packet().remaining());
            channel.packet().skip(2);
            assertThrows(RuntimeException.class, () -> channel.packet().getByte());
            channel.endPacket();
            assertEquals(9, channel.nextPacket());
        }
    }

    /** Before the login is done a packet has a limit: the last length it allows, and the next. */
    @Test
    void aPacketOfTheLoginMayHaveAMebibyteAndNoMore() throws Exception {
        for (int over = 0; over <= 1; over++) {
            int length = (1 << 20) + over;
            byte[] packet = new byte[4 + length];
            packet[0] = (byte) length;
            packet[1] = (byte) (length >>> 8);
            packet[2] = (byte) (length >>> 16);
            packet[4] = 7;
            try (ServerSocketChannel listener = ServerSocketChannel.open()
                    .bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
                    SocketChannel client = SocketChannel.open(listener.getLocalAddress());
                    SocketChannel server = listener.accept();
                    MyChannel channel = MyChannel.wrap(client)) {
                Thread.ofVirtual().start(() -> {
                    try {
                        send(server, packet);
                    } catch (IOException gone) {
                        // refused from the header: nobody reads on
                    }
                });
                channel.login(true);
                if (over == 0) {
                    assertEquals(7, channel.nextPacket());
                    assertEquals(length, channel.packet().remaining());
                } else {
                    IOException refused = assertThrows(IOException.class, channel::nextPacket);
                    assertTrue(refused.getMessage().contains("before the login is done"),
                            refused.getMessage());
                }
            }
        }
    }

    private static void send(SocketChannel server, byte[] bytes) throws IOException {
        ByteBuffer out = ByteBuffer.wrap(bytes);
        while (out.hasRemaining()) {
            server.write(out);
        }
    }

    @Test
    void anAnnouncementAloneDoesNotGrowTheBuffer() throws Exception {
        try (ServerSocketChannel listener = ServerSocketChannel.open()) {
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            try (SocketChannel client = SocketChannel.open(listener.getLocalAddress());
                 SocketChannel server = listener.accept()) {
                MyChannel channel = MyChannel.wrap(client);
                int before = in(channel).capacity();
                // 0xfffffe bytes announced, sequence 1, three bytes of payload, then the end.
                send(server, new byte[] {(byte) 0xfe, (byte) 0xff, (byte) 0xff, 1, 'a', 'b', 'c'});
                server.shutdownOutput();
                assertThrows(IOException.class, channel::nextPacket);
                assertEquals(before, in(channel).capacity(),
                        "the buffer grew to the announcement before the bytes came");
                channel.close();
            }
        }
    }

    /** A packet larger than the buffer still arrives whole, the buffer growing as it comes. */
    @Test
    void aLargePacketArrivesWhole() throws Exception {
        try (ServerSocketChannel listener = ServerSocketChannel.open()) {
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            try (SocketChannel client = SocketChannel.open(listener.getLocalAddress());
                 SocketChannel server = listener.accept()) {
                MyChannel channel = MyChannel.wrap(client);
                int length = 300_000;
                byte[] payload = new byte[length];
                for (int i = 0; i < length; i++) {
                    payload[i] = (byte) (i * 31 + 7);
                }
                byte[] packet = new byte[4 + length];
                packet[0] = (byte) length;
                packet[1] = (byte) (length >>> 8);
                packet[2] = (byte) (length >>> 16);
                packet[3] = 1;
                System.arraycopy(payload, 0, packet, 4, length);
                Thread writer = Thread.ofVirtual().start(() -> {
                    try {
                        send(server, packet);
                        server.shutdownOutput();
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                });
                assertEquals(payload[0] & 0xff, channel.nextPacket());
                assertEquals(length, channel.packetRemaining());
                byte[] read = new byte[length];
                for (int i = 0; i < length; i++) {
                    read[i] = channel.packet().getByte();
                }
                assertArrayEquals(payload, read);
                assertTrue(in(channel).capacity() < 4 * length,
                        "grew to " + in(channel).capacity() + " for a packet of " + length);
                writer.join();
                channel.close();
            }
        }
    }

    /**
     * A payload of 16 MB and more comes in several packets: the value behind the first was read
     * as an answer of its own. Joined, without the headers in between - also when the last one
     * is empty, which is how a payload of exactly that size ends.
     */
    @Test
    void aPayloadOfSeveralPacketsIsOne() throws Exception {
        int full = 0xffffff;
        for (int rest : new int[] {5, 0}) {
            try (ServerSocketChannel listener = ServerSocketChannel.open()
                    .bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
                    SocketChannel client = SocketChannel.open(listener.getLocalAddress());
                    SocketChannel server = listener.accept();
                    MyChannel channel = MyChannel.wrap(client)) {
                byte[] sent = new byte[4 + full + 4 + rest + 4 + 2];
                sent[0] = sent[1] = sent[2] = (byte) 0xff;
                sent[3] = 1;
                for (int i = 0; i < full; i++) {
                    sent[4 + i] = (byte) (i % 251);
                }
                int second = 4 + full;
                sent[second] = (byte) rest;
                sent[second + 3] = 2;
                for (int i = 0; i < rest; i++) {
                    sent[second + 4 + i] = (byte) (100 + i);
                }
                int third = second + 4 + rest;         // and a packet of its own behind it
                sent[third] = 2;
                sent[third + 3] = 3;
                sent[third + 4] = 77;
                sent[third + 5] = 78;
                Thread writer = Thread.ofVirtual().start(() -> {
                    try {
                        send(server, sent);
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                });
                assertEquals(0, channel.nextPacket());
                assertEquals(full + rest, channel.packetRemaining());
                WireBuffer packet = channel.packet();
                int start = packet.position();
                for (int at : new int[] {0, 1, 250, 251, full / 2, full - 1}) {
                    assertEquals(at % 251, packet.getByte(start + at) & 0xff, "byte " + at);
                }
                for (int i = 0; i < rest; i++) {
                    assertEquals(100 + i, packet.getByte(start + full + i) & 0xff);
                }
                channel.endPacket();
                assertEquals(77, channel.nextPacket(), "the next packet is where it was");
                assertEquals(2, channel.packetRemaining());
                writer.join(10_000);
            }
        }
    }

    /** A server whose bytes come in the portions a test says, and no further than that. */
    private static final class Portions implements space.seclume.internal.Transport {

        private final java.util.ArrayDeque<ByteBuffer> portions = new java.util.ArrayDeque<>();

        Portions(byte[] sent, int... ends) {
            int at = 0;
            for (int end : ends) {
                portions.add(ByteBuffer.wrap(sent, at, end - at));
                at = end;
            }
            portions.add(ByteBuffer.wrap(sent, at, sent.length - at));
        }

        @Override
        public int read(ByteBuffer into) {
            ByteBuffer next = portions.peek();
            if (next == null) {
                return -1;
            }
            int size = Math.min(into.remaining(), next.remaining());
            into.put(next.slice(next.position(), size));
            next.position(next.position() + size);
            if (!next.hasRemaining()) {
                portions.remove();
            }
            return size;
        }

        @Override
        public int write(ByteBuffer from) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean isOpen() {
            return true;
        }

        @Override
        public void close() {
        }
    }

    /**
     * The parts of a payload arrive as the network has them: a header in two halves, a part
     * without its last bytes. The second one's length has something in each of its three
     * bytes, and fills the buffer to its last byte.
     */
    @Test
    void thePartsOfAPayloadArriveInPortions() throws Exception {
        int full = 0xffffff;
        int rest = (1 << 25) - 4 - full - 4;        // 0xfffff9
        byte[] sent = new byte[4 + full + 4 + rest + 4 + 2 + 4 + 1];
        for (int i = 0; i < sent.length; i++) {
            sent[i] = (byte) (i % 251);
        }
        int second = 4 + full;
        int third = second + 4 + rest;
        header(sent, 0, full, 1);
        header(sent, second, rest, 0x82);
        header(sent, third, 2, 0x83);
        header(sent, third + 6, 1, 0x84);
        try (MyChannel channel = MyChannel.over(new Portions(sent, 3, 1000, second, second + 2,
                second + 4, second + 100, third - 3, third, third + 6))) {
            assertEquals(4, channel.nextPacket());
            assertEquals(0x83, channel.sequence(), "the last part's number, and one");
            assertEquals(full + rest, channel.packetRemaining());
            WireBuffer packet = channel.packet();
            int start = packet.position();
            for (int at : new int[] {0, full - 1}) {
                assertEquals((4 + at) % 251, packet.getByte(start + at) & 0xff, "byte " + at);
            }
            for (int at : new int[] {0, 1, 99, 100, rest - 4, rest - 3, rest - 1}) {
                assertEquals((second + 4 + at) % 251, packet.getByte(start + full + at) & 0xff,
                        "byte " + at + " of the second part");
            }
            channel.endPacket();
            assertEquals((third + 4) % 251, channel.nextPacket());
            assertEquals(2, channel.packetRemaining());
            channel.endPacket();
            assertEquals((third + 10) % 251, channel.nextPacket());
        }
    }

    /** What follows a payload of two parts is read from where it is, however it arrives. */
    @Test
    void theNextPacketsAreWhereTheyWere() throws Exception {
        int full = 0xffffff;
        byte[] sent = new byte[4 + full + 4 + 3 + 4 + 2 + 4 + 2];
        int second = 4 + full;
        header(sent, 0, full, 1);
        header(sent, second, 3, 2);
        sent[second + 6] = 33;
        header(sent, second + 7, 2, 3);
        sent[second + 11] = 77;
        sent[second + 12] = 78;
        header(sent, second + 13, 2, 4);
        sent[second + 17] = 87;
        sent[second + 18] = 88;
        // The third packet's header comes with the second part, its payload later.
        try (MyChannel channel = MyChannel.over(new Portions(sent, second + 11, second + 13))) {
            channel.nextPacket();
            assertEquals(33, channel.packet().getByte(channel.packet().position() + full + 2));
            channel.endPacket();
            for (int expected : new int[] {77, 87}) {
                assertEquals(expected, channel.nextPacket());
                assertEquals(expected + 1, channel.packet().getByte(channel.packet().position() + 1));
                channel.endPacket();
            }
        }
    }

    private static void header(byte[] into, int at, int length, int sequence) {
        into[at] = (byte) length;
        into[at + 1] = (byte) (length >> 8);
        into[at + 2] = (byte) (length >> 16);
        into[at + 3] = (byte) sequence;
    }
}
