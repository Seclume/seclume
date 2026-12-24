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
}
