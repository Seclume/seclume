package space.seclume.mysql.wire;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;

/**
 * A TLS layer whose close fails - a goodbye that cannot be written to a dead
 * socket - must not keep the channel's buffers: they held rows and, during the
 * login, the password. close() releases every one of them and the socket
 * whatever the goodbye threw.
 */
class MyChannelCloseTest {

    /** A TLS layer that only fails its close. */
    private static final class FailingClose implements space.seclume.internal.TlsLayer {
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
            return "failing close";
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
            throw new IllegalStateException("a goodbye that could not be written (decoy)");
        }
    }

    private static List<WireBuffer> buffers(Object channel) throws Exception {
        List<WireBuffer> found = new ArrayList<>();
        for (Field field : channel.getClass().getDeclaredFields()) {
            if (field.getType() == WireBuffer.class) {
                field.setAccessible(true);
                WireBuffer buffer = (WireBuffer) field.get(channel);
                if (buffer != null) {
                    found.add(buffer);
                }
            }
        }
        return found;
    }

    @Test
    void aFailingTlsCloseStillReleasesEveryBufferAndTheSocket() throws Exception {
        try (ServerSocketChannel listener = ServerSocketChannel.open()) {
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            try (SocketChannel client = SocketChannel.open(listener.getLocalAddress());
                 SocketChannel server = listener.accept()) {
                MyChannel channel = MyChannel.over(space.seclume.internal.SocketTransport.wrap(client), new FailingClose());
                List<WireBuffer> buffers = buffers(channel);
                assertTrue(buffers.size() >= 2, "found only " + buffers.size() + " buffers");
                assertThrows(IllegalStateException.class, channel::close);
                for (WireBuffer buffer : buffers) {
                    assertThrows(IllegalStateException.class, () -> buffer.segment().get(
                            java.lang.foreign.ValueLayout.JAVA_BYTE, 0),
                            "a buffer outlived close()");
                }
                assertFalse(client.isOpen(), "the socket outlived close()");
                assertTrue(server.isOpen(), "the test closed its own end");
            }
        }
    }

    /** A packet's length is its own: neither its header nor what waits ahead of it counts. */
    @Test
    void aPacketsLengthIsItsOwn() throws Exception {
        space.seclume.internal.Transport nowhere = new space.seclume.internal.Transport() {
            @Override
            public int read(ByteBuffer into) {
                return -1;
            }

            @Override
            public int write(ByteBuffer from) {
                return from.remaining();
            }

            @Override
            public boolean isOpen() {
                return true;
            }

            @Override
            public void close() {
            }
        };
        MyChannel channel = MyChannel.over(nowhere);
        try {
            channel.beginPacket().putZeroes(5);
            assertEquals(5, channel.payload());
            channel.beginPacket().putZeroes(3);
            assertEquals(3, channel.payload());
            assertEquals(2 * 4 + 5 + 3, channel.pending());
        } finally {
            channel.close();
        }
    }

    private static WireBuffer sending(MyChannel channel) {
        try {
            Field out = MyChannel.class.getDeclaredField("out");
            out.setAccessible(true);
            return (WireBuffer) out.get(channel);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    private static boolean isSecret(WireBuffer buffer) {
        try {
            Field secret = WireBuffer.class.getDeclaredField("secret");
            secret.setAccessible(true);
            return secret.getBoolean(buffer);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    /** Keeps what is written, and whether it lay in secret memory at that moment. */
    private static final class Sent implements space.seclume.internal.Transport {
        final java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
        MyChannel channel;
        boolean secretWhileWriting;

        @Override
        public int read(ByteBuffer into) {
            return -1;
        }

        @Override
        public int write(ByteBuffer from) {
            if (channel != null) {
                secretWhileWriting = isSecret(sending(channel));
            }
            int length = from.remaining();
            while (from.hasRemaining()) {
                bytes.write(from.get());
            }
            return length;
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
     * The packet with the password in it is written in secret memory, which is gone once it is
     * sent; whatever comes behind goes through the ordinary buffer again.
     */
    @Test
    void thePacketWithTheCredentialIsNeverInOrdinaryMemory() throws Exception {
        Sent sent = new Sent();
        MyChannel channel = MyChannel.over(sent);
        sent.channel = channel;
        try {
            WireBuffer ordinary = channel.beginPacket();
            ordinary.putByte((byte) 1);
            channel.end();
            channel.flush();
            assertFalse(sent.secretWhileWriting);

            channel.nextPacketCarriesTheCredential();
            channel.nextPacketCarriesTheCredential();
            assertEquals(3, buffers(channel).size(), "one more, although asked twice");
            WireBuffer secret = channel.beginPacket();
            org.junit.jupiter.api.Assertions.assertNotSame(ordinary, secret);
            for (int i = 0; i < 3000; i++) {
                secret.putByte((byte) 'p');            // longer than the buffer begins with
            }
            channel.end();
            channel.flush();
            assertTrue(sent.secretWhileWriting);
            assertEquals(2, buffers(channel).size());
            assertThrows(IllegalStateException.class, () -> secret.segment().get(
                    java.lang.foreign.ValueLayout.JAVA_BYTE, 0));

            org.junit.jupiter.api.Assertions.assertSame(ordinary, channel.beginPacket());
            channel.end();
            channel.flush();
            byte[] all = sent.bytes.toByteArray();
            assertEquals(5 + 4 + 3000 + 4, all.length);
            assertEquals(3000, (all[5] & 0xFF) | (all[6] & 0xFF) << 8);
            for (int i = 9; i < 3009; i++) {
                assertEquals('p', all[i]);
            }
        } finally {
            channel.close();
        }
    }

    /** A login broken off half way leaves neither buffer behind, however the channel ends. */
    @Test
    void aCredentialNeverSentIsFreedWithTheChannel() throws Exception {
        for (boolean release : new boolean[] {false, true}) {
            MyChannel channel = MyChannel.over(new Sent());
            channel.nextPacketCarriesTheCredential();
            channel.beginPacket().putZeroes(20);
            List<WireBuffer> buffers = buffers(channel);
            assertEquals(3, buffers.size(), "the two of a channel and the one in secret memory");
            if (release) {
                channel.release();
            } else {
                channel.close();
            }
            for (WireBuffer buffer : buffers) {
                assertThrows(IllegalStateException.class, () -> buffer.segment().get(
                        java.lang.foreign.ValueLayout.JAVA_BYTE, 0), "a buffer outlived it");
            }
        }
    }

    /** A buffer that already holds something is not exchanged: the packets would change places. */
    @Test
    void whatWaitsToBeSentGoesFirst() throws Exception {
        Sent sent = new Sent();
        MyChannel channel = MyChannel.over(sent);
        try {
            channel.beginPacket().putByte((byte) 7);
            channel.end();
            channel.nextPacketCarriesTheCredential();
            channel.beginPacket().putByte((byte) 8);
            channel.end();
            channel.flush();
            byte[] all = sent.bytes.toByteArray();
            assertEquals(10, all.length);
            assertEquals(7, all[4]);
            assertEquals(8, all[9]);
        } finally {
            channel.close();
        }
    }
}
