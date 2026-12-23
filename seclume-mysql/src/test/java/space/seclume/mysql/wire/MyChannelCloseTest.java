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
}
