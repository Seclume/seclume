package space.seclume.sqlserver.tds;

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
class TdsChannelCloseTest {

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
                TdsChannel channel = TdsChannel.over(space.seclume.internal.SocketTransport.wrap(client), new FailingClose());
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
}
