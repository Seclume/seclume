package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * A cancellation is written while the statement's own thread waits in its read. The end of
 * the write said that nothing was waiting any more, and the read lost its timeout.
 */
@Timeout(60)
class SocketTransportBusyTest {

    @Test
    void aWriteDoesNotEndTheReadBesideIt() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
             SocketTransport transport = SocketTransport.connect(
                     server.getInetAddress().getHostAddress(), server.getLocalPort(), 5000);
             Socket accepted = server.accept()) {
            transport.networkTimeout(60_000);        // noted only for whoever watches
            assertEquals(0, transport.busySince());
            Thread reader = Thread.ofPlatform().start(() -> {
                try {
                    transport.read(ByteBuffer.allocateDirect(1));
                } catch (java.io.IOException closed) {
                    // The end of the test.
                }
            });
            while (transport.busySince() == 0) {
                Thread.sleep(5);
            }
            long since = transport.busySince();
            transport.write(ByteBuffer.allocateDirect(1));
            assertEquals(since, transport.busySince(), "the read is still waiting");
            accepted.getOutputStream().write(1);
            reader.join();
            assertEquals(0, transport.busySince());
            assertNotEquals(0, since);
        }
    }
}
