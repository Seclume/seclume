package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedByInterruptException;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import space.seclume.secret.FileSecretProvider;
import space.seclume.secret.SecretScope;

/**
 * A thread that was interrupted before it calls the driver: the rollback in a {@code finally},
 * the status written after an {@code InterruptedException}. Channels close themselves under
 * such a thread, which broke the connection the rollback was for. What is under way is still
 * ended by an interrupt.
 */
@Timeout(30)
class InterruptedBeforeTest {

    @TempDir
    Path directory;

    @AfterEach
    void clear() {
        Thread.interrupted();
    }

    @Test
    void connectingWritingAndReadingWorkAndTheFlagStays() throws Exception {
        try (ServerSocketChannel listener = ServerSocketChannel.open()) {
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            int port = ((InetSocketAddress) listener.getLocalAddress()).getPort();
            Thread echo = Thread.ofPlatform().daemon().start(() -> echo(listener));
            for (int timeout : new int[] {0, 5_000}) {
                Thread.currentThread().interrupt();
                try (SocketTransport socket = SocketTransport.connect(
                        InetAddress.getLoopbackAddress().getHostAddress(), port, 5_000)) {
                    assertTrue(Thread.currentThread().isInterrupted(), "connect took the flag");
                    socket.networkTimeout(timeout);
                    assertEquals(1, socket.write(ByteBuffer.wrap(new byte[] {42})));
                    assertTrue(Thread.currentThread().isInterrupted(), "write took the flag");
                    ByteBuffer back = ByteBuffer.allocate(1);
                    assertEquals(1, socket.read(back));
                    assertEquals(42, back.get(0));
                    assertTrue(Thread.interrupted(), "read took the flag");
                    assertTrue(socket.isOpen());
                    socket.write(ByteBuffer.wrap(new byte[] {1}));
                    socket.read(back.clear());
                    assertFalse(Thread.currentThread().isInterrupted(), "a flag nobody set");
                }
            }
            echo.interrupt();
        }
    }

    private static void echo(ServerSocketChannel listener) {
        try {
            while (true) {
                try (SocketChannel peer = listener.accept()) {
                    ByteBuffer one = ByteBuffer.allocate(16);
                    while (peer.read(one) > 0) {
                        peer.write(one.flip());
                        one.clear();
                    }
                }
            }
        } catch (IOException closed) {
            // the test is over
        }
    }

    @Test
    void anInterruptWhileWaitingStillEndsTheWait() throws Exception {
        try (ServerSocketChannel listener = ServerSocketChannel.open()) {
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            int port = ((InetSocketAddress) listener.getLocalAddress()).getPort();
            AtomicReference<Throwable> ended = new AtomicReference<>();
            CountDownLatch connected = new CountDownLatch(1);
            Thread reader = Thread.ofPlatform().start(() -> {
                try (SocketTransport socket = SocketTransport.connect(
                        InetAddress.getLoopbackAddress().getHostAddress(), port, 5_000)) {
                    connected.countDown();
                    socket.read(ByteBuffer.allocate(1));
                } catch (IOException e) {
                    ended.set(e);
                }
            });
            connected.await();
            while (reader.isAlive()) {
                Thread.sleep(20);
                if (reader.getStackTrace().length > 0) {
                    reader.interrupt();
                }
                reader.join(200);
                if (ended.get() == null && reader.isAlive()) {
                    // It came before the read began, which sets it aside; once more.
                    continue;
                }
            }
            assertInstanceOf(ClosedByInterruptException.class, ended.get());
        }
    }

    @Test
    void aSecretIsReadAndTheFlagStays() throws Exception {
        Path file = Files.writeString(directory.resolve("password"), "C3c3l!");
        Thread.currentThread().interrupt();
        try (SecretScope secret = SecretScope.fromProvider(new FileSecretProvider(file, 64))) {
            assertEquals(6, secret.length());
        }
        assertTrue(Thread.interrupted(), "reading the secret took the flag");
        assertThrows(RuntimeException.class, () -> {
            Thread.currentThread().interrupt();
            SecretScope.fromProvider(new FileSecretProvider(directory.resolve("none"), 64)).close();
        });
        assertTrue(Thread.interrupted(), "failing to read it took the flag");
        try (SecretScope secret = SecretScope.fromProvider(new FileSecretProvider(file, 64))) {
            assertEquals(6, secret.length());
        }
        assertFalse(Thread.currentThread().isInterrupted(), "a flag nobody set");
    }
}
