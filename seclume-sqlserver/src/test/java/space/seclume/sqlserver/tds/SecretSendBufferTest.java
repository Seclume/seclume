package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.lang.foreign.MemorySegment;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.CompletableFuture;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;
import space.seclume.secret.SecretProvider;

/**
 * LOGIN7 carries the password: it is written in a send buffer of its own,
 * in secret memory where the system has it, which is wiped and freed once
 * the login is sent - or could not be written - and the ordinary send buffer
 * is back for everything after it.
 */
class SecretSendBufferTest {

    /** A server that takes whatever comes and answers nothing. */
    private interface Use {
        void with(TdsChannel channel) throws Exception;
    }

    private static void connected(Use use) throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<Void> drained = CompletableFuture.runAsync(() -> {
                try (Socket s = server.accept(); InputStream in = s.getInputStream()) {
                    in.transferTo(java.io.OutputStream.nullOutputStream());
                } catch (Exception ignored) {
                    // the test ends the connection
                }
            });
            try (TdsChannel channel = TdsChannel.connect("127.0.0.1", server.getLocalPort(), 5000)) {
                use.with(channel);
            }
            drained.get();
        }
    }

    @Test
    void theLoginHasABufferOfItsOwnAndTheOrdinaryOneIsBackAfter() throws Exception {
        connected(channel -> {
            WireBuffer plain = channel.buffer();
            WireBuffer secret = channel.beginSecret();
            assertNotSame(plain, secret);
            assertSame(secret, channel.beginSecret(), "a second begin replaced the secret buffer");
            assertSame(secret, channel.buffer());
            channel.endSecret();
            assertSame(plain, channel.buffer());
            assertTrue(secret.toString().contains("released"), "the secret buffer was kept");
            channel.endSecret();
            assertSame(plain, channel.buffer(), "an end without a begin changed the buffer");

            Login7.send(channel, new Login7.Settings("db.example", "master", "alice",
                    new Password()), null, null);
            assertSame(plain, channel.buffer(), "the login left its buffer in place");
        });
    }

    private static final class Password implements SecretProvider {
        @Override
        public int writeSecret(MemorySegment target) {
            byte[] value = {'p', 'w'};
            MemorySegment.copy(value, 0, target, java.lang.foreign.ValueLayout.JAVA_BYTE, 0, value.length);
            return value.length;
        }

        @Override
        public int maxSecretLength() {
            return 16;
        }
    }

    @Test
    void aLoginThatCannotBeWrittenGivesItsBufferBackToo() throws Exception {
        SecretProvider failing = new SecretProvider() {
            @Override
            public int writeSecret(MemorySegment target) {
                throw new IllegalStateException("the source is gone");
            }

            @Override
            public int maxSecretLength() {
                return 64;
            }
        };
        connected(channel -> {
            WireBuffer plain = channel.buffer();
            assertThrows(Exception.class, () -> Login7.send(channel, new Login7.Settings(
                    "db.example", "master", "alice", failing), null, null));
            assertSame(plain, channel.buffer(), "a failed login left its buffer in place");
        });
    }

    /** A transport that takes everything and has nothing to say. */
    private static final class Sink implements space.seclume.internal.Transport {
        private boolean open = true;

        @Override
        public int read(java.nio.ByteBuffer into) throws java.io.IOException {
            throw new java.io.IOException("nothing to say");
        }

        @Override
        public int write(java.nio.ByteBuffer from) {
            int n = from.remaining();
            from.position(from.limit());
            return n;
        }

        @Override
        public boolean isOpen() {
            return open;
        }

        @Override
        public void close() {
            open = false;
        }
    }

    @Test
    void handingTheConnectionOverInTheMiddleOfALoginFreesBothBuffers() {
        Sink transport = new Sink();
        TdsChannel channel = TdsChannel.over(transport);
        WireBuffer plain = channel.buffer();
        WireBuffer secret = channel.beginSecret();
        channel.release(false);
        assertTrue(secret.toString().contains("released"), "the secret buffer was kept");
        assertTrue(plain.toString().contains("released"), "the ordinary buffer was kept");
        assertTrue(transport.isOpen(), "handed over, not closed");
    }

    @Test
    void closingInTheMiddleOfALoginFreesItsBuffer() throws Exception {
        WireBuffer[] secret = new WireBuffer[1];
        connected(channel -> secret[0] = channel.beginSecret());
        assertTrue(secret[0].toString().contains("released"), "closed, and the secret buffer kept");
    }
}
