package space.seclume.nats;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.nats.client.Connection;
import io.nats.client.ErrorListener;
import io.nats.client.NKey;
import io.nats.client.Nats;
import io.nats.client.Options;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

/**
 * What jnats asks of its data port beside carrying bytes: that closing it ends a write that
 * hangs, that a write has a limit, and that a quiet connection stays one.
 */
@Timeout(90)
class NatsPortTest {

    @TempDir
    Path dir;
    private Path seed;

    @BeforeEach
    void aKey() throws Exception {
        seed = dir.resolve("user.nk");
        Files.writeString(seed, new String(NKey.createUser(null).getSeed()));
    }

    /** Speaks just enough NATS, in the clear: the login is a signature. */
    private static final class Server implements AutoCloseable {
        final ServerSocket listener = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        final AtomicInteger logins = new AtomicInteger();
        final List<Socket> open = new CopyOnWriteArrayList<>();
        /** Reads no more after so many logins' first PING. */
        volatile boolean deaf;

        Server() throws IOException {
            Thread.ofPlatform().daemon().start(() -> {
                while (!listener.isClosed()) {
                    try {
                        Socket socket = listener.accept();
                        open.add(socket);
                        Thread.ofPlatform().daemon().start(() -> serve(socket));
                    } catch (IOException over) {
                        return;
                    }
                }
            });
        }

        private void serve(Socket socket) {
            try (BufferedReader in = new BufferedReader(new InputStreamReader(
                    socket.getInputStream(), StandardCharsets.ISO_8859_1), 512)) {
                socket.setReceiveBufferSize(4096);
                socket.getOutputStream().write(("INFO {\"server_id\":\"S1\",\"version\":\"2.10.24\","
                        + "\"proto\":1,\"nonce\":\"abcdefghijklmnop\",\"headers\":true,"
                        + "\"max_payload\":1048576}\r\n").getBytes(StandardCharsets.US_ASCII));
                for (String line; (line = in.readLine()) != null; ) {
                    if (line.startsWith("CONNECT")) {
                        logins.incrementAndGet();
                    } else if (line.equals("PING")) {
                        socket.getOutputStream().write("PONG\r\n".getBytes(StandardCharsets.US_ASCII));
                        while (deaf) {
                            Thread.sleep(50);
                        }
                    }
                }
            } catch (IOException | InterruptedException gone) {
                // the client closed it
            }
        }

        @Override
        public void close() throws IOException {
            deaf = false;
            listener.close();
            for (Socket one : open) {
                one.close();
            }
        }
    }

    private Options options(Server server, String more, Duration writeTimeout) {
        return SeclumeNats.build(new Options.Builder().maxReconnects(-1)
                        .reconnectWait(Duration.ofMillis(100)).socketWriteTimeout(writeTimeout)
                        .errorListener(new ErrorListener() { }),
                "nats://127.0.0.1:" + server.listener.getLocalPort()
                        + "?auth=nkey&allowPlaintext=true&provider=file&path="
                        + seed.toString().replace('\\', '/') + more);
    }

    /** Fills what the kernel takes, and then hangs in a write, as with a line that was cut. */
    private static Thread flooding(Connection connection) {
        return Thread.ofPlatform().daemon().start(() -> {
            byte[] payload = new byte[512 * 1024];
            try {
                for (int i = 0; i < 200; i++) {
                    connection.publish("some.subject", payload);
                }
            } catch (IllegalStateException | IllegalArgumentException closed) {
                // which is what the test does to it
            }
        });
    }

    @Test
    void closingEndsAWriteThatHangs() throws Exception {
        try (Server server = new Server()) {
            server.deaf = true;
            Connection connection = Nats.connect(options(server, "", Duration.ofMinutes(5)));
            flooding(connection);
            Thread.sleep(500);
            long begun = System.nanoTime();
            connection.close();
            long took = (System.nanoTime() - begun) / 1_000_000;
            assertTrue(took < 20_000, "the close waited " + took + " ms for the write");
            assertEquals(Connection.Status.CLOSED, connection.getStatus());
        }
    }

    /**
     * Behind the INFO nothing comes in the clear: whoever is on the way can have written it. With
     * an NKey there is no guard on the answers that would notice, so the port counts itself.
     */
    @Test
    void whatStandsBehindTheInfoIsRefusedBeforeTls() throws Exception {
        for (String behind : new String[] {"", "+OK\r\n"}) {
            try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
                Thread.ofPlatform().daemon().start(() -> {
                    try (Socket socket = listener.accept()) {
                        socket.getOutputStream().write(("INFO {\"tls_required\":true}\r\n" + behind)
                                .getBytes(StandardCharsets.US_ASCII));
                        socket.getInputStream().read();
                    } catch (IOException gone) {
                        // the client went
                    }
                });
                SeclumeNatsDataPort port = new SeclumeNatsDataPort();
                port.afterConstruct(SeclumeNats.build(new Options.Builder(), "tls://127.0.0.1:"
                        + listener.getLocalPort() + "?auth=nkey&provider=file&path="
                        + seed.toString().replace('\\', '/')));
                try (Socket socket = new Socket(InetAddress.getLoopbackAddress(),
                        listener.getLocalPort())) {
                    for (var part : java.util.Map.of("socket", socket, "in", socket.getInputStream(),
                            "out", socket.getOutputStream(), "host", "127.0.0.1").entrySet()) {
                        java.lang.reflect.Field field =
                                io.nats.client.impl.SocketDataPort.class.getDeclaredField(part.getKey());
                        field.setAccessible(true);
                        field.set(port, part.getValue());
                    }
                    Thread.sleep(200);                       // all of it in one read
                    byte[] read = new byte[4096];
                    assertTrue(port.read(read, 0, read.length) > 0);
                    IOException refused = assertThrows(IOException.class, port::upgradeToSecure);
                    assertEquals(!behind.isEmpty(), refused.getMessage().contains(
                            "more than its INFO"), behind + ": " + refused.getMessage());
                }
            }
        }
    }

    /** The server stopped reading: after jnats' own socketWriteTimeout the client goes elsewhere. */
    @Test
    void aWriteThatHangsEndsTheConnectionAfterItsTimeout() throws Exception {
        try (Server server = new Server()) {
            server.deaf = true;
            Connection connection = Nats.connect(options(server, "", Duration.ofMillis(700)));
            flooding(connection);
            long until = System.nanoTime() + 30_000_000_000L;
            while (server.logins.get() < 2 && System.nanoTime() < until) {
                Thread.sleep(50);
            }
            assertTrue(server.logins.get() >= 2, "it hangs on in the first connection");
            connection.close();
        }
    }

    /** A connection nobody writes to stays: a read has no limit, or pings go out within it. */
    @Test
    @SuppressWarnings("try") // Connection.close is interruptible
    void aQuietConnectionStaysOne() throws Exception {
        for (String more : new String[] {"", "&timeout=600"}) {
            try (Server server = new Server();
                 Connection connection = Nats.connect(options(server, more, Duration.ofMinutes(1)))) {
                Thread.sleep(2_000);
                assertEquals(1, server.logins.get(), "logged in again and again" + more);
                assertEquals(Connection.Status.CONNECTED, connection.getStatus());
            }
        }
    }

    @Test
    void aReadHasNoLimitUnlessTheUrlSetsOne() {
        String url = "tls://bus.example.com?user=orders&provider=file&path=/run/secrets/nats";
        Options plain = SeclumeNats.build(new Options.Builder(), url);
        assertEquals(0, plain.getSocketReadTimeoutMillis());
        assertEquals(Options.DEFAULT_PING_INTERVAL, plain.getPingInterval());
        Options limited = SeclumeNats.build(new Options.Builder(), url + "&timeout=30000");
        assertEquals(30_000, limited.getSocketReadTimeoutMillis());
        assertEquals(Duration.ofSeconds(10), limited.getPingInterval());
    }

    /** Which servers have the credential, and by which name they are checked. */
    @Test
    void theServersOfAClusterAreCheckedByTheirOwnName() throws Exception {
        String url = "tls://bus.example.com?user=orders&provider=file&path=/run/secrets/nats";
        for (String[] of : new String[][] {
            {"", "bus.example.com", "bus.example.com"}, {"", "n2.example.com", "bus.example.com"},
            {"&cluster-hosts=.example.com", "n2.example.com", "n2.example.com"},
            {"&cluster-hosts=.example.com", "BUS.example.com", "bus.example.com"},
            {"&cluster-hosts=n2.example.com,10.0.0.7", "10.0.0.7", "10.0.0.7"},
            {"&cluster-hosts=n2.example.com", "evil.test", "bus.example.com"},
            {"&cluster-hosts=*", "anything.test", "anything.test"}}) {
            Options options = SeclumeNats.build(new Options.Builder(), url + of[0]);
            SeclumeNatsDataPort port = new SeclumeNatsDataPort();
            port.afterConstruct(options);
            set(port, "host", of[1]);
            assertEquals(of[2], name(port), of[0] + " " + of[1]);
            // Discovered as an address, it has the name of the server that told of it.
            set(port, "host", "10.0.0.99");
            set(port, "tlsHost", of[1]);
            assertEquals(of[2], name(port), of[0] + " " + of[1]);
        }
        // An address is not taken for the name: resolved first, which jnats does by itself, the
        // URL's own server would be checked by its digits, which no certificate has.
        for (String cluster : new String[] {"", "&cluster-hosts=*", "&cluster-hosts=10.0.0.99"}) {
            SeclumeNatsDataPort resolved = new SeclumeNatsDataPort();
            resolved.afterConstruct(SeclumeNats.build(new Options.Builder(), url + cluster));
            set(resolved, "host", "10.0.0.99");
            set(resolved, "tlsHost", "bus.example.com");
            assertEquals("bus.example.com", name(resolved), cluster);
        }
        Options named = SeclumeNats.build(new Options.Builder().tlsServerName("nats.internal"), url);
        SeclumeNatsDataPort port = new SeclumeNatsDataPort();
        port.afterConstruct(named);
        set(port, "tlsHost", "nats.internal");
        assertEquals("nats.internal", name(port), "the application's own word");
    }

    private static void set(SeclumeNatsDataPort port, String field, String value) throws Exception {
        java.lang.reflect.Field of = io.nats.client.impl.SocketDataPort.class.getDeclaredField(field);
        of.setAccessible(true);
        of.set(port, value);
    }

    private static Object name(SeclumeNatsDataPort port) throws Exception {
        java.lang.reflect.Method name = SeclumeNatsDataPort.class.getDeclaredMethod("nameToCheck");
        name.setAccessible(true);
        return name.invoke(port);
    }

    @Test
    void whatNobodyReadsIsRefused() {
        String url = "tls://bus.example.com?user=orders&provider=file&path=/run/secrets/nats";
        for (String wrong : new String[] {"&timout=5", "&tlsPin", "&tlsPin=", "&user=another"}) {
            assertThrows(IllegalArgumentException.class, () -> NatsSettings.of(url + wrong), wrong);
        }
        IllegalArgumentException clear = assertThrows(IllegalArgumentException.class,
                () -> NatsSettings.of("nats://bus.example.com?auth=nkey&allowPlaintext=true"
                        + "&provider=file&path=/k&tlsRootCert=/ca.pem"));
        assertTrue(clear.getMessage().contains("write tls://"), clear.getMessage());
        assertFalse(NatsSettings.of("nats://bus.example.com?auth=nkey&allowPlaintext=true"
                + "&provider=file&path=/k").tls);
        assertTrue(NatsSettings.of(url + "&allowPlaintext=true").tls);
    }
}
