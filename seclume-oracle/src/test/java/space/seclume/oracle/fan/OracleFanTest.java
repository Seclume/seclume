package space.seclume.oracle.fan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.sql.Connection;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.internal.TrustChoice;
import space.seclume.secret.SecretScope;

/**
 * A fake ONS - in the clear and behind TLS with a certificate that names no
 * host, as a cluster's wallet has - subscribed to by {@link OracleFan}: what
 * it says is down reaches the pool as a drain, and behind a key that is not
 * the pinned one nothing is even sent. Counts the open secrets of the whole
 * process, so alone.
 */
@Isolated
@Timeout(60)
class OracleFanTest {

    private static final char[] PASSWORD = "ons-test".toCharArray();
    private static SSLContext tls;
    private static String pin;

    @TempDir
    static Path dir;

    @BeforeAll
    static void aWalletLikeTheClusters() throws Exception {
        Path store = dir.resolve("ons.p12");
        Process keytool = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin",
                "keytool").toString(), "-genkeypair", "-alias", "ons", "-keyalg", "RSA",
                "-keysize", "2048", "-dname", "C=US,CN=ons_ssl", "-validity", "2",
                "-storetype", "PKCS12", "-keystore", store.toString(), "-storepass",
                new String(PASSWORD)).redirectErrorStream(true).start();
        String out = new String(keytool.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, keytool.waitFor(), out);
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) {
            keys.load(in, PASSWORD);
        }
        KeyManagerFactory factory = KeyManagerFactory.getInstance(
                KeyManagerFactory.getDefaultAlgorithm());
        factory.init(keys, PASSWORD);
        tls = SSLContext.getInstance("TLSv1.3");
        tls.init(factory.getKeyManagers(), null, null);
        pin = TrustChoice.pinOf((java.security.cert.X509Certificate) keys.getCertificate("ons"));
    }

    /** An ONS that answers the subscription and then sends the events given. */
    private static final class FakeOns implements AutoCloseable {
        final ServerSocket socket;
        final List<String> received = new CopyOnWriteArrayList<>();
        final CountDownLatch subscribed = new CountDownLatch(1);
        final CountDownLatch handshook = new CountDownLatch(1);

        FakeOns(boolean secure, String... events) throws IOException {
            socket = secure
                    ? tls.getServerSocketFactory().createServerSocket(0, 5,
                            InetAddress.getLoopbackAddress())
                    : new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
            Thread.ofVirtual().start(() -> {
                while (!socket.isClosed()) {
                    try (Socket accepted = socket.accept()) {
                        if (accepted instanceof SSLSocket secured) {
                            secured.startHandshake();
                        }
                        handshook.countDown();
                        serve(accepted, events);
                    } catch (IOException e) {
                        // the client went away, or the socket was closed
                    }
                }
            });
        }

        private void serve(Socket accepted, String[] events) throws IOException {
            try (InputStream in = new java.io.BufferedInputStream(accepted.getInputStream());
                 OutputStream out = accepted.getOutputStream()) {
                OnsMessage connect = OnsMessage.read(in);
                received.add(connect.path());
                out.write(("POST /status HTTP/1.1\r\nVersion: 6\r\nResult: success\r\nMessage: \r\n"
                        + "hostName: fake\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                OnsMessage subscribe = OnsMessage.read(in);
                received.add(subscribe.path());
                out.write(("POST /status HTTP/1.1\r\nVersion: 6\r\nSubscriberID: 1\r\n"
                        + "Result: success\r\nMessage: \r\n\r\n").getBytes(StandardCharsets.UTF_8));
                subscribed.countDown();
                for (String body : events) {
                    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                    out.write(("POST /event HTTP/1.1\r\nVersion: 6\r\n"
                            + "eventType: database/event/service\r\nContent-Length: " + bytes.length
                            + "\r\nSubscriberID: 1\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                    out.write(bytes);
                }
                out.flush();
                in.read();                                   // until the client closes
            }
        }

        String node() {
            return "127.0.0.1:" + socket.getLocalPort();
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    private static final String DOWN = "VERSION=1.0 event_type=SERVICEMEMBER service=orclpdb "
            + "instance=ORCLCDB2 database=orclcdb host=racnodep2 status=down reason=USER "
            + "timestamp=2026-12-22 14:00:00 timezone=+00:00";
    private static final String UP = DOWN.replace("status=down", "status=up");

    @Test
    void anEventThatSomethingIsDownReachesThePoolAsADrain() throws Exception {
        List<Predicate<Connection>> drains = new CopyOnWriteArrayList<>();
        try (FakeOns ons = new FakeOns(true, UP, DOWN);
             OracleFan fan = OracleFan.subscribe(Map.of(OracleFan.NODES, ons.node(),
                     OracleFan.PIN, pin), drains::add)) {
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
            while ((fan.events() < 2 || fan.drains() < 1) && System.nanoTime() < until) {
                Thread.sleep(20);
            }
            assertEquals(2, fan.events());
            assertEquals(1, fan.drains(), "the down event, not the up one");
            assertEquals(1, drains.size());
            assertEquals(List.of("/connect", "/subscribe"), ons.received);
        }
    }

    /** A subscription's TLS keys go with it: every node dialled again would add a set. */
    @Test
    void aSubscriptionThatEndsLeavesNoKeyBehind() throws Exception {
        long before = SecretScope.open();
        try (FakeOns ons = new FakeOns(true);
             OracleFan fan = OracleFan.subscribe(Map.of(OracleFan.NODES, ons.node(),
                     OracleFan.PIN, pin), which -> { })) {
            assertTrue(ons.subscribed.await(20, TimeUnit.SECONDS), "never subscribed");
            assertTrue(SecretScope.open() > before, "no key in secret memory - nothing is shown");
            assertEquals(0, fan.events());
        }
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (SecretScope.open() > before && System.nanoTime() < until) {
            Thread.sleep(20);
        }
        assertEquals(before, SecretScope.open(), "the subscription ended, its keys stayed");
    }

    @Test
    void inTheClearOnlyWhenSaidSo() throws Exception {
        List<Predicate<Connection>> drains = new CopyOnWriteArrayList<>();
        try (FakeOns ons = new FakeOns(false, DOWN);
             OracleFan fan = OracleFan.subscribe(Map.of(OracleFan.NODES, ons.node(),
                     OracleFan.TLS, "off"), drains::add)) {
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
            while (fan.drains() < 1 && System.nanoTime() < until) {
                Thread.sleep(20);
            }
            assertEquals(1, drains.size());
        }
    }

    @Test
    void behindAnotherKeyNothingIsSent() throws Exception {
        List<Predicate<Connection>> drains = new CopyOnWriteArrayList<>();
        String other = "sha256/" + java.util.Base64.getEncoder().encodeToString(new byte[32]);
        try (FakeOns ons = new FakeOns(true, DOWN);
             OracleFan fan = OracleFan.subscribe(Map.of(OracleFan.NODES, ons.node(),
                     OracleFan.PIN, other), drains::add)) {
            assertTrue(ons.handshook.await(20, TimeUnit.SECONDS), "no handshake at all");
            Thread.sleep(1500);
            assertEquals(List.of(), ons.received, "sent to a server whose key is not the pinned one");
            assertEquals(0, fan.events());
            assertEquals(List.of(), drains);
        }
    }

    @Test
    void theOptionsAreCheckedBeforeAnythingIsDialled() {
        assertThrows(IllegalArgumentException.class,
                () -> OracleFan.subscribe(Map.of(), c -> { }), "no nodes");
        IllegalArgumentException noPin = assertThrows(IllegalArgumentException.class,
                () -> OracleFan.subscribe(Map.of(OracleFan.NODES, "rac1:6200"), c -> { }));
        assertTrue(noPin.getMessage().contains(OracleFan.PIN), noPin.getMessage());
        assertThrows(IllegalArgumentException.class, () -> OracleFan.subscribe(Map.of(
                OracleFan.NODES, "rac1:6200", OracleFan.PIN, "md5/abc"), c -> { }));
        assertThrows(IllegalArgumentException.class, () -> OracleFan.subscribe(Map.of(
                OracleFan.NODES, "rac1:6200", OracleFan.TLS, "off", OracleFan.PIN, pin),
                c -> { }), "a pin without TLS");
        assertThrows(IllegalArgumentException.class, () -> OracleFan.subscribe(Map.of(
                OracleFan.NODES, "rac1:6200", OracleFan.TLS, "maybe"), c -> { }));
        for (String nodes : new String[] {"rac1", "rac1:", ":6200", "rac1:0", "rac1:70000",
            "rac1:x"}) {
            assertThrows(IllegalArgumentException.class, () -> OracleFan.nodes(nodes), nodes);
        }
        assertEquals(2, OracleFan.nodes("rac1:6200, [::1]:6200").size());
    }
}
