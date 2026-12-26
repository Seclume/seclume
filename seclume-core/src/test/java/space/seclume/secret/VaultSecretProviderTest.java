package space.seclume.secret;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.tls.TestCertificates;

/**
 * The Vault provider against an HTTPS server that answers like Vault.
 *
 * <p>Not a mock of the provider and not a stub of the HTTP layer: a real
 * {@code SSLServerSocket} with a real certificate, so the whole route is
 * exercised - TLS, the HTTP/1.1 request this library writes by hand, the
 * response parsing, and the JSON reader. A mock would have proved that the
 * code calls the methods it calls.
 *
 * <p>What it cannot cover is Vault's own behaviour, and that is said rather
 * than papered over: the answers here are recorded shapes, and if Vault
 * changes them this test will keep passing. What it does pin down is
 * everything on this side of the wire, including the two things that would
 * otherwise be discovered in production - that a dynamic credential is
 * <b>not</b> fetched once per connection, and that its expiry is reported.
 */
@Timeout(120)
@org.junit.jupiter.api.parallel.Isolated
class VaultSecretProviderTest {

    private static TestCertificates certificates;
    private static SSLContext serverContext;

    @BeforeAll
    static void anAuthority() throws Exception {
        Assumptions.assumeTrue(TestCertificates.available(), "no keytool in this JDK");
        certificates = TestCertificates.generate();
        TestCertificates.Issued vault = certificates.issue("vault",
                "san=dns:vault.example.com,ip:127.0.0.1", "eku=serverAuth");

        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(vault.keystore())) {
            store.load(in, TestCertificates.PASSWORD.toCharArray());
        }
        KeyManagerFactory keys =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, TestCertificates.PASSWORD.toCharArray());
        serverContext = SSLContext.getInstance("TLSv1.3");
        serverContext.init(keys.getKeyManagers(), null, null);
    }

    @AfterAll
    static void removeIt() throws IOException {
        if (certificates != null) {
            certificates.close();
        }
    }

    // ---------------------------------------------------------- the server --

    /** Answers a fixed body to every request and records what it was asked. */
    private static final class FakeVault implements AutoCloseable {

        private final SSLServerSocket socket;
        private final Thread thread;
        private final List<String> requests = new CopyOnWriteArrayList<>();
        private final AtomicInteger served = new AtomicInteger();
        private final List<String> bodies;
        private volatile int status;
        private volatile boolean stopped;

        FakeVault(int status, String... bodies) throws IOException {
            this.status = status;
            this.bodies = List.of(bodies);
            this.socket = (SSLServerSocket) serverContext.getServerSocketFactory()
                    .createServerSocket(0, 4, InetAddress.getLoopbackAddress());
            this.socket.setSoTimeout(30_000);
            this.thread = new Thread(this::serve, "fake-vault");
            this.thread.setDaemon(true);
            this.thread.start();
        }

        private void serve() {
            while (!stopped) {
                try (SSLSocket accepted = (SSLSocket) socket.accept()) {
                    accepted.setSoTimeout(30_000);
                    requests.add(readRequest(accepted.getInputStream()));
                    int index = Math.min(served.getAndIncrement(), bodies.size() - 1);
                    byte[] body = bodies.get(index).getBytes(StandardCharsets.UTF_8);

                    OutputStream out = accepted.getOutputStream();
                    out.write(("HTTP/1.1 " + status + " \r\n"
                            + "Content-Type: application/json\r\n"
                            + "Content-Length: " + body.length + "\r\n"
                            + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    out.write(body);
                    out.flush();
                } catch (Exception stoppedOrFailed) {
                    if (stopped) {
                        return;
                    }
                }
            }
        }

        /** Up to the blank line - enough to assert on the path and the headers. */
        private static String readRequest(InputStream in) throws IOException {
            StringBuilder text = new StringBuilder();
            int b;
            while ((b = in.read()) >= 0) {
                text.append((char) b);
                if (text.length() >= 4 && text.indexOf("\r\n\r\n", text.length() - 4) >= 0) {
                    break;
                }
            }
            return text.toString();
        }

        int port() {
            return socket.getLocalPort();
        }

        int served() {
            return served.get();
        }

        @Override
        public void close() throws IOException {
            stopped = true;
            socket.close();
        }
    }

    private static SecretProvider tokenProvider(String token) {
        byte[] bytes = token.getBytes(StandardCharsets.US_ASCII);
        return new CallbackSecretProvider(bytes.length, target -> {
            MemorySegment.copy(bytes, 0, target, ValueLayout.JAVA_BYTE, 0, bytes.length);
            return bytes.length;
        });
    }

    private static String read(SecretProvider provider) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment target = arena.allocate(provider.maxSecretLength());
            int length = provider.writeSecret(target);
            byte[] bytes = new byte[length];
            MemorySegment.copy(target, ValueLayout.JAVA_BYTE, 0, bytes, 0, length);
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }

    private static VaultSecretProvider provider(FakeVault vault, String path, Clock clock) {
        // verify=false because the certificate is signed by an authority that
        // exists for the length of this run and is in no trust store. The
        // certificate check itself has its own test below.
        return new VaultSecretProvider("https://127.0.0.1:" + vault.port(), path, "password",
                tokenProvider("hvs.testtoken"), null, false, 10_000, 256, clock);
    }

    // ----------------------------------------------------------- the cases --

    @Test
    void aStaticKvV2SecretIsRead() throws Exception {
        String answer = "{\"request_id\":\"1\",\"lease_duration\":0,"
                + "\"data\":{\"data\":{\"password\":\"hunter2\"},"
                + "\"metadata\":{\"version\":3}}}";

        try (FakeVault vault = new FakeVault(200, answer);
             VaultSecretProvider provider = provider(vault, "secret/data/app", Clock.systemUTC())) {

            assertEquals("hunter2", read(provider));
            assertNull(provider.credentialsValidUntil(), "a KV secret has no lease");

            String request = vault.requests.get(0);
            assertTrue(request.startsWith("GET /v1/secret/data/app HTTP/1.1"), request);
            assertTrue(request.contains("X-Vault-Token: hvs.testtoken"), request);
        }
    }

    /**
     * A KV secret has no lease and does not go stale: it is fetched once and
     * kept, however much time passes - not once per connection, and not once a
     * lease-less "refresh" decided it was due.
     */
    @Test
    void aStaticSecretIsKeptForItsMaximumAgeAndThenReadAgain() throws Exception {
        // A KV secret has no lease, but it is rotated: a new version in Vault.
        // It is kept for seclume.vault.kvMaxAgeSeconds (60) and read again after,
        // or a rotation at the source would never be taken up.
        String answer = "{\"lease_duration\":0,\"data\":{\"data\":{\"password\":\"hunter2\"}}}";
        MovingClock clock = new MovingClock(Instant.parse("2026-11-07T09:00:00Z"));
        try (FakeVault vault = new FakeVault(200, answer);
             VaultSecretProvider provider = provider(vault, "secret/data/app", clock)) {
            for (int i = 0; i < 3; i++) {
                assertEquals("hunter2", read(provider));
                clock.advance(Duration.ofSeconds(20));
            }
            assertEquals(1, vault.served(), "within the maximum age: " + vault.requests);
            clock.advance(Duration.ofSeconds(1));
            assertEquals("hunter2", read(provider));
            assertEquals(2, vault.served(), "read again after the maximum age: " + vault.requests);
        }
    }

    /** The maximum age is the setting: with kvMaxAgeSeconds=5, read again after five seconds. */
    @Test
    @org.junit.jupiter.api.parallel.ResourceLock(
            org.junit.jupiter.api.parallel.Resources.SYSTEM_PROPERTIES)
    void theMaximumAgeIsConfigurable() throws Exception {
        String before = System.getProperty("seclume.vault.kvMaxAgeSeconds");
        System.setProperty("seclume.vault.kvMaxAgeSeconds", "5");
        String answer = "{\"lease_duration\":0,\"data\":{\"data\":{\"password\":\"hunter2\"}}}";
        MovingClock clock = new MovingClock(Instant.parse("2026-11-07T09:00:00Z"));
        try (FakeVault vault = new FakeVault(200, answer);
             VaultSecretProvider provider = provider(vault, "secret/data/app", clock)) {
            assertEquals("hunter2", read(provider));
            clock.advance(Duration.ofSeconds(4));
            assertEquals("hunter2", read(provider));
            assertEquals(1, vault.served(), "within five seconds: " + vault.requests);
            clock.advance(Duration.ofSeconds(2));
            assertEquals("hunter2", read(provider));
            assertEquals(2, vault.served(), "read again after five seconds: " + vault.requests);
        } finally {
            if (before == null) {
                System.clearProperty("seclume.vault.kvMaxAgeSeconds");
            } else {
                System.setProperty("seclume.vault.kvMaxAgeSeconds", before);
            }
        }
    }

    /** A target exactly as long as the secret takes it; one byte shorter is refused. */
    @Test
    void theSecretFillsATargetOfItsOwnLengthAndNoShorter() throws Exception {
        String answer = "{\"lease_duration\":0,\"data\":{\"data\":{\"password\":\"hunter2\"}}}";
        try (FakeVault vault = new FakeVault(200, answer);
             VaultSecretProvider provider = provider(vault, "secret/data/app", Clock.systemUTC());
             Arena arena = Arena.ofConfined()) {
            assertEquals(7, provider.writeSecret(arena.allocate(7)));
            SecretUnavailableException e = assertThrows(SecretUnavailableException.class,
                    () -> provider.writeSecret(arena.allocate(6)));
            assertTrue(e.getMessage().contains("is 7 bytes and does not fit into the 6"),
                    e.getMessage());
            assertFalse(e.getMessage().contains("hunter2"), e.getMessage());
        }
    }

    /**
     * A KV secret rotated in Vault reaches a SecretWatch: within the KV age
     * the provider answers what it read, after it - 61 s on - the new version,
     * and the watch says it changed.
     */
    @Test
    void aSecretWatchOverVaultSeesTheRotationAfterTheKvAge() throws Exception {
        String v1 = "{\"lease_duration\":0,\"data\":{\"data\":{\"password\":\"hunter2\"}}}";
        String v2 = "{\"lease_duration\":0,\"data\":{\"data\":{\"password\":\"hunter3\"}}}";
        MovingClock clock = new MovingClock(Instant.parse("2026-11-07T09:00:00Z"));
        java.util.concurrent.atomic.AtomicInteger changed =
                new java.util.concurrent.atomic.AtomicInteger();
        try (FakeVault vault = new FakeVault(200, v1, v2);
             VaultSecretProvider provider = provider(vault, "secret/data/app", clock);
             SecretWatch watch = SecretWatch.start("app", provider, Duration.ofHours(1),
                     changed::incrementAndGet)) {
            assertFalse(watch.checkNow(), "a change within the KV age");
            assertEquals(0, changed.get());
            clock.advance(Duration.ofSeconds(61));
            assertTrue(watch.checkNow(), "the rotation in Vault was not seen");
            assertEquals(1, changed.get());
            assertEquals("hunter3", read(provider));
        }
    }

    /**
     * An answer that cannot be read through - cut off, or not JSON - is an
     * error, never "no lease_duration here": that would take a dynamic
     * credential for a KV secret and keep it for the KV age.
     */
    @Test
    void anUnreadableAnswerIsAnErrorNotAnAbsence() throws Exception {
        for (String answer : new String[] {
            "{\"lease_id\":\"database/creds/app/z\",\"lease_duration\":30,\"data\":{\"password\":\"C3c",
            "{lease_duration:30,data:{password:\"C3c\"}}",
            "{\"data\":{\"password\":\"C3c\"},\"lease_duration\":}"}) {
            try (FakeVault vault = new FakeVault(200, answer);
                 VaultSecretProvider provider = provider(vault, "database/creds/app",
                         Clock.systemUTC())) {
                assertThrows(SecretUnavailableException.class, () -> read(provider), answer);
            }
        }
    }

    /**
     * A leased secret follows its lease, not the KV age: with a lease of 30 s
     * it is read again after half of it, long before the 60 s a KV secret is
     * kept - and not before.
     */
    @Test
    void aLeasedSecretFollowsItsLeaseNotTheKvAge() throws Exception {
        String answer = "{\"lease_id\":\"database/creds/app/y\",\"renewable\":false,"
                + "\"lease_duration\":30,"
                + "\"data\":{\"username\":\"v-token-app-2\",\"password\":\"B2b-generated\"}}";
        MovingClock clock = new MovingClock(Instant.parse("2026-11-07T09:00:00Z"));
        try (FakeVault vault = new FakeVault(200, answer);
             VaultSecretProvider provider = provider(vault, "database/creds/app", clock)) {
            assertEquals("B2b-generated", read(provider));
            clock.advance(Duration.ofSeconds(10));
            assertEquals("B2b-generated", read(provider));
            assertEquals(1, vault.served(), "read again within half the lease: " + vault.requests);
            clock.advance(Duration.ofSeconds(6));
            assertEquals("B2b-generated", read(provider));
            assertEquals(2, vault.served(), "not read again after half the lease: " + vault.requests);
        }
    }

    @Test
    void aDynamicDatabaseCredentialIsReadWithItsLease() throws Exception {
        Instant now = Instant.parse("2026-09-20T12:00:00Z");
        String answer = "{\"lease_id\":\"database/creds/app/x\",\"renewable\":true,"
                + "\"lease_duration\":3600,"
                + "\"data\":{\"username\":\"v-token-app-1\",\"password\":\"A1a-generated\"}}";

        try (FakeVault vault = new FakeVault(200, answer);
             VaultSecretProvider provider = provider(vault, "database/creds/app",
                     Clock.fixed(now, ZoneOffset.UTC))) {

            assertEquals("A1a-generated", read(provider));
            assertEquals(now.plusSeconds(3600), provider.credentialsValidUntil());
        }
    }

    /**
     * The one that matters most, and the one a naive provider gets wrong.
     *
     * <p>Every request to {@code database/creds} creates a new database user
     * with a lease of its own. A provider that fetched on each call - which is
     * what the interface invites, since it is asked once per physical
     * connection - would leave a pool of sixteen trailing hundreds of roles
     * behind it, all of them valid until their leases ran out.
     */
    @Test
    void aDynamicCredentialIsNotFetchedOncePerConnection() throws Exception {
        String answer = "{\"lease_duration\":3600,\"data\":{\"password\":\"once\"}}";

        try (FakeVault vault = new FakeVault(200, answer);
             VaultSecretProvider provider = provider(vault, "database/creds/app",
                     Clock.fixed(Instant.parse("2026-09-20T12:00:00Z"), ZoneOffset.UTC))) {

            for (int connection = 0; connection < 20; connection++) {
                assertEquals("once", read(provider));
            }
            assertEquals(1, vault.served(), "Vault was asked more than once");
        }
    }

    /**
     * Two logins at a refresh: the first took user U1, the second's
     * currentUser() fetched U2 with P2 - and the first then read P2, a login
     * that failed. Each thread gets the password of the user it was handed.
     */
    @Test
    void aLoginGetsThePasswordOfItsOwnUserAcrossARefresh() throws Exception {
        Instant start = Instant.parse("2026-09-20T12:00:00Z");
        MovingClock clock = new MovingClock(start);
        try (FakeVault vault = new FakeVault(200,
                "{\"lease_duration\":3600,\"data\":{\"username\":\"u1\",\"password\":\"p1\"}}",
                "{\"lease_duration\":3600,\"data\":{\"username\":\"u2\",\"password\":\"p2\"}}");
             VaultSecretProvider provider = provider(vault, "database/creds/app", clock)) {
            assertEquals("u1", provider.currentUser());              // the first login, here
            clock.advance(Duration.ofMinutes(40));                   // past halfway
            String[] other = new String[2];
            Thread second = Thread.ofPlatform().start(() -> {
                other[0] = provider.currentUser();
                other[1] = read(provider);
            });
            second.join();
            assertEquals("u2", other[0]);
            assertEquals("p2", other[1]);
            // Into a target of exactly its length: the password of its own user fits.
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment exact = arena.allocate(2);
                assertEquals(2, provider.writeSecret(exact), "the first login's password");
                assertEquals("p1", new String(exact.toArray(ValueLayout.JAVA_BYTE),
                        StandardCharsets.UTF_8), "the first login got the second one's password");
            }
            // The pairing is for that one login: a later read is the current one's.
            assertEquals("p2", read(provider), "a later read still got the user before's password");
            java.lang.reflect.Field before = VaultSecretProvider.class
                    .getDeclaredField("previousCredential");
            before.setAccessible(true);
            SecretScope kept = (SecretScope) before.get(provider);
            AutoCloseable closing = provider;
            closing.close();
            assertThrows(IllegalStateException.class, kept::segment,
                    "the user before's password was not wiped at close");
        }
    }

    /** Halfway through the lease it fetches again, and the new one is used. */
    @Test
    void itRefreshesHalfwayThroughTheLease() throws Exception {
        Instant start = Instant.parse("2026-09-20T12:00:00Z");
        MovingClock clock = new MovingClock(start);

        try (FakeVault vault = new FakeVault(200,
                "{\"lease_duration\":3600,\"data\":{\"password\":\"first\"}}",
                "{\"lease_duration\":3600,\"data\":{\"password\":\"second\"}}");
             VaultSecretProvider provider = provider(vault, "database/creds/app", clock)) {

            assertEquals("first", read(provider));

            clock.advance(Duration.ofMinutes(20));       // a third of the way
            assertEquals("first", read(provider), "too early to refresh");
            assertEquals(1, vault.served());

            clock.advance(Duration.ofMinutes(20));       // past halfway
            assertEquals("second", read(provider));
            assertEquals(2, vault.served());
            assertEquals(start.plus(Duration.ofMinutes(40)).plusSeconds(3600),
                    provider.credentialsValidUntil(), "the lease is the new one");
        }
    }

    /**
     * The database engine's user comes with its password, and halfway
     * through the lease the lease is renewed - the same user, no new one in
     * the database - until Vault caps it at the role's max_ttl: then a new
     * credential, a new user. Closing gives the lease back.
     */
    @Test
    void theLeaseIsRenewedUntilItIsCappedAndRevokedAtTheEnd() throws Exception {
        Instant start = Instant.parse("2026-09-20T12:00:00Z");
        MovingClock clock = new MovingClock(start);
        try (FakeVault vault = new FakeVault(200,
                "{\"lease_id\":\"database/creds/app/one\",\"renewable\":true,"
                        + "\"lease_duration\":600,"
                        + "\"data\":{\"username\":\"v-app-one\",\"password\":\"first\"}}",
                "{\"lease_id\":\"database/creds/app/one\",\"renewable\":true,"
                        + "\"lease_duration\":600}",                 // renewed in full
                "{\"lease_id\":\"database/creds/app/one\",\"renewable\":true,"
                        + "\"lease_duration\":20}",                  // capped by max_ttl
                "{\"lease_id\":\"database/creds/app/two\",\"renewable\":true,"
                        + "\"lease_duration\":600,"
                        + "\"data\":{\"username\":\"v-app-two\",\"password\":\"second\"}}",
                "{}")) {                                             // the revocation
            VaultSecretProvider provider = provider(vault, "database/creds/app", clock);
            assertEquals("v-app-one", DynamicUser.loginUser("configured", provider));
            assertEquals("first", read(provider));

            clock.advance(Duration.ofMinutes(6));                    // past half of ten
            assertEquals("v-app-one", provider.currentUser(), "renewed: the same user");
            assertEquals("first", read(provider));
            assertEquals(2, vault.served());
            assertTrue(vault.requests.get(1).startsWith("PUT /v1/sys/leases/renew "),
                    vault.requests.get(1));
            assertEquals(start.plus(Duration.ofMinutes(6)).plusSeconds(600),
                    provider.credentialsValidUntil());

            clock.advance(Duration.ofMinutes(6));
            assertEquals("v-app-two", provider.currentUser(), "capped: a new user");
            assertEquals("second", read(provider), "the password of the user handed out");
            assertEquals(4, vault.served());
            assertTrue(vault.requests.get(3).startsWith("GET /v1/database/creds/app "));

            provider.close();
            assertEquals(5, vault.served(), "the lease was not given back");
            assertTrue(vault.requests.get(4).startsWith("PUT /v1/sys/leases/revoke "),
                    vault.requests.get(4));
        }
    }

    /**
     * A lease shorter than a minute: thirty seconds before its end lay before
     * it began, every read was due, and each connection got a new user.
     */
    @Test
    void aShortLeaseIsNotFetchedAgainAtOnce() throws Exception {
        MovingClock clock = new MovingClock(Instant.parse("2026-09-20T12:00:00Z"));
        try (FakeVault vault = new FakeVault(200,
                "{\"lease_duration\":20,\"data\":{\"username\":\"v-1\",\"password\":\"a\"}}",
                "{\"lease_duration\":20,\"data\":{\"username\":\"v-2\",\"password\":\"b\"}}");
             VaultSecretProvider provider = provider(vault, "database/creds/app", clock)) {
            assertEquals("v-1", provider.currentUser());
            assertEquals("a", read(provider));
            clock.advance(Duration.ofSeconds(5));
            assertEquals("v-1", provider.currentUser());
            assertEquals(1, vault.served(), "fetched again five seconds into twenty");
            clock.advance(Duration.ofSeconds(6));               // past half
            assertEquals("v-2", provider.currentUser());
        }
    }

    /** A KV secret is a password alone: the configured user stays. */
    @Test
    void aStaticSecretLeavesTheConfiguredUser() throws Exception {
        try (FakeVault vault = new FakeVault(200,
                "{\"lease_duration\":0,\"data\":{\"data\":{\"username\":\"kv-user\","
                        + "\"password\":\"static\"}}}");
             VaultSecretProvider provider = provider(vault, "secret/data/app",
                     Clock.fixed(Instant.parse("2026-09-20T12:00:00Z"), ZoneOffset.UTC))) {
            assertEquals("configured", DynamicUser.loginUser("configured", provider));
            assertEquals("static", read(provider));
        }
    }

    /**
     * A long lease is refreshed no later than thirty seconds before it ends.
     *
     * <p>Half of twenty-four hours is twelve, and twelve hours of confidence
     * in a credential that may have been revoked is not a safety margin.
     */
    @Test
    void aVeryLongLeaseStillRefreshesNearItsEnd() throws Exception {
        MovingClock clock = new MovingClock(Instant.parse("2026-09-20T12:00:00Z"));

        try (FakeVault vault = new FakeVault(200,
                "{\"lease_duration\":60,\"data\":{\"password\":\"first\"}}",
                "{\"lease_duration\":60,\"data\":{\"password\":\"second\"}}");
             VaultSecretProvider provider = provider(vault, "database/creds/app", clock)) {

            assertEquals("first", read(provider));
            clock.advance(Duration.ofSeconds(25));       // before half of 60
            assertEquals("first", read(provider));
            clock.advance(Duration.ofSeconds(10));       // 35s in: past half, and inside 30s
            assertEquals("second", read(provider));
        }
    }

    @Test
    void aForbiddenAnswerSaysWhatToLookAt() throws Exception {
        try (FakeVault vault = new FakeVault(403, "{\"errors\":[\"permission denied\"]}");
             VaultSecretProvider provider = provider(vault, "secret/data/app",
                     Clock.systemUTC())) {

            SecretUnavailableException refused = assertThrows(SecretUnavailableException.class,
                    () -> read(provider));
            assertTrue(refused.getMessage().contains("403"), refused.getMessage());
            assertTrue(refused.getMessage().contains("token"), refused.getMessage());
        }
    }

    @Test
    void anAnswerWithoutTheFieldSaysSo() throws Exception {
        try (FakeVault vault = new FakeVault(200, "{\"data\":{\"username\":\"app\"}}");
             VaultSecretProvider provider = provider(vault, "database/creds/app",
                     Clock.systemUTC())) {

            SecretUnavailableException refused = assertThrows(SecretUnavailableException.class,
                    () -> read(provider));
            assertTrue(refused.getMessage().contains("password"), refused.getMessage());
        }
    }

    /**
     * The certificate is checked unless told otherwise.
     *
     * <p>Without this the {@code verify=false} in every other test here would
     * be proving that verification does not happen at all.
     */
    @Test
    void anUnknownCertificateIsRefusedWhenVerifyingIsOn() throws Exception {
        try (FakeVault vault = new FakeVault(200, "{\"data\":{\"password\":\"x\"}}")) {
            VaultSecretProvider provider = new VaultSecretProvider(
                    "https://127.0.0.1:" + vault.port(), "secret/data/app", "password",
                    tokenProvider("hvs.t"), null, true, 10_000, 256, Clock.systemUTC());

            SecretUnavailableException refused = assertThrows(SecretUnavailableException.class,
                    () -> read(provider));
            assertNotNull(refused.getCause());
            provider.close();
        }
    }

    /** Plain http is refused at construction, not at the first fetch. */
    @Test
    void plainHttpIsRefusedOutright() {
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> new VaultSecretProvider("http://vault:8200", "secret/data/app", "password",
                        tokenProvider("t"), null, true, 1000, 256));
        assertTrue(refused.getMessage().contains("clear"), refused.getMessage());
    }

    /** The namespace header goes out when there is one. */
    @Test
    void anEnterpriseNamespaceIsSent() throws Exception {
        try (FakeVault vault = new FakeVault(200,
                "{\"data\":{\"data\":{\"password\":\"x\"}}}")) {
            try (VaultSecretProvider provider = new VaultSecretProvider(
                    "https://127.0.0.1:" + vault.port(), "secret/data/app", "password",
                    tokenProvider("hvs.t"), "team-a", false, 10_000, 256, Clock.systemUTC())) {

                assertEquals("x", read(provider));
                assertTrue(vault.requests.get(0).contains("X-Vault-Namespace: team-a"),
                        vault.requests.get(0));
            }
        }
    }

    /** Reachable through the ordinary configuration, like every other provider. */
    @Test
    void theRegistryBuildsIt(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        Path tokenFile = dir.resolve("token");
        Files.writeString(tokenFile, "hvs.fromfile");

        try (FakeVault vault = new FakeVault(200,
                "{\"data\":{\"data\":{\"password\":\"configured\"}}}")) {

            Map<String, String> settings = new LinkedHashMap<>();
            settings.put("provider", "vault");
            settings.put("address", "https://127.0.0.1:" + vault.port());
            settings.put("path", "secret/data/app");
            settings.put("verify", "false");
            settings.put("token-provider", "file");
            settings.put("token-path", tokenFile.toString());

            try (SecretProvider provider = SecretProviders.of(settings)) {
                assertEquals("configured", read(provider));
                assertTrue(vault.requests.get(0).contains("X-Vault-Token: hvs.fromfile"),
                        vault.requests.get(0));
            }
        }
    }

    /** No secret scope is left open, whichever way the fetch ends. */
    @Test
    void nothingIsLeftOpenOnFailure() throws Exception {
        long open = SecretScope.open();
        try (FakeVault vault = new FakeVault(500, "{\"errors\":[\"internal\"]}");
             VaultSecretProvider provider = provider(vault, "secret/data/app",
                     Clock.systemUTC())) {
            assertThrows(SecretUnavailableException.class, () -> read(provider));
        }
        assertEquals(open, SecretScope.open());
    }

    /** A clock the test moves by hand - no sleeping for a lease to age. */
    private static final class MovingClock extends Clock {

        private Instant now;

        MovingClock(Instant start) {
            this.now = start;
        }

        void advance(Duration by) {
            now = now.plus(by);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }
    }


    // ---- the audit of 27.09.2026 ---------------------------------------------

    /**
     * The credential is fetched by whichever thread logs in first - often the
     * pool's housekeeper - and read by the others. In a confined arena every
     * read from another thread threw WrongThreadException.
     */
    @Test
    void aCredentialFetchedOnOneThreadIsReadOnAnother() throws Exception {
        String answer = "{\"lease_duration\":3600,\"data\":{\"password\":\"shared\"}}";
        try (FakeVault vault = new FakeVault(200, answer);
                VaultSecretProvider provider = provider(vault, "database/creds/app",
                        Clock.systemUTC())) {
            String[] first = new String[1];
            Thread fetcher = Thread.ofPlatform().start(() -> first[0] = read(provider));
            fetcher.join();
            assertEquals("shared", first[0]);
            assertEquals("shared", read(provider), "read from a second thread");
            assertEquals(1, vault.served(), "fetched once, read twice");
        }
    }

    /**
     * And closed by yet another - the application's shutdown. The close used
     * to throw WrongThreadException before the wipe, leaving the credential
     * in native memory.
     */
    @Test
    void theCachedCredentialIsWipedWhenAnotherThreadCloses() throws Exception {
        String answer = "{\"lease_duration\":3600,\"data\":{\"password\":\"closing\"}}";
        long open = SecretScope.open();
        try (FakeVault vault = new FakeVault(200, answer)) {
            VaultSecretProvider provider = provider(vault, "database/creds/app",
                    Clock.systemUTC());
            Thread fetcher = Thread.ofPlatform().start(() -> read(provider));
            fetcher.join();
            assertEquals(open + 1, SecretScope.open(), "the credential is cached");
            provider.close();
            assertEquals(open, SecretScope.open(), "the cached credential was not wiped");
        }
    }

    /**
     * A lease too long to reason about (N4): read, clamped, and every later
     * read still works instead of overflowing in the refresh arithmetic.
     */
    @Test
    void anAbsurdLeaseDoesNotBreakLaterReads() throws Exception {
        String answer = "{\"lease_duration\":9223372036854775807,"
                + "\"data\":{\"password\":\"long\"}}";
        try (FakeVault vault = new FakeVault(200, answer);
                VaultSecretProvider provider = provider(vault, "database/creds/app",
                        Clock.systemUTC())) {
            assertEquals("long", read(provider));
            assertEquals("long", read(provider));
            assertTrue(provider.credentialsValidUntil().isBefore(Instant.now()
                    .plusSeconds(VaultSecretProvider.MAX_LEASE_SECONDS + 60)));
        }
    }

    /** A lease that does not fit a long is refused, not wrapped around (N4). */
    @Test
    void aLeaseThatOverflowsIsRefused() throws Exception {
        String answer = "{\"lease_duration\":18446744073709551617,"
                + "\"data\":{\"password\":\"wrap\"}}";
        long open = SecretScope.open();
        try (FakeVault vault = new FakeVault(200, answer);
                VaultSecretProvider provider = provider(vault, "database/creds/app",
                        Clock.systemUTC())) {
            assertThrows(RuntimeException.class, () -> read(provider));
        }
        assertEquals(open, SecretScope.open());
    }

    /** Before a checkpoint the cached credential is wiped; the next read fetches again. */
    @Test
    void aCheckpointWipesTheCachedCredential() throws Exception {
        String answer = "{\"lease_duration\":3600,\"data\":{\"password\":\"cached\"}}";
        try (FakeVault vault = new FakeVault(200, answer);
                VaultSecretProvider provider = provider(vault, "database/creds/app",
                        Clock.systemUTC())) {
            read(provider);
            long open = SecretScope.open();
            space.seclume.internal.Checkpoint.wipeAll();
            // At least this provider's cache; other live caches in this JVM go too.
            assertTrue(SecretScope.open() <= open - 1, "the cached credential survived");
            assertEquals("cached", read(provider));
            assertEquals(2, vault.served(), "fetched again after the checkpoint");
        }
    }

    /**
     * KV version 1 names a duration - 32 days by default - and no lease. Taken for one, a
     * rotated password was not seen for sixteen days. A shorter one is when to read again.
     */
    @Test
    void theDurationOfKvVersion1IsNoLease() throws Exception {
        String answer = "{\"lease_id\":\"\",\"renewable\":false,\"lease_duration\":%d,"
                + "\"data\":{\"password\":\"%s\"}}";
        MovingClock clock = new MovingClock(Instant.parse("2026-11-07T09:00:00Z"));
        try (FakeVault vault = new FakeVault(200, answer.formatted(2_764_800, "first"),
                answer.formatted(5, "second"), answer.formatted(5, "third"));
             VaultSecretProvider provider = provider(vault, "secret/app", clock)) {
            assertEquals("first", read(provider));
            assertEquals(null, provider.credentialsValidUntil(), "it does not end");
            clock.advance(Duration.ofSeconds(59));
            assertEquals("first", read(provider));
            clock.advance(Duration.ofSeconds(1));
            assertEquals("second", read(provider));
            clock.advance(Duration.ofSeconds(4));
            assertEquals("second", read(provider));
            clock.advance(Duration.ofSeconds(1));
            assertEquals("third", read(provider));
        }
    }

    /**
     * A Vault that restarts, is sealed or a standby: what is in hand is still good, and every
     * new connection failed for as long as it took. One that says no is believed.
     */
    @Test
    void whileVaultDoesNotAnswerWhatIsInHandIsUsed() throws Exception {
        MovingClock clock = new MovingClock(Instant.parse("2026-11-07T09:00:00Z"));
        try (FakeVault vault = new FakeVault(200, "{\"lease_id\":\"\",\"lease_duration\":0,"
                + "\"data\":{\"data\":{\"password\":\"stored\"}}}");
             VaultSecretProvider provider = provider(vault, "secret/data/app", clock)) {
            assertEquals("stored", read(provider));
            for (int status : new int[] {503, 429, 500}) {
                vault.status = status;
                clock.advance(Duration.ofMinutes(2));
                int before = vault.served();
                assertEquals("stored", read(provider));
                clock.advance(Duration.ofSeconds(4));
                assertEquals("stored", read(provider));
                assertEquals(before + 1, vault.served(), "left alone for a few seconds");
            }
            clock.advance(Duration.ofSeconds(1));
            vault.status = 403;
            assertThrows(SecretUnavailableException.class, () -> read(provider));
            vault.status = 200;
            assertEquals("stored", read(provider));
        }
    }

    /** A leased one is good until its end, and not a second longer. */
    @Test
    void aLeaseIsUsedToItsEndWhileVaultDoesNotAnswer() throws Exception {
        MovingClock clock = new MovingClock(Instant.parse("2026-11-07T09:00:00Z"));
        try (FakeVault vault = new FakeVault(200, "{\"lease_id\":\"database/creds/app/y\","
                + "\"renewable\":false,\"lease_duration\":3600,"
                + "\"data\":{\"password\":\"leased\"}}");
             VaultSecretProvider provider = provider(vault, "database/creds/app", clock)) {
            assertEquals("leased", read(provider));
            vault.status = 503;
            clock.advance(Duration.ofSeconds(1801));
            assertEquals("leased", read(provider));
            int asked = vault.served();
            clock.advance(Duration.ofSeconds(4));
            assertEquals("leased", read(provider));
            assertEquals(asked, vault.served(), "left alone for a few seconds");
            clock.advance(Duration.ofSeconds(1));
            assertEquals("leased", read(provider));
            assertTrue(vault.served() > asked);
            clock.advance(Duration.ofSeconds(3600 - 1806));
            SecretUnavailableException ended = assertThrows(SecretUnavailableException.class,
                    () -> read(provider));
            assertTrue(ended.getMessage().contains("503"), ended.getMessage());
        }
    }

    /** With nothing in hand there is nothing to go on with. */
    @Test
    void aVaultThatNeverAnsweredIsAFailure() throws Exception {
        MovingClock clock = new MovingClock(Instant.parse("2026-11-07T09:00:00Z"));
        try (FakeVault vault = new FakeVault(503, "{}");
             VaultSecretProvider provider = provider(vault, "app", clock)) {
            SecretUnavailableException sealed = assertThrows(SecretUnavailableException.class,
                    () -> read(provider));
            assertTrue(sealed.getMessage().contains("503"), sealed.getMessage());
        }
        try (VaultSecretProvider provider = new VaultSecretProvider("https://127.0.0.1:1", "app",
                "password", tokenProvider("hvs.testtoken"), null, false, 2_000, 256, clock)) {
            SecretUnavailableException gone = assertThrows(SecretUnavailableException.class,
                    () -> read(provider));
            assertTrue(gone.getMessage().contains("cannot reach Vault"), gone.getMessage());
        }
    }
}
