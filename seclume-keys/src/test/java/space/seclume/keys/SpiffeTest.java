package space.seclume.keys;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.crypto.PrivateSigningKey;
import space.seclume.internal.SocketTransport;
import space.seclume.internal.Transport;
import space.seclume.secret.SpiffeWorkloadApi;
import space.seclume.tck.FakeWorkloadApi;
import space.seclume.tls.CertificateTrust;
import space.seclume.tls.ClientHandshake;
import space.seclume.tls.ClientIdentities;
import space.seclume.tls.ClientIdentity;
import space.seclume.tls.TlsConnection;

/**
 * X.509-SVIDs from a stand-in for a SPIRE agent ({@link FakeWorkloadApi}),
 * made by the {@code openssl} command line for a trust domain of its own: the
 * Workload API's answer read with the key in native memory, a database
 * connection's client certificate with seclume's TLS, mutual TLS between two
 * workloads with JSSE, and a rotated SVID taken up.
 */
@Timeout(120)
@org.junit.jupiter.api.parallel.Isolated   // Checkpoint.wipeAll would wipe what others hold
class SpiffeTest {

    private static final String ORDERS = "spiffe://example.org/orders";
    private static final String PAYMENTS = "spiffe://example.org/payments";

    private static Path directory;
    private static SSLContext serverTls;
    private static KeyStore trust;
    private static byte[] ca;
    private static Svid first;
    private static Svid second;
    private static Svid third;
    private static Svid payments;
    private static byte[] otherCa;
    private static Svid partner;
    /** A second workload of other.org, its SVID as genuine as the partner's - but not named. */
    private static Svid stranger;
    private static Svid impostor;

    private static final String PARTNER = "spiffe://other.org/partner";

    /** One SVID's parts as the agent sends them: the certificate and its PKCS#8 key, DER. */
    record Svid(byte[] certificate, byte[] key) {
        byte[] answer(String id) {
            return FakeWorkloadApi.x509SvidResponse(id, certificate, key, ca);
        }
    }

    @BeforeAll
    static void aTrustDomain() throws Exception {
        Assumptions.assumeTrue(PrivateSigningKey.available(), "no OpenSSL 3 here");
        directory = Files.createTempDirectory("seclume-spiffe");
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-days", "2", "-subj", "/O=example.org", "-keyout", "ca.key", "-out", "ca.pem");
        openssl("x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der");
        ca = Files.readAllBytes(directory.resolve("ca.der"));
        first = svid("first", ORDERS);
        second = svid("second", ORDERS);
        third = svid("third", ORDERS);
        payments = svid("payments", PAYMENTS);
        // A second trust domain, other.org, with a CA of its own - and an SVID
        // from that CA which claims to be of example.org.
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-days", "2", "-subj", "/O=other.org", "-keyout", "other-ca.key", "-out",
                "other-ca.pem");
        openssl("x509", "-in", "other-ca.pem", "-outform", "DER", "-out", "other-ca.der");
        otherCa = Files.readAllBytes(directory.resolve("other-ca.der"));
        partner = svid("partner", PARTNER, "other-ca");
        stranger = svid("stranger", "spiffe://other.org/y", "other-ca");
        impostor = svid("impostor", "spiffe://example.org/impostor", "other-ca");
        // A server for the database side: localhost, from the same CA.
        openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-subj", "/CN=localhost", "-keyout", "server.key", "-out", "server.csr");
        Files.writeString(directory.resolve("server.ext"),
                "subjectAltName=DNS:localhost,IP:127.0.0.1\n");
        openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-days", "2", "-extfile", "server.ext", "-out", "server.pem");
        trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("ca", SeclumeKeys.certificates(directory.resolve("ca.pem"))[0]);
        TrustManagerFactory trusting = TrustManagerFactory.getInstance("PKIX");
        trusting.init(trust);
        serverTls = SSLContext.getInstance("TLSv1.3");
        serverTls.init(SeclumeKeys.keyManagerFactory(directory.resolve("server.pem"),
                "provider=file&path=" + directory.resolve("server.key")).getKeyManagers(),
                trusting.getTrustManagers(), null);
    }

    private static Svid svid(String name, String id) throws Exception {
        return svid(name, id, "ca");
    }

    private static Svid svid(String name, String id, String ca) throws Exception {
        openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-subj", "/O=example.org", "-keyout", name + ".key", "-out", name + ".csr");
        Files.writeString(directory.resolve(name + ".ext"), "subjectAltName=URI:" + id
                + "\nextendedKeyUsage=clientAuth,serverAuth\nkeyUsage=digitalSignature\n");
        openssl("x509", "-req", "-in", name + ".csr", "-CA", ca + ".pem", "-CAkey", ca + ".key",
                "-CAcreateserial", "-days", "2", "-extfile", name + ".ext", "-outform", "DER",
                "-out", name + ".der");
        openssl("pkcs8", "-topk8", "-nocrypt", "-in", name + ".key", "-outform", "DER",
                "-out", name + ".p8");
        return new Svid(Files.readAllBytes(directory.resolve(name + ".der")),
                Files.readAllBytes(directory.resolve(name + ".p8")));
    }

    @AfterAll
    static void clean() throws IOException {
        if (directory != null) {
            try (var files = Files.walk(directory)) {
                for (Path file : files.sorted(Collections.reverseOrder()).toList()) {
                    Files.deleteIfExists(file);
                }
            }
        }
    }

    private static void openssl(String... arguments) throws IOException, InterruptedException {
        // Through /bin/sh, which finds openssl on the PATH; the arguments stay arguments.
        List<String> command = new ArrayList<>(List.of("-c", "exec openssl \"$@\"", "openssl"));
        command.addAll(List.of(arguments));
        Process process = space.seclume.tck.Shell.builder(command.toArray(String[]::new))
                .directory(directory.toFile()).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(),
                StandardCharsets.UTF_8);
        if (!process.waitFor(60, TimeUnit.SECONDS) || process.exitValue() != 0) {
            throw new IOException("openssl " + arguments[0] + " failed: " + output);
        }
    }

    private static Path socket(String name) {
        return directory.resolve(name + ".sock");
    }

    @Test
    void theAnswerIsReadWithItsKeyInNativeMemory() throws Exception {
        try (FakeWorkloadApi agent = new FakeWorkloadApi(socket("read"),
                () -> first.answer(ORDERS))) {
            for (FakeWorkloadApi.Mode mode : List.of(FakeWorkloadApi.Mode.ANSWER,
                    FakeWorkloadApi.Mode.SPLIT)) {
                agent.mode(mode);
                SpiffeWorkloadApi.X509Svid svid = new SpiffeWorkloadApi(agent.socket(), 10_000)
                        .fetchX509Svid();
                try (PrivateSigningKey key = svid.key()) {
                    assertEquals(ORDERS, svid.spiffeId(), mode.toString());
                    assertEquals(1, svid.chain().size());
                    assertEquals(1, svid.bundle().size());
                    byte[] message = "a transcript".getBytes(StandardCharsets.US_ASCII);
                    byte[] signature;
                    try (Arena arena = Arena.ofConfined()) {
                        MemorySegment in = arena.allocate(message.length);
                        MemorySegment.copy(message, 0, in, ValueLayout.JAVA_BYTE, 0,
                                message.length);
                        MemorySegment out = arena.allocate(PrivateSigningKey.MAX_SIGNATURE);
                        int n = key.sign("SHA256", false, in, message.length, out);
                        signature = out.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE);
                    }
                    Signature check = Signature.getInstance("SHA256withECDSA");
                    check.initVerify(svid.chain().get(0).getPublicKey());
                    check.update(message);
                    assertTrue(check.verify(signature), "the key is not the certificate's");
                }
            }
            String request = agent.headerBlocks().get(0);
            assertTrue(request.contains(":path: /SpiffeWorkloadAPI/FetchX509SVID\n")
                    && request.contains("workload.spiffe.io: true\n")
                    && request.contains("content-type: application/grpc\n"), request);
        }
    }

    @Test
    void whatGoesWrongIsSaid() throws Exception {
        try (FakeWorkloadApi agent = new FakeWorkloadApi(socket("wrong"),
                () -> FakeWorkloadApi.x509SvidResponse(ORDERS, first.certificate(),
                        second.key(), ca))) {
            IOException foreign = assertThrows(IOException.class,
                    () -> new SpiffeWorkloadApi(agent.socket(), 10_000).fetchX509Svid());
            assertTrue(foreign.getMessage().contains("not its certificate's"),
                    foreign.getMessage());
            agent.mode(FakeWorkloadApi.Mode.UNREGISTERED);
            IOException unregistered = assertThrows(IOException.class,
                    () -> new SpiffeWorkloadApi(agent.socket(), 10_000).fetchX509Svid());
            assertTrue(unregistered.getMessage().contains("registered"),
                    unregistered.getMessage());
            agent.mode(FakeWorkloadApi.Mode.SILENT);
            IOException silent = assertThrows(IOException.class,
                    () -> new SpiffeWorkloadApi(agent.socket(), 500).fetchX509Svid());
            assertTrue(silent.getMessage().contains("did not answer within 500 ms"),
                    silent.getMessage());
        }
        IOException none = assertThrows(IOException.class,
                () -> new SpiffeWorkloadApi(socket("absent"), 1000).fetchX509Svid());
        assertTrue(none.getMessage().contains("could not be reached"), none.getMessage());
        assertEquals(Path.of("/run/spire/agent.sock"),
                SpiffeWorkloadApi.socketOf("unix:///run/spire/agent.sock"));
        assertEquals(Path.of("/run/spire/agent.sock"),
                SpiffeWorkloadApi.socketOf("unix:/run/spire/agent.sock"));
        assertThrows(IllegalArgumentException.class,
                () -> SpiffeWorkloadApi.socketOf("tcp://127.0.0.1:8081"));
        assertEquals(10_000, SpiffeWorkloadApi.timeoutMillis("timeout-millis", null, 10_000));
        assertEquals(250, SpiffeWorkloadApi.timeoutMillis("timeout-millis", " 250 ", 10_000));
        for (String wrong : new String[] {"soon", "0", "-5"}) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> SeclumeKeys.spiffeKeyManager("socket=unix:///nowhere&timeout-millis="
                            + wrong));
            assertTrue(refused.getMessage().contains("timeout-millis is how many milliseconds")
                    && refused.getMessage().endsWith("not " + wrong), refused.getMessage());
        }
    }

    /** {@code peer-id=} was read by nobody, and the whole trust domain was let in. */
    @Test
    void aMisspeltOptionIsRefused() {
        String near = "socket=unix:///nowhere&timeout-millis=100&name=a&stream=false&";
        for (String wrong : new String[] {"peer-id=spiffe://example.org/a", "peerids=x"}) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> SeclumeKeys.spiffe(near + wrong), wrong);
            assertTrue(refused.getMessage().contains("is it peer-ids?"), refused.getMessage());
            assertFalse(refused.getMessage().contains("example.org"), refused.getMessage());
        }
        assertThrows(IllegalArgumentException.class,
                () -> SeclumeKeys.spiffeKeyManager(near + "peer-ids=spiffe://example.org/a"),
                "a key manager alone trusts nobody, and looks at no peer");
        assertThrows(IllegalStateException.class,
                () -> SeclumeKeys.spiffe(near + "peer-ids=spiffe://example.org/a").getClass(),
                "there is no agent, and nothing else is wrong");
    }

    /**
     * {@code peer-ids=${PEERS}} with nothing in the variable was taken for no {@code peer-ids}: every
     * workload of the trust domain was a peer, and a warning said that none were named.
     */
    @Test
    void peerIdsThatNameNobodyAreRefused() throws Exception {
        try (FakeWorkloadApi agent = new FakeWorkloadApi(socket("nobody"),
                () -> payments.answer(PAYMENTS))) {
            for (String nobody : new String[] {"", ",", "%20", "%20,%20"}) {
                IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                        () -> SeclumeKeys.spiffe("socket=unix://" + agent.socket() + "&peer-ids="
                                + nobody), "peer-ids=" + nobody);
                assertTrue(refused.getMessage().contains("peer-ids= names nobody"),
                        refused.getMessage());
            }
        }
    }

    /** The SVID as a database connection's client certificate, with seclume's own TLS. */
    @Test
    void theSvidLogsADatabaseConnectionIn() throws Exception {
        try (FakeWorkloadApi agent = new FakeWorkloadApi(socket("jdbc"),
                () -> first.answer(ORDERS))) {
            ClientIdentity identity = ClientIdentities.of(Map.of(ClientIdentities.SPIFFE,
                    "unix://" + agent.socket()));
            try {
                X509Certificate peer = seclumeHandshake(identity);
                assertTrue(peer.getSubjectAlternativeNames().toString().contains(ORDERS),
                        peer.getSubjectAlternativeNames().toString());
            } finally {
                identity.close();
            }
            assertThrows(IllegalArgumentException.class, () -> ClientIdentities.of(Map.of(
                    ClientIdentities.SPIFFE, "true", ClientIdentities.CERTIFICATE,
                    "/etc/tls/client.crt")));
        }
    }

    /** Two workloads, mutual TLS with JSSE: the bundle is the trust, the SPIFFE ID the name. */
    @Test
    void workloadsTrustEachOtherByTheirSpiffeIds() throws Exception {
        try (FakeWorkloadApi agent = new FakeWorkloadApi(socket("mtls"),
                () -> first.answer(ORDERS))) {
            String base = "socket=unix://" + agent.socket();
            SSLContext server = SeclumeKeys.spiffeSslContext(base + "&peer-ids=" + ORDERS);
            SSLContext client = SeclumeKeys.spiffeSslContext(base);
            assertEquals(ORDERS, SpiffeTrustManager.spiffeId(mutual(server, client)));

            SSLContext picky = SeclumeKeys.spiffeSslContext(base + "&peer-ids=" + PAYMENTS);
            assertThrows(Exception.class, () -> mutual(picky, client),
                    "a peer with another SPIFFE ID was let in");
        }
    }

    /** A rotated SVID is taken up; the same one again is not a renewal. */
    @Test
    void aRotatedSvidIsTakenUp() throws Exception {
        AtomicReference<Svid> current = new AtomicReference<>(first);
        try (FakeWorkloadApi agent = new FakeWorkloadApi(socket("rotate"),
                () -> current.get().answer(ORDERS))) {
            try (SpiffeKeyManager manager = assertInstanceOf(SpiffeKeyManager.class,
                    SeclumeKeys.spiffeKeyManager("socket=unix://" + agent.socket()))) {
                X509Certificate before = manager.getCertificateChain("seclume")[0];
                assertFalse(manager.renewNow(), "the same SVID counted as new");
                assertEquals(1, manager.generations());
                current.set(second);
                assertTrue(manager.renewNow());
                assertEquals(2, manager.generations());
                assertNotEquals(before.getSerialNumber(),
                        manager.getCertificateChain("seclume")[0].getSerialNumber());
                ManagedCertificate listed = SeclumeKeys.managedCertificates().stream()
                        .filter(c -> c.kind().equals("spiffe") && c.generations() == 2)
                        .findFirst().orElseThrow();
                assertEquals(ORDERS, listed.name(), "an SVID with no name is its SPIFFE ID");
            }
        }
    }

    /**
     * The SVID's key came from the agent and cannot be read again: a
     * checkpoint frees it, and the first use after the restore asks the agent
     * again - and takes its answer even when it is the same SVID, whose key in
     * hand is gone.
     */
    @Test
    void aCheckpointFreesTheKeyAndTheNextUseAsksTheAgentAgain() throws Exception {
        try (FakeWorkloadApi agent = new FakeWorkloadApi(socket("checkpoint"),
                () -> first.answer(ORDERS))) {
            try (SpiffeKeyManager manager = assertInstanceOf(SpiffeKeyManager.class,
                    SeclumeKeys.spiffeKeyManager("socket=unix://" + agent.socket()
                            + "&stream=false"))) {
                X509Certificate before = manager.getCertificateChain("seclume")[0];
                space.seclume.internal.Checkpoint.wipeAll();
                for (String by : PrivateSigningKey.heldBy()) {
                    assertFalse(by.contains("Spiffe"), "a key is still held by " + by
                            + " - it would be in the image" + spiffeThreads());
                }
                String alias = manager.chooseServerAlias("EC", null, null);
                assertEquals(2, manager.generations(), "the agent was not asked again");
                assertEquals(before, manager.getCertificateChain(alias)[0], "the same SVID");
                assertTrue(manager.getPrivateKey(alias) != null);
                assertFalse(((OpenSslPrivateKey) manager.getPrivateKey(alias)).isDestroyed());
            }
        }
    }

    /**
     * Found by a flaky CI run, 11.11.2026: an SVID the agent pushes after a
     * checkpoint freed the keys and before the first use after the restore
     * was installed with its key - kept until that use, and in the image if
     * it came before the image was taken. And that first use installed one
     * more and forgot the pushed pair without freeing it: its key stayed in
     * OpenSSL's memory after close.
     */
    @Test
    void anSvidPushedBetweenTheCheckpointAndTheFirstUseIsNotKept() throws Exception {
        AtomicReference<Svid> current = new AtomicReference<>(first);
        try (FakeWorkloadApi agent = new FakeWorkloadApi(socket("pushed-at-checkpoint"),
                () -> current.get().answer(ORDERS))) {
            SpiffeKeyManager manager = (SpiffeKeyManager) SeclumeKeys.spiffeKeyManager(
                    "socket=unix://" + agent.socket());
            try {
                // the stream's first message is the SVID in hand
                waitFor(() -> agent.openStreams() == 1 && manager.pushes() == 1,
                        "the stream was not opened");
                space.seclume.internal.Checkpoint.wipeAll();
                current.set(second);
                agent.push();
                waitFor(() -> manager.pushes() == 2, "the push did not arrive");
                assertNoSpiffeKey("after the push that followed the checkpoint");

                String alias = manager.chooseServerAlias("EC", null, null);
                X509Certificate now = manager.getCertificateChain(alias)[0];
                assertEquals(java.security.cert.CertificateFactory.getInstance("X.509")
                        .generateCertificate(new java.io.ByteArrayInputStream(second.certificate()))
                        .hashCode(), now.hashCode(), "the first use did not take the agent's SVID");
                assertFalse(((OpenSslPrivateKey) manager.getPrivateKey(alias)).isDestroyed());
            } finally {
                manager.close();
            }
            assertNoSpiffeKey("after close");
        }
    }

    private static void assertNoSpiffeKey(String when) {
        for (String by : PrivateSigningKey.heldBy()) {
            assertFalse(by.contains("Spiffe"), "a key is still held by " + by + " " + when
                    + spiffeThreads());
        }
    }

    /**
     * For a failure's message: the threads of SPIFFE key managers still alive
     * and where each is - which one fetched the key that is still held. The
     * failure seen only on the sanitizer job's runner did not say.
     */
    private static String spiffeThreads() {
        StringBuilder out = new StringBuilder("; opened by:");
        try {
            java.lang.reflect.Method details = Class.forName("space.seclume.crypto.LiveKeys")
                    .getDeclaredMethod("details");
            details.setAccessible(true);
            for (Object one : (List<?>) details.invoke(null)) {
                if (String.valueOf(one).contains("Spiffe")) {
                    out.append(" [").append(one).append(']');
                }
            }
        } catch (ReflectiveOperationException unavailable) {
            out.append(" (unavailable: ").append(unavailable).append(')');
        }
        out.append("; threads:");
        Thread.getAllStackTraces().forEach((thread, frames) -> {
            if (thread.getName().contains("spiffe") || java.util.Arrays.stream(frames)
                    .anyMatch(f -> f.getClassName().contains("Spiffe"))) {
                out.append(" [").append(thread.getName()).append(' ')
                        .append(thread.getState());
                for (int i = 0; i < Math.min(6, frames.length); i++) {
                    String type = frames[i].getClassName();
                    out.append(" < ").append(type.substring(type.lastIndexOf('.') + 1))
                            .append('.').append(frames[i].getMethodName());
                }
                out.append(']');
            }
        });
        return out.toString();
    }

    /**
     * Without peer-ids every workload of the own trust domain is a peer - as
     * SPIFFE means it, but a wide door: it is said once, as a warning.
     */
    @Test
    void withoutPeerIdsTheWideTrustIsWarnedOf() throws Exception {
        java.util.logging.Logger jul = java.util.logging.Logger.getLogger(
                SeclumeKeys.class.getName());
        List<String> warned = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                if (record.getLevel() == java.util.logging.Level.WARNING) {
                    warned.add(record.getMessage());
                }
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        jul.addHandler(handler);
        try (FakeWorkloadApi agent = new FakeWorkloadApi(socket("wide"),
                () -> payments.answer(PAYMENTS))) {
            SeclumeKeys.spiffe("socket=unix://" + agent.socket() + "&peer-ids=" + PAYMENTS);
            assertTrue(warned.isEmpty(), warned.toString());
            SeclumeKeys.spiffe("socket=unix://" + agent.socket());
            assertTrue(warned.stream().anyMatch(m -> m.contains("without peer-ids")),
                    warned.toString());
        } finally {
            jul.removeHandler(handler);
        }
    }

    /**
     * {@link SeclumeKeys#spiffe}: the key and the trust manager as factories -
     * as a Spring SSL bundle takes them - from one answer of the agent, listed
     * under the name they were given.
     */
    @Test
    void theFactoriesShareOneSvidUnderTheirName() throws Exception {
        try (FakeWorkloadApi agent = new FakeWorkloadApi(socket("named"),
                () -> payments.answer(PAYMENTS))) {
            SeclumeKeys.Spiffe parts = SeclumeKeys.spiffe("socket=unix://" + agent.socket()
                    + "&name=payments-mesh&peer-ids=" + PAYMENTS);
            // One look and one stream - for the key and the trust together.
            waitFor(() -> agent.calls() >= 2 && agent.openStreams() == 1,
                    "the stream was not opened");
            Thread.sleep(200);
            assertEquals(2, agent.calls(), "the key and the trust asked the agent apart");
            SSLContext context = SSLContext.getInstance("TLSv1.3");
            context.init(parts.keys().getKeyManagers(), parts.trust().getTrustManagers(), null);
            assertEquals(PAYMENTS, SpiffeTrustManager.spiffeId(mutual(context, context)));
            assertTrue(SeclumeKeys.managedCertificates().stream().anyMatch(c ->
                    c.kind().equals("spiffe") && c.name().equals("payments-mesh")),
                    SeclumeKeys.managedCertificates().toString());
        }
    }

    /**
     * The stream stays open, and a rotation the agent pushes is taken at once -
     * no renewNow, no schedule - the window opened again as it is read; a
     * stream the agent ends is opened again.
     */
    @Test
    void aRotationPushedDownTheStreamIsTakenAtOnce() throws Exception {
        AtomicReference<Svid> current = new AtomicReference<>(first);
        try (FakeWorkloadApi agent = new FakeWorkloadApi(socket("push"),
                () -> current.get().answer(ORDERS));
             SpiffeKeyManager manager = (SpiffeKeyManager) SeclumeKeys.spiffeKeyManager(
                     "socket=unix://" + agent.socket())) {
            // The stream's first answer is here, and the look's connection closed. Two calls and
            // one open were also the look's, still closing, ahead of the stream.
            waitFor(() -> manager.pushes() == 1 && agent.openStreams() == 1,
                    "the stream was not opened");
            java.math.BigInteger before = manager.getCertificateChain("seclume")[0]
                    .getSerialNumber();
            current.set(second);
            agent.push();
            waitFor(() -> !before.equals(manager.getCertificateChain("seclume")[0]
                    .getSerialNumber()), "the pushed SVID was not taken");
            assertEquals(2, manager.generations());
            waitFor(() -> agent.windowCredit() > 0, "the window was never opened again");

            agent.endStreams();
            waitFor(() -> agent.openStreams() == 1, "the ended stream was not opened again");
            current.set(third);
            agent.push();
            waitFor(() -> manager.generations() == 3,
                    "the SVID pushed after the reconnect was not taken");

            // A replaced SVID that turns up late is not taken back.
            current.set(first);
            agent.push();
            Thread.sleep(500);
            assertEquals(3, manager.generations());
            assertNotEquals(before, manager.getCertificateChain("seclume")[0].getSerialNumber());
        }
    }

    /** stream=false: no stream is kept - the rotation waits for the next look. */
    @Test
    void withoutTheStreamARotationWaitsForTheNextLook() throws Exception {
        AtomicReference<Svid> current = new AtomicReference<>(first);
        try (FakeWorkloadApi agent = new FakeWorkloadApi(socket("poll"),
                () -> current.get().answer(ORDERS));
             SpiffeKeyManager manager = (SpiffeKeyManager) SeclumeKeys.spiffeKeyManager(
                     "socket=unix://" + agent.socket() + "&stream=false")) {
            Thread.sleep(300);
            assertEquals(0, agent.openStreams());
            current.set(second);
            agent.push();
            assertEquals(1, manager.generations());
            assertTrue(manager.renewNow());
            assertEquals(2, manager.generations());
        }
        assertThrows(IllegalArgumentException.class,
                () -> SeclumeKeys.spiffeKeyManager("socket=unix:///nowhere&stream=sometimes"));
    }

    /**
     * Federation: a partner of other.org is trusted by the CAs other.org's
     * bundle names - which comes with this workload's SVID - and only while it
     * does; an SVID from other.org's CA that claims to be of example.org is
     * refused, its chain not leading to example.org's CAs. A federated
     * domain's workload is let in only when peer-ids names it: without them,
     * only the workload's own trust domain is.
     */
    @Test
    void aFederatedTrustDomainIsTrustedByItsOwnCas() throws Exception {
        Map<String, byte[]> federation = Map.of("other.org", otherCa);
        AtomicReference<Map<String, byte[]>> federated = new AtomicReference<>(federation);
        try (FakeWorkloadApi ours = new FakeWorkloadApi(socket("ours"),
                () -> FakeWorkloadApi.x509SvidResponse(ORDERS, first.certificate(),
                        first.key(), ca, federated.get()));
             FakeWorkloadApi theirs = new FakeWorkloadApi(socket("theirs"),
                     () -> FakeWorkloadApi.x509SvidResponse(PARTNER, partner.certificate(),
                             partner.key(), otherCa, Map.of("example.org", ca)));
             FakeWorkloadApi forged = new FakeWorkloadApi(socket("forged"),
                     // its agent knows example.org's real CAs - so the impostor
                     // trusts the server, and it is the server that has to refuse
                     () -> FakeWorkloadApi.x509SvidResponse("spiffe://example.org/impostor",
                             impostor.certificate(), impostor.key(), ca))) {
            SSLContext partnerClient = SeclumeKeys.spiffeSslContext("socket=unix://"
                    + theirs.socket() + "&peer-ids=" + ORDERS);

            // Without peer-ids, a bundle for other.org does not make its workloads peers.
            SeclumeKeys.Spiffe ownDomainOnly = SeclumeKeys.spiffe("socket=unix://" + ours.socket());
            SSLContext closed = SSLContext.getInstance("TLSv1.3");
            closed.init(ownDomainOnly.keys().getKeyManagers(),
                    ownDomainOnly.trust().getTrustManagers(), null);
            assertThrows(Exception.class, () -> mutual(closed, partnerClient),
                    "a federated workload was let in without peer-ids naming it");

            // The impostor's id is named too: only the chain can refuse it.
            SeclumeKeys.Spiffe server = SeclumeKeys.spiffe("socket=unix://" + ours.socket()
                    + "&peer-ids=" + PARTNER + ",spiffe://example.org/impostor");
            SSLContext serving = SSLContext.getInstance("TLSv1.3");
            serving.init(server.keys().getKeyManagers(), server.trust().getTrustManagers(),
                    null);
            assertEquals(PARTNER, SpiffeTrustManager.spiffeId(mutual(serving, partnerClient)));

            // Another workload of the federated domain, its SVID genuine: peer-ids
            // names the partner, not the domain - it is refused.
            try (FakeWorkloadApi strangers = new FakeWorkloadApi(socket("stranger"),
                    () -> FakeWorkloadApi.x509SvidResponse("spiffe://other.org/y",
                            stranger.certificate(), stranger.key(), otherCa,
                            Map.of("example.org", ca)))) {
                SSLContext strangerClient = SeclumeKeys.spiffeSslContext("socket=unix://"
                        + strangers.socket() + "&peer-ids=" + ORDERS);
                assertThrows(Exception.class, () -> mutual(serving, strangerClient),
                        "a federated workload peer-ids does not name was let in");
            }

            SSLContext impostorClient = SeclumeKeys.spiffeSslContext("socket=unix://"
                    + forged.socket());
            assertThrows(Exception.class, () -> mutual(serving, impostorClient),
                    "an SVID of other.org's CA passed for example.org");

            // The federation ends: the next answer has no bundle for other.org.
            federated.set(Map.of());
            ((SpiffeKeyManager) server.keys().getKeyManagers()[0]).renewNow();
            assertThrows(Exception.class, () -> mutual(serving, partnerClient),
                    "a partner was let in after the federation ended");
        }
        assertEquals("example.org", SpiffeWorkloadApi.trustDomain("spiffe://Example.org/x"));
        assertEquals("example.org", SpiffeWorkloadApi.trustDomain("spiffe://example.org"));
        assertThrows(IllegalArgumentException.class,
                () -> SpiffeWorkloadApi.trustDomain("https://example.org/x"));
        assertThrows(IllegalArgumentException.class,
                () -> SpiffeWorkloadApi.trustDomain("spiffe:///x"));
    }

    /**
     * The X509-SVID specification: a leaf is no CA and does not sign
     * certificates. A CA certificate carrying a SPIFFE URI, issued by the
     * trust domain's own CA, was accepted as a peer's leaf.
     */
    @Test
    void aCaCertificateIsNoSvid() throws Exception {
        openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-subj", "/O=example.org", "-keyout", "sub-ca.key", "-out", "sub-ca.csr");
        Files.writeString(directory.resolve("sub-ca.ext"), "subjectAltName=URI:" + ORDERS
                + "\nbasicConstraints=critical,CA:TRUE\nkeyUsage=keyCertSign\n");
        openssl("x509", "-req", "-in", "sub-ca.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-days", "2", "-extfile", "sub-ca.ext", "-outform", "DER",
                "-out", "sub-ca.der");
        java.security.cert.CertificateFactory factory =
                java.security.cert.CertificateFactory.getInstance("X.509");
        X509Certificate subCa = (X509Certificate) factory.generateCertificate(
                new java.io.ByteArrayInputStream(Files.readAllBytes(
                        directory.resolve("sub-ca.der"))));
        X509Certificate root = (X509Certificate) factory.generateCertificate(
                new java.io.ByteArrayInputStream(ca));
        SpiffeTrustManager trust = new SpiffeTrustManager(domain -> List.of(root),
                () -> List.of(root), java.util.Set.of(), () -> "example.org");
        assertThrows(java.security.cert.CertificateException.class,
                () -> trust.check(new X509Certificate[] {subCa}));
        X509Certificate leaf = (X509Certificate) factory.generateCertificate(
                new java.io.ByteArrayInputStream(first.certificate()));
        trust.check(new X509Certificate[] {leaf});
    }

    /**
     * Before the first SVID the workload has no trust domain and no bundle:
     * nobody is a peer yet - not with peer-ids naming them either. A control:
     * it holds before the federation fix too.
     */
    @Test
    void beforeTheFirstSvidNothingIsTrusted() throws Exception {
        X509Certificate peer = (X509Certificate) java.security.cert.CertificateFactory
                .getInstance("X.509").generateCertificate(
                        new java.io.ByteArrayInputStream(first.certificate()));
        SpiffeTrustManager unknown = new SpiffeTrustManager(domain -> List.of(), List::of,
                java.util.Set.of(), () -> null);
        assertThrows(java.security.cert.CertificateException.class,
                () -> unknown.check(new X509Certificate[] {peer}));
        SpiffeTrustManager named = new SpiffeTrustManager(domain -> List.of(), List::of,
                java.util.Set.of(ORDERS), () -> null);
        assertThrows(java.security.cert.CertificateException.class,
                () -> named.check(new X509Certificate[] {peer}));
    }

    /**
     * A JWT-SVID as a secret provider: the audiences asked for, the token
     * written through native memory into the caller's scope, its exp the end
     * a pool goes by; an agent without one, and no audience, said so.
     */
    @Test
    void aJwtSvidIsABearerTokenFromTheAgent() throws Exception {
        long exp = java.time.Instant.now().plusSeconds(300).getEpochSecond();
        java.util.Base64.Encoder url = java.util.Base64.getUrlEncoder().withoutPadding();
        String token = url.encodeToString("{\"alg\":\"ES256\",\"typ\":\"JWT\"}"
                .getBytes(StandardCharsets.US_ASCII)) + "."
                + url.encodeToString(("{\"sub\":\"" + ORDERS + "\",\"aud\":[\"https://api.example."
                        + "com\"],\"exp\":" + exp + "}").getBytes(StandardCharsets.US_ASCII))
                + "." + url.encodeToString(new byte[64]);
        AtomicReference<List<String>> asked = new AtomicReference<>();
        try (FakeWorkloadApi agent = new FakeWorkloadApi(socket("jwt"),
                () -> first.answer(ORDERS))) {
            agent.jwt(audiences -> {
                asked.set(audiences);
                return FakeWorkloadApi.jwtSvidResponse(ORDERS, token);
            });
            try (space.seclume.secret.SecretProvider provider = space.seclume.secret
                    .SecretProviders.of(Map.of("provider", "spiffe-jwt", "socket", "unix://"
                            + agent.socket(), "audience", "https://api.example.com, db"));
                 space.seclume.secret.SecretScope scope =
                         space.seclume.secret.SecretScope.fromProvider(provider)) {
                byte[] read = scope.secret().asSlice(0, scope.length())
                        .toArray(ValueLayout.JAVA_BYTE);
                assertEquals(token, new String(read, StandardCharsets.US_ASCII));
                assertEquals(List.of("https://api.example.com", "db"), asked.get());
                assertEquals(java.time.Instant.ofEpochSecond(exp),
                        ((space.seclume.secret.ExpiringCredentials) provider)
                                .credentialsValidUntil());
                assertTrue(agent.headerBlocks().get(agent.headerBlocks().size() - 1)
                        .contains(":path: /SpiffeWorkloadAPI/FetchJWTSVID\n"));
            }
            agent.jwt(audiences -> new byte[0]);
            try (space.seclume.secret.SecretProvider none = space.seclume.secret.SecretProviders
                    .of(Map.of("provider", "spiffe-jwt", "socket", "unix://" + agent.socket(),
                            "audience", "db"))) {
                RuntimeException refused = assertThrows(RuntimeException.class,
                        () -> space.seclume.secret.SecretScope.fromProvider(none).close());
                assertTrue(refused.getMessage().contains("no JWT-SVID"),
                        refused.getMessage());
            }
        }
        assertThrows(IllegalArgumentException.class, () -> space.seclume.secret.SecretProviders
                .of(Map.of("provider", "spiffe-jwt", "socket", "unix:///nowhere",
                        "audience", " , ")));
    }

    private static void waitFor(java.util.function.BooleanSupplier condition, String otherwise)
            throws InterruptedException {
        long deadline = System.nanoTime() + 20_000_000_000L;
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError(otherwise);
            }
            Thread.sleep(50);
        }
    }

    private static X509Certificate seclumeHandshake(ClientIdentity identity) throws Exception {
        try (SSLServerSocket listener = (SSLServerSocket) serverTls.getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            listener.setNeedClientAuth(true);
            CompletableFuture<X509Certificate> peer = CompletableFuture.supplyAsync(() -> {
                try (SSLSocket accepted = (SSLSocket) listener.accept()) {
                    accepted.startHandshake();
                    X509Certificate seen = (X509Certificate) accepted.getSession()
                            .getPeerCertificates()[0];
                    accepted.getOutputStream().write(accepted.getInputStream().read());
                    accepted.getOutputStream().flush();
                    return seen;
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            });
            try (Transport socket = SocketTransport.wrap(java.nio.channels.SocketChannel.open(
                    new InetSocketAddress(InetAddress.getLoopbackAddress(),
                            listener.getLocalPort())));
                 TlsConnection tls = ClientHandshake.connect(socket, "localhost",
                         CertificateTrust.of(trust), identity)) {
                tls.write(ByteBuffer.wrap(new byte[] {42}));
                ByteBuffer back = ByteBuffer.allocate(1);
                while (back.hasRemaining()) {
                    if (tls.read(back) < 0) {
                        throw new IOException("the server refused the client certificate");
                    }
                }
                assertEquals(42, back.get(0));
            }
            return peer.get(30, TimeUnit.SECONDS);
        }
    }

    /** One connection between two SPIFFE contexts; what the server saw. */
    private static X509Certificate mutual(SSLContext server, SSLContext client) throws Exception {
        try (SSLServerSocket listener = (SSLServerSocket) server.getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            listener.setNeedClientAuth(true);
            CompletableFuture<X509Certificate> peer = CompletableFuture.supplyAsync(() -> {
                try (SSLSocket accepted = (SSLSocket) listener.accept()) {
                    accepted.startHandshake();
                    X509Certificate seen = (X509Certificate) accepted.getSession()
                            .getPeerCertificates()[0];
                    accepted.getOutputStream().write(1);
                    accepted.getOutputStream().flush();
                    return seen;
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            });
            try (SSLSocket socket = (SSLSocket) client.getSocketFactory().createSocket(
                    InetAddress.getLoopbackAddress(), listener.getLocalPort())) {
                socket.startHandshake();
                if (socket.getInputStream().read() != 1) {
                    throw new SSLHandshakeException("the server refused");
                }
            }
            return peer.get(30, TimeUnit.SECONDS);
        }
    }

    /**
     * A stream always ends with an exception, so the pause before the next one only grew: after
     * a few restarts of the agent a rotation was seen half a minute late. One that brought an
     * SVID starts it over.
     */
    @Test
    void aStreamThatWorkedIsOpenedAgainSoon() throws Exception {
        try (FakeWorkloadApi agent = new FakeWorkloadApi(socket("again"),
                () -> first.answer(ORDERS));
             var watch = new space.seclume.secret.SpiffeWorkloadApi(agent.socket(), 5000)
                     .watchX509Svids(svid -> svid.key().close(), failed -> { })) {
            long start = System.nanoTime();
            for (int i = 1; i <= 4; i++) {
                int times = i;
                waitFor(() -> watch.streams() >= times && agent.openStreams() == 1,
                        "stream " + i + " was not opened");
                Thread.sleep(200);                   // its first SVID is taken
                agent.endStreams();
            }
            long millis = (System.nanoTime() - start) / 1_000_000;
            assertTrue(millis < 6_500, "three pauses of a second, not of 1, 2 and 4: " + millis);
        }
    }
}
