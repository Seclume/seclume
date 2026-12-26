package space.seclume.tls;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import space.seclume.crypto.P256Signer;
import space.seclume.internal.SocketTransport;
import space.seclume.internal.Transport;
import space.seclume.secret.CallbackSecretProvider;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretScope;

/**
 * Mutual TLS, judged by a server that did not come from this repository.
 *
 * <p>The gap this closes is the one the library used to leave open without
 * saying so: the password was kept off the heap with some care, and the
 * private key authenticating the very same connection was handed to the JCA,
 * where nothing can wipe it. Whoever has that key does not need the password.
 *
 * <p>A JSSE server with {@code setNeedClientAuth(true)} is the right judge
 * here for the same reason it is in {@code ClientHandshakeTest}: it sends a
 * real CertificateRequest, it builds the transcript itself, and it verifies
 * the CertificateVerify against the certificate we sent. A signature over the
 * wrong transcript, a DER encoding that is a byte out, a Certificate message
 * with the wrong context - each one ends here as a refused handshake and not
 * as a test agreeing with itself.
 *
 * <p>The private key reaches seclume as a PEM file through an ordinary secret
 * provider, which is how it arrives in a deployment: a mounted file, a
 * Kubernetes secret, or - since it is only a provider - anything else.
 */
@Timeout(120)
@org.junit.jupiter.api.parallel.Isolated
class MutualTlsTest {

    private static final String HOSTNAME = "db.example.com";

    private static TestCertificates certificates;
    private static SSLContext serverContext;
    private static KeyStore trustStore;
    private static TestCertificates.Issued client;

    @BeforeAll
    static void startAnAuthority() throws Exception {
        Assumptions.assumeTrue(TestCertificates.available(), "no keytool in this JDK");
        Assumptions.assumeTrue(P256Signer.available(),
                "off-heap P-256 signing needs Windows or 64-bit Linux with libcrypto.so.3");

        certificates = TestCertificates.generate();
        TestCertificates.Issued server = certificates.issue("server",
                "san=dns:" + HOSTNAME, "ku:c=digitalSignature", "eku=serverAuth");
        client = certificates.issueEc("client",
                "ku:c=digitalSignature", "eku=clientAuth");
        trustStore = certificates.trustStore();
        serverContext = contextFor(server.keystore(), trustStore);
    }

    @AfterAll
    static void removeTheAuthority() throws IOException {
        if (certificates != null) {
            certificates.close();
        }
    }

    // ------------------------------------------------------------ the case --

    @Test
    void jsseAcceptsOurClientCertificateAndDataGoesBothWays(@TempDir Path dir) throws Exception {
        try (ClientIdentity identity = identity(dir);
                EchoServer server = EchoServer.start(serverContext, true);
                Transport socket = connectTo(server);
                TlsConnection tls = ClientHandshake.connect(socket, HOSTNAME,
                        CertificateTrust.of(trustStore), identity)) {

            byte[] sent = "select 1".getBytes(StandardCharsets.US_ASCII);
            tls.write(ByteBuffer.wrap(sent));
            assertArrayEquals(sent, readExactly(tls, sent.length),
                    "the server verified our certificate and the connection carries data");
        }
    }

    /**
     * Two connections with one identity.
     *
     * <p>A pool opens many. The key is loaded once and stays in the provider,
     * so the second handshake must work with nothing reloaded - and must not
     * quietly reuse the first signature, which would be over the wrong
     * transcript and would be refused.
     */
    @Test
    void oneIdentitySignsForSeveralConnections(@TempDir Path dir) throws Exception {
        try (ClientIdentity identity = identity(dir)) {
            for (int round = 0; round < 3; round++) {
                try (EchoServer server = EchoServer.start(serverContext, true);
                        Transport socket = connectTo(server);
                        TlsConnection tls = ClientHandshake.connect(socket, HOSTNAME,
                                CertificateTrust.of(trustStore), identity)) {
                    byte[] sent = ("round " + round).getBytes(StandardCharsets.US_ASCII);
                    tls.write(ByteBuffer.wrap(sent));
                    assertArrayEquals(sent, readExactly(tls, sent.length), "round " + round);
                }
            }
        }
    }

    /**
     * Without an identity the server refuses - and we do not hang.
     *
     * <p>The negative control for the test above: it shows the server really
     * is demanding a certificate, so the passing case is passing for the
     * reason claimed. It also pins the behaviour down - an empty Certificate
     * message rather than silence or a client-side exception, which leaves
     * the decision where it belongs.
     */
    @Test
    void withoutAnIdentityTheServerRefuses() throws Exception {
        try (EchoServer server = EchoServer.start(serverContext, true);
                Transport socket = connectTo(server)) {
            assertThrows(IOException.class, () -> {
                try (TlsConnection tls = ClientHandshake.connect(socket, HOSTNAME,
                        CertificateTrust.of(trustStore))) {
                    // The refusal may arrive as an alert during the handshake
                    // or on the first read, depending on how far the server
                    // gets before it looks at what we sent.
                    tls.write(ByteBuffer.wrap("select 1".getBytes(StandardCharsets.US_ASCII)));
                    readExactly(tls, 1);
                }
            });
            assertNotNull(server.failureWhenDone(),
                    "the server should have rejected the connection");
        }
    }

    /**
     * (T19) A TLS 1.2 server whose CertificateRequest names only RSA schemes,
     * and a client whose key is P-256: the client says which schemes were
     * asked for and which its key signs with, instead of signing anyway and
     * meeting the server's bare handshake_failure.
     */
    @Test
    void aTls12RequestWithoutTheKeysSchemeIsNamed(@TempDir Path dir) throws Exception {
        try (ClientIdentity identity = identity(dir);
                EchoServer server = EchoServer.start(serverContext, socket -> {
                    socket.setNeedClientAuth(true);
                    socket.setEnabledProtocols(new String[] {"TLSv1.2"});
                    javax.net.ssl.SSLParameters parameters = socket.getSSLParameters();
                    parameters.setSignatureSchemes(new String[] {"rsa_pss_rsae_sha256",
                        "rsa_pkcs1_sha256"});
                    socket.setSSLParameters(parameters);
                });
                Transport socket = connectTo(server)) {
            IOException refused = org.junit.jupiter.api.Assertions.assertThrows(IOException.class,
                    () -> ClientHandshake.connect(socket, HOSTNAME,
                            CertificateTrust.of(trustStore), identity).close());
            org.junit.jupiter.api.Assertions.assertTrue(
                    String.valueOf(refused.getMessage()).contains("this client's key signs with 0x403"),
                    refused.getMessage());
        }
    }

    /** A server that does not ask never sees the identity, and nothing breaks. */
    @Test
    void anIdentityIsNotForcedOnAServerThatDoesNotAsk(@TempDir Path dir) throws Exception {
        try (ClientIdentity identity = identity(dir);
                EchoServer server = EchoServer.start(serverContext, false);
                Transport socket = connectTo(server);
                TlsConnection tls = ClientHandshake.connect(socket, HOSTNAME,
                        CertificateTrust.of(trustStore), identity)) {

            byte[] sent = "no certificate wanted".getBytes(StandardCharsets.US_ASCII);
            tls.write(ByteBuffer.wrap(sent));
            assertArrayEquals(sent, readExactly(tls, sent.length));
        }
    }

    /**
     * Loading the identity costs no open secret scope, whatever happens.
     *
     * <p>The key file passes through native memory on its way into the
     * provider. A malformed one leaves through an exception, which is where a
     * wipe gets skipped - the same failure shape {@code WipeOnFailureTest}
     * covers for passwords, checked here for the other kind of secret.
     */
    @Test
    void abrokenKeyFileLeavesNothingOpen() throws Exception {
        long open = SecretScope.open();

        assertThrows(RuntimeException.class, () -> new P256ClientIdentity(
                List.of(client.certificate().getEncoded()),
                provider("-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n")));

        assertTrue(SecretScope.open() == open,
                "a rejected key file left a secret scope open");
    }

    /** An RSA client certificate is refused with a reason, not silently downgraded. */
    @Test
    void anRsaClientCertificateIsRefusedClearly() throws Exception {
        TestCertificates.Issued rsa = certificates.issue("rsa-client",
                "ku:c=digitalSignature", "eku=clientAuth");

        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> new P256ClientIdentity(List.of(rsa.certificate().getEncoded()),
                        provider(pem(rsa))));
        assertTrue(refused.getMessage().contains("P-256"), refused.getMessage());
    }

    /**
     * The same, reached the way a driver reaches it.
     *
     * <p>The tests above call {@link ClientHandshake} directly. A JDBC
     * connection does not: it goes through {@code TlsLayers}, which picks a
     * stack, and {@code SeclumeTls}, which adapts one. Those two are where a
     * client identity can be dropped on the floor without anything failing -
     * a server that merely <em>offers</em> to check a certificate accepts a
     * connection that brings none. This server demands one, so it does not.
     *
     * <p>The server's own certificate is not checked here, which is what
     * {@code tls=require} means and is the ordinary shape of this
     * arrangement: a test or internal server identified by its client
     * certificates rather than by a public CA.
     */
    @Test
    void theDriverPathCarriesTheIdentity(@TempDir Path dir) throws Exception {
        try (ClientIdentity identity = identity(dir);
                EchoServer server = EchoServer.start(serverContext, true);
                Transport socket = connectTo(server);
                space.seclume.internal.TlsLayer tls = space.seclume.internal.TlsLayers.start(
                        space.seclume.internal.jdbc.TlsStack.SECLUME, socket, HOSTNAME,
                        server.port(), false, identity)) {

            byte[] sent = "select 1".getBytes(StandardCharsets.US_ASCII);
            tls.write(ByteBuffer.wrap(sent));
            assertArrayEquals(sent, readExactly(tls, sent.length),
                    "the server demanded a certificate and this path supplied it");
        }
    }

    private static space.seclume.internal.TlsLayer pinnedStart(String pin, boolean tds74,
            Transport socket, int port, ClientIdentity identity) throws Exception {
        java.util.Properties options = new java.util.Properties();
        options.setProperty("tlsPin", pin);
        return space.seclume.internal.TrustChoice.using(
                space.seclume.internal.TrustChoice.of(null, options),
                () -> layer(tds74, socket, port, identity));
    }

    private static space.seclume.internal.TlsLayer layer(boolean tds74, Transport socket, int port,
            ClientIdentity identity) throws java.sql.SQLException {
        try {
            return tds74 ? space.seclume.internal.TlsLayers.startTls12(socket, HOSTNAME, port,
                    false, identity)
                    : space.seclume.internal.TlsLayers.start(
                            space.seclume.internal.jdbc.TlsStack.SECLUME, socket, HOSTNAME, port,
                            false, identity);
        } catch (IOException e) {
            throw new java.sql.SQLException(e.getMessage(), "08001", e);
        }
    }

    /**
     * A server whose key is not the pinned one is turned away as soon as its certificate is
     * there. Compared when the handshake was over, the pin came too late: whoever answered had
     * the client's certificate - under TLS 1.2 in the clear - and a signature by its key.
     */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"TLSv1.3,false", "TLSv1.2,false", "TLSv1.2,true"})
    void anotherServersKeyIsRefusedBeforeOurCertificateGoesOut(String protocol, boolean tds74,
            @TempDir Path dir) throws Exception {
        String wrong = "sha256/" + "A".repeat(43) + "=";
        java.util.function.Consumer<javax.net.ssl.SSLServerSocket> asks = socket -> {
            socket.setNeedClientAuth(true);
            socket.setEnabledProtocols(new String[] {protocol});
        };
        try (ClientIdentity identity = identity(dir)) {
            try (EchoServer server = EchoServer.start(serverContext, asks);
                    Transport socket = connectTo(server)) {
                java.sql.SQLException refused = assertThrows(java.sql.SQLException.class,
                        () -> pinnedStart(wrong, tds74, socket, server.port(), identity).close());
                assertTrue(refused.getMessage().contains("the server's key is not the pinned one"
                        + " - tlsPin is " + wrong), refused.getMessage());
                Exception seen = server.failureWhenDone();
                assertTrue(String.valueOf(seen).contains("certificate_unknown"),
                        "the server was told, and has nothing of ours: " + seen);
            }
            // Only looked at: the same, and the certificate comes back.
            try (EchoServer server = EchoServer.start(serverContext, asks);
                    Transport socket = connectTo(server)) {
                X509Certificate presented = space.seclume.internal.TrustChoice.certificateOnly(
                        () -> layer(tds74, socket, server.port(), identity));
                assertNotNull(presented);
                assertTrue(String.valueOf(server.failureWhenDone()).contains("certificate_unknown"));
                String pin = space.seclume.internal.TrustChoice.pinOf(presented);
                try (EchoServer again = EchoServer.start(serverContext, asks);
                        Transport other = connectTo(again);
                        space.seclume.internal.TlsLayer tls = pinnedStart(pin, tds74, other,
                                again.port(), identity)) {
                    byte[] sent = "select 1".getBytes(StandardCharsets.US_ASCII);
                    tls.write(ByteBuffer.wrap(sent));
                    assertArrayEquals(sent, readExactly(tls, sent.length), "the right one");
                    assertEquals(Boolean.TRUE, tls.serverAuthenticated());
                }
                // Neither pinned nor verified: encrypted to whoever answers, and it says so.
                try (EchoServer any = EchoServer.start(serverContext, asks);
                        Transport third = connectTo(any);
                        space.seclume.internal.TlsLayer tls = layer(tds74, third, any.port(),
                                identity)) {
                    assertEquals(Boolean.FALSE, tls.serverAuthenticated());
                }
            }
        }
    }

    /**
     * The negative control for the test above, and a decision in its own
     * right.
     *
     * <p>A client certificate on the JSSE stack would need a
     * {@code KeyManager}, which hands out a {@code PrivateKey} - the key back
     * on the heap, which is the one thing none of this may do. The two ways
     * to handle that are to ignore the identity or to refuse the
     * combination. Ignoring it would connect, quietly, without the
     * certificate the configuration asked for.
     */
    @Test
    void aClientCertificateOnTheJdkStackIsRefusedRatherThanIgnored(@TempDir Path dir)
            throws Exception {
        try (ClientIdentity identity = identity(dir);
                EchoServer server = EchoServer.start(serverContext, true);
                Transport socket = connectTo(server)) {

            IOException refused = assertThrows(IOException.class,
                    () -> space.seclume.internal.TlsLayers.start(
                            space.seclume.internal.jdbc.TlsStack.JSSE, socket, HOSTNAME,
                            server.port(), false, identity));
            assertTrue(refused.getMessage().contains("tlsStack=seclume"),
                    "the message has to say what to do instead: " + refused.getMessage());
        }
    }

    // ------------------------------------------------------------- fixtures --

    /** The client identity as a deployment has it: a chain and a PEM key file. */
    private static ClientIdentity identity(Path dir) throws Exception {
        Path key = dir.resolve("client.key");
        Files.writeString(key, pem(client));
        Path chain = dir.resolve("client.crt");
        Files.writeString(chain, certificatePem(client.certificate()));
        return new P256ClientIdentity(chain, file(key));
    }

    /**
     * The private key as PKCS#8 PEM.
     *
     * <p>Through the JCA, because keytool cannot export a private key and this
     * is a test fixture: what matters is that the <b>production</b> path from
     * the file to the signature never makes an object of it.
     */
    private static String pem(TestCertificates.Issued issued) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(issued.keystore())) {
            store.load(in, TestCertificates.PASSWORD.toCharArray());
        }
        String alias = issued.certificate().getSubjectX500Principal().getName()
                .replace("CN=", "");
        PrivateKey key = (PrivateKey) store.getKey(alias, TestCertificates.PASSWORD.toCharArray());
        return "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(key.getEncoded())
                + "\n-----END PRIVATE KEY-----\n";
    }

    private static String certificatePem(X509Certificate certificate) throws Exception {
        return "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'})
                        .encodeToString(certificate.getEncoded())
                + "\n-----END CERTIFICATE-----\n";
    }

    /** A provider reading a file, the way a deployment would configure it. */
    private static SecretProvider file(Path path) throws IOException {
        return provider(Files.readString(path));
    }

    private static SecretProvider provider(String content) {
        byte[] bytes = content.getBytes(StandardCharsets.US_ASCII);
        return new CallbackSecretProvider(bytes.length, target -> {
            MemorySegment.copy(bytes, 0, target, ValueLayout.JAVA_BYTE, 0, bytes.length);
            return bytes.length;
        });
    }

    private static SSLContext contextFor(Path keystore, KeyStore trust) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keystore)) {
            store.load(in, TestCertificates.PASSWORD.toCharArray());
        }
        KeyManagerFactory keys =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, TestCertificates.PASSWORD.toCharArray());

        TrustManagerFactory trusts =
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trusts.init(trust);

        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(keys.getKeyManagers(), trusts.getTrustManagers(), null);
        return context;
    }

    private static Transport connectTo(EchoServer server) throws IOException {
        return SocketTransport.wrap(java.nio.channels.SocketChannel.open(
                new InetSocketAddress(InetAddress.getLoopbackAddress(), server.port())));
    }

    private static byte[] readExactly(space.seclume.internal.TlsLayer tls, int length)
            throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate(length);
        while (buffer.hasRemaining()) {
            if (tls.read(buffer) < 0) {
                throw new IOException("the connection closed after " + buffer.position()
                        + " of " + length + " bytes");
            }
        }
        return buffer.array();
    }

    private static byte[] readExactly(TlsConnection tls, int length) throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate(length);
        while (buffer.hasRemaining()) {
            if (tls.read(buffer) < 0) {
                throw new IOException("the connection closed after " + buffer.position()
                        + " of " + length + " bytes");
            }
        }
        return buffer.array();
    }
}
