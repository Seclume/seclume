package space.seclume.tls;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.PrivateKey;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * What a server may not send in its flight. One that selects an application
 * protocol the client never offered -
 * h2 where the client said postgresql - is not talked to in a language it did
 * not agree to: the handshake is refused, before the client's Finished.
 */
class ServerFlightStrictnessTest {

    private static final String HOSTNAME = "db.example.com";

    private static CertificateTrust trust;
    private static byte[] leaf;
    private static PrivateKey key;

    @BeforeAll
    static void issueAServerCertificate() throws Exception {
        Assumptions.assumeTrue(TestCertificates.available(), "no keytool in this JDK");
        TestCertificates certificates = TestCertificates.generate();
        TestCertificates.Issued server = certificates.issueEc("server",
                "san=dns:" + HOSTNAME, "ku:c=digitalSignature", "eku=serverAuth");
        trust = CertificateTrust.of(certificates.trustStore());
        leaf = server.certificate().getEncoded();
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(server.keystore())) {
            store.load(in, TestCertificates.PASSWORD.toCharArray());
        }
        key = (PrivateKey) store.getKey("server", TestCertificates.PASSWORD.toCharArray());
    }

    @Test
    void aProtocolTheClientDidNotOfferIsRefused() {
        ScriptedTlsServer server = new ScriptedTlsServer(ScriptedTlsServer.COMPLETE, leaf, key)
                .encryptedExtensions(ScriptedTlsServer.alpnExtensions("h2"));
        IOException refused = assertThrows(IOException.class,
                () -> ClientHandshake.connect(server, HOSTNAME, trust, null, "postgresql").close());
        assertTrue(String.valueOf(refused.getMessage()).contains("h2")
                || String.valueOf(refused.getMessage()).contains("postgresql"),
                refused.getMessage());
        assertTrue(!server.clientFinishedSeen(), "the client finished a handshake with h2");
    }

    /**
     * (T15) Application data sealed under the handshake key, before the
     * server's Finished: nothing proven yet, and the client takes none of it -
     * the handshake is refused with unexpected_message, before its Finished.
     */
    @Test
    void applicationDataBeforeTheServersFinishedIsRefused() {
        ScriptedTlsServer server = new ScriptedTlsServer(ScriptedTlsServer.COMPLETE, leaf, key)
                .applicationDataBeforeFinished("too early".getBytes(
                        java.nio.charset.StandardCharsets.US_ASCII));
        IOException refused = assertThrows(IOException.class,
                () -> ClientHandshake.connect(server, HOSTNAME, trust).close());
        org.junit.jupiter.api.Assertions.assertEquals(TlsAlertException.UNEXPECTED_MESSAGE,
                server.alertReceived(), refused.getMessage());
        assertTrue(!server.clientFinishedSeen(), "the client finished with data before Finished");
    }

    @Test
    void theProtocolOfferedIsTaken() throws IOException {
        ScriptedTlsServer server = new ScriptedTlsServer(ScriptedTlsServer.COMPLETE, leaf, key)
                .encryptedExtensions(ScriptedTlsServer.alpnExtensions("postgresql"));
        ClientHandshake.connect(server, HOSTNAME, trust, null, "postgresql").close();
        assertTrue(server.clientFinishedSeen());
    }

    /**
     * A server Finished that does not verify is decrypt_error (RFC 8446
     * 6.2), not a connection that just breaks: the server learns why.
     */
    @Test
    void aServerFinishedThatDoesNotVerifyIsADecryptError() {
        ScriptedTlsServer server = new ScriptedTlsServer(ScriptedTlsServer.COMPLETE, leaf, key,
                false, flight -> {
                    byte[] changed = flight.clone();
                    changed[changed.length - 1] ^= 1;          // the Finished is the flight's end
                    return changed;
                });
        IOException refused = assertThrows(IOException.class,
                () -> ClientHandshake.connect(server, HOSTNAME, trust).close());
        org.junit.jupiter.api.Assertions.assertEquals(TlsAlertException.DECRYPT_ERROR,
                server.alertReceived(), refused.getMessage());
        assertTrue(!server.clientFinishedSeen(), "the client finished after a wrong Finished");
    }

    /**
     * A CertificateRequest that names no scheme this client's key signs with:
     * refused with handshake_failure before anything is signed - a signature
     * the server would refuse anyway, or one in a scheme it did not ask for.
     */
    @Test
    void aClientKeyTheServerDidNotAskForIsNotUsed() {
        byte[] rsaPssOnly = {Handshake.CERTIFICATE_REQUEST, 0, 0, 11,
            0,                                    // empty context
            0, 8,                                 // extensions
            0, 13, 0, 4, 0, 2, 8, 4};             // signature_algorithms: rsa_pss_rsae_sha256
        ScriptedTlsServer server = new ScriptedTlsServer(ScriptedTlsServer.COMPLETE_WITH_REQUEST,
                leaf, key).certificateRequest(rsaPssOnly);
        boolean[] signed = new boolean[1];
        ClientIdentity p256 = new ClientIdentity() {
            @Override
            public java.util.List<byte[]> chain() {
                return java.util.List.of(leaf);
            }

            @Override
            public int signatureScheme() {
                return 0x0403;                     // ecdsa_secp256r1_sha256
            }

            @Override
            public byte[] sign(byte[] content) {
                signed[0] = true;
                throw new AssertionError("signed for a scheme the server did not ask for");
            }

            @Override
            public void close() {
            }
        };
        IOException refused = assertThrows(IOException.class,
                () -> ClientHandshake.connect(server, HOSTNAME, trust, p256).close());
        org.junit.jupiter.api.Assertions.assertEquals(TlsAlertException.HANDSHAKE_FAILURE,
                server.alertReceived(), refused.getMessage());
        assertTrue(refused.getMessage().contains("rsa_pss_rsae_sha256")
                || refused.getMessage().contains("0x0804"), refused.getMessage());
        assertTrue(!signed[0], "the key signed");
    }
}
