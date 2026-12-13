package space.seclume.tls;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import space.seclume.internal.Transport;

/**
 * What a TLS 1.2 ServerHello has to carry before this client goes on: the
 * extended master secret and secure renegotiation, no downgrade sentinel while
 * TLS 1.3 was on offer, a suite from the TLS 1.2 profile, and nothing that was
 * not asked for.
 */
class Tls12ServerHelloTest {

    private static final byte[] DOWNGRADE = {0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01};

    @Test
    void withoutSecureRenegotiationItIsRefused() {
        Peer peer = new Peer(id -> serverHello(0x0303, plainRandom(), 0xC02F,
                extendedMasterSecret()));
        TlsProtocolException refused = refused(peer);
        assertEquals(TlsAlertException.HANDSHAKE_FAILURE, refused.alert());
        assertTrue(refused.getMessage().contains("RFC 5746"), refused.getMessage());
    }

    @Test
    void theDowngradeSentinelIsRefusedWhileThirteenWasOffered() {
        Peer peer = new Peer(id -> serverHello(0x0303, downgradeRandom(), 0xC02F,
                concat(extendedMasterSecret(), renegotiationInfo())));
        TlsProtocolException refused = refused(peer);
        assertEquals(TlsAlertException.ILLEGAL_PARAMETER, refused.alert());
        assertTrue(refused.getMessage().contains("removed TLS 1.3"), refused.getMessage());
        assertEquals(TlsAlertException.ILLEGAL_PARAMETER, peer.alertSent());
    }

    /**
     * RFC 8446 section 4.1.3 names two sentinels, and a client "MUST" check
     * for both: the one ending in 00 (TLS 1.1 and below) was let through.
     */
    @Test
    void theOlderDowngradeSentinelIsRefusedAsWell() {
        byte[] random = downgradeRandom();
        random[31] = 0x00;
        Peer peer = new Peer(id -> serverHello(0x0303, random, 0xC02F,
                concat(extendedMasterSecret(), renegotiationInfo())));
        TlsProtocolException refused = refused(peer);
        assertEquals(TlsAlertException.ILLEGAL_PARAMETER, refused.alert());
        assertTrue(refused.getMessage().contains("removed TLS 1.3"), refused.getMessage());
        assertEquals(TlsAlertException.ILLEGAL_PARAMETER, peer.alertSent());
    }

    /** Offering TLS 1.2 alone, the sentinel says nothing: the server did not downgrade us. */
    @Test
    void theSentinelMeansNothingWhenOnlyTwelveWasOffered() {
        Peer peer = new Peer(id -> serverHello(0x0303, downgradeRandom(), 0xC02F,
                concat(extendedMasterSecret(), renegotiationInfo())));
        IOException gone = assertThrows(IOException.class, () -> ClientHandshake.connectWithoutAuthenticating(peer,
                "db.example.com", null, null, ClientHello.Offer.TLS12));
        // Accepted, and then the server's flight simply ends here.
        assertInstanceOf(EOFException.class, gone, gone.toString());
    }

    @Test
    void anExtensionNotAskedForIsRefused() {
        byte[] sessionTicket = extension(35, new byte[0]);
        Peer peer = new Peer(id -> serverHello(0x0303, plainRandom(), 0xC02F,
                concat(extendedMasterSecret(), renegotiationInfo(), sessionTicket)));
        assertEquals(TlsAlertException.UNSUPPORTED_EXTENSION, refused(peer).alert());
    }

    @Test
    void aSuiteOutsideTheProfileIsRefused() {
        // TLS_RSA_WITH_AES_128_GCM_SHA256: static RSA key exchange, never offered.
        Peer peer = new Peer(id -> serverHello(0x0303, plainRandom(), 0x009C,
                concat(extendedMasterSecret(), renegotiationInfo())));
        assertEquals(TlsAlertException.ILLEGAL_PARAMETER, refused(peer).alert());
    }

    /** RFC 8446 section 4.2.1: supported_versions is never below TLS 1.3. */
    @Test
    void supportedVersionsSayingTwelveIsRefused() {
        Peer peer = new Peer(id -> serverHello(0x0303, plainRandom(), 0xC02F,
                extension(Handshake.EXTENSION_SUPPORTED_VERSIONS, new byte[] {3, 3})));
        assertEquals(TlsAlertException.ILLEGAL_PARAMETER, refused(peer).alert());
    }

    /** TLS 1.1 is not offered: a refusal of the version, before anything was accepted. */
    @Test
    void aTls11ServerRefusesTheVersion() {
        Peer peer = new Peer(id -> serverHello(0x0302, plainRandom(), 0xC013, new byte[0]));
        TlsVersionRefused refused = assertThrows(TlsVersionRefused.class,
                () -> ClientHandshake.connectWithoutAuthenticating(peer, "db.example.com"));
        assertEquals(TlsAlertException.PROTOCOL_VERSION,
                ((TlsProtocolException) refused.getCause()).alert());
    }

    // ---- the server's flight, out of order ----------------------------------

    /**
     * After the ServerHello the flight is Certificate, ServerKeyExchange,
     * CertificateRequest if any, ServerHelloDone - in that order. Anything
     * else in the Certificate's place is refused with unexpected_message
     * before it is read: a ServerHelloDone that would skip the server's
     * proof, a key exchange without a certificate to check it against, a
     * request for ours, a Finished, a message type that does not exist.
     */
    @ParameterizedTest(name = "{0}")
    @ValueSource(ints = {14, 12, 13, 20, 99})
    void aMessageWhereTheCertificateIsDueIsRefused(int type) {
        Peer peer = new Peer(id -> concat(acceptedHello(), handshake(type, new byte[0])));
        TlsProtocolException refused = refused(peer);
        assertEquals(TlsAlertException.UNEXPECTED_MESSAGE, refused.alert(), refused.getMessage());
        assertTrue(refused.getMessage().contains("Certificate"), refused.getMessage());
        assertEquals(TlsAlertException.UNEXPECTED_MESSAGE, peer.alertSent());
    }

    /** Application data in the middle of the server's flight is refused, not read. */
    @Test
    void applicationDataInTheFlightIsRefused() {
        byte[] data = {23, 3, 3, 0, 4, 1, 2, 3, 4};
        Peer peer = new Peer(id -> concat(acceptedHello(), data));
        TlsProtocolException refused = refused(peer);
        assertEquals(TlsAlertException.UNEXPECTED_MESSAGE, refused.alert(), refused.getMessage());
        assertTrue(refused.getMessage().contains("type 23"), refused.getMessage());
    }

    /** A ServerHello the client accepts: TLS 1.2, ECDHE-RSA-AES128-GCM, both extensions. */
    private static byte[] acceptedHello() {
        return serverHello(0x0303, plainRandom(), 0xC02F,
                concat(extendedMasterSecret(), renegotiationInfo()));
    }

    /** One handshake message in a plaintext record of its own. */
    private static byte[] handshake(int type, byte[] body) {
        byte[] message = concat(new byte[] {(byte) type, 0, (byte) (body.length >>> 8),
                (byte) body.length}, body);
        return concat(new byte[] {22, 3, 3, (byte) (message.length >>> 8),
                (byte) message.length}, message);
    }

    // ---- the peer -----------------------------------------------------------

    private static TlsProtocolException refused(Peer peer) {
        return assertThrows(TlsProtocolException.class,
                () -> ClientHandshake.connectWithoutAuthenticating(peer, "db.example.com"));
    }

    /** Answers the ClientHello with whatever {@code answer} builds from its session id. */
    private static final class Peer implements Transport {

        private final Function<byte[], byte[]> answer;
        private final ByteArrayOutputStream written = new ByteArrayOutputStream();
        private ByteBuffer toClient = ByteBuffer.allocate(0);
        private boolean answered;

        Peer(Function<byte[], byte[]> answer) {
            this.answer = answer;
        }

        @Override
        public int read(ByteBuffer into) {
            if (!toClient.hasRemaining()) {
                return -1;
            }
            int n = Math.min(into.remaining(), toClient.remaining());
            ByteBuffer slice = toClient.slice().limit(n);
            into.put(slice);
            toClient.position(toClient.position() + n);
            return n;
        }

        @Override
        public int write(ByteBuffer from) {
            int n = from.remaining();
            byte[] bytes = new byte[n];
            from.get(bytes);
            written.writeBytes(bytes);
            if (!answered) {
                answered = true;
                byte[] hello = written.toByteArray();
                int length = hello[43] & 0xff;
                toClient = ByteBuffer.wrap(answer.apply(Arrays.copyOfRange(hello, 44, 44 + length)));
            }
            return n;
        }

        /** The alert the client sent last, or -1. */
        int alertSent() {
            byte[] all = written.toByteArray();
            int at = 0;
            int alert = -1;
            while (all.length - at >= 5) {
                int type = all[at] & 0xff;
                int length = ((all[at + 3] & 0xff) << 8) | (all[at + 4] & 0xff);
                if (type == 21 && length >= 2 && at + 6 < all.length) {
                    alert = all[at + 6] & 0xff;
                }
                at += 5 + length;
            }
            return alert;
        }

        @Override
        public boolean isOpen() {
            return true;
        }

        @Override
        public void close() {
        }
    }

    // ---- building a ServerHello -------------------------------------------------

    private static byte[] plainRandom() {
        byte[] random = new byte[32];
        Arrays.fill(random, (byte) 0x11);
        return random;
    }

    private static byte[] downgradeRandom() {
        byte[] random = plainRandom();
        System.arraycopy(DOWNGRADE, 0, random, 24, 8);
        return random;
    }

    private static byte[] extendedMasterSecret() {
        return extension(23, new byte[0]);
    }

    private static byte[] renegotiationInfo() {
        return extension(0xff01, new byte[] {0});
    }

    private static byte[] extension(int type, byte[] body) {
        byte[] out = new byte[4 + body.length];
        out[0] = (byte) (type >>> 8);
        out[1] = (byte) type;
        out[2] = (byte) (body.length >>> 8);
        out[3] = (byte) body.length;
        System.arraycopy(body, 0, out, 4, body.length);
        return out;
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    /** A plaintext handshake record carrying one ServerHello; a TLS 1.2 one gets a fresh id. */
    private static byte[] serverHello(int version, byte[] random, int suite, byte[] extensions) {
        byte[] sessionId = new byte[32];
        Arrays.fill(sessionId, (byte) 0x22);
        byte[] body = concat(new byte[] {(byte) (version >>> 8), (byte) version}, random,
                new byte[] {(byte) sessionId.length}, sessionId,
                new byte[] {(byte) (suite >>> 8), (byte) suite, 0},
                extensions.length == 0 ? new byte[0]
                        : concat(new byte[] {(byte) (extensions.length >>> 8),
                                (byte) extensions.length}, extensions));
        byte[] message = concat(new byte[] {Handshake.SERVER_HELLO, 0,
                (byte) (body.length >>> 8), (byte) body.length}, body);
        return concat(new byte[] {22, 3, 3, (byte) (message.length >>> 8), (byte) message.length},
                message);
    }
}
