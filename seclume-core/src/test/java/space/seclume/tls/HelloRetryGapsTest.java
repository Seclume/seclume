package space.seclume.tls;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Function;

import org.junit.jupiter.api.Test;

import space.seclume.internal.Transport;

/**
 * A HelloRetryRequest is followed at most once, and only when it asks for
 * something this client offered and has not already sent: a group offered
 * without a share, or a cookie. Everything else is refused before a second
 * ClientHello goes out - or, after it, a second request or a change of suite.
 */
class HelloRetryGapsTest {

    private static final byte[] HRR_RANDOM = {
        (byte) 0xCF, (byte) 0x21, (byte) 0xAD, (byte) 0x74, (byte) 0xE5, (byte) 0x9A,
        (byte) 0x61, (byte) 0x11, (byte) 0xBE, (byte) 0x1D, (byte) 0x8C, (byte) 0x02,
        (byte) 0x1E, (byte) 0x65, (byte) 0xB8, (byte) 0x91, (byte) 0xC2, (byte) 0xA2,
        (byte) 0x11, (byte) 0x16, (byte) 0x7A, (byte) 0xBB, (byte) 0x8C, (byte) 0x5E,
        (byte) 0x07, (byte) 0x9E, (byte) 0x09, (byte) 0xE2, (byte) 0xC8, (byte) 0xA8,
        (byte) 0x33, (byte) 0x9C};

    /** T12 - the HelloRetryRequest names a suite that was never offered. */
    @Test
    void aRetryNamingASuiteNeverOfferedIsRefused() {
        Peer peer = new Peer(id -> retry(id, 0x1303, keyShare(0x0018)));
        TlsProtocolException refused = refused(peer);
        assertEquals(TlsAlertException.ILLEGAL_PARAMETER, refused.alert(), refused.getMessage());
        assertEquals(1, peer.hellos());
    }

    /** T14 - RFC 8446 4.1.4: legacy_session_id_echo must be the client's own. */
    @Test
    void aRetryThatDoesNotEchoTheSessionIdIsRefused() {
        Peer peer = new Peer(id -> {
            byte[] other = id.clone();
            other[0] ^= 1;
            return retry(other, 0x1301, keyShare(0x0018));
        });
        TlsProtocolException refused = refused(peer);
        assertEquals(TlsAlertException.ILLEGAL_PARAMETER, refused.alert(), refused.getMessage());
        assertEquals(1, peer.hellos());
    }

    /** T14 - a HelloRetryRequest exists only in TLS 1.3. */
    @Test
    void aRetryThatDoesNotSelectTls13IsRefused() {
        Peer peer = new Peer(id -> retryWithVersion(id, new byte[] {3, 3}, keyShare(0x0018)));
        TlsProtocolException refused = refused(peer);
        assertEquals(TlsAlertException.ILLEGAL_PARAMETER, refused.alert(), refused.getMessage());
        assertEquals(1, peer.hellos());
    }

    /**
     * A cookie the client must echo, larger than one record can carry: the
     * second ClientHello was written as one record over 16 KiB, which the
     * record layer refused with an IllegalArgumentException - a server could
     * make the client fail outside the TLS contract. Now it goes out in
     * fragments, the cookie whole.
     */
    @Test
    void aCookieLargerThanARecordIsEchoedInFragments() {
        byte[] cookie = new byte[20_000];
        Arrays.fill(cookie, (byte) 0x5c);
        RecordingPeer peer = new RecordingPeer(id -> fragmented(retry(id, 0x1301,
                concat(keyShare(0x0018), extension(44, concat(
                        new byte[] {(byte) (cookie.length >>> 8), (byte) cookie.length},
                        cookie))))));
        // The line goes quiet after the second ClientHello: an I/O error, not
        // an IllegalArgumentException out of the record layer.
        assertThrows(java.io.IOException.class,
                () -> ClientHandshake.connectWithoutAuthenticating(peer, "db.example.com"));
        byte[] second = peer.secondHello();
        assertTrue(second.length > 16_384, "the second ClientHello is " + second.length + " bytes");
        assertTrue(contains(second, cookie), "the cookie was not echoed whole");
        assertTrue(peer.largestRecord() <= 16_384, "a record of " + peer.largestRecord());
    }

    /** A cookie past 32 KiB is no cookie a server needs: refused before a second ClientHello. */
    @Test
    void aCookieOfMoreThan32KibIsRefused() {
        byte[] cookie = new byte[40_000];
        RecordingPeer peer = new RecordingPeer(id -> fragmented(retry(id, 0x1301,
                concat(keyShare(0x0018), extension(44, concat(
                        new byte[] {(byte) (cookie.length >>> 8), (byte) cookie.length},
                        cookie))))));
        TlsProtocolException refused = assertThrows(TlsProtocolException.class,
                () -> ClientHandshake.connectWithoutAuthenticating(peer, "db.example.com"));
        assertEquals(TlsAlertException.ILLEGAL_PARAMETER, refused.alert(), refused.getMessage());
        assertEquals(null, peer.secondHello(), "a second ClientHello went out");
    }

    /**
     * The cookie's bounds: one byte and exactly 32 KiB are sent back whole,
     * 32 KiB and one is refused with illegal_parameter, and a cookie whose
     * own length disagrees with its extension's is a decode_error.
     */
    @Test
    void theCookieIsTakenUpTo32KibExactly() throws Exception {
        for (int size : new int[] {1, ClientHandshake.MAX_COOKIE}) {
            byte[] cookie = new byte[size];
            Arrays.fill(cookie, (byte) 0x3c);
            RecordingPeer peer = new RecordingPeer(id -> fragmented(retry(id, 0x1301,
                    concat(keyShare(0x0018), extension(44, concat(
                            new byte[] {(byte) (size >>> 8), (byte) size}, cookie))))));
            assertThrows(java.io.IOException.class,
                    () -> ClientHandshake.connectWithoutAuthenticating(peer, "db.example.com"));
            byte[] second = peer.secondHello();
            assertTrue(second != null && contains(second, concat(new byte[] {0, 44,
                    (byte) ((size + 2) >>> 8), (byte) (size + 2), (byte) (size >>> 8),
                    (byte) size}, cookie)), "a cookie of " + size + " bytes was not echoed");
        }
        int over = ClientHandshake.MAX_COOKIE + 1;
        RecordingPeer refusedPeer = new RecordingPeer(id -> fragmented(retry(id, 0x1301,
                concat(keyShare(0x0018), extension(44, concat(
                        new byte[] {(byte) (over >>> 8), (byte) over}, new byte[over]))))));
        TlsProtocolException tooLong = assertThrows(TlsProtocolException.class,
                () -> ClientHandshake.connectWithoutAuthenticating(refusedPeer, "db.example.com"));
        assertEquals(TlsAlertException.ILLEGAL_PARAMETER, tooLong.alert(), tooLong.getMessage());
        assertTrue(tooLong.getMessage().contains("a HelloRetryRequest cookie of " + over + " bytes"),
                tooLong.getMessage());
        RecordingPeer wrongPeer = new RecordingPeer(id -> fragmented(retry(id, 0x1301,
                concat(keyShare(0x0018), extension(44, new byte[] {0, 3, 1, 2})))));
        TlsProtocolException wrong = assertThrows(TlsProtocolException.class,
                () -> ClientHandshake.connectWithoutAuthenticating(wrongPeer, "db.example.com"));
        assertEquals(TlsAlertException.DECODE_ERROR, wrong.alert(), wrong.getMessage());
        assertEquals(null, wrongPeer.secondHello());
    }

    /** One handshake record re-cut into records of at most 16 KiB. */
    private static byte[] fragmented(byte[] record) {
        byte[] message = Arrays.copyOfRange(record, 5, record.length);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int at = 0; at < message.length; at += 16_384) {
            int n = Math.min(16_384, message.length - at);
            out.writeBytes(new byte[] {22, 3, 3, (byte) (n >>> 8), (byte) n});
            out.write(message, at, n);
        }
        return out.toByteArray();
    }

    /**
     * Answers the first ClientHello and records every handshake record after
     * it, reassembled: the second ClientHello, however it was cut.
     */
    private static final class RecordingPeer implements Transport {

        private final Function<byte[], byte[]> answer;
        private final ByteArrayOutputStream written = new ByteArrayOutputStream();
        private ByteBuffer toClient = ByteBuffer.allocate(0);
        private boolean answered;

        RecordingPeer(Function<byte[], byte[]> answer) {
            this.answer = answer;
        }

        /** The handshake bytes of every record after the first, or null if none came. */
        byte[] secondHello() {
            byte[] all = written.toByteArray();
            ByteArrayOutputStream handshake = new ByteArrayOutputStream();
            int records = 0;
            for (int at = 0; at + 5 <= all.length; ) {
                int length = ((all[at + 3] & 0xff) << 8) | (all[at + 4] & 0xff);
                if (all[at] == 22 && records > 0) {
                    handshake.write(all, at + 5, Math.min(length, all.length - at - 5));
                }
                if (all[at] == 22) {
                    records++;
                }
                at += 5 + length;
            }
            return records > 1 ? handshake.toByteArray() : null;
        }

        int largestRecord() {
            byte[] all = written.toByteArray();
            int largest = 0;
            for (int at = 0; at + 5 <= all.length; ) {
                int length = ((all[at + 3] & 0xff) << 8) | (all[at + 4] & 0xff);
                largest = Math.max(largest, length);
                at += 5 + length;
            }
            return largest;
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
            if (!answered && bytes.length > 44 && bytes[0] == 22 && bytes[5] == 1) {
                answered = true;
                written.writeBytes(bytes);
                int length = bytes[43] & 0xff;
                toClient = ByteBuffer.wrap(answer.apply(Arrays.copyOfRange(bytes, 44, 44 + length)));
                return n;
            }
            written.writeBytes(bytes);
            return n;
        }

        @Override
        public boolean isOpen() {
            return true;
        }

        @Override
        public void close() {
        }
    }

    private static byte[] retryWithVersion(byte[] sessionId, byte[] version, byte[] extensions) {
        byte[] all = concat(extension(43, version), extensions);
        byte[] body = concat(new byte[] {3, 3}, HRR_RANDOM,
                new byte[] {(byte) sessionId.length}, sessionId,
                new byte[] {0x13, 0x01, 0},
                new byte[] {(byte) (all.length >>> 8), (byte) all.length}, all);
        byte[] message = concat(new byte[] {Handshake.SERVER_HELLO, 0,
                (byte) (body.length >>> 8), (byte) body.length}, body);
        return concat(new byte[] {22, 3, 3, (byte) (message.length >>> 8), (byte) message.length},
                message);
    }

    // ---- the peer -------------------------------------------------------------

    private static TlsProtocolException refused(Peer peer) {
        return assertThrows(TlsProtocolException.class,
                () -> ClientHandshake.connectWithoutAuthenticating(peer, "db.example.com"));
    }

    /** Answers the n-th ClientHello with the n-th answer; then the line goes quiet. */
    private static final class Peer implements Transport {

        private final List<Function<byte[], byte[]>> answers;
        private final List<byte[]> hellos = new ArrayList<>();
        private ByteBuffer toClient = ByteBuffer.allocate(0);

        Peer(Function<byte[], byte[]> first) {
            this(List.of(first));
        }

        Peer(List<Function<byte[], byte[]>> answers) {
            this.answers = answers;
        }

        int hellos() {
            return hellos.size();
        }

        byte[] hello(int index) {
            return hellos.get(index);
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
            // A ClientHello record: type 22, then the handshake type 1.
            if (bytes.length > 5 && bytes[0] == 22 && bytes[5] == 1) {
                hellos.add(bytes);
                int index = hellos.size() - 1;
                if (index < answers.size()) {
                    int length = bytes[43] & 0xff;
                    byte[] answer = answers.get(index).apply(
                            Arrays.copyOfRange(bytes, 44, 44 + length));
                    ByteBuffer next = ByteBuffer.allocate(toClient.remaining() + answer.length);
                    next.put(toClient).put(answer).flip();
                    toClient = next;
                }
            }
            return n;
        }

        @Override
        public boolean isOpen() {
            return true;
        }

        @Override
        public void close() {
        }
    }

    // ---- building a HelloRetryRequest -----------------------------------------------

    private static byte[] retry(byte[] sessionId, int suite, byte[] extensions) {
        byte[] all = concat(extension(43, new byte[] {3, 4}), extensions);
        byte[] body = concat(new byte[] {3, 3}, HRR_RANDOM,
                new byte[] {(byte) sessionId.length}, sessionId,
                new byte[] {(byte) (suite >>> 8), (byte) suite, 0},
                new byte[] {(byte) (all.length >>> 8), (byte) all.length}, all);
        byte[] message = concat(new byte[] {Handshake.SERVER_HELLO, 0,
                (byte) (body.length >>> 8), (byte) body.length}, body);
        return concat(new byte[] {22, 3, 3, (byte) (message.length >>> 8), (byte) message.length},
                message);
    }

    /** A TLS 1.3 ServerHello with a key share of {@code shareLength} bytes for {@code group}. */
    private static byte[] serverHello(byte[] sessionId, int suite, int group, int shareLength) {
        byte[] share = new byte[shareLength];
        share[0] = 4;
        byte[] keyShare = extension(51, concat(new byte[] {(byte) (group >>> 8), (byte) group,
                (byte) (shareLength >>> 8), (byte) shareLength}, share));
        byte[] all = concat(extension(43, new byte[] {3, 4}), keyShare);
        byte[] random = new byte[32];
        Arrays.fill(random, (byte) 0x33);
        byte[] body = concat(new byte[] {3, 3}, random,
                new byte[] {(byte) sessionId.length}, sessionId,
                new byte[] {(byte) (suite >>> 8), (byte) suite, 0},
                new byte[] {(byte) (all.length >>> 8), (byte) all.length}, all);
        byte[] message = concat(new byte[] {Handshake.SERVER_HELLO, 0,
                (byte) (body.length >>> 8), (byte) body.length}, body);
        return concat(new byte[] {22, 3, 3, (byte) (message.length >>> 8), (byte) message.length},
                message);
    }

    private static byte[] keyShare(int group) {
        return extension(51, new byte[] {(byte) (group >>> 8), (byte) group});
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

    private static boolean contains(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }
}
