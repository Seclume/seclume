package space.seclume.tls;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.List;

import space.seclume.crypto.ConstantTime;
import space.seclume.crypto.HashAlgorithm;
import space.seclume.crypto.NativeEcdh;
import space.seclume.secret.SecretScope;

/**
 * The TLS 1.2 half of {@link ClientHandshake}: what happens after a server
 * answered our ClientHello with a TLS 1.2 ServerHello.
 *
 * <p>A deliberately small profile, and the smallness is the security argument:
 *
 * <ul>
 *   <li><b>ECDHE</b> on X25519, P-256 or P-384, with a native key made for
 *       the curve the server chose - no static RSA key exchange, so no
 *       Bleichenbacher oracle and forward secrecy always;</li>
 *   <li><b>AES-GCM</b> records ({@link RecordProtection#forTls12}) - no CBC, no
 *       MAC-then-encrypt, so no padding oracle and no Lucky13;</li>
 *   <li><b>the extended master secret</b> (RFC 7627) is asked for and used
 *       whenever the server has it - the master secret is then bound to this
 *       handshake's transcript. A server without it is accepted unless
 *       {@code -Dseclume.tls.requireExtendedMasterSecret=true} says otherwise
 *       ({@link #requireExtendedMasterSecret}, which says why);</li>
 *   <li><b>secure renegotiation</b> (RFC 5746) is required of the server, and
 *       this client never renegotiates;</li>
 *   <li>no resumption, no session tickets, no compression.</li>
 * </ul>
 *
 * <p>What is secret lives where it does for TLS 1.3: the ECDH shared secret
 * and the master secret in {@link SecretScope}s, the key block wiped once the
 * two {@link RecordProtection}s have taken their halves, the Finished values
 * computed into native memory. The PRF is ours ({@link Tls12Prf}); the
 * certificate chain and the ServerKeyExchange signature are checked by the JDK
 * over public data.
 *
 * <p><b>The order is checked, message by message</b> - Certificate,
 * ServerKeyExchange, an optional CertificateRequest, ServerHelloDone - with
 * {@code unexpected_message} for anything else, for the reason the TLS 1.3
 * flight does: a client that reacts to whatever arrives checks nothing that is
 * not sent.
 */
final class Tls12Handshake {

    /** RFC 4492: named_curve, followed by the curve's id. */
    private static final int NAMED_CURVE = 3;
    private static final int SERVER_KEY_EXCHANGE = 12;
    private static final int SERVER_HELLO_DONE = 14;
    private static final int CLIENT_KEY_EXCHANGE = 16;
    private static final int HELLO_REQUEST = 0;
    private static final int MASTER_SECRET = 48;
    private static final int VERIFY_DATA = 12;
    private static final int SALT = 4;

    private Tls12Handshake() {
    }

    /** What a TLS 1.2 ServerHello settled. */
    record Suite(int id, HashAlgorithm hash, int keyLength, boolean ecdsa, String name) {
    }

    /**
     * Whether a TLS 1.2 server has to support the extended master secret: no,
     * unless {@code -Dseclume.tls.requireExtendedMasterSecret=true} says so.
     * It is asked for and used whenever the server has it. Without it the
     * master secret is derived from the two randoms as RFC 5246 does; what
     * RFC 7627 closes is the triple handshake, which needs resumption or
     * renegotiation, and this client does neither - so requiring it bought
     * nothing but refusing servers too old to have it, Oracle 18c's TCPS
     * among them.
     */
    static boolean requireExtendedMasterSecret() {
        return "true".equalsIgnoreCase(
                System.getProperty("seclume.tls.requireExtendedMasterSecret"));
    }

    /** What a TLS 1.2 ServerHello's extensions settled. */
    record HelloExtensions(String alpn, boolean extendedMasterSecret) {
    }

    /** What the handshake leaves behind for {@link TlsConnection#describe}. */
    record Outcome(String cipherSuite, boolean presented) {
    }

    /** The suite a TLS 1.2 ServerHello chose, if it is one this client offered. */
    static Suite suite(int id) throws TlsProtocolException {
        return switch (id) {
            case ClientHello.ECDHE_ECDSA_AES_256_GCM_SHA384 -> new Suite(id, HashAlgorithm.SHA_384,
                    32, true, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384");
            case ClientHello.ECDHE_RSA_AES_256_GCM_SHA384 -> new Suite(id, HashAlgorithm.SHA_384,
                    32, false, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384");
            case ClientHello.ECDHE_ECDSA_AES_128_GCM_SHA256 -> new Suite(id, HashAlgorithm.SHA_256,
                    16, true, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256");
            case ClientHello.ECDHE_RSA_AES_128_GCM_SHA256 -> new Suite(id, HashAlgorithm.SHA_256,
                    16, false, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
            default -> throw new TlsProtocolException(TlsAlertException.ILLEGAL_PARAMETER,
                    "the server chose TLS 1.2 cipher suite 0x" + Integer.toHexString(id)
                            + ", which was not offered");
        };
    }

    /**
     * Checks a TLS 1.2 ServerHello's extensions: secure renegotiation
     * present, the extended master secret noted (and required only where
     * {@link #requireExtendedMasterSecret} says so), nothing unasked for.
     *
     * @return the protocol the server selected by ALPN, or null, and whether the
     *         extended master secret is in force
     */
    static HelloExtensions readServerHelloExtensions(MemorySegment serverHello,
            long extensionsField, boolean sentServerName, String alpn) throws IOException {
        boolean[] seen = {false, false};             // extended master secret, renegotiation_info
        String[] selected = {null};
        if (extensionsField == serverHello.byteSize()) {
            throw new TlsProtocolException(TlsAlertException.HANDSHAKE_FAILURE,
                    "the TLS 1.2 server sent no extensions - it supports neither the extended "
                            + "master secret (RFC 7627) nor secure renegotiation (RFC 5746), "
                            + "and this client requires both");
        }
        StrictExtensions.list(serverHello, extensionsField,
                (int) (serverHello.byteSize() - extensionsField), "the ServerHello",
                (type, at, length) -> {
                    if (type == ClientHello.EXTENSION_EXTENDED_MASTER_SECRET) {
                        if (length != 0) {
                            throw StrictExtensions.decodeError("an extended_master_secret of "
                                    + length + " bytes");
                        }
                        seen[0] = true;
                    } else if (type == ClientHello.EXTENSION_RENEGOTIATION_INFO) {
                        // An initial handshake: an empty renegotiated_connection.
                        if (length != 1 || serverHello.get(ValueLayout.JAVA_BYTE, at) != 0) {
                            throw new TlsProtocolException(TlsAlertException.HANDSHAKE_FAILURE,
                                    "a renegotiation_info that is not empty in an initial "
                                            + "handshake");
                        }
                        seen[1] = true;
                    } else if (type == ClientHello.EXTENSION_EC_POINT_FORMATS) {
                        int count = length < 1 ? -1 : serverHello.get(ValueLayout.JAVA_BYTE, at) & 0xff;
                        if (count < 1 || count != length - 1) {
                            throw StrictExtensions.decodeError("a malformed ec_point_formats");
                        }
                        boolean uncompressed = false;
                        for (int i = 0; i < count; i++) {
                            uncompressed |= serverHello.get(ValueLayout.JAVA_BYTE, at + 1 + i) == 0;
                        }
                        if (!uncompressed) {
                            throw new TlsProtocolException(TlsAlertException.ILLEGAL_PARAMETER,
                                    "the server's ec_point_formats leave out the uncompressed "
                                            + "form, the only one offered");
                        }
                    } else if (type == Handshake.EXTENSION_SERVER_NAME && sentServerName) {
                        if (length != 0) {
                            throw StrictExtensions.decodeError("a server_name answer that is not "
                                    + "empty");
                        }
                    } else if (type == ClientHello.EXTENSION_ALPN && alpn != null) {
                        selected[0] = alpnName(serverHello, at, length);
                    } else {
                        throw StrictExtensions.unsolicited("the ServerHello", type);
                    }
                });
        if (!seen[0] && requireExtendedMasterSecret()) {
            throw new TlsProtocolException(TlsAlertException.HANDSHAKE_FAILURE,
                    "the TLS 1.2 server does not support the extended master secret (RFC 7627); "
                            + "without it the master secret is not bound to this handshake, "
                            + "and -Dseclume.tls.requireExtendedMasterSecret=true says to refuse "
                            + "such a server");
        }
        if (!seen[1]) {
            throw new TlsProtocolException(TlsAlertException.HANDSHAKE_FAILURE,
                    "the TLS 1.2 server does not support secure renegotiation (RFC 5746)");
        }
        if (alpn != null && !alpn.equals(selected[0])) {
            throw new IOException("this client offered the application protocol \"" + alpn
                    + "\" and the server answered with "
                    + (selected[0] == null ? "none" : "\"" + selected[0] + "\"")
                    + " - carrying on would mean speaking a protocol it never agreed to");
        }
        return new HelloExtensions(selected[0], seen[0]);
    }

    private static String alpnName(MemorySegment message, long at, int size)
            throws TlsProtocolException {
        if (size < 3 || Handshake.u16(message, at) != size - 2) {
            throw StrictExtensions.decodeError("a malformed ALPN answer");
        }
        int nameLength = message.get(ValueLayout.JAVA_BYTE, at + 2) & 0xff;
        if (nameLength == 0 || nameLength != size - 3) {
            throw StrictExtensions.decodeError("an ALPN answer that is not exactly one protocol "
                    + "name");
        }
        StringBuilder name = new StringBuilder(nameLength);
        for (int i = 0; i < nameLength; i++) {
            name.append((char) (message.get(ValueLayout.JAVA_BYTE, at + 3 + i) & 0xff));
        }
        return name.toString();
    }

    /** Which message of the server's flight is due. */
    private enum Expect {
        CERTIFICATE("Certificate"),
        SERVER_KEY_EXCHANGE("ServerKeyExchange"),
        REQUEST_OR_DONE("CertificateRequest or ServerHelloDone"),
        DONE("ServerHelloDone"),
        NOTHING("nothing more");

        private final String wanted;

        Expect(String wanted) {
            this.wanted = wanted;
        }
    }

    /**
     * Runs the rest of a TLS 1.2 handshake, from the server's Certificate to
     * its Finished.
     *
     * @param flight       the server's plaintext handshake bytes, with the
     *                     ServerHello already taken off the front; whatever
     *                     else its record held is still in there
     * @param transcript   holding ClientHello and ServerHello
     * @param clientRandom our random
     * @param serverRandom the server's
     * @param handshakeLog every handshake message so far in order, when a
     *                     client certificate may have to be proved; else null
     */
    static Outcome finish(RecordStream records, HandshakeReassembler flight,
            TranscriptHash transcript, Suite suite, MemorySegment clientRandom,
            MemorySegment serverRandom, String host,
            CertificateTrust trust, ClientIdentity identity, List<X509Certificate> chain,
            ByteArrayOutputStream handshakeLog, boolean extendedMasterSecret, Arena arena)
            throws IOException {
        HashAlgorithm hash = suite.hash();
        MemorySegment[] serverPoint = {null};
        Expect[] expect = {Expect.CERTIFICATE};
        CertificateRequest[] request = {null};
        boolean[] signed = {false};
        IOException[] failure = {null};

        // ---- the server's flight, in the clear ------------------------------
        while (expect[0] != Expect.NOTHING) {
            flight.drain((type, at, length) -> {
                if (failure[0] != null) {
                    return;
                }
                try {
                    MemorySegment message = flight.segment();
                    long start = at - Handshake.HEADER;
                    int total = Handshake.HEADER + length;
                    Expect now = expect[0];
                    switch (type) {
                        case Handshake.CERTIFICATE -> {
                            due(now == Expect.CERTIFICATE, type, now);
                            readCertificates(message, at, length, chain);
                            requireKeyFor(suite, chain.get(0));
                            ClientHandshake.authenticate(chain, host, trust);
                            expect[0] = Expect.SERVER_KEY_EXCHANGE;
                        }
                        case SERVER_KEY_EXCHANGE -> {
                            due(now == Expect.SERVER_KEY_EXCHANGE, type, now);
                            serverPoint[0] = readServerKeyExchange(message, at, length,
                                    clientRandom, serverRandom, chain.get(0), arena);
                            signed[0] = true;
                            expect[0] = Expect.REQUEST_OR_DONE;
                        }
                        case Handshake.CERTIFICATE_REQUEST -> {
                            due(now == Expect.REQUEST_OR_DONE, type, now);
                            request[0] = CertificateRequest.read(message, at, length);
                            expect[0] = Expect.DONE;
                        }
                        case SERVER_HELLO_DONE -> {
                            due(now == Expect.REQUEST_OR_DONE || now == Expect.DONE, type, now);
                            if (length != 0) {
                                throw StrictExtensions.decodeError("a ServerHelloDone of " + length
                                        + " bytes");
                            }
                            expect[0] = Expect.NOTHING;
                        }
                        default -> throw new TlsProtocolException(
                                TlsAlertException.UNEXPECTED_MESSAGE,
                                "the server sent " + messageName(type) + " where "
                                        + now.wanted + " was due");
                    }
                    transcript.update(message, start, total);
                    log(handshakeLog, message, start, total);
                } catch (IOException e) {
                    failure[0] = e;
                }
            });
            if (failure[0] != null) {
                throw failure[0];
            }
            if (expect[0] == Expect.NOTHING) {
                break;
            }
            RecordStream.Incoming record = records.next();
            if (record.contentType() != 22) {
                throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                        "a record of type " + record.contentType() + " arrived during the "
                                + "server's handshake flight, where " + expect[0].wanted
                                + " was due");
            }
            flight.appendFromPeer(record.data(), record.offset(), record.length());
        }
        if (flight.buffered() > 0) {
            throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                    "handshake bytes followed the ServerHelloDone before this client's turn");
        }
        ClientHandshake.requireAuthenticatedServer(chain, signed[0]);

        // ---- our flight -----------------------------------------------------
        ClientIdentity signer = request[0] == null || identity == null
                ? null : identity.forHandshake();
        if (request[0] != null) {
            if (signer != null && !request[0].accepts(signer.signatureScheme())) {
                // The server would refuse a signature it did not ask for;
                // saying so here is clearer than its handshake_failure.
                throw new IOException("the server asked for a client certificate signed with "
                        + request[0].schemes() + ", and this client's key signs with 0x"
                        + Integer.toHexString(signer.signatureScheme()));
            }
            sendCertificate(records, transcript, handshakeLog, signer, arena);
        }
        // From here on our certificate is out. A TLS 1.2 server judges it as
        // soon as it reads it, so a refusal - and the reset that swallows its
        // alert - can already meet the rest of our flight being written.
        boolean presented = signer != null;

        NativeEcdh.Group curve = NativeEcdh.Group.of(curveOf(serverPoint[0]));
        try (NativeEcdh keyExchange = NativeEcdh.generate(curve);
                SecretScope shared = SecretScope.allocate(curve.secretSize());
                SecretScope master = SecretScope.allocate(MASTER_SECRET);
                SecretScope digest = SecretScope.allocate(hash.digestLength())) {
            // A scope may be larger than asked for; every use takes exactly its length.
            MemorySegment premaster = shared.segment().asSlice(0, curve.secretSize());
            MemorySegment masterSecret = master.segment().asSlice(0, MASTER_SECRET);
            MemorySegment hashed = digest.segment().asSlice(0, hash.digestLength());
            try {
                keyExchange.derive(serverPoint[0].asSlice(2), premaster);
            } catch (IllegalArgumentException | IllegalStateException badPoint) {
                TlsProtocolException refused = new TlsProtocolException(
                        TlsAlertException.ILLEGAL_PARAMETER,
                        "the server's ECDH point was refused: " + badPoint.getMessage());
                refused.initCause(badPoint);
                throw refused;
            }
            afterCertificate(presented, () -> sendClientKeyExchange(records, transcript,
                    handshakeLog, keyExchange, arena));

            if (extendedMasterSecret) {
                // RFC 7627: the master secret from the hash of everything up to
                // and including ClientKeyExchange - not from the two randoms.
                transcript.current(hashed, 0);
                Tls12Prf.derive(hash, premaster, "extended master secret", hashed,
                        masterSecret, 0, MASTER_SECRET);
            } else {
                // RFC 5246 section 8.1, allowed only by name - see
                // requireExtendedMasterSecret.
                Tls12Prf.derive(hash, premaster, "master secret",
                        new MemorySegment[] {clientRandom, serverRandom}, masterSecret, 0,
                        MASTER_SECRET);
            }
            premaster.fill((byte) 0);

            if (signer != null) {
                // Not wrapped as a whole: a signature that fails here is this
                // client's own problem, and must not be reported as the server
                // refusing the certificate. Only the write is.
                sendCertificateVerify(records, transcript, handshakeLog, signer, arena);
            }

            RecordProtection[] keys = keyBlock(suite, masterSecret, clientRandom, serverRandom);
            RecordProtection serverKeys = keys[1];
            try {
                afterCertificate(presented, records::writeChangeCipherSpec);
                records.writeWith(keys[0]);

                transcript.current(hashed, 0);
                MemorySegment finished = arena.allocate(Handshake.HEADER + VERIFY_DATA);
                finished.set(ValueLayout.JAVA_BYTE, 0, (byte) Handshake.FINISHED);
                finished.set(ValueLayout.JAVA_BYTE, 3, (byte) VERIFY_DATA);
                Tls12Prf.derive(hash, masterSecret, "client finished", hashed,
                        finished, Handshake.HEADER, VERIFY_DATA);
                afterCertificate(presented, () -> records.write((byte) 22, finished, 0,
                        Handshake.HEADER + VERIFY_DATA));
                transcript.update(finished, 0, Handshake.HEADER + VERIFY_DATA);

                // ---- the server's ChangeCipherSpec and Finished ----------------
                RecordStream.Incoming change;
                try {
                    change = records.next();
                } catch (TlsAlertException alert) {
                    throw alert;
                } catch (IOException gone) {
                    throw ClientHandshake.refusedAfterCertificate(gone, presented);
                }
                if (change.contentType() != 20) {
                    throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                            "the server answered our Finished with a record of type "
                                    + change.contentType() + " where ChangeCipherSpec was due");
                }
                records.readWith(serverKeys);
                serverKeys = null;

                // The Finished may come in as many records as the server likes
                // (RFC 5246 section 6.2.1 lets it fragment any handshake message),
                // but it is the only thing under the new keys, and nothing may
                // follow it in the handshake protocol.
                MemorySegment finishedMessage;
                try (HandshakeReassembler finishedFlight = new HandshakeReassembler(
                        Handshake.HEADER + VERIFY_DATA)) {
                    while (finishedFlight.firstComplete() < 0) {
                        RecordStream.Incoming record = records.next();
                        if (record.contentType() != 22) {
                            throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                                    "a record of type " + record.contentType() + " arrived "
                                            + "where the server's Finished was due");
                        }
                        if (finishedFlight.buffered() + record.length()
                                > Handshake.HEADER + VERIFY_DATA) {
                            throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                                    "more handshake bytes under the server's new keys than its "
                                            + "Finished");
                        }
                        finishedFlight.appendFromPeer(record.data(), record.offset(), record.length());
                        if (finishedFlight.buffered() >= Handshake.HEADER
                                && (Handshake.type(finishedFlight.segment(), 0) != Handshake.FINISHED
                                        || Handshake.length(finishedFlight.segment(), 0)
                                                != VERIFY_DATA)) {
                            throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                                    "the server's first handshake message under its new keys is "
                                            + "not a Finished of " + VERIFY_DATA + " bytes");
                        }
                    }
                    finishedMessage = arena.allocate(Handshake.HEADER + VERIFY_DATA);
                    MemorySegment.copy(finishedFlight.segment(), 0, finishedMessage, 0,
                            Handshake.HEADER + VERIFY_DATA);
                }
                transcript.current(hashed, 0);
                MemorySegment expected = arena.allocate(VERIFY_DATA);
                try {
                    Tls12Prf.derive(hash, masterSecret, "server finished", hashed, expected, 0,
                            VERIFY_DATA);
                    if (!ConstantTime.equals(expected, 0, finishedMessage, Handshake.HEADER,
                            VERIFY_DATA)) {
                        throw new TlsProtocolException(TlsAlertException.DECRYPT_ERROR,
                                "the server's Finished does not match the handshake we saw - "
                                        + "somebody changed a message in flight");
                    }
                } finally {
                    expected.fill((byte) 0);
                }
            } finally {
                if (serverKeys != null) {
                    serverKeys.close();
                }
            }
        }
        return new Outcome(suite.name(), presented);
    }

    /**
     * The key block (RFC 5246 section 6.3), for AES-GCM: two keys and two
     * four-byte salts, no MAC keys. Taken straight into the two directions'
     * protections and wiped.
     *
     * @return the client's write protection, then the server's
     */
    private static RecordProtection[] keyBlock(Suite suite, MemorySegment master,
            MemorySegment clientRandom, MemorySegment serverRandom) {
        int keyLength = suite.keyLength();
        int length = 2 * keyLength + 2 * SALT;
        try (SecretScope block = SecretScope.allocate(length)) {
            MemorySegment bytes = block.segment().asSlice(0, length);
            Tls12Prf.derive(suite.hash(), master, "key expansion",
                    new MemorySegment[] {serverRandom, clientRandom}, bytes, 0, length);
            RecordProtection client = RecordProtection.forTls12(suite.hash(), bytes, 0,
                    keyLength, 2L * keyLength);
            RecordProtection server;
            try {
                server = RecordProtection.forTls12(suite.hash(), bytes, keyLength, keyLength,
                        2L * keyLength + SALT);
            } catch (RuntimeException | Error e) {
                client.close();
                throw e;
            }
            bytes.fill((byte) 0);
            return new RecordProtection[] {client, server};
        }
    }

    /**
     * The certificate's key has to be the kind the suite authenticates with.
     * The ECDHE_ECDSA suites carry EdDSA certificates as well (RFC 8422,
     * section 5.1); an RSASSA-PSS key is an RSA key to the RSA suites.
     */
    private static void requireKeyFor(Suite suite, X509Certificate leaf)
            throws TlsProtocolException {
        boolean ok = suite.ecdsa()
                ? leaf.getPublicKey() instanceof ECPublicKey
                        || leaf.getPublicKey() instanceof java.security.interfaces.EdECPublicKey
                : leaf.getPublicKey() instanceof RSAPublicKey;
        if (!ok) {
            throw new TlsProtocolException(TlsAlertException.HANDSHAKE_FAILURE,
                    "the server chose " + suite.name() + " with a "
                            + leaf.getPublicKey().getAlgorithm() + " certificate");
        }
    }

    /**
     * The TLS 1.2 Certificate message: a list of DER certificates, each with a
     * three-byte length, filling the message exactly - no request context and
     * no per-certificate extensions, unlike TLS 1.3's.
     */
    private static void readCertificates(MemorySegment message, long body, int length,
            List<X509Certificate> chain) throws IOException {
        if (length < 3) {
            throw StrictExtensions.decodeError("a Certificate message of " + length + " bytes");
        }
        int listLength = u24(message, body);
        if (listLength != length - 3) {
            throw StrictExtensions.decodeError("the certificate list says " + listLength
                    + " bytes and the message has " + (length - 3));
        }
        long at = body + 3;
        long end = body + length;
        while (at < end) {
            if (end - at < 3) {
                throw StrictExtensions.decodeError("a certificate entry cut short");
            }
            int size = u24(message, at);
            at += 3;
            if (size == 0 || at + size > end) {
                throw StrictExtensions.decodeError("a certificate of " + size + " bytes in a list "
                        + "with " + (end - at) + " left");
            }
            if (chain.size() == ClientHandshake.MOST_CERTIFICATES) {
                throw ClientHandshake.tooManyCertificates();
            }
            try {
                chain.add(Certificates.parse(message, at, size));
            } catch (CertificateException e) {
                throw ClientHandshake.badCertificate(e);
            }
            at += size;
        }
        if (chain.isEmpty()) {
            throw new TlsProtocolException(TlsAlertException.DECODE_ERROR,
                    "the server sent an empty certificate list");
        }
    }

    /**
     * ServerKeyExchange for ECDHE (RFC 4492 section 5.4, RFC 8422): a named
     * curve - X25519, P-256 or P-384 - the server's key, and a signature over
     * both randoms and those parameters, verified here against the
     * certificate's key, so that the key is the server's and not someone's in
     * between.
     *
     * @return the curve's id in the first two bytes, then the server's public
     *         key - in native memory, for the key exchange
     */
    private static MemorySegment readServerKeyExchange(MemorySegment message, long body,
            int length, MemorySegment clientRandom, MemorySegment serverRandom,
            X509Certificate leaf, Arena arena) throws IOException {
        if (length < 4 + 1 + 4) {
            throw StrictExtensions.decodeError("a ServerKeyExchange of " + length + " bytes");
        }
        int curveType = message.get(ValueLayout.JAVA_BYTE, body) & 0xff;
        int curve = Handshake.u16(message, body + 1);
        NativeEcdh.Group group = NativeEcdh.Group.of(curve);
        if (curveType != NAMED_CURVE || group == null) {
            throw new TlsProtocolException(TlsAlertException.HANDSHAKE_FAILURE,
                    "the server's ServerKeyExchange names "
                            + (curveType != NAMED_CURVE ? "explicit curve parameters"
                                    : "curve 0x" + Integer.toHexString(curve))
                            + "; this client offered X25519, P-256 and P-384");
        }
        int pointLength = message.get(ValueLayout.JAVA_BYTE, body + 3) & 0xff;
        if (pointLength != group.publicSize() || group != NativeEcdh.Group.X25519
                && message.get(ValueLayout.JAVA_BYTE, body + 4) != 4) {
            throw new TlsProtocolException(TlsAlertException.ILLEGAL_PARAMETER,
                    "the server's " + group + " key is not " + group.publicSize() + " bytes"
                            + (group == NativeEcdh.Group.X25519 ? "" : " in uncompressed form"));
        }
        int paramsLength = 4 + pointLength;
        long signatureAt = body + paramsLength;
        if (length < paramsLength + 4) {
            throw StrictExtensions.decodeError("a ServerKeyExchange without its signature");
        }
        int scheme = Handshake.u16(message, signatureAt);
        int signatureLength = Handshake.u16(message, signatureAt + 2);
        if (paramsLength + 4 + signatureLength != length) {
            throw StrictExtensions.decodeError("the ServerKeyExchange signature does not fill "
                    + "the message");
        }
        byte[] signed = new byte[32 + 32 + paramsLength];
        MemorySegment.copy(clientRandom, ValueLayout.JAVA_BYTE, 0, signed, 0, 32);
        MemorySegment.copy(serverRandom, ValueLayout.JAVA_BYTE, 0, signed, 32, 32);
        MemorySegment.copy(message, ValueLayout.JAVA_BYTE, body, signed, 64, paramsLength);
        byte[] signature = message.asSlice(signatureAt + 4, signatureLength)
                .toArray(ValueLayout.JAVA_BYTE);
        if (!HandshakeSignature.verifyTls12(leaf.getPublicKey(), scheme, signed, signature)) {
            throw new TlsProtocolException(TlsAlertException.DECRYPT_ERROR,
                    "the server's ServerKeyExchange does not verify against its own "
                            + "certificate (scheme 0x" + Integer.toHexString(scheme) + ")");
        }
        MemorySegment point = arena.allocate(2L + group.publicSize());
        point.set(ValueLayout.JAVA_BYTE, 0, (byte) (curve >>> 8));
        point.set(ValueLayout.JAVA_BYTE, 1, (byte) curve);
        MemorySegment.copy(message, body + 4, point, 2, group.publicSize());
        return point;
    }

    /** The curve id {@link #readServerKeyExchange} put in front of the key. */
    private static int curveOf(MemorySegment point) {
        return Handshake.u16(point, 0);
    }

    /** A TLS 1.2 CertificateRequest (RFC 5246 section 7.4.4), read strictly. */
    private record CertificateRequest(List<Integer> schemes) {

        static CertificateRequest read(MemorySegment message, long body, int length)
                throws TlsProtocolException {
            if (length < 1) {
                throw StrictExtensions.decodeError("an empty CertificateRequest");
            }
            int types = message.get(ValueLayout.JAVA_BYTE, body) & 0xff;
            long at = body + 1 + types;
            long end = body + length;
            if (types == 0 || at + 2 > end) {
                throw StrictExtensions.decodeError("a CertificateRequest without certificate "
                        + "types or signature algorithms");
            }
            int schemesLength = Handshake.u16(message, at);
            at += 2;
            if (schemesLength == 0 || schemesLength % 2 != 0 || at + schemesLength + 2 > end) {
                throw StrictExtensions.decodeError("a malformed signature algorithm list in the "
                        + "CertificateRequest");
            }
            List<Integer> schemes = new ArrayList<>();
            for (int i = 0; i < schemesLength; i += 2) {
                schemes.add(Handshake.u16(message, at + i));
            }
            at += schemesLength;
            int authorities = Handshake.u16(message, at);
            if (at + 2 + authorities != end) {
                throw StrictExtensions.decodeError("the CertificateRequest's authorities do not "
                        + "fill the message");
            }
            return new CertificateRequest(List.copyOf(schemes));
        }

        boolean accepts(int scheme) {
            return schemes.contains(scheme);
        }
    }

    /** One write of our flight. */
    interface FlightWrite {
        void run() throws IOException;
    }

    /**
     * A write after our certificate went out: the connection failing there is
     * most likely the server refusing the certificate, and is named so - see
     * {@link ClientHandshake#refusedAfterCertificate}. An alert that did
     * arrive says it better and is passed on as it is.
     */
    static void afterCertificate(boolean presented, FlightWrite write) throws IOException {
        try {
            write.run();
        } catch (TlsAlertException alert) {
            throw alert;
        } catch (IOException gone) {
            throw ClientHandshake.refusedAfterCertificate(gone, presented);
        }
    }

    private static void sendCertificate(RecordStream records, TranscriptHash transcript,
            ByteArrayOutputStream log, ClientIdentity identity, Arena arena) throws IOException {
        List<byte[]> chain = identity == null ? List.of() : identity.chain();
        int listLength = 0;
        for (byte[] certificate : chain) {
            listLength += 3 + certificate.length;
        }
        int length = Handshake.HEADER + 3 + listLength;
        MemorySegment message = arena.allocate(length);
        header(message, Handshake.CERTIFICATE, 3 + listLength);
        putU24(message, Handshake.HEADER, listLength);
        long at = Handshake.HEADER + 3;
        for (byte[] certificate : chain) {
            putU24(message, at, certificate.length);
            MemorySegment.copy(certificate, 0, message, ValueLayout.JAVA_BYTE, at + 3,
                    certificate.length);
            at += 3 + certificate.length;
        }
        records.write((byte) 22, message, 0, length);
        transcript.update(message, 0, length);
        log(log, message, 0, length);
    }

    private static void sendClientKeyExchange(RecordStream records, TranscriptHash transcript,
            ByteArrayOutputStream log, NativeEcdh keyExchange, Arena arena) throws IOException {
        int size = keyExchange.group().publicSize();
        int length = Handshake.HEADER + 1 + size;
        MemorySegment message = arena.allocate(length);
        header(message, CLIENT_KEY_EXCHANGE, 1 + size);
        message.set(ValueLayout.JAVA_BYTE, Handshake.HEADER, (byte) size);
        keyExchange.publicKey(message.asSlice(Handshake.HEADER + 1, size));
        records.write((byte) 22, message, 0, length);
        transcript.update(message, 0, length);
        log(log, message, 0, length);
    }

    /**
     * CertificateVerify in TLS 1.2 signs the handshake messages themselves -
     * everything sent and received so far - with the hash the scheme names.
     */
    private static void sendCertificateVerify(RecordStream records, TranscriptHash transcript,
            ByteArrayOutputStream log, ClientIdentity identity, Arena arena) throws IOException {
        byte[] signature;
        try {
            signature = identity.sign(log.toByteArray());
        } catch (RuntimeException e) {
            throw new IOException("signing the client CertificateVerify failed: "
                    + e.getMessage(), e);
        }
        MemorySegment message = arena.allocate(Handshake.HEADER + 4L + signature.length);
        int length = CertificateVerifyMessage.write(message, identity.signatureScheme(), signature);
        afterCertificate(true, () -> records.write((byte) 22, message, 0, length));
        transcript.update(message, 0, length);
        log(log, message, 0, length);
    }

    /**
     * A HelloRequest after the handshake - the server asking to renegotiate.
     * This client never does; RFC 5746 lets it say so with a warning and carry
     * on.
     */
    static boolean isHelloRequest(int type) {
        return type == HELLO_REQUEST;
    }

    private static void due(boolean inOrder, int type, Expect expected)
            throws TlsProtocolException {
        if (!inOrder) {
            throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                    "the server sent " + messageName(type) + " where " + expected.wanted
                            + " was due");
        }
    }

    private static String messageName(int type) {
        return switch (type) {
            case Handshake.CERTIFICATE -> "Certificate";
            case SERVER_KEY_EXCHANGE -> "ServerKeyExchange";
            case Handshake.CERTIFICATE_REQUEST -> "CertificateRequest";
            case SERVER_HELLO_DONE -> "ServerHelloDone";
            case Handshake.NEW_SESSION_TICKET -> "NewSessionTicket";
            case Handshake.FINISHED -> "Finished";
            default -> "handshake message " + type;
        };
    }

    private static void log(ByteArrayOutputStream log, MemorySegment message, long start,
            int length) {
        if (log != null) {
            log.writeBytes(message.asSlice(start, length).toArray(ValueLayout.JAVA_BYTE));
        }
    }

    private static void header(MemorySegment message, int type, int length) {
        message.set(ValueLayout.JAVA_BYTE, 0, (byte) type);
        putU24(message, 1, length);
    }

    private static void putU24(MemorySegment out, long at, int value) {
        out.set(ValueLayout.JAVA_BYTE, at, (byte) (value >>> 16));
        out.set(ValueLayout.JAVA_BYTE, at + 1, (byte) (value >>> 8));
        out.set(ValueLayout.JAVA_BYTE, at + 2, (byte) value);
    }

    private static int u24(MemorySegment data, long at) {
        return ((data.get(ValueLayout.JAVA_BYTE, at) & 0xff) << 16)
                | ((data.get(ValueLayout.JAVA_BYTE, at + 1) & 0xff) << 8)
                | (data.get(ValueLayout.JAVA_BYTE, at + 2) & 0xff);
    }
}
