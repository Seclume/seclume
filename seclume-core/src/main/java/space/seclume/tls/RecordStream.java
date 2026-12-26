package space.seclume.tls;

import java.io.EOFException;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;

import space.seclume.internal.Transport;

/**
 * Records on and off the wire, with whatever protection is currently in
 * force - the one place that knows whether bytes are still in the clear.
 *
 * <p>A TLS connection changes keys twice while it is being set up (plaintext,
 * then handshake keys, then application keys) and possibly again later on a
 * KeyUpdate. Every one of those switches is a place to send a record under
 * the wrong key, which the peer answers with {@code bad_record_mac} and no
 * further explanation. Keeping the current pair of {@link RecordProtection}s
 * in one object, with the switch as a method call, is what makes that hard
 * to get wrong - the handshake and the finished connection then share this
 * rather than each doing their own framing.
 *
 * <p>Three shapes it hides from its callers:
 *
 * <ul>
 *   <li><b>ChangeCipherSpec is swallowed.</b> TLS 1.3 has no such thing; the
 *       record exists only so that middleboxes watching for a TLS 1.2
 *       handshake see what they expect. It is not encrypted even after
 *       encryption starts, and it is not part of the transcript, so it is
 *       dropped before anything else looks at it;
 *   <li><b>the real content type lives inside the encryption.</b> Every
 *       protected record claims to be {@code application_data} on the wire,
 *       so what a caller gets back is the type from inside, not the header;
 *   <li><b>an alert is raised rather than returned.</b> A caller that has to
 *       remember to check for one will eventually not, and the failure then
 *       looks like a protocol bug instead of the peer's stated reason.
 * </ul>
 *
 * <p><b>TLS 1.2</b> ({@link #tls12()}) changes the first two. ChangeCipherSpec
 * is the signal that the peer's keys change, so the one it may send is handed
 * to the handshake instead of swallowed; and the content type is the header's,
 * since TLS 1.2 does not hide it.
 */
final class RecordStream implements AutoCloseable {

    /** A protected record may exceed the plaintext limit by a tag and the inner type. */
    static final int MAX_CIPHERTEXT = (1 << 14) + 256;
    /** RFC 5246 section 6.2.3: TLS 1.2 allows 2048 bytes of expansion. */
    static final int MAX_CIPHERTEXT_12 = (1 << 14) + 2048;
    static final int MAX_PLAINTEXT = 1 << 14;

    /** What one record turned out to carry. */
    record Incoming(int contentType, MemorySegment data, long offset, int length) {
    }

    /**
     * Not final: when a connection's socket is rebuilt beneath it - a move
     * within one process - this is the reference that would otherwise keep
     * reading through the closed descriptor.
     */
    private Transport transport;
    private final Arena arena = Arena.ofShared();
    private final MemorySegment incoming;
    private final MemorySegment opened;
    private final MemorySegment outgoing;
    private RecordProtection reading;
    private RecordProtection writing;
    private boolean firstRecord = true;
    private boolean established;
    private int changeCipherSpecs;
    /**
     * How much of {@link #opened} the last record's plaintext took. What a
     * server sends back can be a secret - a fetched password, a data key - so
     * it is wiped once read ({@link #wipeOpened}), before the next record is
     * opened over it, and on close; otherwise a shorter record leaves the tail
     * of a longer one behind, and the last one stays until the memory is reused.
     */
    private int openedLength;

    RecordStream(Transport transport) {
        this.transport = transport;
        this.incoming = arena.allocate(RecordProtection.HEADER + MAX_CIPHERTEXT_12);
        this.opened = transport.carriesSecrets()
                ? space.seclume.internal.SecretMemoryArena.scratch(arena, MAX_CIPHERTEXT)
                : arena.allocate(MAX_CIPHERTEXT);
        this.outgoing = arena.allocate(RecordProtection.HEADER + MAX_CIPHERTEXT);
    }

    /** Whether the records follow TLS 1.2's rules rather than TLS 1.3's. */
    private boolean tls12;
    /** A HelloRetryRequest came: the server may send a second compatibility ChangeCipherSpec. */
    private boolean helloRetried;

    /** The server sent a HelloRetryRequest - see {@link #helloRetried}. */
    void helloRetried() {
        helloRetried = true;
    }

    /** The server chose TLS 1.2: ChangeCipherSpec matters, the type is in the clear. */
    void tls12() {
        tls12 = true;
    }

    boolean isTls12() {
        return tls12;
    }

    /** Takes over the keys for one direction; the old ones are closed. */
    void readWith(RecordProtection protection) {
        if (reading != null) {
            reading.close();
        }
        reading = protection;
    }

    void writeWith(RecordProtection protection) {
        if (writing != null) {
            writing.close();
        }
        writing = protection;
    }

    /** The handshake is over: from now on a ChangeCipherSpec is a protocol error. */
    void established() {
        established = true;
    }

    /** The transport the records travel over. */
    Transport transport() {
        return transport;
    }

    /** Puts a different transport underneath, keeping both keys as they are. */
    void replaceTransport(Transport replacement) {
        this.transport = replacement;
    }

    RecordProtection readProtection() {
        return reading;
    }

    RecordProtection writeProtection() {
        return writing;
    }

    /**
     * The next record that carries something, opened if it was protected.
     *
     * <p>The returned view is only valid until the next call - it points into
     * this object's own buffer, which is the point: a record is read, used
     * and forgotten without a copy.
     */
    Incoming next() throws IOException {
        wipeOpened();
        while (true) {
            readUpTo(0, RecordProtection.HEADER);
            int type = byteAt(incoming, 0);
            int length = (byteAt(incoming, 3) << 8) | byteAt(incoming, 4);
            if (length > (reading == null ? MAX_PLAINTEXT
                    : tls12 ? MAX_CIPHERTEXT_12 : MAX_CIPHERTEXT)) {
                throw new TlsProtocolException(TlsAlertException.RECORD_OVERFLOW,
                        "a record announced " + length + " bytes, more than TLS allows");
            }
            readUpTo(RecordProtection.HEADER, length);
            arrived = 0;

            if (type == 20 && tls12) {
                // TLS 1.2: the peer's keys change after this one-byte record,
                // once per handshake and never afterwards. The handshake that
                // has to switch them is the one that gets it.
                if (established || reading != null || length != 1
                        || byteAt(incoming, RecordProtection.HEADER) != 1
                        || ++changeCipherSpecs > 1) {
                    throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                            "a ChangeCipherSpec where TLS 1.2 allows none");
                }
                return new Incoming(type, incoming, RecordProtection.HEADER, length);
            }
            if (type == 20) {
                // ChangeCipherSpec: legacy noise, never in the transcript - but
                // RFC 8446 section 5 allows exactly the one-byte 0x01 during the
                // handshake and nothing else. Skipped without a limit, a peer
                // could keep a reader looping on them for as long as it liked:
                // one per server hello, so a second only after a HelloRetryRequest.
                if (established || length != 1 || byteAt(incoming, RecordProtection.HEADER) != 1
                        || ++changeCipherSpecs > (helloRetried ? 2 : 1)) {
                    throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                            "a ChangeCipherSpec record where TLS 1.3 allows none");
                }
                continue;
            }
            if (reading == null) {
                if (type == 21) {
                    throw alert(incoming, RecordProtection.HEADER, length);
                }
                if (length == 0) {
                    // RFC 8446 section 5.1: no zero-length fragments of a
                    // handshake message (found by TLS-Anvil, 27.09.2026).
                    throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                            "an empty record of type " + type);
                }
                return new Incoming(type, incoming, RecordProtection.HEADER, length);
            }
            if (tls12) {
                return openTls12(type, length);
            }
            if (type != 23) {
                throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                        "a record of type " + type + " arrived after encryption started, where "
                                + "only application_data may appear");
            }
            if (length - 16 > MAX_PLAINTEXT + 1) {
                // RFC 8446 section 5.4: TLSInnerPlaintext - content, type and
                // padding - is at most 2^14 + 1 bytes. The ciphertext limit
                // alone lets 255 more through.
                throw new TlsProtocolException(TlsAlertException.RECORD_OVERFLOW,
                        "an encrypted record holds " + (length - 16) + " bytes of content and "
                                + "padding, more than 2^14 + 1");
            }
            if (reading.usedUp()) {
                throw new IOException("the peer's record sequence number would wrap round - "
                        + "RFC 8446 section 5.3 ends the connection here");
            }
            RecordProtection.Opened result =
                    reading.open(incoming, 0, RecordProtection.HEADER + length, opened, 0);
            if (result == null) {
                throw new TlsProtocolException(TlsAlertException.BAD_RECORD_MAC,
                        "a record did not authenticate - the key, the sequence number or the "
                                + "bytes themselves are wrong");
            }
            openedLength = result.length();
            if (result.contentType() == 21) {
                throw alert(opened, 0, result.length());
            }
            if (result.length() == 0 && result.contentType() != RecordProtection.APPLICATION_DATA) {
                throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                        "an empty record of type " + result.contentType());
            }
            return new Incoming(result.contentType(), opened, 0, result.length());
        }
    }

    /**
     * A TLS 1.2 record under keys: the type is the header's, and an empty
     * record is allowed only for application data (RFC 5246 section 6.2.1).
     */
    private Incoming openTls12(int type, int length) throws IOException {
        if (type != 21 && type != 22 && type != 23) {
            throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                    "a record of type " + type + " arrived after encryption started");
        }
        if (reading.usedUp()) {
            throw new IOException("the peer's record sequence number would wrap round - "
                    + "the connection ends here");
        }
        RecordProtection.Opened result;
        try {
            result = reading.open(incoming, 0, RecordProtection.HEADER + length, opened, 0);
        } catch (IllegalArgumentException tooLong) {
            throw new TlsProtocolException(TlsAlertException.RECORD_OVERFLOW,
                    "an encrypted record holds more than 2^14 bytes of content");
        }
        if (result == null) {
            throw new TlsProtocolException(TlsAlertException.BAD_RECORD_MAC,
                    "a record did not authenticate - the key, the sequence number or the "
                            + "bytes themselves are wrong");
        }
        openedLength = result.length();
        if (result.contentType() == 21) {
            throw alert(opened, 0, result.length());
        }
        if (result.length() == 0 && result.contentType() != RecordProtection.APPLICATION_DATA) {
            throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                    "an empty record of type " + result.contentType());
        }
        return new Incoming(result.contentType(), opened, 0, result.length());
    }

    /**
     * Zeroes the plaintext of the last record opened - for the caller that has
     * taken all of it, and before the next one. The {@link Incoming} it was
     * returned in is not to be read afterwards.
     */
    void wipeOpened() {
        if (openedLength > 0) {
            opened.asSlice(0, openedLength).fill((byte) 0);
            openedLength = 0;
        }
    }

    /**
     * Writes one record, protected if keys are in force. A handshake message
     * longer than a record is split over several (RFC 8446 section 5.1) - a
     * second ClientHello with a long cookie, a client chain of several large
     * certificates; anything else is split by the caller.
     */
    void write(byte contentType, MemorySegment data, long offset, int length) throws IOException {
        if (contentType == 22 && length > MAX_PLAINTEXT) {
            for (int at = 0; at < length; at += MAX_PLAINTEXT) {
                write(contentType, data, offset + at, Math.min(MAX_PLAINTEXT, length - at));
            }
            return;
        }
        if (length > MAX_PLAINTEXT) {
            throw new IllegalArgumentException("a record holds at most " + MAX_PLAINTEXT
                    + " bytes, not " + length);
        }
        int total;
        if (writing == null) {
            outgoing.set(ValueLayout.JAVA_BYTE, 0, contentType);
            outgoing.set(ValueLayout.JAVA_BYTE, 1, (byte) 0x03);
            // The very first record says TLS 1.0 and every later one TLS 1.2, both lies
            // the specification requires so that old middleboxes recognise the shape.
            outgoing.set(ValueLayout.JAVA_BYTE, 2, (byte) (firstRecord ? 0x01 : 0x03));
            outgoing.set(ValueLayout.JAVA_BYTE, 3, (byte) (length >>> 8));
            outgoing.set(ValueLayout.JAVA_BYTE, 4, (byte) length);
            MemorySegment.copy(data, offset, outgoing, RecordProtection.HEADER, length);
            total = RecordProtection.HEADER + length;
        } else {
            if (writing.usedUp()) {
                throw new IOException("this side's record sequence number would wrap round - "
                        + "RFC 8446 section 5.3 ends the connection here");
            }
            total = writing.seal(contentType, data, offset, length, outgoing, 0);
        }
        firstRecord = false;
        writeFully(total);
    }

    /**
     * The ChangeCipherSpec a client sends for the benefit of middleboxes -
     * one byte, always in the clear, ignored by any TLS 1.3 peer.
     */
    void writeChangeCipherSpec() throws IOException {
        MemorySegment one = outgoing.asSlice(RecordProtection.HEADER + MAX_CIPHERTEXT - 1, 1);
        one.set(ValueLayout.JAVA_BYTE, 0, (byte) 1);
        RecordProtection saved = writing;
        writing = null;                       // it is never encrypted, whatever else is in force
        try {
            write((byte) 20, one, 0, 1);
        } finally {
            writing = saved;
        }
    }

    /**
     * Tells the peer why we are stopping - a fatal alert under whatever
     * protection is in force - and swallows any failure to do so. The caller
     * is already on its way out with the real exception; a peer that cannot
     * be told must not replace that with "broken pipe".
     */
    void abort(int description) {
        try (Arena scratch = Arena.ofConfined()) {
            MemorySegment alert = scratch.allocate(2);
            alert.set(ValueLayout.JAVA_BYTE, 0, (byte) TlsAlertException.FATAL);
            alert.set(ValueLayout.JAVA_BYTE, 1, (byte) description);
            write((byte) 21, alert, 0, 2);
        } catch (IOException | RuntimeException ignored) {
            // best effort: the connection is being closed either way
        }
    }

    private TlsAlertException alert(MemorySegment data, long offset, int length) {
        if (length < 2) {
            return new TlsAlertException(TlsAlertException.FATAL, -1);
        }
        return new TlsAlertException(byteAt(data, offset), byteAt(data, offset + 1));
    }

    /**
     * How much of the record being read has arrived. Kept here, so that a transport that gives
     * up waiting without ending the connection - a client's SO_TIMEOUT - loses nothing: the
     * next read goes on in the middle of it.
     */
    private int arrived;

    /** Whether a record has begun to arrive and is not here whole. */
    boolean betweenRecords() {
        return arrived == 0;
    }

    /** Reads until {@code count} bytes are here behind the first {@code from} of the record. */
    private void readUpTo(int from, int count) throws IOException {
        if (arrived >= from + count) { // mutation-equivalent: (> for >=) with exactly all of it here the loop has nothing to read
            return;
        }
        ByteBuffer buffer = incoming.asByteBuffer().position(arrived).limit(from + count);
        while (buffer.hasRemaining()) {
            int read = transport.read(buffer);
            if (read < 0) {
                throw new EOFException("the connection ended in the middle of a TLS record - "
                        + count + " bytes were expected, " + (arrived - from) + " arrived");
            }
            arrived += read;
        }
    }

    private void writeFully(int count) throws IOException {
        ByteBuffer buffer = outgoing.asByteBuffer().position(0).limit(count);
        while (buffer.hasRemaining()) {
            transport.write(buffer);
        }
    }

    private static int byteAt(MemorySegment data, long offset) {
        return data.get(ValueLayout.JAVA_BYTE, offset) & 0xff;
    }

    @Override
    public void close() {
        if (reading != null) {
            reading.close();
            reading = null;
        }
        if (writing != null) {
            writing.close();
            writing = null;
        }
        wipeOpened();
        arena.close();
    }
}
