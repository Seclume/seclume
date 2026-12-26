package space.seclume.tls;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;

import space.seclume.crypto.HashAlgorithm;
import space.seclume.internal.Transport;

/**
 * A finished TLS connection: bytes in, bytes out, encryption in between.
 *
 * <p>It is a {@link Transport} on purpose. That is the interface every
 * driver in this project already reads and writes through, so an encrypted
 * connection is not a special case anywhere above it - the same PostgreSQL
 * or Oracle code runs over a socket or over this without knowing which.
 *
 * <p><b>What it deals with that a plain socket does not.</b> A TLS 1.3 peer
 * may send handshake messages long after the handshake: OpenSSL servers
 * routinely send session tickets a moment after Finished, and either side
 * may ask to change keys. Those arrive interleaved with real data on the
 * same connection, and a reader that returned them as application bytes
 * would hand a driver protocol garbage at a random moment - the kind of
 * fault that shows up once a week under load and never in a test. They are
 * handled here instead:
 *
 * <ul>
 *   <li><b>NewSessionTicket</b> is dropped. Nothing here resumes sessions
 *       yet, and holding a ticket we will not use only keeps material alive;
 *   <li><b>KeyUpdate</b> rotates the reading keys, and when the peer asks
 *       for one in return, ours are rotated and a KeyUpdate sent back. The
 *       sequence number restarting at zero is part of that, and getting it
 *       wrong would look like a working connection until the first record
 *       after the switch;
 *   <li><b>anything else is refused</b>, and so is a KeyUpdate that is not
 *       exactly one byte of 0 or 1, or that does not end its record: the
 *       peer is told why ({@code unexpected_message} or
 *       {@code illegal_parameter}) and the connection is closed. Dropping
 *       an unknown message quietly would mean reading on in a state nobody
 *       agreed to.
 * </ul>
 *
 * <p>Both traffic secrets stay off-heap for the life of the connection, in
 * the {@link RecordProtection}s this owns - which is the whole reason this
 * class exists rather than an {@code SSLEngine}.
 */
public final class TlsConnection implements Transport {

    private static final int NEW_SESSION_TICKET = Handshake.NEW_SESSION_TICKET;
    private static final int KEY_UPDATE = 24;

    /**
     * Records sent under one key before this side changes it on its own. RFC
     * 8446 section 5.5 puts AES-GCM's limit at 2^24.5 full records; the peer
     * was the only one to ask for a new key, and one that never did let the
     * client go past it. TLS 1.2 has no KeyUpdate.
     */
    static final long KEY_UPDATE_AFTER = 1L << 24;

    /** {@link #KEY_UPDATE_AFTER}, per connection - a test lowers it for its own one. */
    private long keyUpdateAfter = KEY_UPDATE_AFTER;

    /** Not final: see {@link #replaceTransport}. */
    private Transport underlying;
    private final RecordStream records;
    private final Arena arena = Arena.ofShared();
    private final MemorySegment scratch;
    private final HandshakeReassembler postHandshake;

    /** What is left of the last record read, not yet handed to a caller. */
    private MemorySegment pending;
    private long pendingOffset;
    private int pendingLength;
    private volatile boolean closed;
    /**
     * The state was handed on by {@link #freeze}. Volatile, because a read
     * that began before the freeze goes on after it on another thread, and
     * must see that nothing may be written from here any more.
     */
    private volatile boolean frozen;
    /**
     * Whose the socket is - the one that continues the connection, or this one to close -
     * is decided once, under this: freeze sets {@link #frozen} only if nothing has closed,
     * and close and a refusal set {@link #closed} and read {@code frozen} in one step. The
     * write lock cannot decide it: a close that finds a writer there - a freeze among
     * them - does not wait for it. Held for no more than a few fields, never over I/O.
     */
    private final Object fate = new Object();

    /**
     * Held for the length of a read and of a write. Reading and writing may
     * happen on two threads at once - a client library's reader thread and the
     * threads that send - and closing on a third. The cipher state lives in
     * native memory, and freeing it while a record is being decrypted or
     * encrypted is not an exception but a crash: OpenSSL touching freed memory
     * (found 27.09.2026 by RabbitMQ's recovery test, a SIGSEGV in
     * EVP_DecryptUpdate). {@link #close()} therefore closes the socket first,
     * which ends a read waiting on it, then takes both locks - so that no read
     * or write is inside the cipher - and only then frees it.
     */
    private final java.util.concurrent.locks.ReentrantLock reading =
            new java.util.concurrent.locks.ReentrantLock();
    private final java.util.concurrent.locks.ReentrantLock writing =
            new java.util.concurrent.locks.ReentrantLock();
    /**
     * A snapshot has been taken and may still be taken up elsewhere. Until
     * the caller says it cannot, this connection writes nothing: a record
     * here and then one from the copy would carry the same sequence number,
     * and so the same AES-GCM nonce under the same key - two ciphertexts that
     * give away the XOR of their plaintexts and the authentication key, and
     * with it the power to forge records. Found in review, 25.09.2026.
     */
    private volatile boolean copyOutstanding;
    private boolean endOfStream;

    /**
     * A client certificate went out and the server has not answered since -
     * the window in which a dead connection means a refused certificate.
     */
    private boolean awaitingVerdict;

    /** The server's leaf certificate, for channel binding; null after a thaw. */
    private java.security.cert.X509Certificate peerCertificate;
    private String description = "TLSv1.3";

    TlsConnection(Transport underlying, RecordStream records) {
        this.underlying = underlying;
        this.records = records;
        // Only the two messages this class sends itself go through here: a
        // KeyUpdate and a close_notify. Application data never lands in it.
        this.scratch = arena.allocate(16);
        // A post-handshake message is small; a peer announcing a huge one is
        // not doing anything this connection needs to buffer.
        this.postHandshake = new HandshakeReassembler(1 << 16);
        space.seclume.internal.LiveTls.opened(this);
    }

    /** Set by the handshake when it sent a client certificate. */
    void certificatePresented() {
        awaitingVerdict = true;
    }

    /** What the handshake settled on - filled in by {@link ClientHandshake}. */
    void describe(java.util.List<java.security.cert.X509Certificate> chain, String version,
            String cipherSuite) {
        this.peerChain = java.util.List.copyOf(chain);
        this.peerCertificate = chain.isEmpty() ? null : chain.get(0);
        this.description = version + " / " + cipherSuite;
    }

    private java.util.List<java.security.cert.X509Certificate> peerChain = java.util.List.of();

    /**
     * The certificates the server sent, its own first - empty where
     * {@link #peerCertificate()} is null. Public material, as the server sent
     * it: what it proves is up to whoever checks it.
     */
    public java.util.List<java.security.cert.X509Certificate> peerChain() {
        return peerChain;
    }

    /**
     * The server's certificate, or {@code null} when there is none to give.
     *
     * <p>Null in exactly two cases, and both are honest rather than
     * accidental: a server that sent no certificate, and a connection that was
     * thawed rather than handshaked here - the frozen state carries keys and
     * sequence numbers, not the certificate, because nothing needs it again
     * once the connection is running.
     */
    public java.security.cert.X509Certificate peerCertificate() {
        return peerCertificate;
    }

    /** Protocol and cipher suite. */
    public String description() {
        return description;
    }

    /**
     * Puts a different transport underneath, keeping the encryption state as
     * it is.
     *
     * <p>The keys and the record sequence numbers have no interest in which
     * descriptor carried them, so a socket rebuilt with the same sequence
     * numbers carries on encrypted. Both references have to be told: this one
     * for {@link #isOpen} and {@link #close}, and the record stream's for the
     * bytes themselves.
     */
    public void replaceTransport(Transport replacement) {
        this.underlying = replacement;
        records.replaceTransport(replacement);
    }

    @Override
    public int read(ByteBuffer into) throws IOException {
        reading.lock();
        try {
            return readLocked(into);
        } finally {
            reading.unlock();
            releaseIfDue();
        }
    }

    /**
     * Plaintext opened and not yet taken, or else what the transport holds -
     * see {@link Transport#bytesWaiting()}. Records are read exactly, header
     * then body, so nothing sits between the two.
     */
    @Override
    public int bytesWaiting() {
        int opened = pendingLength;
        return opened > 0 ? opened : records.transport().bytesWaiting();
    }

    /** Plaintext opened and not yet taken. */
    public int decrypted() {
        return pendingLength;
    }

    private int readLocked(ByteBuffer into) throws IOException {
        checkUsable();
        if (!into.hasRemaining()) {
            return 0;
        }
        while (pendingLength == 0) {
            if (endOfStream) {
                return -1;
            }
            receive();
        }
        int taken = Math.min(pendingLength, into.remaining());
        MemorySegment.copy(pending, pendingOffset, MemorySegment.ofBuffer(into), 0, taken);
        into.position(into.position() + taken);
        pendingOffset += taken;
        pendingLength -= taken;
        if (pendingLength == 0) {
            // All of it is the caller's now: the copy here goes, so that what
            // the server sent - a secret, as often as not - is in one place only.
            records.wipeOpened();
        }
        return taken;
    }

    @Override
    public int write(ByteBuffer from) throws IOException {
        writing.lock();
        try {
            return writeLocked(from);
        } finally {
            writing.unlock();
            releaseIfDue();
        }
    }

    private int writeLocked(ByteBuffer from) throws IOException {
        checkUsable();
        checkNoCopyOutstanding();
        int total = from.remaining();
        while (from.hasRemaining()) {
            int chunk = Math.min(from.remaining(), RecordStream.MAX_PLAINTEXT);
            RecordProtection sending = records.writeProtection();
            if (sending.sequence() >= keyUpdateAfter) {
                if (sending.isTls12()) {
                    tls12KeyWornOut("sent");
                }
                answerKeyUpdate();                  // a KeyUpdate of our own, not requesting one
            }
            try {
                records.write(RecordProtection.APPLICATION_DATA, MemorySegment.ofBuffer(from), 0,
                        chunk);
            } catch (TlsAlertException alert) {
                throw alert;
            } catch (IOException gone) {
                // The same refusal, met by the first write instead of the
                // first read - which of the two it hits is a matter of timing.
                throw ClientHandshake.refusedAfterCertificate(gone, awaitingVerdict);
            }
            from.position(from.position() + chunk);
        }
        return total;
    }

    /**
     * TLS 1.2 cannot change its key: no KeyUpdate, and renegotiation is not
     * spoken. Past AES-GCM's limit for one key the connection is closed - the
     * pool opens a new one, with new keys - rather than go on beyond what the
     * cipher's bounds cover.
     */
    private void tls12KeyWornOut(String direction) throws IOException {
        abort(TlsAlertException.CLOSE_NOTIFY);
        throw new IOException("this TLS 1.2 connection has " + direction + " " + keyUpdateAfter
                + " records under one key - AES-GCM's limit - and TLS 1.2 cannot change it: "
                + "the connection is closed, a new one gets new keys");
    }

    /** Reads one record and either keeps it for the caller or acts on it here. */
    private void receive() throws IOException {
        RecordProtection reading = records.readProtection();
        if (reading.isTls12() && reading.sequence() >= keyUpdateAfter) { // mutation-equivalent: one record either side of 2^24 is well inside AES-GCM's bound
            tls12KeyWornOut("received");
        }
        RecordStream.Incoming record;
        try {
            record = records.next();
        } catch (TlsProtocolException refused) {
            // The record layer refused what arrived - a bad tag, an overflow:
            // the peer is told why, as RFC 8446 section 6 asks.
            abort(refused.alert());
            throw refused;
        } catch (TlsAlertException alert) {
            if (alert.isCloseNotify()) {
                endOfStream = true;           // the peer said goodbye; that is an end, not a fault
                return;
            }
            if (alert.isUserCanceled()) {
                // RFC 8446 6.1: a warning that "SHOULD be followed by a close_notify".
                // The JDK's own server sends it that way when it closes with data still
                // unread; the goodbye that follows ends the stream.
                return;
            }
            throw alert;
        } catch (java.net.SocketTimeoutException waited) {
            throw waited;                     // says nothing of the server's, and may be no end
        } catch (IOException gone) {
            // The server checks a TLS 1.3 client certificate after our
            // Finished, and its alert is usually lost to the reset that
            // follows - see ClientHandshake.refusedAfterCertificate.
            throw ClientHandshake.refusedAfterCertificate(gone, awaitingVerdict);
        }
        awaitingVerdict = false;
        try {
            switch (record.contentType()) {
                case RecordProtection.APPLICATION_DATA -> {
                    if (postHandshake.buffered() > 0) {
                        // RFC 8446 section 5.1: the pieces of a handshake message follow
                        // each other with no other record in between.
                        throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                                "application data arrived inside a post-handshake message");
                    }
                    pending = record.data();
                    pendingOffset = record.offset();
                    pendingLength = record.length();
                }
                case 22 -> handlePostHandshake(record);
                default -> throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                        "a record of type " + record.contentType() + " arrived on an "
                                + "established connection, where it has no meaning");
            }
        } catch (TlsProtocolException refused) {
            abort(refused.alert());
            throw refused;
        }
    }

    /**
     * RFC 8446 section 4.6: after the handshake a server may send a
     * NewSessionTicket or a KeyUpdate, and nothing else in the handshake
     * protocol.
     */
    private void handlePostHandshake(RecordStream.Incoming record) throws IOException {
        if (postHandshake.buffered() + record.length() > (1 << 16)) {
            throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                    "a post-handshake message of more than 64 KiB");
        }
        postHandshake.append(record.data(), record.offset(), record.length());
        if (records.isTls12()) {
            handlePostHandshake12();
            return;
        }
        int[] updateRequested = {-1};
        TlsProtocolException[] refused = {null};
        postHandshake.drain((type, at, length) -> {
            if (refused[0] != null) {
                return;
            }
            if (updateRequested[0] >= 0) {
                // RFC 8446 section 5.1: a KeyUpdate changes the key, and a
                // key change has to fall on a record boundary.
                refused[0] = new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                        "a handshake message followed a KeyUpdate in the same record");
                return;
            }
            switch (type) {
                case NEW_SESSION_TICKET -> {
                    // Nothing here resumes sessions; the ticket is dropped.
                }
                case KEY_UPDATE -> {
                    int value = length == 1
                            ? postHandshake.segment().get(ValueLayout.JAVA_BYTE, at) & 0xff : -1;
                    if (value != 0 && value != 1) {
                        refused[0] = new TlsProtocolException(TlsAlertException.ILLEGAL_PARAMETER,
                                length != 1
                                        ? "a KeyUpdate of " + length + " bytes; it is exactly one"
                                        : "a KeyUpdate with request_update " + value
                                                + "; only 0 and 1 exist");
                        return;
                    }
                    updateRequested[0] = value;
                }
                default -> refused[0] = new TlsProtocolException(
                        TlsAlertException.UNEXPECTED_MESSAGE,
                        "handshake message of type " + type + " on an established connection, "
                                + "where only NewSessionTicket and KeyUpdate may arrive");
            }
        });
        if (refused[0] != null) {
            throw refused[0];
        }
        if (updateRequested[0] >= 0) {
            if (postHandshake.buffered() > 0) {
                throw new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                        "a KeyUpdate did not end its record");
            }
            applyKeyUpdate(updateRequested[0] == 1);
        }
    }

    /**
     * TLS 1.2 after its handshake: the only handshake message a server may
     * send is a HelloRequest, asking to renegotiate. This client never does
     * (RFC 5746 lets it say so with a warning and carry on); anything else is
     * refused.
     */
    private void handlePostHandshake12() throws IOException {
        int[] requests = {0};
        TlsProtocolException[] refused = {null};
        postHandshake.drain((type, at, length) -> {
            if (refused[0] != null) {
                return;
            }
            if (Tls12Handshake.isHelloRequest(type) && length == 0) {
                requests[0]++;
            } else {
                refused[0] = new TlsProtocolException(TlsAlertException.UNEXPECTED_MESSAGE,
                        "handshake message of type " + type + " on an established TLS 1.2 "
                                + "connection, where only a HelloRequest may arrive");
            }
        });
        if (refused[0] != null) {
            throw refused[0];
        }
        for (int i = 0; i < requests[0]; i++) {
            writing.lock();
            try {
                checkNoCopyOutstanding();
                MemorySegment alert = scratch.asSlice(0, 2);
                alert.set(ValueLayout.JAVA_BYTE, 0, (byte) TlsAlertException.WARNING);
                alert.set(ValueLayout.JAVA_BYTE, 1, (byte) TlsAlertException.NO_RENEGOTIATION);
                records.write((byte) 21, alert, 0, 2);
            } finally {
                writing.unlock();
            }
        }
    }

    /**
     * We refused something the peer sent: say why, and close.
     *
     * <p>Not a {@link #close()}: that says goodbye with a {@code close_notify},
     * which is the wrong thing to tell a peer we are refusing. And no alert at
     * all while a snapshot may still be taken up elsewhere - it would be a
     * record under a nonce the copy may use again.
     *
     * <p>Called from the reading thread, which holds only the read lock. The
     * alert is a record under the write key, so it goes out only with the
     * write lock as well: without it, it took the sequence number - and so
     * the nonce - of a record another thread was sealing at the same moment,
     * and the cipher state was freed under that thread's feet. A writer in
     * the middle of a record means no alert; the socket closes, which the
     * peer cannot miss. The memory is freed once no read and no write is
     * using it - but without waiting for that here: a reader that waited for
     * a writer could wait for as long as the writer's transport lets it,
     * where it used to return at once. Whoever lets go of the last lock frees
     * it ({@link #releaseIfDue}). A frozen connection, whose socket and write
     * state are someone else's now, sends nothing and closes nothing but its
     * own memory.
     */
    private void abort(int alert) {
        boolean handedOn;
        synchronized (fate) {
            closed = true;
            handedOn = frozen;
        }
        pendingLength = 0;
        if (writing.tryLock()) {
            try {
                if (!handedOn && !copyOutstanding) {      // under the lock - see close()
                    records.abort(alert);
                }
            } finally {
                writing.unlock();
            }
        }
        // A frozen connection's socket belongs to whoever continues it - as
        // in close(), it is left alone and only this side's memory goes.
        if (!handedOn) {
            try {
                underlying.close();
            } catch (RuntimeException ignored) {
                // it is being closed because of the refusal; that one is the news
            }
        }
        releaseDue = true;
        releaseIfDue();
    }

    /**
     * The peer changed its keys, so ours for reading have to follow; if it
     * asked us to change ours as well, that is a KeyUpdate of our own - sent
     * under the old key, because the peer is still reading with it.
     */
    private void applyKeyUpdate(boolean requested) throws IOException {
        records.readWith(records.readProtection().next());
        if (!requested) {
            return;
        }
        // Written from the reading thread: under the write lock, so that it
        // neither interleaves with a record another thread is sending nor
        // changes the write key under it. Taken after the read lock, as close does.
        writing.lock();
        try {
            answerKeyUpdate();
        } finally {
            writing.unlock();
        }
    }

    private void answerKeyUpdate() throws IOException {
        MemorySegment message = scratch.asSlice(0, Handshake.HEADER + 1);
        message.set(ValueLayout.JAVA_BYTE, 0, (byte) KEY_UPDATE);
        message.set(ValueLayout.JAVA_BYTE, 1, (byte) 0);
        message.set(ValueLayout.JAVA_BYTE, 2, (byte) 0);
        message.set(ValueLayout.JAVA_BYTE, 3, (byte) 1);
        message.set(ValueLayout.JAVA_BYTE, 4, (byte) 0);   // update_not_requested, or we would loop
        checkNoCopyOutstanding();
        records.write((byte) 22, message, 0, Handshake.HEADER + 1);
        records.writeWith(records.writeProtection().next());
    }

    // ---- moving the connection somewhere else ----------------------------

    /**
     * How many bytes {@link #freeze} needs.
     *
     * <p>Ask before allocating, and allocate a {@link space.seclume.secret.SecretScope}
     * rather than an array - what {@code freeze} writes is key material.
     */
    public int frozenLength() {
        return TlsMigration.encodedLength(records.writeProtection());
    }

    /**
     * Writes this connection's encryption state out and gives up the
     * connection, <b>without closing the socket underneath and without
     * saying goodbye to the peer</b> - as far as the server is concerned
     * nothing happened, which is the entire point.
     *
     * <p>Afterwards this object is spent: reading or writing throws, and
     * {@link #close()} releases what is held here without touching the
     * transport, which now belongs to whoever continues the connection.
     *
     * <p><b>Only at a quiet moment.</b> If a record has been decrypted whose
     * bytes nobody has read yet, freezing would drop them - the peer
     * believes they were delivered, and nothing would ever ask for them
     * again. That is refused rather than risked: read what is there first,
     * then freeze. In practice a driver freezes between statements, where
     * there is nothing outstanding by construction.
     *
     * @return the number of bytes written
     */
    public int freeze(MemorySegment out, long offset) {
        if (pendingLength > 0) {
            throw new IllegalStateException("there are still " + pendingLength + " bytes read "
                    + "from the peer that nobody has taken - freezing now would lose them; "
                    + "read to a quiet point first");
        }
        if (!records.betweenRecords()) {
            throw new IllegalStateException("half of a record has been read - freezing now would "
                    + "lose it");
        }
        if (postHandshake.buffered() > 0) {
            throw new IllegalStateException("half of a post-handshake message is buffered - "
                    + "freezing now would lose it");
        }
        // Under the write lock: a cancel sends from a timer thread, and a
        // record written while the write state is copied would leave the
        // copy one sequence number behind - the nonce the next record from
        // it would use again. Not the read lock: a reader blocked waiting for
        // the peer would hold this up, and a stale read state only fails the
        // copy's first tag, which is safe.
        writing.lock();
        try {
            // Under the lock: two that freeze at once must not both be given the state.
            if (closed || frozen) {
                throw new IllegalStateException("this connection is already "
                        + (frozen ? "frozen" : "closed"));
            }
            int length = TlsMigration.encode(out, offset,
                    records.readProtection(), records.writeProtection());
            synchronized (fate) {
                if (!closed) {
                    frozen = true;
                    // Spent, and its keys are in out now: the cipher state
                    // here goes as soon as no read and no write uses it, not
                    // at a close that may never come. Every connection frozen
                    // and not closed kept its traffic keys in native memory,
                    // and in the checkpoint's count, for as long as the
                    // process ran (seclume review loop, 06.12.2026).
                    releaseDue = true;
                    return length;
                }
            }
            // A close or a refusal came while the state was being written; it did not
            // see a freeze and has closed the socket, so there is nothing to hand on -
            // and no keys are left behind in a copy that is not one.
            out.asSlice(offset, length).fill((byte) 0);
            throw new IllegalStateException("this connection was closed while it was frozen");
        } finally {
            writing.unlock();
            releaseIfDue();
        }
    }

    /**
     * Writes the same state {@link #freeze} writes and <b>keeps the
     * connection</b>: it goes on reading and writing, and the bytes describe
     * it exactly until the next record either way.
     *
     * <p>For a copy kept elsewhere against this process dying: taken at a
     * quiet moment, it lets another process carry on the connection from that
     * moment. Any record after it makes the copy stale - which the copy's
     * first record then shows, by failing its tag rather than being accepted.
     * The same refusals as {@code freeze}: nothing read and not yet taken,
     * no half post-handshake message.
     *
     * @return the number of bytes written
     */
    public int snapshot(MemorySegment out, long offset) {
        if (pendingLength > 0) {
            throw new IllegalStateException("there are still " + pendingLength + " bytes read "
                    + "from the peer that nobody has taken - a copy now would be wrong");
        }
        if (!records.betweenRecords()) {
            throw new IllegalStateException("half of a record has been read - a copy made now "
                    + "would lose it");
        }
        if (postHandshake.buffered() > 0) {
            throw new IllegalStateException("half of a post-handshake message is buffered");
        }
        // Under the write lock, as freeze: the copy's write state and the
        // refusal to write after it are one step, with no record between.
        writing.lock();
        try {
            if (closed || frozen) {
                throw new IllegalStateException("this connection is "
                        + (frozen ? "frozen" : "closed"));
            }
            int length = TlsMigration.encode(out, offset, records.readProtection(),
                    records.writeProtection());
            copyOutstanding = true;
            return length;
        } finally {
            writing.unlock();
        }
    }

    /**
     * Every copy {@link #snapshot} made is gone or superseded - deleted
     * where it was kept, or replaced by a newer one taken before this
     * connection writes again. Until this is called the connection refuses to
     * write (see the field comment on why that is not caution but AES-GCM).
     */
    public void snapshotReleased() {
        copyOutstanding = false;
    }

    /**
     * An IOException and not a state error: to a driver this is a connection
     * it cannot write to, which it closes quietly - the one reaction that
     * sends nothing.
     */
    private void checkNoCopyOutstanding() throws IOException {
        // Frozen is the same and stronger: the copy is not "may be" but is
        // being carried on. freeze() does not wait for a reader blocked on the
        // peer, so a read that started before it can still get here - with a
        // KeyUpdate to answer or a HelloRequest to decline - and anything it
        // sent would repeat the nonce of the thawed connection's next record
        // (found in review, 20.10.2026).
        if (frozen) {
            throw new IOException("this connection was frozen and its write state now belongs "
                    + "to whoever thaws it - a record from here would reuse its nonce");
        }
        if (copyOutstanding) {
            throw new IOException("a snapshot of this connection may still be taken "
                    + "up elsewhere, and a record written now would reuse the nonce the copy "
                    + "would write with - call snapshotReleased() once no copy can be thawed");
        }
    }

    /**
     * Carries on a connection somebody else froze, over a transport that
     * reaches the same peer.
     *
     * <p>The peer is told nothing and notices nothing: the keys and the
     * record sequence numbers continue exactly where they stopped. A wrong read
     * state fails authentication. Restore write state at most once and never
     * after the source may have written again. Two writers using the same
     * traffic key and sequence number would reuse a nonce.
     */
    public static TlsConnection thaw(Transport transport, MemorySegment in, long offset,
            int available) {
        TlsMigration.Thawed state = TlsMigration.decode(in, offset, available);
        RecordStream records = new RecordStream(transport);
        if (state.tls12()) {
            records.tls12();
        }
        records.readWith(state.reading());
        records.writeWith(state.writing());
        records.established();
        TlsConnection connection = new TlsConnection(transport, records);
        connection.description = thawedDescription(state.tls12(), state.reading());
        return connection;
    }

    /**
     * What a thawed connection can say about itself: the frozen state carries
     * the key length and the hash, which name the TLS 1.3 suite exactly. For
     * TLS 1.2 they name all but the server's signature algorithm - RSA or
     * ECDSA, which nothing after the handshake needs - shown as {@code *}.
     */
    static String thawedDescription(boolean tls12, RecordProtection reading) {
        String cipher = reading.keyLength() == 32 ? "AES_256_GCM" : "AES_128_GCM";
        String hash = reading.hash() == HashAlgorithm.SHA_384 ? "SHA384" : "SHA256";
        return tls12
                ? "TLSv1.2 / TLS_ECDHE_*_WITH_" + cipher + "_" + hash
                : "TLSv1.3 / TLS_" + cipher + "_" + hash;
    }

    @Override
    public boolean isOpen() {
        return !closed && !frozen && underlying.isOpen();
    }

    private void checkUsable() throws IOException {
        if (frozen) {
            throw new IOException("this connection was frozen and now belongs to whoever thawed "
                    + "it; using it here would send records the peer no longer expects");
        }
        if (closed) {
            throw new IOException("this connection is closed");
        }
    }

    /**
     * Lets go of this connection's own memory, and leaves the socket alone.
     *
     * <p>For the one case where a second TLS session is brought up on a
     * socket that is still in use: Oracle's TCPS listener hands the
     * connection to a server process, which starts a handshake of its own.
     * {@link #close()} would take the socket down with it and the successor
     * would have nothing to talk through - which is how that showed up, as a
     * {@code ClosedChannelException} in the middle of the second
     * ClientHello.
     *
     * <p>No goodbye is sent, deliberately: the peer that would receive it is
     * already gone, and the new one is waiting for a ClientHello.
     */
    public void discard() {
        boolean handedOn;
        synchronized (fate) {
            if (closed) {
                return;
            }
            closed = true;
            handedOn = frozen;
        }
        release(handedOn);
    }

    @Override
    public void close() {
        boolean handedOn;
        synchronized (fate) {
            if (closed) {
                return;
            }
            closed = true;
            // Final from here: a freeze still under way sees closed and refuses.
            handedOn = frozen;
        }
        // The goodbye goes out only if no other thread is in the middle of a
        // record - otherwise it would interleave with one, and a close does not
        // wait on a peer that has stopped reading.
        if (writing.tryLock()) {
            try {
                // copyOutstanding under the lock, where snapshot sets it.
                if (!handedOn && !copyOutstanding) {
                    sayGoodbye();
                }
            } finally {
                writing.unlock();
            }
        }
        // A frozen connection is released, not ended: the socket and the peer's session
        // belong to whoever continues them.
        if (!handedOn) {
            underlying.close();
        }
        release(handedOn);
    }

    /**
     * Frees the cipher state. A reader may still be waiting on the socket of a frozen
     * connection, which stays open for whoever continues it: waited for, a close did not
     * return until the peer sent something. It frees it on its way out, as after
     * {@link #abort}.
     */
    private void release(boolean handedOn) {
        if (handedOn) {
            releaseDue = true;
            releaseIfDue();
        } else {
            releaseWhenIdle();
        }
    }

    /** Under the write lock, and with no copy anywhere. */
    private void sayGoodbye() {
        try {
            MemorySegment goodbye = scratch.asSlice(0, 2);
            goodbye.set(ValueLayout.JAVA_BYTE, 0, (byte) TlsAlertException.WARNING);
            goodbye.set(ValueLayout.JAVA_BYTE, 1, (byte) TlsAlertException.CLOSE_NOTIFY);
            records.write((byte) 21, goodbye, 0, 2);
        } catch (IOException | RuntimeException ignored) {
            // Saying goodbye is a courtesy; a peer that has already gone cannot be told.
        }
    }

    /**
     * Frees the cipher state once no read and no write is using it. The socket
     * is closed before this where it is this connection's to close, so a read
     * blocked on it returns instead of holding the lock.
     */
    private void releaseWhenIdle() {
        reading.lock();
        try {
            writing.lock();
            try {
                releaseNow();
            } finally {
                writing.unlock();
            }
        } finally {
            reading.unlock();
        }
    }

    /**
     * The cipher state is to be freed, by whichever thread finds both locks
     * free - see {@link #abort}.
     */
    private volatile boolean releaseDue;
    /** Freed already; read and written only under both locks. */
    private boolean released;

    /**
     * Frees the cipher state if that is due and nobody is reading or writing
     * now; otherwise leaves it to the thread that is. Called after every read
     * and write lets go of its lock, so the last one out does it.
     */
    private void releaseIfDue() {
        if (!releaseDue || !reading.tryLock()) {
            return;
        }
        try {
            if (!writing.tryLock()) {
                return;
            }
            try {
                releaseNow();
            } finally {
                writing.unlock();
            }
        } finally {
            reading.unlock();
        }
    }

    /** Under both locks; once only, whichever of close and abort gets here first. */
    private void releaseNow() {
        if (released) {
            return;
        }
        released = true;
        space.seclume.internal.LiveTls.released(this);
        postHandshake.close();
        records.close();
        arena.close();
    }
}
