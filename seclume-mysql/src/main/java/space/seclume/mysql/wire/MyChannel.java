package space.seclume.mysql.wire;

import java.io.IOException;
import java.nio.ByteBuffer;

import space.seclume.internal.WireBuffer;

/**
 * The line to a MySQL or MariaDB server.
 *
 * <p>A MySQL packet is a 3-byte length (little-endian, not counting the header)
 * and a sequence number. The sequence number is the real difference from
 * PostgreSQL: it counts up within one command, starts at 0 again with every new
 * command, and the server checks it. Get it wrong and you get "Got packets out
 * of order" - which is why it is managed in exactly one place here and not
 * passed through by the callers.
 *
 * <p>A packet can only carry {@code 0xffffff} bytes. Larger payloads are cut
 * into pieces of that size, and a piece of exactly {@code 0xffffff} bytes
 * means: more is coming. An empty packet at the end belongs to that when the
 * payload is an exact multiple.
 *
 * <p>Reading happens in blocks, and the packets are evaluated <b>in place</b> -
 * no copying per row.
 */
public final class MyChannel implements AutoCloseable {

    private static final int DEFAULT_BUFFER = 32 * 1024;
    private static final int HEADER = 4;

    private space.seclume.internal.Transport channel;

    /**
     * TLS, once it has been switched on - see {@link #startTls}.
     *
     * <p>Deliberately not final and deliberately nullable: on MySQL the
     * negotiation runs in the clear, and only the packet after it is
     * encrypted. Everything from that point flows through here.
     */
    private space.seclume.internal.TlsLayer tls;

    private WireBuffer out = new WireBuffer(8 * 1024);
    private final WireBuffer in = new WireBuffer(DEFAULT_BUFFER);

    /** Sequence number of the next packet - the server checks it. */
    private int sequence;
    /** Start of the packet header currently being written. */
    private int headerAt = -1;
    private int messageEnd;
    private int filled;

    private MyChannel(space.seclume.internal.Transport channel) {
        this.channel = channel;
    }

    public static MyChannel connect(String host, int port, int connectTimeoutMillis)
            throws IOException {
        return connect(host, port, connectTimeoutMillis, null);
    }

    /**
     * The same, with a say in which transport carries it.
     *
     * @param transport {@code socket}, {@code ffm}, {@code ffm-if-available},
     *                  or null to take what the system property says
     */
    public static MyChannel connect(String host, int port, int connectTimeoutMillis,
            String transport) throws IOException {
        // Blocking and TCP_NODELAY live in the transport now - they belong to
        // whoever owns the descriptor, not to whoever writes packets into it.
        return new MyChannel(space.seclume.internal.Transports.open(transport, host, port, connectTimeoutMillis));
    }

    /**
     * Switches the connection to TLS.
     *
     * <p>Must be called directly after the {@code SSLRequest} packet has gone
     * out and before the login answer is written: the server is waiting for
     * the handshake at that moment and for nothing else.
     *
     * @param verify whether the certificate and the host name are checked
     */
    public void startTls(String host, int port, boolean verify) throws IOException {
        startTls(host, port, verify, space.seclume.internal.jdbc.TlsStack.JSSE);
    }

    /**
     * The same, with a say in which TLS implementation carries it.
     *
     * @param stack {@code JSSE} for the JDK's engine, {@code SECLUME} for this
     *              project's own TLS 1.3 client - see
     *              {@link space.seclume.internal.jdbc.TlsStack}
     */
    public void startTls(String host, int port, boolean verify,
            space.seclume.internal.jdbc.TlsStack stack) throws IOException {
        startTls(host, port, verify, stack, null);
    }

    /**
     * The same, proving who the client is as well.
     *
     * @param identity a client certificate to present if the server asks for
     *                 one, or {@code null}. It is <b>not</b> closed here: it
     *                 is shared by every connection configured the same way
     */
    public void startTls(String host, int port, boolean verify,
            space.seclume.internal.jdbc.TlsStack stack,
            space.seclume.tls.ClientIdentity identity) throws IOException {
        // The server says nothing between its greeting and the handshake. What is here
        // already came in the clear, from whoever is on the line, and would be read as if
        // it had come through TLS: an OK for a login that never was, rows of its own.
        if (messageEnd < filled) {
            throw new IOException("the server sent " + (filled - messageEnd) + " bytes in the "
                    + "clear behind its greeting, ahead of the TLS handshake - someone on the "
                    + "line may have put them there");
        }
        this.tls = space.seclume.internal.TlsLayers.start(stack, channel, host, port, verify,
                identity);
    }

    /** What TLS this connection uses, or {@code null} without it. */
    public String tlsDescription() {
        return tls == null ? null : tls.description();
    }

    /** Whether the server was authenticated, see {@code Secured.serverAuthenticated}; null without TLS. */
    public Boolean serverAuthenticated() {
        return tls == null ? null : tls.serverAuthenticated();
    }

    /** A channel on a transport somebody else opened - see MySession#resume. */
    public static MyChannel over(space.seclume.internal.Transport transport) {
        return new MyChannel(transport);
    }

    /**
     * A channel over a stream that already has a TLS layer on it.
     *
     * <p>The counterpart to {@link #tlsLayer()}: the stream was handed on
     * while encrypted, and the encryption goes with it. The server is told
     * nothing and notices nothing - the same TLS connection simply carries
     * on, which is why the session on it survives.
     */
    public static MyChannel over(space.seclume.internal.Transport transport,
            space.seclume.internal.TlsLayer tls) {
        MyChannel channel = new MyChannel(transport);
        channel.tls = tls;
        return channel;
    }

    /**
     * Whether the encryption on this channel - if any - could be handed on
     * with the stream.
     *
     * <p>True without TLS, because there is nothing to carry; true on
     * seclume's own TLS stack, because its state is ours; false on the JDK's,
     * because an {@code SSLEngine} will not give its keys up. See
     * {@link space.seclume.internal.TlsLayer#movable()}.
     */
    public boolean encryptionCanTravel() {
        return tls == null || tls.movable();
    }

    /**
     * The encryption on this channel, or {@code null} without TLS - for
     * whoever continues the stream.
     *
     * <p>Handed out rather than described, and that is the whole of what this
     * library does about it. What a caller then does with the layer - take it
     * straight to another session, or write its state down and take it up
     * somewhere else with {@code freeze} and {@code thaw} - is the caller's
     * business and not a driver's.
     */
    public space.seclume.internal.TlsLayer tlsLayer() {
        return tls;
    }

    /** The transport carrying this channel - for whoever has to hand it on. */
    public space.seclume.internal.Transport transport() {
        return channel;
    }

    /**
     * Whether something has arrived that is not read yet - in the buffer, in
     * TLS or on the socket - looked at without reading. Unknown counts as
     * yes. A hint for the pool, which prefers a connection whose reset answer
     * is there over one it would have to wait for.
     */
    public boolean hasInput() {
        if (in.position() < filled) {
            return true;
        }
        int waiting = tls != null ? tls.bytesWaiting() : channel.bytesWaiting();
        return waiting != 0;
    }

    /**
     * Whether the channel has nothing of its own in flight.
     *
     * <p>Nothing written and not yet flushed, and nothing received and not yet
     * read. This is the protocol half of the quiescent point; what the kernel
     * still holds is the other half, and only the transport knows it.
     */
    public boolean isIdle() {
        return out.position() == 0 && in.position() == filled;
    }

    /**
     * Puts another transport under this channel.
     *
     * <p>The old one is <b>not</b> closed here: closing it while the server
     * may still retransmit is what answers that retransmission with an RST,
     * and the order belongs to the caller.
     */
    public void replaceTransport(space.seclume.internal.Transport replacement)
            throws java.io.IOException {
        if (!isIdle()) {
            throw new java.io.IOException("this channel has work in flight - "
                    + out.position() + " bytes unsent, " + (filled - in.position())
                    + " unread");
        }
        this.channel = replacement;
        if (tls != null) {
            tls.replaceTransport(replacement);
        }
    }

    /**
     * Gives the channel up without closing the transport.
     *
     * <p>For the one case where the stream outlives the session object.
     * Closing here would close the very socket that is about to carry the
     * conversation; not closing at all would leak the two buffers, which are
     * native memory this channel allocated.
     */
    public void release() {
        release(false);
    }

    /**
     * The same, with a say over the encryption.
     *
     * <p>{@code keepEncryption} is for the one case where the TLS layer goes
     * with the stream rather than staying behind: discarding it here would
     * free the very keys the successor is about to read records with.
     */
    public void release(boolean keepEncryption) {
        if (released) {
            return;
        }
        released = true;
        if (tls != null && !keepEncryption) {
            tls.discard();
        }
        out.close();
        if (plainOut != null) {
            plainOut.close();
        }
        in.close();
    }

    private boolean released;

    /** Whether the line is encrypted - some authentication paths depend on it. */
    public boolean isEncrypted() {
        return tls != null;
    }

    /** For tests: an already connected channel. */
    public static MyChannel wrap(java.nio.channels.SocketChannel channel) {
        return new MyChannel(space.seclume.internal.SocketTransport.wrap(channel));
    }

    // ---- writing ---------------------------------------------------------

    /**
     * The flight recorder, or {@code null} when nobody asked for one.
     *
     * <p>See {@link space.seclume.Flight}. Null rather than a recorder that
     * does nothing, because this is checked once per packet on every
     * connection.
     */
    private space.seclume.internal.FlightRecorder flight;
    /** The first byte of the packet being written, for the recorder. */
    private int writing = -1;
    /**
     * Whether what is being written carries the credential.
     *
     * <p><b>MySQL needs this decided differently from PostgreSQL.</b> The
     * handshake response packet contains the scramble, and for
     * {@code mysql_native_password} and the {@code caching_sha2_password} fast
     * path that is a fixed twenty or thirty-two bytes, which says nothing. For
     * {@code mysql_clear_password} - which exists, and which LDAP and PAM
     * authentication use - the packet carries the password itself, and its
     * length is the password's length. One plugin is enough for the count to
     * be worth withholding on all of them.
     */
    private boolean writingCredential;

    /** Switches the recording on - see {@link space.seclume.Flight}. */
    public void recordFlight(space.seclume.internal.FlightRecorder recorder) {
        this.flight = recorder;
    }

    /** What this connection last sent and received, oldest first. */
    public java.util.List<space.seclume.Flight.Message> recentMessages() {
        return flight == null ? java.util.List.of() : flight.recent();
    }

    /** How many packets have crossed this connection. */
    public long recordedMessages() {
        return flight == null ? 0 : flight.messages();
    }

    /** The tail of the recording, or {@code null} when there is none. */
    public String flightTail() {
        return flight == null ? null : flight.tail(8);
    }

    /**
     * The next packet written carries the credential - see
     * {@link #writingCredential}.
     */
    public void nextPacketCarriesTheCredential() {
        this.writingCredential = true;
        if (plainOut == null && out.position() == 0) {
            plainOut = out;
            out = WireBuffer.secret(1024);
        }
    }

    /**
     * The ordinary send buffer while a credential is written: that one goes through a buffer in
     * secret memory, which {@link #flush} wipes and gives back. With mysql_clear_password and the
     * full caching_sha2_password login it is the password itself.
     */
    private WireBuffer plainOut;

    /**
     * Starts a command: the sequence number begins at 0 again, and the first
     * byte of the payload is the command tag.
     */
    public WireBuffer beginCommand(byte command) {
        sequence = 0;
        WireBuffer buffer = beginPacket();
        writing = command & 0xff;
        buffer.putByte(command);
        return buffer;
    }

    /** How many bytes are waiting to be sent - the brake for a pipeline. */
    public int pending() {
        return out.position();
    }

    /** Starts a packet continuing the running sequence number. */
    public WireBuffer beginPacket() {
        headerAt = out.position();
        out.putZeroes(HEADER);
        return out;
    }

    /** How long the packet being written is by now. */
    public int payload() {
        return out.position() - headerAt - HEADER;
    }

    /** Takes the packet being written out of the buffer again; what is ahead of it stays. */
    public void drop() {
        out.position(headerAt);
        headerAt = -1;
        writing = -1;
    }

    /** Fills in length and sequence number afterwards. */
    public void end() {
        if (headerAt < 0) {
            throw new IllegalStateException("no packet was started");
        }
        int payload = out.position() - headerAt - HEADER;
        if (payload > MyPackets.MAX_PAYLOAD) {
            throw new IllegalStateException(
                    "a single packet cannot carry " + payload + " bytes - split it");
        }
        out.putUnsignedLeAt(headerAt, payload, 3);
        out.putByteAt(headerAt + 3, (byte) (sequence & 0xff));
        if (flight != null) {
            flight.record(true,
                    writingCredential ? "AuthResponse" : MyPackets.nameOf(true, writing),
                    writingCredential ? space.seclume.Flight.WITHHELD : payload + HEADER);
        }
        writing = -1;
        writingCredential = false;
        sequence++;
        headerAt = -1;
    }

    /**
     * How often this connection has waited for an answer.
     *
     * <p>Counted here because this is the one place every request goes
     * through. See {@link space.seclume.RoundTrips} for what the
     * number is good for.
     */
    private long roundTrips;

    public long roundTrips() {
        return roundTrips;
    }

    /**
     * Whether a command has gone out whose answer has not arrived in full.
     *
     * <p>What {@code cancel()} asks before opening its second connection.
     * {@code KILL QUERY} names a session and not a statement: run in the gap
     * between two statements it stops the <b>next</b> one, and the caller sees
     * a statement it never cancelled fail. The gap is wide here because the
     * cancellation has to log in first, so this is not a theoretical race - it
     * is the ordinary case of a query-timeout thread whose query finished
     * first.
     *
     * <p>Volatile: set and cleared on the working thread, read on the thread
     * that cancels.
     */
    public boolean isAwaitingAnswer() {
        return awaitingAnswer;
    }

    /** The answer is complete - see {@link #isAwaitingAnswer}. */
    public void answerFinished() {
        awaitingAnswer = false;
    }

    private volatile boolean awaitingAnswer;

    /** Part of the answer arrived and more packets are expected. */
    public void answerStillExpected() {
        awaitingAnswer = true;
    }

    /** Sends everything buffered and zeroes the send buffer. */
    public void flush() throws IOException {
        awaitingAnswer = true;
        roundTrips++;
        ByteBuffer view = out.view();
        view.clear().position(0).limit(out.position());
        if (tls != null) {
            tls.write(view);
        } else {
            while (view.hasRemaining()) {
                channel.write(view);
            }
        }
        if (plainOut != null) {
            WireBuffer secret = out;
            out = plainOut;
            plainOut = null;
            secret.close();
        }
        out.clear();
    }

    /** Zeroes the send buffer - after the login the password was in it. */
    public void clearSendBuffer() {
        out.clear();
    }

    /** Sets the sequence number the way the handshake requires. */
    public void sequence(int next) {
        this.sequence = next;
    }

    public int sequence() {
        return sequence;
    }

    // ---- reading ---------------------------------------------------------

    /**
     * Reads the next packet.
     *
     * <p>Afterwards the buffer stands on the first byte of the payload, and the
     * limit lies at the end of the packet - a reader cannot run into the next
     * packet by accident.
     *
     * @return the first byte of the payload, without consuming it
     */
    public int nextPacket() throws IOException {
        compactIfNeeded();
        fill(HEADER);
        int length = (int) in.getUnsignedLe(3);
        sequence = (in.getByte() & 0xff) + 1;
        if (length > most) {
            throw new IOException("the server's answer is longer than the " + most
                    + " bytes one can have before the login is done");
        }
        fill(length);
        if (length == MyPackets.MAX_PAYLOAD) {
            length = joined(length);
        }
        messageEnd = in.position() + length;
        in.limit(messageEnd);
        int first = length == 0 ? -1 : (in.getByte(in.position()) & 0xff);
        if (flight != null) {
            flight.record(false, MyPackets.nameOf(false, first), length + HEADER);
        }
        return first;
    }

    /** What {@code max_allowed_packet} can be at most: no payload is longer. */
    private static final int LONGEST_MESSAGE = 1 << 30;

    /** What one message of a login can have: the greeting comes in the clear, from anybody. */
    private static final int LOGIN_MOST = 1 << 20;

    private int most = LONGEST_MESSAGE;

    /**
     * While {@code underWay}, a message longer than a megabyte is refused as it is announced; a
     * greeting is a hundred bytes, a Kerberos token some thousand. Without that whoever answers
     * on the port had up to a gibibyte collected before TLS.
     */
    public void login(boolean underWay) {
        most = underWay ? LOGIN_MOST : LONGEST_MESSAGE;
    }

    /**
     * A full packet means that its payload goes on in the next one: a value of 16 MB and more,
     * or a row of them. They are put one behind the other, without the headers between them.
     *
     * @param length of the first
     * @return the length of the whole
     */
    private int joined(int length) throws IOException {
        int start = in.position();
        int whole = length;
        int part = length;
        while (part == MyPackets.MAX_PAYLOAD) {
            fill(whole + HEADER);
            int at = start + whole;
            part = (in.getByte(at) & 0xff) | (in.getByte(at + 1) & 0xff) << 8
                    | (in.getByte(at + 2) & 0xff) << 16;
            sequence = (in.getByte(at + 3) & 0xff) + 1;
            if (whole + part > LONGEST_MESSAGE) { // mutation-equivalent: a message of exactly a gibibyte is no test's to send
                throw new IOException("the server sent a message longer than any "
                        + "max_allowed_packet allows");
            }
            fill(whole + HEADER + part);
            java.lang.foreign.MemorySegment.copy(in.segment(), at + HEADER, in.segment(), at,
                    filled - at - HEADER);
            filled -= HEADER;
            whole += part;
        }
        return whole;
    }

    /** The buffer of the packet in flight. */
    public WireBuffer packet() {
        return in;
    }

    public int packetRemaining() {
        return messageEnd - in.position();
    }

    /** Skips the rest of the packet in flight. */
    public void endPacket() {
        in.position(messageEnd);
        in.limit(filled);
    }

    // ---- buffer mechanics ------------------------------------------------

    private void fill(int needed) throws IOException {
        while (filled - in.position() < needed) {
            // Towards the announcement as the bytes arrive, never straight to
            // it - as PgChannel.fill does: asked for filled + needed, a
            // header announcing 16 MB and three bytes behind it had the client
            // holding 48 MB of native memory for the life of the connection
            // (each grow keeps the old segment in the arena until close).
            // One byte more than it holds: WireBuffer doubles its capacity.
            if (filled >= in.capacity()) {
                in.ensureCapacity(filled + 1);
            }
            if (answersToCome > FEW && filled == in.position()) { // mutation-equivalent: it waits a moment or does not, and the same bytes come
                letThemGather();
            }
            ByteBuffer view = in.view();
            view.clear().position(filled).limit(in.capacity());
            int read = tls != null ? tls.read(view) : channel.read(view);
            if (read < 0) {
                throw new IOException("the server closed the connection");
            }
            filled += read;
            in.limit(filled);
        }
        in.limit(filled);
    }

    /** So many answers are read as they come. */
    private static final int FEW = 32;
    /** Windows wakes a sleeper with its clock's next tick, which may be 15 ms away. */
    private static final boolean SLEEPS_SHORT =
            !System.getProperty("os.name", "").startsWith("Windows");

    /** The answers of a pipelined group still to be read, the next one with them. */
    private int answersToCome;
    private int answersAtFirst;
    private long firstRead;

    /** Told ahead of each answer of a group, and 0 at its end. */
    public void answersToCome(int left) {
        if (left > answersToCome) {
            answersAtFirst = left;
        } else if (left == answersAtFirst - 1 && left > FEW) {
            firstRead = System.nanoTime();       // from here on: the way there and back is no pace
        }
        answersToCome = left;
    }

    /**
     * Sleeps half of the time that the rest of the answers will take, by their pace so far, and
     * a millisecond at most. MySQL sends the answer to every row of a batch in a packet of its
     * own, and each woke this thread: two thirds of the time a batch cost here, and time the
     * server went without where both are on one machine.
     */
    private void letThemGather() {
        int since = answersAtFirst - answersToCome - 1;
        if (since <= 0 || !SLEEPS_SHORT || hasInput()) {
            return;                              // no pace to go by, or the next is here
        }
        long half = (System.nanoTime() - firstRead) / since * answersToCome / 2;
        if (half > 50_000L) {
            java.util.concurrent.locks.LockSupport.parkNanos(this, Math.min(half, 1_000_000L));
        }
    }

    private void compactIfNeeded() {
        int position = in.position();
        if (position == 0) {
            return;
        }
        int rest = filled - position;
        if (rest > 0 && position + 512 < in.capacity()) {
            return;
        }
        if (rest > 0) {
            java.lang.foreign.MemorySegment.copy(in.segment(), position, in.segment(), 0, rest);
        }
        // Up to where the bytes reached, not the whole buffer: nothing is ever
        // written behind filled (reads land below it), so what lies there is
        // still zero. Wiping all 32 KB after every answer was a microsecond
        // of each select 1 (30.09.2026).
        if (filled > rest) {
            in.segment().asSlice(rest, filled - rest).fill((byte) 0);
        }
        in.position(0);
        filled = rest;
        in.limit(filled);
    }

    @Override
    public void close() {
        if (released) {
            // Given up rather than ended: the socket belongs to whoever
            // continues the conversation on it, and everything of this
            // channel's own was let go in release(). Closing here would close
            // the very connection that was just handed over - which is what it
            // did, and what a session object closed after detach() then did to
            // its own successor.
            return;
        }
        // The transport swallows its own close error, see Transport#close; the
        // TLS layer is not trusted to: whatever its goodbye throws, the socket
        // closes and both buffers are wiped.
        try {
            if (tls != null) {
                tls.close();
            }
        } finally {
            channel.close();
            out.close();
            if (plainOut != null) {
                plainOut.close();
            }
            in.close();
        }
    }

    public boolean isOpen() {
        return !released && channel.isOpen();
    }
}
