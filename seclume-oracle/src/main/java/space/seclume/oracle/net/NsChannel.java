package space.seclume.oracle.net;

import java.io.IOException;
import java.nio.ByteBuffer;

import space.seclume.internal.WireBuffer;

/**
 * The line to an Oracle listener: Oracle Net Services, packet layer.
 *
 * <p>Connecting is more involved with Oracle than with the other three, because
 * a listener stands between client and database:
 *
 * <ul>
 *   <li>The client sends {@link NsPacket#TYPE_CONNECT} with a connect
 *       description as text.</li>
 *   <li>The server answers with {@link NsPacket#TYPE_ACCEPT} - then the
 *       connection stands and the packet sizes are negotiated.</li>
 *   <li>Or with {@link NsPacket#TYPE_REDIRECT}: "not me, that one over there".
 *       That is the normal case with RAC and Data Guard, but also with a single
 *       instance behind a listener. The client then connects afresh to the
 *       address it names.</li>
 *   <li>Or with {@link NsPacket#TYPE_RESEND}: "send it again".</li>
 *   <li>Or with {@link NsPacket#TYPE_REFUSE} - with the reason in the
 *       content.</li>
 * </ul>
 *
 * <p>Derived from python-oracledb v4.0.2; provenance and licence are in
 * {@code PROVENANCE.md}.
 */
public final class NsChannel implements AutoCloseable {

    /**
     * From here the connect description starts - counted <b>from the start of
     * the packet</b>, so including the eight byte header.
     */
    private static final int CONNECT_DATA_OFFSET = 74;
    /**
     * The fixed fields of the CONNECT packet.
     *
     * <p>They are written out exactly, and the unit tests hold them byte for
     * byte. That matters more here than elsewhere: an Oracle listener that
     * dislikes a field hangs up without a word - no error message, no hint. A
     * protocol you only get approximately right behaves like one you do not
     * get right at all.
     */
    private static final int VERSION_SENT = 320;
    private static final int SDU = 8192;
    /** The smallest Oracle Net takes. */
    private static final int LEAST_SDU = 512;
    private static final int TDU = 0xffff;
    /**
     * What this client wants from the NS layer.
     *
     * <p>This was {@code 0x0041} for a long time, and everything worked -
     * queries, binds, transactions, XA. It broke exactly one thing, and only
     * that one: <b>reading a LOB</b>. With bit {@code 0x0040} set the server
     * answers a LOB read with an NS packet of <b>type 15</b> that announces
     * how many bytes it has and then waits; with {@code 0x0400} it simply
     * sends the contents in a normal DATA packet, the way the reference client
     * gets them.
     *
     * <p>Everything else the driver sends matches {@code python-oracledb}
     * byte for byte - the capability arrays, the type list, the execute call,
     * the LOB call itself. The difference was in the CONNECT header, in six
     * fields; five of them change nothing. This one changes everything.
     *
     * <p>Worth keeping in mind for the next riddle of this kind: a field that
     * has been right for months can still be wrong for one feature, and Oracle
     * will not say so.
     */
    private static final int SERVICE_OPTIONS = 0x0401;
    private static final int PROTOCOL_CHARACTERISTICS = 0x7f08;
    private static final int MAX_RECEIVABLE_DATA = 0x1400;
    /**
     * The connect flags. {@code 0x41} would be wrong: with it a client
     * announces "Native Network Encryption", and the server then waits for that
     * negotiation (a packet with the marker {@code DEADBEEF}) instead of TTC -
     * and hangs up without a word when TTC arrives instead. That is exactly
     * what a real client does, and exactly why adopting the described values was
     * a mistake here.
     */
    private static final byte CONNECT_FLAGS = 0x08;
    /** The same with the advanced negotiation offered - see {@link #negotiate}. */
    private static final byte CONNECT_FLAGS_NEGOTIATING = 0x01;
    private byte connectFlags = CONNECT_FLAGS;
    private int acceptFlags0;
    private int acceptFlags1;
    /** Native Network Encryption, once negotiated; null without it. */
    private NativeEncryption nativeEncryption;
    private WireBuffer sealed;
    private static final int CROSS_FACILITY = 0x0bb3;
    private static final int LARGE_SDU = 0x20000020;

    private space.seclume.internal.Transport channel;
    private final WireBuffer out = new WireBuffer(16 * 1024);
    private final WireBuffer in = new WireBuffer(32 * 1024);

    /**
     * The negotiated protocol level; it decides the header form.
     *
     * <p>Before the ACCEPT it is 0, and that matters: the CONNECT packet itself
     * still carries the <b>two-byte</b> length. Only once the server has named
     * its level may the four-byte form be used - before that nobody knows
     * whether it understands it.
     */
    private int protocolVersion;
    private int negotiatedSdu = SDU;

    /**
     * Writes every packet of this connection to {@code System.err}, framing
     * only - never contents. See {@link #trace}.
     */
    private static final boolean TRACE = Boolean.getBoolean("seclume.oracle.trace");
    private int filled;
    private int packetEnd;
    private int packetType;
    private int dataFlags;

    /**
     * TLS, when the connection runs over it - see {@link #connect}.
     *
     * <p>Unlike PostgreSQL and MySQL there is nothing to negotiate here: with
     * Oracle the encryption is a property of the endpoint. A TCPS listener
     * expects the handshake as the <b>first</b> thing on the socket and never
     * speaks NS in the clear; a TCP listener never speaks TLS. So this is
     * decided before the first packet and not afterwards.
     */
    private space.seclume.internal.TlsLayer tls;

    private NsChannel(space.seclume.internal.Transport channel) {
        this.channel = channel;
    }

    /** The host this was connected to, or null on a transport somebody else opened. */
    private String host;

    String host() {
        return host;
    }

    public static NsChannel connect(String host, int port, int connectTimeoutMillis)
            throws IOException {
        return connect(host, port, connectTimeoutMillis, null);
    }

    /**
     * The same, with a say in which transport carries it.
     *
     * @param transport {@code socket}, {@code ffm}, {@code ffm-if-available},
     *                  or null to take what the system property says
     */
    public static NsChannel connect(String host, int port, int connectTimeoutMillis,
            String transport) throws IOException {
        // Blocking and TCP_NODELAY live in the transport now - they belong to
        // whoever owns the descriptor, not to whoever writes packets into it.
        NsChannel channel = new NsChannel(space.seclume.internal.Transports.open(transport, host,
                port, connectTimeoutMillis));
        channel.host = host;
        return channel;
    }

    /**
     * Switches the connection to TLS - before the first NS packet.
     *
     * <p>A step of its own and not part of {@link #connect}, so that a failed
     * handshake can be told apart from an unreachable listener. They are
     * different faults and they need different answers: one is a certificate,
     * the other is a network.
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
        if (tls != null) {
            // A second handshake on the same socket. This happens exactly
            // once, and only over TCPS: the listener answers the first
            // CONNECT with RESEND and hands the socket to a server process,
            // which starts a TLS session of its own. Carrying the old one on
            // gets a plaintext fatal alert, because the new peer is waiting
            // for a ClientHello and is being sent application data. See
            // OracleSession.
            tls.discard();
            tls = null;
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

    /**
     * Sends the CONNECT packet and reads the answer.
     *
     * @param connectString the connect description, that is the
     *                      {@code (DESCRIPTION=...)}-Text
     * @return the packet type of the answer - ACCEPT, REDIRECT, RESEND or REFUSE
     */
    public int sendConnect(String connectString) throws IOException {
        byte[] description = connectString.getBytes(java.nio.charset.StandardCharsets.US_ASCII); // seclume-allow: the connect description, protocol text and never a secret
        if (description.length > 0xffff) {
            throw new IOException("the connect description is too long: " + description.length);
        }

        out.rewind();
        out.putZeroes(NsPacket.HEADER_SIZE);           // header is filled in later
        out.putShort((short) VERSION_SENT);
        out.putShort((short) NsPacket.VERSION_MINIMUM);
        out.putShort((short) SERVICE_OPTIONS);
        out.putShort((short) SDU);
        out.putShort((short) TDU);
        out.putShort((short) PROTOCOL_CHARACTERISTICS);
        out.putShort((short) 0);                       // Line turnaround
        out.putShort((short) 0x0100);                  // a fixed value
        out.putShort((short) description.length);
        out.putShort((short) CONNECT_DATA_OFFSET);
        out.putInt(MAX_RECEIVABLE_DATA);
        out.putByte(connectFlags);
        out.putByte(connectFlags);
        out.putShort((short) 0);                       // Cross-Facility 0
        out.putShort((short) CROSS_FACILITY);
        // The rest up to the start of the description is filler, with one
        // exception: at byte 60 the packet size appears once more, this time
        // four bytes wide. That is the form which allows large SDUs.
        out.putZeroes(60 - out.position());
        out.putInt(LARGE_SDU);
        out.putZeroes(CONNECT_DATA_OFFSET - out.position());
        out.putBytes(java.lang.foreign.MemorySegment.ofArray(description), 0, description.length);

        writeHeader(out.position(), NsPacket.TYPE_CONNECT, 0);
        flush();
        return nextPacket();
    }

    /**
     * Starts a DATA packet - TTC sits inside it, the actual database
     * protocol.
     *
     * <p>Unlike with CONNECT, the negotiated header form applies here: after
     * an ACCEPT with version 320 the length is four bytes wide.
     */
    public WireBuffer beginData() {
        out.rewind();
        out.putZeroes(NsPacket.HEADER_SIZE);
        out.putShort((short) 0);                       // data flags
        if (piggyback != null) {
            piggyback.writeInto(out);
        }
        callStart = out.position();
        return out;
    }

    // ---- the TTC field version ---------------------------------------------

    /**
     * The TTC field version both ends speak - ours, lowered to the server's
     * when it announces less (see {@link TtcProtocol}). It decides which
     * fields a message has: what came with 23.1 is absent before it.
     */
    private int ttcFieldVersion = TtcDataTypes.FIELD_VERSION;
    /** Where the call of the current message starts, behind any piggyback. */
    private int callStart;

    /** From 23.1 (extension 1) on, every call carries an eight-byte token number. */
    static final int FIELD_VERSION_TOKEN_NUMBER = 18;

    public int ttcFieldVersion() {
        return ttcFieldVersion;
    }

    /** The instance the login answer named; read from any thread. */
    private volatile space.seclume.oracle.OracleInstance instance;

    /** The instance the login answer named, or null. */
    public space.seclume.oracle.OracleInstance instance() {
        return instance;
    }

    /** Taken from the login's answer. */
    public void instance(space.seclume.oracle.OracleInstance named) {
        instance = named;
    }

    /**
     * The session the last login answer named: {@code AUTH_SESSION_ID} and
     * {@code AUTH_SERIAL_NUM}, as the server wrote them, or null. A session
     * opened through this one names it by these two - see
     * TtcLogin.sessionThrough. Numbers, not secrets.
     */
    private String sessionId;
    private String serialNumber;

    /** The session id of the last login answer, or null. */
    public String sessionId() {
        return sessionId;
    }

    /** The serial number of the last login answer, or null. */
    public String serialNumber() {
        return serialNumber;
    }

    /** Names the session again - after a login whose answer named another. */
    void keepSession(String id, String serial) {
        sessionId = id;
        serialNumber = serial;
    }

    /** Taken from a login's answer. */
    void loggedIn(java.util.List<TtcParameters.Pair> pairs) {
        String id = null;
        String serial = null;
        if (pairs != null) {
            for (TtcParameters.Pair pair : pairs) {
                switch (pair.name()) {
                    case "AUTH_SESSION_ID" -> id = pair.value();
                    case "AUTH_SERIAL_NUM" -> serial = pair.value();
                    default -> { }
                }
            }
        }
        sessionId = id;
        serialNumber = serial;
    }

    /** Takes the server's field version; ours is never raised by it. */
    public void serverFieldVersion(int server) {
        ttcFieldVersion = Math.min(TtcDataTypes.FIELD_VERSION, server);
    }

    /**
     * Whether the server flags the last packet of every answer - protocol 319
     * (23ai) and newer. Before it, the end of an answer is its closing status
     * message, and the reader has to find it there; see OracleSession.
     */
    public boolean marksEndOfAnswer() {
        return protocolVersion >= NsPacket.VERSION_END_OF_RESPONSE;
    }

    /**
     * Told by the reader that an answer is complete, for a server that does
     * not flag it: from here nobody waits, and a break has no reader for the
     * markers it would provoke - what the flag does below for newer servers.
     */
    public void answerRead() {
        if (!marksEndOfAnswer()) {
            synchronized (breakLock) {
                awaitingAnswer = false;
                // As for the flag: a break the server has not answered yet
                // is answered after this - its markers and ORA-01013 belong
                // to this call. See lateBreak.
                if (breakInFlight) {
                    breakInFlight = false;
                    lateBreak = true;
                }
            }
        }
    }

    /** Whether calls carry a token number - 23.1 and newer. */
    public boolean tokenNumbers() {
        return ttcFieldVersion >= FIELD_VERSION_TOKEN_NUMBER;
    }

    /**
     * Every call is written as 23.1 has it: type, function, sequence number,
     * then the token number - always zero, so one byte. For a server before
     * 23.1 that byte is taken out here, in one place, instead of in every
     * message: the call itself and a piggyback in front of it. 18c and 21c
     * read the token as the next field, and the login ended in ORA-03120
     * (compatibility run, 07.10.2026).
     */
    private void dropTokenNumbers() {
        int piggybackStart = NsPacket.HEADER_SIZE + NsPacket.DATA_FLAGS_SIZE;
        dropTokenNumberAt(callStart, TtcMessage.TYPE_FUNCTION);
        if (callStart > piggybackStart) {
            dropTokenNumberAt(piggybackStart, TtcMessage.TYPE_PIGGYBACK);
        }
    }

    private void dropTokenNumberAt(int message, int type) {
        int token = message + 3;
        int end = out.position();
        if (token >= end || (out.getByte(message) & 0xff) != type || out.getByte(token) != 0) {
            return;
        }
        java.lang.foreign.MemorySegment.copy(out.segment(), token + 1, out.segment(), token,
                end - token - 1);
        out.position(end - 1);
    }

    /**
     * Something to write at the head of every DATA packet.
     *
     * <p>There is exactly one use of it - {@link TtcClose}, giving cursors
     * back - and it is a hook rather than a call at each send site for the
     * reason every such thing is: a driver has several places that send, and
     * one of them written later would forget. See
     * {@code OracleSession.nextCall}, which is the same argument about call
     * numbers.
     */
    @FunctionalInterface
    public interface Piggyback {
        /** Writes nothing when there is nothing to say. */
        void writeInto(WireBuffer out);
    }

    private Piggyback piggyback;

    /** Sets what rides in front of the next calls, or {@code null} for none. */
    public void piggyback(Piggyback writer) {
        this.piggyback = writer;
    }

    /**
     * Sends a marker packet.
     *
     * <p>Markers are the protocol's out-of-band channel: the server uses them
     * to say "stop what you are doing, an answer of a different kind is
     * coming", and it waits for the client to acknowledge with a reset before
     * it sends that answer. A client that does not answer waits forever - and
     * that looks like a hung network, not like a protocol step.
     *
     * <p>The body is three bytes and always the same shape: {@code 01 00} and
     * the marker type.
     */
    public void sendMarker(int markerType) throws IOException {
        out.rewind();
        out.putZeroes(NsPacket.HEADER_SIZE);
        out.putByte((byte) 1);
        out.putByte((byte) 0);
        out.putByte((byte) markerType);
        writeHeader(out.position(), NsPacket.TYPE_MARKER, 0);
        flush();
    }

    /**
     * Answers the server's markers and reads on until a packet that is not
     * one.
     *
     * <p><b>Oracle does not simply send an error.</b> It sends a break marker
     * and a reset marker and waits for the client to answer with a reset of
     * its own; only then does the error arrive. A caller that does not know
     * this sees a MARKER where it expected data and reports whatever it
     * happens to be doing as broken - which is how a rejected password came
     * to be reported as a failed connection, with the SQLState of one.
     *
     * <p>Here rather than in each caller because it is a property of this
     * layer, and because two implementations of it drift: the login had none
     * and the statement path had one for months.
     *
     * @param type the packet type just read
     * @return the type of the first packet that was not a marker
     */
    public int answerMarkers(int type) throws IOException {
        boolean sawReset = false;
        int current = type;
        while (current == NsPacket.TYPE_MARKER) {
            synchronized (breakLock) {
                // The server is answering a break - or a failure, which
                // clears the way the same. Either way nothing is owed.
                breakInFlight = false;
                lateBreak = false;
            }
            sawReset |= markerType() == NsPacket.MARKER_RESET;
            if (sawReset) {
                sendMarker(NsPacket.MARKER_RESET);
                resets++;
                if (nativeEncryption != null) {
                    nativeEncryption.reset();       // both ends derive the checksum keys anew
                }
                sawReset = false;
            }
            current = nextPacket();
        }
        return current;
    }

    /**
     * Reads the server's late answer to a break and throws it away - the
     * markers, the reset they ask for, and the error behind them.
     *
     * <p>Only reached when a call ended without its caller asking
     * {@link #takeLateBreak()}: the LOB calls, the login. The call has
     * already reported its outcome, and the error belongs to nothing that is
     * still running; left on the wire, it would be the next statement's.
     */
    private void discardLateBreak() throws IOException {
        lateBreak = false;
        int type = answerMarkers(nextPacket());
        // Without the flag (before 319) the break's answer is the one packet
        // after its markers: the ORA-01013 status, nothing more.
        while (type == NsPacket.TYPE_DATA && marksEndOfAnswer()
                && (dataFlags & NsPacket.DATA_FLAGS_END_OF_RESPONSE) == 0) {
            type = answerMarkers(nextPacket());
        }
    }

    /** The kind of a marker packet, out of its body. */
    public int markerType() {
        return in.getByte(NsPacket.HEADER_SIZE + 2) & 0xff;
    }

    /**
     * How often this connection has waited for an answer.
     *
     * <p>Counted here because this is the one place every request goes
     * through. See {@link space.seclume.RoundTrips} for what the
     * number is good for.
     */
    private long roundTrips;

    /** Every byte of every packet received - what a fetch size is sized by. */
    private long bytesReceived;

    public long bytesReceived() {
        return bytesReceived;
    }

    public long roundTrips() {
        return roundTrips;
    }

    /**
     * Whether a request has gone out whose answer has not arrived in full.
     *
     * <p>Only read by {@link #sendBreak()}, and it is what makes that method
     * safe. Oracle answers a break with markers of its own, and those markers
     * are read by whoever is waiting for the answer. Sent when nobody is
     * waiting, they would sit on the wire until the next statement read them
     * instead of its own answer.
     *
     * <p>Volatile: set and cleared on the working thread, read on the thread
     * that cancels.
     */
    private volatile boolean awaitingAnswer;

    /**
     * Guards the moment a break is sent against the moment an answer ends.
     *
     * <p>Without it, a break could be judged "in flight" just before the
     * answer's last packet was read, and nobody would expect the markers it
     * provokes.
     */
    private final Object breakLock = new Object();

    /** A break went out during the call now in flight, and no marker has answered it yet. */
    private boolean breakInFlight;

    /**
     * The call ended normally although a break was sent during it - so the
     * server will act on the break <b>after</b> the answer: markers, and an
     * ORA-01013 behind them.
     *
     * <p>Measured against 23ai: a PL/SQL block in {@code dbms_session.sleep}
     * finishes its sleep, answers as if nothing had happened, and only then
     * takes the break. The markers and the error were then read by the
     * <b>next</b> statement, which failed as "cancelled" - a query timeout
     * that fired late cancelled the wrong statement. python-oracledb reports
     * the ORA-01013 on the call that was cancelled, and so does this driver
     * now: see {@link #takeLateBreak()}. {@link #sendData()} clears a late
     * break nobody took before the next request goes out.
     */
    private volatile boolean lateBreak;

    /** How many resets this channel has answered - see {@link #resets()}. */
    private long resets;

    /**
     * How many times the server has asked for a reset and been given one.
     *
     * <p>A reset clears what the server has been sent and not yet read - on a
     * pipeline, the calls behind a refused one. Measured on Oracle 23.26
     * Free: a duplicate key in the second of four calls in flight came back
     * as two markers and the error, and the third and fourth never ran and
     * were never answered. A refusal answered without markers leaves them
     * alone; this count is how the caller tells the two apart.
     */
    public long resets() {
        return resets;
    }

    /**
     * Whether the answer just read is followed by the server's reaction to a
     * break - and if so, it is now the caller's to read. Asking clears it.
     */
    public boolean takeLateBreak() {
        synchronized (breakLock) {
            boolean owed = lateBreak;
            lateBreak = false;
            return owed;
        }
    }

    /**
     * Tells the server to abandon the call this connection is waiting on.
     *
     * <p>Oracle's break is a MARKER packet down the same socket - the
     * connection running the call is blocked reading, and a socket is full
     * duplex, so the write does not wait for the read. What comes back is not
     * an error but <b>more markers</b>: a break and a reset, which the reading
     * thread answers with a reset of its own (see {@link #answerMarkers}), and
     * only then does {@code ORA-01013} arrive as an ordinary TTC error. That
     * whole dance already existed here for failed statements; a break is the
     * same conversation started from this end.
     *
     * <p><b>Its own buffer, not the send buffer.</b> This is called from
     * another thread by definition, and the send buffer belongs to whoever
     * wrote the request that is currently in flight.
     *
     * <p>Does nothing when no call is in flight, and that is not laziness: the
     * markers the server would answer with have no reader, and the next
     * statement would find them where its own answer should be. A
     * query-timeout thread that fires just after its query finished is the
     * ordinary case, not the exotic one.
     *
     * <p><b>The urgent byte first, and the marker is not enough without it.</b>
     * Measured against a real 23ai listener: the marker packet alone goes out,
     * framed exactly as the reset marker that already works in the failure
     * path, and the server carries on sleeping. It is not reading the socket -
     * it is running the statement - so the marker waits in its receive buffer
     * until the thing it was meant to stop has finished. The {@code !} sent as
     * TCP urgent data is what raises {@code SIGURG} on the far side and makes
     * the server look up. Oracle accepts the marker on its own only when the
     * listener is configured with {@code DISABLE_OOB=ON}, which is why the
     * marker is still sent behind it rather than instead of it.
     *
     * <p><b>When the server acts on it</b> is the server's affair: a
     * long-running query is interrupted within the second, a PL/SQL block in
     * {@code dbms_session.sleep} sleeps to its end first - python-oracledb
     * sees the same against the same server. Then the answer arrives as if
     * nothing had happened and the break's markers follow it; see
     * {@link #lateBreak} for whose they are.
     *
     * <p>The urgent byte goes to the <b>transport</b> and not through the TLS
     * layer, which is correct and not a shortcut: it is a signal on the
     * connection rather than data in the stream, and TLS has nowhere to put
     * it. A transport that cannot send urgent data says so and the marker
     * goes on its own - which is the right behaviour for a listener that
     * disabled OOB, and no worse than nothing for one that did not.
     *
     * @return whether a break was actually sent
     */
    public boolean sendBreak() throws IOException {
        synchronized (breakLock) {
            if (TRACE) {
                System.err.println("[ns] -> break, " + (awaitingAnswer
                        ? "a call is in flight" : "nothing in flight - not sent"));
            }
            if (!awaitingAnswer) {
                return false;
            }
            breakInFlight = true;
            return writeBreak();
        }
    }

    private boolean writeBreak() throws IOException {
        try {
            // The byte itself carries no meaning to Oracle beyond "there is
            // urgent data"; '!' is what every client sends.
            channel.sendUrgent('!');
        } catch (IOException cannot) {
            // A transport without urgent data. The marker below still reaches
            // a listener with DISABLE_OOB=ON.
        }
        // Closed again at once: a WireBuffer is native memory in a shared
        // arena, which no collector frees - left open, every cancel and
        // every query timeout kept a few bytes for good.
        try (WireBuffer marker = new WireBuffer(NsPacket.HEADER_SIZE + 3)) {
            marker.putZeroes(NsPacket.HEADER_SIZE);
            marker.putByte((byte) 1);
            marker.putByte((byte) 0);
            marker.putByte((byte) NsPacket.MARKER_TYPE_BREAK);
            int length = marker.position();
            if (NsPacket.hasLargeLength(protocolVersion)) {
                marker.putByteAt(0, (byte) (length >>> 24));
                marker.putByteAt(1, (byte) (length >>> 16));
                marker.putByteAt(2, (byte) (length >>> 8));
                marker.putByteAt(3, (byte) length);
            } else {
                marker.putByteAt(0, (byte) (length >>> 8));
                marker.putByteAt(1, (byte) length);
            }
            marker.putByteAt(4, (byte) NsPacket.TYPE_MARKER);
            java.nio.ByteBuffer view = marker.view();
            view.clear().position(0).limit(length);
            writeAll(view);
        }
        return true;
    }

    /**
     * The flight recorder, or {@code null} when nobody asked for one.
     *
     * <p>See {@link space.seclume.Flight}.
     */
    private space.seclume.internal.FlightRecorder flight;
    /**
     * Whether the message being written carries the credential.
     *
     * <p><b>Oracle's answer to the withholding question is different again.</b>
     * The password never travels as itself: O5LOGON sends it AES-encrypted and
     * hex-encoded, so the length of the second login message is the length of
     * a ciphertext rounded up to the block size - which is the password's
     * length to within sixteen bytes. Coarser than PostgreSQL's cleartext case
     * and finer than nothing, and a ring buffer in this process is the wrong
     * place to keep either.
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

    /** The next DATA packet carries the credential - see {@link #writingCredential}. */
    public void nextPacketCarriesTheCredential() {
        this.writingCredential = true;
    }

    /**
     * The name of what is in a packet, for a diagnostic.
     *
     * <p>A DATA packet is named by its TTC message type, because every one of
     * them is a DATA packet and a recording that said so ten times in a row
     * would show nothing. The other packet types name themselves.
     */
    private String nameOf(int packetType, int ttc) {
        if (packetType != NsPacket.TYPE_DATA) {
            return NsPacket.typeName(packetType);
        }
        return ttc < 0 ? "DATA" : "DATA/" + TtcMessage.typeName(ttc);
    }

    /** Finishes the DATA packet and sends it. */
    public void sendData() throws IOException {
        if (lateBreak) {
            discardLateBreak();
        }
        synchronized (breakLock) {
            awaitingAnswer = true;
            breakInFlight = false;
        }
        roundTrips++;
        if (!tokenNumbers()) {
            dropTokenNumbers();
        }
        if (flight != null) {
            int ttc = out.position() > NsPacket.HEADER_SIZE + NsPacket.DATA_FLAGS_SIZE
                    ? out.getByte(NsPacket.HEADER_SIZE + NsPacket.DATA_FLAGS_SIZE) & 0xff
                    : -1;
            flight.record(true, nameOf(NsPacket.TYPE_DATA, ttc),
                    writingCredential ? space.seclume.Flight.WITHHELD : out.position());
            writingCredential = false;
        }
        int total = out.position();
        try {
            if (nativeEncryption != null) {
                sendSealed(total);
                return;
            }
            if (total <= negotiatedSdu) { // mutation-equivalent: at exactly the SDU sendSplit writes the same one packet - beginData's data flags are 0, which it writes too
                writeHeader(total, NsPacket.TYPE_DATA, 0);
                flush();
                return;
            }
            sendSplit(total);
        } catch (IOException | RuntimeException failed) {
            // Half sent, or not at all: the message is not coming back, and
            // left in the buffer it said "a call in flight" for as long as the
            // channel lived - a session broken this way refused every
            // hand-over as busy instead of saying it was closed (seclume review
            // loop, 06.12.2026). Its bind values go too.
            discardUnsent();
            throw failed;
        }
    }

    /** Wipes and empties the send buffer - clear() zeroes what was written, rewind() would not. */
    private void discardUnsent() {
        out.clear();
    }

    /**
     * Sends the message in {@code out} under Native Network Encryption: in
     * packets small enough that each, sealed, stays within the SDU - the
     * checksum and the padding make it longer - each sealed on its own, the
     * data flags in the clear as the protocol has them.
     */
    private void sendSealed(int total) throws IOException {
        final int prefix = NsPacket.HEADER_SIZE + NsPacket.DATA_FLAGS_SIZE;
        int room = negotiatedSdu - prefix - nativeEncryption.overhead();
        if (sealed == null) {
            sealed = new WireBuffer(negotiatedSdu + 64);
        }
        sealed.ensureCapacity(negotiatedSdu + 64);
        int flags = total >= prefix ? readOutBigEndian(NsPacket.HEADER_SIZE, 2) : 0;
        int at = prefix;
        do {
            int length = Math.min(room, total - at);
            int size = prefix + nativeEncryption.seal(out.segment(), at, length,
                    sealed.segment(), prefix);
            writeHeaderInto(sealed, 0, size, NsPacket.TYPE_DATA, 0);
            sealed.putByteAt(NsPacket.HEADER_SIZE, (byte) (flags >>> 8));
            sealed.putByteAt(NsPacket.HEADER_SIZE + 1, (byte) flags);
            ByteBuffer view = sealed.view();
            view.clear().position(0).limit(size);
            writeAll(view);
            at += length;
        } while (at < total);
        sealed.segment().asSlice(0, Math.min(sealed.capacity(), negotiatedSdu + 64))
                .fill((byte) 0);
        out.segment().asSlice(0, total).fill((byte) 0);
        out.clear();
    }

    private int readOutBigEndian(int at, int length) {
        int value = 0;
        for (int i = 0; i < length; i++) {
            value = (value << 8) | (out.getByte(at + i) & 0xff);
        }
        return value;
    }

    /**
     * Sends a message that is larger than one packet.
     *
     * <p>A 200 000 character bind value does not fit in a packet, and the
     * server does not say so politely: it resets the connection. The reference
     * client splits, and measurement says exactly how - packets of the
     * negotiated SDU, data flags zero on every one of them, and only the
     * <b>first</b> carries the TTC message type. Everything after it is raw
     * continuation, the same shape in which large answers arrive.
     *
     * <p>No copying: the ten bytes a continuation packet needs for its own
     * header sit directly in front of its payload, and they belong to the
     * packet before it - which has already gone out.
     */
    private void sendSplit(int total) throws IOException {
        final int prefix = NsPacket.HEADER_SIZE + 2;   // header plus the data flags
        final int payload = negotiatedSdu - prefix;
        int at = prefix;
        while (at < total) {
            int length = Math.min(payload, total - at);
            int start = at - prefix;
            writeHeaderAt(start, prefix + length, NsPacket.TYPE_DATA, 0);
            out.putByteAt(start + NsPacket.HEADER_SIZE, (byte) 0);
            out.putByteAt(start + NsPacket.HEADER_SIZE + 1, (byte) 0);
            writeRange(start, prefix + length);
            at += length;
        }
        out.clear();
    }

    /** Fills length, type and flags into the packet header. */
    private void writeHeader(int length, int type, int flags) {
        writeHeaderAt(0, length, type, flags);
    }

    /** The same, for a packet that does not start at the beginning of the buffer. */
    private void writeHeaderAt(int offset, int length, int type, int flags) {
        writeHeaderInto(out, offset, length, type, flags);
    }

    /** The same, into any buffer - the sealed packets of native encryption have their own. */
    private void writeHeaderInto(WireBuffer target, int offset, int length, int type, int flags) {
        if (NsPacket.hasLargeLength(protocolVersion)) {
            putBigEndian(target, offset, length, 4);
        } else {
            putBigEndian(target, offset, length, 2);
            putBigEndian(target, offset + 2, 0, 2);
        }
        target.putByteAt(offset + 4, (byte) type);
        target.putByteAt(offset + 5, (byte) flags);
        target.putByteAt(offset + 6, (byte) 0);
        target.putByteAt(offset + 7, (byte) 0);
    }

    private static void putBigEndian(WireBuffer target, int at, int value, int length) {
        for (int i = 0; i < length; i++) {
            target.putByteAt(at + i, (byte) (value >>> (8 * (length - 1 - i))));
        }
    }

    private void flush() throws IOException {
        writeRange(0, out.position());
        out.clear();
    }

    /** Writes a buffer that is not the send buffer - see {@link #sendBreak}. */
    private void writeAll(ByteBuffer view) throws IOException {
        if (tls != null) {
            tls.write(view);
            return;
        }
        while (view.hasRemaining()) {
            channel.write(view);
        }
    }

    /** Writes one stretch of the send buffer, whole. */
    private void writeRange(int from, int length) throws IOException {
        if (TRACE) {
            trace("->", in(out, from + 4), in(out, from + 5), length,
                    from + 10 < out.position() ? in(out, from + 8) * 256 + in(out, from + 9) : 0,
                    from + 12 <= out.position() ? in(out, from + 10) : -1,
                    from + 13 <= out.position() ? in(out, from + 11) : -1,
                    from + 14 <= out.position() ? in(out, from + 12) : -1);
        }
        ByteBuffer view = out.view();
        view.clear().position(from).limit(from + length);
        if (tls != null) {
            tls.write(view);
        } else {
            while (view.hasRemaining()) {
                channel.write(view);
            }
        }
    }

    /**
     * Reads the next packet, past any in-band notification that the session
     * is ending - see {@link #sessionEnding()}.
     *
     * @return the packet type; the buffer then stands at the content
     */
    public int nextPacket() throws IOException {
        while (true) {
            int type = readPacket();
            if (type != NsPacket.TYPE_CONTROL || !sessionEndingNotice()) {
                return type;
            }
        }
    }

    /** The control command of an in-band notification. */
    static final int CONTROL_INBAND_NOTIFICATION = 8;
    /** TNS-12572: the session is to end - its service stopped or is draining. */
    static final int SESSION_SHUTDOWN = 12572;
    /** TNS-12573: the same, as a message from the server. */
    static final int INBAND_MESSAGE = 12573;

    private volatile boolean sessionEnding;

    /**
     * Whether the server said, in band, that this session is to end: its
     * service was stopped or is draining for maintenance. The call it arrived
     * in is answered as ever; the session should not be lent again.
     */
    public boolean sessionEnding() {
        return sessionEnding;
    }

    /**
     * Takes the control packet just read if it is the notice that the
     * session is ending: a command, four bytes of flags, the error number,
     * four more bytes. Anything else is left to the caller, which refuses
     * it as before.
     */
    private boolean sessionEndingNotice() throws IOException {
        int at = in.position();
        if (in.limit() - at < 10 || readBigEndian(at, 2) != CONTROL_INBAND_NOTIFICATION) {
            return false;
        }
        int error = readBigEndian(at + 6, 4);
        if (error != SESSION_SHUTDOWN && error != INBAND_MESSAGE) {
            return false;
        }
        sessionEnding = true;
        return true;
    }

    private int readPacket() throws IOException {
        // Whatever the socket already delivered beyond the last packet stays.
        // Two markers arrive in one go, and a client that throws the second one
        // away waits for a packet it has already read - which looks like a hung
        // network and is none. The same mistake cost a day in the TDS channel.
        int leftover = filled - packetEnd;
        if (leftover > 0) {
            java.lang.foreign.MemorySegment.copy(in.segment(), packetEnd,
                    in.segment(), 0, leftover);
        }
        // What is behind the leftover is the packet just consumed - rows, a
        // LOB, whatever the server sent. It stays in native memory until
        // something longer happens to cover it, which after a long answer
        // followed by a short one is never. The heap dump harness cannot see
        // this buffer, so nothing else would have found it.
        int keep = Math.max(leftover, 0);
        // Up to where the bytes reached: nothing is written behind filled -
        // reads land below it, native encryption opens in place - so the rest
        // is still zero. The whole 32 KB went at every packet.
        if (filled > keep) {
            in.segment().asSlice(keep, filled - keep).fill((byte) 0);
        }
        in.rewind();
        filled = keep;
        packetEnd = 0;
        fill(NsPacket.HEADER_SIZE);
        int length;
        if (NsPacket.hasLargeLength(protocolVersion)) {
            length = readBigEndian(0, 4);
        } else {
            length = readBigEndian(0, 2);
        }
        if (length < NsPacket.HEADER_SIZE) {
            throw new IOException("the server announced a packet of " + length + " bytes");
        }
        // And an upper bound, because the lower one alone lets a length off
        // the wire reach an allocator. A four-byte length of 0x7fffffff grew
        // the receive buffer towards two gigabytes and failed inside the JDK
        // with "Segment is too large to wrap as ByteBuffer" - an
        // IllegalStateException out of executeQuery, on the way to an
        // OutOfMemoryError on a machine with more room. The negotiated SDU is
        // what the two ends agreed this connection would use; anything beyond
        // it is not a packet this conversation can contain.
        int most = Math.max(negotiatedSdu, SDU) * 2;
        if (length > most) {
            throw new IOException("the server announced a packet of " + length
                    + " bytes, and this connection negotiated " + negotiatedSdu);
        }
        packetType = in.getByte(4) & 0xff;
        fill(length);
        packetEnd = length;
        bytesReceived += length;
        in.position(NsPacket.HEADER_SIZE);
        in.limit(length);

        if (packetType == NsPacket.TYPE_DATA) {
            dataFlags = readBigEndian(NsPacket.HEADER_SIZE, 2);
            int contents = NsPacket.HEADER_SIZE + NsPacket.DATA_FLAGS_SIZE;
            if (nativeEncryption != null && length > contents) {
                // Opened in place; the packet's end on the wire stays where
                // it was, for whatever the socket delivered behind it.
                int plain = nativeEncryption.open(in.segment(), contents, length - contents);
                in.limit(contents + plain);
            }
            in.position(contents);
            if ((dataFlags & NsPacket.DATA_FLAGS_END_OF_RESPONSE) != 0) {
                // The answer is complete: from here until the next request
                // nobody is waiting, and a break would have no reader for the
                // markers it provokes. See sendBreak - and lateBreak for a
                // break the server has not acted on yet.
                synchronized (breakLock) {
                    awaitingAnswer = false;
                    if (breakInFlight) {
                        breakInFlight = false;
                        lateBreak = true;
                    }
                }
            }
        } else {
            dataFlags = 0;
        }
        packetFlags = in.getByte(5) & 0xff;
        if (flight != null) {
            int at = in.position();
            flight.record(false, nameOf(packetType,
                    packetType == NsPacket.TYPE_DATA && at < in.limit()
                            ? in.getByte(at) & 0xff : -1), length);
        }
        if (TRACE) {
            int at = in.position();
            trace("<-", packetType, in.getByte(5) & 0xff, length, dataFlags,
                    at < in.limit() ? in.getByte(at) & 0xff : -1,
                    at + 1 < in.limit() ? in.getByte(at + 1) & 0xff : -1,
                    at + 2 < in.limit() ? in.getByte(at + 2) & 0xff : -1);
        }
        return packetType;
    }

    /** The flags byte of the last packet read - see {@link #packetFlags()}. */
    private int packetFlags;

    /**
     * The flags in the header of the last packet read. Only a RESEND's are
     * read: {@link NsPacket#FLAG_TLS_RENEGOTIATE} there says whether the
     * server process wants a TLS session of its own.
     */
    public int packetFlags() {
        return packetFlags;
    }

    /**
     * Writes down every packet, in both directions.
     *
     * <p>For the one question that decides such cases: <b>who is waiting for
     * whom</b>. A driver that reads an answer nobody owes it hangs, and the
     * stack trace then points at a socket read and says nothing about the
     * request that never was. The record shows it at a glance - every line is
     * one packet, and the last outgoing one before a read that never returns is
     * the culprit.
     *
     * <p><b>Contents are never written down</b>, only the frame: direction,
     * packet type, flags, length, and the first three bytes of the TTC message,
     * which are message type, function and sequence number. The login travels
     * through here too, and a trace switch that leaks a password would be a
     * worse bug than the one it is meant to find.
     */
    private void trace(String direction, int type, int flags, int length, int dataFlags,
                       int ttcType, int ttcFunction, int ttcSequence) {
        StringBuilder line = new StringBuilder(96); // seclume-allow: protocol frame, never content
        line.append("[ns] ").append(direction)
                .append(" typ=").append(type)
                .append(" flags=0x").append(Integer.toHexString(flags))
                .append(" len=").append(length)
                .append(" datenflags=0x").append(Integer.toHexString(dataFlags));
        // Only a DATA packet carries a TTC message; for the others the bytes
        // at that place mean something else, and printing them as a message
        // type would send the reader after a ghost.
        if (type == NsPacket.TYPE_DATA && ttcType >= 0) {
            line.append(" ttc=").append(ttcType).append(' ')
                    .append(TtcMessage.typeName(ttcType));
            if (ttcType == TtcMessage.TYPE_FUNCTION) {
                line.append(" funktion=").append(ttcFunction)
                        .append(" folge=").append(ttcSequence);
            }
        }
        System.err.println(line);
    }

    private static int in(space.seclume.internal.WireBuffer buffer, int at) {
        return buffer.getByte(at) & 0xff;
    }

    private int readBigEndian(int at, int length) {
        int value = 0;
        for (int i = 0; i < length; i++) {
            value = (value << 8) | (in.getByte(at + i) & 0xff);
        }
        return value;
    }

    /**
     * Evaluates an ACCEPT: the server names the protocol level it speaks and
     * the packet size it settles for.
     */
    public void readAccept() throws IOException {
        int version = readBigEndian(NsPacket.HEADER_SIZE, 2);
        int sdu = readBigEndian(NsPacket.HEADER_SIZE + 4, 2);
        this.protocolVersion = version;
        if (sdu > 0 && sdu < LEAST_SDU) {
            // With no room beside the header a call was split into packets without end.
            throw new IOException("the server settled for packets of " + sdu
                    + " bytes, where Oracle's smallest are " + LEAST_SDU);
        }
        this.negotiatedSdu = sdu > 0 ? sdu : SDU;
        if (packetEnd > 23) {
            acceptFlags0 = in.getByte(22) & 0xff;
            acceptFlags1 = in.getByte(23) & 0xff;
        }
        // From 318 on, four more flag bytes behind the large SDU and TDU (and
        // five bytes nobody reads). One of them says the server takes
        // FAST_AUTH - protocol, data types and the first login step in one
        // message. 23ai sets it; 18c and 21c send the field empty and close
        // the connection on a FAST_AUTH (compatibility run, 07.10.2026).
        int flagsAt = NsPacket.HEADER_SIZE + 33;
        fastAuth = version >= 318 && packetEnd >= flagsAt + 4
                && (readBigEndian(flagsAt, 4) & ACCEPT_FLAG_FAST_AUTH) != 0;
        if (TRACE) {
            System.err.println("[ns] accept version=" + version + " sdu=" + sdu
                    + " flags=0x" + Integer.toHexString(acceptFlags0) + "/0x"
                    + Integer.toHexString(acceptFlags1));
        }
    }

    /** The ACCEPT flag that says FAST_AUTH is understood. */
    static final int ACCEPT_FLAG_FAST_AUTH = 0x10000000;
    private boolean fastAuth;

    /**
     * Whether the server takes FAST_AUTH; otherwise protocol, data types and
     * the login go one by one. Only meaningful after {@link #readAccept}.
     */
    public boolean supportsFastAuth() {
        return fastAuth;
    }

    /**
     * Whether the ACCEPT says the server wants the advanced negotiation - it
     * then hangs up on TTC. Only meaningful after {@link #readAccept}.
     */
    public boolean serverWantsNegotiation() {
        return AdvancedNegotiation.wanted(acceptFlags0, acceptFlags1);
    }

    /**
     * Offers the advanced negotiation in the CONNECT - before
     * {@link #sendConnect}. Without it the server never starts one; with it
     * the server may, and then waits for it before TTC.
     */
    public void offerNegotiation() {
        connectFlags = CONNECT_FLAGS_NEGOTIATING;
    }

    /**
     * After the ACCEPT: runs the advanced negotiation when the server asks for
     * it, and switches Native Network Encryption on when it was agreed.
     *
     * @return what the connection now runs under, e.g. {@code AES256/SHA256},
     *         or null without encryption
     */
    public String negotiate(AdvancedNegotiation.Mode mode) throws IOException {
        return negotiate(mode, null);
    }

    /**
     * The same, with a login by the operating system when {@code authService}
     * is {@code KERBEROS5} or {@code NTS}: it runs inside the negotiation, so
     * the negotiation is required then, whatever {@code mode} says about
     * encryption.
     */
    public String negotiate(AdvancedNegotiation.Mode mode, String authService)
            throws IOException {
        boolean wanted = AdvancedNegotiation.wanted(acceptFlags0, acceptFlags1);
        // By default the server decides whether there is native encryption. Inside TLS it does
        // not: nothing of it is offered, so no key exchange over a group of the server's
        // choosing runs ahead of the login.
        AdvancedNegotiation.Mode offer = mode == AdvancedNegotiation.Mode.ACCEPTED && tls != null
                ? AdvancedNegotiation.Mode.OFF : mode;
        if (authService != null) {
            if (!wanted) {
                throw new IOException("the server does not negotiate, and Oracle's " + authService
                        + " login runs inside the negotiation - is "
                        + "SQLNET.AUTHENTICATION_SERVICES set to " + authService + " on it?");
            }
            nativeEncryption = AdvancedNegotiation.negotiate(this, offer, authService);
            return nativeEncryption == null ? null : nativeEncryption.description();
        }
        if (mode == AdvancedNegotiation.Mode.OFF) {
            if (wanted) {
                throw new IOException("the server requires Oracle native network encryption "
                        + "(SQLNET.ENCRYPTION_SERVER or CRYPTO_CHECKSUM_SERVER), and "
                        + "nativeEncryption=off - leave the option out, or set it to required");
            }
            return null;
        }
        if (!wanted) {
            if (mode == AdvancedNegotiation.Mode.REQUIRED) {
                throw new IOException("the server does not negotiate native encryption, and "
                        + "nativeEncryption=required");
            }
            return null;
        }
        nativeEncryption = AdvancedNegotiation.negotiate(this, offer, null);
        return nativeEncryption == null ? null : nativeEncryption.description();
    }

    /** What native encryption this connection runs under, or null. */
    public String nativeEncryption() {
        return nativeEncryption == null ? null : nativeEncryption.description();
    }

    /**
     * The address from a REDIRECT - the server sends a new connect
     * description the client is meant to connect to afresh.
     */
    public String readRedirect() {
        int length = readBigEndian(NsPacket.HEADER_SIZE, 2);
        in.position(NsPacket.HEADER_SIZE + 2);
        in.limit(NsPacket.HEADER_SIZE + 2 + length);
        return in.readString(length);
    }

    /** The reason from a REFUSE - text the server sends along. */
    public String readRefuse() {
        int rest = packetEnd - (NsPacket.HEADER_SIZE + 2);
        if (rest <= 0) {
            return "";
        }
        in.position(NsPacket.HEADER_SIZE + 2);
        in.limit(packetEnd);
        return in.readString(rest);
    }

    /**
     * Whether bytes behind the current packet have already arrived. Nothing
     * the server sends is unasked for, so while an answer is being read they
     * can only be more of it - and the reader need not look for its end yet.
     */
    public boolean moreReceived() {
        return filled > packetEnd;
    }

    private void fill(int needed) throws IOException {
        while (filled < needed) {
            in.ensureCapacity(Math.max(needed, in.capacity()));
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

    /** A channel on a transport somebody else opened - see OracleSession#resume. */
    public static NsChannel over(space.seclume.internal.Transport transport, int protocolVersion) {
        NsChannel channel = new NsChannel(transport);
        channel.protocolVersion = protocolVersion;
        return channel;
    }

    /**
     * A channel over a stream that already has a TLS layer on it.
     *
     * <p>The counterpart to {@link #tlsLayer()}: the stream was handed on
     * while encrypted, and the encryption goes with it. The server is told
     * nothing and notices nothing - the same TLS connection simply carries
     * on, which is why the session on it survives.
     */
    public static NsChannel over(space.seclume.internal.Transport transport, int protocolVersion,
            space.seclume.internal.TlsLayer tls) {
        NsChannel channel = over(transport, protocolVersion);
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

    /** Whether this connection is carried by TLS at all. */
    public boolean isEncrypted() {
        return tls != null;
    }

    /**
     * Whether bytes of an answer have arrived and wait to be read - in TLS or on the
     * transport - looked at without reading. Between calls the receive buffer may hold the
     * second marker of a pair, which belongs to the call before and is not input; unknown
     * counts as yes.
     */
    public boolean hasInput() {
        int waiting = tls != null ? tls.bytesWaiting() : channel.bytesWaiting();
        return waiting != 0;
    }

    /** The transport carrying this channel - for whoever has to hand it on. */
    public space.seclume.internal.Transport transport() {
        return channel;
    }

    /** This end's address on the connection, or null when the transport cannot say. */
    java.net.InetAddress localAddress() {
        return channel instanceof space.seclume.internal.SocketTransport socket
                ? socket.localAddress() : null;
    }

    /**
     * Whether nothing is half-written and no packet is half-read.
     *
     * <p>{@code filled} beyond {@code packetEnd} is not work in flight: the
     * socket delivers markers in pairs, and the second one waiting in the
     * buffer belongs to this conversation. What would be in flight is a packet
     * whose body has not arrived, and that cannot be the case between calls.
     */
    public boolean isIdle() {
        return out.position() == 0;
    }

    /** Puts another transport under this channel; the old one is not closed. */
    public void replaceTransport(space.seclume.internal.Transport replacement)
            throws java.io.IOException {
        if (!isIdle()) {
            throw new java.io.IOException("this channel has " + out.position()
                    + " bytes unsent");
        }
        this.channel = replacement;
        if (tls != null) {
            tls.replaceTransport(replacement);
        }
    }

    /** Gives the channel up without closing the transport - see OracleSession#detach. */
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
        if (sealed != null) {
            sealed.close();          // a scratch buffer, not part of what is handed over
            sealed = null;
        }
        out.close();
        in.close();
    }

    private boolean released;

    public int protocolVersion() {
        return protocolVersion;
    }

    public int negotiatedSdu() {
        return negotiatedSdu;
    }

    public int dataFlags() {
        return dataFlags;
    }

    public WireBuffer packet() {
        return in;
    }

    public boolean isOpen() {
        // Not open once handed over: the socket is still open, but it is
        // somebody else's now. Without this a connection whose session was
        // detached believed itself usable and reached into buffers already
        // given back - IllegalStateException instead of "closed" (08003).
        return !released && channel.isOpen();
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
        // Each step whatever the one before it threw: a TLS goodbye failing on
        // a dead socket left the native-encryption keys, the socket and both
        // buffers to the collector.
        try {
            if (tls != null) {
                // Says goodbye and releases the keys. On the own stack those are
                // native memory this layer allocated, so skipping it would leak
                // an arena per connection.
                tls.close();
            }
        } finally {
            try {
                if (nativeEncryption != null) {
                    nativeEncryption.close();
                }
            } finally {
                try {
                    if (sealed != null) {
                        sealed.close();
                    }
                } finally {
                    // The transport swallows its own close error - see Transport#close.
                    channel.close();
                    out.close();
                    in.close();
                }
            }
        }
    }
}
