package space.seclume.sqlserver.tds;

import java.io.IOException;
import java.sql.SQLException;
import java.sql.SQLNonTransientConnectionException;

import space.seclume.internal.WireBuffer;
import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.secret.SecretProvider;

/**
 * A session with a SQL Server.
 *
 * <p>The layer below JDBC: connect, log in, run statements, read results. It
 * knows the protocol but no {@code Connection}.
 *
 * <p>The connect sequence is four steps and each depends on the one before:
 *
 * <ol>
 *   <li>{@code PRELOGIN} - versions, and whether to encrypt.</li>
 *   <li>The TLS handshake, whose records travel <b>inside</b> TDS packets for
 *       the duration of the handshake and only afterwards the other way
 *       round. {@link TdsTls} handles that reversal.</li>
 *   <li>{@code LOGIN7} with the obfuscated password.</li>
 *   <li>The answer as a token stream, read by {@link LoginResponse}.</li>
 * </ol>
 *
 * <p>The password only lives for the length of step three and is zeroed
 * afterwards. The session does not hold on to it - not even for a reconnect;
 * for that the {@link SecretProvider} is asked again.
 */
public final class TdsSession implements AutoCloseable {

    /**
     * The header block in front of every SQL_BATCH and RPC: total length,
     * then one header of type 2 with the transaction descriptor.
     *
     * <pre>
     *   4  TotalLength, including these four bytes
     *   4  HeaderLength = 18
     *   2  HeaderType = 2, transaction descriptor
     *   8  TransactionDescriptor
     *   4  OutstandingRequestCount
     * </pre>
     *
     * <p>Leaving it out is not a protocol variant but a hard error: the server
     * reads the first four bytes of the statement text as a length and closes
     * the connection. Every request from 7.2 onwards carries it.
     */
    private static final int ALL_HEADERS_SIZE = 22;
    private static final int TRANSACTION_HEADER_SIZE = 18;
    private static final int HEADER_TYPE_TRANSACTION = 2;

    /** The procedure number of {@code sp_executesql}. */
    private static final int PROC_SP_EXECUTESQL = 10;
    /** The stored procedures of a server-side cursor, addressed by number. */
    private static final int PROC_SP_CURSOROPEN = 2;
    private static final int PROC_SP_CURSORFETCH = 7;
    private static final int PROC_SP_CURSORCLOSE = 9;
    /**
     * Prepared handles: compile once, execute by number.
     *
     * <p>Numbers from MS-TDS 2.2.6.6 („RPC Request"), read there rather than
     * copied from somewhere. That matters: this file used to declare
     * {@code PROC_SP_CURSORPREPEXEC = 13}, which is <b>Sp_PrepExec</b> -
     * Sp_CursorPrepExec is 5. The constant was never used, but the wrong
     * number is a plausible reason why an earlier attempt at a cursor with
     * bind values „refused the parameter list": it was calling a different
     * procedure than it thought.
     */
    private static final int PROC_SP_PREPARE = 11;
    private static final int PROC_SP_EXECUTE = 12;
    private static final int PROC_SP_PREPEXEC = 13;
    private static final int PROC_SP_UNPREPARE = 15;
    private static final int PROC_SP_CURSORPREPEXEC = 5;
    private static final int CURSOR_FORWARD_ONLY = 0x0004;
    /**
     * Says the statement carries parameters.
     *
     * <p>Without it {@code sp_cursorprepexec} answers "the value of the
     * parameter scrollopt is invalid" - measured, because the documentation
     * lists the flag without saying it is required.
     */
    private static final int CURSOR_PARAMETERIZED = 0x1000;
    private static final int CURSOR_READ_ONLY = 0x0001;
    private static final int FETCH_NEXT = 0x0002;
    /** Separates two RPCs in one message - 0xFF since TDS 7.2. */
    private static final int RPC_SEPARATOR = 0xff;
    /**
     * How many calls go into one message before its answer is read.
     *
     * <p>The full packets of a message leave while it is still being written
     * (TdsChannel.sendFull), so the server runs the first rows while the last
     * are encoded, and the send buffer holds a packet rather than the batch.
     * What stays unbounded is the answer: a DONE per call that the server
     * writes and nobody reads until the message is complete. Should both
     * socket buffers fill with it, the two ends would wait on each other, so
     * the calls per message are capped - at a number whose answers, some
     * 30 bytes a call, sit well inside what the buffers hold; 200 000 rows in
     * one message were tried against a real server and did not stall either.
     * Measured against mssql-jdbc, which sends a batch as one message: 5 000
     * rows 66.6 ms against 66.8, 200 000 rows 2.72 s against 2.93 s. With the
     * old cap of 1 024 rows and 60 KB it was 74 ms and 3.2 s.
     */
    private static final int BATCH_ROWS = 16_384;
    /** A bound on the part of a message still in the buffer - one huge row at most. */
    private static final int BATCH_BYTES = 60 * 1024;
    /**
     * A SQL login's password goes only to a server that has proved who it is.
     * LOGIN7 carries it in the clear but for a nibble swap and an XOR with
     * 0xA5 (MS-TDS 2.2.6.4) - inside TLS, and under trustServerCertificate=true
     * that TLS ends at whoever answered: a server in the middle reads the
     * password itself. {@code allowCleartextOverUnverifiedTls} (or
     * {@code -Dseclume.sqlserver.allowCleartextOverUnverifiedTls}) sends it
     * anyway, for a test server with a self-signed certificate; a pinned key
     * (tlsPin) is a check and needs no opt-out.
     */
    static void refuseUncheckedPassword(Settings settings)
            throws java.sql.SQLInvalidAuthorizationSpecException {
        if (!settings.trustServerCertificate() || settings.allowCleartextOverUnverifiedTls()
                || space.seclume.internal.TrustChoice.pinned()) {
            return;
        }
        throw new java.sql.SQLInvalidAuthorizationSpecException("a SQL login sends the password "
                + "itself, merely scrambled, and trustServerCertificate=true checks nothing - a "
                + "server in the middle would read it. Leave trustServerCertificate off (with "
                + "tlsRootCert for your own CA) or name the server's key with tlsPin; "
                + "allowCleartextOverUnverifiedTls=true sends it anyway. Nothing was sent",
                "28000");
    }

    /** Connection settings. Not the password, only its source. */
    public record Settings(String host, int port, String database, String user,
                           SecretProvider secret, String applicationName,
                           int connectTimeoutMillis, boolean trustServerCertificate,
                           HostList hosts, ResultLimit resultLimit,
                           TdsVersion tdsVersion,
                           space.seclume.internal.jdbc.TlsStack tlsStack,
                           space.seclume.tls.ClientIdentity identity,
                           boolean allowCleartextOverUnverifiedTls, Intent intent,
                           ColumnEncryption columnEncryption) {

        /** Without Always Encrypted - every caller from before it was here. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean trustServerCertificate,
                        HostList hosts, ResultLimit resultLimit,
                        TdsVersion tdsVersion,
                        space.seclume.internal.jdbc.TlsStack tlsStack,
                        space.seclume.tls.ClientIdentity identity,
                        boolean allowCleartextOverUnverifiedTls, Intent intent) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    trustServerCertificate, hosts, resultLimit, tdsVersion, tlsStack, identity,
                    allowCleartextOverUnverifiedTls, intent, null);
        }

        /** The same settings with Always Encrypted as {@code encryption} says - null for off. */
        public Settings withColumnEncryption(ColumnEncryption encryption) {
            return new Settings(host, port, database, user, secret, applicationName,
                    connectTimeoutMillis, trustServerCertificate, hosts, resultLimit, tdsVersion,
                    tlsStack, identity, allowCleartextOverUnverifiedTls, intent, encryption);
        }

        /**
         * mssql-jdbc's {@code applicationIntent=ReadOnly} and
         * {@code multiSubnetFailover=true}.
         *
         * @param readOnly the login says it only reads - an availability
         *                 group's listener routes it to a readable secondary
         * @param multiSubnet every address of the host name is dialled at
         *                    once and the first to answer is taken - an
         *                    availability group whose listener spans subnets
         */
        public record Intent(boolean readOnly, boolean multiSubnet) {
            public static final Intent DEFAULT = new Intent(false, false);
        }

        public Settings {
            intent = intent == null ? Intent.DEFAULT : intent;
        }

        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean trustServerCertificate,
                        HostList hosts, ResultLimit resultLimit,
                        TdsVersion tdsVersion,
                        space.seclume.internal.jdbc.TlsStack tlsStack,
                        space.seclume.tls.ClientIdentity identity,
                        boolean allowCleartextOverUnverifiedTls) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    trustServerCertificate, hosts, resultLimit, tdsVersion, tlsStack, identity,
                    allowCleartextOverUnverifiedTls, Intent.DEFAULT);
        }

        /** The same settings with {@code intent}. */
        public Settings withIntent(Intent intent) {
            return new Settings(host, port, database, user, secret, applicationName,
                    connectTimeoutMillis, trustServerCertificate, hosts, resultLimit, tdsVersion,
                    tlsStack, identity, allowCleartextOverUnverifiedTls, intent, columnEncryption);
        }

        /**
         * The process-wide default of {@code allowCleartextOverUnverifiedTls}:
         * {@code -Dseclume.sqlserver.allowCleartextOverUnverifiedTls=true}. Off.
         */
        public static final String CLEARTEXT_PROPERTY =
                "seclume.sqlserver.allowCleartextOverUnverifiedTls";

        public static boolean cleartextByDefault() {
            return Boolean.getBoolean(CLEARTEXT_PROPERTY);
        }

        /** With the process-wide default for sending the password over unchecked TLS. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean trustServerCertificate,
                        HostList hosts, ResultLimit resultLimit, TdsVersion tdsVersion,
                        space.seclume.internal.jdbc.TlsStack tlsStack,
                        space.seclume.tls.ClientIdentity identity) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    trustServerCertificate, hosts, resultLimit, tdsVersion, tlsStack, identity,
                    cleartextByDefault());
        }

        /**
         * The same settings, the password allowed into TLS that checked no
         * certificate (trustServerCertificate=true): the explicit opt-out from
         * {@link TdsSession#refuseUncheckedPassword}.
         */
        public Settings allowingCleartext() {
            return new Settings(host, port, database, user, secret, applicationName,
                    connectTimeoutMillis, trustServerCertificate, hosts, resultLimit, tdsVersion,
                    tlsStack, identity, true, intent, columnEncryption);
        }

        /**
         * With everything but the TDS version, which almost nobody sets.
         *
         * <p>7.4: what every SQL Server in service speaks, and what this
         * driver did before 8.0 existed here. Its TLS, nested in the
         * pre-login, is the JDK's whatever the stack says - TLS 1.2 by
         * construction.
         */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean trustServerCertificate,
                        HostList hosts, ResultLimit resultLimit) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    trustServerCertificate, hosts, resultLimit, TdsVersion.TDS_7_4,
                    space.seclume.internal.jdbc.TlsStack.AUTO, null);
        }

        /** Without a result limit - what a URL without the option means. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean trustServerCertificate,
                        HostList hosts) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    trustServerCertificate, hosts, ResultLimit.NONE);
        }

        public Settings(String host, int port, String database, String user,
                        SecretProvider secret) {
            this(host, port, database, user, secret, "seclume", 10_000, false);
        }

        /** One server - the ordinary case, and what a URL without a comma means. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean trustServerCertificate) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    trustServerCertificate, HostList.of(host, port));
        }

        /**
         * The same settings pointed at another server of the list.
         *
         * <p>Every component has to be carried across, including the ones
         * added later - a single-host list goes through here too, so
         * anything dropped here is dropped on every connection rather than
         * only on failover.
         */
        Settings at(HostList.Host server) {
            return new Settings(server.host(), server.port(), database, user, secret,
                    applicationName, connectTimeoutMillis, trustServerCertificate, hosts,
                    resultLimit, tdsVersion, tlsStack, identity, allowCleartextOverUnverifiedTls,
                    intent, columnEncryption);
        }

    }

    private ResultLimit resultLimit = ResultLimit.NONE;

    // ---- the pipeline block ----------------------------------------------
    //
    // The same machinery as the batch above, pointed at a different caller:
    // the batch bundles one statement with many values, this bundles many
    // statements. TDS allows both the same way - several RPCs in one message,
    // separated by 0xff - so nothing new had to be invented for it.

    private boolean pipelining;
    /** How many RPCs are waiting in the send buffer. */
    private int pipelineGroup;
    /** Whether a message has been started that the next RPC continues. */
    private boolean pipelineOpen;
    private long[] pipelineCounts = new long[0]; // seclume-allow: update counts, not a secret
    private int pipelineCount;
    /** The statements in the group, so a failure can say which one it was. */
    private final java.util.List<String> pipelineSql = new java.util.ArrayList<>();

    private TdsChannel channel;
    private String serverName;
    private int serverVersion;
    private String database;

    // ---- session recovery ------------------------------------------------
    //
    // SQL Server's idle connection resiliency: the server describes the
    // session's state as it changes (RecoveryState), and a connection found
    // gone before a request is sent is replaced by a new login carrying that
    // state - same database, language and SET options, another session.

    /** What the server said about the session's state; null when it did not take part. */
    private RecoveryState recovery;
    /** How a new connection is opened in this one's place - see {@link #recoverWith}. */
    private Recovering recovering;
    /** Prepared handles the server holds for this session; none survives a new one. */
    private int handlesHeld;
    /** A RESETCONNECTION was asked for and has not gone out yet. */
    private boolean resetAsked;
    /** How often a gone connection was replaced. */
    private int recoveries;

    /**
     * A connection is asked whether its peer is still there only after this
     * much silence: one used a moment ago is not worth the system calls.
     */
    static volatile long recoveryQuietMillis = 1_000;

    /**
     * Opens a new session in this one's place - in the same circumstances as
     * the first (the trust and transport chosen for it), with
     * {@link Settings} and the recovery data given.
     */
    @FunctionalInterface
    public interface Recovering {
        TdsSession open(Settings settings, byte[] recoveryData) throws SQLException;
    }

    /** Where {@link #open} was pointed - for a recovery. */
    private Settings settings;

    /**
     * Lets this session be put back on a new connection when its own is found
     * gone. Without this, nothing is recovered.
     */
    public void recoverWith(Recovering how) {
        this.recovering = how;
    }

    /** How often this session moved to a new connection. */
    public int recoveries() {
        return recoveries;
    }

    /** Whether the server said it could put this session's state on a new connection. */
    public boolean recoverable() {
        return recovery != null && recovery.recoverable();
    }

    /**
     * Before a request: a connection that has gone while it sat idle is
     * replaced, the session's state put back by the server. Only when nothing
     * could be lost - no transaction, no answer half read, no prepared
     * handle, nothing pipelined - and the server says it can.
     */
    private void recoverIfGone() throws SQLException {
        if (recovering == null || settings == null || recovery == null
                || !recovery.recoverable() || transactionDescriptor != 0 || handlesHeld != 0
                || !cursorHandles.isEmpty()
                || pipelining || pendingTokens != null || !channel.isIdle()
                || !channel.raw().goneWhileQuiet(recoveryQuietMillis)) {
            return;
        }
        byte[] data = recovery.featureData(database);
        TdsSession fresh;
        try {
            fresh = recovering.open(settings, data);
        } catch (SQLException e) {
            channel.close();
            throw new SQLNonTransientConnectionException("the connection to " + serverName
                    + " was gone, and the session could not be put back on a new one - "
                    + "nothing was sent: " + e.getMessage(), "08001", e);
        }
        if (fresh.recovery == null) {
            fresh.close();
            channel.close();
            throw new SQLNonTransientConnectionException("the connection to " + serverName
                    + " was gone, and the server did not take the session's state back - "
                    + "nothing was sent", "08001");
        }
        TdsChannel old = channel;
        channel = fresh.channel;
        serverName = fresh.serverName;
        serverVersion = fresh.serverVersion;
        method = fresh.method;
        if (!fresh.database.isEmpty()) {
            database = fresh.database;
        }
        for (TokenStream.SessionState state : fresh.loginStates) {
            recovery.apply(state.sequence(), state.recoverable(), state.values());
        }
        if (resetAsked) {
            channel.resetBeforeNextRequest();
        }
        recoveries++;
        old.close();
    }

    /** SESSIONSTATE tokens of the login answer, applied by whoever keeps the state. */
    private java.util.List<TokenStream.SessionState> loginStates = java.util.List.of();

    /**
     * The transaction descriptor the server hands out with {@code BEGIN
     * TRANSACTION} and which every following request has to quote. Zero means:
     * no explicit transaction, every statement commits on its own.
     */
    private long transactionDescriptor;
    /** Joined to a distributed transaction by TM_PROPAGATE_XACT, until it is left again. */
    private boolean enlisted;
    /** A session setting waiting for a statement to ride along with. */
    private String pending;
    /** A session context waiting for the next statement - see contextLater. */
    private String pendingContext;
    /** The columns of the open cursor - only the open reports them. */
    private java.util.List<TdsColumn> cursorColumns = java.util.List.of();
    /**
     * Cursors the server holds for this session, by handle: opened and not yet
     * closed. The columns above stay after a close - they describe the last
     * cursor, not whether one is open.
     */
    private final java.util.Set<Integer> cursorHandles = new java.util.LinkedHashSet<>();
    /**
     * Cursors the session had open where it came from - see
     * {@link #resume(Detached)}: closed before its first request here.
     */
    private int[] cursorsLeft = new int[0];
    private long updateCount = -1;

    /**
     * What an authenticated TDS stream is, once it has left its session.
     *
     * <p>Beside the socket, what the login settled and a decoder cannot
     * derive: the packet size the two sides agreed on - write a larger one and
     * the server closes the connection - the database the session is in, and
     * the server's name and version, which decide how some types are read.
     * And the transaction descriptor: inside an explicit transaction every
     * request has to quote it, and the server refuses one that does not
     * (error 3989) - so whoever continues the session is told it.
     *
     * <p>And the server-side cursors it had open. Their result sets stay where
     * they were read - objects of that process - so whoever continues the
     * session closes them on the server before its first request: a cursor
     * nobody can fetch from any more would otherwise hold its resources, and in
     * a transaction its locks, for as long as the session lives. No row is in
     * the stream for them: a server cursor sends rows only when fetched.
     *
     * @param stream the socket, still logged in, at a packet boundary
     * @param transactionDescriptor the open transaction's descriptor, zero
     *            outside one
     * @param cursors the handles of the server-side cursors open, none for none
     * @param enlisted whether the session is joined to a distributed transaction's
     *            branch - only when the caller carries the branch on, see
     *            {@link #detach(boolean)}
     * @param resetOwed whether a RESETCONNECTION was asked for - at the end of a
     *            borrow, see {@link #resetBeforeNextRequest()} - and has not gone
     *            out yet: whoever continues the session sends it with the first
     *            request, so the next user does not run in the previous one's
     *            session state
     */
    public record Detached(space.seclume.internal.Transport stream, int packetSize,
                           String database, String serverName, int serverVersion,
                           space.seclume.internal.TlsLayer tls, long transactionDescriptor,
                           int[] cursors, boolean enlisted, boolean resetOwed,
                           boolean answerOwed) {

        public Detached {
            cursors = cursors == null ? new int[0] : cursors.clone();
        }

        /** Nothing owed: a session handed over between requests. */
        public Detached(space.seclume.internal.Transport stream, int packetSize,
                        String database, String serverName, int serverVersion,
                        space.seclume.internal.TlsLayer tls, long transactionDescriptor,
                        int[] cursors, boolean enlisted, boolean resetOwed) {
            this(stream, packetSize, database, serverName, serverVersion, tls,
                    transactionDescriptor, cursors, enlisted, resetOwed, false);
        }

        /** No reset owed. */
        public Detached(space.seclume.internal.Transport stream, int packetSize,
                        String database, String serverName, int serverVersion,
                        space.seclume.internal.TlsLayer tls, long transactionDescriptor,
                        int[] cursors, boolean enlisted) {
            this(stream, packetSize, database, serverName, serverVersion, tls,
                    transactionDescriptor, cursors, enlisted, false);
        }

        /** Not in a distributed transaction. */
        public Detached(space.seclume.internal.Transport stream, int packetSize,
                        String database, String serverName, int serverVersion,
                        space.seclume.internal.TlsLayer tls, long transactionDescriptor,
                        int[] cursors) {
            this(stream, packetSize, database, serverName, serverVersion, tls,
                    transactionDescriptor, cursors, false);
        }

        /** No cursor open. */
        public Detached(space.seclume.internal.Transport stream, int packetSize,
                        String database, String serverName, int serverVersion,
                        space.seclume.internal.TlsLayer tls, long transactionDescriptor) {
            this(stream, packetSize, database, serverName, serverVersion, tls,
                    transactionDescriptor, new int[0]);
        }

        @Override
        public int[] cursors() {
            return cursors.clone();
        }

        /** Outside a transaction. */
        public Detached(space.seclume.internal.Transport stream, int packetSize,
                        String database, String serverName, int serverVersion,
                        space.seclume.internal.TlsLayer tls) {
            this(stream, packetSize, database, serverName, serverVersion, tls, 0);
        }

        /** A stream that was in the clear, and therefore carries no encryption. */
        public Detached(space.seclume.internal.Transport stream, int packetSize,
                        String database, String serverName, int serverVersion) {
            this(stream, packetSize, database, serverName, serverVersion, null, 0);
        }
    }

    /**
     * Hands the authenticated stream over and finishes this session object.
     *
     * <p>The third of the four, and the same two refusals: not at a quiescent
     * point, and not while encrypted on the JDK's TLS. That second one used to
     * put this driver out of reach entirely - TDS always encrypts the login,
     * so there is no unencrypted state to hand over - which is why strict
     * encryption on seclume's own stack is the route that makes it possible at
     * all.
     *
     * <p>TDS adds one thing the others do not have. An explicit transaction
     * is not a state of the connection here but a <b>descriptor the server
     * hands out</b>, which every following request has to quote - so it goes
     * along in {@link Detached#transactionDescriptor()}, and the receiving
     * session quotes it. The descriptor is no credential: the server takes it
     * only on the session it belongs to. Server-side cursors still open go
     * along by handle, and the receiving session closes them - see
     * {@link Detached}; the result sets reading them here end with this
     * session. What is refused is a session enlisted in a distributed
     * transaction: its coordinator talks to the XA resource in this process,
     * which does not go along - unless the caller carries the branch on, see
     * {@link #detach(boolean)}.
     */
    public Detached detach() throws SQLException {
        return detach(false);
    }

    /**
     * The same, and with {@code branchGoesAlong} a session joined to a
     * distributed transaction's branch is handed over too: the caller takes the
     * branch's description from its XA resource and carries it on where the
     * session goes, so that the coordinator's calls reach it there. The session
     * stays joined - the descriptor goes along as for any transaction.
     */
    public Detached detach(boolean branchGoesAlong) throws SQLException {
        if (columnKeys != null) {
            // Its results carry a table of keys that a session resumed
            // elsewhere would not know to read.
            throw new SQLException("a session with Always Encrypted on cannot be handed over",
                    "0A000");
        }
        drainPending();                      // a paused answer is read in first
        if (transactionLost != null) {
            throw transactionLost;           // the application is to hear of it, and it is here
        }
        if (!channel.isIdle()) {
            throw new SQLException("this session has work in flight - a stream can only be "
                    + "handed over at a quiescent point (" + channel.inFlight() + ")", "25000");
        }
        if (channel.isEncrypted() && !channel.encryptionCanTravel()) {
            throw new SQLException("this session is encrypted on the JDK's TLS, whose keys "
                    + "cannot leave the SSLEngine that holds them - so the stream cannot be "
                    + "handed to another session. Open it on seclume's own TLS stack, or "
                    + "terminate TLS where the login happens", "0A000");
        }
        if (enlisted && !branchGoesAlong) {
            throw new SQLException("this session is enlisted in a distributed transaction, "
                    + "whose coordinator talks to this process - end the branch first", "25000");
        }
        // A setting waiting to ride along with the next statement goes now,
        // as on the other three drivers. This used to refuse the hand-over
        // instead - safe, but it made setTransactionIsolation() just before a
        // hand-over an error on this driver alone.
        if (!answerOwed) {
            flushPending();                      // sendForLater sent it already
        }
        space.seclume.internal.TlsLayer tls = channel.tlsLayer();
        // A reset asked for went out with the owed request, if there is one.
        Detached detached = new Detached(channel.transport(), channel.packetSize(),
                database, serverName, serverVersion, tls, transactionDescriptor, openCursors(),
                enlisted, resetAsked && !answerOwed, answerOwed);
        channel.release(tls != null);
        return detached;
    }

    /** The session is reset before the next request - see {@link TdsChannel#resetBeforeNextRequest}. */
    public void resetBeforeNextRequest() {
        channel.resetBeforeNextRequest();
        resetAsked = true;
        transactionLost = null;              // the one before's
    }

    /**
     * What {@link #detach()} hands out, <b>without handing anything out</b>:
     * the session goes on, and the stream and the encryption returned are the
     * live ones - to be described (the encryption's
     * {@link space.seclume.internal.TlsLayer#snapshot}), never used. The same
     * refusals as {@code detach}, and a setting waiting for the next
     * statement goes now, so the description says what the server has.
     *
     * <p>For a copy kept elsewhere against this process dying; taken at a
     * quiet moment, it is exact until the next statement.
     */
    public Detached snapshot() throws SQLException {
        return snapshot(false);
    }

    /** The same, a session in a branch included when the branch goes along - see detach(boolean). */
    public Detached snapshot(boolean branchGoesAlong) throws SQLException {
        drainPending();
        if (!channel.isIdle()) {
            throw new SQLException("this session has work in flight - it can only be "
                    + "described at a quiescent point (" + channel.inFlight() + ")", "25000");
        }
        if (channel.isEncrypted() && !channel.encryptionCanTravel()) {
            throw new SQLException("this session is encrypted on the JDK's TLS, whose keys "
                    + "cannot leave the SSLEngine that holds them", "0A000");
        }
        if (enlisted && !branchGoesAlong) {
            throw new SQLException("this session is enlisted in a distributed transaction, "
                    + "whose coordinator talks to this process", "25000");
        }
        if (!answerOwed) {
            flushPending();
        }
        return new Detached(channel.transport(), channel.packetSize(), database, serverName,
                serverVersion, channel.tlsLayer(), transactionDescriptor, openCursors(), enlisted,
                resetAsked && !answerOwed, answerOwed);
    }

    /**
     * Continues a session somebody else authenticated.
     *
     * <p>No LOGIN7 to send - the server is long past it - so what it answered
     * with is handed in instead. The packet size is the one that matters
     * immediately: it is negotiated, and a client writing a larger packet than
     * was agreed has its connection closed without an error message.
     */
    public static TdsSession resume(space.seclume.internal.Transport stream, int packetSize,
                                    String database, String serverName, int serverVersion) {
        return resume(stream, packetSize, database, serverName, serverVersion, null);
    }

    /**
     * The same, for a stream that was encrypted when it was handed over.
     *
     * <p>{@code tls} is the layer {@link #detach()} handed out: the same TLS
     * connection, still live, now under a different session. The server is
     * told nothing and notices nothing.
     *
     * @param tls the encryption to continue under, or {@code null} for a
     *            stream in the clear
     */
    public static TdsSession resume(space.seclume.internal.Transport stream, int packetSize,
                                    String database, String serverName, int serverVersion,
                                    space.seclume.internal.TlsLayer tls) {
        TdsSession session = new TdsSession(tls == null
                ? TdsChannel.over(stream)
                : TdsChannel.over(stream, tls), database, serverName, serverVersion);
        session.channel.packetSize(packetSize);
        return session;
    }

    /**
     * Continues what {@link #detach()} or {@link #snapshot()} described, the
     * open transaction included: its descriptor is quoted from the first
     * request on. Cursors it had open are closed before that request, and a
     * reset still owed goes out with the first one.
     */
    public static TdsSession resume(Detached detached) {
        TdsSession session = resume(detached.stream(), detached.packetSize(), detached.database(),
                detached.serverName(), detached.serverVersion(), detached.tls());
        session.transactionDescriptor = detached.transactionDescriptor();
        session.enlisted = detached.enlisted();
        session.answerOwed = detached.answerOwed();      // read with readLaterAnswer first
        if (detached.resetOwed()) {
            // Owed by the end of the last borrow, not caused by the move: it is
            // paid where the session goes on, with its first request.
            session.resetBeforeNextRequest();
        }
        session.cursorsLeft = detached.cursors();
        for (int handle : session.cursorsLeft) {
            session.cursorHandles.add(handle);   // carried on if it moves before then
        }
        return session;
    }

    /** The handles of the cursors open now. */
    private int[] openCursors() {
        return cursorHandles.stream().mapToInt(Integer::intValue).toArray();
    }

    /** How many server-side cursors this session holds open. */
    public int cursorsOpen() {
        return cursorHandles.size();
    }

    /**
     * Closes the cursors the session brought along - nobody here can fetch from
     * them. Before the first request, so the server has let go of them before
     * anything else happens on this session.
     *
     * <p>Each on its own. A close the server answers with an error - the cursor
     * was already gone there, ended by a commit under
     * {@code CURSOR_CLOSE_ON_COMMIT}, say - leaves the server holding nothing
     * by that handle, which is all the close was for: it is not the error of
     * the request that is about to go out, and the cursors behind it are
     * closed all the same. Only a connection that broke ends the loop.
     */
    private void closeCursorsLeft() throws SQLException {
        if (cursorsLeft.length == 0) {
            return;
        }
        int[] closing = cursorsLeft;
        cursorsLeft = new int[0];
        for (int handle : closing) {
            try {
                cursorClose(handle);
            } catch (java.sql.SQLNonTransientConnectionException broken) {
                throw broken;                    // not an answer: the connection is gone
            } catch (SQLException answered) {
                if (!channel.isOpen()) {
                    throw answered;
                }
            }
        }
    }

    /** The transport carrying this session, for whoever may take it apart. */
    public space.seclume.internal.Transport transport() {
        return channel.transport();
    }

    /**
     * Runs a statement that answers one row of one column, and hands back that
     * value as text.
     *
     * <p>There is one caller - the host list asking a server what it is; see
     * {@code space.seclume.internal.jdbc.ServerRole}. It is deliberately not a
     * general query method: it takes no parameters, reads at most one value,
     * and is meant for a question the driver asks on its own behalf rather
     * than one an application asked for.
     *
     * @return the value, or {@code null} when the statement answered no rows
     */
    public String askOneValue(String sql) throws SQLException {
        String[] answer = new String[1];
        sqlBatch(sql, row -> {
            if (answer[0] == null && row.columnCount() > 0 && !row.isNull(0)) {
                answer[0] = row.text(0);
            }
        });
        return answer[0];
    }

    /**
     * What this server says it is, for a host list that was told to look for
     * one kind - see {@link space.seclume.internal.jdbc.TargetServer}.
     *
     * <p>One statement, run once, on a connection that is about to be kept or
     * given back. A server that refuses the question answers
     * {@code UNKNOWN} rather than failing the connect: an old version or an
     * account without the right is not a reason to refuse a server that works.
     */
    private static final HostList.Roles<TdsSession> ROLES = new HostList.Roles<>() {

        @Override
        public space.seclume.internal.jdbc.ServerRole of(TdsSession session) throws SQLException {
            try {
                return space.seclume.internal.jdbc.ServerRole.read(session.askOneValue(
                        space.seclume.internal.jdbc.ServerRole.SQLSERVER));
            } catch (SQLException refused) {
                return space.seclume.internal.jdbc.ServerRole.UNKNOWN;
            }
        }

        @Override
        public void giveBack(TdsSession session) {
            session.close();
        }
    };

    /** Whether the <b>driver</b> has nothing in flight - half the quiescent point. */
    public boolean isIdle() {
        return channel.isIdle();
    }

    /**
     * Whether this login's server acknowledged vector(n) - only then does a
     * float[] parameter go out as one. A session taken over from elsewhere
     * does not know, and so sends none.
     */
    private boolean vectors;

    public boolean vectors() {
        return vectors;
    }

    private TdsSession(TdsChannel channel, String database, String serverName,
                       int serverVersion) {
        this.channel = channel;
        this.database = database;
        this.serverName = serverName;
        this.serverVersion = serverVersion;
    }

    private TdsSession(TdsChannel channel, LoginResponse login) {
        this.channel = channel;
        this.vectors = login.vectors();
        this.serverName = login.serverName();
        this.serverVersion = login.serverVersion();
        this.database = login.database();
    }

    // ---- connecting and logging in ---------------------------------------

    public static TdsSession open(Settings settings) throws SQLException {
        return open(settings, new byte[0]);
    }

    /**
     * Opens a session - with {@code recoveryData} from a session whose
     * connection is gone, so that the server puts its state on this one; an
     * empty array asks for the feature only.
     */
    public static TdsSession open(Settings settings, byte[] recoveryData) throws SQLException {
        // Before any server is dialled: a login that would be refused after
        // the handshake has no business making one.
        if (settings.identity() != null
                && settings.tlsStack() == space.seclume.internal.jdbc.TlsStack.JSSE) {
            throw new SQLNonTransientConnectionException(
                    "a client certificate requires tlsStack=seclume, not JSSE", "08001");
        }
        if (!AccessToken.is(settings.secret()) && !Kerberos.is(settings.secret())) {
            refuseUncheckedPassword(settings);
        }
        // One server: a plain connect. Several: the next one when a server
        // cannot be reached - and only then, see HostList.
        // With several servers and a preference in the URL, each one is asked
        // what it is before its connection is kept - see TargetServer. With
        // one server, or none asked for, nothing is asked and this is the
        // connect it always was.
        TdsSession session = settings.hosts().open(
                server -> openOne(settings.at(server), recoveryData), ROLES);
        session.settings = settings;
        return session;
    }

    private static TdsSession openOne(Settings settings, byte[] recoveryData)
            throws SQLException {
        // The expensive one: a physical connect, the TLS handshake and the
        // login. Recorded around the whole of it, because that is the number
        // a pool's warm-up time is made of. See space.seclume.jfr.
        space.seclume.jfr.SeclumeEvents.ConnectionOpen event =
                space.seclume.jfr.Observed.beginConnect();
        TdsSession opened = null;
        try {
            opened = connectAndLogIn(settings, recoveryData);
            return opened;
        } catch (SQLException e) {
            // The login budget closed the connection: that is what happened,
            // not the read or write the close broke.
            throw space.seclume.internal.Transports.late(e);
        } finally {
            space.seclume.jfr.Observed.endConnect(event, "sqlserver",
                    settings.host() + ":" + settings.port(), settings.database(),
                    opened == null ? null : opened.tlsDescription(), opened != null);
        }
    }

    /**
     * The login was routed - see {@link LoginResponse#routing()}. Thrown
     * through the login's own handling, which closes the connection.
     */
    static final class Routed extends SQLException {
        private static final long serialVersionUID = 1L;
        private final transient LoginResponse.Routing to;

        Routed(LoginResponse.Routing to) {
            super("the server routed the login to another server", "08001");
            this.to = to;
        }
    }

    /**
     * Logs in, and follows the server's routing once: an availability group's
     * listener sends a read-only login to a secondary, Azure SQL's gateway to
     * the database's node. The routed server is dialled with every setting of
     * this one - its certificate checked against its own name - and a second
     * routing is refused: a server that routes on and on is not followed
     * round in circles.
     */
    private static TdsSession connectAndLogIn(Settings settings, byte[] recoveryData)
            throws SQLException {
        return followingRouting(settings, at -> connectAndLogInOnce(at, recoveryData));
    }

    /** One connect and login, for {@link #followingRouting}. */
    @FunctionalInterface
    interface Login {
        TdsSession to(Settings settings) throws SQLException;
    }

    static TdsSession followingRouting(Settings settings, Login login) throws SQLException {
        try {
            return login.to(settings);
        } catch (Routed routed) {
            Settings there = settings.at(new HostList.Host(routed.to.host(), routed.to.port()));
            try {
                return login.to(there);
            } catch (Routed again) {
                throw new SQLNonTransientConnectionException("the server "
                        + space.seclume.internal.ServerText.printable(routed.to.host())
                        + " routed the login on once more; a routing is followed once", "08001");
            }
        }
    }

    private static TdsSession connectAndLogInOnce(Settings settings, byte[] recoveryData)
            throws SQLException {
        TdsChannel channel;
        try {
            channel = settings.intent().multiSubnet()
                    ? MultiSubnet.connect(settings.host(), settings.port(),
                            settings.connectTimeoutMillis())
                    : TdsChannel.connect(settings.host(), settings.port(),
                            settings.connectTimeoutMillis());
            // Before the login, because a login that fails is exactly when
            // somebody wants to know what the server said. See
            // space.seclume.Flight.
            channel.recordFlight(space.seclume.internal.FlightRecorder.from(null));
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException(
                    "cannot reach " + settings.host() + ":" + settings.port(), "08001", e);
        }
        try {
            TdsSession session = login(channel, settings, recoveryData);
            space.seclume.internal.Transports.loggedIn(session.transport());
            return session;
        } catch (space.seclume.internal.WireBuffer.Truncated e) {
            // Before the RuntimeException clause below, and that order is the
            // whole fix. Truncated is an IllegalStateException, so it used to
            // leave here as itself - anything that can answer on port 1433
            // reaches this parser before a credential is exchanged, and a
            // greeting that runs out mid-field came out as an unchecked
            // exception rather than as a login that failed.
            channel.close();
            throw new SQLNonTransientConnectionException(
                    "the server's answer is not TDS: " + e.getMessage(), "08001", e);
        } catch (SQLException | RuntimeException e) {
            channel.close();
            throw e;
        } catch (IOException e) {
            // With the reason: a refused certificate said only "failed" and
            // left the why to the cause chain, which a log line rarely shows.
            // The reason is the TLS stack's or the socket's - never a secret.
            channel.close();
            throw new SQLNonTransientConnectionException(
                    "the login to " + settings.host() + " failed: " + e.getMessage(), "08001", e);
        }
    }

    private static TdsSession login(TdsChannel channel, Settings settings, byte[] recoveryData)
            throws IOException, SQLException {
        PreLogin preLogin;
        channel.expectAtMost(TdsChannel.PRELOGIN_MOST);
        if (settings.tdsVersion().wrapsTheConnection()) {
            startStrictEncryption(channel, settings);
            // The pre-login still happens - the server wants the version and
            // the instance name - but it happens inside TLS, and its
            // encryption byte is no longer a negotiation: that was settled
            // before the first byte.
            preLogin = new PreLogin();
            preLogin.exchange(channel, Tds.ENCRYPT_ON, AccessToken.is(settings.secret()));
        } else {
            preLogin = negotiateEncryption(channel, settings);
        }
        channel.expectAtMost(TdsChannel.LOGIN_MOST);

        // From here on it is the login alone: the pre-login is done and TLS is
        // up either way round. Timed apart from both, because a slow login is
        // the directory behind the server and a slow handshake is not - see
        // SeclumeEvents.Authentication.
        space.seclume.jfr.SeclumeEvents.Authentication event =
                space.seclume.jfr.Observed.beginLogin();
        boolean loggedIn = false;
        try {
            if (AccessToken.is(settings.secret()) && settings.trustServerCertificate()
                    && !space.seclume.internal.TrustChoice.pinned()) {
                // A bearer token works for whoever holds it: it goes only to
                // a server that proved who it is. trustServerCertificate
                // encrypts, but to anybody.
                throw new java.sql.SQLInvalidAuthorizationSpecException("an access token "
                        + "(authentication=token) may only go to a server whose certificate is "
                        + "checked, and trustServerCertificate=true checks nothing. Leave it off, "
                        + "or name the server's key with tlsPin; nothing was sent", "28000");
            }
            // The URL's user, or a dynamic secret's own (Vault's database engine).
            Login7.Settings login = new Login7.Settings(settings.host(), settings.database(),
                    space.seclume.secret.DynamicUser.loginUser(settings.user(), settings.secret()),
                    settings.secret(), settings.applicationName(), "seclume", recoveryData,
                    settings.intent().readOnly(), settings.columnEncryption() != null);
            LoginResponse response;
            if (Kerberos.is(settings.secret())) {
                response = integrated(channel, login, preLogin,
                        Kerberos.servicePrincipal(settings.secret()));
            } else {
                Login7.send(channel, login, preLogin);
                response = new LoginResponse();
                response.read(channel);
            }
            if (response.failure() != null) {
                throw response.failure();
            }
            if (response.routing() != null) {
                // Not a session to use: the server sends the login elsewhere.
                throw new Routed(response.routing());
            }
            if (!response.isLoggedIn()) {
                throw new SQLNonTransientConnectionException(
                        "the server sent no LOGINACK", "08004");
            }
            if (response.packetSize() > 0) {
                channel.packetSize(response.packetSize());
            }
            channel.expectAtMost(Integer.MAX_VALUE);
            TdsSession session = new TdsSession(channel, response);
            if (settings.columnEncryption() != null) {
                if (response.columnEncryption() < ColumnEncryption.VERSION) {
                    session.close();
                    throw new SQLNonTransientConnectionException("columnEncryptionSetting="
                            + "Enabled, and the server did not take Always Encrypted up - it "
                            + "would send the encrypted columns as they are", "08001");
                }
                session.columnKeys = settings.columnEncryption().open();
            }
            session.collation = response.collation();
            byte[] acknowledged = response.recoveryAcknowledged();
            if (acknowledged != null) {
                try {
                    session.recovery = RecoveryState.fromAcknowledgement(acknowledged,
                            response.database(), response.collation(), response.language());
                } catch (IllegalArgumentException malformed) {
                    session.recovery = null;     // not understood: then not recovered either
                }
            }
            session.loginStates = response.sessionStates();
            if (session.recovery != null && (recoveryData == null || recoveryData.length == 0)) {
                for (TokenStream.SessionState state : session.loginStates) {
                    session.recovery.apply(state.sequence(), state.recoverable(),
                            state.values());
                }
            }
            session.method = Kerberos.is(settings.secret()) ? "Kerberos (integrated, mutual)"
                    : AccessToken.is(settings.secret()) ? "access token (FEDAUTH, inside TLS)"
                    : "SQL login (LOGIN7, inside TLS)";
            session.setResultLimit(settings.resultLimit());
            loggedIn = true;
            return session;
        } finally {
            space.seclume.jfr.Observed.endLogin(event, "sqlserver",
                    settings.host() + ":" + settings.port(), "login7", loggedIn);
        }
    }

    /**
     * An integrated login: Kerberos tokens instead of a password. The first
     * goes in LOGIN7, every further one the server asks for in an SSPI
     * packet; the answer that logs in carries the server's own token, and
     * the login counts only when that completes the context - the server
     * proved it holds the service's key, so nobody in between can stand in
     * for it (MS-TDS 3.2.5.1, the same rule as for PostgreSQL's GSSAPI).
     */
    private static LoginResponse integrated(TdsChannel channel, Login7.Settings login,
                                            PreLogin preLogin, String servicePrincipal)
            throws IOException, SQLException {
        try (space.seclume.internal.Gssapi.Context gss =
                     space.seclume.internal.Gssapi.initiatePrincipal(servicePrincipal)) {
            byte[] token = gss.step(null, 0, 0);
            Login7.send(channel, login, preLogin, token);
            for (int round = 0; ; round++) {
                LoginResponse response = new LoginResponse();
                response.read(channel);
                if (response.failure() != null) {
                    return response;
                }
                byte[] answer = response.sspi();
                if (answer != null && !gss.complete()) {
                    token = step(gss, answer);
                } else {
                    token = new byte[0]; // seclume-allow: an empty token
                }
                if (response.isLoggedIn()) {
                    if (!gss.complete()) {
                        throw new java.sql.SQLInvalidAuthorizationSpecException("the server "
                                + "logged the session in without proving it holds the key of "
                                + servicePrincipal + " - refused, as it could be anybody", "28000");
                    }
                    return response;
                }
                if (round > 8 || (token.length == 0 && !gss.complete())) {
                    throw new SQLNonTransientConnectionException("the Kerberos login with "
                            + servicePrincipal + " ended without an answer from the server",
                            "08004");
                }
                if (token.length == 0) {
                    // The server's token completed the context; SQL Server sends
                    // it in a message of its own and the LOGINACK in the next.
                    continue;
                }
                WireBuffer out = channel.begin();
                out.putBytes(java.lang.foreign.MemorySegment.ofArray(token), 0, token.length);
                channel.send(Tds.TYPE_SSPI);
            }
        } catch (IllegalStateException kerberos) {
            // No ticket, an unknown SPN, a KDC out of reach: the library says which.
            throw new java.sql.SQLInvalidAuthorizationSpecException("Kerberos login with "
                    + servicePrincipal + " failed: " + kerberos.getMessage(), "28000", kerberos);
        }
    }

    /** One step with the server's token, which has to be in native memory for the library. */
    private static byte[] step(space.seclume.internal.Gssapi.Context gss, byte[] answer) {
        try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
            java.lang.foreign.MemorySegment in = arena.allocate(Math.max(1, answer.length));
            java.lang.foreign.MemorySegment.copy(answer, 0, in,
                    java.lang.foreign.ValueLayout.JAVA_BYTE, 0, answer.length);
            return gss.step(in, 0, answer.length);
        }
    }

    /**
     * TDS 7.4: negotiate in the clear, then run the handshake inside the
     * pre-login packets.
     */
    private static PreLogin negotiateEncryption(TdsChannel channel, Settings settings)
            throws IOException, SQLException {
        PreLogin preLogin = new PreLogin();
        preLogin.exchange(channel, Tds.ENCRYPT_ON, AccessToken.is(settings.secret()));
        if (!preLogin.supportsEncryption()) {
            // Without TLS the password would go over the wire in the LOGIN7
            // obfuscation, and that is a XOR, not encryption. seclume does
            // not do that - a server that refuses TLS is refused in turn.
            throw new SQLNonTransientConnectionException(
                    "the server refuses encryption - seclume does not log in unencrypted",
                    "08001");
        }
        channel.nothingBeforeTls();
        if (settings.tlsStack() == space.seclume.internal.jdbc.TlsStack.JSSE) {
            TdsTls tls = TdsTls.create(channel.raw(), settings.host(), settings.port(),
                    settings.trustServerCertificate());
            tls.handshake();
            channel.useTls(tls);
            return preLogin;
        }
        // The own stack's TLS 1.2: the handshake inside the pre-login packets,
        // then the records straight on the socket.
        PreLoginRecords packets = new PreLoginRecords(channel.raw());
        space.seclume.internal.TlsLayer tls = space.seclume.internal.TlsLayers.startTls12(
                packets, settings.host(), settings.port(), !settings.trustServerCertificate(),
                settings.identity());
        try {
            packets.finished();
        } catch (IOException e) {
            tls.close();
            throw e;
        }
        tls.replaceTransport(channel.raw());
        channel.useTls(tls);
        return preLogin;
    }

    /**
     * TDS 8.0: TLS around everything, before a single TDS byte is written.
     *
     * <p>Nothing is negotiated in the clear here - not the encryption, not
     * the pre-login. What tells the server that this is a TDS 8.0 client
     * rather than something else that dialled port 1433 is the ALPN name
     * {@code tds/8.0}, and a server that does not select it is refused by
     * the handshake rather than talked to.
     *
     * <p>Both TDS versions can use seclume's TLS stack with a client
     * certificate. Only this route can negotiate TLS 1.3.
     */
    private static void startStrictEncryption(TdsChannel channel, Settings settings)
            throws IOException {
        channel.useTls(space.seclume.internal.TlsLayers.start(settings.tlsStack(),
                channel.raw(), settings.host(), settings.port(),
                !settings.trustServerCertificate(), settings.identity(), TdsVersion.ALPN));
    }

    // ---- statements ------------------------------------------------------

    /**
     * Runs a statement as text and hands every row to the handler.
     *
     * <p>The handler sees a window onto the receive buffer, not a copy: after
     * it returns, the next row overwrites what it looked at. Whoever wants to
     * keep a value copies it out.
     *
     * @param handler may be {@code null} if the rows are of no interest
     */
    public TokenStream sqlBatch(String sql, TokenStream.RowHandler handler) throws SQLException {
        if (hasPending() && opensItsBatch(sql)) {
            // T-SQL refuses these anywhere but first in their batch (error 111):
            // what is waiting goes in a batch of its own, the round trip paid
            // only here.
            flushPending();
        }
        try {
            WireBuffer out = beginMessage();
            putAllHeaders(out);
            String waiting = takePending();
            if (waiting != null) {
                // One text, two statements - and one wait instead of two; the second
                // only when the first went through.
                putUtf16(out, waiting);
                putUtf16(out, THEN);
            }
            putUtf16(out, sql);
            channel.send(Tds.TYPE_SQL_BATCH);
            return readAnswer(handler);
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /**
     * Runs a parameterised statement through {@code sp_executesql}.
     *
     * <p>This is SQL Server's prepared statement: the text with named
     * parameters in it, the declaration of those names, and the values - all
     * three as arguments of one stored procedure. The server caches the plan
     * under the text, so the second call with the same text is the fast one
     * without anything having to be prepared explicitly.
     *
     * <p>The procedure is addressed by its number, not its name: {@code 0xffff}
     * in the name length says "an id follows", and 10 is
     * {@code sp_executesql}. That saves the server the name lookup.
     */
    public TokenStream rpc(String sql, String declaration, TdsParameters parameters,
                           TokenStream.RowHandler handler) throws SQLException {
        flushPending();
        try {
            WireBuffer out = beginMessage();
            putAllHeaders(out);
            out.putShortLe((short) 0xffff);
            out.putShortLe((short) PROC_SP_EXECUTESQL);
            out.putShortLe((short) 0);                // no options
            TdsParameters.writeStatementText(out, sql);
            TdsParameters.writeStatementText(out, declaration);
            sensitive = parameters.sensitive();
            parameters.writeAll(out);
            channel.send(Tds.TYPE_RPC);
            return readAnswer(handler);
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }



    // ---- session state that rides along ---------------------------------

    /**
     * Runs a session setting with the <b>next</b> statement, not now.
     *
     * <p>{@code set implicit_transactions on} on its own is a full round trip
     * in which the database does nothing, and a framework sends it twice per
     * transaction - once to open one and once to put the connection back as it
     * found it. Sent together with the statement that follows, it is free.
     *
     * <p><b>Only a batch can carry it.</b> The obvious second way - the
     * setting as an {@code sp_executesql} call in front of the real one, in
     * the same message - does not work, and the way it fails is quiet: a
     * {@code SET} inside {@code sp_executesql} lives in that call's own scope
     * and is gone when it returns. Measured, not read: with the setting sent
     * that way the transaction was simply not open, and a row that should have
     * been held back was visible to another connection. So a prepared
     * statement sends what is waiting first and pays the round trip.
     *
     * <p>Only settings go through here: things whose answer nobody looks at.
     */
    public void runLater(String sql) {
        pending = pending == null ? sql : pending + THEN + sql;
    }

    /**
     * What stands between settings, and between the settings and the statement they ride
     * with. Most errors end only their own statement, not the batch: a setting or context
     * that failed and the statement behind it still ran - without it, under the login's
     * defaults, its rows delivered with the error (review, 15.12.2026). {@code @@error} is
     * the outcome of the statement just before; {@code return} ends the batch.
     */
    private static final String THEN = "; if @@error <> 0 return; ";

    /**
     * A session context to set with the next statement - kept apart from the
     * settings so that a reset can drop it: sent after a RESETCONNECTION, a
     * context meant for the previous borrower would reach the next one.
     */
    public void contextLater(String sql) {
        pendingContext = pendingContext == null ? sql : pendingContext + THEN + sql;
    }

    /** Drops a context not yet sent - see contextLater. */
    public void dropPendingContext() {
        pendingContext = null;
    }

    /** Whether the server said that a transaction is open, and not yet that it ended. */
    public boolean inTransaction() {
        return transactionDescriptor != 0;
    }

    /** Whether a setting is waiting for a statement to ride along with. */
    public boolean hasPending() {
        return pending != null || pendingContext != null;
    }

    /** Sends what is pending right now, for whoever cannot wait. */
    public void flushPending() throws SQLException {
        String sql = takePending();
        if (sql != null) {
            execute(sql);
        }
    }

    /** The statements T-SQL accepts only as the first of their batch, after CREATE or ALTER. */
    private static final java.util.Set<String> FIRST_IN_BATCH = java.util.Set.of(
            "view", "proc", "procedure", "function", "trigger", "schema", "default", "rule");

    /**
     * Whether a statement has to open its batch: {@code CREATE [OR ALTER]} or
     * {@code ALTER} of a view, procedure, function or trigger, and {@code
     * CREATE SCHEMA}, {@code DEFAULT} or {@code RULE} - read past leading
     * blanks, semicolons and comments. A statement taken for one by mistake
     * costs a round trip; one missed would fail, so the test is generous.
     */
    static boolean opensItsBatch(String sql) {
        int[] at = {0};
        String first = word(sql, at);
        String second = word(sql, at);
        if ("create".equals(first) && "or".equals(second)) {
            if (!"alter".equals(word(sql, at))) {
                return false;
            }
            second = word(sql, at);
        } else if (!"create".equals(first) && !"alter".equals(first)) {
            return false;
        }
        return FIRST_IN_BATCH.contains(second);
    }

    /** The next word in lower case, past blanks, semicolons and comments; empty at anything else. */
    private static String word(String sql, int[] at) {
        int i = at[0];
        int n = sql.length();
        while (i < n) {
            char c = sql.charAt(i);
            if (Character.isWhitespace(c) || c == ';') {
                i++;
            } else if (c == '-' && i + 1 < n && sql.charAt(i + 1) == '-') {
                while (i < n && sql.charAt(i) != '\n') {
                    i++;
                }
            } else if (c == '/' && i + 1 < n && sql.charAt(i + 1) == '*') {
                int depth = 0;                    // T-SQL block comments nest
                while (i < n) {
                    if (sql.startsWith("/*", i)) {
                        depth++;
                        i += 2;
                    } else if (sql.startsWith("*/", i)) {
                        depth--;
                        i += 2;
                        if (depth == 0) {
                            break;
                        }
                    } else {
                        i++;
                    }
                }
            } else {
                break;
            }
        }
        int start = i;
        while (i < n && (Character.isLetterOrDigit(sql.charAt(i)) || sql.charAt(i) == '_')) {
            i++;
        }
        at[0] = i;
        return sql.substring(start, i).toLowerCase(java.util.Locale.ROOT);
    }

    /** Takes the pending text and clears it - the caller sends it along. */
    private String takePending() {
        String sql = pending == null ? pendingContext
                : pendingContext == null ? pending : pending + THEN + pendingContext;
        pending = null;
        pendingContext = null;
        return sql;
    }


    /**
     * Opens a <b>server-side cursor</b> over a statement.
     *
     * <p>{@code sp_cursoropen} is an RPC by number (2). The handle comes back
     * in a {@code RETURNVALUE}, and every later fetch names it. That is what a
     * fetch size is for on this server: the rows stay there and come in
     * blocks, so a large query costs the memory of one block.
     *
     * @return the cursor handle
     */
    public int cursorOpen(String sql, String declaration, TdsParameters parameters)
            throws SQLException {
        flushPending();
        boolean bound = declaration != null && !declaration.isEmpty();
        try {
            WireBuffer out = beginMessage();
            putAllHeaders(out);
            out.putShortLe((short) 0xffff);
            out.putShortLe((short) PROC_SP_CURSOROPEN);
            out.putShortLe((short) 0);
            TdsParameters.writeOutputInt(out, "", null);       // the cursor
            TdsParameters.writeStatementText(out, sql);
            TdsParameters.writeOutputInt(out, "", bound
                    ? CURSOR_FORWARD_ONLY | CURSOR_PARAMETERIZED : CURSOR_FORWARD_ONLY);
            TdsParameters.writeOutputInt(out, "", CURSOR_READ_ONLY);
            TdsParameters.writeOutputInt(out, "", 0);          // row count
            if (bound) {
                // With PARAMETERIZED in scrollopt, the parameter declaration
                // follows as one more argument and the values behind it -
                // the same two things sp_executesql takes.
                TdsParameters.writeStatementText(out, declaration);
                sensitive = parameters.sensitive();
                parameters.writeAll(out);
            }
            channel.send(Tds.TYPE_RPC);
            TokenStream answer = readAnswer(null);
            Integer handle = answer.returned(0);
            if (handle == null || handle == 0) {
                throw new SQLException("the server opened no cursor and named no handle - "
                        + "without one the rows cannot be fetched in blocks");
            }
            cursorColumns = answer.columns();
            cursorHandles.add(handle);
            return handle;
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /** The columns of the cursor - the open reports them, the fetches do not. */
    public java.util.List<TdsColumn> cursorColumns() {
        return cursorColumns;
    }

    /**
     * Reads the next block from a cursor.
     *
     * @return how many rows came; fewer than asked for means it was the last
     */
    public long cursorFetch(int handle, int rows, TokenStream.RowHandler handler)
            throws SQLException {
        try {
            WireBuffer out = beginMessage();
            putAllHeaders(out);
            out.putShortLe((short) 0xffff);
            out.putShortLe((short) PROC_SP_CURSORFETCH);
            out.putShortLe((short) 0);
            TdsParameters.writeInt(out, "", handle);
            TdsParameters.writeInt(out, "", FETCH_NEXT);
            TdsParameters.writeInt(out, "", 0);                   // row number
            TdsParameters.writeInt(out, "", rows);
            channel.send(Tds.TYPE_RPC);
            return readAnswer(handler).rowCount();
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /** Gives a cursor back - a result set the caller stopped reading from. */
    public void cursorClose(int handle) throws SQLException {
        try {
            WireBuffer out = beginMessage();
            putAllHeaders(out);
            out.putShortLe((short) 0xffff);
            out.putShortLe((short) PROC_SP_CURSORCLOSE);
            out.putShortLe((short) 0);
            TdsParameters.writeInt(out, "", handle);
            channel.send(Tds.TYPE_RPC);
            try {
                readAnswer(null);
            } finally {
                // A cursor, not a compiled statement: counting it off the
                // statements' handles let a session with one still prepared be
                // put on a new connection, where the handle means nothing.
                // Answered with an error or not, the server holds no cursor by
                // this handle afterwards - and one still counted here would
                // keep the session off a new connection for good and travel
                // with every hand-over. A connection that broke ends the
                // session anyway.
                cursorHandles.remove(handle);
            }
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /**
     * A statement the server has compiled and named.
     *
     * <p>Held by the {@code PreparedStatement}, not by the session: the handle
     * belongs to the statement's lifetime and is given back when it closes.
     */
    public static final class Prepared {

        /** Explicit, so the module does not hand out a default constructor. */
        public Prepared() {
        }

        private int handle;
        private String[] types;
        /** The database it was compiled in. */
        private String in;

        public int handle() {
            return handle;
        }

        public boolean isPrepared() {
            return handle != 0;
        }

        /**
         * Whether the compiled statement still fits the row about to be sent.
         *
         * <p>A handle is compiled <b>with</b> its parameter declaration -
         * {@code @P14 nvarchar(1)} - and every row sent through it afterwards
         * is converted to those types. So a batch whose first row passed a
         * null (declared {@code nvarchar(1)}) and whose second passes
         * "DORMANT" does not fail: the server silently truncates it to "D".
         * That is a data error with no error message, and it is what a check
         * constraint caught here by accident. The declaration is therefore
         * kept and compared, and the statement is compiled again when it
         * changes. A null is the one exception - it has nothing to truncate;
         * see {@link TdsParameters#fit}.
         *
         * <p>And it is compiled in a database. Run from another one it goes on reading and
         * writing the tables of the first: behind {@code setCatalog} for a tenant with a
         * database of its own, a statement went to the tenant before.
         */
        boolean fits(TdsParameters wanted, String database) throws SQLException {
            return handle != 0 && java.util.Objects.equals(in, database) && wanted.fit(types);
        }
    }

    /**
     * {@code sp_prepexec}: compile and run in one call, and learn the handle.
     *
     * <p>This is the first row of a batch. Everything after it goes through
     * {@link #PROC_SP_EXECUTE} with nothing but the handle and the values -
     * which is the whole point, because {@code sp_executesql} carries the
     * complete statement text <b>and</b> the parameter declaration on every
     * single row, both in UTF-16.
     *
     * @return the update count of that first row
     */
    public long prepExec(Prepared prepared, String sql, TdsParameters parameters)
            throws SQLException {
        flushPending();
        try {
            String declaration = parameters.declaration();
            WireBuffer out = beginMessage();
            putAllHeaders(out);
            out.putShortLe((short) 0xffff);
            out.putShortLe((short) PROC_SP_PREPEXEC);
            out.putShortLe((short) 0);                  // no options
            TdsParameters.writeOutputInt(out, "", null);        // @handle, OUTPUT
            TdsParameters.writeStatementText(out, declaration); // @params
            TdsParameters.writeStatementText(out, sql);         // @stmt
            sensitive = parameters.sensitive();
            parameters.writeAll(out);
            channel.send(Tds.TYPE_RPC);

            TokenStream answer = readAnswer(null);
            Integer handle = answer.returned(0);
            if (handle == null || handle == 0) {
                throw new SQLException("sp_prepexec compiled the statement but named no "
                        + "handle - without one the rest of the batch cannot be sent by "
                        + "number", "HY000");
            }
            prepared.handle = handle;
            prepared.types = parameters.types();
            prepared.in = database;
            handlesHeld++;
            // updateCount(), not updateCounts(): the latter is only filled
            // when a number of answers was announced in advance, which is the
            // batch case. This is a single call with a single count.
            long count = answer.updateCount();
            return Math.max(count, 0);
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /** Gives a compiled statement back. One round trip, at statement close. */
    public void unprepare(int handle) throws SQLException {
        flushPipeline();
        if (handle == 0) {
            return;
        }
        try {
            WireBuffer out = beginMessage();
            putAllHeaders(out);
            out.putShortLe((short) 0xffff);
            out.putShortLe((short) PROC_SP_UNPREPARE);
            out.putShortLe((short) 0);
            TdsParameters.writeInt(out, "", handle);
            channel.send(Tds.TYPE_RPC);
            try {
                readAnswer(null);
            } finally {
                // Answered either way - given back, or not known to the server
                // any more. Counted down so that a session whose statements
                // were all closed can be recovered again: this count only ever
                // went up, and after the first batch none could.
                if (handlesHeld > 0) {
                    handlesHeld--;
                }
            }
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /** Fills the parameters for one row of a batch. */
    @FunctionalInterface
    public interface BatchBinder {
        void bind(int row) throws SQLException;
    }

    /**
     * Many calls of the same statement in <b>one</b> message.
     *
     * <p>TDS allows several RPCs in a single request, separated by a byte:
     * {@code 0xFF} since TDS 7.2. Each of them carries its own parameters and
     * their types, so a batch in which one row passes {@code null} and the
     * next a number is no problem at all - the old objection to bundling was
     * about a different technique.
     *
     * <p>That turns a batch of five hundred rows from five hundred round trips
     * into a handful. The group is bounded for the same reason as everywhere
     * else: if both sides keep writing, both socket buffers fill and both
     * block.
     */
    public long[] rpcBatch(Prepared prepared, String sql, TdsParameters parameters,
                           int count, BatchBinder binder) throws SQLException {
        long[] counts = new long[count]; // seclume-allow: update counts, not a secret
        batchAnswered = 0;
        try {
            sendBatch(counts, prepared, sql, parameters, binder);
            return counts;
        } catch (SQLException failure) {
            if (failure instanceof SQLNonTransientConnectionException
                    || "HY008".equals(failure.getSQLState())) {
                throw failure;                       // what ran is not known
            }
            // The rows behind the failed one ran as well, as far as they were sent: which
            // did is in the counts, and a plain SQLException said nothing of it. Rows that
            // were not sent have none.
            throw new java.sql.BatchUpdateException(failure.getMessage(), failure.getSQLState(),
                    failure.getErrorCode(), java.util.Arrays.copyOf(counts, batchAnswered),
                    failure);
        }
    }

    /** How many rows of the batch under way the server has answered. */
    private int batchAnswered;

    private void noteAnswered(long[] counts, int start) { // seclume-allow: update counts, not a secret
        System.arraycopy(batchCounts, 0, counts, start, batchCounts.length);
        batchAnswered = start + batchCounts.length;
    }

    private void sendBatch(long[] counts, Prepared prepared, String sql,
                           TdsParameters parameters, BatchBinder binder) throws SQLException {
        int count = counts.length;
        int at = 0;
        binder.bind(0);
        if (!prepared.fits(parameters, database)) {
            // The first row compiles the statement and brings the handle back.
            // It costs a round trip of its own - once per statement, not once
            // per batch - and every row after it travels as a handle and its
            // values instead of the whole statement text.
            if (prepared.isPrepared()) {
                unprepare(prepared.handle());
                prepared.handle = 0;
            }
            counts[0] = prepExec(prepared, sql, parameters);
            at = 1;
            batchAnswered = 1;
            if (at >= count) {
                return;
            }
        }
        flushPending();
        try {
            while (at < count) {
                int start = at;
                int sent = 0;
                WireBuffer out = beginMessage();
                putAllHeaders(out);
                while (at < count && sent < BATCH_ROWS && out.position() < BATCH_BYTES) {
                    int before = out.position();
                    try {
                        binder.bind(at);
                        if (!prepared.fits(parameters, database)) {
                            // This row needs other types than the handle was
                            // compiled with - a longer string, a value where the
                            // last row had a null. Send what is gathered, then
                            // compile again for the rest.
                            break;
                        }
                        if (sent > 0) {
                            out.putByte((byte) RPC_SEPARATOR);
                        }
                        out.putShortLe((short) 0xffff);
                        out.putShortLe((short) PROC_SP_EXECUTE);
                        out.putShortLe((short) 0);        // no options
                        TdsParameters.writeInt(out, "", prepared.handle());
                        sensitive = space.seclume.internal.jdbc.NativeValue.both(sensitive,
                                parameters.sensitive());
                        parameters.writeAll(out);
                    } catch (SQLException refused) {
                        batchCounts = new long[0]; // seclume-allow: update counts, not a secret
                        endBehindTheLastRow(out, before, sent, refused);
                        noteAnswered(counts, start);
                        throw refused;
                    }
                    channel.sendFull(Tds.TYPE_RPC);   // full packets leave now
                    at++;
                    sent++;
                }
                if (sent == 0) {
                    // The very next row already needs another shape.
                    unprepare(prepared.handle());
                    prepared.handle = 0;
                    counts[start] = prepExec(prepared, sql, parameters);
                    at++;
                    batchAnswered = at;
                    flushPending();
                    continue;
                }
                channel.send(Tds.TYPE_RPC);
                batchCounts = new long[0]; // seclume-allow: update counts, not a secret
                try {
                    readAnswer(null, sent);
                } finally {
                    noteAnswered(counts, start);
                }
            }
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /**
     * Several different statements as {@code sp_executesql} calls in as few
     * requests as {@link #BATCH_BYTES} allows - the blocks of a rewritten
     * insert batch, which differ in their row count and so in their text.
     *
     * @return one update count per statement, in order
     */
    public long[] rpcGroup(java.util.List<String> sqls, java.util.List<String> declarations,
                           java.util.List<TdsParameters> values) throws SQLException {
        int count = sqls.size();
        long[] counts = new long[count]; // seclume-allow: update counts, not a secret
        java.util.List<space.seclume.internal.jdbc.NativeValue> group = new java.util.ArrayList<>();
        flushPending();
        try {
            int at = 0;
            while (at < count) {
                int start = at;
                WireBuffer out = beginMessage();
                putAllHeaders(out);
                while (at < count && (at == start || out.position() < BATCH_BYTES)) {
                    int before = out.position();
                    if (at > start) {
                        out.putByte((byte) RPC_SEPARATOR);
                    }
                    out.putShortLe((short) 0xffff);
                    out.putShortLe((short) PROC_SP_EXECUTESQL);
                    out.putShortLe((short) 0);        // no options
                    TdsParameters.writeStatementText(out, sqls.get(at));
                    TdsParameters.writeStatementText(out, declarations.get(at));
                    // Every block's, not the last one's: the answer to any of
                    // them may echo a value.
                    try {
                        group.addAll(values.get(at).sensitive());
                        values.get(at).writeAll(out);
                    } catch (SQLException refused) {
                        sensitive = java.util.List.copyOf(group);
                        endBehindTheLastRow(out, before, at - start, refused);
                        throw refused;
                    }
                    channel.sendFull(Tds.TYPE_RPC);   // full packets leave now
                    at++;
                }
                int sent = at - start;
                sensitive = java.util.List.copyOf(group);
                group.clear();
                channel.send(Tds.TYPE_RPC);
                long[] reported = readAnswer(null, sent).updateCounts();
                for (int i = 0; i < sent; i++) {
                    counts[start + i] = i < reported.length ? reported[i] : -1;
                }
            }
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
        return counts;
    }

    /**
     * A row was refused here, in the driver, with the rows before it partly at the server:
     * the message ends behind the last whole one, and its answer is read. Left open, the next
     * request would go out as the rest of it, and the server ends the connection. When
     * nothing of the message is out yet, nothing is sent: it is written over.
     *
     * @param before where the refused row began
     * @param whole how many rows are ahead of it in this message
     */
    private void endBehindTheLastRow(WireBuffer out, int before, int whole,
                                     SQLException refused) {
        if (!channel.partlySent()) {
            return;
        }
        try {
            out.position(before);
            channel.send(Tds.TYPE_RPC);
            readAnswer(null, whole);
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            refused.addSuppressed(brokenConnection(e));
        } catch (SQLException early) {
            refused.addSuppressed(early);        // a row before it failed at the server
        }
    }

    /**
     * A transaction manager request - packet type 0x0e.
     *
     * <p>The one that matters here is {@code TM_PROPAGATE_XACT}: it hands the
     * server a coordinator's transaction cookie and gets back the descriptor
     * that every following request has to quote. Without it a distributed
     * transaction exists on the server but this session is not in it - the
     * statements would quietly run outside and commit by themselves.
     *
     * @param requestType one of the {@code TM_} constants in {@link Tds}
     * @param payload     the request payload, written as a US_VARBYTE
     */
    public TokenStream transactionManager(int requestType, byte[] payload,
                                          TokenStream.RowHandler handler) throws SQLException {
        try {
            WireBuffer out = beginMessage();
            putAllHeaders(out);
            out.putShortLe((short) requestType);
            out.putShortLe((short) (payload == null ? 0 : payload.length));
            if (payload != null) {
                for (byte value : payload) {
                    out.putByte(value);
                }
            }
            channel.send(Tds.TYPE_TRANSACTION_MANAGER);
            if (requestType == Tds.TM_PROPAGATE_XACT) {
                // A cookie joins a branch, an empty one leaves it. Counted as
                // joined from the request on: should the answer fail, the
                // session may be in it all the same.
                enlisted = payload != null && payload.length > 0;
            }
            return readAnswer(handler);
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }


    /**
     * An upper bound for a single result - off unless it is configured.
     *
     * <p>See {@link ResultLimit}: a forgotten {@code where} should end in an
     * error that names the query, not in an {@code OutOfMemoryError} that
     * takes the application with it.
     */
    public void setResultLimit(ResultLimit limit) {
        this.resultLimit = limit;
    }

    public ResultLimit resultLimit() {
        return resultLimit;
    }

    /**
     * From here on, an execution nobody is waiting for is buffered.
     *
     * <p>See {@link space.seclume.Pipeline} for what an application writes.
     * Whether a transaction is open is checked one layer up, in the
     * connection, because that is where auto-commit lives.
     */
    public void beginPipeline() {
        pipelining = true;
        pipelineGroup = 0;
        pipelineOpen = false;
        pipelineCount = 0;
        pipelineCounts = new long[16]; // seclume-allow: update counts, not a secret
        pipelineSql.clear();
    }

    public boolean isPipelining() {
        return pipelining;
    }

    /**
     * Buffers one execution of a prepared statement.
     *
     * <p>Only a statement the server has already compiled can be buffered: a
     * first execution has to come back with a handle before anything can quote
     * it, and that round trip cannot be avoided. So the first one goes out on
     * its own - once per statement, not once per block - and every execution
     * after it travels as a handle and its values.
     *
     * @return {@link java.sql.Statement#SUCCESS_NO_INFO} when it was buffered,
     *         because the count is not known yet and inventing one would be a
     *         lie; the real count when the execution had to go out at once
     */
    public long pipelineExecute(Prepared prepared, String sql, TdsParameters parameters)
            throws SQLException {
        if (!prepared.fits(parameters, database)) {
            // Either never compiled, or compiled for other types than these
            // values need. Both mean: send what is gathered, then compile.
            flushPipeline();
            if (prepared.isPrepared()) {
                unprepare(prepared.handle());
                prepared.handle = 0;
            }
            long count = prepExec(prepared, sql, parameters);
            record(sql, count);
            return count;
        }
        // Nothing here reaches the socket: writing into the send buffer cannot
        // fail, and the only call that can - flushPipeline, at the bound
        // below - reports for itself.
        WireBuffer out;
        if (loading) {
            throw loadUnderWay();
        }
        if (answerOwed) {
            throw stillOwed();
        }
        // Asked before anything is written: it refuses a value whose memory is gone.
        java.util.List<space.seclume.internal.jdbc.NativeValue> values = parameters.sensitive();
        int before = 0;
        if (!pipelineOpen) {
            drainPending();                  // or its rows are read as this block's answers
            tellTransactionLost();
            flushPending();
            out = channel.begin();
            putAllHeaders(out);
            pipelineOpen = true;
            sensitive = java.util.List.of();
        } else {
            out = channel.buffer();
            before = out.position();
            out.putByte((byte) RPC_SEPARATOR);
        }
        out.putShortLe((short) 0xffff);
        out.putShortLe((short) PROC_SP_EXECUTE);
        out.putShortLe((short) 0);                // no options
        TdsParameters.writeInt(out, "", prepared.handle());
        // The answer to the block may quote a value of any statement in it.
        sensitive = space.seclume.internal.jdbc.NativeValue.both(sensitive, values);
        try {
            parameters.writeAll(out);
        } catch (SQLException refused) {
            if (pipelineGroup == 0) {
                pipelineOpen = false;                 // the next one begins the message anew
            } else {
                out.position(before);                 // the ones ahead of it stay
            }
            throw refused;
        }
        pipelineGroup++;
        pipelineSql.add(sql);
        // Bounded for the reason the batch is bounded: if both sides keep
        // writing and neither reads, both socket buffers fill and both block.
        // The byte bound is the one that actually guards it.
        if (pipelineGroup >= BATCH_ROWS || out.position() >= BATCH_BYTES) {
            flushPipeline();
        }
        return java.sql.Statement.SUCCESS_NO_INFO;
    }

    /**
     * Sends what is buffered and reads the answers.
     *
     * <p>Called at the end of the block - and by the driver itself before
     * anything that really needs an answer, which is what keeps the block from
     * handing out a number the server never gave.
     */
    public void flushPipeline() throws SQLException {
        if (pipelineGroup == 0) {
            pipelineOpen = false;
            return;
        }
        int group = pipelineGroup;
        int groupStart = pipelineCount;
        pipelineGroup = 0;
        pipelineOpen = false;
        try {
            channel.send(Tds.TYPE_RPC);
            TokenStream answer = readAnswer(null, group);
            long[] reported = answer.updateCounts();
            for (int i = 0; i < group; i++) {
                keep(groupStart + i, i < reported.length ? Math.max(reported[i], 0) : 0);
            }
            pipelineCount = groupStart + group;
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        } catch (SQLException failed) {
            // Which one failed matters more than that one of them did: a block
            // of five inserts reporting only that something went wrong leaves
            // the caller to find out by reading the table.
            String which = groupStart < pipelineSql.size()
                    ? pipelineSql.get(groupStart)
                    : "(unknown)";
            throw new SQLException("a statement in the pipeline block failed. The group held "
                    + group + " statement(s), the first of them: " + which
                    + ". Nothing in the group reported a count, so whether any of them ran has "
                    + "to be established from the transaction, which is still open: "
                    + failed.getMessage(), failed.getSQLState(), failed);
        }
    }

    /**
     * Ends the block and returns what the server reported, in order.
     *
     * @return one count per execution, in the order they were written
     */
    public long[] endPipeline() throws SQLException {
        try {
            flushPipeline();
        } finally {
            // A refused statement ends the block too: left open, every later
            // executeUpdate on the connection would go on being buffered.
            pipelining = false;
        }
        long[] counts = java.util.Arrays.copyOf(pipelineCounts, pipelineCount);
        pipelineCount = 0;
        pipelineSql.clear();
        return counts;
    }

    /** A count that was known at once - the first execution of a statement. */
    private void record(String sql, long count) {
        pipelineSql.add(sql);
        keep(pipelineCount, count);
        pipelineCount++;
    }

    private void keep(int at, long count) {
        if (at >= pipelineCounts.length) {
            pipelineCounts = java.util.Arrays.copyOf(pipelineCounts,
                    Math.max(pipelineCounts.length * 2, at + 8));
        }
        pipelineCounts[at] = count;
    }

    /**
     * Starts a message - and sends what the pipeline block is holding first.
     *
     * <p><b>The one door, for a reason that cost an afternoon.</b>
     * {@code channel.begin()} rewinds the send buffer, so calling it while
     * buffered RPCs are sitting there does not merely lose them: the count of
     * what is outstanding stays, and the next flush waits for answers to a
     * message that was never sent. The symptom is a driver that hangs, and the
     * cause is somewhere else entirely.
     *
     * <p>It was found by a query inside a block, because {@code sqlBatch} is
     * the one method here that does not call {@code flushPending} - so a rule
     * of the form "flush next to that" missed exactly the method that was
     * built differently. A single entry point cannot be missed that way.
     */
    private WireBuffer beginMessage() throws SQLException {
        if (loading) {
            throw loadUnderWay();
        }
        if (answerOwed) {
            throw stillOwed();
        }
        drainPending();                      // a paused answer first - see resume
        tellTransactionLost();
        flushPipeline();
        closeCursorsLeft();
        recoverIfGone();
        return channel.begin();
    }

    /** How often this session has waited for the server. */
    public long roundTrips() {
        return channel.roundTrips();
    }

    /**
     * Loads rows with {@code INSERT BULK}: the statement announces the
     * columns, then one bulk-load message carries their description and every
     * row, streamed out a packet at a time as it fills.
     *
     * @param statement the {@code INSERT BULK ...} text, columns declared as
     *                  {@code columns} say
     * @param rows      each row checked by {@link TdsBulk#check} before any of it
     *                  is written
     * @return the rows the server says it loaded
     */
    public long bulkLoad(String statement, java.util.List<TdsBulk.Column> columns,
                         java.util.Iterator<Object[]> rows) throws SQLException {
        // Alone: "Insert bulk cannot be used in a multi-statement batch", and a
        // setting waiting to ride along would make it one.
        flushPending();
        sqlBatch(statement, null);
        try {
            WireBuffer out = beginMessage();
            TdsBulk.writeMetadata(out, columns);
            long number = 0;
            while (true) {
                Object[] row;
                loading = true;
                try {
                    if (!rows.hasNext()) {
                        break;
                    }
                    row = rows.next();
                } catch (RuntimeException | Error failed) {
                    // The caller's rows broke off: the message is ended and
                    // dropped as for a refused row, or the session would be
                    // left in the middle of one.
                    loading = false;
                    abandonBulk(out);
                    throw failed;
                } finally {
                    loading = false;
                }
                number++;
                try {
                    TdsBulk.check(columns, row, number);
                } catch (SQLException refused) {
                    // Rows already streamed cannot be taken back mid-message;
                    // ending it here, with the rows so far, and telling the
                    // server to drop them keeps the session in step.
                    abandonBulk(out);
                    throw refused;
                }
                TdsBulk.writeRow(out, columns, row);
                channel.sendFull(Tds.TYPE_BULK_LOAD);
            }
            TdsBulk.writeDone(out);
            channel.send(Tds.TYPE_BULK_LOAD);
            TokenStream answer = readAnswer(null);
            updateCount = answer.updateCount();
            return updateCount;
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /**
     * Ends a bulk load whose next row was refused: the message is finished,
     * and an ATTENTION makes the server drop what it received. The rows
     * already sent are not loaded - in auto-commit mode the load is one
     * statement, and it is cancelled.
     */
    private void abandonBulk(WireBuffer out) throws SQLException {
        try {
            TdsBulk.writeDone(out);
            channel.send(Tds.TYPE_BULK_LOAD);
            cancel();
            try {
                readAnswer(null);
            } catch (SQLException expected) {
                // the cancellation answers as an error - that is the point
            }
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /** Short form for a statement whose rows are of no interest. */
    public long execute(String sql) throws SQLException {
        sqlBatch(sql, null);
        return updateCount;
    }

    // ---- a statement whose answer is read later --------------------------

    /** Whether the answer to {@link #sendForLater} is still to be read. */
    private boolean answerOwed;

    /**
     * Sends {@code sql} as a batch and returns without reading its answer: for a statement
     * that runs for minutes or hours, while whoever waits for it can do something else
     * meanwhile - and can hand the session over to another session object with the answer
     * still owed ({@link #detach()}, {@link #resume(Detached)}), which reads it there with
     * {@link #readLaterAnswer}.
     *
     * <p>A setting waiting for the next statement goes in the same batch, as with any other,
     * and its answer is part of the one owed. Until that is read the session takes no other
     * request: TDS is one answer after the other.
     */
    public void sendForLater(String sql) throws SQLException {
        if (answerOwed) {
            throw stillOwed();
        }
        if (hasPending() && opensItsBatch(sql)) {
            flushPending();
        }
        try {
            WireBuffer out = beginMessage();
            putAllHeaders(out);
            String waiting = takePending();
            if (waiting != null) {
                putUtf16(out, waiting);
                putUtf16(out, THEN);
            }
            putUtf16(out, sql);
            channel.send(Tds.TYPE_SQL_BATCH);
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
        answerOwed = true;
    }

    /** Whether the answer to {@link #sendForLater} is still to be read. */
    public boolean answerOwed() {
        return answerOwed;
    }

    /**
     * Whether that answer has begun to arrive, looked at without reading or waiting. The
     * server sends nothing else meanwhile, so anything that arrived is the answer. True when
     * nothing is owed, and on a transport that cannot tell.
     */
    public boolean answerArrived() {
        return !answerOwed || channel.hasInput();
    }

    /**
     * Reads the answer {@link #sendForLater} left owed, waiting for it as long as it takes - in
     * this session object or in one it was handed to. Rows are read and dropped; a transaction
     * the batch opened or closed is taken from the answer, as after any other.
     *
     * @return the rows the batch changed, as its last count says; -1 for none
     * @throws SQLException the batch's own error - the answer is read either way, and the
     *         session takes requests again
     */
    public long readLaterAnswer() throws SQLException {
        if (!answerOwed) {
            throw new SQLException("no statement's answer is owed on this session", "HY010");
        }
        answerOwed = false;                      // read to its end below, or the connection goes
        try {
            readAnswer(null);
            return updateCount;
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /**
     * Set while the caller's rows are read for a load. Its source may use this connection -
     * a query on the same one reads what another writes - and that request went into the middle
     * of the load: rows were lost, or both sides waited. It is refused.
     */
    private boolean loading;

    private static SQLException loadUnderWay() {
        return new SQLException("rows are being loaded over this connection, so nothing else can "
                + "be asked on it - read them from another", "55000");
    }

    private SQLException stillOwed() {
        return new SQLException("this session waits for the answer of a statement sent "
                + "earlier - read it with readLaterAnswer() first", "55000");
    }

    /** The values the statement under way bound with setSensitive. */
    private java.util.List<space.seclume.internal.jdbc.NativeValue> sensitive = java.util.List.of();

    /** Reads the answer and raises whatever the server complained about. */
    private TokenStream readAnswer(TokenStream.RowHandler handler)
            throws IOException, SQLException {
        return readAnswer(handler, 0);
    }

    /**
     * @param expectedCounts how many update counts to keep apart, 0 for none -
     *                       only a batch needs them one by one
     */
    private TokenStream readAnswer(TokenStream.RowHandler handler, int expectedCounts)
            throws IOException, SQLException {
        TokenStream tokens = new TokenStream();
        tokens.columnEncryption(columnKeys);
        tokens.sensitive(sensitive);
        sensitive = java.util.List.of();
        if (expectedCounts > 0) {
            tokens.expectCounts(expectedCounts);
        }
        channel.startStreaming();
        return pump(tokens, handler, true);
    }

    /** The counts of the last answer that was asked for them, a failed one's too. */
    private long[] batchCounts = new long[0]; // seclume-allow: update counts, not a secret

    /** The answer whose rows are still arriving, and who takes them; see {@link #resume}. */
    private TokenStream pendingTokens;
    private TokenStream.RowHandler pendingHandler;

    /**
     * Reads the answer while it arrives - see TdsChannel.pump - and, where
     * the handler asks for it, stops after a packet and leaves the rest on the
     * wire until {@link #resume} or {@link #drainPending}.
     *
     * <p>That pause is what lets an application work on the first rows while
     * the rest is still on its way, as mssql-jdbc does; without it every
     * value was decoded only after the last packet had arrived, and a large
     * result took the network's time plus the application's instead of the
     * larger of the two.
     */
    private TokenStream pump(TokenStream tokens, TokenStream.RowHandler handler,
            boolean mayPause) throws IOException, SQLException {
        boolean done = channel.pump((in, end) -> {
            if (channel.messageType() != Tds.TYPE_TABULAR_RESULT) {
                throw new IOException("expected a result, got type 0x"
                        + Integer.toHexString(channel.messageType()));
            }
            return tokens.readComplete(in, 0, end, handler);
        }, mayPause && handler != null ? handler::pause : null);
        if (!done) {
            pendingTokens = tokens;
            pendingHandler = handler;
            return tokens;
        }
        pendingTokens = null;
        pendingHandler = null;
        return complete(tokens);
    }

    /** Whether an answer is paused with rows still to come. */
    public boolean isPaused() {
        return pendingTokens != null;
    }

    /**
     * Reads on in the paused answer, until the handler asks for a pause
     * again or the answer ends.
     *
     * @return whether it paused again
     */
    public boolean resume() throws SQLException {
        if (pendingTokens == null) {
            return false;
        }
        try {
            pump(pendingTokens, pendingHandler, true);
            return pendingTokens != null;
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            pendingTokens = null;
            pendingHandler = null;
            throw brokenConnection(e);
        }
    }

    /**
     * Reads the rest of a paused answer, before anything else uses the
     * connection: TDS is one answer after the other, and a request sent into
     * the middle of one would read its tail as its own answer.
     */
    public void drainPending() throws SQLException {
        if (pendingTokens == null) {
            return;
        }
        TokenStream.RowHandler reader = pendingHandler;
        boolean inTransaction = transactionDescriptor != 0;
        try {
            pump(pendingTokens, reader, false);
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            pendingTokens = null;
            pendingHandler = null;
            throw brokenConnection(e);
        } catch (SQLException failure) {
            // Of the paused statement, and thrown here it was the next one's: that never ran
            // and got an error that was not its own, while the result it belonged to ended
            // early as if it were complete.
            if (reader == null || !reader.keepFailure(failure)) {
                throw failure;
            }
            if (inTransaction && transactionDescriptor == 0) {
                // It took the transaction with it - a deadlock's victim - and whoever closed
                // that result early, or never read on, would not hear of it: the next statement
                // ran on its own, and commit() returned as if the ones before were safe.
                transactionLost = failure;
            }
        } finally {
            pendingTokens = null;
            pendingHandler = null;
        }
    }

    /** The error that ended the transaction while nobody was asking; told to the next request. */
    private SQLException transactionLost;

    private void tellTransactionLost() throws SQLException {
        SQLException lost = transactionLost;
        if (lost != null) {
            transactionLost = null;
            throw lost;
        }
    }

    /** Before a rollback: a transaction the server has rolled back is what is asked for. */
    public void rollingBack() throws SQLException {
        drainPending();
        transactionLost = null;
    }

    /** The error with which the server ended this session, or null. */
    private SQLException endedBy;

    /**
     * Whether the server ended the session with this error: an answer to a commit, and still no
     * word on whether it was applied.
     */
    public boolean wasEndedBy(SQLException failure) {
        return failure != null && failure == endedBy;
    }

    /** What the end of an answer settles: counts, database, transaction, errors. */
    private TokenStream complete(TokenStream tokens) throws IOException, SQLException {
        int type = channel.messageType();
        if (type != Tds.TYPE_TABULAR_RESULT) {
            throw new IOException("expected a result, got type 0x" + Integer.toHexString(type));
        }
        if (tokens.collation() != null) {
            collation = tokens.collation();
        }
        if (recovery != null) {
            if (resetAsked) {
                recovery.reset();            // the request that carried it has been answered
            }
            if (tokens.language() != null) {
                recovery.language(tokens.language());
            }
            if (tokens.collation() != null) {
                recovery.collation(tokens.collation());
            }
            for (TokenStream.SessionState state : tokens.sessionStates()) {
                recovery.apply(state.sequence(), state.recoverable(), state.values());
            }
        }
        resetAsked = false;
        updateCount = tokens.updateCount();
        if (!tokens.database().isEmpty()) {
            database = tokens.database();
        }
        if (tokens.transactionChanged()) {
            // The server opened or closed a transaction; from here on the
            // requests have to quote the new descriptor.
            transactionDescriptor = tokens.transactionDescriptor();
        }
        batchCounts = tokens.updateCounts();
        // The acknowledgement, if one is owed. Read here and not left for the
        // next statement - see TdsChannel#drainAttention. The two conditions
        // are not the same thing: the ATTENTION bit says the server stopped
        // mid-answer, the drain says an ATTENTION was written at all, and a
        // cancellation that arrived just as the statement finished shows only
        // the second. Both mean the caller asked for this to stop - but a write that was done
        // by then is not said to have been stopped: the caller would do it again.
        boolean late = channel.drainAttention() && !tokens.wroteToTheEnd();
        boolean cancelled = tokens.wasCancelled() || late;
        // What a handler refused comes behind all of that and not ahead of it: the answer that
        // held one row too many was also the one that began the transaction, and the requests
        // after it quoted none.
        tokens.finish();
        endedBy = tokens.endsTheSession() ? tokens.failure() : null;
        if (tokens.failure() != null) {
            // The stream was read to the end first - only then is the error
            // raised, so the connection stays usable.
            throw tokens.failure();
        }
        if (cancelled) {
            // After the failure check, not before it: a statement that was
            // both wrong and cancelled should report what was wrong with it.
            // And after the whole stream was read, for the same reason as
            // above - the answer may have carried rows before the DONE that
            // says it was cut short, and leaving them unread would put the
            // next call one message behind.
            throw new SQLException("the statement was cancelled", "HY008");
        }
        return tokens;
    }

    /**
     * Tells the server to stop what this connection is doing.
     *
     * <p>Eight bytes on the same connection - see
     * {@link TdsChannel#sendAttention}. Nothing is read here: the answer,
     * including the acknowledgement, belongs to the thread that is already
     * waiting for it, and this one only writes.
     *
     * <p>Safe from another thread, and that is the only way it is called.
     *
     * @throws SQLException if the ATTENTION could not be written
     */
    public void cancel() throws SQLException {
        cancel(null);
    }

    /** The same for one execution: a late one is not sent into the next. */
    public void cancel(space.seclume.internal.jdbc.CancelGate.Run run) throws SQLException {
        space.seclume.internal.jdbc.CancelGate.send(run, () -> {
            try {
                channel.sendAttention();
            } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
                throw new SQLNonTransientConnectionException(
                        "the cancellation could not be sent: " + e.getMessage(), "08006", e);
            }
        });
    }

    /**
     * The 22-byte header block. The transaction descriptor is zero outside an
     * explicit transaction, and inside one it is what the server handed out.

     * <p><b>And a second cause, which used to escape as an unchecked
     * exception.</b> {@code WireBuffer.Truncated} is an
     * {@code IllegalStateException} thrown when a message announces more bytes
     * than it brought, and nothing caught it - so a malformed answer came out
     * of {@code Statement.executeQuery}, a method whose signature promises
     * {@link SQLException} and nothing else. An application catches
     * {@code SQLException}; that is what a framework's retry and its
     * connection-health check are written against. It is the same fact as an
     * IO failure seen from one layer up: what follows the message is not where
     * the protocol says it is, so every byte after it would be read at the
     * wrong offset. Found by the fuzz corpus on 23.09.2026.
     */
    private void putAllHeaders(WireBuffer out) {
        out.putIntLe(ALL_HEADERS_SIZE);
        out.putIntLe(TRANSACTION_HEADER_SIZE);
        out.putShortLe((short) HEADER_TYPE_TRANSACTION);
        out.putLongLe(transactionDescriptor);
        out.putIntLe(1);                              // outstanding requests
    }

    /** Statement text goes over the wire as UTF-16LE, without a length. */
    private static void putUtf16(WireBuffer out, String text) {
        for (int i = 0; i < text.length(); i++) {
            out.putShortLe((short) text.charAt(i));
        }
    }

    private SQLException brokenConnection(Exception cause) {
        close();
        return new SQLNonTransientConnectionException(
                "the connection to " + serverName + " broke: " + cause.getMessage(), "08006", cause);
    }

    // ---- state -----------------------------------------------------------

    /** The transaction descriptor the following requests will quote. */
    public void transactionDescriptor(long descriptor) {
        this.transactionDescriptor = descriptor;
    }

    public long transactionDescriptor() {
        return transactionDescriptor;
    }

    /** The row count of the last statement; -1 if the server reported none. */
    public long updateCount() {
        return updateCount;
    }

    public String serverName() {
        return serverName;
    }

    public int serverVersion() {
        return serverVersion;
    }

    /**
     * How this driver logs in, which on TDS is one way and only one.
     *
     * <p>A SQL login in a {@code LOGIN7} packet, with the password under the
     * obfuscation TDS calls encryption and nobody should: a nibble swap and an
     * XOR with a constant. That it is not a secret is exactly why this driver
     * refuses to log in without TLS underneath it - see
     * {@code negotiateEncryption}.
     *
     * <p>An integrated login says Kerberos, a token login says so too.
     */
    public String authenticationMethod() {
        return method;
    }

    /** How this session logged in - set once, right after the login. */
    private String method = "SQL login (LOGIN7, inside TLS)";

    /** The certificate the server presented, or null in the clear. */
    public java.security.cert.X509Certificate serverCertificate() {
        space.seclume.internal.TlsLayer layer = channel.tlsLayer();
        try {
            return layer == null ? null : layer.peerCertificate();
        } catch (java.io.IOException e) {
            return null;
        }
    }


    /** What TLS this connection uses, or {@code null} without it. */
    public String tlsDescription() {
        return channel.tlsDescription();
    }

    /** Whether the server was authenticated; null without TLS. */
    public Boolean serverAuthenticated() {
        return channel.serverAuthenticated();
    }

    /** The database the session is in. */
    public String database() {
        return database;
    }

    /** What this connection last sent and received - see space.seclume.Flight. */
    public java.util.List<space.seclume.Flight.Message> recentMessages() {
        return channel.recentMessages();
    }

    /** How many messages have crossed this connection. */
    public long recordedMessages() {
        return channel.recordedMessages();
    }

    public boolean isOpen() {
        return channel.isOpen();
    }

    /** The column encryption keys this session unwrapped; null without Always Encrypted. */
    private ColumnEncryption.Session columnKeys;

    /** The session's Always Encrypted keys - null when it does not decrypt or encrypt. */
    public ColumnEncryption.Session columnKeys() {
        return columnKeys;
    }

    /** The database's collation, as the server last named it: five bytes, or null. */
    private byte[] collation;

    /**
     * The database's collation - what an encrypted text parameter says it was
     * encoded in, as mssql-jdbc says; the server refuses one that names none.
     */
    public byte[] collation() {
        return collation == null ? null : collation.clone();
    }

    @Override
    public void close() {
        channel.close();
        if (columnKeys != null) {
            columnKeys.close();
        }
    }
}
