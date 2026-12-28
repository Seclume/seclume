package space.seclume.mysql;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.sql.SQLException;
import java.sql.SQLNonTransientConnectionException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import space.seclume.crypto.HashAlgorithm;
import space.seclume.crypto.RsaPublicKey;
import space.seclume.internal.WireBuffer;
import space.seclume.mysql.auth.CachingSha2Password;
import space.seclume.mysql.auth.Ed25519Login;
import space.seclume.mysql.auth.NativePassword;
import space.seclume.mysql.auth.ServerPublicKey;
import space.seclume.mysql.wire.MyChannel;
import space.seclume.mysql.wire.MyPackets;
import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.internal.jdbc.TlsMode;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretScope;

/**
 * A session with a MySQL or MariaDB server.
 *
 * <p>This is the layer below JDBC: handshake, login, commands, results. It
 * knows the protocol, but no {@code Connection}.
 *
 * <p>The password only lives for the duration of the login, inside a
 * {@link SecretScope}, and afterwards it is zeroed. The session does not hold
 * on to it - not even for a later reconnect; for that the
 * {@link SecretProvider} is asked again.
 */
public final class MySession implements AutoCloseable {

    // commands
    private static final byte COM_QUIT = 0x01;
    private static final byte COM_QUERY = 0x03;
    private static final byte COM_PING = 0x0e;
    private static final byte COM_STMT_PREPARE = 0x16;
    private static final byte COM_STMT_EXECUTE = 0x17;
    /** Asks the server to keep the rows and hand them out in blocks. */
    private static final byte CURSOR_TYPE_READ_ONLY = 0x01;
    private static final byte COM_STMT_FETCH = 0x1c;
    private static final byte COM_INIT_DB = 0x02;
    private static final int SERVER_STATUS_IN_TRANS = 0x0001;
    private static final int SERVER_STATUS_AUTOCOMMIT = 0x0002;
    /** The EOF flag that says this block was the last one. */
    private static final int SERVER_STATUS_LAST_ROW_SENT = 0x0080;
    /** The answer to an execute: a cursor is open, and the rows are fetched from it. */
    private static final int SERVER_STATUS_CURSOR_EXISTS = 0x0040;
    /** What the statement changed of the session stands at the end of the packet. */
    private static final int SERVER_SESSION_STATE_CHANGED = 0x4000;
    /** Among those changes: the database. */
    private static final int SESSION_TRACK_SCHEMA = 1;
    private static final byte COM_STMT_CLOSE = 0x19;
    private static final byte COM_STMT_RESET = 0x1a;
    private static final byte COM_RESET_CONNECTION = 0x1f;

    /** utf8mb4_general_ci - the character set this driver uses everywhere. */
    private static final byte CHARSET_UTF8MB4 = 45;

    /** One column of a result, as the server describes it. */
    public record Field(String schema, String table, String name, String originalName,
                        int charset, long columnLength, int type, int flags, int decimals) {

        public boolean unsigned() {
            return (flags & MyTypes.FLAG_UNSIGNED) != 0;
        }

        public boolean binary() {
            return (flags & MyTypes.FLAG_BINARY) != 0;
        }

        public boolean nullable() {
            return (flags & MyTypes.FLAG_NOT_NULL) == 0;
        }
    }

    /**
     * The result of a {@code COM_STMT_PREPARE}.
     *
     * @param sent what each parameter has been sent as so far - see {@link MyParameters#fits}
     */
    public record Prepared(int statementId, int parameterCount, List<Field> fields,
                           byte[] sent) { // seclume-allow: kinds of parameters, no value

        Prepared(int statementId, int parameterCount, List<Field> fields) {
            this(statementId, parameterCount, fields, new byte[parameterCount]); // seclume-allow: kinds of parameters, no value
        }
    }

    /** Connection settings. Not the password, only its source. */
    public record Settings(String host, int port, String database, String user,
                           SecretProvider secret, String applicationName,
                           int connectTimeoutMillis, boolean allowPublicKeyRetrieval,
                           HostList hosts, ResultLimit resultLimit, TlsMode tls,
                           space.seclume.internal.jdbc.TlsStack tlsStack,
                           space.seclume.tls.ClientIdentity identity,
                           boolean tinyInt1isBit,
                           java.util.Set<String> disabledAuthenticationPlugins,
                           boolean allowCleartextOverUnverifiedTls,
                           boolean allowLegacyHashOverUnverifiedTls,
                           boolean useAffectedRows) {

        /**
         * Everything but {@code useAffectedRows}, which is then off: an
         * {@code UPDATE} counts the rows it matched, as with Connector/J.
         */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean allowPublicKeyRetrieval,
                        HostList hosts, ResultLimit resultLimit, TlsMode tls,
                        space.seclume.internal.jdbc.TlsStack tlsStack,
                        space.seclume.tls.ClientIdentity identity, boolean tinyInt1isBit,
                        java.util.Set<String> disabledAuthenticationPlugins,
                        boolean allowCleartextOverUnverifiedTls,
                        boolean allowLegacyHashOverUnverifiedTls) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    allowPublicKeyRetrieval, hosts, resultLimit, tls, tlsStack, identity,
                    tinyInt1isBit, disabledAuthenticationPlugins,
                    allowCleartextOverUnverifiedTls, allowLegacyHashOverUnverifiedTls, false);
        }

        /**
         * The same settings with TLS mode {@code mode} - for a caller that
         * talks to a server it knows has no certificate to check, and says so.
         */
        public Settings withTls(TlsMode mode) {
            return new Settings(host, port, database, user, secret, applicationName, connectTimeoutMillis, allowPublicKeyRetrieval, hosts, resultLimit, mode, tlsStack, identity, tinyInt1isBit, disabledAuthenticationPlugins, allowCleartextOverUnverifiedTls, allowLegacyHashOverUnverifiedTls, useAffectedRows);
        }

        /**
         * The process-wide default of {@code allowCleartextOverUnverifiedTls}:
         * {@code -Dseclume.mysql.allowCleartextOverUnverifiedTls=true}. Off.
         */
        public static final String CLEARTEXT_PROPERTY =
                "seclume.mysql.allowCleartextOverUnverifiedTls";

        public Settings {
            disabledAuthenticationPlugins = disabledAuthenticationPlugins == null
                    ? java.util.Set.of() : java.util.Set.copyOf(disabledAuthenticationPlugins);
        }

        /**
         * Without the cleartext opt-out: the password itself goes only to a
         * server whose certificate was checked - unless
         * {@link #CLEARTEXT_PROPERTY} says otherwise for the whole process.
         */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean allowPublicKeyRetrieval,
                        HostList hosts, ResultLimit resultLimit, TlsMode tls,
                        space.seclume.internal.jdbc.TlsStack tlsStack,
                        space.seclume.tls.ClientIdentity identity, boolean tinyInt1isBit,
                        java.util.Set<String> disabledAuthenticationPlugins) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    allowPublicKeyRetrieval, hosts, resultLimit, tls, tlsStack, identity,
                    tinyInt1isBit, disabledAuthenticationPlugins, cleartextByDefault());
        }

        /** {@link #CLEARTEXT_PROPERTY}, read when a connection is configured. */
        public static boolean cleartextByDefault() {
            return Boolean.getBoolean(CLEARTEXT_PROPERTY);
        }

        /**
         * The process-wide default of {@code allowLegacyHashOverUnverifiedTls}:
         * {@code -Dseclume.mysql.allowLegacyHashOverUnverifiedTls=true}. Off.
         */
        public static final String LEGACY_HASH_PROPERTY =
                "seclume.mysql.allowLegacyHashOverUnverifiedTls";

        public static boolean legacyHashByDefault() {
            return Boolean.getBoolean(LEGACY_HASH_PROPERTY);
        }

        /** Everything as it is, and the same with allowCleartextOverUnverifiedTls given. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean allowPublicKeyRetrieval,
                        HostList hosts, ResultLimit resultLimit, TlsMode tls,
                        space.seclume.internal.jdbc.TlsStack tlsStack,
                        space.seclume.tls.ClientIdentity identity, boolean tinyInt1isBit,
                        java.util.Set<String> disabledAuthenticationPlugins,
                        boolean allowCleartextOverUnverifiedTls) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    allowPublicKeyRetrieval, hosts, resultLimit, tls, tlsStack, identity,
                    tinyInt1isBit, disabledAuthenticationPlugins,
                    allowCleartextOverUnverifiedTls, legacyHashByDefault());
        }

        /**
         * The same settings, with the fast hashes - {@code mysql_native_password},
         * {@code caching_sha2_password}'s answer, {@code client_ed25519} - allowed
         * over a connection whose server is not authenticated: the explicit
         * opt-out from {@link MySession#refuseFastHash}.
         */
        public Settings allowingLegacyHash() {
            return new Settings(host, port, database, user, secret, applicationName,
                    connectTimeoutMillis, allowPublicKeyRetrieval, hosts, resultLimit, tls,
                    tlsStack, identity, tinyInt1isBit, disabledAuthenticationPlugins,
                    allowCleartextOverUnverifiedTls, true, useAffectedRows);
        }

        /** Every plugin the driver speaks allowed - what a URL without the option means. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean allowPublicKeyRetrieval,
                        HostList hosts, ResultLimit resultLimit, TlsMode tls,
                        space.seclume.internal.jdbc.TlsStack tlsStack,
                        space.seclume.tls.ClientIdentity identity, boolean tinyInt1isBit) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    allowPublicKeyRetrieval, hosts, resultLimit, tls, tlsStack, identity,
                    tinyInt1isBit, java.util.Set.of());
        }

        /**
         * With everything but the boolean mapping, which almost nobody sets.
         *
         * <p>It defaults to <b>on</b>, which is what Connector/J does: a
         * {@code tinyint(1)} is how every ORM stores a boolean in MySQL, and a
         * driver that hands back an {@code Integer} there breaks code that
         * works against the vendor driver. See {@code MyTypes.isBooleanColumn}.
         */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean allowPublicKeyRetrieval,
                        HostList hosts, ResultLimit resultLimit, TlsMode tls,
                        space.seclume.internal.jdbc.TlsStack tlsStack,
                        space.seclume.tls.ClientIdentity identity) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    allowPublicKeyRetrieval, hosts, resultLimit, tls, tlsStack, identity, true);
        }

        /**
         * Without a client certificate - what almost every connection is.
         */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean allowPublicKeyRetrieval,
                        HostList hosts, ResultLimit resultLimit, TlsMode tls,
                        space.seclume.internal.jdbc.TlsStack tlsStack) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    allowPublicKeyRetrieval, hosts, resultLimit, tls, tlsStack, null);
        }

        /**
         * With a TLS mode but the ordinary stack.
         *
         * <p>Which implementation carries TLS is a separate decision from how
         * much TLS is asked for - see
         * {@link space.seclume.internal.jdbc.TlsStack} - and almost nobody
         * makes it, so it defaults here rather than at every call site.
         */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean allowPublicKeyRetrieval,
                        HostList hosts, ResultLimit resultLimit, TlsMode tls) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    allowPublicKeyRetrieval, hosts, resultLimit, tls,
                    space.seclume.internal.jdbc.TlsStack.AUTO, null);
        }

        /** Without a result limit - what a URL without the option means. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean allowPublicKeyRetrieval,
                        HostList hosts) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    allowPublicKeyRetrieval, hosts, ResultLimit.NONE, TlsMode.VERIFY_FULL);
        }

        /** With a result limit but the default TLS mode. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean allowPublicKeyRetrieval,
                        HostList hosts, ResultLimit resultLimit) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    allowPublicKeyRetrieval, hosts, resultLimit, TlsMode.VERIFY_FULL);
        }

        public Settings(String host, int port, String database, String user,
                        SecretProvider secret) {
            this(host, port, database, user, secret, "seclume", 10_000, false);
        }

        /** One server - the ordinary case, and what a URL without a comma means. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, boolean allowPublicKeyRetrieval) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    allowPublicKeyRetrieval, HostList.of(host, port));
        }

        /** The same settings pointed at another server of the list. */
        Settings at(HostList.Host server) {
            // Every component, and that is not a formality: this method has
            // already dropped a newly added one once, and because a missing
            // component becomes a default rather than an error, the feature
            // silently did nothing while every test stayed green.
            return new Settings(server.host(), server.port(), database, user, secret,
                    applicationName, connectTimeoutMillis, allowPublicKeyRetrieval, hosts,
                    resultLimit, tls, tlsStack, identity, tinyInt1isBit,
                    disabledAuthenticationPlugins, allowCleartextOverUnverifiedTls,
                    allowLegacyHashOverUnverifiedTls, useAffectedRows);
        }

    }

    /**
     * What an authenticated MySQL stream is, once it has left its session.
     *
     * <p>Beside the socket, the two facts a decoder cannot derive and would
     * otherwise have learnt while logging in: the capabilities the two sides
     * agreed on, and the connection id. The capabilities are not decoration -
     * whether a result set ends with an EOF packet or with an OK wearing an
     * EOF's header is a negotiated fact, and whoever reads the stream has to
     * know which. The connection id is what a {@code KILL QUERY} needs.
     *
     * <p>And the statements the server still holds for this session: the
     * plan cache and the plans waiting to be closed. They belong to the
     * connection, not to the session object, so a successor that is not told
     * their numbers can never close them - each hand-over left up to the
     * cache's sixty-four behind, and {@code max_prepared_stmt_count} is one
     * limit for the whole server: after enough hand-overs no client of that
     * server could prepare anything (found under load, 05.12.2026). The
     * successor closes them with its first command, which costs no round
     * trip - {@code COM_STMT_CLOSE} has no answer.
     *
     * @param stream the socket, still logged in, at a packet boundary
     * @param plans  the server's statement ids this session held, for the
     *               successor to close
     */
    public record Detached(space.seclume.internal.Transport stream, int capabilities,
                           long connectionId, space.seclume.internal.TlsLayer tls,
                           java.util.List<Integer> plans, boolean answerOwed) {

        public Detached {
            plans = plans == null ? java.util.List.of() : java.util.List.copyOf(plans);
        }

        /** Nothing owed: a session handed over between statements. */
        public Detached(space.seclume.internal.Transport stream, int capabilities,
                        long connectionId, space.seclume.internal.TlsLayer tls,
                        java.util.List<Integer> plans) {
            this(stream, capabilities, connectionId, tls, plans, false);
        }

        /** Without plans: a session that prepared nothing, or a caller that keeps none. */
        public Detached(space.seclume.internal.Transport stream, int capabilities,
                        long connectionId, space.seclume.internal.TlsLayer tls) {
            this(stream, capabilities, connectionId, tls, java.util.List.of());
        }

        /** A stream that was in the clear, and therefore carries no encryption. */
        public Detached(space.seclume.internal.Transport stream, int capabilities,
                        long connectionId) {
            this(stream, capabilities, connectionId, null);
        }
    }

    /** The statement ids the server holds for this session: cached plans and those to close. */
    private java.util.List<Integer> heldPlans() {
        java.util.List<Integer> held = new java.util.ArrayList<>(plans.size() + pendingClose.size());
        for (Prepared plan : plans.values()) {
            held.add(plan.statementId());
        }
        for (Cursor cursor : cursors) {
            held.add(cursor.statement.statementId());
        }
        held.addAll(pendingClose);
        return held;
    }

    /**
     * Hands the authenticated stream over and finishes this session object.
     *
     * <p>The MySQL half of the hand-over PostgreSQL already has: the login
     * happens once, where the credential is, and whoever receives the stream
     * never needs one.
     *
     * <p>Two refusals, for the same reasons as there. Not at a quiescent
     * point, because a stream with an answer half read cannot be taken over.
     * And not while encrypted <b>on the JDK's TLS</b>, whose keys will not
     * leave the {@code SSLEngine} that holds them. On seclume's own stack the
     * encryption goes with the stream instead.
     */
    public Detached detach() throws SQLException {
        settleReset();                           // its answer is still on the way
        if (!channel.isIdle()) {
            throw new SQLException("this session has work in flight - a stream can only be "
                    + "handed over at a quiescent point", "25000");
        }
        if (channel.isEncrypted() && !channel.encryptionCanTravel()) {
            throw new SQLException("this session is encrypted on the JDK's TLS, whose keys "
                    + "cannot leave the SSLEngine that holds them - so the stream cannot be "
                    + "handed to another session. Open it on seclume's own TLS stack, or "
                    + "terminate TLS where the login happens", "0A000");
        }
        // A setting waiting for the next statement - the BEGIN of
        // setAutoCommit(false), an isolation, read-only - goes now. Left
        // behind, the other side would run in auto-commit while its connection
        // says it does not: every statement committed at once, and a rollback
        // that rolls back nothing. Found by handing a JDBC connection over
        // straight after setAutoCommit(false). One round trip, and only when
        // something waits.
        if (!answerOwed) {
            flushPending();                      // sendForLater sent it already
        }
        space.seclume.internal.TlsLayer tls = channel.tlsLayer();
        Detached detached = new Detached(channel.transport(), capabilities, connectionId, tls,
                heldPlans(), answerOwed);
        channel.release(tls != null);
        return detached;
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
        settleReset();
        if (!channel.isIdle()) {
            throw new SQLException("this session has work in flight - it can only be "
                    + "described at a quiescent point", "25000");
        }
        if (channel.isEncrypted() && !channel.encryptionCanTravel()) {
            throw new SQLException("this session is encrypted on the JDK's TLS, whose keys "
                    + "cannot leave the SSLEngine that holds them", "0A000");
        }
        if (!answerOwed) {
            flushPending();
        }
        return new Detached(channel.transport(), capabilities, connectionId,
                channel.tlsLayer(), heldPlans(), answerOwed);
    }

    /**
     * Continues a session somebody else authenticated.
     *
     * <p>No handshake to run - the server is long past it - so what a driver
     * would have learnt there is handed in instead.
     *
     * <p>The stream has to be at a packet boundary, and only the caller can
     * know that: the first three bytes of a length look like anything else.
     */
    public static MySession resume(space.seclume.internal.Transport stream,
                                   int capabilities, long connectionId) {
        return resume(stream, capabilities, connectionId, null);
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
    public static MySession resume(space.seclume.internal.Transport stream,
                                   int capabilities, long connectionId,
                                   space.seclume.internal.TlsLayer tls) {
        return resume(stream, capabilities, connectionId, tls, java.util.List.of());
    }

    /**
     * The same, closing the statements the giving session held - its
     * {@link Detached#plans()}. They go out with this session's first
     * command; until then nothing is sent.
     *
     * @param plans the server's statement ids to close, none for none
     */
    public static MySession resume(space.seclume.internal.Transport stream,
                                   int capabilities, long connectionId,
                                   space.seclume.internal.TlsLayer tls,
                                   java.util.List<Integer> plans) {
        return resume(stream, capabilities, connectionId, tls, plans, false);
    }

    /**
     * The same, for a session handed over with the answer of a {@link #sendForLater}
     * statement still owed ({@link Detached#answerOwed}): this session reads it, with
     * {@link #readLaterAnswer}, before it takes another statement - and the statements to
     * close go out after that.
     */
    public static MySession resume(space.seclume.internal.Transport stream,
                                   int capabilities, long connectionId,
                                   space.seclume.internal.TlsLayer tls,
                                   java.util.List<Integer> plans, boolean answerOwed) {
        MySession session = new MySession(tls == null
                ? MyChannel.over(stream)
                : MyChannel.over(stream, tls), capabilities, "resumed", connectionId, null);
        session.pendingClose.addAll(plans);
        session.answerOwed = answerOwed;
        if (answerOwed) {
            session.channel.answerStillExpected();   // a cancel reaches the statement
        }
        return session;
    }

    /** The transport carrying this session, for whoever may take it apart. */
    public space.seclume.internal.Transport transport() {
        return channel.transport();
    }

    /** Whether the <b>driver</b> has nothing in flight - half the quiescent point. */
    public boolean isIdle() {
        return channel.isIdle();
    }

    /** Puts another transport under this session. */
    public void replaceTransport(space.seclume.internal.Transport replacement)
            throws SQLException {
        try {
            channel.replaceTransport(replacement);
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException(
                    "the transport could not be replaced: " + e.getMessage(), "08006", e);
        }
    }

    /** What the two sides agreed on - see {@link Detached}. */
    public int capabilities() {
        return capabilities;
    }

    /**
     * Whether a tinyint(1) is a boolean here - see
     * {@link MyTypes#isBooleanColumn}.
     *
     * <p>A connection setting rather than a session state: it changes nothing
     * on the wire and everything about what the result set answers.
     */
    public boolean tinyInt1isBit() {
        return tinyInt1isBit;
    }

    private boolean tinyInt1isBit = true;

    /** Receives the rows - without a copy, straight from the receive buffer. */
    @FunctionalInterface
    public interface RowHandler {
        void row(MyRow row) throws SQLException;
    }

    /** How many rows of a batch go out before the answers are read. */
    private static final int PIPELINE_ROWS = 256;
    /** And how many bytes, whichever comes first. */
    private static final int PIPELINE_BYTES = 64 * 1024;

    /** Whether writes are being held back - see the pipeline block below. */
    private boolean pipelining;
    /** How many executions are waiting to be sent. */
    private int pipelineGroup;
    private long[] pipelineCounts = new long[0]; // seclume-allow: update counts, not a secret
    private int pipelineCount;
    private final java.util.List<String> pipelineSql = new java.util.ArrayList<>();
    private ResultLimit resultLimit = ResultLimit.NONE;
    private final MyChannel channel;
    /** Assignments to confirm before the next statement. */
    private final java.util.Map<String, String> pending = new java.util.LinkedHashMap<>();
    /** Plans to release with the next command - they need no answer. */
    private final java.util.List<Integer> pendingClose = new java.util.ArrayList<>();
    /**
     * The plans this connection has ready, by statement text.
     *
     * <p>Access order, so the oldest goes when the cache is full.
     */
    private final java.util.LinkedHashMap<String, Prepared> plans =
            new java.util.LinkedHashMap<>(16, 0.75f, true);
    /**
     * The statements prepared or taken from the cache since the last reset -
     * what the deferred reset prepares again behind itself, see
     * {@link #resetConnectionLater()}.
     */
    private final java.util.LinkedHashSet<String> usedSinceReset = new java.util.LinkedHashSet<>();
    /** At most this many are prepared again after a reset. */
    private static final int REPREPARED_AT_MOST = 16;
    /** Prepared again behind a deferred reset, in the order sent; answered at {@link #settleReset()}. */
    private final java.util.ArrayList<String> reprepared = new java.util.ArrayList<>();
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
        query(sql, row -> {
            if (answer[0] == null && row.fields().size() > 0 && !row.isNull(0)) {
                answer[0] = row.getString(0);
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
    private static final HostList.Roles<MySession> ROLES = new HostList.Roles<>() {

        @Override
        public space.seclume.internal.jdbc.ServerRole of(MySession session) throws SQLException {
            try {
                return space.seclume.internal.jdbc.ServerRole.read(session.askOneValue(
                        space.seclume.internal.jdbc.ServerRole.MYSQL));
            } catch (SQLException refused) {
                return space.seclume.internal.jdbc.ServerRole.UNKNOWN;
            }
        }

        @Override
        public void giveBack(MySession session) {
            session.close();
        }
    };

    /** How many plans one connection keeps. */
    private static final int PLAN_CACHE_SIZE = 64;
    private final space.seclume.internal.jdbc.PlanLookups lookups =
            new space.seclume.internal.jdbc.PlanLookups(
                    space.seclume.QueryFingerprint.Dialect.MYSQL);
    private final int capabilities;
    private String serverVersion;
    private final long connectionId;
    private final String authenticationPlugin;
    /**
     * How this connection was made, kept for {@link #cancel()}.
     *
     * <p>Null on a session that was resumed rather than opened: whoever handed
     * the stream over knows where it came from and this object does not, so
     * cancellation on a resumed session says it cannot rather than guessing.
     */
    private Settings settings;
    private List<Field> fields = List.of();
    private long affectedRows;
    private long lastInsertId;
    // Until the first server status (including after resume), never assume manual mode.
    private int statusFlags = SERVER_STATUS_AUTOCOMMIT;
    private int warnings;

    private MySession(MyChannel channel, int capabilities, String serverVersion,
                      long connectionId, String authenticationPlugin) {
        this.channel = channel;
        this.capabilities = capabilities;
        this.serverVersion = serverVersion;
        this.connectionId = connectionId;
        this.authenticationPlugin = authenticationPlugin;
    }

    // ---- connecting and logging in ---------------------------------------

    public static MySession open(Settings settings) throws SQLException {
        // One server: a plain connect. Several: the next one when a server
        // cannot be reached - and only then, see HostList.
        // With several servers and a preference in the URL, each one is asked
        // what it is before its connection is kept - see TargetServer. With
        // one server, or none asked for, nothing is asked and this is the
        // connect it always was.
        MySession session;
        try {
            session = settings.hosts().open(server -> openOne(settings.at(server)), ROLES);
        } catch (SQLException noneFits) {
            // aurora=true and nothing known yet: the cluster endpoint leads to
            // the writer only, so a first "secondary" found none. Ask whichever
            // instance answers what the cluster looks like, and try once more.
            if (!(settings.hosts().topology()
                    instanceof space.seclume.internal.jdbc.AuroraTopology aurora)
                    || !aurora.hosts(space.seclume.internal.jdbc.TargetServer.ANY).isEmpty()) {
                throw noneFits;
            }
            MySession any = settings.hosts().looking(space.seclume.internal.jdbc.TargetServer.ANY)
                    .open(server -> openOne(settings.at(server)));
            try {
                learn(aurora, any);
            } finally {
                any.close();
            }
            if (aurora.hosts(space.seclume.internal.jdbc.TargetServer.ANY).isEmpty()) {
                throw noneFits;
            }
            session = settings.hosts().open(server -> openOne(settings.at(server)), ROLES);
        }
        if (settings.hosts().topology()
                instanceof space.seclume.internal.jdbc.AuroraTopology aurora && aurora.due()) {
            learn(aurora, session);
        }
        return session;
    }

    /** What the cluster says about itself, remembered - see AuroraTopology. */
    private static void learn(space.seclume.internal.jdbc.AuroraTopology aurora, MySession session) {
        try {
            aurora.learn(session.askOneValue(space.seclume.internal.jdbc.AuroraTopology.MYSQL));
        } catch (SQLException notAurora) {
            aurora.refused();
        }
    }

    private static MySession openOne(Settings settings) throws SQLException {
        // The expensive one: a physical connect, the TLS handshake and the
        // login. Recorded around the whole of it, because that is the number
        // a pool's warm-up time is made of. See space.seclume.jfr.
        space.seclume.jfr.SeclumeEvents.ConnectionOpen event =
                space.seclume.jfr.Observed.beginConnect();
        MySession opened = null;
        try {
            opened = connectAndLogIn(settings);
            space.seclume.internal.Transports.loggedIn(opened.transport());
            opened.tinyInt1isBit = settings.tinyInt1isBit();
            // The settings of this server, not of the list: cancellation has
            // to reach the same instance, and on a host list the one that
            // answered is not necessarily the first.
            opened.settings = settings;
            opened.loginDatabase = settings.database() == null ? "" : settings.database();
            opened.database = opened.loginDatabase;
            opened.elsewhere = false;            // the login's own OK says where it is, too
            opened.askServerIdentity();
            return opened;
        } catch (SQLException e) {
            // The login budget closed the connection: that is what happened,
            // not the read or write the close broke.
            throw space.seclume.internal.Transports.late(e);
        } finally {
            space.seclume.jfr.Observed.endConnect(event, "mysql",
                    settings.host() + ":" + settings.port(), settings.database(),
                    opened == null ? null : opened.tlsDescription(), opened != null);
        }
    }

    private static MySession connectAndLogIn(Settings settings) throws SQLException {
        MyChannel channel;
        try {
            channel = MyChannel.connect(settings.host(), settings.port(),
                    settings.connectTimeoutMillis());
            // Here and not after the login: a login that fails is exactly the
            // case where somebody wants to know what the server said, and by
            // then the session does not exist. Null asks the system property -
            // see space.seclume.Flight.
            channel.recordFlight(space.seclume.internal.FlightRecorder.from(null));
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException(
                    "cannot reach " + settings.host() + ":" + settings.port(), "08001", e);
        }
        try {
            return handshake(channel, settings);
        } catch (SQLException | RuntimeException e) {
            channel.close();
            throw e;
        }
    }

    private static MySession handshake(MyChannel channel, Settings settings) throws SQLException {
        try (Arena arena = Arena.ofConfined()) {
            // The scramble is needed until the end of the login: a plugin
            // switch sends a new one, the old holds until then.
            MemorySegment scramble = arena.allocate(NativePassword.SCRAMBLE_LENGTH);
            Handshake greeting = readHandshake(channel, scramble);

            int wanted = MyCapabilities.CLIENT_DEFAULTS;
            if (!settings.useAffectedRows()) {
                wanted |= MyCapabilities.FOUND_ROWS;    // as Connector/J - see FOUND_ROWS
            }
            if (Boolean.TRUE.equals(LOCAL_DATA.get())) {
                wanted |= MyCapabilities.LOCAL_FILES;   // loadDataLocal=true - see loadData
            }
            if (greeting.version().contains("MariaDB")) {
                wanted |= MyCapabilities.SESSION_TRACK;
            }
            int clientCapabilities = wanted & greeting.capabilities();
            if (!MyCapabilities.has(clientCapabilities, MyCapabilities.PROTOCOL_41)) {
                throw new SQLException(
                        "the server does not speak protocol 4.1 - seclume needs it "
                        + "(server version " + greeting.version() + ")", "08004");
            }
            if (!settings.database().isEmpty()) {
                clientCapabilities |= MyCapabilities.CONNECT_WITH_DB;
            }

            // TLS before the login answer, not after it: the password is in
            // that answer, so anything later would be too late.
            clientCapabilities = negotiateTls(channel, settings, clientCapabilities, greeting);

            String plugin = firstPlugin(settings, greeting.plugin(),
                    authenticatedServer(channel, settings));
            // From here on it is the login and nothing else - the greeting is
            // read and TLS is up. Timed apart because the three phases of an
            // open are slow for three different reasons; see
            // SeclumeEvents.Authentication.
            space.seclume.jfr.SeclumeEvents.Authentication login =
                    space.seclume.jfr.Observed.beginLogin();
            MySession session = null;
            // Not "session != null": the object exists before the server has
            // said OK, so a failure in finishAuthentication would otherwise be
            // recorded as a login that succeeded.
            boolean loggedIn = false;
            try {
                plugin = writeHandshakeResponse(channel, settings, clientCapabilities, plugin,
                        scramble);

                session = new MySession(channel, clientCapabilities, greeting.version(),
                        greeting.connectionId(), plugin);
                session.finishAuthentication(settings, plugin, scramble, arena);
                session.setResultLimit(settings.resultLimit());
                loggedIn = true;
                return session;
            } finally {
                // The plugin the server named, where the login never got far
                // enough to record the one that settled it. Both are the
                // server's own word and neither is derived from what was sent.
                space.seclume.jfr.Observed.endLogin(login, "mysql",
                        settings.host() + ":" + settings.port(),
                        loggedIn ? session.authenticationMethod() : plugin, loggedIn);
            }
        } finally {
            // The send buffer was carrying the login answer.
            channel.clearSendBuffer();
        }
    }

    /**
     * Switches the connection to TLS, if it is wanted and offered.
     *
     * <p>MySQL does it with a packet of its own: the <b>first 32 bytes</b> of
     * the login answer - capabilities, packet size, character set, filler - and
     * nothing more. The server reads the SSL bit in them and starts the
     * handshake; the real login answer then goes out again in full, encrypted.
     * It is the same sequence of packets, so the sequence number keeps running
     * and is not touched here.
     *
     * @return the capabilities, with the SSL bit when TLS was switched on
     */
    private static int negotiateTls(MyChannel channel, Settings settings, int capabilities,
                                    Handshake greeting) throws SQLException {
        TlsMode mode = settings.tls();
        if (mode == TlsMode.OFF) {
            return capabilities;
        }
        if (!MyCapabilities.has(greeting.capabilities(), MyCapabilities.SSL)) {
            if (mode.demands()) {
                throw new SQLNonTransientConnectionException(
                        "the server at " + settings.host() + ":" + settings.port()
                        + " does not offer TLS, and tls=" + mode.name().toLowerCase(Locale.ROOT)
                        + " was asked for", "08001");
            }
            return capabilities;
        }
        int withSsl = capabilities | MyCapabilities.SSL;
        try {
            WireBuffer out = channel.beginPacket();
            out.putIntLe(withSsl);
            out.putIntLe(MyPackets.MAX_PAYLOAD);
            out.putByte(CHARSET_UTF8MB4);
            out.putZeroes(23);                     // filler, as the protocol wants it
            channel.end();
            channel.flush();
            channel.startTls(settings.host(), settings.port(), mode.verifies(),
                    settings.tlsStack(), settings.identity());
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException(
                    "TLS to " + settings.host() + ":" + settings.port() + " failed: "
                    + e.getMessage(), "08001", e);
        }
        return withSsl;
    }

    /** What the login used; set when the server finally says OK. */
    private String authenticationMethod = "unknown";

    /**
     * Which authentication plugin settled this login.
     *
     * <p>MySQL is the one of the four where this is a real question rather
     * than a constant: the server names a plugin in its greeting and may
     * switch to another one part-way through, so the answer is recorded when
     * the OK packet arrives instead of being assumed at the start.
     */
    public String authenticationMethod() {
        return authenticationMethod;
    }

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

    /** What the greeting packet holds - the scramble sits beside it, off-heap. */
    private record Handshake(String version, long connectionId, int capabilities, String plugin) {
    }

    private static Handshake readHandshake(MyChannel channel, MemorySegment scramble)
            throws SQLException {
        try {
            int first = channel.nextPacket();
            WireBuffer in = channel.packet();
            if (first == MyPackets.ERR) {
                throw readError(in, "the server refused the connection");
            }
            int protocol = in.getByte() & 0xff;
            if (protocol != 10) {
                throw new SQLException(
                        "the server speaks handshake protocol " + protocol
                        + "; seclume implements version 10", "08004");
            }
            String version = in.readCString();
            long connectionId = in.getIntLe() & 0xffff_ffffL;

            MemorySegment part1 = in.slice(in.position(), 8);
            MemorySegment.copy(part1, 0, scramble, 0, 8);
            in.skip(8);
            in.skip(1);                       // Fueller

            int capabilities = in.getShortLe() & 0xffff;
            String plugin = "mysql_native_password";
            if (in.remaining() > 0) {
                in.skip(1);                   // Zeichensatz des Servers
                in.skip(2);                   // Statusbits
                capabilities |= (in.getShortLe() & 0xffff) << 16;
                int scrambleLength = in.getByte() & 0xff;
                in.skip(10);                  // reserviert
                // The rest of the scramble: at least 13 bytes, the last of
                // which is a terminator and does not belong to it.
                int rest = Math.max(13, scrambleLength - 8) - 1;
                MemorySegment part2 = in.slice(in.position(), Math.min(rest, 12));
                MemorySegment.copy(part2, 0, scramble, 8, Math.min(rest, 12));
                in.skip(Math.max(13, scrambleLength - 8));
                if (MyCapabilities.has(capabilities, MyCapabilities.PLUGIN_AUTH)
                        && in.remaining() > 0) {
                    plugin = in.readCString();
                }
            }
            channel.endPacket();
            return new Handshake(version, connectionId, capabilities, plugin);
        } catch (IOException e) {
            throw new SQLNonTransientConnectionException(
                    "the connection broke during the handshake", "08006", e);
        } catch (WireBuffer.Truncated e) {
            // Left alone on purpose where the blanket rule below was applied
            // everywhere else: this one says more than "the connection broke",
            // and it says it with the SQLState that fits a greeting rather
            // than a statement.
            // Anything that can answer on the port reaches this parser before
            // a single credential is exchanged, so it has to fail the way a
            // library fails. A greeting that runs out mid-field used to come
            // out as an IllegalStateException - not what a caller catches,
            // and not something it could have done anything about. Found by
            // pointing the driver at a server that sends an empty packet.
            throw new SQLNonTransientConnectionException(
                    "the server's greeting is not a MySQL handshake: " + e.getMessage(),
                    "08001", e);
        }
    }

    /** A HandshakeResponse field ends at the first zero byte; one inside would shift every field after it. */
    static String handshakeValue(String what, String value) throws SQLException {
        if (value.indexOf('\0') >= 0) {
            throw new SQLException(what + " holds a zero byte, which would end it and shift "
                    + "the fields after it", "08001");
        }
        return value;
    }

    /**
     * Writes the login answer.
     *
     * <p>This is where the password passes through: from the
     * {@link SecretProvider} straight into native memory, from there through
     * the plugin into the send buffer, which is zeroed afterwards. No
     * {@code String}, no {@code char[]}, no {@code byte[]}.
     */
    private static String writeHandshakeResponse(MyChannel channel, Settings settings,
                                               int clientCapabilities, String plugin,
                                               MemorySegment scramble) throws SQLException {
        try {
            channel.nextPacketCarriesTheCredential();
            WireBuffer out = channel.beginPacket();
            out.putIntLe(clientCapabilities);
            out.putIntLe(MyPackets.MAX_PAYLOAD);   // groesstes Paket, das wir annehmen
            out.putByte(CHARSET_UTF8MB4);
            out.putZeroes(23);                     // Fueller, so will es das Protokoll
            // The URL's user, or a dynamic secret's own (Vault's database engine).
            out.putCString(handshakeValue("user", space.seclume.secret.DynamicUser.loginUser(settings.user(),
                    settings.secret())));

            int lengthAt = out.position();
            out.putByte((byte) 0);                 // a placeholder for the length
            boolean authenticated = authenticatedServer(channel, settings);
            int written = writeAuthResponse(settings, plugin, scramble, out,
                    channel.isEncrypted(), authenticated);
            String named = plugin;
            if (written == NO_ANSWER) {
                // No fast hash for this server: an empty answer under a name
                // no account uses, and the server switches to the account's
                // own plugin - parsec, mysql_clear_password, ... - which is
                // judged on its own. A fast hash it switches to is refused there.
                if (!MyCapabilities.has(clientCapabilities, MyCapabilities.PLUGIN_AUTH)) {
                    refuseFastHash(settings, authenticated, plugin);
                }
                written = 0;
                named = NO_FAST_HASH;
            }
            if (written > 250) {
                throw new SQLException(
                        "the authentication response is " + written + " bytes; seclume writes "
                        + "a one-byte length here and needs it to fit", "08004");
            }
            out.putByteAt(lengthAt, (byte) written);

            if (MyCapabilities.has(clientCapabilities, MyCapabilities.CONNECT_WITH_DB)) {
                out.putCString(handshakeValue("database", settings.database()));
            }
            if (MyCapabilities.has(clientCapabilities, MyCapabilities.PLUGIN_AUTH)) {
                out.putCString(named);
            }
            if (MyCapabilities.has(clientCapabilities, MyCapabilities.CONNECT_ATTRS)) {
                writeConnectAttributes(out, settings.applicationName());
            }
            channel.end();
            channel.flush();
            // The credential is out; a server checking it elsewhere - LDAP, PAM,
            // RDS IAM - can be slow: see awaitingVerdict. Holds for every
            // further answer of this login (switches, key exchange).
            space.seclume.internal.Transports.awaitingVerdict(channel.transport());
            return named;
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException(
                    "the connection broke while sending the login"
                    + certificateHint(settings, channel), "08006", e);
        }
    }

    /**
     * The plugin named in a first answer that is no answer: no server has it,
     * so the server asks for the account's own plugin by an AuthSwitch.
     */
    static final String NO_FAST_HASH = "seclume_no_fast_hash";

    /** What {@link #writeAuthResponse} returns when it computed nothing - see {@link #NO_FAST_HASH}. */
    private static final int NO_ANSWER = -1;

    /**
     * Computes the answer of the respective plugin - in the buffer, not beside
     * it - or nothing ({@link #NO_ANSWER}) where that answer would be a fast
     * hash for a server that has not proved who it is.
     */
    private static int writeAuthResponse(Settings settings, String plugin,
                                         MemorySegment scramble, WireBuffer out,
                                         boolean encrypted, boolean authenticated)
            throws SQLException {
        int at = out.position();
        try (SecretScope password = SecretScope.fromProvider(settings.secret())) {
            // Room for a hash or, inside TLS, the secret itself - which can be
            // longer than any hash: an RDS IAM token is some 370 bytes, and a
            // fixed 256 broke every IAM login (found against RDS, 26.09.2026).
            out.putZeroes(Math.max(256, password.length() + 1));
            out.position(at);
            if (password.length() > 0 && fastHash(plugin) && legacyRefused(settings, authenticated)) {
                return NO_ANSWER;              // nothing computed, nothing in the buffer
            }
            int written = switch (plugin) {
                case "mysql_native_password" -> NativePassword.response(
                        password.secret(), 0, password.length(), scramble, 0,
                        out.segment(), at);
                case "caching_sha2_password" -> CachingSha2Password.response(
                        password.secret(), 0, password.length(), scramble, 0,
                        out.segment(), at);
                case "sha256_password" -> {
                    // Inside TLS this plugin wants the password itself;
                    // without TLS only the request for the key can stand
                    // here and the real answer follows in the exchange.
                    if (!encrypted) {
                        yield 0;
                    }
                    refuseCleartext(settings, authenticated, "sha256_password");
                    yield writeClearPassword(password, out, at);
                }
                case "mysql_clear_password" -> {
                    if (!encrypted) {
                        throw new SQLException(
                                "the server asked for mysql_clear_password, which sends the "
                                + "password in the clear - seclume refuses that on an "
                                + "unencrypted connection. Use tls=verify-full.", "28000");
                    }
                    refuseCleartext(settings, authenticated, "mysql_clear_password");
                    yield writeClearPassword(password, out, at);
                }
                default -> throw new SQLException(
                        "the server asked for the authentication plugin '" + plugin
                        + "', which seclume does not implement", "08004");
            };
            out.position(at + written);
            return written;
        }
    }

    /**
     * Whether the server has proved who it is: TLS whose certificate was
     * checked (tls=verify-full) or whose key is the pinned one.
     */
    private boolean authenticatedServer(Settings settings) {
        return authenticatedServer(channel, settings);
    }

    private static boolean authenticatedServer(MyChannel channel, Settings settings) {
        return channel.isEncrypted() && (settings.tls().verifies()
                || space.seclume.internal.TrustChoice.pinned());
    }

    /**
     * The password itself goes only to a server that has proved who it is.
     * Encrypted is not enough: under the default tls=prefer the certificate
     * is not checked, and a server in the middle that asked for the full
     * caching_sha2_password path - or for sha256_password or
     * mysql_clear_password - was handed the password in the clear, inside
     * TLS it had terminated itself. {@code allowCleartextOverUnverifiedTls}
     * (or {@code -Dseclume.mysql.allowCleartextOverUnverifiedTls}) sends it
     * anyway, for whoever cannot check the certificate yet.
     */
    private static void refuseCleartext(Settings settings, boolean authenticated, String why)
            throws java.sql.SQLInvalidAuthorizationSpecException {
        if (authenticated || settings.allowCleartextOverUnverifiedTls()) {
            return;
        }
        throw new java.sql.SQLInvalidAuthorizationSpecException(
                "the server needs the password itself (" + why + "), which goes only to a "
                + "server whose certificate was checked - this connection does not check it "
                + "(tls=" + settings.tls().name().toLowerCase(java.util.Locale.ROOT)
                        .replace('_', '-') + "). Use tls=verify-full (with tlsRootCert for your "
                + "own CA) or tlsPin; allowCleartextOverUnverifiedTls=true sends it anyway. "
                + "Nothing was sent", "28000");
    }

    /**
     * The password itself, NUL-terminated - what every plugin falls back to
     * once the line is encrypted.
     *
     * <p>Callers have to have checked that it <b>is</b> encrypted. The bytes go
     * from the secret straight into the send buffer, which is zeroed after the
     * login like every other path here.
     */
    private static int writeClearPassword(SecretScope password, WireBuffer out, int at) {
        MemorySegment.copy(password.secret(), 0, out.segment(), at, password.length());
        out.putByteAt(at + password.length(), (byte) 0);
        return password.length() + 1;
    }

    /**
     * This login has asked the server for its public key and not yet used the
     * answer - the one condition under which a key that arrives is taken.
     */
    private boolean publicKeyRequested;

    /**
     * The second part of the login: everything the server still demands after
     * the first answer - plugin switch, full SHA-2 path, errors.
     */
    private void finishAuthentication(Settings settings, String plugin, MemorySegment scramble,
                                      Arena arena) throws SQLException {
        publicKeyRequested = false;
        try {
            String currentPlugin = plugin;
            while (true) {
                int first = channel.nextPacket();
                WireBuffer in = channel.packet();
                switch (first) {
                    case MyPackets.OK -> {
                        readOk(in);
                        channel.endPacket();
                        // Whatever the exchange ended on, not what it started
                        // with: a server may switch the client to another
                        // plugin mid-login, and the one that actually settled
                        // it is the one worth reporting.
                        authenticationMethod = currentPlugin;
                        return;
                    }
                    case MyPackets.ERR -> {
                        SQLException failure = readLoginError(in, settings);
                        channel.endPacket();
                        throw failure;
                    }
                    case MyPackets.AUTH_MORE_DATA -> {
                        if (NO_FAST_HASH.equals(currentPlugin)) {
                            throw new SQLException("the server answered a login without an "
                                    + "answer as if it had one, instead of naming the account's "
                                    + "plugin", "08P01");
                        }
                        in.skip(1);
                        currentPlugin = handleAuthMoreData(settings, currentPlugin, scramble,
                                in, arena);
                    }
                    case MyPackets.AUTH_SWITCH -> {
                        in.skip(1);
                        currentPlugin = in.readCString();
                        refuseDisabled(settings, currentPlugin);
                        if (KERBEROS_PLUGIN.equals(currentPlugin)) {
                            String principal = in.readCString();
                            channel.endPacket();
                            kerberos(principal);
                            continue;
                        }
                        if (Ed25519Login.handles(currentPlugin)) {
                            if (in.remaining() < Ed25519Login.SCRAMBLE_LENGTH) {
                                throw new SQLException("the server's switch to " + currentPlugin
                                        + " carries " + in.remaining() + " bytes of scramble, "
                                        + "not " + Ed25519Login.SCRAMBLE_LENGTH, "08P01");
                            }
                            MemorySegment nonce = arena.allocate(Ed25519Login.SCRAMBLE_LENGTH);
                            MemorySegment.copy(in.slice(in.position(),
                                    Ed25519Login.SCRAMBLE_LENGTH), 0, nonce, 0,
                                    Ed25519Login.SCRAMBLE_LENGTH);
                            channel.endPacket();
                            signatureLogin(settings, currentPlugin, nonce);
                            continue;
                        }
                        int available = Math.min(in.remaining(),
                                NativePassword.SCRAMBLE_LENGTH);
                        if (available > 0) {
                            MemorySegment.copy(in.slice(in.position(), available), 0,
                                    scramble, 0, available);
                        }
                        channel.endPacket();
                        sendAuthResponse(settings, currentPlugin, scramble);
                    }
                    default -> throw new SQLException(
                            "unexpected packet 0x" + Integer.toHexString(first)
                            + " during authentication", "08P01");
                }
            }
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException(
                    "the connection broke during authentication"
                    + certificateHint(settings, channel), "08006", e);
        }
    }

    /**
     * What to say when the connection dies during the login after a client
     * certificate went out. Under TLS 1.3 the server checks the certificate
     * only after the client's Finished, so the handshake looks complete and
     * the refusal - an alert, usually lost to the reset behind it - meets the
     * login on its way out or the first answer to it. The same hint the
     * handshake gives when it sees the refusal itself.
     */
    private static String certificateHint(Settings settings, MyChannel channel) {
        // Under TLS 1.2 the server's Finished already said the certificate
        // was taken; a break after it is something else.
        String tls = channel.tlsDescription();
        return settings.identity() == null || tls == null || !tls.startsWith("TLSv1.3") ? ""
                : " - right after the client certificate was sent, which is how a server "
                + "refuses one: check that it trusts the certificate's issuer, and that the "
                + "certificate is valid and meant for client authentication";
    }

    /**
     * MariaDB's {@code client_ed25519} and {@code parsec}: a signature with a
     * key from the password, see {@link Ed25519Login}. For {@code parsec} an
     * empty packet asks for the ext-salt first. The server's OK or ERR follows
     * in the caller's loop.
     */
    private void signatureLogin(Settings settings, String plugin, MemorySegment scramble)
            throws SQLException, IOException {
        MemorySegment extSalt = null;
        int extSaltLength = 0;
        try (Arena arena = Arena.ofConfined()) {
            if (Ed25519Login.PARSEC.equals(plugin)) {
                channel.beginPacket();                  // empty: "send me the ext-salt"
                channel.end();
                channel.flush();
                int first = channel.nextPacket();
                WireBuffer in = channel.packet();
                if (first == MyPackets.ERR) {
                    SQLException failure = readLoginError(in, settings);
                    channel.endPacket();
                    throw failure;
                }
                long at = in.position();
                int length = channel.packetRemaining();
                if (first == MyPackets.AUTH_MORE_DATA) {    // the server's escape byte
                    at++;
                    length--;
                }
                extSaltLength = length;
                extSalt = arena.allocate(Math.max(1, length));
                MemorySegment.copy(in.segment(), at, extSalt, 0, length);
                channel.endPacket();
            }
            channel.nextPacketCarriesTheCredential();
            WireBuffer out = channel.beginPacket();
            int at = out.position();
            out.putZeroes(Ed25519Login.PARSEC_RESPONSE_LENGTH);
            try (SecretScope password = SecretScope.fromProvider(settings.secret())) {
                if (password.length() > 0) {
                    refuseFastHash(settings, authenticatedServer(settings), plugin);
                }
                int written = extSalt == null
                        ? Ed25519Login.ed25519Response(password.secret(), 0, password.length(),
                                scramble, 0, out.segment(), at)
                        : Ed25519Login.parsecResponse(password.secret(), 0, password.length(),
                                scramble, 0, extSalt, 0, extSaltLength, out.segment(), at);
                out.position(at + written);
            } catch (IllegalArgumentException refused) {
                throw new java.sql.SQLInvalidAuthorizationSpecException(
                        "the " + plugin + " login cannot go on: " + refused.getMessage(),
                        "28000", refused);
            }
            channel.end();
            channel.flush();
        }
    }

    /**
     * MariaDB's {@code auth_gssapi_client}: Kerberos, with the operating
     * system's ticket and no password anywhere. The server named its principal
     * in the switch; the tokens go back and forth as plain packets until the
     * library says the context stands, and the server's OK follows.
     */
    private static final String KERBEROS_PLUGIN = "auth_gssapi_client";

    private void kerberos(String principal) throws SQLException, IOException {
        if (!space.seclume.internal.Gssapi.available()) {
            throw new java.sql.SQLInvalidAuthorizationSpecException(
                    "the server asks for Kerberos (auth_gssapi_client), which seclume speaks "
                    + "through the system's GSSAPI library (libgssapi_krb5.so.2) on 64-bit "
                    + "Linux and through SSPI on 64-bit Windows - neither is there", "28000");
        }
        try (space.seclume.internal.Gssapi.Context gss =
                     space.seclume.internal.Gssapi.initiatePrincipal(principal)) {
            byte[] token = gss.step(null, 0, 0);
            while (true) {
                if (token.length > 0) {
                    WireBuffer out = channel.beginPacket();
                    out.putBytes(MemorySegment.ofArray(token), 0, token.length);
                    channel.end();
                    channel.flush();
                }
                if (gss.complete()) {
                    return;
                }
                int first = channel.nextPacket();
                WireBuffer in = channel.packet();
                if (first == MyPackets.ERR) {
                    SQLException failure = readError(in, "the server rejected the login");
                    channel.endPacket();
                    throw failure;
                }
                // The server escapes a token that would look like a status
                // byte with a leading 0x01.
                long at = in.position();
                int length = channel.packetRemaining();
                if (first == MyPackets.AUTH_MORE_DATA) {
                    at++;
                    length--;
                }
                token = gss.step(in.segment(), at, length);
                channel.endPacket();
            }
        } catch (IllegalStateException e) {
            throw new java.sql.SQLInvalidAuthorizationSpecException(
                    "Kerberos login to " + principal + " failed: " + e.getMessage(), "28000", e);
        }
    }

    /**
     * {@code AuthMoreData} - with {@code caching_sha2_password} either "done"
     * or "I need the password", and the PEM block for the key request.
     */
    private String handleAuthMoreData(Settings settings, String plugin, MemorySegment scramble,
                                      WireBuffer in, Arena arena)
            throws SQLException, IOException {
        int marker = in.getByte(in.position()) & 0xff;
        if (marker == CachingSha2Password.FAST_AUTH_SUCCESS && in.remaining() == 1) {
            // The server knows the user; the OK packet follows right away.
            channel.endPacket();
            return plugin;
        }
        if (marker == CachingSha2Password.FULL_AUTH_REQUIRED && in.remaining() == 1) {
            channel.endPacket();
            if (channel.isEncrypted()) {
                // Inside TLS the password travels as it is - that is what the
                // encryption is for, and it is what every other client does
                // here. The RSA detour below exists only for the unencrypted
                // case. But only inside TLS that checked whom it reached.
                refuseCleartext(settings, authenticatedServer(settings),
                        "caching_sha2_password full authentication");
                sendClearPassword(settings);
                return plugin;
            }
            if (!settings.allowPublicKeyRetrieval()) {
                throw new SQLException(
                        "the server needs the password itself (caching_sha2_password full "
                        + "authentication) but the connection is not encrypted. seclume can "
                        + "ask the server for its public key and encrypt with it, but asking "
                        + "an unauthenticated server for a key is exactly what a "
                        + "man-in-the-middle would answer - so it is off unless you set "
                        + "allowPublicKeyRetrieval=true. Use TLS instead where you can.",
                        "28000");
            }
            requestPublicKey(plugin);
            return plugin;
        }
        // Everything else is the public key in PEM format - and only ever the
        // answer to a request for it. Taken unasked, it let a man in the
        // middle of an unencrypted connection have the password encrypted
        // under his own key, past allowPublicKeyRetrieval=false, which guarded
        // only the request (found in review, 20.10.2026). sha256_password's
        // empty first answer stands for the request; it counts as one only
        // where retrieval is allowed and the connection is not encrypted.
        boolean asked = publicKeyRequested
                || ("sha256_password".equals(plugin) && !channel.isEncrypted()
                    && settings.allowPublicKeyRetrieval());
        if (!asked) {
            throw new java.sql.SQLInvalidAuthorizationSpecException(
                    "the server sent a public key the driver did not ask for - it would have "
                    + "encrypted the password under it. A server does not do that; something "
                    + "between here and the server might. Nothing was sent.", "28000");
        }
        publicKeyRequested = false;
        int length = in.remaining();
        MemorySegment pem = in.slice(in.position(), length);
        RsaPublicKey key;
        try {
            key = ServerPublicKey.parsePem(pem, 0, length);
        } catch (IllegalArgumentException notAKey) {
            // The most sensitive refusal in this driver, and it used to leave
            // as an IllegalArgumentException out of open(). This is the point
            // where the password is about to be encrypted under a key the
            // *server* just supplied: a server that sends something which is
            // not a key is either broken or is not the server. Either way the
            // caller has to be able to catch it, and 28000 says what it is -
            // the authentication exchange, refused. Found by the login fuzz
            // corpus on 23.09.2026, and only by the full corpus: the sample
            // never produced a packet that reached this line.
            throw new java.sql.SQLInvalidAuthorizationSpecException(
                    "the server's public key cannot be used: " + notAKey.getMessage(),
                    "28000", notAKey);
        }
        channel.endPacket();
        try (key) {
            sendEncryptedPassword(settings, key, scramble, arena);
        }
        return plugin;
    }

    /** The password itself in a packet of its own - only ever inside TLS. */
    private void sendClearPassword(Settings settings) throws IOException {
        channel.nextPacketCarriesTheCredential();
        WireBuffer out = channel.beginPacket();
        int at = out.position();
        out.putZeroes(512);
        out.position(at);
        try (SecretScope password = SecretScope.fromProvider(settings.secret())) {
            out.position(at + writeClearPassword(password, out, at));
        }
        channel.end();
        channel.flush();
    }

    private void requestPublicKey(String plugin) throws IOException {
        publicKeyRequested = true;
        byte request = "sha256_password".equals(plugin)
                ? 0x01 : CachingSha2Password.REQUEST_PUBLIC_KEY;
        WireBuffer out = channel.beginPacket();
        out.putByte(request);
        channel.end();
        channel.flush();
    }

    private void sendEncryptedPassword(Settings settings, RsaPublicKey key,
                                       MemorySegment scramble, Arena arena)
            throws SQLException, IOException {
        WireBuffer out = channel.beginPacket();
        int at = out.position();
        out.putZeroes(key.modulusBytes());
        try (SecretScope password = SecretScope.in(arena, 512)) {
            password.length(settings.secret().writeSecret(password.segment()));
            int written = CachingSha2Password.encryptedPassword(key, HashAlgorithm.SHA_1,
                    password.secret(), 0, password.length(), scramble, 0, out.segment(), at);
            out.position(at + written);
        }
        channel.end();
        channel.flush();
    }

    /** The plugins a login may never use, as Connector/J's option names them. */
    public static final java.util.Set<String> PLUGINS = java.util.Set.of("mysql_native_password",
            "caching_sha2_password", "sha256_password", "mysql_clear_password",
            "auth_gssapi_client", "client_ed25519", "parsec");

    /**
     * The plugin of the first answer, given whether the server has proved who
     * it is. {@code mysql_native_password} is not computed for one that has
     * not: its answer is a fast hash of the password over the server's
     * scramble, and a server in the middle of unverified TLS collects it to
     * guess against. {@code caching_sha2_password} is offered instead - whose
     * answer is a fast hash as well: unless the password is empty, nothing of
     * it is computed, and the first answer is an empty one under
     * {@link #NO_FAST_HASH}, so that the server names the account's plugin
     * (see writeHandshakeResponse).
     */
    static String firstPlugin(Settings settings, String proposed, boolean authenticated)
            throws SQLException {
        if ("mysql_native_password".equals(proposed) && legacyRefused(settings, authenticated)) {
            if (settings.disabledAuthenticationPlugins().contains("caching_sha2_password")) {
                refuseFastHash(settings, authenticated, proposed);
            }
            return "caching_sha2_password";
        }
        return firstPlugin(settings, proposed);
    }

    private static boolean legacyRefused(Settings settings, boolean authenticated) {
        return !authenticated && !settings.allowLegacyHashOverUnverifiedTls();
    }

    /**
     * The plugins whose answer is a fast, unsalted hash of the password over
     * the server's scramble: {@code mysql_native_password} (SHA-1),
     * {@code caching_sha2_password} (three SHA-256), {@code client_ed25519}
     * (one SHA-512). Whoever chose the scramble tests a guess with a few
     * hashes. {@code parsec} is not among them: PBKDF2 with a salt and at
     * least 1,024 rounds, like SCRAM.
     */
    static boolean fastHash(String plugin) {
        return "mysql_native_password".equals(plugin) || "caching_sha2_password".equals(plugin)
                || "client_ed25519".equals(plugin);
    }

    /**
     * A fast hash of the password ({@link #fastHash}) goes only to a server
     * that has proved who it is: tls=verify-full or tlsPin. Under tls=prefer,
     * require or off a server in the middle asks for it, takes the answer and
     * guesses the password offline at billions of tries a second.
     * {@code allowLegacyHashOverUnverifiedTls} (or
     * {@code -Dseclume.mysql.allowLegacyHashOverUnverifiedTls}) sends it
     * anyway. An empty password has nothing to guess and is not refused.
     */
    static void refuseFastHash(Settings settings, boolean authenticated, String plugin)
            throws java.sql.SQLInvalidAuthorizationSpecException {
        if (!fastHash(plugin) || !legacyRefused(settings, authenticated)) {
            return;
        }
        throw new java.sql.SQLInvalidAuthorizationSpecException("the server asks for "
                + plugin + ", whose answer a server in the middle can take and guess the "
                + "password against - it goes only to a server whose certificate was checked, "
                + "and this connection does not check it (tls=" + settings.tls().name()
                        .toLowerCase(java.util.Locale.ROOT).replace('_', '-') + "). Use "
                + "tls=verify-full (with tlsRootCert for your own CA) or tlsPin; "
                + "allowLegacyHashOverUnverifiedTls=true sends it anyway. Nothing was sent",
                "28000");
    }

    /**
     * The plugin the first answer is computed with. The server proposes one;
     * when that one is disabled, the answer goes out under
     * {@code caching_sha2_password} instead and nothing of the disabled one is
     * computed - a server that insists switches back, and is refused there.
     */
    static String firstPlugin(Settings settings, String proposed) throws SQLException {
        java.util.Set<String> disabled = settings.disabledAuthenticationPlugins();
        if (!disabled.contains(proposed)) {
            return proposed;
        }
        if (!disabled.contains("caching_sha2_password")) {
            return "caching_sha2_password";
        }
        throw new java.sql.SQLInvalidAuthorizationSpecException("the server proposes " + proposed
                + ", and it and caching_sha2_password are both in disabledAuthenticationPlugins; "
                + "nothing was sent", "28000");
    }

    /** Refuses a switch to a disabled plugin - before anything is computed for it. */
    private static void refuseDisabled(Settings settings, String plugin)
            throws java.sql.SQLInvalidAuthorizationSpecException {
        if (settings.disabledAuthenticationPlugins().contains(plugin)) {
            throw new java.sql.SQLInvalidAuthorizationSpecException("the server switches the "
                    + "login to " + plugin + ", which disabledAuthenticationPlugins excludes; "
                    + "nothing was sent", "28000");
        }
    }

    /** The answer to a plugin switch - the same computation, a new packet. */
    private void sendAuthResponse(Settings settings, String plugin, MemorySegment scramble)
            throws SQLException, IOException {
        channel.nextPacketCarriesTheCredential();
        WireBuffer out = channel.beginPacket();
        int at = out.position();
        try (SecretScope password = SecretScope.fromProvider(settings.secret())) {
            // Room for a hash or, inside TLS, the secret itself - which can be
            // longer than any hash: an RDS IAM token is some 370 bytes, and a
            // fixed 256 broke every IAM login (found against RDS, 26.09.2026).
            out.putZeroes(Math.max(256, password.length() + 1));
            out.position(at);
            if (password.length() > 0) {
                refuseFastHash(settings, authenticatedServer(settings), plugin);
            }
            int written = switch (plugin) {
                case "mysql_native_password" -> NativePassword.response(
                        password.secret(), 0, password.length(), scramble, 0, out.segment(), at);
                case "caching_sha2_password" -> CachingSha2Password.response(
                        password.secret(), 0, password.length(), scramble, 0, out.segment(), at);
                case "sha256_password", "mysql_clear_password" -> {
                    if (!channel.isEncrypted() && plugin.equals("mysql_clear_password")) {
                        // No key exchange for this one, as for the first answer:
                        // an empty answer would only end in "access denied".
                        throw new SQLException(
                                "the server asked for mysql_clear_password, which sends the "
                                + "password in the clear - seclume refuses that on an "
                                + "unencrypted connection. Use tls=verify-full.", "28000");
                    }
                    if (!channel.isEncrypted()) {
                        yield 0;     // the key exchange follows, see handleAuthMoreData
                    }
                    refuseCleartext(settings, authenticatedServer(settings), plugin);
                    yield writeClearPassword(password, out, at);
                }
                default -> throw new SQLException(
                        "the server switched to the authentication plugin '" + plugin
                        + "', which seclume does not implement", "08004");
            };
            out.position(at + written);
        }
        channel.end();
        channel.flush();
    }

    private static void writeConnectAttributes(WireBuffer out, String applicationName) {
        int lengthAt = out.position();
        out.putByte((byte) 0);
        int start = out.position();
        MyPackets.writeLengthEncodedString(out, "_client_name");
        MyPackets.writeLengthEncodedString(out, "seclume");
        MyPackets.writeLengthEncodedString(out, "program_name");
        MyPackets.writeLengthEncodedString(out, applicationName);
        int length = out.position() - start;
        if (length > 250) {
            throw new IllegalStateException("the connection attributes do not fit in one byte");
        }
        out.putByteAt(lengthAt, (byte) length);
    }

    // ---- commands --------------------------------------------------------

    /** Runs a statement in the text protocol. */
    public void query(String sql, RowHandler handler) throws SQLException {
        // Anything that really needs an answer sends the block first - that is
        // the promise of the pipeline: it saves round trips nobody waited for,
        // never a value somebody asked for.
        flushPipeline();

        try {
            confirmPending();
            running = sql;
            WireBuffer out = command(COM_QUERY);
            out.putText(sql);
            endCommand();
            channel.flush();
            boolean moves = changesDatabase(sql);
            if (moves) {
                leaveDatabase();
            }
            readResult(handler, false);
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /**
     * Whether this text may put the session into another database: {@code use}, or a
     * {@code drop database} of the one it is in. No other statement does; a procedure must
     * not, and several statements in one text are not sent.
     */
    static boolean changesDatabase(String sql) {
        int at = firstWord(sql);
        if (at < 0) {
            return true;                             // code for some versions, and not read here
        }
        if (!word(sql, at, "drop")) {
            return word(sql, at, "use");
        }
        at += 4;
        while (at < sql.length() && Character.isWhitespace(sql.charAt(at))) {
            at++;
        }
        return word(sql, at, "database") || word(sql, at, "schema");
    }

    /** Where the first word is, behind comments and brackets; -1 where a comment is code. */
    private static int firstWord(String sql) {
        int at = 0;
        while (at < sql.length()) {
            char c = sql.charAt(at);
            if (Character.isWhitespace(c) || c == '(') {
                at++;
            } else if (c == '#' || sql.startsWith("--", at)) {
                int end = sql.indexOf('\n', at);
                at = end < 0 ? sql.length() : end + 1;
            } else if (sql.startsWith("/*!", at) || sql.startsWith("/*M!", at)) {
                return -1;
            } else if (sql.startsWith("/*", at)) {
                int end = sql.indexOf("*/", at + 2);
                at = end < 0 ? sql.length() : end + 2;
            } else {
                break;
            }
        }
        return at;
    }

    /** With one of these a statement does what it says and runs no other. */
    private static final List<String> BY_THEMSELVES = List.of("select", "insert", "update",
            "delete", "replace", "with", "values", "show", "desc", "describe", "explain",
            "commit", "rollback", "savepoint", "release", "start", "create", "alter", "truncate",
            "lock", "unlock", "grant", "revoke", "load");

    /**
     * Whether other statements may run in this one: {@code call}, {@code execute}, and what
     * MariaDB takes outside of a procedure - {@code begin not atomic}, {@code if}, a loop,
     * {@code set statement ... for}. Of those one can choose another database, which
     * {@link #changesDatabase} does not see.
     */
    static boolean runsOthers(String sql) {
        int at = firstWord(sql);
        if (at < 0) {
            return true;
        }
        for (String word : BY_THEMSELVES) {
            if (word(sql, at, word)) {
                return false;
            }
        }
        return true;
    }

    /** What was sent last, for {@link #mayHaveMoved}: a text or a {@link Prepared}. */
    private Object running;

    /**
     * Whether the statement that has just failed can have left the database before it did. An
     * OK says where the session is, an error does not - and MariaDB does not say it later
     * either: a procedure that chose another database and ended in an error left the pool's
     * next borrower there.
     */
    private boolean mayHaveMoved() {
        if (!isMariaDb()) {
            return false;                            // MySQL refuses USE in dynamic SQL
        }
        String text = running instanceof String sql ? sql : null;
        if (text == null) {
            for (var plan : plans.entrySet()) {
                if (plan.getValue() == running) {
                    text = plan.getKey();
                    break;
                }
            }
        }
        return text == null || runsOthers(text);     // not known, or of the session handed over
    }

    private static boolean word(String sql, int at, String word) {
        int end = at + word.length();
        return sql.regionMatches(true, at, word, 0, word.length())
                && (end >= sql.length() || !Character.isJavaIdentifierPart(sql.charAt(end)));
    }

    /**
     * Before the session is in another database. A plan is of the database it was prepared in:
     * kept beyond {@code setCatalog}, the text a tenant's statement shares with the one before
     * went on reading that one's tables.
     */
    private void leaveDatabase() {
        if (staying) {
            return;
        }
        database = null;
        elsewhere = true;
        for (Prepared plan : plans.values()) {
            closeStatementLater(plan.statementId());
        }
        plans.clear();
        for (Cursor cursor : cursors) {
            cursor.stale = true;
        }
    }

    /**
     * The server says which database the session is in now. MariaDB lets dynamic SQL choose one
     * - {@code execute immediate 'use x'}, and a procedure that does it - and no text here
     * tells: a pool's next borrower was in the last one's database, reading and writing its
     * tables, and the plans at hand were still those of the database before.
     */
    private void nowIn(String name) {
        midway = null;
        if (!name.equals(database)) {
            leaveDatabase();
            if (!staying) {
                database = name;
                elsewhere = !name.equals(loginDatabase);
            }
        }
    }

    /** The end of an OK packet: its words, and what the statement changed of the session. */
    private void readSessionState(WireBuffer in) throws IOException {
        MyPackets.skipLengthEncodedString(in);
        int end = behind(in, channel.packetRemaining());
        while (in.position() < end) {
            int type = in.getByte();
            int next = behind(in, end - in.position());
            if (type == SESSION_TRACK_SCHEMA) {
                midway = MyPackets.readLengthEncodedString(in);
            }
            in.position(next);
        }
    }

    /**
     * What was said of the database while the answer was not at its end. A procedure of another
     * one runs there and comes back: its results name that one, the end of the call the one
     * before. Taken at their word each such call threw the plans away twice.
     */
    private String midway;

    /** Behind the status bits of an answer, whose last word on the database counts. */
    private void endOfAnswer() {
        if (midway != null && (statusFlags & SERVER_MORE_RESULTS_EXIST) == 0) {
            nowIn(midway);
        }
    }

    /** Behind an error, which ends an answer and says nothing of the database. */
    private void afterFailure() {
        midway = null;
        if (mayHaveMoved()) {
            leaveDatabase();
        }
    }

    /** Where what begins here with its length ends. */
    private static int behind(WireBuffer in, int most) throws IOException {
        int start = in.position();
        long length = MyPackets.readLengthEncoded(in);
        if (length < 0 || length > most - (in.position() - start)) {
            throw new IOException("the server's session state is longer than its packet");
        }
        return in.position() + (int) length;
    }

    /**
     * Chooses a database. Where it is the one the session is in, the plans stay: a pool's
     * tenant chosen at every borrow is, as often as not, the one of the borrow before.
     */
    public void useDatabase(String name) throws SQLException {
        staying = name.equals(database);
        try {
            execute("use `" + name.replace("`", "``") + "`");
        } finally {
            staying = false;
        }
        database = name;
    }

    /** The database the session is in; null where it is not known. */
    private String database;
    private boolean staying;

    /** The database of the login; empty for none, null where a hand-over did not say. */
    private String loginDatabase = "";
    /** Whether the session may have left it. */
    private boolean elsewhere;

    /**
     * Whether a reset can put the session back into the login's database, which
     * COM_RESET_CONNECTION does not: a {@code use} as text stayed for the pool's next
     * borrower. None at all cannot be chosen again.
     */
    public boolean databaseCanBePutBack() {
        return !elsewhere || loginDatabase != null && !loginDatabase.isEmpty();
    }

    /**
     * Written behind the roles, also where the session never left. MySQL 8.0 takes the
     * rights on the current database away with a {@code SET ROLE}, and gives them back when
     * it is chosen: an account with rights on one database, as most are, was denied every
     * table from a connection's second borrower on. And on MariaDB nothing but this makes
     * certain where the next borrower is: a session can switch off what is said of it.
     *
     * @return whether the login's database was asked for, whose answer is owed
     */
    private boolean putDatabaseBack() {
        if (!elsewhere && (loginDatabase == null || loginDatabase.isEmpty())) {
            return false;
        }
        channel.beginCommand(COM_INIT_DB).putText(loginDatabase);
        channel.end();
        elsewhere = false;
        database = loginDatabase;
        return true;
    }

    /** Its answer. The name in it is the same database, however the server writes it. */
    private void readBackInLoginDatabase() throws SQLException, IOException {
        staying = true;
        try {
            readOkOrError("returning to the login's database");
        } finally {
            staying = false;
        }
    }

    /** Whether the answer to that is still to be read. */
    private boolean databaseOwed;

    /** Short form for statements without a result. */
    public void execute(String sql) throws SQLException {
        query(sql, null);
    }

    // ---- a statement whose answer is read later --------------------------

    /** Whether the answer to {@link #sendForLater} is still to be read. */
    private boolean answerOwed;

    /**
     * Sends {@code sql} and returns without reading its answer: for a statement that runs for
     * minutes or hours, while whoever waits for it can do something else meanwhile - and can
     * hand the session over to another session object with the answer still owed
     * ({@link #detach()}, {@link #resume}), which reads it there with {@link #readLaterAnswer}.
     *
     * <p>Settings waiting for the next statement go first and are answered here, so that what
     * is owed is the answer to {@code sql} alone. Until it is read the session takes no other
     * statement: one sent now would read the long statement's answer as its own.
     */
    public void sendForLater(String sql) throws SQLException {
        if (answerOwed) {
            throw stillOwed();
        }
        flushPipeline();
        try {
            confirmPending();
            running = sql;
            WireBuffer out = command(COM_QUERY);
            out.putText(sql);
            endCommand();
            channel.flush();
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
        if (changesDatabase(sql)) {
            leaveDatabase();
        }
        answerOwed = true;
    }

    /** Whether the answer to {@link #sendForLater} is still to be read. */
    public boolean answerOwed() {
        return answerOwed;
    }

    /**
     * Whether that answer has begun to arrive, looked at without reading or waiting. MySQL
     * sends nothing else while a statement runs, so anything that arrived is the answer. True
     * when nothing is owed, and on a transport that cannot tell.
     */
    public boolean answerArrived() {
        return !answerOwed || channel.hasInput();
    }

    /**
     * Reads the answer {@link #sendForLater} left owed, waiting for it as long as it takes - in
     * this session object or in one it was handed to. Rows are read and dropped; so are the
     * further results a procedure's call sends.
     *
     * @return the rows the last result changed, or -1 for a result of rows
     * @throws SQLException the statement's own error - the answer is read either way, and the
     *         session takes statements again
     */
    public long readLaterAnswer() throws SQLException {
        if (!answerOwed) {
            throw new SQLException("no statement's answer is owed on this session", "HY010");
        }
        answerOwed = false;                      // read to its end below, or the connection goes
        try {
            long count;
            do {
                affectedRows = -1;
                readResult(null, false);
                count = fields.isEmpty() ? affectedRows : -1;
            } while ((statusFlags & SERVER_MORE_RESULTS_EXIST) != 0);
            return count;
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /** The server's status flag for another result after this one. */
    private static final int SERVER_MORE_RESULTS_EXIST = 0x0008;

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

    // ---- LOAD DATA LOCAL -------------------------------------------------

    /** Set around opening a session that may answer LOCAL INFILE - see allowingLocalData. */
    private static final ThreadLocal<Boolean> LOCAL_DATA = new ThreadLocal<>();

    /**
     * Opens a session that offers LOCAL INFILE ({@code loadDataLocal=true}).
     * Off by default, because with it a server may ask the client for any
     * file - see MyCapabilities. Here it never gets one: the only data sent is
     * the stream handed to {@link #loadData}.
     */
    public static <T> T allowingLocalData(boolean on,
            space.seclume.internal.Transports.Opening<T> opening) throws SQLException {
        if (!on) {
            return opening.open();
        }
        LOCAL_DATA.set(Boolean.TRUE);
        try {
            return opening.open();
        } finally {
            LOCAL_DATA.remove();
        }
    }

    /** The stream a running loadData sends; null at any other time. */
    private java.io.InputStream localData;

    /** Whether this session offered LOCAL INFILE at its login - see {@link #loadData}. */
    public boolean loadsLocalData() {
        return MyCapabilities.has(capabilities, MyCapabilities.LOCAL_FILES);
    }

    /**
     * {@code LOAD DATA LOCAL INFILE '...' INTO TABLE ...}, fed from
     * {@code data}. The file name in the statement is whatever the statement
     * says - it is not opened; the server gets {@code data}.
     *
     * @return the rows loaded
     */
    public long loadData(String sql, java.io.InputStream data) throws SQLException {
        if (!MyCapabilities.has(capabilities, MyCapabilities.LOCAL_FILES)) {
            throw new SQLException("LOAD DATA LOCAL needs loadDataLocal=true on the URL and "
                    + "local_infile=ON on the server - this session has not both", "42000");
        }
        localData = data;
        try {
            query(sql, null);
            return affectedRows;
        } finally {
            localData = null;
        }
    }

    /** How much of the stream goes into one packet. */
    private static final int LOCAL_CHUNK = 64 * 1024;

    /**
     * The answer to a LOCAL INFILE request: the stream of the running
     * loadData, or nothing. A stream that cannot be read breaks the
     * connection on purpose - an empty packet would end the file, and the
     * server would keep the rows sent so far; a broken connection makes it
     * roll the statement back.
     */
    private void sendLocalData() throws SQLException, IOException {
        java.io.InputStream data = localData;
        if (data != null) {
            byte[] chunk = new byte[LOCAL_CHUNK]; // seclume-allow: the caller's bulk data, not a secret
            java.lang.foreign.MemorySegment view = java.lang.foreign.MemorySegment.ofArray(chunk);
            while (true) {
                int read;
                loading = true;
                try {
                    read = data.read(chunk);
                } catch (java.io.IOException failed) {
                    throw brokenConnection(new java.io.IOException("reading the data for "
                            + "LOAD DATA failed - the connection is closed so that the server "
                            + "keeps none of it: " + failed.getMessage(), failed));
                } catch (RuntimeException | Error failed) {
                    // The caller's own, and passed on. Left open, the server went on reading:
                    // the next statement was data of the file, and nobody answered it.
                    channel.close();
                    throw failed;
                } finally {
                    loading = false;
                }
                if (read < 0) {
                    break;
                }
                if (read > 0) {
                    WireBuffer out = channel.beginPacket();
                    out.putBytes(view, 0, read);
                    channel.end();
                    channel.flush();
                }
            }
        }
        channel.beginPacket();                      // the empty packet: end of file
        channel.end();
        channel.flush();
    }

    /**
     * A plan for this statement - from the cache if it is already there.
     *
     * <p>Frameworks build a fresh {@code PreparedStatement} for every call and
     * throw it away afterwards; Hibernate does, Spring's {@code JdbcTemplate}
     * does. Without a cache every one of those calls pays a round trip to
     * prepare a statement the server has seen a thousand times.
     *
     * <p>MySQL Connector/J has such a cache and keeps it <b>off</b> by
     * default. Here it is on, bounded, and per connection - which is the only
     * place it can be, because a plan belongs to a session.
     */
    public Prepared prepareCached(String sql) throws SQLException {
        return prepareCached(sql, sql);
    }

    /**
     * A plan for this statement that takes {@code parameters} as they are. Others are kept
     * beside the first, so a statement run with a number and a text in turns is not prepared
     * each time.
     */
    public Prepared prepareCached(String sql, MyParameters parameters) throws SQLException {
        Prepared first = prepareCached(sql, sql);
        Prepared suited = suited(sql, first, parameters);
        if (suited != null) {
            return suited;
        }
        String beside = sql + BESIDE;
        for (int i = 2; i < PLANS_OF_A_TEXT && plans.containsKey(beside); i++) {
            beside += BESIDE;
        }
        Prepared last = plans.remove(beside);
        if (last != null) {
            closeStatementLater(last.statementId());
        }
        return prepareCached(sql, beside);
    }

    /**
     * The plan on the server that takes these values; null for none. One that has seen their
     * like before one that has not: a number sent to the plan of the texts takes it from them,
     * and in a batch of both in turns every other row had to be prepared for.
     */
    private Prepared suited(String sql, Prepared used, MyParameters parameters) {
        if (parameters.leaves(used)) {
            return used;
        }
        Prepared fits = null;
        String key = sql;
        for (int i = 0; i < PLANS_OF_A_TEXT; i++, key += BESIDE) {
            Prepared plan = plans.get(key);
            if (plan == null) {
                break;
            }
            if (parameters.leaves(plan)) {
                return plan;
            }
            if (fits == null && parameters.fits(plan)) {
                fits = plan;
            }
        }
        return fits;
    }

    /** Behind a statement's text in the plan cache; no statement ends with it. */
    private static final char BESIDE = '\0';
    /** A text, a whole number, a decimal, a double. */
    private static final int PLANS_OF_A_TEXT = 4;

    private Prepared prepareCached(String sql, String key) throws SQLException {
        settleReset();                           // the plans prepared again behind it
        if (usedSinceReset.size() < REPREPARED_AT_MOST) {
            usedSinceReset.add(sql);
        }
        Prepared cached = plans.get(key);
        lookups.looked(sql, cached != null);
        if (cached != null) {
            return cached;
        }
        Prepared fresh = prepare(sql);
        if (plans.size() >= PLAN_CACHE_SIZE) {
            // Oldest out. A cache that grows without bound is a leak with a
            // friendly name.
            String oldest = plans.keySet().iterator().next();
            Prepared dropped = plans.remove(oldest);
            if (dropped != null) {
                closeStatementLater(dropped.statementId());
            }
        }
        plans.put(key, fresh);
        return fresh;
    }

    /**
     * Releases a plan - with the next command, not now.
     *
     * <p>{@code COM_STMT_CLOSE} has no answer at all, so nothing is lost by
     * letting it travel with whatever comes next; what is saved is the write
     * and the wake-up on the other side.
     */
    public void closeStatementLater(int statementId) {
        pendingClose.add(statementId);
    }

    /** Prepares a statement on the server. */
    public Prepared prepare(String sql) throws SQLException {
        try {
            // The settings that are waiting go first, here too: MySQL judges
            // some statements when it prepares them. An UPDATE prepared in a
            // session still read-only - because the "transaction_read_only =
            // 0" was waiting for the next execute - was refused with 1792 at
            // prepare time, the transaction after any read-only one. Found by
            // Spring Data JDBC, whose save follows its findById.
            confirmPending();
            WireBuffer out = command(COM_STMT_PREPARE);
            out.putText(sql);
            endCommand();
            channel.flush();
            Prepared prepared = readPrepared();
            this.fields = prepared.fields();
            return prepared;
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /** The answer to a {@code COM_STMT_PREPARE}. */
    private Prepared readPrepared() throws SQLException, IOException {
        int first = channel.nextPacket();
        WireBuffer in = channel.packet();
        if (first == MyPackets.ERR) {
            SQLException failure = serverError(in, "the server rejected the statement");
            channel.endPacket();
            closeIfConnectionFailure(failure);
            throw failure;
        }
        in.skip(1);                                  // 0x00
        int statementId = in.getIntLe();
        int columnCount = in.getShortLe() & 0xffff;
        int parameterCount = in.getShortLe() & 0xffff;
        channel.endPacket();

        // First the parameter descriptions, then the column ones.
        skipFieldDescriptions(parameterCount);
        List<Field> columns = readFieldDescriptions(columnCount);
        return new Prepared(statementId, parameterCount, columns);
    }

    /** Runs a prepared statement; the rows arrive in binary. */
    public void executePrepared(Prepared statement, MyParameters parameters, RowHandler handler)
            throws SQLException {
        flushPipeline();
        java.util.List<space.seclume.internal.jdbc.NativeValue> values = parameters.sensitive();
        try {
            confirmPending();
            sensitive = values;
            running = statement;
            WireBuffer out = command(COM_STMT_EXECUTE);
            out.putIntLe(statement.statementId());
            out.putByte((byte) 0);                   // no cursor
            out.putIntLe(1);                         // iterations, always 1
            writeValues(parameters, out, statement);
            endCommand();
            channel.flush();
            readResult(handler, true);
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /**
     * Collects assignments for one SET before the next statement. MySQL executes
     * independent commands even after a failed SET, so its OK must arrive before
     * any dependent command is sent.
     *
     * <p>It used to hold one statement, and each new one replaced the last.
     * Spring prepares a transaction with {@code setReadOnly},
     * {@code setTransactionIsolation} and {@code setAutoCommit(false)}, in that
     * order - so only {@code set autocommit=0} ever reached the server, and a
     * read-only or serializable transaction ran as an ordinary one while
     * {@code isReadOnly()} and {@code getTransactionIsolation()} said
     * otherwise. Found by the Spring JDBC suite. A later assignment to the
     * same variable still replaces an earlier one, because that is what it
     * would have done on the server too.
     *
     * @param variable the session variable, {@code autocommit} or
     *                 {@code session transaction_isolation}
     * @param value    its new value, as SQL
     */
    public void runLater(String variable, String value) {
        // A commit followed by setAutoCommit(true), then false before any work,
        // leaves the server in manual mode. Cancel the unsent switch in that case.
        if (variable.equals("autocommit") && value.equals("0") && "1".equals(pending.get(variable))
                && (statusFlags & SERVER_STATUS_AUTOCOMMIT) == 0 && !resetOwed && pipelineGroup == 0) {
            pending.remove(variable);
            return;
        }
        pending.put(variable, value);
    }

    /**
     * Drops user variables not yet sent - a session context meant for the
     * borrower before a reset must not ride along with the next one's first
     * statement.
     */
    public void dropPendingVariables() {
        pending.keySet().removeIf(variable -> variable.startsWith("@"));
    }

    /** Whether a setting still awaits confirmation. */
    public boolean hasPending() {
        return !pending.isEmpty();
    }

    /** Confirms the pending assignments before exporting the session. */
    public void flushPending() throws SQLException {
        if (!pending.isEmpty()) {
            flushPipeline();
            confirmPending();
        }
    }

    /** The waiting assignments as one {@code SET}. */
    private String pendingStatement() {
        StringBuilder sql = new StringBuilder("set ");
        pending.forEach((variable, value) -> {
            if (sql.length() > 4) {
                sql.append(", ");
            }
            sql.append(variable).append(" = ").append(value);
        });
        return sql.toString();
    }

    private void confirmPending() throws SQLException {
        for (int statementId : pendingClose) {
            WireBuffer out = command(COM_STMT_CLOSE);
            out.putIntLe(statementId);
            channel.end();                       // COM_STMT_CLOSE gets no answer
        }
        pendingClose.clear();
        if (pending.isEmpty()) {
            return;
        }
        try {
            WireBuffer out = command(COM_QUERY);
            out.putText(pendingStatement());
            channel.end();
            channel.flush();
            readOkOrError("the session setting");
            pending.clear();
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection(e);
        } catch (SQLException failure) {
            // JDBC already reports the requested transaction modes. Retry them before
            // any later work, even if a different assignment in the same SET failed.
            pending.keySet().retainAll(java.util.Set.of("autocommit",
                    "session " + transactionVariable("isolation"),
                    "session " + transactionVariable("read_only")));
            throw failure;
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

    /** How often this session has waited for the server. */
    public long roundTrips() {
        return channel.roundTrips();
    }


    // ---- the pipeline block ---------------------------------------------

    /**
     * From here on a write whose count nobody looks at is buffered.
     *
     * <p>See {@link space.seclume.Pipeline}. The mechanics are the
     * ones the batch already uses - several {@code COM_STMT_EXECUTE} into the
     * buffer, one flush, then the answers in order.
     *
     * <p><b>One difference to PostgreSQL, and it matters:</b> MySQL answers
     * every command of the group, even after one of them failed. So a failure
     * in the middle does <b>not</b> stop the rest - they ran. The message says
     * so, because the opposite assumption would be the expensive kind of
     * wrong.
     */
    public void beginPipeline() {
        pipelining = true;
        pipelineGroup = 0;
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
     * @return {@link java.sql.Statement#SUCCESS_NO_INFO} - the count is not
     *         known yet, and inventing one would be a lie
     */
    public int pipelineExecute(Prepared statement, MyParameters parameters, String sql)
            throws SQLException {
        if (!pending.isEmpty()) {
            flushPipeline();
        }
        java.util.List<space.seclume.internal.jdbc.NativeValue> values = parameters.sensitive();
        if (pipelineGroup == 0) {
            confirmPending();
            sensitive = java.util.List.of();
        }
        sensitive = space.seclume.internal.jdbc.NativeValue.both(sensitive, values);
        WireBuffer out = pipelinedCommand(COM_STMT_EXECUTE);
        out.putIntLe(statement.statementId());
        out.putByte((byte) 0);                    // no cursor
        out.putIntLe(1);                          // one repetition
        writeValues(parameters, out, statement);
        endCommand();
        pipelineGroup++;
        pipelineSql.add(sql);
        // Bounded for the same reason the batch is: if both sides keep
        // writing, both buffers fill and both block.
        if (pipelineGroup >= PIPELINE_ROWS || channel.pending() >= PIPELINE_BYTES) {
            flushPipeline();
        }
        return java.sql.Statement.SUCCESS_NO_INFO;
    }

    /**
     * Sends what is buffered and reads the answers.
     *
     * <p>Called at the end of the block - and by the driver itself before
     * anything that really needs an answer.
     */
    public void flushPipeline() throws SQLException {
        if (pipelineGroup == 0) {
            return;
        }
        int group = pipelineGroup;
        int groupStart = pipelineCount;
        pipelineGroup = 0;
        SQLException failure = null;
        int failedAt = -1;
        try {
            channel.flush();
            for (int i = 0; i < group; i++) {
                try {
                    running = pipelineSql.get(groupStart + i);
                    readResult(null, true);
                    rememberPipelineCount(affectedRows);
                } catch (SQLException e) {
                    rememberPipelineCount(java.sql.Statement.EXECUTE_FAILED);
                    if (failure == null) {
                        failure = e;
                        failedAt = groupStart + i;
                    }
                }
            }
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
        if (failure != null) {
            throw pipelineFailure(failure, failedAt);
        }
    }

    /** Ends the block and hands back what the statements reported. */
    public long[] endPipeline() throws SQLException {
        try {
            flushPipeline();
        } finally {
            pipelining = false;
        }
        long[] result = java.util.Arrays.copyOf(pipelineCounts, pipelineCount);
        pipelineCount = 0;
        pipelineSql.clear();
        return result;
    }

    private SQLException pipelineFailure(SQLException cause, int at) {
        String statement = at >= 0 && at < pipelineSql.size() ? pipelineSql.get(at) : null;
        String message = "statement " + (at + 1) + " of the pipeline block failed"
                + (statement == null ? "" : " (" + shortenSql(statement) + ")")
                + ": " + cause.getMessage()
                + " - MySQL runs the rest of the group anyway, so the statements after it "
                + "did execute; the transaction decides what stays.";
        return new SQLException(message, cause.getSQLState(), cause.getErrorCode(), cause);
    }

    private static String shortenSql(String sql) {
        String text = sql == null ? "" : sql.strip();
        return text.length() <= 80 ? text : text.substring(0, 77) + "...";
    }

    private void rememberPipelineCount(long count) {
        if (pipelineCount == pipelineCounts.length) {
            pipelineCounts = java.util.Arrays.copyOf(pipelineCounts,
                    Math.max(16, pipelineCounts.length * 2));
        }
        pipelineCounts[pipelineCount++] = count;
    }


    /**
     * A <b>server-side cursor</b>: the rows of one execution, still at the server, which hands
     * them out block by block on {@code COM_STMT_FETCH}. That is what a fetch size is for: the
     * memory of a large query becomes the memory of one block.
     *
     * <p>The cursor hangs on the prepared statement, so that statement is this cursor's alone
     * while it is open: out of the plan cache, where a second execution of the text would have
     * started it over, and where the plan could have been dropped with the rows. What it
     * describes and whether rows are left is kept here too and not by the session - a query
     * between two blocks left its own columns there, and the next block was read by them.
     */
    public final class Cursor {

        private final Prepared statement;
        /** What the plan was cached under, or {@code null}. */
        private String text;
        private List<Field> fields = List.of();
        private boolean more;
        private boolean lost;
        /** Whether its plan is of a database the session has left. */
        private boolean stale;

        private Cursor(Prepared statement) {
            this.statement = statement;
        }

        /** Whether the server still has rows. */
        public boolean hasMore() {
            return more;
        }

        public List<Field> fields() {
            return fields;
        }

        /**
         * Reads the next block. The server ends it with an EOF that carries the flag that
         * says whether it was the last one - without it a client either stops too early or
         * asks once too often.
         */
        public void fetch(int rows, RowHandler handler) throws SQLException {
            if (lost) {
                throw new SQLException("the rest of this result is gone: the session was reset "
                        + "or handed over, and its cursors with it", "24000");
            }
            flushPipeline();
            MySession.this.fields = fields;
            try {
                WireBuffer out = command(COM_STMT_FETCH);
                out.putIntLe(statement.statementId());
                out.putIntLe(rows);
                channel.end();
                channel.flush();
                more = false;
                SQLException refused = readRows(handler, true);
                more = (statusFlags & SERVER_STATUS_LAST_ROW_SENT) == 0;
                if (refused != null) {
                    throw refused;
                }
            } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
                throw brokenConnection(e);
            }
            if (!more) {
                close();
            }
        }

        /**
         * The result is closed, or read to its end - then the server has closed the cursor
         * and the plan goes back to the cache. Before the end the plan is closed with it: that
         * rides along with the next command and has no answer, where resetting the statement
         * would be a round trip.
         */
        public void close() {
            if (!cursors.remove(this) || text == null) {
                return;
            }
            if (more || stale || plans.size() >= PLAN_CACHE_SIZE || plans.containsKey(text)) {
                closeStatementLater(statement.statementId());
            } else {
                plans.put(text, statement);
            }
            more = false;
        }
    }

    /** Whether the server says that it commits every statement by itself. */
    public boolean autoCommits() {
        return (statusFlags & SERVER_STATUS_AUTOCOMMIT) != 0;
    }

    /** The cursors open at the moment; almost always none or one. */
    private final java.util.ArrayList<Cursor> cursors = new java.util.ArrayList<>(2);

    /** The server forgets the prepared statements, and the cursors on them. */
    private void loseCursors() {
        for (Cursor cursor : cursors) {
            cursor.lost = true;
        }
        cursors.clear();
    }

    /**
     * Runs a prepared statement with a cursor. The execute then brings the column
     * descriptions and no rows at all; whether there are any is what the first fetch says.
     *
     * <p>Only for prepared statements, because only they have a statement id for the server
     * to hang the cursor on.
     *
     * @param handler gets the rows where the server opened no cursor and sent them at once, as
     *                MariaDB does for {@code explain}, {@code analyze table} and {@code check
     *                table}; the cursor returned then has no more
     */
    public Cursor openCursor(Prepared statement, MyParameters parameters, RowHandler handler)
            throws SQLException {
        flushPipeline();
        java.util.List<space.seclume.internal.jdbc.NativeValue> values = parameters.sensitive();
        Cursor cursor = new Cursor(statement);
        try {
            confirmPending();
            sensitive = values;
            running = statement;
            WireBuffer out = command(COM_STMT_EXECUTE);
            out.putIntLe(statement.statementId());
            out.putByte(CURSOR_TYPE_READ_ONLY);
            out.putIntLe(1);                         // one repetition
            writeValues(parameters, out, statement);
            endCommand();
            channel.flush();
            readResult(handler, true);
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
        cursor.fields = fields;
        if ((statusFlags & SERVER_STATUS_CURSOR_EXISTS) == 0) {
            return cursor;
        }
        cursor.more = true;
        for (var plan : plans.entrySet()) {
            if (plan.getValue() == statement) {
                cursor.text = plan.getKey();
                break;
            }
        }
        plans.remove(cursor.text);
        if (cursor.text != null) {
            running = cursor.text;                   // the plan is the cursor's now
        }
        cursors.add(cursor);
        return cursor;
    }

    /** Fills the parameters for one row of a batch. */
    @FunctionalInterface
    public interface BatchBinder {
        void bind(int row) throws SQLException;
    }

    /**
     * Runs one prepared statement over many parameter sets - <b>pipelined</b>.
     *
     * <p>The commands go out back to back and only then are the answers read.
     * MySQL processes them in order, so the n-th answer belongs to the n-th
     * row - and a batch of five hundred costs a handful of round trips instead
     * of five hundred.
     *
     * <p>That is not a small difference and it is not one that only shows in a
     * benchmark: over a network with half a millisecond of latency, five
     * hundred round trips are a quarter of a second in which the database does
     * nothing. <b>MySQL Connector/J sends them one by one by default</b>
     * ({@code rewriteBatchedStatements} is off), so this is the one place
     * where the difference is a factor and not a percentage.
     *
     * <p>The group is bounded, and not out of caution alone: if the client
     * keeps writing while the server keeps answering, both socket buffers can
     * fill and both sides block - a deadlock in which neither is at fault.
     *
     * <p>An error does not end the reading. The answers still in flight belong
     * to rows already sent, and a client that stops listening leaves the
     * connection in a state the next command no longer understands. The
     * failure is kept and raised once the group has been read to the end.
     */
    public long[] executePreparedBatch(String sql, MyParameters parameters,
                                       int count, BatchBinder binder) throws SQLException {
        Prepared statement = prepareCached(sql);
        flushPipeline();
        long[] counts = new long[count]; // seclume-allow: update counts, not a secret
        long[] keys = new long[count]; // seclume-allow: auto_increment values, not a secret
        batchKeys = keys;
        int at = 0;
        SQLException failure = null;
        SQLException refused = null;
        try {
            // Even the first row must wait for SET autocommit=0 to succeed.
            confirmPending();
            running = sql;
            while (at < count && refused == null) {
                int start = at;
                int sent = 0;
                boolean otherPlan = false;
                sensitive = java.util.List.of();
                while (at < count && sent < PIPELINE_ROWS
                        && channel.pending() < PIPELINE_BYTES) {
                    try {
                        binder.bind(at);
                        sensitive = space.seclume.internal.jdbc.NativeValue.both(sensitive,
                                parameters.sensitive());
                    } catch (SQLException e) {
                        refused = e;
                        break;
                    }
                    Prepared suited = suited(sql, statement, parameters);
                    if (suited == null) {
                        otherPlan = true;            // once the rows before it are answered
                        break;
                    }
                    statement = suited;
                    WireBuffer out = command(COM_STMT_EXECUTE);
                    out.putIntLe(statement.statementId());
                    out.putByte((byte) 0);               // no cursor
                    out.putIntLe(1);                     // iterations, always 1
                    writeValues(parameters, out, statement);
                    refused = dropIfTooLong();
                    if (refused != null) {
                        break;
                    }
                    channel.end();
                    at++;
                    sent++;
                }
                if (sent == 0) {
                    if (otherPlan) {
                        statement = prepareCached(sql, parameters);
                        continue;
                    }
                    break;                           // refused, and nothing is in the buffer
                }
                channel.flush();
                for (int row = start; row < at; row++) {
                    try {
                        channel.answersToCome(at - row);
                        readResult(null, true);
                        counts[row] = affectedRows;
                        keys[row] = lastInsertId;
                    } catch (SQLException e) {
                        if (failure == null) {
                            failure = e;
                        }
                        counts[row] = java.sql.Statement.EXECUTE_FAILED;
                    }
                }
                channel.answersToCome(0);
            }
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
        if (refused != null) {
            // A row this driver refused. The ones ahead of it were in the send buffer
            // already, and went out and were answered; it and the ones behind did not.
            java.sql.BatchUpdateException stopped = new java.sql.BatchUpdateException(
                    "row " + (at + 1) + " of the batch: " + refused.getMessage(),
                    refused.getSQLState(), refused.getErrorCode(),
                    java.util.Arrays.copyOf(counts, at), refused);
            if (failure != null) {
                stopped.addSuppressed(failure);
            }
            throw stopped;
        }
        if (failure != null) {
            // With the counts: the rows pipelined after the failing one ran
            // too, and a caller - Spring, Hibernate, a retry - has to know
            // which landed. EXECUTE_FAILED marks the ones that did not.
            throw new java.sql.BatchUpdateException(failure.getMessage(), failure.getSQLState(),
                    failure.getErrorCode(), counts, failure);
        }
        return counts;
    }

    private long[] batchKeys = new long[0]; // seclume-allow: auto_increment values, not a secret

    /** The auto_increment value of every row of the last batch, 0 where there was none. */
    public long[] batchKeys() {
        return batchKeys;
    }

    /** Releases a prepared plan in the server again. */
    public void closeStatement(int statementId) throws SQLException {
        try {
            WireBuffer out = command(COM_STMT_CLOSE);
            out.putIntLe(statementId);
            channel.end();
            channel.flush();
            // COM_STMT_CLOSE gets no answer - that is by design.
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /** Throws away the parameters of a prepared statement in the server. */
    public void resetStatement(int statementId) throws SQLException {
        try {
            WireBuffer out = command(COM_STMT_RESET);
            out.putIntLe(statementId);
            channel.end();
            channel.flush();
            readOkOrError("resetting the statement");
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /**
     * Asks the server to stop whatever this connection is doing.
     *
     * <p>MySQL has no out-of-band message for this. What it has is a
     * statement - {@code KILL QUERY <id>} - and a statement needs a connection
     * to run on, which cannot be this one: it is blocked waiting for the
     * answer to the query being cancelled. So a second connection is opened,
     * logged in, used for one statement and closed again.
     *
     * <p><b>That is expensive and it is not an oversight.</b> A cancellation
     * costs a full handshake here, where PostgreSQL costs sixteen bytes, and
     * on {@code caching_sha2_password} it costs a key derivation as well. The
     * alternative would be to hold a spare connection open per session, which
     * doubles a pool's footprint to pay for something that almost never
     * happens. Connector/J makes the same trade.
     *
     * <p>{@code KILL QUERY} and not {@code KILL}: the first ends the running
     * statement, the second ends the session. A timeout that closed the
     * connection would turn a slow query into a lost connection, and in a pool
     * under load that is the worse of the two.
     *
     * <p>The second connection goes to the same host name, and behind a load
     * balancer that need not be the same server: there the same id may be
     * another session of the same user. So before the {@code KILL} it says
     * which server it reached, and where that is not this session's server
     * nothing is killed and the cancellation is refused.
     *
     * <p>Safe from another thread - it touches nothing this session owns
     * except values written once during the login.
     *
     * @throws SQLException if this session cannot be cancelled, or the second
     *                      connection could not be made
     */
    public void cancel() throws SQLException {
        cancel(null);
    }

    /**
     * The same, sent only while {@code run} is running, and with the end of that execution
     * waiting for the server's answer to it - see
     * {@link space.seclume.internal.jdbc.CancelGate}. The login on the second connection
     * takes its time, and the statement it was for may be over by then.
     */
    public void cancel(space.seclume.internal.jdbc.CancelGate.Run run) throws SQLException {
        Settings where = settings;
        if (where == null) {
            throw new SQLException("this session was resumed rather than opened, so it does "
                    + "not know which server to send a cancellation to", "0A000");
        }
        if (!channel.isAwaitingAnswer()) {
            // Nothing is running, so there is nothing to kill - and killing
            // anyway would stop the next statement instead. See
            // MyChannel#isAwaitingAnswer.
            return;
        }
        String here = serverIdentity;
        if (here == null) {
            // Running, and not one of ours: the only command that can be in
            // flight before the identity is known is the question for it.
            if (identityOwed) {
                return;
            }
            throw new SQLException("not cancelled: this server did not say which server it is "
                    + "(@@hostname, @@port, @@server_id), so a second connection could not "
                    + "confirm it reached the same one before a KILL QUERY", "0A000");
        }
        try (MySession aside = openOne(where)) {
            aside.settleReset();
            String there = aside.serverIdentity();
            if (!here.equals(there)) {
                // Behind a load balancer: the same id there is another session.
                throw new SQLException("not cancelled: the connection for the KILL QUERY "
                        + "reached another server than the one this session is on - the "
                        + "same connection id there belongs to somebody else", "0A000");
            }
            space.seclume.internal.jdbc.CancelGate.send(run, () -> {
                if (channel.isAwaitingAnswer()) {
                    aside.execute("kill query " + connectionId);
                }
            });
        }
    }

    /** {@code COM_PING} - the cheapest way to ask whether the line still stands. */
    public void ping() throws SQLException {
        try {
            command(COM_PING);
            channel.end();
            channel.flush();
            readOkOrError("ping");
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    /**
     * A {@code COM_RESET_CONNECTION} sent by {@link #resetConnectionLater()}
     * whose answer has not been read yet.
     */
    private boolean resetOwed;

    /**
     * Every command starts here: a reset sent at the last return is answered
     * <b>before</b> anything of the next borrower goes out. That is what keeps
     * the deferred reset exactly as safe as the one that waited - no statement
     * ever reaches a session whose reset was not confirmed.
     */
    private WireBuffer command(byte command) throws SQLException {
        if (loading) {
            throw loadUnderWay();
        }
        if (answerOwed) {
            throw stillOwed();
        }
        settleReset();
        // Inside a pipeline block every request that has an answer reads the
        // buffered answers first, or it reads the first of them as its own.
        // Here and not at each send site: query and execute flushed on their
        // own, prepare did not - and the answer to the first buffered insert
        // was read as a statement description. Found by a unit of work that
        // writes an order and then its items as a batch: the batch's text
        // was prepared inside the block. A site added later cannot forget it.
        flushPipeline();
        return channel.beginCommand(command);
    }

    /**
     * The values into the command under way. What cannot be sent was refused as it was bound;
     * what fails here - no memory, a number of the application's own class - leaves half a
     * command in the send buffer, behind the rows of a batch perhaps. The next one went out
     * behind it, and the server read the one as part of the other. The connection ends here.
     */
    private void writeValues(MyParameters parameters, WireBuffer out, Prepared statement) {
        boolean whole = false;
        try {
            parameters.write(out, statement);
            whole = true;
        } finally {
            if (!whole) {
                channel.close();
            }
        }
    }

    /** Ends the command being written, or takes it back out of the buffer and refuses it. */
    private void endCommand() throws SQLException {
        SQLException refused = dropIfTooLong();
        if (refused != null) {
            throw refused;
        }
        channel.end();
    }

    /**
     * A command longer than one packet is not sent, and must not stay in the send buffer
     * either: it went out ahead of the next statement, and the server ended the connection.
     */
    private SQLException dropIfTooLong() {
        int length = channel.payload();
        if (length < MyPackets.MAX_PAYLOAD) {
            return null;
        }
        channel.drop();
        return new java.sql.SQLNonTransientException("the statement and its values take "
                + length + " bytes, and seclume sends at most " + (MyPackets.MAX_PAYLOAD - 1)
                + " in one command - nothing of it was sent", "54000");
    }

    /**
     * The one request that must not flush: a buffered execution, which is
     * what the block is made of.
     */
    private WireBuffer pipelinedCommand(byte command) throws SQLException {
        if (loading) {
            throw loadUnderWay();
        }
        if (answerOwed) {
            throw stillOwed();
        }
        settleReset();
        return channel.beginCommand(command);
    }

    /** Whether a {@code COM_RESET_CONNECTION} sent at the last return still owes its answer. */
    public boolean resetOwed() {
        return resetOwed;
    }

    /** Whether that answer, if one is owed, has arrived - see MyChannel.hasInput. */
    public boolean resetAnswered() {
        return !resetOwed || channel.hasInput();
    }

    /**
     * Which server this session is on, as {@code host:port:server_id} - what
     * a cancellation compares before it kills anything. Null until the
     * answer is read, and null for good where the server refused to say.
     */
    private volatile String serverIdentity;
    /** The question behind {@link #serverIdentity} is sent and not yet answered. */
    private volatile boolean identityOwed;

    /**
     * Asks which server this is, without waiting for the answer: it is read
     * before the next command, so the login costs no extra round trip.
     *
     * <p>{@code KILL QUERY <id>} runs on a second connection to the same
     * host name, and behind a load balancer or a router that connection can
     * reach another backend - where the same id may be somebody else's
     * session of the same user, and their statement would be stopped. Both
     * MySQL and MariaDB know these three variables.
     */
    private void askServerIdentity() throws SQLException {
        try {
            // And the roles the login activated - see putRolesBack. Both
            // servers know current_role(); MySQL answers with every active
            // role, quoted, MariaDB with the one active role's bare name.
            channel.beginCommand(COM_QUERY).putText(
                    "select @@hostname, @@port, @@server_id, current_role()");
            channel.end();
            channel.flush();
            identityOwed = true;
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
    }

    private void settleIdentity() throws SQLException {
        if (!identityOwed) {
            return;
        }
        identityOwed = false;
        String[] seen = new String[1];
        try {
            String[] role = new String[1];
            boolean[] roleRead = new boolean[1];
            readResult(row -> {
                seen[0] = row.getString(0) + ":" + row.getString(1) + ":" + row.getString(2);
                if (isMariaDb()) {
                    role[0] = row.getString(3);
                    roleRead[0] = true;
                } else {
                    // Only a list this driver can read back is kept; anything
                    // else leaves the roles unknown - see putRolesBack.
                    String active = row.getString(3);
                    if (active != null && MYSQL_ROLES.matcher(active).matches()) {
                        role[0] = active;
                        roleRead[0] = true;
                    }
                }
            }, false);
            serverIdentity = seen[0];
            loginRole = role[0];
            loginRoleKnown = roleRead[0];
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        } catch (SQLException refused) {
            if (!channel.isOpen()) {
                throw refused;
            }
            if (!isMariaDb()) {
                // A MySQL-compatible server without current_role(): the roles
                // stay unknown (SET ROLE DEFAULT, as before), and the identity
                // a cancellation relies on is asked for on its own.
                askIdentityWithoutRoles();
            }
            // A server, or something in front of it, that will not say: then
            // nothing can confirm a cancellation's target - see cancel().
        }
    }

    /** The identity question as it was before current_role() joined it. */
    private void askIdentityWithoutRoles() throws SQLException {
        String[] seen = new String[1];
        try {
            channel.beginCommand(COM_QUERY).putText("select @@hostname, @@port, @@server_id");
            channel.end();
            channel.flush();
            readResult(row -> seen[0] = row.getString(0) + ":" + row.getString(1) + ":"
                    + row.getString(2), false);
            serverIdentity = seen[0];
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        } catch (SQLException refused) {
            if (!channel.isOpen()) {
                throw refused;
            }
        }
    }

    /** {@code host:port:server_id} of the server, once known - see {@link #askServerIdentity}. */
    String serverIdentity() {
        return serverIdentity;
    }

    /**
     * Reads the answer to a reset sent at the last return. A refused reset
     * ends the session: whatever the last borrower left in it is still there,
     * and the next one must not get it.
     */
    public void settleReset() throws SQLException {
        settleIdentity();                        // sent before anything else, read first
        if (!resetOwed) {
            return;
        }
        resetOwed = false;
        try {
            readOkOrError("resetting the connection");
            if (rolesOwed) {
                rolesOwed = false;
                readOkOrError("putting the login's roles back");
            }
            if (databaseOwed) {
                databaseOwed = false;
                readBackInLoginDatabase();
            }
            if (variablesOwed) {
                variablesOwed = false;
                readOkOrError("setting the sessionVariables again");
            }
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            reprepared.clear();
            throw brokenConnection(e);
        } catch (SQLException refused) {
            reprepared.clear();
            channel.close();
            throw new SQLException("the session reset sent when the connection was last "
                    + "returned failed - the connection is closed", "08006", refused);
        }
        try {
            for (String sql : reprepared) {
                try {
                    plans.put(sql, readPrepared());
                } catch (SQLException gone) {
                    if (!channel.isOpen()) {
                        throw gone;
                    }
                    // A table dropped in the meantime, say: prepared again
                    // when it is next asked for, and refused then, where
                    // somebody is asking.
                }
            }
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        } finally {
            reprepared.clear();
        }
    }

    /**
     * {@code COM_RESET_CONNECTION} sent now, its answer read before the next
     * command - see {@link #command}. The pool calls this on every return;
     * waiting for the answer there was a full round trip per borrow in which
     * nobody needed the result, and the server can do the reset while the
     * connection sits in the pool.
     */
    public void resetConnectionLater() throws SQLException {
        // The server drops every prepared statement with the rest. The ones
        // this borrow used go back in right behind the reset, in the same
        // write: a framework prepares the same few statements on every borrow,
        // and preparing them again there would be a round trip per borrow that
        // the server can do while the connection waits in the pool.
        try {
            command(COM_RESET_CONNECTION);
            channel.end();
            rolesOwed = putRolesBack();
            databaseOwed = putDatabaseBack();
            variablesOwed = putVariablesBack();
            for (String sql : usedSinceReset) {
                if (plans.containsKey(sql)) {
                    channel.beginCommand(COM_STMT_PREPARE).putText(sql);
                    channel.end();
                    reprepared.add(sql);
                }
            }
            channel.flush();
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            reprepared.clear();
            throw brokenConnection(e);
        }
        resetOwed = true;
        usedSinceReset.clear();
        // Closing the old ones afterwards would name ids that are gone.
        plans.clear();
        loseCursors();
        pendingClose.clear();
    }

    /** A SET ROLE sent behind the last deferred reset, its answer not read yet. */
    private boolean rolesOwed;

    /** The sessionVariables' SET sent behind the last deferred reset, its answer not read yet. */
    private boolean variablesOwed;

    /** The SET statement of the connection's sessionVariables; null when it has none. */
    private String sessionVariables;

    /**
     * The connection's {@code sessionVariables}: set now when {@code sendNow}
     * (a new login), and again behind every reset, which takes them back to
     * the server's defaults - a pooled connection kept them for its first
     * borrower only. A resumed session has them already and only keeps the
     * statement for its resets.
     */
    public void sessionVariables(String setStatement, boolean sendNow) throws SQLException {
        if (setStatement == null) {
            return;
        }
        if (sendNow) {
            try {
                command(COM_QUERY).putText(setStatement);
                channel.end();
                channel.flush();
                readOkOrError("setting the sessionVariables");
            } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
                throw brokenConnection(e);
            }
        }
        this.sessionVariables = setStatement;
    }

    /** The statement {@link #sessionVariables} keeps; null when there is none. */
    public String sessionVariables() {
        return sessionVariables;
    }

    /** @return whether the sessionVariables' SET was written, whose answer is owed */
    private boolean putVariablesBack() {
        if (sessionVariables == null) {
            return false;
        }
        channel.beginCommand(COM_QUERY).putText(sessionVariables);
        channel.end();
        return true;
    }

    /**
     * The roles the login activated, once {@link #loginRoleKnown}: on MariaDB
     * the one role's bare name (null: none); on MySQL current_role() as the
     * server wrote it, {@code NONE} or a list of {@code `role`@`host`}.
     */
    private volatile String loginRole;
    private volatile boolean loginRoleKnown;

    /**
     * What MySQL's current_role() answers: NONE, or {@code `role`@`host`}
     * entries separated by commas, a backtick inside a name doubled. Checked
     * before the value goes into a SET ROLE: a proxy in front of the server
     * that answers something else does not get to write the statement.
     */
    static final java.util.regex.Pattern MYSQL_ROLES = java.util.regex.Pattern.compile(
            "NONE|`(?:[^`]|``)*`@`(?:[^`]|``)*`(?:,`(?:[^`]|``)*`@`(?:[^`]|``)*`)*");

    /**
     * Whether a reset can put the login's roles back: always on MySQL - with
     * SET ROLE DEFAULT where the login's roles are not known; on MariaDB once
     * the login's role is known - if the server would not say, the connection
     * is closed rather than lent with the last borrower's role.
     */
    public boolean rolesCanBePutBack() throws SQLException {
        if (!isMariaDb()) {
            return true;
        }
        settleIdentity();
        return loginRoleKnown;
    }

    /**
     * Writes a {@code SET ROLE} behind a reset, in the same write: MySQL's
     * COM_RESET_CONNECTION leaves the active roles as the last borrower set
     * them (MySQL 8.4 and MariaDB 11.4, measured), and the next borrower would
     * act with them. The roles set are the ones the login activated, read at
     * the login (see {@link #askServerIdentity}). Not SET ROLE DEFAULT on
     * MySQL: with activate_all_roles_on_login a login activates every granted
     * role, DEFAULT only the default ones, and a pooled connection would have
     * fewer privileges than a new one. Only where MySQL would not say is
     * DEFAULT the guess; MariaDB has no DEFAULT.
     *
     * @return whether one was written, whose answer is owed
     */
    private boolean putRolesBack() {
        String sql;
        if (!isMariaDb()) {
            sql = loginRoleKnown ? "SET ROLE " + loginRole : "SET ROLE DEFAULT";
        } else if (!loginRoleKnown) {
            // MyConnection asked rolesCanBePutBack first; here as a last guard.
            throw new IllegalStateException("the login's role is not known");
        } else {
            sql = loginRole == null ? "SET ROLE NONE"
                    : "SET ROLE `" + loginRole.replace("`", "``") + "`";
        }
        channel.beginCommand(COM_QUERY).putText(sql);
        channel.end();
        return true;
    }

    /**
     * {@code COM_RESET_CONNECTION} - resets session variables, temporary
     * tables and prepared statements without logging in again. Exactly what a
     * pool needs when a connection comes back.
     */
    public void resetConnection() throws SQLException {
        // Asked before anything is written: a reset that cannot put the
        // login's role back must not leave half a command in the buffer.
        if (!rolesCanBePutBack()) {
            channel.close();
            throw new SQLException("the login's role is not known, so a reset could not put it "
                    + "back - the connection is closed", "08006");
        }
        if (!databaseCanBePutBack()) {
            channel.close();
            throw new SQLException("the session is in another database than its login's, which "
                    + "chose none - the connection is closed", "08006");
        }
        boolean roles;
        boolean database;
        boolean variables;
        try {
            command(COM_RESET_CONNECTION);
            channel.end();
            roles = putRolesBack();
            database = putDatabaseBack();
            variables = putVariablesBack();
            channel.flush();
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        }
        // Sent: from here on the server may have dropped every prepared
        // statement with the rest. A cached plan kept here would name a
        // statement id that no longer exists - "Unknown prepared statement
        // handler" on its next use - and so would a close still waiting.
        usedSinceReset.clear();
        plans.clear();
        loseCursors();
        pendingClose.clear();
        try {
            readOkOrError("resetting the connection");
            if (roles) {
                readOkOrError("putting the login's roles back");
            }
            if (database) {
                readBackInLoginDatabase();
            }
            if (variables) {
                readOkOrError("setting the sessionVariables again");
            }
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw brokenConnection(e);
        } catch (SQLException refused) {
            // Two or three answers were owed. Thrown after the first, the second would
            // be read by the next command as its own; and whichever was
            // refused, the last borrower's state or roles may still be there.
            // As settleReset does: the session ends.
            channel.close();
            throw new SQLException("the session reset failed - the connection is closed",
                    "08006", refused);
        }
    }

    // ---- results ---------------------------------------------------------

    /**
     * Reads a statement's answer to its end: its result, and every further one behind it.
     *
     * <p>A {@code CALL} answers with a result for each {@code select} in the procedure and
     * one more for itself, and each says whether another follows. Only the first was read:
     * the next statement took the second for its own answer, the one after that the next -
     * an insert that failed had succeeded, a query had another query's rows - and a reset
     * for the pool's next borrower read one of them as well. The first result is the one
     * handed out; {@link #furtherResults()} says how many with columns came after it.
     */
    private void readResult(RowHandler handler, boolean binary)
            throws SQLException, IOException {
        furtherResults = 0;
        statusFlags &= ~SERVER_MORE_RESULTS_EXIST;
        SQLException refused = readOneResult(handler, binary);
        if ((statusFlags & SERVER_MORE_RESULTS_EXIST) != 0) {
            List<Field> handedOut = fields;
            do {
                statusFlags &= ~SERVER_MORE_RESULTS_EXIST;
                readOneResult(null, binary);
                if (!fields.isEmpty()) {
                    furtherResults++;
                }
            } while ((statusFlags & SERVER_MORE_RESULTS_EXIST) != 0);
            fields = handedOut;
        }
        if (refused != null) {
            throw refused;
        }
    }

    private int furtherResults;

    /** The results with columns that followed the last statement's first, read and let go. */
    public int furtherResults() {
        return furtherResults;
    }

    /** One result; what its handler refused is returned, once the result is read. */
    private SQLException readOneResult(RowHandler handler, boolean binary)
            throws SQLException, IOException {
        int first = channel.nextPacket();
        WireBuffer in = channel.packet();
        if (first == MyPackets.NULL_LENGTH
                && MyCapabilities.has(capabilities, MyCapabilities.LOCAL_FILES)) {
            // LOCAL INFILE: the server asks for a file by name. The name is
            // never opened - see loadData. Answered with the caller's stream
            // during loadData, with an empty file at any other time.
            channel.endPacket();
            sendLocalData();
            first = channel.nextPacket();
            in = channel.packet();
            if (first == MyPackets.NULL_LENGTH) {
                // One statement, one file: a server that asks again and again
                // would otherwise recurse until the stack ran out.
                channel.close();
                throw new SQLException("the server asked for a second local file for one "
                        + "statement - the connection is closed", "08S01");
            }
        }
        if (first == MyPackets.ERR) {
            SQLException failure = serverError(in, "the statement failed");
            channel.endPacket();
            afterFailure();
            closeIfConnectionFailure(failure);
            throw failure;
        }
        if (first == MyPackets.OK) {
            readOk(in);
            channel.endPacket();
            fields = List.of();
            return null;
        }
        if (endsRows(first)) {
            // A short 0xfe packet is an EOF, not a result.
            channel.endPacket();
            fields = List.of();
            return null;
        }
        int columnCount = (int) MyPackets.readLengthEncoded(in);
        channel.endPacket();
        fields = readFieldDescriptions(columnCount);
        return readRows(handler, binary);
    }

    /** The last column descriptions this session read, raw and decoded - see below. */
    private byte[][] seenColumns = new byte[0][]; // seclume-allow: column descriptions, never a secret
    private Field[] seenFields = new Field[0];
    /** The seen bytes as segments, made once: one per column per execution was most of a lookup's garbage. */
    private java.lang.foreign.MemorySegment[] seenSegments = new java.lang.foreign.MemorySegment[0];
    /** The list the last description returned, handed out again when nothing in it changed. */
    private List<Field> lastFields = List.of();

    private List<Field> readFieldDescriptions(int count) throws SQLException, IOException {
        if (count == 0) {
            return List.of();
        }
        // The count is a length-encoded number off the wire. Negative reached
        // ArrayList's constructor as "Illegal Capacity: -1" - an
        // IllegalArgumentException out of executeQuery, which promises
        // SQLException. The upper bound is MySQL's own: a table cannot have
        // more than 4096 columns, so anything above it is not a result set.
        if (count < 0 || count > 4096) {
            // Through brokenConnection, and not a bare throw: an 08xxx that
            // leaves the session reporting itself open is a connection a pool
            // hands to the next caller, with a stream nobody can make sense
            // of. The first version of this check threw directly and the fuzz
            // contract caught it at once - which is what that requirement is
            // for.
            throw brokenConnection(new java.io.IOException(
                    "the server announced a result of " + count + " columns, which is not a "
                    + "result set"));
        }
        if (seenColumns.length < count) {
            seenColumns = java.util.Arrays.copyOf(seenColumns, count);
            seenFields = java.util.Arrays.copyOf(seenFields, count);
            seenSegments = java.util.Arrays.copyOf(seenSegments, count);
        }
        boolean allSeen = true;
        for (int i = 0; i < count; i++) {
            channel.nextPacket();
            WireBuffer in = channel.packet();
            // The same statement describes its columns in the same bytes every
            // time; decoding them into four strings each was a microsecond of a
            // select 1. The description is a pure function of those bytes, so
            // byte-identical means the same Field - taken over, not decoded.
            int start = in.position();
            int length = channel.packetRemaining();
            byte[] seen = seenColumns[i];
            if (seen != null && seen.length == length && java.lang.foreign.MemorySegment.mismatch(
                    in.segment(), start, start + length, seenSegments[i], 0, length) == -1) {
                channel.endPacket();
                continue;
            }
            allSeen = false;
            byte[] bytes = new byte[length]; // seclume-allow: a column description - names and types, never a secret
            java.lang.foreign.MemorySegment.copy(in.segment(),
                    java.lang.foreign.ValueLayout.JAVA_BYTE, start, bytes, 0, length);
            MyPackets.skipLengthEncodedString(in);            // Katalog, immer "def"
            String schema = MyPackets.readLengthEncodedString(in);
            String table = MyPackets.readLengthEncodedString(in);
            MyPackets.skipLengthEncodedString(in);            // Tabelle im Original
            String name = MyPackets.readLengthEncodedString(in);
            String originalName = MyPackets.readLengthEncodedString(in);
            MyPackets.readLengthEncoded(in);                  // Laenge des Restes, 0x0c
            int charset = in.getShortLe() & 0xffff;
            long columnLength = in.getIntLe() & 0xffff_ffffL;
            int type = in.getByte() & 0xff;
            int flags = in.getShortLe() & 0xffff;
            int decimals = in.getByte() & 0xff;
            channel.endPacket();
            Field field = new Field(schema, table, name, originalName, charset, columnLength,
                    type, flags, decimals);
            seenColumns[i] = bytes;
            seenSegments[i] = java.lang.foreign.MemorySegment.ofArray(bytes);
            seenFields[i] = field;
        }
        if (!MyCapabilities.has(capabilities, MyCapabilities.DEPRECATE_EOF)) {
            channel.nextPacket();                             // das EOF nach den Spalten
            channel.endPacket();
        }
        if (allSeen && sameFields(count)) {
            return lastFields;
        }
        lastFields = List.of(java.util.Arrays.copyOf(seenFields, count));
        return lastFields;
    }

    /** Whether the last list holds exactly the first {@code count} seen fields. */
    private boolean sameFields(int count) {
        if (lastFields.size() != count) {
            return false;
        }
        for (int i = 0; i < count; i++) {
            if (lastFields.get(i) != seenFields[i]) {
                return false;
            }
        }
        return true;
    }

    private void skipFieldDescriptions(int count) throws SQLException, IOException {
        readFieldDescriptions(count);
    }

    private SQLException readRows(RowHandler handler, boolean binary)
            throws SQLException, IOException {
        MyRow row = new MyRow(channel.packet(), fields, binary);
        // A handler that refuses a row - a result limit, say - must not leave
        // the rest of the result on the wire: the session would be out of step
        // with the server from then on. So the reading goes on and the failure
        // waits for the end of the result.
        SQLException refused = null;
        while (true) {
            int first = channel.nextPacket();
            WireBuffer in = channel.packet();
            if (first == MyPackets.ERR) {
                SQLException failure = serverError(in, "the result was cut short");
                channel.endPacket();
                afterFailure();
                closeIfConnectionFailure(failure);
                throw failure;
            }
            if (endsRows(first)) {
                in.skip(1);
                if (MyCapabilities.has(capabilities, MyCapabilities.DEPRECATE_EOF)) {
                    affectedRows = MyPackets.readLengthEncoded(in);
                    lastInsertId = MyPackets.readLengthEncoded(in);
                    statusFlags = in.getShortLe() & 0xffff;
                    channel.answerFinished();
                    warnings = in.getShortLe() & 0xffff;
                    if (saysWhatChanged()) {
                        readSessionState(in);
                    }
                    endOfAnswer();
                } else {
                    warnings = in.getShortLe() & 0xffff;
                    statusFlags = in.getShortLe() & 0xffff;
                    channel.answerFinished();
                }
                channel.endPacket();
                return refused;
            }
            if (handler != null && refused == null) {
                row.start(in.position(), channel.packetRemaining());
                try {
                    handler.row(row);
                } catch (SQLException e) {
                    refused = e;
                }
            }
            channel.endPacket();
        }
    }

    /**
     * Whether a packet ends the rows. Its first byte is 0xfe, and so is that of a row whose
     * first value has 16 MB and more: what the server says at the end is never that long, and
     * has less than nine bytes unless it says what the statement changed of the session.
     */
    private boolean endsRows(int first) {
        int length = channel.packetRemaining();
        return first == MyPackets.EOF && (length < 9 || length < MyPackets.MAX_PAYLOAD
                && MyCapabilities.has(capabilities, MyCapabilities.SESSION_TRACK));
    }

    /** Of the packet just read: whether its end is what {@link #readSessionState} takes. */
    private boolean saysWhatChanged() {
        return (statusFlags & SERVER_SESSION_STATE_CHANGED) != 0
                && MyCapabilities.has(capabilities, MyCapabilities.SESSION_TRACK);
    }

    private void readOk(WireBuffer in) throws IOException {
        in.skip(1);
        affectedRows = MyPackets.readLengthEncoded(in);
        lastInsertId = MyPackets.readLengthEncoded(in);
        if (MyCapabilities.has(capabilities, MyCapabilities.PROTOCOL_41)) {
            statusFlags = in.getShortLe() & 0xffff;
            channel.answerFinished();
            warnings = in.getShortLe() & 0xffff;
            insertedRows = 1;
            if (affectedRows > 1 && lastInsertId != 0 && channel.packetRemaining() > 0) {
                int words = in.position();
                long length = MyPackets.readLengthEncoded(in);
                if (length < 0 || length > channel.packetRemaining()) {
                    in.position(words);          // the protocol's text has it without a length
                    length = channel.packetRemaining();
                }
                insertedRows = insertedRows(in.readString((int) length));
                in.position(words);
            }
            if (saysWhatChanged()) {
                readSessionState(in);
            }
            endOfAnswer();
        }
    }

    /** The rows of an insert of several, from "Records: 3  Duplicates: 0  Warnings: 0". */
    private static final java.util.regex.Pattern INSERT_INFO =
            java.util.regex.Pattern.compile("\\D*(\\d{1,9})\\D+(\\d{1,9})\\D+(\\d{1,9})\\D*");

    /** By its numbers, the words are in the server's language; 1 where rows were replaced. */
    static int insertedRows(String info) {
        java.util.regex.Matcher numbers = INSERT_INFO.matcher(info);
        try {
            return numbers.matches() && Integer.parseInt(numbers.group(2)) == 0
                    ? Integer.parseInt(numbers.group(1)) : 1;
        } catch (NumberFormatException invalid) {
            return 1;
        }
    }

    private int insertedRows = 1;

    /** How many rows the last insert wrote, each a new one; 1 also where that is not known. */
    public int insertedRows() {
        return insertedRows;
    }

    /**
     * How far the keys of one insert are apart, when {@code first} is one the server made; 0
     * when it is not. Of ids the statement gave itself the answer names the last.
     */
    public long keyStep(long first) throws SQLException {
        String[] answer = new String[2];
        query("select last_insert_id(), @@auto_increment_increment", row -> {
            answer[0] = row.getString(0);
            answer[1] = row.getString(1);
        });
        return keyStep(first, answer[0], answer[1]);
    }

    static long keyStep(long first, String lastId, String increment) throws SQLException {
        if (!Long.toUnsignedString(first).equals(lastId)) {
            return 0;
        }
        try {
            return Long.parseLong(increment);
        } catch (NumberFormatException invalid) {
            throw new SQLException("invalid auto_increment_increment from the server", "22018");
        }
    }

    private void readOkOrError(String what) throws SQLException, IOException {
        int first = channel.nextPacket();
        WireBuffer in = channel.packet();
        if (first == MyPackets.ERR) {
            SQLException failure = serverError(in, what + " failed");
            channel.endPacket();
            closeIfConnectionFailure(failure);
            throw failure;
        }
        if (first != MyPackets.OK) {
            throw new IOException("expected a MySQL OK packet");
        }
        readOk(in);
        channel.endPacket();
    }

    /**
     * An error packet in an open session - see closeIfConnectionFailure: a SQLState of class 08 is the
     * server saying the connection itself is broken (08S01, a communication
     * failure, say) - so the session closes, rather than go on reporting
     * itself usable to a pool that would hand it out again. Found by Jazzer
     * on 25.09.2026: an error packet with state 08 left the session open.
     */
    private SQLException serverError(WireBuffer in, String context) {
        if (!autoCommits()) {
            // An error says nothing about the transaction, and a statement that failed can have
            // begun one: taken for none, setAutoCommit(true) left its locks standing.
            statusFlags |= SERVER_STATUS_IN_TRANS;
        }
        if (!sensitive.isEmpty()) {
            // Duplicate entry '...' for key ...: the value is in the message
            // itself - masked before it becomes one. See SensitiveEcho.
            space.seclume.internal.jdbc.SensitiveEcho.mask(in.segment(), in.position(),
                    in.position() + in.remaining(), sensitive);
        }
        return readError(in, context);
    }

    /** The values the statement under way bound with setSensitive. */
    private java.util.List<space.seclume.internal.jdbc.NativeValue> sensitive = java.util.List.of();

    /** After the error packet has been consumed: close on a connection-class state. */
    private void closeIfConnectionFailure(SQLException failure) {
        String state = failure.getSQLState();
        if (state != null && state.startsWith("08")) {
            channel.close();
        }
    }

    /**
     * The server's refusal of the login, with the password taken out of it
     * first. sha256_password and caching_sha2_password over TLS, and
     * mysql_clear_password, send the password itself; a server - or one in
     * the middle given it - may repeat it in its refusal, and the message
     * would have it on the heap and in every log. The secret is read again
     * into native memory for this, and the packet masked before it is text;
     * where it cannot be read, the message is withheld whole.
     */
    private static SQLException readLoginError(WireBuffer in, Settings settings) {
        int from = in.position();
        int length = in.limit() - from;
        try (SecretScope secret = SecretScope.fromProvider(settings.secret())) {
            space.seclume.internal.EchoMask.mask(in.segment().asSlice(from, length), length,
                    secret.secret(), secret.length());
        } catch (RuntimeException unreadable) {
            // Past the error number and the SQLState: the text goes, the codes stay.
            int text = Math.min(length, 9);
            in.segment().asSlice(from + text, length - text).fill((byte) '*');
        }
        return readError(in, "the server rejected the login");
    }

    /** An error packet: number, SQLState and message. */
    private static SQLException readError(WireBuffer in, String context) {
        in.skip(1);
        int errorNumber = in.getShortLe() & 0xffff;
        String sqlState = "HY000";
        if (in.remaining() > 0 && in.getByte(in.position()) == '#') {
            in.skip(1);
            sqlState = in.readString(5);
        }
        String message = space.seclume.internal.ServerText.printable(in.readString(in.remaining()));
        return failure(context + ": " + message, sqlState, errorNumber);
    }

    /**
     * The server's error as the type an application catches.
     *
     * <p>A value that does not fit - out of range, too long, a division by
     * zero in strict mode - is a {@link java.sql.DataTruncation}, state 22001,
     * as Connector/J raises it; code that catches that type or checks 22001
     * for "the value did not fit" sees it here too. A state with a JDBC 4 type
     * of its own gets that type; anything else is a {@link MyException}.
     */
    static SQLException failure(String message, String sqlState, int errorNumber) {
        return switch (errorNumber) {
            case 1264, 1265, 1365, 1406 -> new MyDataTruncation(message, errorNumber);
            default -> switch (sqlState.substring(0, 2)) {
                case "22", "23", "28", "40", "42", "0A" ->
                        space.seclume.internal.jdbc.SqlErrors.of(message, sqlState, errorNumber);
                default -> new MyException(message, sqlState, errorNumber);
            };
        };
    }

    /**
     * The connection is gone, and the session with it.
     *
     * <p><b>Closing here is the point.</b> After an IO failure the protocol
     * state is unknown - a half-read packet, a command whose answer never
     * came - so every further call would fail the same way. Saying so through
     * {@code isClosed()} is what lets a pool throw the connection away instead
     * of handing it out again; without it a database that goes away for two
     * seconds takes the pool with it for as long as requests keep arriving.
     * Found by the chaos benchmark, where it happened on every request.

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
    private SQLException brokenConnection(Exception cause) {
        channel.close();
        return new SQLNonTransientConnectionException(
                "the connection to the server broke", "08006", cause);
    }

    // ---- state -----------------------------------------------------------

    public List<Field> fields() {
        return fields;
    }

    public long affectedRows() {
        return affectedRows;
    }

    public long lastInsertId() {
        return lastInsertId;
    }

    public int warnings() {
        return warnings;
    }

    /** The server banner, {@code 8.4.0} or {@code 11.4.2-MariaDB} say. */
    public String serverVersion() {
        return serverVersion;
    }

    public long connectionId() {
        return connectionId;
    }

    /** The plugin the server started the login with. */
    public String authenticationPlugin() {
        return authenticationPlugin;
    }

    /** What a session knows from its login and its last answer, for whoever takes it over. */
    public record Known(int statusFlags, String serverVersion, String loginRole,
                        boolean loginRoleKnown, boolean tinyInt1isBit, String loginDatabase,
                        boolean elsewhere) {

        /** Where the giving side did not say: a transaction may be open. */
        public static final int UNKNOWN_STATUS = SERVER_STATUS_AUTOCOMMIT
                | SERVER_STATUS_IN_TRANS;
    }

    /**
     * The status bits that say how the session stands: in a transaction, a read-only one, with
     * auto-commit, without backslash escapes. The others are about the answer they came with.
     */
    private static final int STANDING = SERVER_STATUS_IN_TRANS | SERVER_STATUS_AUTOCOMMIT
            | 0x0200 | 0x2000;

    /** With the status bits as they are once what waits has gone out. */
    public Known known() {
        String autoCommit = pending.get("autocommit");
        int flags = autoCommit == null ? statusFlags : autoCommit.equals("1")
                ? statusFlags | SERVER_STATUS_AUTOCOMMIT : statusFlags & ~SERVER_STATUS_AUTOCOMMIT;
        return new Known(flags & STANDING, serverVersion, loginRole, loginRoleKnown, tinyInt1isBit,
                loginDatabase, elsewhere);
    }

    /**
     * What the giving side knew. Without the status a commit() that had a setting waiting took
     * the open transaction for none and sent nothing, and the work went with the connection;
     * without the version a MariaDB was reset as a MySQL.
     */
    public void takenOverWith(Known known) {
        statusFlags = known.statusFlags();
        if (known.serverVersion() != null) {
            serverVersion = known.serverVersion();
        }
        if (known.loginRole() == null || MYSQL_ROLES.matcher(known.loginRole()).matches()
                || isMariaDb()) {                       // on MariaDB it is quoted when it is set
            loginRole = known.loginRole();
            loginRoleKnown = known.loginRoleKnown();
        }
        tinyInt1isBit = known.tinyInt1isBit();
        loginDatabase = known.loginDatabase();
        elsewhere = known.elsewhere();
    }

    /** Whether a transaction is open - bit 0 of the status bits. */
    public boolean inTransaction() {
        return (statusFlags & SERVER_STATUS_IN_TRANS) != 0;
    }

    /**
     * Whether the session's {@code sql_mode} has {@code NO_BACKSLASH_ESCAPES} -
     * bit 0x0200 of the status bits, which the server sends with every answer,
     * so a {@code SET sql_mode} is known here as soon as it is answered.
     */
    public boolean noBackslashEscapes() {
        return (statusFlags & 0x0200) != 0;
    }

    /**
     * The variable of a transaction's {@code isolation} or {@code read_only}. MariaDB calls it
     * what MySQL does from 11.1 on only; to the versions before it was unknown, and whatever
     * ran behind {@code setReadOnly} or {@code setTransactionIsolation} failed.
     */
    public String transactionVariable(String characteristic) {
        return (saysTx(serverVersion) ? "tx_" : "transaction_") + characteristic;
    }

    static boolean saysTx(String version) {
        java.util.regex.Matcher mariaDb = MARIADB_VERSION.matcher(version);
        if (!mariaDb.lookingAt()) {
            return false;
        }
        try {
            int major = Integer.parseInt(mariaDb.group(1));
            return major < 11 || major == 11 && Integer.parseInt(mariaDb.group(2)) < 1;
        } catch (NumberFormatException invalid) {
            return false;
        }
    }

    /**
     * {@code 11.4.2-MariaDB}, as older ones say it, {@code 5.5.5-10.11.14-MariaDB}, and as the
     * Enterprise server does, {@code 10.6.15-10-MariaDB-enterprise-log}.
     */
    private static final java.util.regex.Pattern MARIADB_VERSION = java.util.regex.Pattern.compile(
            "(?:5\\.5\\.5-)?(\\d{1,3})\\.(\\d{1,3})\\.\\d+(?:-\\d+)?-MariaDB");

    public boolean isMariaDb() {
        return serverVersion.contains("MariaDB");
    }

    /** What this connection last sent and received - see space.seclume.Flight. */
    public java.util.List<space.seclume.Flight.Message> recentMessages() {
        return channel.recentMessages();
    }

    /** How many packets have crossed this connection. */
    public long recordedMessages() {
        return channel.recordedMessages();
    }

    public boolean isOpen() {
        return channel.isOpen();
    }

    @Override
    public void close() {
        try {
            if (channel.isOpen()) {
                channel.beginCommand(COM_QUIT);
                channel.end();
                channel.flush();
            }
        } catch (IOException ignored) {
            // When hanging up an error has no consequences.
        } finally {
            channel.close();
        }
    }
}
