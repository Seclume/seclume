package space.seclume.postgresql;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.sql.SQLNonTransientConnectionException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import space.seclume.postgresql.auth.Md5Password;
import space.seclume.postgresql.auth.ScramSha256;
import space.seclume.postgresql.wire.PgChannel;
import space.seclume.internal.WireBuffer;
import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.TlsMode;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.secret.NoSecretProvider;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretScope;

/**
 * A session with a PostgreSQL server: connecting, logging in and running
 * statements.
 *
 * <p>This is the layer below JDBC. It knows the protocol, but no
 * {@code Connection}, no {@code ResultSet} semantics and no type conversion for
 * callers - that comes on top. This way the protocol stays testable on its own.
 *
 * <p>The password only lives for the duration of the login, inside a
 * {@link SecretScope}. Afterwards it is zeroed; the session does not hold on to
 * it, not even for a later reconnect - for that the {@link SecretProvider} is
 * asked again.
 */
public final class PgSession implements AutoCloseable {

    /** One column of a result row, as the server describes it. */
    public record Field(String name, int tableOid, short columnNumber, int typeOid,
                        short typeLength, int typeModifier, short format) {
    }

    /** Connection settings. Deliberately not the password, only its source. */
    public record Settings(String host, int port, String database, String user,
                           SecretProvider secret, String applicationName,
                           int connectTimeoutMillis, HostList hosts, ResultLimit resultLimit,
                           TlsMode tls,
                           space.seclume.internal.jdbc.TlsStack tlsStack,
                           space.seclume.tls.ClientIdentity identity,
                           boolean directTls, RequireAuth requireAuth,
                           boolean allowLegacyHashOverUnverifiedTls,
                           String currentSchema, String options, boolean replication) {

        /** Not a replication connection - see {@link #withReplication}. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, HostList hosts, ResultLimit resultLimit,
                        TlsMode tls, space.seclume.internal.jdbc.TlsStack tlsStack,
                        space.seclume.tls.ClientIdentity identity, boolean directTls,
                        RequireAuth requireAuth, boolean allowLegacyHashOverUnverifiedTls,
                        String currentSchema, String options) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    hosts, resultLimit, tls, tlsStack, identity, directTls, requireAuth,
                    allowLegacyHashOverUnverifiedTls, currentSchema, options, false);
        }

        /**
         * The same settings for a logical replication connection
         * ({@code replication=database}) - see {@link PgReplicationStream}.
         */
        public Settings withReplication(boolean logical) {
            return new Settings(host, port, database, user, secret, applicationName,
                    connectTimeoutMillis, hosts, resultLimit, tls, tlsStack, identity, directTls,
                    requireAuth, allowLegacyHashOverUnverifiedTls, currentSchema, options,
                    logical);
        }

        /** Without pgjdbc's {@code options}: no startup settings beyond seclume's own. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, HostList hosts, ResultLimit resultLimit,
                        TlsMode tls, space.seclume.internal.jdbc.TlsStack tlsStack,
                        space.seclume.tls.ClientIdentity identity, boolean directTls,
                        RequireAuth requireAuth, boolean allowLegacyHashOverUnverifiedTls,
                        String currentSchema) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    hosts, resultLimit, tls, tlsStack, identity, directTls, requireAuth,
                    allowLegacyHashOverUnverifiedTls, currentSchema, null);
        }

        /** The same settings with pgjdbc's {@code options}: startup settings, {@code -c name=value}. */
        public Settings withOptions(String startupOptions) {
            return new Settings(host, port, database, user, secret, applicationName,
                    connectTimeoutMillis, hosts, resultLimit, tls, tlsStack, identity, directTls,
                    requireAuth, allowLegacyHashOverUnverifiedTls, currentSchema, startupOptions,
                    replication);
        }

        /**
         * Without {@code currentSchema}: the search path is the server's - the
         * role's or the database's.
         */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, HostList hosts, ResultLimit resultLimit,
                        TlsMode tls, space.seclume.internal.jdbc.TlsStack tlsStack,
                        space.seclume.tls.ClientIdentity identity, boolean directTls,
                        RequireAuth requireAuth, boolean allowLegacyHashOverUnverifiedTls) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    hosts, resultLimit, tls, tlsStack, identity, directTls, requireAuth,
                    allowLegacyHashOverUnverifiedTls, null);
        }

        /**
         * The same settings with TLS mode {@code mode} - for a caller that
         * talks to a server it knows has no certificate to check, and says so.
         */
        public Settings withTls(TlsMode mode) {
            return new Settings(host, port, database, user, secret, applicationName, connectTimeoutMillis, hosts, resultLimit, mode, tlsStack, identity, directTls, requireAuth, allowLegacyHashOverUnverifiedTls, currentSchema, options, replication);
        }

        public Settings {
            requireAuth = requireAuth == null ? RequireAuth.ANY : requireAuth;
        }

        /**
         * The process-wide default of {@code allowLegacyHashOverUnverifiedTls}:
         * {@code -Dseclume.postgresql.allowLegacyHashOverUnverifiedTls=true}. Off.
         */
        public static final String LEGACY_HASH_PROPERTY =
                "seclume.postgresql.allowLegacyHashOverUnverifiedTls";

        public static boolean legacyHashByDefault() {
            return Boolean.getBoolean(LEGACY_HASH_PROPERTY);
        }

        /** md5 as the process default says - what a URL without the option means. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, HostList hosts, ResultLimit resultLimit,
                        TlsMode tls, space.seclume.internal.jdbc.TlsStack tlsStack,
                        space.seclume.tls.ClientIdentity identity, boolean directTls,
                        RequireAuth requireAuth) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    hosts, resultLimit, tls, tlsStack, identity, directTls, requireAuth,
                    legacyHashByDefault());
        }

        /**
         * The same settings, with md5 answered to a server that has not proved
         * who it is - the explicit opt-out from the refusal in the login.
         */
        public Settings allowingLegacyHash() {
            return new Settings(host, port, database, user, secret, applicationName,
                    connectTimeoutMillis, hosts, resultLimit, tls, tlsStack, identity,
                    directTls, requireAuth, true, currentSchema, options, replication);
        }

        /** Whatever login method the server asks for - what a URL without requireAuth means. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, HostList hosts, ResultLimit resultLimit,
                        TlsMode tls, space.seclume.internal.jdbc.TlsStack tlsStack,
                        space.seclume.tls.ClientIdentity identity, boolean directTls) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    hosts, resultLimit, tls, tlsStack, identity, directTls, RequireAuth.ANY);
        }

        /** Asking for TLS first, as every server before PostgreSQL 17 needs. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, HostList hosts, ResultLimit resultLimit,
                        TlsMode tls, space.seclume.internal.jdbc.TlsStack tlsStack,
                        space.seclume.tls.ClientIdentity identity) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    hosts, resultLimit, tls, tlsStack, identity, false);
        }

        /**
         * Without a client certificate - what almost every connection is.
         */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, HostList hosts, ResultLimit resultLimit,
                        TlsMode tls, space.seclume.internal.jdbc.TlsStack tlsStack) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    hosts, resultLimit, tls, tlsStack, null);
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
                        int connectTimeoutMillis, HostList hosts, ResultLimit resultLimit,
                        TlsMode tls) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    hosts, resultLimit, tls, space.seclume.internal.jdbc.TlsStack.AUTO, null);
        }

        /** Without a result limit - what a URL without the option means. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, HostList hosts) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    hosts, ResultLimit.NONE, TlsMode.VERIFY_FULL);
        }

        /** With a result limit but the default TLS mode. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis, HostList hosts, ResultLimit resultLimit) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    hosts, resultLimit, TlsMode.VERIFY_FULL);
        }

        public Settings(String host, int port, String database, String user, SecretProvider secret) {
            this(host, port, database, user, secret, "seclume", 10_000);
        }

        /** One server - the ordinary case, and what every URL without a comma means. */
        public Settings(String host, int port, String database, String user,
                        SecretProvider secret, String applicationName,
                        int connectTimeoutMillis) {
            this(host, port, database, user, secret, applicationName, connectTimeoutMillis,
                    HostList.of(host, port));
        }

        /**
         * The same settings pointed at another server of the list.
         *
         * <p>Every component has to be carried across, including the ones
         * added later. This one quietly dropped the TLS stack when it was
         * added, and because a single-host list goes through here too, that
         * was not a failover bug - it was every connection losing the choice.
         */
        Settings at(HostList.Host server) {
            return new Settings(server.host(), server.port(), database, user, secret,
                    applicationName, connectTimeoutMillis, hosts, resultLimit, tls, tlsStack,
                    identity, directTls, requireAuth, allowLegacyHashOverUnverifiedTls,
                    currentSchema, options, replication);
        }

    }

    /** Receives the rows of a query - without a copy, straight from the receive buffer. */
    @FunctionalInterface
    public interface RowHandler {
        void row(Row row) throws SQLException;

        /**
         * A result with columns begins - {@link #fields()} describes it. Only
         * the simple protocol says this, where one text may hold several
         * statements and each answers on its own.
         */
        default void described() throws SQLException {
        }

        /** A statement of the text is done, with its command tag. Simple protocol only. */
        default void completed(String commandTag) throws SQLException {
        }

        /**
         * A query of a pipeline block ran into a failure - its own, or one
         * before it that made the server skip it. Pipeline blocks only.
         */
        default void failed(SQLException failure) {
        }
    }

    /** How many rows of a batch go out before a Sync closes the group. */
    private static final int PIPELINE_ROWS = 256;
    /** And how many bytes, whichever comes first. */
    private static final int PIPELINE_BYTES = 64 * 1024;
    /** What the server reads at a time: so much of a group goes out ahead of the rest. */
    private static final int SEND_AHEAD_BYTES = 8 * 1024;

    /** Whether writes are being held back - see the pipeline block below. */
    private boolean pipelining;
    /** How many executions are waiting for their Sync. */
    private int pipelineGroup;
    /**
     * The commands at the head of the extended block - a BEGIN, an autosave
     * savepoint - whose answers are not the statement's: each has its own
     * Parse and command tag.
     */
    private int openingCommands;
    /** Whether the first of {@link #openingCommands} is a BEGIN. */
    private boolean openingBegin;

    /** pgjdbc's {@code autosave}: what a failed statement in a transaction takes back. */
    public enum Autosave {
        /** Nothing: the transaction is aborted, as the server leaves it. */
        NEVER,
        /** The failed statement alone: the transaction goes on without it. */
        ALWAYS,
        /**
         * Only a statement whose plan the server no longer runs - a table
         * changed under it - which is then parsed and run again.
         */
        CONSERVATIVE
    }

    /** The savepoint autosave sets; one name, as pgjdbc's, so it stacks no names. */
    public static final String AUTOSAVE_SAVEPOINT = "seclume_autosave";

    private Autosave autosave = Autosave.NEVER;

    /** Whether the statement now running had an autosave savepoint set before it. */
    private boolean saved;

    public void autosave(Autosave mode) {
        this.autosave = mode;
    }

    public Autosave autosave() {
        return autosave;
    }

    /**
     * Takes the transaction back to the savepoint set before the statement
     * that just failed, when there is one and the transaction is aborted.
     *
     * @return whether it was taken back - the transaction goes on
     */
    public boolean rollBackToAutosave() throws SQLException {
        if (!saved || transactionStatus != 'E') {
            return false;
        }
        saved = false;
        simpleQuery("ROLLBACK TO SAVEPOINT " + AUTOSAVE_SAVEPOINT, null);
        return transactionStatus == 'T';
    }
    private static final PgParameters NO_PARAMETERS = new PgParameters(0);
    private long[] pipelineCounts = new long[0]; // seclume-allow: update counts, not a secret
    private int pipelineCount;
    private final java.util.List<String> pipelineSql = new java.util.ArrayList<>();
    /** What takes each answer of the group being written: a query's rows, null for a write. */
    private final java.util.List<RowHandler> groupRows = new java.util.ArrayList<>();
    /** Set when the server stopped at a row limit - see executeMore. */
    private boolean portalSuspended;
    private ResultLimit resultLimit = ResultLimit.NONE;
    /** The database this session is connected to - what getCatalog() answers. */
    private String database = "";
    private final PgChannel channel;
    private final Map<String, String> parameters = new HashMap<>();
    /** PostgreSQL reports a couple of dozen; a server reporting thousands is not one. */
    static final int MAX_PARAMETERS = 256;
    private List<Field> fields = List.of();

    /**
     * The one row window of this session, plus its index arrays.
     *
     * <p>Reused for every row - a {@link Row} is only valid until the next one
     * arrives, so building a new one per row would be three objects for
     * nothing.
     */
    private Row row;
    private int[] rowOffsets = new int[0]; // seclume-allow: column offsets of a row, not a secret
    private int[] rowLengths = new int[0]; // seclume-allow: column lengths of a row, not a secret
    private int backendProcessId;
    private int backendSecretKey;
    /**
     * How this connection was made, kept for {@link #cancel()}.
     *
     * <p>Null on a session that was resumed rather than opened: whoever handed
     * the stream over knows where it came from and this object does not, so
     * cancellation on a resumed session says it cannot rather than guessing.
     */
    private Settings settings;
    private char transactionStatus = 'I';
    /** Settings to confirm before the next statement - see runLater. */
    private final List<String> pending = new ArrayList<>();
    /** Plans to be released with the next block - see writePendingCloses. */
    private final List<String> pendingCloses = new ArrayList<>();
    /**
     * Plans announced and not yet parsed, by statement name - see parseLater.
     *
     * <p>A map and not one slot. With one slot, a second prepareStatement
     * before the first one ran replaced the first one's Parse - which then
     * bound against a name the server had never seen: "prepared statement
     * seclume_3 does not exist". And whichever statement ran next sent
     * whatever Parse was waiting, its own or another's. Each statement now
     * sends its own Parse with its own first execution, and nothing else's.
     * Found by Liquibase, which prepares two statements before it runs either.
     */
    private final java.util.Map<String, Announced> pendingParses = new java.util.LinkedHashMap<>();

    /** A statement's text and the type of each parameter; 0 leaves one to the server. */
    private record Announced(String sql, int[] types) {
    }

    private static final int[] NO_TYPES = new int[0];
    /** More than this many settings waiting means: send them now. */
    private static final int PENDING_LIMIT = 16;
    /**
     * Whether to defer settings and parses until first use.
     *
     * <p>On by default, because it is what makes the common shapes cheap. It
     * changes one thing one may not want, and it is about <b>when</b> an error
     * appears: a statement with a syntax error is refused at its first
     * execution instead of at {@code prepareStatement}. Whoever needs the
     * strict order sets {@code deferSessionState=false} and pays a round trip
     * for every setting.
     */
    private boolean defer = true;

    /** Controls deferral - see {@link #defer}. */
    public void setDeferSessionState(boolean defer) throws SQLException {
        this.defer = defer;
        if (!defer) {
            flushPending();
        }
    }
    private String lastCommandTag = "";
    /** The tag of a batch's last row, as it came, and as a text. */
    private MemorySegment tagSent = MemorySegment.NULL;
    private String tagRead;
    /** Which login method the server demanded - for diagnosis and tests. */
    private String authenticationMethod = "trust";

    private PgSession(PgChannel channel) {
        this.channel = channel;
    }

    /**
     * Continues a session somebody else authenticated.
     *
     * <p>The opposite of {@link #detach()}: somewhere else logged in, and this
     * process picks the stream up. A driver doing that cannot do what a driver
     * normally does first - there is no startup to run, the server is long
     * past it - so what it would have learnt there arrives as an argument
     * instead.
     *
     * <p>{@code parameters} is what the server announced while logging in:
     * the client encoding, the date style, whether timestamps are integers. A
     * decoder that guesses those is a decoder that is wrong about dates, which
     * is why they are required rather than defaulted.
     *
     * <p><b>The stream has to be at a message boundary</b>, and the caller is
     * the only one who can know that. There is no check here that could tell
     * the difference between the middle of a message and the start of one -
     * the first four bytes of a length look like anything else.
     *
     * @param stream a connection to a server that has already accepted a login
     * @param parameters what that server announced while it did
     */
    public static PgSession resume(space.seclume.internal.Transport stream,
                                   java.util.Map<String, String> parameters,
                                   int backendProcessId, int backendSecretKey) {
        return resume(stream, parameters, backendProcessId, backendSecretKey, null);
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
    public static PgSession resume(space.seclume.internal.Transport stream,
                                   java.util.Map<String, String> parameters,
                                   int backendProcessId, int backendSecretKey,
                                   space.seclume.internal.TlsLayer tls) {
        return resume(stream, parameters, backendProcessId, backendSecretKey, tls, false);
    }

    /**
     * The same, for a session handed over with the answer of a {@link #sendForLater}
     * statement still owed ({@link Detached#answerOwed}): this session reads it, with
     * {@link #readLaterAnswer}, before it takes another statement.
     */
    public static PgSession resume(space.seclume.internal.Transport stream,
                                   java.util.Map<String, String> parameters,
                                   int backendProcessId, int backendSecretKey,
                                   space.seclume.internal.TlsLayer tls, boolean answerOwed) {
        PgSession session = new PgSession(tls == null
                ? PgChannel.over(stream)
                : PgChannel.over(stream, tls));
        session.parameters.putAll(parameters);
        session.backendProcessId = backendProcessId;
        session.backendSecretKey = backendSecretKey;
        session.answerOwed = answerOwed;
        return session;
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
        noNul(sql);
        String[] answer = new String[1];
        simpleQuery(sql, row -> {
            if (answer[0] == null && row.columnCount() > 0 && !row.isNull(0)) {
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
    private static final HostList.Roles<PgSession> ROLES = new HostList.Roles<>() {

        @Override
        public space.seclume.internal.jdbc.ServerRole of(PgSession session) throws SQLException {
            try {
                return space.seclume.internal.jdbc.ServerRole.read(session.askOneValue(
                        space.seclume.internal.jdbc.ServerRole.POSTGRESQL));
            } catch (SQLException refused) {
                return space.seclume.internal.jdbc.ServerRole.UNKNOWN;
            }
        }

        @Override
        public void giveBack(PgSession session) {
            session.close();
        }
    };

    /**
     * Opens the connection and logs in.
     *
     * @throws SQLException if the server refuses or demands a method this
     *         driver does not speak
     */
    public static PgSession open(Settings settings) throws SQLException {
        // With one server this is a plain connect; with several it takes the
        // next one when a server cannot be reached. Nothing else fails over -
        // see HostList for why a rejected password does not.
        // With several servers and a preference in the URL, each one is asked
        // what it is before its connection is kept - see TargetServer. With
        // one server, or none asked for, nothing is asked and this is the
        // connect it always was.
        PgSession session;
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
            PgSession any = settings.hosts().looking(space.seclume.internal.jdbc.TargetServer.ANY)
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
    private static void learn(space.seclume.internal.jdbc.AuroraTopology aurora, PgSession session) {
        try {
            aurora.learn(session.askOneValue(space.seclume.internal.jdbc.AuroraTopology.POSTGRESQL));
        } catch (SQLException notAurora) {
            aurora.refused();
        }
    }

    private static PgSession openOne(Settings settings) throws SQLException {
        // The expensive one: a physical connect, the TLS handshake and the
        // login. Recorded around the whole of it, because that is the number
        // a pool's warm-up time is made of. See space.seclume.jfr.
        space.seclume.jfr.SeclumeEvents.ConnectionOpen event =
                space.seclume.jfr.Observed.beginConnect();
        PgSession opened = null;
        try {
            opened = connectAndLogIn(settings);
            space.seclume.internal.Transports.loggedIn(opened.transport());
            return opened;
        } catch (SQLException e) {
            // The login budget closed the connection: that is what happened,
            // not the read or write the close broke.
            throw space.seclume.internal.Transports.late(e);
        } finally {
            space.seclume.jfr.Observed.endConnect(event, "postgresql",
                    settings.host() + ":" + settings.port(), settings.database(),
                    opened == null ? null : opened.tlsDescription(), opened != null);
        }
    }

    private static PgSession connectAndLogIn(Settings settings) throws SQLException {
        PgChannel channel;
        try {
            channel = PgChannel.connect(settings.host(), settings.port(),
                    settings.connectTimeoutMillis());
        } catch (IOException | WireBuffer.Truncated e) {
            // Not brokenConnection: there is no channel yet to close, and a
            // server that cannot be reached is 08001 rather than 08006.
            throw new SQLNonTransientConnectionException(
                    "cannot reach " + settings.host() + ":" + settings.port(), "08001", e);
        }
        PgSession session = new PgSession(channel);
        session.setResultLimit(settings.resultLimit());
        session.settings = settings;
        // Null: nothing in the URL asks for this yet, so what decides is the
        // system property. See space.seclume.Flight for why that is where it
        // stands rather than in the settings record.
        channel.recordFlight(space.seclume.internal.FlightRecorder.from(null));
        try {
            session.negotiateTls(channel, settings);
            // The login alone, timed apart from the connect and the handshake:
            // a slow one here is the directory behind the database and nothing
            // this process did. See SeclumeEvents.Authentication.
            space.seclume.jfr.SeclumeEvents.Authentication login =
                    space.seclume.jfr.Observed.beginLogin();
            boolean loggedIn = false;
            try {
                session.startup(settings);
                loggedIn = true;
            } finally {
                space.seclume.jfr.Observed.endLogin(login, "postgresql",
                        settings.host() + ":" + settings.port(),
                        session.authenticationMethod(), loggedIn);
            }
            return session;
        } catch (SQLException | RuntimeException e) {
            channel.close();
            throw e;
        }
    }

    /**
     * Asks for TLS before anything else happens on the connection.
     *
     * <p>The order is not ours to choose: the login has to travel inside TLS,
     * so the switch happens before the startup message and after nothing.
     */
    private void negotiateTls(PgChannel channel, Settings settings) throws SQLException {
        TlsMode mode = settings.tls();
        if (mode == TlsMode.OFF) {
            return;
        }
        try {
            if (settings.directTls()) {
                // PostgreSQL 17's direct TLS: the handshake at once, no
                // SSLRequest before it and no round trip for its answer. The
                // server tells TLS for it from plain text by the ClientHello
                // and insists on ALPN "postgresql", so nothing else speaking
                // TLS on the port can be mistaken for it.
                channel.startTls(settings.host(), settings.port(), mode.verifies(),
                        settings.tlsStack(), settings.identity(), "postgresql");
                return;
            }
            if (!channel.requestTls()) {
                if (mode.demands()) {
                    throw new SQLNonTransientConnectionException(
                            "the server at " + settings.host() + ":" + settings.port()
                            + " does not offer TLS, and tls=" + mode.name().toLowerCase()
                            + " was asked for", "08001");
                }
                return;
            }
            channel.startTls(settings.host(), settings.port(), mode.verifies(),
                    settings.tlsStack(), settings.identity());
        } catch (IOException | WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException(
                    "TLS to " + settings.host() + ":" + settings.port() + " failed: "
                    + e.getMessage(), "08001", e);
        }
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

    /**
     * The JVM's default zone as PostgreSQL reads it. Java's {@code GMT+1}
     * means one hour east, POSIX's one hour west, so the sign flips - the same
     * translation pgjdbc makes.
     */
    static String sessionTimeZone() {
        String id = java.util.TimeZone.getDefault().getID();
        if (id.length() > 4 && id.startsWith("GMT")) {
            char sign = id.charAt(3);
            if (sign == '+') {
                return "GMT-" + id.substring(4);
            }
            if (sign == '-') {
                return "GMT+" + id.substring(4);
            }
        }
        return id;
    }

    /** The user this login went out as: the URL's, or a dynamic secret's own (Vault). */
    private String loginUser;

    /**
     * The protocol carries a statement as a string ended by a zero byte: one
     * inside it would end the statement there and make the rest the next
     * field of the message. Refused before a byte of the message is written -
     * the session stays as it was.
     */
    static void noNul(String sql) throws SQLException {
        if (sql != null && sql.indexOf('\0') >= 0) {
            throw new SQLException("the statement holds a NUL character, which PostgreSQL's "
                    + "protocol cannot carry inside a statement", "22023");
        }
    }

    /** A StartupMessage value ends at the first zero byte; one inside would start a parameter of its own. */
    static String startupValue(String what, String value) throws SQLException {
        if (value.indexOf('\0') >= 0) {
            throw new SQLException(what + " holds a zero byte, which would end it and add a "
                    + "startup parameter of its own", "08001");
        }
        return value;
    }

    private void startup(Settings settings) throws SQLException {
        // The server does not send the database back among its parameters, so
        // it is kept here - getCatalog() has to answer with something, and
        // guessing from the URL in the JDBC layer would be a second source of
        // truth for the same fact.
        this.database = settings.database();
        try {
            WireBuffer out = channel.beginUntagged();
            out.putInt(PgProtocol.VERSION_3);
            loginUser = space.seclume.secret.DynamicUser.loginUser(settings.user(),
                    settings.secret());
            out.putCString("user").putCString(startupValue("user", loginUser));
            out.putCString("database").putCString(startupValue("database", settings.database()));
            out.putCString("application_name").putCString(startupValue("applicationName", settings.applicationName()));
            out.putCString("client_encoding").putCString("UTF8");
            // Dates in ISO, whatever the role or database default: getString
            // passes the server's text on, and pgjdbc asks for ISO the same
            // way. Held to it below - see handleAsynchronous.
            out.putCString("DateStyle").putCString("ISO");
            if (settings.currentSchema() != null && !settings.currentSchema().isBlank()) {
                // pgjdbc's currentSchema, sent as it sends it: the search path
                // from the first statement on, and - being a startup value -
                // still the session's default after a pool's RESET ALL.
                out.putCString("search_path").putCString(
                        startupValue("currentSchema", settings.currentSchema()));
            }
            if (settings.options() != null && !settings.options().isBlank()) {
                // pgjdbc's options: -c name=value settings, applied by the
                // server as the session's own defaults - a pool's RESET ALL
                // keeps them. Sent before seclume's own values below, which
                // the server applies after the options and which so stay as
                // the driver reads the session.
                out.putCString("options").putCString(startupValue("options", settings.options()));
            }
            if (settings.replication()) {
                // A walsender for logical replication of this database: simple
                // queries and the replication commands - see PgReplicationStream.
                out.putCString("replication").putCString("database");
            }
            // The JVM's zone, as pgjdbc sends it: ::date, date_trunc and
            // timestamptz text then agree with the vendor driver.
            out.putCString("TimeZone").putCString(sessionTimeZone());
            // Every digit of a float in text: before PostgreSQL 12 the default
            // was 15 significant digits, so 1.0/3 came back as
            // 0.333333333333333 in text and as 0.3333333333333333 in binary.
            // 3 is what pgjdbc sends; from 12 on any positive value means the
            // shortest exact form, which is the default there anyway.
            out.putCString("extra_float_digits").putCString("3");
            out.putByte((byte) 0);
            channel.end();
            channel.flush();

            authenticate(settings);
            waitForReady();
        } catch (IOException | WireBuffer.Truncated e) {
            // 08001: the connection was being established, not lost in the
            // middle of work. Without a SQLState this failure is invisible to
            // everything that reacts to one - a host list would not move on to
            // the next server, which is exactly what a failed startup should
            // cause it to do.
            channel.close();
            throw new SQLNonTransientConnectionException(
                    "the connection failed during startup: " + e.getMessage(), "08001", e);
        }
    }

    /**
     * Runs the login, whichever method the server demands.
     *
     * <p>The {@link SecretScope} wraps the whole procedure: several methods
     * only need the password in the second step, and every reload would be a
     * second reach into the secret source.
     */
    private void authenticate(Settings settings) throws IOException, SQLException {
        try {
            authenticating(settings);
        } catch (IllegalStateException refused) {
            // Every refusal SCRAM can raise - a server nonce that is not ours,
            // an implausible iteration count, a server signature that does not
            // verify - used to leave here as an IllegalStateException, out of
            // a method whose signature promises SQLException. That is the
            // wrong shape for any failure and the wrong shape twice over for
            // this one: "the server could not prove that it knows the
            // password" is not a mishap, it is the driver saying the far end
            // may not be the database. An application catches SQLException;
            // what went past it here was the one exception it most needed to
            // see. Found by the login fuzz corpus on 23.09.2026.
            throw new java.sql.SQLInvalidAuthorizationSpecException(
                    "the authentication exchange was refused: " + refused.getMessage(),
                    "28000", refused);
        }
    }

    /**
     * The login, from the startup message to AuthenticationOk. The login ends
     * at AuthenticationOk and nowhere else - every check hangs on it: the
     * SCRAM server signature, requireAuth, GSSAPI's mutual authentication. A
     * second way out - a ReadyForQuery or an error read as the end - is a way
     * round all of them, and was one (audit, finding 8).
     */
    private void authenticating(Settings settings) throws IOException, SQLException {
        space.seclume.internal.Gssapi.Context gss = null;
        try (SecretScope secret = SecretScope.fromProvider(settings.secret());
             ScramSha256 scram = new ScramSha256()) {
            boolean scramStarted = false;
            boolean scramServerProved = false;
            boolean oauthStarted = false;
            boolean asked = false;
            // Set once the password itself went out: what the server says after
            // that may repeat it - "password authentication failed for ..." -
            // and is masked in native memory before any of it becomes text.
            boolean passwordSent = false;
            while (true) {
                byte tag = channel.nextMessage();
                WireBuffer in = channel.message();
                if (passwordSent && (tag == PgProtocol.ERROR_RESPONSE
                        || tag == PgProtocol.NOTICE_RESPONSE)) {
                    space.seclume.internal.EchoMask.mask(
                            in.segment().asSlice(in.position(), in.limit() - in.position()),
                            in.limit() - in.position(), secret.secret(), secret.length());
                }
                if (tag == PgProtocol.ERROR_RESPONSE) {
                    throw readError();
                }
                if (tag != PgProtocol.AUTHENTICATION) {
                    if (tag == PgProtocol.READY_FOR_QUERY) {
                        // The login ends with AuthenticationOk and nothing else:
                        // every check below (requireAuth, SCRAM's server proof,
                        // Kerberos' mutual authentication) hangs on it.
                        throw new java.sql.SQLInvalidAuthorizationSpecException(
                                "the server sent ReadyForQuery before AuthenticationOk - "
                                + "refused as a server that skipped the login", "28000");
                    }
                    // ParameterStatus and friends may already arrive here.
                    handleAsynchronous(tag);
                    continue;
                }
                int code = in.getInt();
                boolean kerberos = code == PgProtocol.AUTH_GSS || code == PgProtocol.AUTH_GSS_CONTINUE;
                if (code != PgProtocol.AUTH_OK && !kerberos
                        && NoSecretProvider.isNone(settings.secret())) {
                    throw new java.sql.SQLInvalidAuthorizationSpecException(
                            "the server asks for a password (authentication request " + code
                            + "), but this connection has provider=none - it was meant to log "
                            + "in by client certificate alone. pg_hba.conf has to say 'cert' "
                            + "for this user and address; nothing was sent", "28000");
                }
                switch (code) {
                    case PgProtocol.AUTH_OK -> {
                        channel.endMessage();
                        if (!asked) {
                            settings.requireAuth().check("none");
                        }
                        // An OK is only as good as the exchange before it. A
                        // server that skips SCRAM's final message never proved
                        // it knows the password (and skips channel binding with
                        // it), and one that skips Kerberos's reply never proved
                        // it is the service the ticket was for. Either would
                        // otherwise be let in (found in review, 25.09.2026).
                        if (scramStarted && !scramServerProved) {
                            throw new java.sql.SQLInvalidAuthorizationSpecException(
                                    "the server accepted the SCRAM login without its final "
                                    + "message, so it never proved it knows the password - "
                                    + "refused as a server that may not be the database",
                                    "28000");
                        }
                        if (gss != null && !gss.complete()) {
                            throw new java.sql.SQLInvalidAuthorizationSpecException(
                                    "the server accepted the Kerberos login before mutual "
                                    + "authentication was complete - refused as a server that "
                                    + "may not be the service the ticket was for", "28000");
                        }
                        if (settings.identity() != null
                                && NoSecretProvider.isNone(settings.secret())) {
                            // Nothing was asked and no password exists: the
                            // certificate is what let this session in. (With
                            // a password configured, an unasked login is
                            // trust, whatever certificate went along.)
                            authenticationMethod = "cert";
                        }
                        return;
                    }
                    case PgProtocol.AUTH_CLEARTEXT -> {
                        settings.requireAuth().check("password");
                        refuseUnlessAuthenticated(settings, "the password itself (password "
                                + "authentication: pg_hba.conf's password, ldap, pam or radius)");
                        asked = true;
                        authenticationMethod = "password";
                        channel.endMessage();
                        sendPassword(secret.secret());
                        passwordSent = true;
                        // password, ldap, pam, radius - and RDS IAM - are checked
                        // elsewhere, and that can be slow: see awaitingVerdict.
                        space.seclume.internal.Transports.awaitingVerdict(channel.transport());
                    }
                    case PgProtocol.AUTH_MD5 -> {
                        settings.requireAuth().check("md5");
                        // md5(md5(password || user) || salt), for a salt the
                        // server chose: a server in the middle of unverified
                        // TLS takes it and guesses against a fast hash.
                        if (!settings.allowLegacyHashOverUnverifiedTls()) {
                            refuseUnlessAuthenticated(settings, "md5, whose answer a server in "
                                    + "the middle can take and guess the password against "
                                    + "(allowLegacyHashOverUnverifiedTls=true allows it anyway)");
                        }
                        asked = true;
                        authenticationMethod = "md5";
                        MemorySegment salt = in.slice(in.position(), 4);
                        sendMd5(loginUser, secret.secret(), salt);
                        channel.endMessage();
                    }
                    case PgProtocol.AUTH_SASL -> {
                        String mechanism = chooseMechanism(in, scram, settings);
                        settings.requireAuth().check(OAUTHBEARER.equals(mechanism) ? "oauth"
                                : "scram-sha-256");
                        asked = true;
                        authenticationMethod = mechanism.toLowerCase(java.util.Locale.ROOT);
                        channel.endMessage();
                        if (OAUTHBEARER.equals(mechanism)) {
                            sendBearerToken(secret);
                            oauthStarted = true;
                        } else {
                            startScram(scram, mechanism);
                            scramStarted = true;
                        }
                    }
                    case PgProtocol.AUTH_SASL_CONTINUE -> {
                        if (oauthStarted) {
                            // The token was refused; the server says why in
                            // JSON (RFC 7628) and waits for the one-byte
                            // acknowledgement before it sends the error.
                            channel.endMessage();
                            WireBuffer out = channel.begin(PgProtocol.PASSWORD);
                            out.putByte((byte) 0x01);
                            channel.end();
                            channel.flush();
                            continue;
                        }
                        if (!scramStarted) {
                            throw protocolError("the server continued a SASL exchange "
                                    + "that never started");
                        }
                        continueScram(scram, secret.secret());
                    }
                    case PgProtocol.AUTH_SASL_FINAL -> {
                        if (!scramStarted) {
                            throw protocolError("the server finished a SASL exchange that "
                                    + "was not SCRAM");
                        }
                        int length = channel.messageRemaining();
                        scram.verifyServerFinal(in.segment(), in.position(), length);
                        scramServerProved = true;
                        channel.endMessage();
                    }
                    case PgProtocol.AUTH_GSS -> {
                        // Kerberos: the ticket is the operating system's, in its
                        // credential cache - nothing secret passes through here.
                        channel.endMessage();
                        settings.requireAuth().check("gss");
                        asked = true;
                        if (!space.seclume.internal.Gssapi.available()) {
                            throw new SQLException("this server asks for Kerberos (GSSAPI), "
                                    + "which seclume speaks through the system's GSSAPI library "
                                    + "on Linux (libgssapi_krb5) and through SSPI on Windows - "
                                    + "neither is there on this platform", "28000");
                        }
                        authenticationMethod = "gss";
                        gss = kerberos(space.seclume.internal.Gssapi.initiate("postgres",
                                settings.host()), null, 0, 0);
                    }
                    case PgProtocol.AUTH_GSS_CONTINUE -> {
                        if (gss == null) {
                            throw protocolError("the server continued a GSSAPI exchange "
                                    + "that never started");
                        }
                        kerberos(gss, in.segment(), in.position(), channel.messageRemaining());
                        channel.endMessage();
                    }
                    case PgProtocol.AUTH_SSPI, PgProtocol.AUTH_KERBEROS_V5 -> {
                        if (code == PgProtocol.AUTH_SSPI) {
                            settings.requireAuth().check("sspi");
                        }
                        throw new SQLException(
                                    "this server asks for " + (code == PgProtocol.AUTH_SSPI
                                    ? "SSPI" : "Kerberos V5 (the pre-GSSAPI kind)")
                                    + " authentication, which seclume does not speak - "
                                    + "GSSAPI ('gss' in pg_hba.conf) it does", "28000");
                    }
                    default -> throw new SQLException(
                            "unknown authentication request " + code, "28000");
                }
            }
        } catch (IllegalStateException kerberosRefused) {
            if (gss == null) {
                throw kerberosRefused;
            }
            throw new java.sql.SQLInvalidAuthorizationSpecException("the Kerberos login did "
                    + "not succeed: " + kerberosRefused.getMessage(), "28000", kerberosRefused);
        } finally {
            if (gss != null) {
                gss.close();
            }
        }
    }

    /** One GSSAPI step: the server's token in, ours out - when there is one to send. */
    private space.seclume.internal.Gssapi.Context kerberos(
            space.seclume.internal.Gssapi.Context gss, MemorySegment token, long at, int length)
            throws IOException {
        byte[] next = gss.step(token, at, length);
        if (next.length > 0) {
            WireBuffer out = channel.begin(PgProtocol.PASSWORD);
            out.putBytes(MemorySegment.ofArray(next), 0, next.length);
            channel.end();
            channel.flush();
        }
        return gss;
    }

    /**
     * A credential that works for whoever receives it - the password itself -
     * goes only to a server that has proved who it is: tls=verify-full, or
     * the pinned key. Under the default tls=prefer, TLS that checks nothing,
     * a server in the middle asked for the password and got it; so did one
     * that answered the SSLRequest with "no".
     */
    private void refuseUnlessAuthenticated(Settings settings, String what)
            throws java.sql.SQLInvalidAuthorizationSpecException {
        boolean encrypted = channel.tlsDescription() != null;
        if (encrypted && (settings.tls().verifies()
                || space.seclume.internal.TrustChoice.pinned())) {
            return;
        }
        throw new java.sql.SQLInvalidAuthorizationSpecException(
                "the server asks for " + what + ", which may only go to a server whose "
                + "certificate was checked - this connection "
                + (encrypted ? "does not check it (tls=" + settings.tls().name()
                        .toLowerCase(java.util.Locale.ROOT).replace('_', '-') + ")"
                    : "is not encrypted")
                + ". Use tls=verify-full (with tlsRootCert for your own CA) or tlsPin, or have "
                + "the server ask for scram-sha-256; nothing was sent", "28000");
    }

    private void sendPassword(MemorySegment password) throws IOException {
        WireBuffer out = channel.begin(PgProtocol.PASSWORD);
        out.putBytes(password);
        out.putByte((byte) 0);
        channel.end();
        channel.flush();
    }

    private void sendMd5(String user, MemorySegment password, MemorySegment salt)
            throws IOException {
        try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
            byte[] userBytes = user.getBytes(StandardCharsets.UTF_8); // seclume-allow: the user name is configuration, not a secret
            MemorySegment userSegment = arena.allocate(userBytes.length);
            MemorySegment.copy(MemorySegment.ofArray(userBytes), 0, userSegment, 0,
                    userBytes.length);
            MemorySegment response = arena.allocate(Md5Password.RESPONSE_LENGTH);
            try {
                int length = Md5Password.response(password, userSegment, salt, response);
                WireBuffer out = channel.begin(PgProtocol.PASSWORD);
                out.putBytes(response, 0, length);
                channel.end();
                channel.flush();
            } finally {
                response.fill((byte) 0);
            }
        }
    }

    /**
     * Picks the mechanism and tells the exchange what to say about channel
     * binding.
     *
     * <p>Three cases, and the middle one is the interesting one:
     *
     * <ul>
     *   <li>encrypted and PLUS offered - bind to this connection's
     *       certificate;</li>
     *   <li>encrypted and PLUS <b>not</b> offered - plain SCRAM, but the GS2
     *       header says {@code y}: „I can do this, you did not offer it". A
     *       server that can do it sees the contradiction and refuses, which is
     *       what catches somebody who stripped the PLUS from the list on the
     *       way;</li>
     *   <li>not encrypted - {@code n}, because there is nothing to bind
     *       to.</li>
     * </ul>
     */
    private String chooseMechanism(WireBuffer in, ScramSha256 scram, Settings settings)
            throws SQLException {
        List<String> mechanisms = new ArrayList<>();
        while (channel.messageRemaining() > 0) {
            int length = in.cStringLength();
            if (length == 0) {
                break;
            }
            mechanisms.add(in.readCString());
        }
        if (!mechanisms.contains("SCRAM-SHA-256")
                && !mechanisms.contains("SCRAM-SHA-256-PLUS")) {
            if (mechanisms.contains(OAUTHBEARER)) {
                // A bearer token works for whoever holds it, and unlike SCRAM
                // nothing in it is bound to this connection - so it goes only
                // to a server that has proved who it is: verify-full, or the
                // pinned key. tls=require encrypts but would hand the token to
                // anybody in the middle (found in review, 25.09.2026).
                boolean authenticated = channel.tlsDescription() != null
                        && (settings.tls() == TlsMode.VERIFY_FULL
                            || space.seclume.internal.TrustChoice.pinned());
                if (!authenticated) {
                    throw new java.sql.SQLInvalidAuthorizationSpecException(
                            "the server asks for an OAuth token (OAUTHBEARER), which may only "
                            + "go to a server whose certificate was checked - this connection "
                            + (channel.tlsDescription() == null ? "is not encrypted"
                               : "does not check it (tls=" + settings.tls().name()
                                 .toLowerCase(java.util.Locale.ROOT).replace('_', '-') + ")")
                            + ". Use tls=verify-full or tlsPin; nothing was sent", "28000");
                }
                return OAUTHBEARER;
            }
            throw new SQLException(
                    "the server offers " + mechanisms + ", but seclume speaks SCRAM-SHA-256, "
                    + "SCRAM-SHA-256-PLUS and OAUTHBEARER", "28000");
        }
        if (channel.tlsDescription() == null) {
            return "SCRAM-SHA-256";
        }
        if (!mechanisms.contains("SCRAM-SHA-256-PLUS")) {
            scram.channelBindingNotOffered();
            return "SCRAM-SHA-256";
        }
        try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
            MemorySegment fingerprint =
                    arena.allocate(space.seclume.internal.ChannelBinding.MAX_LENGTH);
            int length = space.seclume.internal.ChannelBinding.endPoint(
                    channel.peerCertificate(), fingerprint);
            scram.useChannelBinding(fingerprint, length);
            return "SCRAM-SHA-256-PLUS";
        } catch (IOException | IllegalArgumentException e) {
            throw new SQLException(
                    "the server offers channel binding, but seclume cannot compute it for "
                    + "this connection: " + e.getMessage(), "28000", e);
        }
    }

    /**
     * What the login said about channel binding - {@code used},
     * {@code supported-not-offered} or {@code not-possible}.
     *
     * <p>A name and not the enum, because the enum lives in a package this
     * module does not export and the answer belongs in a log line anyway.
     */
    public String channelBinding() {
        return channelBinding.name().toLowerCase(java.util.Locale.ROOT).replace('_', '-');
    }

    private ScramSha256.Binding channelBinding = ScramSha256.Binding.NOT_POSSIBLE;

    /** PostgreSQL 18's OAuth login (SASL, RFC 7628). */
    private static final String OAUTHBEARER = "OAUTHBEARER";
    private static final String BEARER_PREFIX = "n,,auth=Bearer ";

    /**
     * The OAUTHBEARER client response: {@code n,,^Aauth=Bearer <token>^A^A}.
     * The token is the provider's secret - an Azure managed identity's, the
     * GCP metadata server's, a file's - and goes from its scope straight into
     * the send buffer, as a password does.
     */
    private void sendBearerToken(SecretScope token) throws IOException {
        WireBuffer out = channel.begin(PgProtocol.PASSWORD);
        out.putCString(OAUTHBEARER);
        out.putInt(BEARER_PREFIX.length() + token.length() + 2);
        for (int i = 0; i < BEARER_PREFIX.length(); i++) {
            out.putByte((byte) BEARER_PREFIX.charAt(i));
        }
        out.putBytes(token.secret(), 0, token.length());
        out.putByte((byte) 0x01);
        out.putByte((byte) 0x01);
        channel.end();
        channel.flush();
    }

    private void startScram(ScramSha256 scram, String mechanism) throws IOException {
        try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
            MemorySegment first = arena.allocate(256);
            int length = scram.clientFirst(first);
            this.channelBinding = scram.binding();
            WireBuffer out = channel.begin(PgProtocol.PASSWORD);
            out.putCString(mechanism);
            out.putInt(length);
            out.putBytes(first, 0, length);
            channel.end();
            channel.flush();
        }
    }

    private void continueScram(ScramSha256 scram, MemorySegment password)
            throws IOException {
        WireBuffer in = channel.message();
        int length = channel.messageRemaining();
        scram.serverFirst(in.segment(), in.position(), length);
        channel.endMessage();

        try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
            MemorySegment message = arena.allocate(512);
            try {
                int written = scram.clientFinal(message, password);
                WireBuffer out = channel.begin(PgProtocol.PASSWORD);
                out.putBytes(message, 0, written);
                channel.end();
                channel.flush();
            } finally {
                message.fill((byte) 0);
            }
        }
    }

    /** Reads up to the ReadyForQuery - after that the session is usable. */
    private void waitForReady() throws IOException, SQLException {
        while (true) {
            byte tag = channel.nextMessage();
            if (tag == PgProtocol.READY_FOR_QUERY) {
                ready();
                channel.endMessage();
                return;
            }
            if (tag == PgProtocol.ERROR_RESPONSE) {
                throw readError();
            }
            handleAsynchronous(tag);
        }
    }

    /**
     * Runs a statement in the simple protocol.
     *
     * <p>Without parameters and without preparation - for everything the driver
     * issues itself ({@code SET}, {@code BEGIN}) and for callers who want
     * exactly that. Parameters belong in the extended protocol; otherwise they
     * would have to be built into the text, and that is the road to SQL
     * injection.
     */
    public void simpleQuery(String sql, RowHandler handler) throws SQLException {
        simpleQuery(sql, handler, false);
    }

    /**
     * An application's statement in the simple protocol: in a transaction,
     * autosave sets its savepoint first, in the same write.
     */
    public void statementQuery(String sql, RowHandler handler) throws SQLException {
        simpleQuery(sql, handler, true);
    }

    private void simpleQuery(String sql, RowHandler handler, boolean application)
            throws SQLException {
        noNul(sql);
        // Anything that really needs an answer sends the block first - that
        // is the promise of the pipeline: it saves round trips nobody waited
        // for, never a value somebody asked for.
        flushPipeline();

        try {
            beforeStatement();
            boolean save = application && autosave != Autosave.NEVER && transactionStatus == 'T';
            if (save) {
                command(PgProtocol.QUERY).putCString("SAVEPOINT " + AUTOSAVE_SAVEPOINT);
                channel.end();
            }
            WireBuffer out = command(PgProtocol.QUERY);
            out.putCString(sql);
            channel.end();
            boolean asked = application && askWithIt();
            channel.flush();
            saved = false;
            if (save) {
                // Its own answer, ahead of the statement's. Failed, there is
                // no savepoint - and the statement behind it ran in an
                // aborted transaction, which its own answer says.
                try {
                    runUntilReady(null);
                    saved = true;
                } catch (SQLException notSet) {
                    // the statement's answer below carries the state
                }
            }
            // The columns are this statement's to describe, and a statement
            // without rows sends no RowDescription to overwrite the last
            // one. Left standing, the "select 1" a pool validates with made
            // the next plain "delete" look like a query that returned rows -
            // and executeUpdate refused it. Found by the Spring JDBC suite.
            fields = List.of();

            SQLException failure = null;
            // In the simple protocol every result that has rows describes
            // them first. A row before that was read against the columns of
            // nothing - or of the statement before, in a multi-statement
            // string.
            boolean described = false;
            while (true) {
                byte tag = channel.nextMessage();
                switch (tag) {
                    case PgProtocol.ROW_DESCRIPTION -> {
                        readRowDescription();
                        described = true;
                        if (handler != null && failure == null) {
                            try {
                                handler.described();
                            } catch (SQLException e) {
                                failure = e;
                            }
                        }
                    }
                    case PgProtocol.DATA_ROW -> {
                        if (!described) {
                            throw WireBuffer.malformed("a DataRow with no RowDescription before it");
                        }
                        Row row = readDataRow();
                        if (handler != null && failure == null) {
                            // A handler that refuses the row - a result limit,
                            // say - must not leave the rest of the answer on
                            // the wire: the session would be out of step with
                            // the server from then on. So the reading goes on
                            // and the failure waits for the end.
                            try {
                                handler.row(row);
                            } catch (SQLException e) {
                                failure = e;
                            }
                        }
                        channel.endMessage();
                    }
                    case PgProtocol.COMMAND_COMPLETE -> {
                        lastCommandTag = commandComplete();
                        described = false;
                        channel.endMessage();
                        if (handler != null && failure == null) {
                            try {
                                handler.completed(lastCommandTag);
                            } catch (SQLException e) {
                                failure = e;
                            }
                        }
                    }
                    case PgProtocol.EMPTY_QUERY -> channel.endMessage();
                    case PgProtocol.COPY_IN_RESPONSE -> {
                        // It waits for data; left waiting, both sides did, for ever.
                        channel.endMessage();
                        refuseCopy("it was run as an ordinary statement");
                        if (failure == null) {
                            failure = notACopy();
                        }
                    }
                    case PgProtocol.COPY_OUT_RESPONSE -> {
                        channel.endMessage();
                        if (failure == null) {
                            failure = notACopy();
                        }
                    }
                    case PgProtocol.COPY_DATA, PgProtocol.COPY_DONE -> channel.endMessage();
                    case PgProtocol.COPY_BOTH_RESPONSE -> throw unaskedCopyBoth();
                    case PgProtocol.ERROR_RESPONSE -> {
                        SQLException error = readError();
                        // After an error a ReadyForQuery still follows;
                        // breaking off here leaves the session in the dark.
                        if (failure == null) {
                            failure = error;
                        }
                    }
                    case PgProtocol.READY_FOR_QUERY -> {
                        ready();
                        channel.endMessage();
                        settleParses();
                        if (asked) {
                            failure = hearBehind(failure);
                        }
                        if (failure != null) {
                            throw failure;
                        }
                        return;
                    }
                    default -> handleAsynchronous(tag);
                }
            }
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while running a statement", e);
        }
    }

    // ---- COPY -----------------------------------------------------------

    /** For a {@code COPY} that is run as if it were a statement like any other. */
    public static SQLException notACopy() {
        return new SQLException("COPY ... FROM STDIN and TO STDOUT need a stream of data - use "
                + "connection.unwrap(PgConnection.class).copyIn or copyOut", "0A000");
    }

    /** Ends a COPY the server has started and this side has nothing for. */
    private void refuseCopy(String why) throws IOException {
        WireBuffer fail = channel.begin(PgProtocol.COPY_FAIL);
        fail.putCString(why);
        channel.end();
        channel.flush();
    }

    /**
     * What is no answer of a statement run in a group: a message the server sends on its own -
     * or a COPY, which was counted as a statement that did its work and changed nothing.
     *
     * @return the failure, or null
     */
    private SQLException copyAmongExecutions(byte tag) throws IOException, SQLException {
        switch (tag) {
            case PgProtocol.COPY_OUT_RESPONSE -> {
                channel.endMessage();
                return notACopy();
            }
            case PgProtocol.COPY_DATA, PgProtocol.COPY_DONE -> channel.endMessage();
            case PgProtocol.COPY_IN_RESPONSE -> {
                channel.endMessage();
                refuseCopy("it was run in a batch");
                command(PgProtocol.SYNC);        // it passed over the one that ended the group
                channel.end();
                channel.flush();
                return notACopy();
            }
            default -> handleAsynchronous(tag);
        }
        return null;
    }

    /** What stopped the caller's stream, once the server's answer has been read to its end. */
    private static SQLException streamFailed(String doing, Throwable failed) {
        if (failed instanceof RuntimeException own) {
            throw own;                      // the caller's, and the session is in step
        }
        if (failed instanceof Error own) {
            throw own;
        }
        return new SQLException(doing + failed.getMessage(), "58030", failed);
    }

    /** How much of the caller's stream goes into one CopyData message. */
    private static final int COPY_CHUNK = 64 * 1024;

    /**
     * {@code COPY ... FROM STDIN}: the rows come from {@code data}, as the
     * statement's format says (text, csv or binary), streamed in chunks - the
     * whole input is never held.
     *
     * <p>A failure reading {@code data} is sent to the server as CopyFail, so
     * the statement is rolled back there and the session stays in step; the
     * reading failure is what the caller gets.
     *
     * @return the rows the server says it copied
     */
    public long copyIn(String sql, java.io.InputStream data) throws SQLException {
        noNul(sql);
        flushPipeline();
        Throwable reading = null;
        try {
            // What waits is settled first, in a round trip of its own: behind a setting that
            // failed, the COPY would still run and wait for data nobody sends.
            flushPending();
            WireBuffer out = command(PgProtocol.QUERY);
            out.putCString(sql);
            channel.end();
            channel.flush();
            fields = List.of();
            SQLException failure = null;
            while (true) {
                byte tag = channel.nextMessage();
                switch (tag) {
                    case PgProtocol.COPY_IN_RESPONSE -> {
                        channel.endMessage();
                        reading = streamIn(data);
                    }
                    case PgProtocol.COPY_OUT_RESPONSE -> {
                        // Thrown here, the rows the server streams next were read by
                        // whoever called next (review, 15.12.2026): they are read to the
                        // end and dropped, and the failure is thrown at ReadyForQuery.
                        channel.endMessage();
                        if (failure == null) {
                            failure = new SQLException("copyIn was given a COPY ... TO "
                                    + "statement - use copyOut", "42601");
                        }
                    }
                    case PgProtocol.COPY_DATA, PgProtocol.COPY_DONE -> channel.endMessage();
                    case PgProtocol.COPY_BOTH_RESPONSE -> throw unaskedCopyBoth();
                    case PgProtocol.COMMAND_COMPLETE -> {
                        lastCommandTag = commandComplete();
                        channel.endMessage();
                    }
                    case PgProtocol.ERROR_RESPONSE -> {
                        SQLException error = readError();
                        if (failure == null) {
                            failure = error;
                        }
                    }
                    case PgProtocol.READY_FOR_QUERY -> {
                        ready();
                        channel.endMessage();
                        settleParses();
                        if (reading != null) {
                            throw streamFailed("reading the data for COPY failed - nothing "
                                    + "was copied: ", reading);
                        }
                        if (failure != null) {
                            throw failure;
                        }
                        return copiedRows();
                    }
                    default -> handleAsynchronous(tag);
                }
            }
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke during COPY", e);
        }
    }

    /**
     * CopyBoth - replication - is a conversation this session does not hold: the server waits
     * for data in both directions until the connection ends. Closed, rather than read on.
     */
    private SQLException unaskedCopyBoth() {
        channel.close();
        return new SQLException("the statement started a COPY BOTH (replication), which "
                + "copyIn and copyOut do not speak - the connection is closed", "08006");
    }

    /**
     * Sends the caller's stream as CopyData, then CopyDone - or CopyFail when
     * the stream could not be read. What stopped it is returned, whatever it was: thrown
     * from here, it left the server waiting for the rest.
     */
    private Throwable streamIn(java.io.InputStream data) throws IOException {
        byte[] chunk = new byte[COPY_CHUNK]; // seclume-allow: the caller's bulk data, not a secret
        java.lang.foreign.MemorySegment view = java.lang.foreign.MemorySegment.ofArray(chunk);
        while (true) {
            int read;
            loading = true;
            try {
                read = data.read(chunk);
            } catch (Throwable failed) {
                refuseCopy("the client could not read its data: "
                        + failed.getClass().getSimpleName());
                return failed;
            } finally {
                loading = false;
            }
            if (read < 0) {
                break;
            }
            if (read > 0) {
                WireBuffer out = channel.begin(PgProtocol.COPY_DATA);
                out.putBytes(view, 0, read);
                channel.end();
                channel.flush();
            }
        }
        channel.begin(PgProtocol.COPY_DONE);
        channel.end();
        channel.flush();
        return null;
    }

    /**
     * {@code COPY ... TO STDOUT}: the rows go to {@code sink} as the server
     * sends them. A failure writing to the sink does not stop the reading -
     * the rest of the answer is still on the wire and the session has to get
     * past it - and is what the caller gets at the end.
     *
     * @return the rows the server says it copied
     */
    public long copyOut(String sql, java.io.OutputStream sink) throws SQLException {
        noNul(sql);
        flushPipeline();
        Throwable writing = null;
        try {
            // What waits is settled first, in a round trip of its own: behind a setting that
            // failed, the COPY would still run and wait for data nobody sends.
            flushPending();
            WireBuffer out = command(PgProtocol.QUERY);
            out.putCString(sql);
            channel.end();
            channel.flush();
            fields = List.of();
            SQLException failure = null;
            byte[] chunk = new byte[0]; // seclume-allow: the caller's bulk data, not a secret
            while (true) {
                byte tag = channel.nextMessage();
                switch (tag) {
                    case PgProtocol.COPY_OUT_RESPONSE, PgProtocol.COPY_DONE ->
                            channel.endMessage();
                    case PgProtocol.COPY_DATA -> {
                        int length = channel.messageRemaining();
                        if (writing == null) {
                            if (chunk.length < length) {
                                chunk = new byte[Math.max(length, 8192)]; // seclume-allow: the caller's bulk data, not a secret
                            }
                            WireBuffer in = channel.message();
                            java.lang.foreign.MemorySegment.copy(in.segment(), in.position(),
                                    java.lang.foreign.MemorySegment.ofArray(chunk), 0, length);
                            loading = true;
                            try {
                                sink.write(chunk, 0, length);
                            } catch (Throwable failed) {
                                writing = failed;
                            } finally {
                                loading = false;
                            }
                        }
                        channel.endMessage();
                    }
                    case PgProtocol.COPY_BOTH_RESPONSE -> throw unaskedCopyBoth();
                    case PgProtocol.COPY_IN_RESPONSE -> {
                        channel.endMessage();
                        WireBuffer fail = command(PgProtocol.COPY_FAIL);
                        fail.putCString("copyOut was given a COPY ... FROM statement");
                        channel.end();
                        channel.flush();
                        if (failure == null) {
                            failure = new SQLException("copyOut was given a COPY ... FROM "
                                    + "statement - use copyIn", "42601");
                        }
                    }
                    case PgProtocol.COMMAND_COMPLETE -> {
                        lastCommandTag = commandComplete();
                        channel.endMessage();
                    }
                    case PgProtocol.ERROR_RESPONSE -> {
                        SQLException error = readError();
                        if (failure == null) {
                            failure = error;
                        }
                    }
                    case PgProtocol.READY_FOR_QUERY -> {
                        ready();
                        channel.endMessage();
                        settleParses();
                        if (failure != null) {
                            throw failure;
                        }
                        if (writing != null) {
                            throw streamFailed("writing the COPY output failed: ", writing);
                        }
                        return copiedRows();
                    }
                    default -> handleAsynchronous(tag);
                }
            }
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke during COPY", e);
        }
    }

    /** The count in the last command tag, {@code COPY 42}. */
    private long copiedRows() {
        String tag = lastCommandTag;
        if (tag != null && tag.startsWith("COPY ")) {
            try {
                return Long.parseLong(tag.substring(5).trim());
            } catch (NumberFormatException ignored) {
                // a server that does not count - none known
            }
        }
        return -1;
    }

    // ---- extended protocol -----------------------------------------------

    /**
     * Announces a prepared plan; it is parsed with its first execution.
     *
     * <p>{@code Parse} on its own is a round trip, and the server has nothing
     * to say about it that the first execution would not carry anyway. Sent
     * together with {@code Bind} and {@code Execute} it costs nothing - and
     * that halves what the first use of a prepared statement costs, which is
     * the normal case wherever a pool hands out fresh connections.
     */
    public void parseLater(String name, String sql) throws SQLException {
        parseLater(name, sql, NO_TYPES);
    }

    /** @param types the type of each parameter as an oid, 0 where the server is to say */
    public void parseLater(String name, String sql, int[] types) throws SQLException {
        noNul(sql);
        if (!defer) {
            fields = parse(name, sql, types);
            return;
        }
        pendingParses.put(name, new Announced(sql, types));
    }

    /**
     * Parses sent and not yet confirmed by ParseComplete, oldest first.
     *
     * <p>Sending a Parse is not having a plan. When it fails - a table that
     * does not exist yet is enough - the server has no statement of that
     * name, and every later Bind against it fails with "prepared statement
     * does not exist", on and on, because the driver thought the Parse done.
     * Liquibase met it: it asks for its lock table before creating it, and
     * the statement stayed broken after the table was there.
     */
    private final java.util.ArrayDeque<InFlightParse> unconfirmedParses =
            new java.util.ArrayDeque<>();

    private record InFlightParse(String name, Announced statement) {
    }

    /** At ReadyForQuery every Parse still unconfirmed was skipped or failed. */
    private void settleParses() {
        while (!unconfirmedParses.isEmpty()) {
            InFlightParse unconfirmed = unconfirmedParses.poll();
            pendingParses.putIfAbsent(unconfirmed.name(), unconfirmed.statement());
        }
    }

    private void writeDescribe(String statement) throws SQLException {
        WireBuffer out = command(PgProtocol.DESCRIBE);
        out.putByte((byte) 'S');
        out.putCString(statement);
        channel.end();
    }

    /** Whether this statement's plan is announced but not yet parsed. */
    public boolean hasPendingParse(String name) {
        return pendingParses.containsKey(name);
    }

    /**
     * The Parse of the statement about to run - if it is still owed - and no other.
     *
     * @return whether it was owed
     */
    private boolean writePendingParse(String statement) throws SQLException {
        Announced owed = pendingParses.remove(statement);
        if (owed == null) {
            return false;
        }
        // The previous borrow's reset has its own ReadyForQuery.
        settleDiscard();
        unconfirmedParses.add(new InFlightParse(statement, owed));
        WireBuffer out = command(PgProtocol.PARSE);
        out.putCString(statement);
        out.putCString(owed.sql());
        putTypes(out, owed.types());
        channel.end();
        writeDescribe(statement);

        // No Sync of its own. PostgreSQL flushes its output at every Sync, so
        // a second one turns what the driver sends in a single write into two
        // or three separate answers on the wire - measured as three socket
        // reads for the first use of a statement where one is enough, some
        // thirty microseconds on a loopback connection. The Sync that closes
        // the caller's own block covers these answers too: ParseComplete,
        // ParameterDescription and RowDescription all pass through
        // runUntilReady on their way to it.
        //
        // It is also the better behaviour on failure. With two Syncs a broken
        // statement is reported twice - once for the Parse, then again for a
        // Bind against a statement that was never created. With one, the
        // server skips to the Sync and the caller gets the one error that
        // actually happened.
        return true;
    }

    /** The types a Parse names; none at all where every one is left to the server. */
    private static void putTypes(WireBuffer out, int[] types) {
        int named = types.length;
        while (named > 0 && types[named - 1] == 0) {
            named--;
        }
        out.putShort((short) named);
        for (int i = 0; i < named; i++) {
            out.putInt(types[i]);
        }
    }

    /**
     * Parses now and answers what the statement will return.
     *
     * <p>A named plan stays in the session until {@link #closeStatement(String)}.
     * That is where the gain over the simple protocol lies: the server parses
     * and plans once, not on every execution. Whoever does not need the answer
     * right away uses {@link #parseLater} and pays nothing for it.
     *
     * @return the columns the statement returns - empty for INSERT/UPDATE
     */
    public List<Field> parse(String name, String sql) throws SQLException {
        return parse(name, sql, NO_TYPES);
    }

    /** The same with the types of the parameters, as {@link #parseLater(String, String, int[])}. */
    public List<Field> parse(String name, String sql, int[] types) throws SQLException {
        noNul(sql);
        flushPipeline();
        beforeStatement();
        pendingParses.remove(name);           // parsed now; nothing is owed any more
        try {
            WireBuffer out = command(PgProtocol.PARSE);
            out.putCString(name);
            out.putCString(sql);
            putTypes(out, types);
            channel.end();

            writeDescribe(name);
            command(PgProtocol.SYNC);
            channel.end();
            channel.flush();

            fields = List.of();
            runUntilReady(null);
            return fields;
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while preparing a statement", e);
        }
    }

    /**
     * Runs a prepared statement, asking the server to describe the result.
     *
     * @param maxRows 0 = all rows; otherwise the server stops after that many
     */
    public void bindAndExecute(String statement, PgParameters parameters, int maxRows,
                               RowHandler handler) throws SQLException {
        bindAndExecute(statement, parameters, maxRows, handler, null);
    }

    /**
     * Runs a prepared statement whose result shape is already known.
     *
     * <p>{@code known} is the row description from the first execution. With
     * it the {@code DESCRIBE} is left out and the server stops answering with
     * the whole description on every execution - which is where the column
     * names and the {@code Field} objects were being rebuilt each time, some
     * five hundred bytes per execution measured on a one-row query.
     *
     * @param known the fields of an earlier execution, or {@code null} to ask
     * @param maxRows 0 = all rows; otherwise the server stops after that many
     */
    public void bindAndExecute(String statement, PgParameters parameters, int maxRows,
                               RowHandler handler, List<Field> known) throws SQLException {
        bindAndExecute(statement, parameters, maxRows, handler, known, UNNAMED_PORTAL);
    }

    /** The portal of an execution that is read to its end at once. */
    public static final String UNNAMED_PORTAL = "";

    private static final java.util.concurrent.atomic.AtomicLong PORTALS =
            new java.util.concurrent.atomic.AtomicLong(
                    java.util.concurrent.ThreadLocalRandom.current().nextLong(1L << 48));

    /**
     * A name for a portal that is read in blocks. No other has it, on this session or on one
     * that was handed over with a portal of its own still open.
     */
    public static String newPortalName() {
        return "seclume_c" + Long.toString(PORTALS.incrementAndGet(), Character.MAX_RADIX);
    }

    /**
     * The same into a portal of this name - for a result read in blocks: the unnamed portal
     * is gone with the next statement on the session, whoever runs it, and its rows with it.
     */
    public void bindAndExecute(String statement, PgParameters parameters, int maxRows,
                               RowHandler handler, List<Field> known, String portal)
            throws SQLException {
        // Anything that really needs an answer sends the block first - that
        // is the promise of the pipeline: it saves round trips nobody waited
        // for, never a value somebody asked for.
        flushPipeline();
        java.util.List<space.seclume.internal.jdbc.NativeValue> values = parameters.sensitive();
        try {
            startExtended();
            sensitive = values;
            writePendingParse(statement);
            WireBuffer out = command(PgProtocol.BIND);
            out.putCString(portal);
            out.putCString(statement);
            writeValues(parameters, out);
            List<Field> asked = writeResultFormats(out, known);
            channel.end();

            if (known == null) {
                // Only the first time. Parse already described the statement,
                // and a prepared statement's result shape cannot change under
                // it: PostgreSQL refuses the execution with "cached plan must
                // not change result type" rather than answering with a
                // different one. That guarantee is what makes it safe to stop
                // asking - and it holds today too, because the plan has been
                // cached on the server all along.
                out = command(PgProtocol.DESCRIBE);
                out.putByte((byte) 'P');
                out.putCString(portal);
                channel.end();
            }

            out = command(PgProtocol.EXECUTE);
            out.putCString(portal);
            out.putInt(maxRows);
            channel.end();

            command(PgProtocol.SYNC);
            channel.end();
            boolean askedAlong = maxRows == 0 && askWithIt();
            channel.flush();

            if (known != null) {
                // Without DESCRIBE nothing sets this before the rows.
                // What stands here otherwise
                // belongs to whatever ran last on this connection.
                //
                // The formats are the ones just asked for, not the ones the
                // first description carried. The type of a column is the
                // server's to decide and cannot change underneath; the format
                // is chosen per Bind and is ours. Handing the reader the old
                // description meant it decoded binary bytes as digits - no
                // exception, just "column 1 is not an integer: *", which is
                // what this cost before it was written down.
                fields = asked;
            }
            if (!askedAlong) {
                runUntilReady(handler);
                return;
            }
            SQLException failure = null;
            try {
                runUntilReady(handler);
            } catch (SQLException e) {
                failure = e;
            }
            failure = hearBehind(failure);
            if (failure != null) {
                throw failure;
            }
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while running a prepared statement", e);
        }
    }

    /**
     * Which columns to ask for in binary, one code per column.
     *
     * <p>Binary is not a mode this driver can turn on wholesale: whoever asks
     * for it has to be able to decode every type that comes back, and a type
     * asked for in binary and decoded as text is not an error anywhere - it is
     * a wrong value. So the codes are written per column and only for the
     * types {@code PgOids.readsBinary} names, which are the fixed-width ones
     * where the saving is real and the layout is not open to interpretation.
     * Everything else stays text, including {@code numeric} and the temporal
     * types, whose binary forms are their own small specifications.
     *
     * <p><b>The first execution is always text</b>, because the column types
     * are not known until the server has described them. That is not a
     * limitation worth working around: a statement that runs once pays for one
     * parse anyway, and the shape this exists for - a framework preparing once
     * and executing many times - is binary from the second run on. The result
     * shape cannot change underneath, which is what makes it safe to decide
     * once; PostgreSQL refuses the execution with "cached plan must not change
     * result type" rather than answering in a different shape.
     */
    private List<Field> writeResultFormats(WireBuffer out, List<Field> known) {
        if (known == null || known.isEmpty() || !binaryResults) {
            out.putShort((short) 0);              // all text
            return known;
        }
        out.putShort((short) known.size());
        // A prepared statement hands in the same immutable list at every
        // execution - the one it described, or the one asked for last time,
        // which it keeps - and what is asked follows from it alone: the codes
        // and the list of the last time, rather than a new list and new
        // fields per execution. Asked for again, lastAsked gives itself: its
        // formats are already the ones it asks for.
        if (lastAsked != null && (known == lastKnown || known == lastAsked)) {
            for (Field field : lastAsked) {
                out.putShort(field.format());
            }
            return lastAsked;
        }
        List<Field> asked = new java.util.ArrayList<>(known.size());
        for (Field field : known) {
            boolean binary = space.seclume.postgresql.jdbc.PgOids.readsBinary(field.typeOid());
            out.putShort(binary ? (short) 1 : (short) 0);
            asked.add(binary == (field.format() == 1) ? field
                    : new Field(field.name(), field.tableOid(), field.columnNumber(),
                            field.typeOid(), field.typeLength(), field.typeModifier(),
                            binary ? (short) 1 : (short) 0));
        }
        lastKnown = known;
        lastAsked = List.copyOf(asked);
        return lastAsked;
    }

    /** The list {@link #writeResultFormats} was last given, and what it asked for it. */
    private List<Field> lastKnown;
    private List<Field> lastAsked;

    /**
     * Whether this session asks for binary at all - on by default, and off for
     * whoever needs the wire to be readable.
     *
     * <p>A switch rather than a constant because the two formats are the one
     * place where "it works" and "it is correct" can come apart silently: a
     * value decoded in the wrong format is a wrong number, not an exception.
     * Turning it off is then the first thing to try, and the answer either
     * changes or it does not.
     */
    private boolean binaryResults = true;

    public void setBinaryResults(boolean wanted) {
        this.binaryResults = wanted;
    }

    public boolean binaryResults() {
        return binaryResults;
    }

    /**
     * Starts a stretch in which the receive buffer must not move.
     *
     * <p>While it lasts, whoever reads the rows may write down <b>where</b>
     * each value is instead of copying it out. The buffer therefore grows to
     * hold the whole answer - the same memory a copy would have needed, minus
     * the copy.
     */
    public void beginCollect() {
        channel.keepBuffer(true);
    }

    /** Ends it; from here the buffer may be moved and reused again. */
    public void endCollect() {
        channel.keepBuffer(false);
    }

    /**
     * Hands the buffer holding the answer over and takes another in its place.
     *
     * @param spare an empty buffer the session reads into from now on
     * @return the buffer with the rows in it
     */
    public WireBuffer exchangeBuffer(WireBuffer spare) {
        return channel.exchange(spare);
    }

    /**
     * Collects session settings until they are needed. Each simple query has
     * its own error boundary. Wait for every answer before sending work that
     * relies on them, even for an application-defined setting.
     */
    public void runLater(String sql) throws SQLException {
        noNul(sql);
        if (!defer) {
            execute(sql);
            return;
        }
        // In front of a waiting BEGIN, not behind it. A setting that lands
        // inside the transaction it was meant to configure is a setting that
        // does nothing - "set session characteristics" changes the default for
        // the next transaction, not for the running one.
        aheadOfBegin(sql);
        if (pending.size() > PENDING_LIMIT) {
            // Somebody is only ever setting and never running. Send them, or
            // the list grows without bound.
            flushPending();
        }
    }

    private void aheadOfBegin(String sql) {
        int begin = pending.indexOf("BEGIN");
        pending.add(begin < 0 ? pending.size() : begin, sql);
    }

    /**
     * Drops a session context not yet sent - before a reset, so that the
     * context of one borrower does not reach the next.
     */
    public void dropPendingContext() {
        pending.removeIf(sql -> sql.startsWith("select set_config("));
        contextWithin.clear();
    }

    /**
     * What was set while a transaction was open, by name. PostgreSQL takes it back with a
     * rollback, and the connection was then another tenant's than the application had said
     * last.
     */
    private final java.util.Map<String, String> contextWithin = new java.util.LinkedHashMap<>();

    /** What the application says of its context, and whether a rollback would take it back. */
    public void noteContext(String name, String value, boolean within) {
        contextWithin.remove(name);
        if (within) {
            contextWithin.put(name, value);
        }
    }

    /** What a rollback would take back of the context - for whoever this session is handed to. */
    public java.util.Map<String, String> contextWithin() {
        return java.util.Map.copyOf(contextWithin);
    }

    /** The statement that sets it, of a name and value that were checked. */
    public static String contextSql(String name, String value) {
        return "select set_config('" + name + "', "
                + space.seclume.internal.jdbc.ContextValues.dollarQuoted(value) + ", false)";
    }

    /**
     * The end of an answer: the server says where the transaction stands. Here, and not where
     * commit() and rollback() are, is it known that one has ended - {@code begin} and
     * {@code commit} may come as statements like any other. What was set within it stands
     * after a commit; after anything else it is owed again, ahead of the next statement. Kept
     * beyond that end, it was set again by a later rollback: over what the next user of the
     * connection had said by then.
     */
    private void ready() {
        transactionStatus = (char) channel.message().getByte();
        untouched = false;
        boolean over = transactionStatus == 'I';
        if (over ? !"COMMIT".equals(lastCommandTag)
                : transactionStatus == 'T' && "ROLLBACK".equals(lastCommandTag)) {
            contextWithin.forEach((name, value) -> aheadOfBegin(contextSql(name, value)));
        }
        if (over) {
            contextWithin.clear();
        }
        if (over || "COMMIT".equals(lastCommandTag) || "ROLLBACK".equals(lastCommandTag)) {
            transactionId = null;                // another begins, or a savepoint: asked again
            wrote &= !over;
        } else if (transactionId == null && !wrote && lastCommandTag != null) {
            wrote = lastCommandTag.startsWith("INSERT") || lastCommandTag.startsWith("UPDATE")
                    || lastCommandTag.startsWith("DELETE") || lastCommandTag.startsWith("MERGE")
                    || lastCommandTag.startsWith("COPY");
        }
    }

    // ---- which transaction this is ---------------------------------------

    /** The timeline the server writes on; an SQL expression, eight hex digits. */
    public static final String TIMELINE = "pg_catalog.substr(pg_catalog.pg_walfile_name("
            + "pg_catalog.pg_current_wal_lsn()), 1, 8)";

    private static final String WHICH = "select pg_catalog.txid_current_if_assigned(), "
            + "pg_catalog.pg_backend_pid(), " + TIMELINE;

    /**
     * A transaction by what the server can be asked about it later.
     *
     * @param number its number, with the epoch
     * @param process the server process it runs in
     * @param timeline the server's timeline, eight hex digits
     * @param cluster the system identifier of the server's cluster
     */
    public record TransactionId(long number, int process, String timeline, long cluster) {
    }

    /** The open transaction's, once the server has told it. */
    private TransactionId transactionId;
    /** Whether something was written in it that brought no number along. */
    private boolean wrote;
    /** Whether the next statement is to bring the transaction's number along. */
    private boolean ask;
    /** The cluster's system identifier; 0 as long as this session does not ask for numbers. */
    private long cluster;

    /**
     * From here on the number of a transaction that writes is asked for with its first write,
     * in the same round trip - see {@link #aboutToWrite}.
     */
    public void askForTransactionIds(long clusterIdentifier) {
        cluster = clusterIdentifier;
    }

    /** Whether the numbers of transactions are asked for. */
    public boolean asksForTransactionIds() {
        return cluster != 0;
    }

    /** Said ahead of a statement in a transaction that may write. */
    public void aboutToWrite() {
        ask = cluster != 0 && transactionId == null;
    }

    /**
     * The open transaction's number for a COMMIT about to go out. Known already where a single
     * statement wrote first; behind a COPY it costs a round trip of its own.
     *
     * @return {@code null} when nothing was seen to write, or numbers are not asked for
     */
    public TransactionId transactionId() throws SQLException {
        ask = false;
        if (transactionId == null && wrote && cluster != 0 && transactionStatus == 'T') {
            try {
                writeQuestion();
                channel.flush();
                SQLException failure = hearTransactionId(null);
                if (failure != null) {
                    throw failure;
                }
            } catch (IOException | WireBuffer.Truncated e) {
                throw brokenConnection("the connection broke ahead of a commit", e);
            }
        }
        return transactionId;
    }

    private boolean askWithIt() throws SQLException {
        boolean now = ask;
        ask = false;
        if (now) {
            writeQuestion();
        }
        return now;
    }

    private void writeQuestion() throws SQLException {
        command(PgProtocol.QUERY).putCString(WHICH);
        channel.end();
    }

    /**
     * Reads the answer to the question that went out behind a statement. The statement's own
     * columns, tag and failure stay as they are.
     *
     * @param failure the statement's own, or null
     * @return it, or the question's: that one ended the transaction, a cancellation that came
     *         late for instance
     */
    private SQLException hearTransactionId(SQLException failure) throws IOException, SQLException {
        while (true) {
            byte tag = channel.nextMessage();
            switch (tag) {
                case PgProtocol.ROW_DESCRIPTION, PgProtocol.COMMAND_COMPLETE -> channel.endMessage();
                case PgProtocol.DATA_ROW -> {
                    readTransactionId(channel.message());
                    channel.endMessage();
                }
                case PgProtocol.ERROR_RESPONSE -> {
                    SQLException error = readError();
                    if (failure == null) {
                        failure = error;
                    }
                }
                case PgProtocol.READY_FOR_QUERY -> {
                    transactionStatus = (char) channel.message().getByte();
                    channel.endMessage();
                    return failure;
                }
                default -> handleAsynchronous(tag);
            }
        }
    }

    /**
     * The same behind a statement that may have ended the connection: then it is the
     * statement's own failure that says why, not the question nobody answered.
     */
    private SQLException hearBehind(SQLException failure) throws IOException, SQLException {
        try {
            return hearTransactionId(failure);
        } catch (IOException | WireBuffer.Truncated broken) {
            if (failure == null) {
                throw broken;
            }
            SQLException also = brokenConnection("the connection broke behind a statement", broken);
            if (also != failure) {
                failure.addSuppressed(also);
            }
            return failure;
        }
    }

    private void readTransactionId(WireBuffer in) {
        if (in.getShort() != 3) {
            return;
        }
        String[] said = new String[3];
        for (int i = 0; i < said.length; i++) {
            int length = in.getInt();
            if (length < 0) {
                return;                          // nothing written yet, so no number
            }
            said[i] = in.readString(length);
        }
        if (!said[2].matches("[0-9A-F]{8}")) {
            return;
        }
        try {
            transactionId = new TransactionId(Long.parseLong(said[0]), Integer.parseInt(said[1]),
                    said[2], cluster);
            wrote = false;
        } catch (NumberFormatException notOne) {
            transactionId = null;
        }
    }

    /** What opens a transaction - {@code BEGIN}, or one that carries its own characteristics. */
    private volatile String beginStatement = "BEGIN";

    /**
     * The statement a transaction opens with, from the next one on. Behind a
     * transaction pooler the isolation level and read-only have to travel in
     * it - {@code BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY} - because a
     * session characteristic would stay on a server connection that the next
     * transaction may belong to another client.
     */
    public void setBeginStatement(String beginStatement) {
        this.beginStatement = beginStatement;
    }

    /** Opens a transaction with the next statement. */
    public void beginLater() throws SQLException {
        if (!defer) {
            execute(beginStatement);
            return;
        }
        queueBegin();
    }

    /**
     * Leave room for XA recovery and a prepared decision before the next
     * application statement, even with session state deferral switched off.
     */
    public void queueBegin() {
        if (!pending.contains("BEGIN")) {
            pending.add("BEGIN");
        }
    }

    /**
     * Takes back a transaction that was announced but never opened.
     *
     * @return whether there was one - then nothing ran in it and there is
     *         nothing to commit
     */
    public boolean cancelPendingBegin() {
        return pending.remove("BEGIN");
    }

    /**
     * Whether the open transaction was begun by a hand-over and by nothing else: the
     * {@code BEGIN} that waited for a first statement goes out with the session, because the
     * other end would not know of it, and nothing has run behind it yet.
     */
    private boolean untouched;

    /** Whether a transaction is announced, or open with nothing run in it. */
    public boolean transactionUntouched() {
        return untouched || hasPendingBegin() && transactionStatus == 'I';
    }

    /**
     * Ends a transaction nothing has run in, and announces it again: what may only be set
     * between transactions can be set now, as it could before the hand-over.
     *
     * @return false where there is none like that - then nothing was done
     */
    public boolean announceAgain() throws SQLException {
        if (!untouched) {
            return false;
        }
        execute("rollback");
        beginLater();
        return true;
    }

    /** Whether a transaction was announced but not yet opened. */
    public boolean hasPendingBegin() {
        return pending.contains("BEGIN");
    }

    /** What is asked with {@link #aheadOfTransaction}. */
    @FunctionalInterface
    public interface Question<T> {
        T ask() throws SQLException;
    }

    /**
     * Asks the server something that is no part of a transaction: a {@code BEGIN} that waits
     * for the first statement goes on waiting. Sent along with a pool's validation it left the
     * connection in an open transaction, and what may not be changed in one - the isolation
     * level, read-only - was refused right after it.
     */
    public <T> T aheadOfTransaction(Question<T> question) throws SQLException {
        boolean begin = cancelPendingBegin();
        try {
            return question.ask();
        } finally {
            if (begin) {
                pending.add("BEGIN");
            }
        }
    }

    /**
     * An empty statement, which the server answers and runs nothing for: a transaction in which
     * nothing has run is one still, and its isolation level may be chosen.
     */
    public void askNothing() throws SQLException {
        boolean before = untouched;
        aheadOfTransaction(() -> {
            execute("");
            return null;
        });
        untouched = before && transactionStatus == 'T';
    }

    /** Whether any setting or plan close is pending. */
    public boolean hasPending() {
        return !pending.isEmpty() || !pendingCloses.isEmpty();
    }

    /** Sends what is waiting right now, for whoever cannot wait. */
    public void flushPending() throws SQLException {
        if (pending.isEmpty() && pendingCloses.isEmpty()) {
            return;
        }
        flushPipeline();
        try {
            int beginAt = pending.indexOf("BEGIN");
            boolean closing = !pendingCloses.isEmpty() || !portalsToClose.isEmpty();
            int carried = writePending();
            if (closing) {
                // CloseComplete follows any simple queries and needs its own Sync.
                command(PgProtocol.SYNC);
                channel.end();
                carried++;
            }
            channel.flush();
            readCarried(carried, beginAt);
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while setting the session up", e);
        }
    }

    private void beforeStatement() throws SQLException {
        if (!pending.isEmpty()) {
            flushPending();
        } else {
            writePendingCloses();
        }
    }

    /**
     * BEGIN can share the caller's Sync, and so can the savepoint autosave
     * sets in a transaction. A failure skips everything up to that Sync.
     */
    private void startExtended() throws SQLException {
        if (pending.size() != 1 || !hasPendingBegin()) {
            beforeStatement();
        } else {
            writePendingCloses();
        }
        boolean begin = pending.remove("BEGIN");
        boolean save = autosave != Autosave.NEVER && (begin || transactionStatus == 'T');
        if (begin) {
            writeOpening(beginStatement);
        }
        if (save) {
            writeOpening("SAVEPOINT " + AUTOSAVE_SAVEPOINT);
        }
        openingCommands = (begin ? 1 : 0) + (save ? 1 : 0);
        openingBegin = begin;
        saved = save;
    }

    private void writeOpening(String sql) throws SQLException {
        WireBuffer out = command(PgProtocol.PARSE);
        out.putCString("");
        out.putCString(sql);
        out.putShort((short) 0);
        channel.end();
        writeBindAndExecute("", NO_PARAMETERS);
    }

    /** Keep BEGIN's and the savepoint's answers out of the plan queue and the update counts. */
    private byte nextExecutionMessage() throws IOException {
        if (heldTag != 0) {
            byte held = heldTag;                  // read by answerArrived, its body still current
            heldTag = 0;
            return held;
        }
        byte tag = channel.nextMessage();
        while (openingCommands > 0) {
            switch (tag) {
                case PgProtocol.PARSE_COMPLETE, PgProtocol.BIND_COMPLETE -> channel.endMessage();
                case PgProtocol.COMMAND_COMPLETE -> {
                    openingCommands--;
                    openingBegin = false;
                    channel.endMessage();
                }
                case PgProtocol.ERROR_RESPONSE, PgProtocol.READY_FOR_QUERY -> {
                    // The opening itself failed: a BEGIN not run is owed
                    // again; a savepoint not set is no savepoint.
                    if (openingBegin) {
                        pending.add("BEGIN");
                    }
                    openingCommands = 0;
                    openingBegin = false;
                    saved = false;
                    return tag;
                }
                default -> {
                    return tag;
                }
            }
            tag = channel.nextMessage();
        }
        return tag;
    }

    /**
     * Writes everything pending into the same buffer.
     *
     * @return how many extra answers have to be read
     */
    private int writePending() throws SQLException {
        int carried = pending.size();
        for (String sql : pending) {
            WireBuffer out = command(PgProtocol.QUERY);
            // "BEGIN" is the marker the list is searched for; what goes out is
            // the transaction's own opening - see setBeginStatement.
            out.putCString(sql.equals("BEGIN") ? beginStatement : sql);
            channel.end();
        }
        pending.clear();
        writePendingCloses();
        return carried;
    }

    /**
     * Releases plans nobody needs any more - with the protocol's own Close.
     *
     * <p>Not with {@code deallocate}, which is what this used to send. The two
     * are not interchangeable: {@code DEALLOCATE} on a name the server does not
     * know is an error, while Close on an unknown name is explicitly not one.
     * That difference was a real defect. A prepared statement whose deferred
     * Parse had failed - a typo in the SQL is enough - was still deallocated
     * when it was closed, and because that rides along with the next statement,
     * the error surfaced on an innocent query some way away: {@code 26000,
     * prepared statement "seclume_1" does not exist}. To the pool that is a
     * connection failing a health check for no reason anybody could see.
     *
     * <p>Close needs no Sync of its own; the CloseComplete travels with
     * whatever answer the block is waiting for anyway.
     */
    private void writePendingCloses() throws SQLException {
        for (String name : pendingCloses) {
            WireBuffer out = command(PgProtocol.CLOSE);
            out.putByte((byte) 'S');
            out.putCString(name);
            channel.end();
        }
        pendingCloses.clear();
        for (String portal : portalsToClose) {
            WireBuffer out = command(PgProtocol.CLOSE);
            out.putByte((byte) 'P');
            out.putCString(portal);
            channel.end();
        }
        portalsToClose.clear();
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
     * <p>See {@link space.seclume.Pipeline} for what this is for.
     * The mechanics are the ones the batch already uses: {@code Bind} and
     * {@code Execute} go out back to back and only the group is closed with a
     * {@code Sync}. New is only the bookkeeping - which statement was the
     * n-th, so that a failure can say which one it was.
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

    /** Whether the block holds statements not sent yet. */
    public boolean holdsUnsentPipelineWork() {
        return pipelineGroup > 0;
    }

    /**
     * Buffers one execution of a prepared statement.
     *
     * <p>The parameters are written to the wire <b>now</b> - they live in a
     * buffer the statement reuses, so keeping them for later would mean
     * copying them. Only the sending waits.
     *
     * @return {@link java.sql.Statement#SUCCESS_NO_INFO}, because the count is
     *         genuinely not known yet and inventing one would be a lie
     */
    public int pipelineBindAndExecute(String statement, PgParameters parameters, String sql)
            throws SQLException {
        if (!pending.isEmpty()) {
            flushPipeline();
        }
        parameters.sensitive();                   // refuses before anything is written
        if (pipelineGroup == 0) {
            sensitive = java.util.List.of();
            startExtended();
        }
        writePendingParse(statement);
        writeBindAndExecute(statement, parameters);
        pipelineGroup++;
        pipelineSql.add(sql);
        groupRows.add(null);
        // The group is bounded for the same reason the batch is: if both sides
        // keep writing, both buffers fill and both block.
        if (pipelineGroup >= PIPELINE_ROWS || channel.pending() >= PIPELINE_BYTES) {
            flushPipeline();
        }
        return java.sql.Statement.SUCCESS_NO_INFO;
    }

    /**
     * Buffers one execution of a prepared query: its rows go to {@code rows}
     * when the group is sent - with the block's end, a flush, or anything
     * that needs an answer. A query in the group costs no round trip of its
     * own, which is the point: several reads, one wait.
     */
    public void pipelineQuery(String statement, PgParameters parameters, String sql,
            RowHandler rows) throws SQLException {
        if (!pending.isEmpty()) {
            flushPipeline();
        }
        java.util.List<space.seclume.internal.jdbc.NativeValue> values = parameters.sensitive();
        if (pipelineGroup == 0) {
            sensitive = java.util.List.of();
            startExtended();
        }
        alsoSensitive(values);
        writePendingParse(statement);
        WireBuffer out = command(PgProtocol.BIND);
        out.putCString("");                       // the unnamed portal
        out.putCString(statement);
        writeValues(parameters, out);
        out.putShort((short) 0);                  // the result in text format
        channel.end();
        out = command(PgProtocol.DESCRIBE);       // the columns, before the rows
        out.putByte((byte) 'P');
        out.putCString("");
        channel.end();
        out = command(PgProtocol.EXECUTE);
        out.putCString("");
        out.putInt(0);
        channel.end();
        pipelineGroup++;
        pipelineSql.add(sql);
        groupRows.add(rows);
        if (pipelineGroup >= PIPELINE_ROWS || channel.pending() >= PIPELINE_BYTES) {
            flushPipeline();
        }
    }

    /**
     * Sends what is buffered and reads the answers.
     *
     * <p>Called by the block at its end - and by the driver itself before
     * anything that really needs an answer. That is the whole promise: the
     * block saves round trips nobody was waiting for and never a value
     * somebody asked for.
     */
    public void flushPipeline() throws SQLException {
        if (pipelineGroup == 0) {
            return;
        }
        int group = pipelineGroup;
        pipelineGroup = 0;                        // before reading: a failure ends the group too
        java.util.List<RowHandler> rows = new java.util.ArrayList<>(groupRows);
        groupRows.clear();
        try {
            command(PgProtocol.SYNC);
            channel.end();
            boolean asked = askWithIt();
            channel.flush();
            SQLException failure = null;
            try {
                readPipelineAnswers(group, pipelineCount, rows);
            } catch (SQLException e) {
                failure = e;
            }
            if (asked) {
                failure = hearBehind(failure);
            }
            if (failure != null) {
                throw failure;
            }
        } catch (IOException | WireBuffer.Truncated e) {
            SQLException broken = brokenConnection("the connection broke while sending the "
                    + "pipeline", e);
            for (RowHandler query : rows) {
                if (query != null) {
                    query.failed(broken);
                }
            }
            throw broken;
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

    /**
     * The answers of one group, and which statement a failure belongs to.
     *
     * <p>After an error the server skips the rest of the group - so the
     * statements behind the failed one did <b>not</b> run, and the message
     * says so. "Something in the block went wrong" is not something anybody
     * can act on.
     */
    private void readPipelineAnswers(int expected, int groupStart, java.util.List<RowHandler> rows)
            throws IOException, SQLException {
        int seen = 0;
        SQLException failure = null;
        int failedAt = -1;
        while (true) {
            byte tag = nextExecutionMessage();
            RowHandler query = seen < rows.size() ? rows.get(seen) : null;
            switch (tag) {
                case PgProtocol.ROW_DESCRIPTION -> {
                    readRowDescription();
                    if (query != null) {
                        query.described();
                    }
                }
                case PgProtocol.DATA_ROW -> {
                    Row row = readDataRow();      // a write that returns rows: not kept
                    if (query != null) {
                        try {
                            query.row(row);       // copies it
                        } catch (SQLException tooMuch) {
                            query.failed(tooMuch);    // its own; the group reads on
                        }
                    }
                    channel.endMessage();
                }
                case PgProtocol.COMMAND_COMPLETE -> {
                    lastCommandTag = commandComplete();
                    if (seen < expected) {
                        rememberPipelineCount(query != null ? -1 : affectedRowsOf(lastCommandTag));
                        if (query != null) {
                            query.completed(lastCommandTag);
                        }
                        seen++;
                    }
                    channel.endMessage();
                }
                case PgProtocol.ERROR_RESPONSE -> {
                    SQLException error = readError();
                    if (failure == null) {
                        failure = error;
                        failedAt = seen;
                    }
                }
                case PgProtocol.READY_FOR_QUERY -> {
                    ready();
                    channel.endMessage();
                    settleParses();
                    if (failure != null) {
                        SQLException told = pipelineFailure(failure, groupStart + failedAt,
                                expected - failedAt - 1);
                        for (int i = Math.max(failedAt, 0); i < rows.size(); i++) {
                            if (rows.get(i) != null) {
                                rows.get(i).failed(told);
                            }
                        }
                        throw told;
                    }
                    return;
                }
                case PgProtocol.PARSE_COMPLETE -> {
                    unconfirmedParses.poll();
                    channel.endMessage();
                }
                case PgProtocol.BIND_COMPLETE,
                     PgProtocol.CLOSE_COMPLETE, PgProtocol.EMPTY_QUERY,
                     PgProtocol.PORTAL_SUSPENDED, PgProtocol.PARAMETER_DESCRIPTION,
                     PgProtocol.NO_DATA -> channel.endMessage();
                default -> {
                    SQLException copy = copyAmongExecutions(tag);
                    if (failure == null && copy != null) {
                        failure = copy;
                        failedAt = seen;
                    }
                }
            }
        }
    }

    /**
     * @param at      which statement of the whole block it was, counted from 0
     * @param skipped how many behind it the server threw away unread
     */
    private SQLException pipelineFailure(SQLException cause, int at, int skipped) {
        String statement = at >= 0 && at < pipelineSql.size()
                ? pipelineSql.get(at) : null;
        String message = "statement " + (at + 1) + " of the pipeline block failed"
                + (statement == null ? "" : " (" + shorten(statement) + ")")
                + ": " + cause.getMessage()
                + (skipped > 0 ? " - the " + skipped + " statement(s) after it were skipped "
                        + "by the server and did not run" : "");
        SQLException failure = new SQLException(message, cause.getSQLState(),
                cause.getErrorCode(), cause);
        return failure;
    }

    private static String shorten(String sql) {
        String text = sql == null ? "" : sql.strip();
        return text.length() <= 80 ? text : text.substring(0, 77) + "...";
    }

    private void rememberPipelineCount(long count) {
        if (pipelineCount == pipelineCounts.length) {
            pipelineCounts = java.util.Arrays.copyOf(pipelineCounts, pipelineCounts.length * 2);
        }
        pipelineCounts[pipelineCount++] = count;
    }


    /**
     * Whether the server stopped the last execution at its row limit, with the portal still
     * open. Of the last one: whoever reads in blocks asks right behind its own.
     *
     * <p>That is what block cursors are made of: an {@code Execute} with a
     * limit answers with {@code PortalSuspended} instead of
     * {@code CommandComplete}, and the next {@code Execute} on the same portal
     * carries on where it left off.
     */
    public boolean isPortalSuspended() {
        return portalSuspended;
    }

    /**
     * Reads the next block from the portal that is still open.
     *
     * <p>Only meaningful after an execution that ended suspended. A portal
     * lives until the end of the transaction, and that is why a fetch size
     * only works inside one. Outside, the {@code Sync} ends the implicit
     * transaction and takes the portal with it.
     *
     * @param columns what the portal's rows look like - the session by now may
     *                have those of another statement
     */
    public void executeMore(String portal, List<Field> columns, int rows, RowHandler handler)
            throws SQLException {
        flushPipeline();
        try {
            fields = columns;
            WireBuffer out = command(PgProtocol.EXECUTE);
            out.putCString(portal);
            out.putInt(rows);
            channel.end();
            command(PgProtocol.SYNC);
            channel.end();
            channel.flush();
            runUntilReady(handler);
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while reading the next block of rows", e);
        }
    }

    /**
     * Closes a portal with the next statement, not now: the answer says nothing, and a name
     * the server no longer knows - the transaction has ended - is not an error. Left open, the
     * rest of the rows stays with the server until the transaction ends.
     */
    public void closePortalLater(String portal) {
        portalsToClose.add(portal);
    }

    private final List<String> portalsToClose = new ArrayList<>();

    /** Fills the parameters for one row of a batch. */
    @FunctionalInterface
    public interface BatchBinder {
        void bind(int row) throws SQLException;
    }

    /**
     * Runs one prepared statement over many parameter sets - <b>pipelined</b>.
     *
     * <p>This is the difference between a batch and a loop. Sent row by row,
     * every row costs a full round trip: at five hundred rows that is five
     * hundred times the latency of the network, and the database is idle for
     * almost all of it. Here the {@code Bind} and {@code Execute} messages go
     * out back to back and only the group is closed with a {@code Sync} - one
     * round trip for a whole group instead of one per row.
     *
     * <p>The group is bounded, and not out of caution alone: if the client
     * keeps writing while the server keeps answering, both buffers can fill up
     * and both sides block - a deadlock in which neither is at fault. A group
     * of at most {@value #PIPELINE_ROWS} rows or {@value #PIPELINE_BYTES}
     * bytes stays far below what the two socket buffers hold.
     */
    public long[] bindAndExecuteBatch(String statement, PgParameters parameters, int count,
                                      BatchBinder binder) throws SQLException {
        return bindAndExecuteBatch(statement, parameters, count, binder, null, null);
    }

    /**
     * The same with the rows the executions answer - the keys of a batch of inserts.
     *
     * @param rows  takes them, in the order of the batch; null drops them
     * @param known what they look like, or null when the plan is not on the server yet and
     *              is described with this batch
     */
    public long[] bindAndExecuteBatch(String statement, PgParameters parameters, int count,
                                      BatchBinder binder, RowHandler rows, List<Field> known)
            throws SQLException {
        // Anything that really needs an answer sends the block first - that
        // is the promise of the pipeline: it saves round trips nobody waited
        // for, never a value somebody asked for.
        flushPipeline();
        long[] counts = new long[count]; // seclume-allow: update counts, not a secret
        int at = 0;
        SQLException refused = null;
        try {
            while (at < count && refused == null) {
                int start = at;
                int sent = 0;
                int ahead = 0;
                boolean written = false;
                sensitive = java.util.List.of();
                try {
                    while (at < count && sent < PIPELINE_ROWS
                            && ahead + channel.pending() < PIPELINE_BYTES) {
                        refused = bind(binder, at, parameters);
                        if (refused != null) {
                            break;
                        }
                        if (at == 0) {
                            startExtended();
                            if (known != null) {
                                // Behind what waited: a set_config has a column of its own,
                                // and the keys were read with that one.
                                fields = known;
                            }
                            if (!writePendingParse(statement) && rows != null && known == null) {
                                // On the server already, from a run that failed before it was
                                // described: its keys were read as another statement's columns.
                                writeDescribe(statement);
                            }
                        }
                        writeBindAndExecute(statement, parameters);
                        at++;
                        sent++;
                        if (at < count && sent < PIPELINE_ROWS
                                && ahead + channel.pending() < PIPELINE_BYTES) {
                            // More of the group comes; its last part takes the Sync along.
                            ahead += sendAhead();
                        }
                    }
                    written = true;
                } finally {
                    endUnfinished(written, ahead);
                }
                if (sent == 0) {
                    break;                        // refused, and nothing of the group is written
                }
                command(PgProtocol.SYNC);
                channel.end();
                boolean asked = askWithIt();
                channel.flush();
                SQLException failed = null;
                try {
                    readBatchAnswers(counts, start, sent, rows);
                } catch (SQLException e) {
                    failed = e;
                }
                if (asked) {
                    failed = hearBehind(failed);
                }
                if (failed != null) {
                    // The server rolled the whole group back - its implicit
                    // transaction ends at the Sync - and ran nothing after the
                    // failing row. The groups before it stand. Say exactly
                    // that, per row, so that a retry knows what to send again;
                    // the rows after this group were never sent.
                    long[] sentCounts = java.util.Arrays.copyOf(counts, start + sent);
                    java.util.Arrays.fill(sentCounts, start, start + sent,
                            java.sql.Statement.EXECUTE_FAILED);
                    throw new java.sql.BatchUpdateException(failed.getMessage(),
                            failed.getSQLState(), failed.getErrorCode(), sentCounts, failed);
                }
            }
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while running a batch", e);
        }
        if (refused != null) {
            throw rowRefused(counts, at, refused);
        }
        return counts;
    }

    /**
     * Executions of several prepared statements, pipelined together - the
     * blocks of a rewritten insert batch, which come in up to eight shapes.
     *
     * <p>{@link #bindAndExecuteBatch} pipelines the executions of one
     * statement; called once per shape, a batch of 500 rows went out as five
     * groups one after another (128 three times, then 64, 32, 16, 4), five
     * round trips where pgjdbc needs one. Here every block goes into the same
     * groups, each statement's Parse ahead of its first Bind.
     *
     * <p>As with the batch: a group is one implicit transaction, and after a
     * failure the server rolls the whole group back and runs nothing more of
     * it; the groups before it stand. The {@link java.sql.BatchUpdateException}
     * says that per execution.
     *
     * @param statements the statement of each execution, in order
     * @param parameters the parameters of each execution - shared between
     *                   executions of one statement, filled by {@code binder}
     *                   just before each is written
     */
    public long[] bindAndExecuteMixed(String[] statements, PgParameters[] parameters,
                                      BatchBinder binder) throws SQLException {
        flushPipeline();
        int count = statements.length;
        long[] counts = new long[count]; // seclume-allow: update counts, not a secret
        int at = 0;
        SQLException refused = null;
        try {
            while (at < count && refused == null) {
                int start = at;
                int sent = 0;
                int ahead = 0;
                boolean written = false;
                sensitive = java.util.List.of();
                try {
                    while (at < count && sent < PIPELINE_ROWS
                            && (sent == 0 || ahead + channel.pending() < PIPELINE_BYTES)) {
                        refused = bind(binder, at, parameters[at]);
                        if (refused != null) {
                            break;
                        }
                        if (at == 0) {
                            startExtended();
                        }
                        writePendingParse(statements[at]);
                        writeBindAndExecute(statements[at], parameters[at]);
                        at++;
                        sent++;
                        if (at < count && sent < PIPELINE_ROWS
                                && ahead + channel.pending() < PIPELINE_BYTES) {
                            // More of the group comes; its last part takes the Sync along.
                            ahead += sendAhead();
                        }
                    }
                    written = true;
                } finally {
                    endUnfinished(written, ahead);
                }
                if (sent == 0) {
                    break;                        // refused, and nothing of the group is written
                }
                command(PgProtocol.SYNC);
                channel.end();
                boolean asked = askWithIt();
                channel.flush();
                SQLException failed = null;
                try {
                    readBatchAnswers(counts, start, sent, null);
                } catch (SQLException e) {
                    failed = e;
                }
                if (asked) {
                    failed = hearBehind(failed);
                }
                if (failed != null) {
                    long[] sentCounts = java.util.Arrays.copyOf(counts, start + sent);
                    java.util.Arrays.fill(sentCounts, start, start + sent,
                            java.sql.Statement.EXECUTE_FAILED);
                    throw new java.sql.BatchUpdateException(failed.getMessage(),
                            failed.getSQLState(), failed.getErrorCode(), sentCounts, failed);
                }
            }
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while running a batch", e);
        }
        if (refused != null) {
            throw rowRefused(counts, at, refused);
        }
        return counts;
    }

    /**
     * Fills in the values of one row; what refuses it comes back rather than being thrown.
     * The rows ahead of it are in the send buffer by then, and they have to go out and be
     * answered: left there, they went out ahead of the next statement, whose answer was
     * then read from theirs.
     */
    private static SQLException bind(BatchBinder binder, int row, PgParameters parameters) {
        try {
            binder.bind(row);
            parameters.sensitive();
            return null;
        } catch (SQLException refused) {
            return refused;
        }
    }

    /** A row this driver refused: the ones ahead of it ran, it and the ones behind did not. */
    private static java.sql.BatchUpdateException rowRefused(long[] counts, int row,
                                                            SQLException refused) {
        return new java.sql.BatchUpdateException("row " + (row + 1) + " of the batch: "
                + refused.getMessage(), refused.getSQLState(), refused.getErrorCode(),
                java.util.Arrays.copyOf(counts, row), refused);
    }

    /**
     * The values into the Bind under way. What cannot be sent was refused as it was bound;
     * what fails here - no memory, a number of the application's own class - leaves half a
     * message in the send buffer. The next statement went out behind it, and the server read
     * the one as part of the other. The connection ends here instead.
     */
    private void writeValues(PgParameters parameters, WireBuffer out) {
        boolean whole = false;
        try {
            parameters.write(out);
            whole = true;
        } finally {
            if (!whole) {
                channel.close();
            }
        }
    }

    /**
     * Sends the rows of a group written so far once they are worth a packet: the server runs
     * them while the next ones are encoded. It waited for the whole group before, and this
     * side then waited for the server. The group stays one: a single Sync behind its last row,
     * and its bounds count what was sent ahead.
     *
     * @return how many bytes went out
     */
    private int sendAhead() throws IOException {
        int written = channel.pending();
        if (written < SEND_AHEAD_BYTES) {
            return 0;
        }
        channel.sendAhead();
        return written;
    }

    /**
     * A group that broke off on this side, rows of it sent and no Sync behind them. Their
     * answers would be read as the next statement's: the connection ends instead.
     */
    private void endUnfinished(boolean written, int ahead) {
        if (!written && ahead > 0) {
            channel.close();
        }
    }

    /** Bind and Execute for one row - without the Sync that would end the group. */
    private void writeBindAndExecute(String statement, PgParameters parameters)
            throws SQLException {
        WireBuffer out = command(PgProtocol.BIND);
        out.putCString("");                       // the unnamed portal
        out.putCString(statement);
        alsoSensitive(parameters.sensitive());
        writeValues(parameters, out);
        out.putShort((short) 0);                  // the result in text format
        channel.end();

        out = command(PgProtocol.EXECUTE);
        out.putCString("");
        out.putInt(0);
        channel.end();
    }

    /**
     * Reads the answers of one group.
     *
     * <p>One {@code CommandComplete} per row, in order, and a
     * {@code ReadyForQuery} at the end. An error is kept and thrown after the
     * {@code ReadyForQuery}: the server skips the rest of the group by itself,
     * and a client that breaks off early leaves the session in a state the
     * next call no longer understands.
     */
    private void readBatchAnswers(long[] counts, int from, int expected, RowHandler rows)
            throws IOException, SQLException {
        int index = from;
        SQLException failure = null;
        while (true) {
            byte tag = nextExecutionMessage();
            switch (tag) {
                case PgProtocol.ROW_DESCRIPTION -> readRowDescription();
                case PgProtocol.DATA_ROW -> {
                    Row row = readDataRow();
                    if (rows != null && failure == null) {
                        try {
                            rows.row(row);
                        } catch (SQLException e) {
                            failure = e;
                        }
                    }
                    channel.endMessage();
                }
                case PgProtocol.COMMAND_COMPLETE -> {
                    lastCommandTag = repeatedCommandComplete();
                    if (index < from + expected && index < counts.length) {
                        counts[index++] = affectedRowsOf(lastCommandTag);
                    }
                    channel.endMessage();
                }
                case PgProtocol.ERROR_RESPONSE -> {
                    SQLException error = readError();
                    if (failure == null) {
                        failure = error;
                    }
                }
                case PgProtocol.READY_FOR_QUERY -> {
                    ready();
                    channel.endMessage();
                    settleParses();
                    if (failure != null) {
                        throw failure;
                    }
                    return;
                }
                case PgProtocol.PARSE_COMPLETE -> {
                    unconfirmedParses.poll();
                    channel.endMessage();
                }
                case PgProtocol.BIND_COMPLETE,
                     PgProtocol.CLOSE_COMPLETE, PgProtocol.EMPTY_QUERY,
                     PgProtocol.PORTAL_SUSPENDED, PgProtocol.PARAMETER_DESCRIPTION,
                     PgProtocol.NO_DATA -> channel.endMessage();
                default -> {
                    SQLException copy = copyAmongExecutions(tag);
                    if (failure == null) {
                        failure = copy;
                    }
                }
            }
        }
    }

    /**
     * The number at the end of a command tag - {@code INSERT 0 1} means one
     * row. Parsed here rather than in the JDBC layer because the batch has to
     * report a count per row and never builds a result out of it.
     */
    private static long affectedRowsOf(String tag) {
        if (tag == null || tag.isEmpty()) {
            return 0;
        }
        int space = tag.lastIndexOf(' ');
        if (space < 0) {
            return 0;
        }
        long value = 0;
        for (int i = space + 1; i < tag.length(); i++) {
            int digit = tag.charAt(i) - '0';
            if (digit < 0 || digit > 9) {
                return 0;
            }
            value = value * 10 + digit;
        }
        return value;
    }

    /**
     * Throws away what was queued but never sent.
     *
     * <p>Used by a rollback: everything waiting - settings, a deallocate for a
     * statement that was closed - belonged to the transaction being discarded.
     * Sending it first would be worse than pointless: after a failed statement
     * PostgreSQL refuses everything until the transaction ends, so the queue
     * would fail as a whole and hide the rollback behind its own error.
     */
    public void discardPending() {
        pending.clear();
        // Not the announced Parses: a prepared statement is not part of a
        // transaction, and its plan is owed whether or not this one is rolled
        // back. Discarding it here left the statement believing it was
        // prepared - and its next execution bound against nothing.
    }

    /**
     * Releases a prepared plan - with the next statement, not now.
     *
     * <p>Closing a statement returns nothing, so nobody has to wait for the
     * confirmation. It still arrives and is still checked, in the same round
     * trip as the next statement.
     */
    public void closeStatementLater(String name) throws SQLException {
        if (pendingParses.remove(name) != null) {
            return;                           // never parsed, so nothing to close
        }
        if (!defer) {
            closeStatement(name);
            return;
        }
        pendingCloses.add(name);
        if (pendingCloses.size() > PENDING_LIMIT) {
            // Somebody is only ever closing and never running.
            flushPending();
        }
    }

    /**
     * Plans a giving connection left idle on this session's backend, to be
     * released with the next block - nothing is sent now.
     *
     * <p>A connection taken up again on a handed-over session starts with an
     * empty cache, and the plans the giver kept were never closed: each
     * hand-over left up to a cache's worth behind on the backend, for as
     * long as the session lived (found with MySQL under load, 05.12.2026;
     * PostgreSQL had the same gap). Only names this driver gives its plans
     * are taken.
     *
     * @throws IllegalArgumentException for a name that is not one of ours
     */
    public void releaseInheritedPlans(java.util.Collection<String> names) {
        for (String name : names) {
            if (!name.matches("seclume_[0-9]{1,19}")) {
                throw new IllegalArgumentException("not a plan name of this driver");
            }
        }
        pendingCloses.addAll(names);
    }

    /** Releases a prepared plan in the server again. */
    public void closeStatement(String name) throws SQLException {
        try {
            WireBuffer out = command(PgProtocol.CLOSE);
            out.putByte((byte) 'S');
            out.putCString(name);
            channel.end();
            command(PgProtocol.SYNC);
            channel.end();
            channel.flush();
            runUntilReady(null);
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while closing a statement", e);
        }
    }

    /**
     * Processes the answers up to the ReadyForQuery.
     *
     * <p>An error is remembered and only thrown at the end: after an
     * ErrorResponse the server still sends a ReadyForQuery, and breaking off
     * before that leaves the session in a state the next call no longer
     * understands.
     */
    private void runUntilReady(RowHandler handler) throws IOException, SQLException {
        SQLException failure = null;
        portalSuspended = false;
        while (true) {
            byte tag = nextExecutionMessage();
            switch (tag) {
                case PgProtocol.ROW_DESCRIPTION -> readRowDescription();
                case PgProtocol.NO_DATA -> {
                    fields = List.of();
                    channel.endMessage();
                }
                case PgProtocol.DATA_ROW -> {
                    Row row = readDataRow();
                    if (handler != null && failure == null) {
                        // See above: the answer is read to the end even when
                        // the handler has already said no.
                        try {
                            handler.row(row);
                        } catch (SQLException e) {
                            failure = e;
                        }
                    }
                    channel.endMessage();
                }
                case PgProtocol.COMMAND_COMPLETE -> {
                    lastCommandTag = commandComplete();
                    channel.endMessage();
                }
                case PgProtocol.PORTAL_SUSPENDED -> {
                    // The row limit was reached: the portal stays open and the
                    // next Execute carries on where this one stopped.
                    portalSuspended = true;
                    channel.endMessage();
                }
                case PgProtocol.PARSE_COMPLETE -> {
                    unconfirmedParses.poll();
                    channel.endMessage();
                }
                case PgProtocol.BIND_COMPLETE,
                     PgProtocol.CLOSE_COMPLETE, PgProtocol.EMPTY_QUERY,
                     PgProtocol.PARAMETER_DESCRIPTION ->
                        channel.endMessage();
                case PgProtocol.COPY_IN_RESPONSE -> {
                    // The server waits for data nobody here will send. While it does it passes
                    // over the Sync that went out with the statement: it gets another.
                    channel.endMessage();
                    refuseCopy("it was run as an ordinary statement");
                    command(PgProtocol.SYNC);
                    channel.end();
                    channel.flush();
                    if (failure == null) {
                        failure = notACopy();
                    }
                }
                case PgProtocol.COPY_OUT_RESPONSE -> {
                    channel.endMessage();
                    if (failure == null) {
                        failure = notACopy();
                    }
                }
                case PgProtocol.COPY_DATA, PgProtocol.COPY_DONE -> channel.endMessage();
                case PgProtocol.COPY_BOTH_RESPONSE -> throw unaskedCopyBoth();
                case PgProtocol.ERROR_RESPONSE -> {
                    SQLException error = readError();
                    if (failure == null) {
                        failure = error;
                    }
                }
                case PgProtocol.READY_FOR_QUERY -> {
                    ready();
                    channel.endMessage();
                    settleParses();
                    if (failure != null) {
                        throw failure;
                    }
                    return;
                }
                default -> handleAsynchronous(tag);
            }
        }
    }

    /** Drain every setup answer, even when the first one fails. */
    private void readCarried(int carried, int beginAt) throws IOException, SQLException {
        SQLException failed = null;
        for (int i = 0; i < carried; i++) {
            try {
                runUntilReady(null);
            } catch (SQLException e) {
                if (i == beginAt) {
                    // JDBC still promises manual commit on a retry.
                    pending.add("BEGIN");
                }
                if (failed == null) {
                    failed = e;
                } else {
                    failed.addSuppressed(e);
                }
            }
        }
        if (failed != null) {
            throw failed;
        }
    }

    /**
     * A {@code DISCARD ALL} sent by {@link #discardAllLater()} whose answer
     * has not been read yet.
     */
    private boolean discardOwed;

    /**
     * Every message starts here: a reset sent at the last return is answered
     * <b>before</b> anything of the next borrower goes out. That keeps the
     * deferred reset exactly as safe as the one that waited - no statement
     * ever reaches a session whose reset was not confirmed.
     */
    private WireBuffer command(byte tag) throws SQLException {
        if (loading) {
            throw loadUnderWay();
        }
        if (answerOwed) {
            throw stillOwed();
        }
        if (replicating && tag != PgProtocol.COPY_DATA && tag != PgProtocol.COPY_DONE) {
            throw new SQLException("this connection is streaming changes - close the "
                    + "PgReplicationStream before anything else", "55000");
        }
        settleDiscard();
        return channel.begin(tag);
    }

    // ---- logical replication --------------------------------------------

    /** Whether a replication stream holds the connection - see PgReplicationStream. */
    private boolean replicating;
    /** The last position received, the last one the caller has made safe, and when told. */
    private long replicationReceived;
    private long replicationFlushed;
    private long replicationToldAt;

    /** How often the server hears where this client stands, at the least. */
    private static final long STATUS_NANOS = java.util.concurrent.TimeUnit.SECONDS.toNanos(10);
    /** Microseconds from 1970 to 2000-01-01, PostgreSQL's epoch. */
    private static final long PG_EPOCH_MICROS = 946_684_800_000_000L;

    public boolean isReplicating() {
        return replicating;
    }

    /** Counts the streams started on this session; the one running is the last. */
    private long replicationStarts;

    /**
     * Which start the running stream is - 0 when none runs. A stream that
     * the server ended is not the one a later start runs, so it does not
     * read, acknowledge or end its successor's.
     */
    public long replicationStream() {
        return replicating ? replicationStarts : 0;
    }

    /**
     * Sends {@code START_REPLICATION ...} and takes the stream it opens.
     *
     * @throws SQLException ({@code 55000}) on a connection without
     *         {@code replication=database}, or what the server refused
     */
    public void startReplication(String command, long from) throws SQLException {
        if (settings == null || !settings.replication()) {
            throw new SQLException("logical replication needs a connection opened with "
                    + "replication=database", "55000");
        }
        flushPipeline();
        try {
            flushPending();
            WireBuffer out = command(PgProtocol.QUERY);
            out.putCString(command);
            channel.end();
            channel.flush();
            SQLException failure = null;
            while (true) {
                byte tag = channel.nextMessage();
                switch (tag) {
                    case PgProtocol.COPY_BOTH_RESPONSE -> {
                        channel.endMessage();
                        replicating = true;
                        replicationStarts++;
                        replicationReceived = from;
                        replicationFlushed = from;
                        replicationToldAt = System.nanoTime();
                        return;
                    }
                    case PgProtocol.ERROR_RESPONSE -> {
                        SQLException error = readError();
                        if (failure == null) {
                            failure = error;
                        }
                    }
                    case PgProtocol.READY_FOR_QUERY -> {
                        ready();
                        channel.endMessage();
                        throw failure != null ? failure : new SQLException("the server did "
                                + "not start a replication stream", "08P01");
                    }
                    case PgProtocol.ROW_DESCRIPTION, PgProtocol.DATA_ROW,
                         PgProtocol.COMMAND_COMPLETE -> channel.endMessage();
                    default -> handleAsynchronous(tag);
                }
            }
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while starting replication", e);
        }
    }

    /**
     * The next change of the stream; keepalives are answered on the way.
     * Null once the server has ended the stream.
     */
    public PgReplicationStream.Change readReplication() throws SQLException {
        requireReplicating();
        try {
            while (true) {
                if (System.nanoTime() - replicationToldAt > STATUS_NANOS) {
                    sendReplicationStatus(false);
                }
                byte tag = channel.nextMessage();
                switch (tag) {
                    case PgProtocol.COPY_DATA -> {
                        WireBuffer in = channel.message();
                        byte kind = in.getByte();
                        if (kind == 'w') {
                            long start = longOf(in);
                            long end = longOf(in);
                            longOf(in);                       // the server's clock
                            int length = channel.messageRemaining();
                            byte[] data = new byte[length]; // seclume-allow: the database's changes, application data, not a secret
                            java.lang.foreign.MemorySegment.copy(in.segment(), in.position(),
                                    java.lang.foreign.MemorySegment.ofArray(data), 0, length);
                            channel.endMessage();
                            replicationReceived = later(replicationReceived, start);
                            if (System.nanoTime() - replicationToldAt > STATUS_NANOS) {
                                // A wait that ran past the interval reports
                                // now - not at the next read, however late.
                                sendReplicationStatus(false);
                            }
                            return PgReplicationStream.Change.received(start, end, data);
                        }
                        if (kind == 'k') {
                            long end = longOf(in);
                            longOf(in);
                            boolean reply = in.getByte() != 0;
                            channel.endMessage();
                            replicationReceived = later(replicationReceived, end);
                            if (reply) {
                                sendReplicationStatus(false);
                            }
                            continue;
                        }
                        channel.endMessage();
                        throw WireBuffer.malformed("a replication message of kind "
                                + (kind & 0xff));
                    }
                    case PgProtocol.COPY_DONE -> {
                        channel.endMessage();
                        finishReplication(false);
                        return null;
                    }
                    case PgProtocol.ERROR_RESPONSE -> {
                        SQLException error = readError();
                        replicating = false;
                        throw brokenConnection("the server ended the replication stream: "
                                + error.getMessage(), new IOException(error));
                    }
                    default -> handleAsynchronous(tag);
                }
            }
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while streaming changes", e);
        }
    }

    /**
     * Tells the server that everything up to {@code lsn} is safe on the
     * caller's side: it may let go of the WAL before it.
     */
    public void acknowledgeReplication(long lsn) throws SQLException {
        requireReplicating();
        replicationFlushed = later(replicationFlushed, lsn);
        replicationReceived = later(replicationReceived, replicationFlushed);
        try {
            sendReplicationStatus(false);
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while acknowledging changes", e);
        }
    }

    /** Ends the stream: CopyDone, and the server's answers to it read to the end. */
    public void stopReplication() throws SQLException {
        if (!replicating) {
            return;
        }
        try {
            sendReplicationStatus(false);
            channel.begin(PgProtocol.COPY_DONE);
            channel.end();
            channel.flush();
            finishReplication(true);
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while ending replication", e);
        }
    }

    private void finishReplication(boolean weEnded) throws IOException, SQLException {
        boolean doneSent = !weEnded;
        if (!weEnded) {
            channel.begin(PgProtocol.COPY_DONE);      // our half of the stream, too
            channel.end();
            channel.flush();
        }
        SQLException failure = null;
        while (true) {
            byte tag = channel.nextMessage();
            switch (tag) {
                case PgProtocol.COPY_DATA, PgProtocol.COPY_DONE, PgProtocol.COMMAND_COMPLETE,
                     PgProtocol.ROW_DESCRIPTION, PgProtocol.DATA_ROW -> channel.endMessage();
                case PgProtocol.ERROR_RESPONSE -> {
                    SQLException error = readError();
                    if (failure == null) {
                        failure = error;
                    }
                }
                case PgProtocol.READY_FOR_QUERY -> {
                    ready();
                    channel.endMessage();
                    replicating = false;
                    if (failure != null && !doneSent) {
                        throw failure;
                    }
                    return;
                }
                default -> handleAsynchronous(tag);
            }
        }
    }

    private void sendReplicationStatus(boolean replyNow) throws IOException, SQLException {
        WireBuffer out = channel.begin(PgProtocol.COPY_DATA);
        out.putByte((byte) 'r');
        putLong(out, replicationReceived);            // written
        putLong(out, replicationFlushed);             // flushed
        putLong(out, replicationFlushed);             // applied
        putLong(out, System.currentTimeMillis() * 1000 - PG_EPOCH_MICROS); // seclume-allow: the status message carries the wall-clock time the protocol asks for, it measures nothing
        out.putByte((byte) (replyNow ? 1 : 0));
        channel.end();
        channel.flush();
        replicationToldAt = System.nanoTime();
    }

    private void requireReplicating() throws SQLException {
        if (!replicating) {
            throw new SQLException("no replication stream is open on this connection", "55000");
        }
    }

    private static long longOf(WireBuffer in) {
        return ((long) in.getInt() << 32) | (in.getInt() & 0xffff_ffffL);
    }

    private static void putLong(WireBuffer out, long value) {
        out.putInt((int) (value >>> 32));
        out.putInt((int) value);
    }

    /**
     * How many times the server has dropped every prepared statement of this
     * session - a {@code DISCARD ALL} or {@code DEALLOCATE ALL}, the pool's
     * or the application's own. A plan parsed before the last one is gone.
     */
    private long deallocations;

    /** See {@link #deallocations}: a plan parsed at another count must be parsed again. */
    public long deallocations() {
        return deallocations;
    }

    /** A CommandComplete's tag - noting one that dropped every prepared statement. */
    private String commandComplete() {
        String tag = channel.message().readCString();
        // DEALLOCATE PREPARE ALL answers DEALLOCATE ALL as well.
        if (tag.equals("DISCARD ALL") || tag.equals("DEALLOCATE ALL")) {
            deallocations++;
        }
        return tag;
    }

    /**
     * {@link #commandComplete} for one of many: the rows of a batch are answered alike,
     * {@code INSERT 0 1} a thousand times, and one text does for all of them. Where the same
     * answer means that something was done once more it is read anew.
     */
    private String repeatedCommandComplete() {
        WireBuffer in = channel.message();
        int at = in.position();
        long length = tagSent.byteSize();
        if (length > 0 && in.remaining() == length
                && MemorySegment.mismatch(in.segment(), at, at + length, tagSent, 0, length) < 0) {
            in.position(in.limit());
            return tagRead;
        }
        long before = deallocations;
        String tag = commandComplete();
        if (deallocations == before) {
            tagSent = MemorySegment.ofArray(in.segment().asSlice(at, in.position() - at)
                    .toArray(java.lang.foreign.ValueLayout.JAVA_BYTE));
            tagRead = tag;
        }
        return tag;
    }

    /** Whether a {@code DISCARD ALL} sent at the last return still owes its answer. */
    public boolean discardOwed() {
        return discardOwed;
    }

    /** Whether that answer, if one is owed, has arrived - see PgChannel.hasInput. */
    public boolean discardAnswered() {
        return !discardOwed || channel.hasInput();
    }

    /**
     * Reads the answer to a {@code DISCARD ALL} sent at the last return. A
     * refused one ends the session: whatever the last borrower left in it is
     * still there, and the next one must not get it.
     */
    public void settleDiscard() throws SQLException {
        if (!discardOwed) {
            return;
        }
        discardOwed = false;
        try {
            lastCommandTag = "";
            runUntilReady(null);
            forgetNotifications();               // what came ahead of the UNLISTEN in it
            if (!lastCommandTag.equals("DISCARD ALL")) {
                // Another statement's answer taken for the reset's: the session is out of
                // step, and whatever the last borrower left may still be in it.
                channel.close();
                throw new SQLException("the answer read for the session reset was not the "
                        + "reset's (" + lastCommandTag + ") - the connection is closed", "08006");
            }
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while resetting the session", e);
        } catch (SQLException refused) {
            channel.close();
            throw new SQLException("the session reset sent when the connection was last "
                    + "returned failed - the connection is closed", "08006", refused);
        }
    }

    /**
     * {@code DISCARD ALL} sent now, its answer read before the next message -
     * see {@link #command}. The pool calls this on every return; waiting there
     * was a full round trip per borrow in which nobody needed the answer, and
     * the server can do the reset while the connection sits in the pool.
     */
    public void discardAllLater() throws SQLException {
        flushPipeline();
        try {
            int carried = writePending();
            WireBuffer out = command(PgProtocol.QUERY);
            out.putCString("discard all");
            channel.end();
            channel.flush();
            discardOwed = true;                   // its answer comes after theirs, whatever they say
            forgetNotifications();
            readCarried(carried, -1);             // the reset supersedes all earlier settings
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while resetting the session", e);
        }
    }

    // ---- a statement whose answer is read later --------------------------

    /** Whether the answer to {@link #sendForLater} is still to be read. */
    private boolean answerOwed;
    /**
     * The first message of that answer, when {@link #answerArrived} has read it - its body
     * still current in the channel, and the answer begun. 0 while nothing of it was read.
     */
    private byte heldTag;
    /** Messages read while the answer was owed that were not part of it - see {@link #asidesRead}. */
    private long asidesRead;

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
        noNul(sql);
        if (answerOwed) {
            throw stillOwed();
        }
        flushPipeline();
        settleDiscard();
        try {
            beforeStatement();
            WireBuffer out = command(PgProtocol.QUERY);
            out.putCString(sql);
            channel.end();
            channel.flush();
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while sending a statement", e);
        }
        answerOwed = true;
        heldTag = 0;
        lastCommandTag = "";
    }

    /** Whether the answer to {@link #sendForLater} is still to be read. */
    public boolean answerOwed() {
        return answerOwed;
    }

    /**
     * Whether that answer has begun to arrive, looked at without waiting for it. Messages the
     * server sends on its own while the statement runs - a notice, a parameter, a notification
     * - are read and set aside here, and the answer is still owed after them; they are counted
     * in {@link #asidesRead}. Once the answer's first message is read the session is no longer
     * at a point it can be handed over from, and {@link #readLaterAnswer} reads the rest.
     *
     * <p>True when nothing is owed. A transport that cannot tell whether bytes wait counts as
     * one where they do: the answer is then read, and waited for, at once.
     */
    public boolean answerArrived() throws SQLException {
        if (!answerOwed || heldTag != 0) {
            return true;
        }
        try {
            while (channel.hasInput()) {
                byte tag = nextExecutionMessage();
                if (tag == PgProtocol.NOTICE_RESPONSE || tag == PgProtocol.PARAMETER_STATUS
                        || tag == PgProtocol.NOTIFICATION_RESPONSE) {
                    handleAsynchronous(tag);
                    asidesRead++;
                    continue;
                }
                heldTag = tag;
                return true;
            }
            return false;
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while a statement ran", e);
        }
    }

    /**
     * How many messages {@link #answerArrived} read beside the answer. A description of this
     * session taken before the number changed is behind its stream; one taken after is not.
     */
    public long asidesRead() {
        return asidesRead;
    }

    /**
     * Reads the answer {@link #sendForLater} left owed, waiting for it as long as it takes - in
     * this session object or in one it was handed to. Rows are read and dropped.
     *
     * @return the rows the statement changed, as its command tag says; -1 when the tag says
     *         none (a CALL, DDL)
     * @throws SQLException the statement's own error - the answer is read either way, and the
     *         session takes statements again
     */
    public long readLaterAnswer() throws SQLException {
        if (!answerOwed) {
            throw new SQLException("no statement's answer is owed on this session", "HY010");
        }
        try {
            runUntilReady(null);
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the connection broke while reading a statement's answer", e);
        } finally {
            answerOwed = false;                  // read to its end, or the connection is gone
        }
        return countOf(lastCommandTag);
    }

    /** The count at the end of a command tag ({@code UPDATE 5}, {@code INSERT 0 5}), or -1. */
    public static long countOf(String tag) {
        int space = tag.lastIndexOf(' ');
        if (space < 0 || space == tag.length() - 1) {
            return -1;
        }
        String verb = tag.substring(0, tag.indexOf(' '));
        if (!java.util.Set.of("INSERT", "UPDATE", "DELETE", "MERGE", "SELECT", "MOVE", "FETCH",
                "COPY").contains(verb)) {
            return -1;
        }
        try {
            return Long.parseLong(tag.substring(space + 1));
        } catch (NumberFormatException notANumber) {
            return -1;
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

    /** Short form for statements without a result. */
    public void execute(String sql) throws SQLException {
        noNul(sql);
        // Anything that really needs an answer sends the block first - that
        // is the promise of the pipeline: it saves round trips nobody waited
        // for, never a value somebody asked for.
        flushPipeline();

        simpleQuery(sql, null);
    }

    private void readRowDescription() {
        WireBuffer in = channel.message();
        int count = in.getShort() & 0xffff;
        List<Field> list = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            String name = in.readCString();
            Field field = new Field(name, in.getInt(), in.getShort(), in.getInt(),
                    in.getShort(), in.getInt(), in.getShort());
            // Binary only where this driver asks for it - the types it decodes
            // binary. A server that claimed binary for a column asked as text
            // had its bytes read as whatever binaryAt makes of them.
            if (field.format() != 0 && (field.format() != 1
                    || !space.seclume.postgresql.jdbc.PgOids.readsBinary(field.typeOid()))) {
                throw WireBuffer.malformed("a column in format " + field.format()
                        + " of type " + field.typeOid() + ", which this driver never asks for");
            }
            list.add(field);
        }
        fields = List.copyOf(list);
        channel.endMessage();
    }

    /**
     * Reads one row - into the same window every time.
     *
     * <p>A {@link Row} is only valid until the next one is read, so there is
     * no reason to build a new one: that would be the window plus its two
     * index arrays, three objects per row, for a result the caller walks once.
     */
    private Row readDataRow() {
        WireBuffer in = channel.message();
        int count = in.getShort() & 0xffff;
        // As many values as the RowDescription has columns, or the row is not
        // this result's. One too few, and the reader took the missing cell's
        // place and length from the row before - offsets into the same buffer,
        // so another row's value came back as this one's, without a word.
        if (!fields.isEmpty() && count != fields.size()) {
            throw WireBuffer.malformed("a row of " + count + " values in a result of "
                    + fields.size() + " columns");
        }
        if (rowOffsets.length < count) {
            rowOffsets = new int[count]; // seclume-allow: column offsets of a row, not a secret
            rowLengths = new int[count]; // seclume-allow: column lengths of a row, not a secret
        }
        for (int i = 0; i < count; i++) {
            int length = in.getInt();
            rowLengths[i] = length;
            if (length >= 0) {
                rowOffsets[i] = in.position();
                in.skip(length);
            } else {
                rowOffsets[i] = -1;
            }
        }
        if (row == null) {
            row = new Row(in, fields, rowOffsets, rowLengths);
        }
        row.reset(in, fields, rowOffsets, rowLengths, count);
        return row;
    }

    /** ParameterStatus, Notice, Notification - everything that may arrive at any time. */
    private void handleAsynchronous(byte tag) {
        WireBuffer in = channel.message();
        switch (tag) {
            case PgProtocol.PARAMETER_STATUS -> {
                String name = in.readCString();
                String value = in.readCString();
                if (!parameters.containsKey(name) && parameters.size() >= MAX_PARAMETERS) {
                    // A server naming parameters without end filled the heap.
                    throw WireBuffer.malformed("more than " + MAX_PARAMETERS
                            + " server parameters");
                }
                if ("client_encoding".equals(name) && !"UTF8".equalsIgnoreCase(value)) {
                    // Every string is read and written as UTF-8. Another
                    // encoding - an application's SET, a function's SET
                    // client_encoding - garbles data, and with SJIS or GBK
                    // reopens the multibyte quoting hole. pgJDBC closes the
                    // connection too.
                    throw WireBuffer.malformed("the server switched client_encoding to "
                            + value + "; this driver speaks UTF8 only");
                }
                if ("DateStyle".equals(name) && !value.startsWith("ISO")) {
                    // getString hands on the server's text, and a date read
                    // as 28.11.2026 or 11/28/2026 is not one a caller can
                    // parse back. pgjdbc refuses such a session too.
                    throw WireBuffer.malformed("the server's DateStyle was changed to " + value
                            + "; this driver needs a DateStyle beginning with ISO");
                }
                parameters.put(name, value);
            }
            case PgProtocol.BACKEND_KEY_DATA -> {
                backendProcessId = in.getInt();
                backendSecretKey = in.getInt();
            }
            case PgProtocol.NOTIFICATION_RESPONSE -> {
                int from = in.getInt();
                String name = in.readCString();
                String payload = in.readCString();
                if (notifications.size() >= NOTIFICATIONS_KEPT) {
                    notifications.pollFirst();           // the oldest goes, and is counted
                    notificationsDropped++;
                }
                notifications.addLast(new PgNotification(from, name, payload));
            }
            case PgProtocol.NOTICE_RESPONSE -> {
                // The server's notices are of no interest here yet; they
                // belong on SQLWarning later.
            }
            default -> {
                // Unknown messages are skipped - the server may extend the
                // protocol, and an unknown tag is not an error.
            }
        }
        channel.endMessage();
    }

    /**
     * The values the statement under way bound with setSensitive - masked in an
     * ErrorResponse before it is decoded; see {@link space.seclume.internal.jdbc.SensitiveEcho}.
     */
    private java.util.List<space.seclume.internal.jdbc.NativeValue> sensitive = java.util.List.of();

    /** One more execution of the same group: the server may quote a value of any of them. */
    private void alsoSensitive(java.util.List<space.seclume.internal.jdbc.NativeValue> more) {
        sensitive = space.seclume.internal.jdbc.NativeValue.both(sensitive, more);
    }

    /** Reads an ErrorResponse into a {@link PgException}. */
    private PgException readError() {
        WireBuffer in = channel.message();
        if (!sensitive.isEmpty()) {
            space.seclume.internal.jdbc.SensitiveEcho.mask(in.segment(), in.position(),
                    in.position() + channel.messageRemaining(), sensitive);
        }
        String message = "unknown error";
        String sqlState = "XX000";
        String severity = "ERROR";
        String detail = null;
        while (channel.messageRemaining() > 0) {
            byte type = in.getByte();
            if (type == 0) {
                break;
            }
            String value = in.readCString();
            switch (type) {
                case 'M' -> message = value;
                case 'C' -> sqlState = value;
                case 'S', 'V' -> severity = value;
                case 'D' -> detail = value;
                default -> {
                    // Position, file, line and the remaining fields are of
                    // no use to anybody here.
                }
            }
        }
        channel.endMessage();
        PgException error = new PgException(space.seclume.internal.ServerText.printable(message),
                sqlState, severity, space.seclume.internal.ServerText.printable(detail));
        if (severity.equals("FATAL") || severity.equals("PANIC")) {
            fatal = error;
        }
        return error;
    }

    /** What the server said last before it closed the connection - see brokenConnection. */
    private PgException fatal;

    private SQLException protocolError(String message) {
        return new SQLException(message, "08P01");
    }

    /** The database of a session taken over, which its login named elsewhere. */
    public void database(String name) {
        database = name;
    }

    /** The database this session is connected to. */
    public String database() {
        return database;
    }

    /** The server parameters from the login ({@code server_version} and others). */
    public Map<String, String> parameters() {
        return Map.copyOf(parameters);
    }

    public List<Field> fields() {
        return fields;
    }

    public String lastCommandTag() {
        return lastCommandTag;
    }

    /**
     * The method this session was logged in with - {@code scram-sha-256},
     * {@code md5}, {@code password}, {@code cert} or {@code trust}. Useful in bug reports and
     * the only honest way to show in a test which path actually ran.
     */
    public String authenticationMethod() {
        return authenticationMethod;
    }

    public char transactionStatus() {
        return transactionStatus;
    }

    /** The status once what waits has gone out, as it does when this session is handed over. */
    public char statusHandedOver() {
        return hasPendingBegin() ? 'T' : transactionStatus;
    }

    /**
     * The status this session was handed over with. The next answer of the server says it
     * too, but what is decided before that - whether a savepoint is due, whether a setting
     * is part of a transaction - took an open transaction for none.
     */
    public void takenOverIn(char status, boolean nothingRun) {
        transactionStatus = status;
        untouched = nothingRun && status == 'T';
        wrote = status == 'T' && !nothingRun;     // or it may have: asked for ahead of the COMMIT
    }

    public int backendProcessId() {
        return backendProcessId;
    }

    /**
     * Asks the server to stop whatever this connection is doing.
     *
     * <p>Out of band, on a connection of its own, because the one running the
     * statement is blocked on its answer. A second socket is opened to the
     * same server, the sixteen bytes of a {@code CancelRequest} go down it,
     * and it is closed again - see
     * {@link PgChannel#sendCancelRequest}. The server sends nothing back and
     * this call does not wait for anything: <b>a cancellation that was ignored
     * and one that worked look exactly the same from here.</b> What the caller
     * sees is the statement it interrupted failing, or finishing, on its own
     * thread.
     *
     * <p>The race is in the protocol: a cancel sent while nothing is running is
     * discarded by the server, one sent in the gap between two statements can
     * stop the second. So it goes out only while {@code run} is running, and the
     * end of that execution waits until the server has taken it - see
     * {@link space.seclume.internal.jdbc.CancelGate}. Without a run to ask, the
     * gap is there.
     *
     * <p>Safe from another thread, and that is the only way it is ever called:
     * it touches nothing this session owns except two numbers that were
     * written once during the login.
     *
     * @throws SQLException if this session cannot be cancelled - a resumed
     *                      stream, or a server that sent no key
     */
    public void cancel() throws SQLException {
        cancel(null);
    }

    /** @param run the execution to stop, or null for whatever runs */
    public void cancel(space.seclume.internal.jdbc.CancelGate.Run run) throws SQLException {
        Settings where = settings;
        if (where == null) {
            throw new SQLException("this session was resumed rather than opened, so it does "
                    + "not know which server to send a cancellation to", "0A000");
        }
        if (backendProcessId == 0) {
            throw new SQLException("the server sent no BackendKeyData, so there is no key "
                    + "to cancel with", "0A000");
        }
        if (!channel.isAwaitingAnswer()) {
            // Nothing is running, so there is nothing to cancel - and sending
            // it anyway would stop the next statement instead, which is the
            // whole trap in PostgreSQL's cancellation. See
            // PgChannel#isAwaitingAnswer.
            return;
        }
        PgChannel aside;
        try {
            aside = PgChannel.connect(where.host(), where.port(),
                    where.connectTimeoutMillis());
        } catch (IOException | WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException("cannot reach "
                    + where.host() + ":" + where.port() + " to cancel", "08001", e);
        }
        try {
            negotiateTls(aside, where);
            space.seclume.internal.jdbc.CancelGate.send(run, () -> {
                if (channel.isAwaitingAnswer()) {
                    deliver(aside);
                }
            });
        } catch (WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException(
                    "the cancellation could not be sent: " + e.getMessage(), "08006", e);
        } finally {
            aside.close();
        }
    }

    /** How long the end of a statement waits at most for its cancellation to have arrived. */
    private static final int CANCEL_WAIT_MILLIS = 2_000;

    /** Sends the request and waits for the server to close: by then the backend has it. */
    private void deliver(PgChannel aside) throws SQLException {
        try {
            aside.sendCancelRequest(backendProcessId, backendSecretKey);
        } catch (IOException e) {
            throw new SQLNonTransientConnectionException(
                    "the cancellation could not be sent: " + e.getMessage(), "08006", e);
        }
        space.seclume.internal.Transport stream = aside.transport();
        java.nio.ByteBuffer nothing = java.nio.ByteBuffer.allocateDirect(256);
        try {
            stream.networkTimeout(CANCEL_WAIT_MILLIS);
            while (stream.read(nothing) >= 0) {
                nothing.clear();
            }
        } catch (IOException late) {
            // It is on its way, and more there is not to know.
        }
    }

    /**
     * The connection is gone, and the session with it.
     *
     * <p><b>Closing here is the point.</b> After an IO failure the protocol
     * state is unknown - a half-read message, a statement whose answer never
     * came - so every further call would fail the same way. Saying so through
     * {@code isClosed()} is what lets a pool throw the connection away instead
     * of handing it out again; without it a database that goes away for two
     * seconds takes the pool with it for as long as requests keep arriving
     * faster than the pool's validation window. Found by the chaos benchmark,
     * where it happened on every request.
     *
     * <p><b>Two causes, and they are the same fact seen from two places.</b>
     * An {@link IOException} is the socket saying so. A
     * {@link WireBuffer.Truncated} is this driver saying so: a message
     * announced more bytes than it brought, so what follows it is not where
     * the protocol says it is, and every byte after that would be read at the
     * wrong offset.
     *
     * <p><b>And what it last saw, when it was recording.</b> The flight
     * recorder's tail is attached here and not offered separately, because
     * this is the one place somebody is certain to look: a stream that went
     * out of step shows it in the order of the last few messages and in
     * nothing else, and by the time anybody thinks to ask, the connection is
     * closed. See {@link space.seclume.Flight}.
     *
     * <p><b>The second used to escape as an unchecked exception.</b>
     * {@code Truncated} is an {@code IllegalStateException}, nothing in this
     * driver caught it, and so a malformed answer came out of
     * {@code Statement.executeQuery} - a method whose signature promises
     * {@link SQLException} and nothing else. An application catches
     * {@code SQLException}; that is what a framework's retry and its
     * connection-health check are written against. An unchecked exception from
     * inside a decoder goes past all of it, is logged as a bug in the
     * application, and leaves a connection in a pool that nobody marked
     * broken. Found by the fuzz corpus on 23.09.2026.
     */
    private SQLException brokenConnection(String what, Exception cause) {
        String flight = channel.flightTail();
        channel.close();
        if (fatal != null && cause instanceof IOException) {
            // The server has said why it closed - shut down, terminated by an administrator,
            // idle for too long. "The connection broke" hid that, and made of a COMMIT it had
            // never looked at one whose outcome nobody knows.
            PgException said = flight == null ? fatal : new PgException(fatal.getMessage()
                    + " - " + flight, fatal.getSQLState(), fatal.severity(), fatal.detail());
            fatal = null;
            said.addSuppressed(cause);
            return said;
        }
        // A message the server sent whole but wrong is a protocol violation,
        // not a line that went dead - the connection is lost either way, the
        // class tells an operator which of the two to look for.
        String state = cause instanceof WireBuffer.Truncated cut && !cut.endOfData()
                ? "08P01" : "08006";
        return new SQLNonTransientConnectionException(
                flight == null ? what : what + " - " + flight, state, cause);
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

    /** The channel underneath - for tests that have to look at the transport. */
    PgChannel channel() {
        return channel;
    }

    /**
     * The transport carrying this session, for whoever may take it apart.
     *
     * <p>One of the three methods a connection has to offer before anything
     * else can move it: what it is on, whether it is at rest, and a way to put
     * something else underneath. They are here and the moving is not, because
     * a driver that also knows how to move a socket has taken a decision that
     * belongs to whoever deploys it.
     */
    public space.seclume.internal.Transport transport() {
        return channel.transport();
    }

    /**
     * Whether the <b>driver</b> has nothing in flight.
     *
     * <p>Half of the quiescent point, and only half: this says nothing
     * half-written and nothing half-read on this side. What the kernel still
     * holds - unacknowledged bytes, unread bytes - is the other half, and only
     * the transport knows it. A connection can satisfy one and not the other,
     * and taking it apart then loses bytes silently.
     */
    public boolean isIdle() {
        return channel.isIdle();
    }

    /** Whether this session is carried by TLS at all. */
    public boolean isEncrypted() {
        return channel.isEncrypted();
    }

    /**
     * Whether the encryption on this session, if any, is state we can write
     * down.
     *
     * <p>The fourth question a mover has to ask, and the one whose answer
     * changed. While the drivers reached TLS only through an
     * {@code SSLEngine} it was always no: that class hands out neither the
     * keys nor the record sequence numbers, by design, so such a connection
     * can be frozen and thawed <b>in this process</b> - where the engine is an
     * object that stays put - and cannot leave it. On this project's own TLS
     * stack the state is ours, in memory we allocated, and it travels.
     *
     * <p>An unencrypted connection answers yes, because there is nothing to
     * carry.
     */
    public boolean encryptionCanTravel() {
        return channel.encryptionCanTravel();
    }

    /**
     * Puts another transport under this session.
     *
     * <p>The protocol state does not move and does not need to: the parser,
     * the prepared plans and the buffers are objects that never learn anything
     * happened. What changes is where the bytes come from.
     *
     * <p><b>The old transport is not closed here.</b> Closing it while the
     * server may still retransmit is what answers that retransmission with an
     * RST, and the order in which the two happen is the caller's to get right
     * - it differs between a move inside one machine and a move between two.
     *
     * @throws SQLException if the driver is not idle, which it checks; whether
     *                      the kernel is, it cannot
     */
    public void replaceTransport(space.seclume.internal.Transport replacement)
            throws SQLException {
        try {
            channel.replaceTransport(replacement);
        } catch (IOException | WireBuffer.Truncated e) {
            throw brokenConnection("the transport could not be replaced: " + e.getMessage(), e);
        }
    }

    @Override
    public void close() {
        try {
            if (channel.isOpen()) {
                channel.begin(PgProtocol.TERMINATE);
                channel.end();
                channel.flush();
            }
        } catch (IOException ignored) {
            // When hanging up an error has no consequences.
        } finally {
            channel.close();
        }
    }

    /**
     * What an authenticated stream is, once it has left its session.
     *
     * <p>Three facts beside the socket, and each is here because a decoder
     * cannot derive it: the server's {@code ParameterStatus} set - client
     * encoding, date style, whether timestamps are integers - which a
     * successor would otherwise have to guess and would guess wrong about
     * dates; the backend's process id and secret, without which nothing can
     * cancel a running query; and, when the stream was encrypted, the TLS
     * layer that is still live on it. The transaction status is not
     * in here on purpose: it is in the next {@code ReadyForQuery}, which the
     * stream carries anyway.
     *
     * @param stream the socket, still logged in, positioned at a message
     *               boundary
     */
    public record Detached(space.seclume.internal.Transport stream,
                           java.util.Map<String, String> parameters,
                           int backendProcessId, int backendSecretKey,
                           space.seclume.internal.TlsLayer tls, boolean answerOwed) {

        /** Nothing owed: a session handed over between statements. */
        public Detached(space.seclume.internal.Transport stream,
                        java.util.Map<String, String> parameters,
                        int backendProcessId, int backendSecretKey,
                        space.seclume.internal.TlsLayer tls) {
            this(stream, parameters, backendProcessId, backendSecretKey, tls, false);
        }

        /** A stream that was in the clear, and therefore carries no encryption. */
        public Detached(space.seclume.internal.Transport stream,
                        java.util.Map<String, String> parameters,
                        int backendProcessId, int backendSecretKey) {
            this(stream, parameters, backendProcessId, backendSecretKey, null);
        }
    }

    /**
     * Hands the authenticated stream over and finishes this session object.
     *
     * <p>For handing a logged-in connection to another holder: the login
     * happens once, in the process that has the credential, and whoever
     * receives the stream never needs one. What that is used for is not this
     * class's business; what it owes is a stream that can be picked up, and
     * {@link #resume} is the other end of it.
     *
     * <p>Two refusals rather than two surprises:
     *
     * <ul>
     *   <li>not at a quiescent point - a stream with an answer half read is
     *       not something anybody else can take over, and the check is the
     *       same {@code isIdle} a freeze uses;
     *   <li>encrypted on the JDK's TLS - an {@code SSLEngine} does not hand
     *       out its traffic secrets or its record sequence numbers, by
     *       design, so there is nothing that could go with the stream and the
     *       refusal stays.
     * </ul>
     *
     * <p>On seclume's own stack it does not refuse. The TLS layer is handed
     * out with the socket, and {@link #resume(space.seclume.internal.Transport,
     * java.util.Map, int, int, space.seclume.internal.TlsLayer) resume} takes
     * it up - the same connection, a different session object, and a server
     * that is told nothing.
     *
     * <p>Afterwards this session is finished: the channel reports itself
     * closed, and the transport belongs to the caller.
     */
    public Detached detach() throws SQLException {
        settleDiscard();                         // its answer may still be on the way
        if (!channel.isIdle() || heldTag != 0) {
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
            sendWhatWaits();                     // sendForLater sent it already
        }
        space.seclume.internal.Transport stream = channel.transport();
        java.util.Map<String, String> snapshot = java.util.Map.copyOf(parameters);
        space.seclume.internal.TlsLayer tls = channel.tlsLayer();
        channel.release(tls != null);
        return new Detached(stream, snapshot, backendProcessId, backendSecretKey, tls,
                answerOwed);
    }

    private void sendWhatWaits() throws SQLException {
        boolean nothingRun = transactionUntouched();
        flushPending();
        untouched = nothingRun && transactionStatus == 'T';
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
        settleDiscard();                         // its answer may still be on the way
        if (!channel.isIdle() || heldTag != 0) {
            throw new SQLException("this session has work in flight - it can only be "
                    + "described at a quiescent point", "25000");
        }
        if (channel.isEncrypted() && !channel.encryptionCanTravel()) {
            throw new SQLException("this session is encrypted on the JDK's TLS, whose keys "
                    + "cannot leave the SSLEngine that holds them", "0A000");
        }
        if (!answerOwed) {
            sendWhatWaits();
        }
        return new Detached(channel.transport(), java.util.Map.copyOf(parameters),
                backendProcessId, backendSecretKey, channel.tlsLayer(), answerOwed);
    }

    /**
     * Notifications the server sent and nobody has taken yet - they arrive
     * with any answer, and wait here for {@link #takeNotifications}.
     */
    private final java.util.ArrayDeque<PgNotification> notifications = new java.util.ArrayDeque<>();

    /** How many wait here at most; beyond it the oldest go. */
    private static final int NOTIFICATIONS_KEPT = 10_000;

    /** How many went that way - a listener that never takes them should find out. */
    private long notificationsDropped;

    /**
     * The notifications that arrived, oldest first, and taken.
     *
     * @param ask when nothing waits here yet, ask the server with a bare
     *            {@code Sync}: one round trip that brings whatever it has
     *            queued for this connection - and does nothing else, not
     *            even begin the transaction a pending {@code BEGIN} would
     */
    public java.util.List<PgNotification> takeNotifications(boolean ask) throws SQLException {
        if (ask && notifications.isEmpty() && channel.canPollNotifications()) {
            try {
                command(PgProtocol.SYNC);
                channel.end();
                channel.flush();
                runUntilReady(null);
            } catch (IOException | WireBuffer.Truncated e) {
                throw brokenConnection("the connection broke while asking for notifications", e);
            }
        }
        java.util.List<PgNotification> taken = new java.util.ArrayList<>(notifications);
        notifications.clear();
        return taken;
    }

    /**
     * What the last borrower listened to is not the next one's: channel and payload of up to
     * {@value #NOTIFICATIONS_KEPT} of them outlived the reset here, while the server had
     * forgotten who listened.
     */
    private void forgetNotifications() {
        notifications.clear();
        notificationsDropped = 0;
    }

    /** How many notifications were dropped because nobody took them in time. */
    public long notificationsDropped() {
        return notificationsDropped;
    }

    /** Cancelling a running query needs this key. */
    int backendSecretKey() {
        return backendSecretKey;
    }

    /** The later of two WAL positions - unsigned: the upper half is positions too. */
    static long later(long a, long b) {
        return Long.compareUnsigned(a, b) >= 0 ? a : b;
    }
}
