package space.seclume.mysql.jdbc;

import space.seclume.Pipelined;
import space.seclume.RoundTrips;
import space.seclume.Secured;
import java.sql.Array;
import java.sql.Blob;
import java.sql.CallableStatement;

import space.seclume.internal.jdbc.CallSyntax;
import java.sql.Clob;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.NClob;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLClientInfoException;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.SQLWarning;
import java.sql.SQLXML;
import java.sql.Savepoint;
import java.sql.Statement;
import java.sql.Struct;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.Executor;

import space.seclume.mysql.MySession;

/**
 * A JDBC connection on top of a {@link MySession}.
 *
 * <p>The connection holds no password. It needed one when it was opened, and
 * that one lived in native memory which was zeroed afterwards.
 *
 * <p>Unlike with PostgreSQL, the database can be switched here ({@code USE})
 * and a savepoint can be set - MySQL can do both, so this driver can too.
 */
public final class MyConnection implements Connection, space.seclume.internal.jdbc.Fronted,
        space.seclume.internal.jdbc.BranchGuarded, RoundTrips, Pipelined, Secured, space.seclume.Flight,
        space.seclume.SessionReset, space.seclume.ServerCapacity, space.seclume.ServerIdleLimit,
        space.seclume.internal.jdbc.DeferredSessionContext, space.seclume.Bulk.Loading,
        space.seclume.OpenStatements {

    /**
     * The handle in front of this connection, while there is one - see {@link space.seclume.internal.jdbc.Fronted}.
     * Not volatile: written twice per borrow by the borrowing thread, and the
     * pool's slot exchange hands the connection - and this - to the next one.
     */
    private Connection front;

    @Override
    public void front(Connection handle) {
        this.front = handle;
    }

    /** What a statement or metadata object made now names as its connection. */
    Connection frontOrSelf() {
        Connection handle = front;
        return handle != null ? handle : this;
    }

    /** Whether statements record where they were made - see OpenStatements. */
    private volatile boolean traceStatements;

    /** A statement's birthplace, when asked for; nothing otherwise, which is free. */
    StackTraceElement[] creationTrace() {
        return traceStatements ? new Throwable().getStackTrace() : null;
    }

    @Override
    public void traceStatements(boolean on) {
        traceStatements = on;
    }

    @Override
    public java.util.List<space.seclume.OpenStatements.Opened> openStatements() {
        if (open.isEmpty()) {
            return java.util.List.of();        // the usual return to a pool
        }
        java.util.List<space.seclume.OpenStatements.Opened> opened = new java.util.ArrayList<>();
        for (MyStatement statement : new java.util.ArrayList<>(open)) {
            opened.add(new space.seclume.OpenStatements.Opened(statement,
                    statement.lastFingerprint(), statement.createdAt));
        }
        return opened;
    }

    /** The server's connection limit and use - see {@link space.seclume.ServerCapacity}. */
    @Override
    public space.seclume.ServerCapacity.Capacity capacity() throws SQLException {
        checkOpen();
        return space.seclume.internal.jdbc.Capacities.ask(this,
                "select @@max_connections",
                "select variable_value from performance_schema.global_status where variable_name = 'Threads_connected'");
    }


    /** The server's idle limit - {@code wait_timeout} of this session, in seconds - eight hours unless somebody changed it. */
    @Override
    public java.time.Duration idleLimit() throws SQLException {
        checkOpen();
        return space.seclume.internal.jdbc.Capacities.idleLimit(this,
                "select @@session.wait_timeout",
                java.time.Duration.ofSeconds(1));
    }

    /**
     * The user variable for a context name. MySQL has no dot in a variable's
     * name: app.tenant_id and app_tenant.id were one @app_tenant_id, the
     * second set overwriting the first without a word. Two names for one
     * variable are refused.
     */
    static String contextVariable(java.util.Map<String, String> names, String name)
            throws SQLException {
        String variable = "@" + name.replace('.', '_');
        String earlier = names.putIfAbsent(variable, name);
        if (earlier != null && !earlier.equals(name)) {
            throw new SQLException("the session context names " + earlier + " and " + name
                    + " are one MySQL variable, " + variable + " - give them names that "
                    + "differ in more than a dot", "22023");
        }
        return variable;
    }

    /** Which context name each user variable was set for, until the session is reset. */
    private final java.util.Map<String, String> contextNames = new java.util.HashMap<>();

    @Override
    public void confirmSessionContext() throws SQLException {
        checkOpen();
        session.flushPending();
    }

    /** See {@link space.seclume.SessionContext}. Confirm user variables together. */
    @Override
    public void setSessionContext(String name, String value) throws SQLException {
        checkOpen();
        space.seclume.internal.jdbc.ContextValues.check(name, value);
        String variable = contextVariable(contextNames, name);
        String literal = space.seclume.internal.jdbc.ContextValues.hexUtf8(value);
        sessionState.note("set " + variable + " = " + literal);
        session.runLater(variable, literal);
    }

    /**
     * {@code LOAD DATA LOCAL INFILE ... INTO TABLE ...}, fed from {@code data} -
     * MySQL's bulk import. Needs {@code loadDataLocal=true} on the URL and
     * {@code local_infile=ON} on the server. The file name in the statement
     * is never opened: the server gets {@code data} and nothing else, and a
     * server that asks for a file at any other time gets an empty one.
     *
     * <pre>
     *   MyConnection my = connection.unwrap(MyConnection.class);
     *   long rows = my.loadData("load data local infile 'orders.csv' into table orders "
     *           + "fields terminated by ','", csvStream);
     * </pre>
     *
     * @return the rows loaded
     */
    public long loadData(String sql, java.io.InputStream data) throws SQLException {
        checkOpen();
        return session.loadData(sql, data);
    }

    /** What statements set beyond the transaction - see {@link space.seclume.SessionReset}. */
    private final space.seclume.internal.jdbc.SessionState sessionState =
            new space.seclume.internal.jdbc.SessionState();

    /** For the statements: each notes its text here. */
    space.seclume.internal.jdbc.SessionState sessionState() {
        return sessionState;
    }

    @Override
    public boolean sessionStateChanged() {
        return sessionState.changed();
    }

    /**
     * {@code COM_RESET_CONNECTION}: user variables, temporary tables, session
     * settings and prepared statements, back to what the login gave. The
     * isolation and read-only the connection has are sent again when they are
     * not the login's.
     */
    @Override
    public boolean resetOwed() {
        return session.resetOwed();
    }

    @Override
    public boolean resetAnswered() {
        return session.resetAnswered();
    }

    @Override
    public void settleReset() throws SQLException {
        session.settleReset();
    }

    @Override
    public boolean resetSessionState() throws SQLException {
        checkOpen();
        if (!autoCommit) {
            return false;
        }
        // The active roles survive COM_RESET_CONNECTION; where they cannot be
        // put back, the connection is closed rather than lent with them.
        if (!session.rolesCanBePutBack() || !session.databaseCanBePutBack()) {
            return false;
        }
        int wantedIsolation = isolation;
        boolean wantedReadOnly = readOnly;
        session.dropPendingVariables();
        contextNames.clear();
        // Sent now, answered before the next borrower's first command - not
        // waited for here, where nobody needs the answer.
        session.resetConnectionLater();
        sessionState.clear();
        autoCommit = true;
        readOnly = false;
        startAutoCommitting();
        if (defaultIsolation != TRANSACTION_NONE) {
            isolation = defaultIsolation;
            if (wantedIsolation != isolation) {
                setTransactionIsolation(wantedIsolation);
            }
        } else if (isolationSet) {
            isolationSet = false;
            setTransactionIsolation(wantedIsolation);
        }
        if (wantedReadOnly) {
            setReadOnly(true);
        }
        return true;
    }

    private final MySession session;
    private final String url;
    private final List<MyStatement> open = new ArrayList<>();
    private boolean autoCommit = true;
    /** Batches of plain inserts as multi-row inserts - {@code rewriteBatchedInserts}. */
    private boolean rewriteBatchedInserts;
    private boolean readOnly;
    private boolean closed;
    private int isolation = TRANSACTION_REPEATABLE_READ;
    /**
     * What this server's sessions begin with, or none while nobody asked. REPEATABLE READ is
     * what a MySQL has out of the box, and many are configured to READ COMMITTED: told to use
     * REPEATABLE READ there, this connection said it had it already and sent nothing. Asked
     * once per session, for the first who wants to know it.
     */
    private int defaultIsolation = TRANSACTION_NONE;
    /** Whether {@link #isolation} was set here, with the server's own level not known. */
    private boolean isolationSet;
    private int savepointCounter;

    /**
     * A JDBC connection on a session this process did not open - what an
     * application holds, put back on a session that was handed over.
     *
     * <p>{@code facts} are what the giving connection knew about itself (see
     * {@link space.seclume.internal.jdbc.ConnectionFacts}); the server session
     * carries everything else.
     */
    public static java.sql.Connection resume(MySession session,
            space.seclume.internal.jdbc.ConnectionFacts facts) {
        MyConnection connection = new MyConnection(session, "jdbc:seclume:mysql:resumed");
        connection.autoCommit = facts.autoCommit();
        connection.readOnly = facts.readOnly();
        connection.isolation = facts.isolation();
        String level = facts.option(DEFAULT_ISOLATION);
        connection.defaultIsolation = level == null ? TRANSACTION_REPEATABLE_READ
                : Integer.parseInt(level);
        connection.isolationSet = "true".equals(facts.option(ISOLATION_SET));
        connection.savepointCounter = facts.savepoints();
        connection.serverCommitsByHand = "true".equals(facts.option(COMMITS_BY_HAND));
        String status = facts.option(STATUS);
        session.takenOverWith(new MySession.Known(
                status == null ? MySession.Known.UNKNOWN_STATUS : Integer.parseInt(status),
                facts.option(VERSION), facts.option(ROLE),
                "true".equals(facts.option(ROLE_KNOWN)),
                !"false".equals(facts.option("tinyInt1isBit")), facts.option(LOGIN_DATABASE),
                "true".equals(facts.option(ELSEWHERE))));
        if (facts.limit().isSet()) {
            session.setResultLimit(facts.limit());
        }
        // What it was configured with, which the server session does not
        // keep - read as the URL reads it, and refused as the URL refuses it.
        try {
            String zone = facts.option("connectionTimeZone");
            if (zone != null) {
                connection.timeZone(MyUrl.zone(zone));
            }
            connection.zeroDates(MyUrl.zeroDates(facts.option("zeroDateTimeBehavior")));
        } catch (SQLException unreadable) {
            throw new IllegalArgumentException(unreadable.getMessage(), unreadable);
        }
        connection.rewriteBatchedInserts(Boolean.parseBoolean(
                facts.option("rewriteBatchedInserts")));
        // The server session has them already; kept for its resets. The SET
        // statement as the giving connection built it - and checked again,
        // since it reaches the wire.
        String variables = facts.option("sessionVariables");
        if (variables != null) {
            try {
                // Read as the setting is, not by how it begins: only what
                // comes out the same is a SET statement of pairs, and no more.
                if (!variables.startsWith("SET ")
                        || !variables.equals(SessionVariables.statement(variables.substring(4)))) {
                    throw new IllegalArgumentException("sessionVariables that are no SET statement");
                }
                session.sessionVariables(variables, false);
            } catch (SQLException refused) {
                throw new IllegalArgumentException(refused.getMessage(), refused);
            }
        }
        return connection;
    }

    /**
     * What this connection knows about itself, for whoever takes its session
     * over - read it <b>before</b> the session is detached. useAffectedRows
     * and loadDataLocal are not among the options: they are capabilities of
     * the login, which the session carries itself.
     */
    public space.seclume.internal.jdbc.ConnectionFacts facts() {
        java.util.Map<String, String> options = new java.util.HashMap<>();
        if (otherZone) {
            options.put("connectionTimeZone", timeZone.getId());
        }
        options.put("zeroDateTimeBehavior", zeroDates.name());
        options.put(DEFAULT_ISOLATION, Integer.toString(defaultIsolation));
        options.put(ISOLATION_SET, Boolean.toString(isolationSet));
        options.put("rewriteBatchedInserts", Boolean.toString(rewriteBatchedInserts));
        if (session.sessionVariables() != null) {
            options.put("sessionVariables", session.sessionVariables());
        }
        MySession.Known known = session.known();
        options.put(STATUS, Integer.toString(known.statusFlags()));
        options.put(VERSION, known.serverVersion());
        options.put(ROLE_KNOWN, Boolean.toString(known.loginRoleKnown()));
        if (known.loginRole() != null) {
            options.put(ROLE, known.loginRole());
        }
        if (known.loginDatabase() != null) {
            options.put(LOGIN_DATABASE, known.loginDatabase());
        }
        options.put(ELSEWHERE, Boolean.toString(known.elsewhere()));
        options.put("tinyInt1isBit", Boolean.toString(known.tinyInt1isBit()));
        options.put(COMMITS_BY_HAND, Boolean.toString(serverCommitsByHand));
        space.seclume.internal.jdbc.ConnectionFacts.limit(options, session.resultLimit());
        return new space.seclume.internal.jdbc.ConnectionFacts(autoCommit, readOnly, isolation,
                0, savepointCounter, options);
    }

    /** Among the facts: {@link #defaultIsolation}. */
    private static final String DEFAULT_ISOLATION = "defaultIsolation";
    private static final String ISOLATION_SET = "isolationSet";
    /** And what the session knows - see {@link MySession.Known}. */
    private static final String STATUS = "serverStatus";
    private static final String VERSION = "serverVersion";
    private static final String ROLE = "loginRole";
    private static final String ROLE_KNOWN = "loginRoleKnown";
    private static final String LOGIN_DATABASE = "loginDatabase";
    private static final String ELSEWHERE = "inAnotherDatabase";
    /** {@link #serverCommitsByHand}: every reset leaves the session without auto-commit. */
    private static final String COMMITS_BY_HAND = "serverCommitsByHand";

    MyConnection(MySession session, String url) {
        this.session = session;
        this.url = url;
    }

    /**
     * Whether this server's sessions begin without auto-commit: {@code autocommit=0} in its
     * configuration, which the login's answer says. JDBC begins with it on, and what ran
     * here in between was never committed and went with the connection.
     */
    private boolean serverCommitsByHand;

    /** Said by whoever logged in, last; a session handed over has been through this. */
    MyConnection loggedIn() throws SQLException {
        serverCommitsByHand = !session.autoCommits();
        startAutoCommitting();
        return this;
    }

    private void startAutoCommitting() {
        if (serverCommitsByHand) {
            session.runLater("autocommit", "1");
        }
    }

    /** A result block a closed statement left behind - see takeSpareBlock. */
    private MyResultBlock spare;

    MySession session() throws SQLException {
        checkOpen();
        return session;
    }

    /**
     * Whether a tinyint(1) is a boolean on this connection.
     *
     * <p>Without the open check the other accessor makes: this is asked while
     * a result block is being built, where the connection is demonstrably open
     * and a checked exception would only travel.
     */
    boolean tinyInt1isBit() {
        return session.tinyInt1isBit();
    }

    String url() {
        return url;
    }

    void forget(MyStatement statement) {
        open.remove(statement);
    }


    /**
     * One spare result block per connection, kept instead of freed.
     *
     * <p>Measured, and it was the single most expensive thing in the whole
     * driver under load: the block's memory lives in a <b>shared</b> arena -
     * it has to, because a pooled connection is opened on one thread and
     * closed on another - and closing a shared arena makes the JVM coordinate
     * with every other thread. Half of all runnable time went into
     * {@code closeScope0} while eight threads did nothing but borrow, query
     * and return, because every {@code createStatement}/{@code close} pair
     * freed a block. Keeping one turned 158 us per borrow-query-return into
     * 63 - see the performance notes.
     *
     * <p>At most one is kept, so a connection's memory stays bounded, and it
     * is freed for good when the connection closes - deterministically, as
     * everything in this library is.
     */
    MyResultBlock takeSpareBlock() {
        MyResultBlock block = spare;
        spare = null;
        return block;
    }

    /** Takes a block back from a statement that is closing. */
    void recycleBlock(MyResultBlock block) {
        if (spare == null) {
            spare = block;
        } else {
            block.close();
        }
    }

    // ---- statements ------------------------------------------------------

    @Override
    public Statement createStatement() throws SQLException {
        checkOpen();
        MyStatement statement = new MyStatement(this);
        open.add(statement);
        return statement;
    }

    @Override
    public PreparedStatement prepareStatement(String sql) throws SQLException {
        sql = space.seclume.internal.jdbc.JdbcEscapes.translate(sql,
                space.seclume.internal.jdbc.JdbcEscapes.Dialect.MYSQL,
                !session().noBackslashEscapes());
        checkOpen();
        MyPreparedStatement statement = new MyPreparedStatement(this, sql);
        open.add(statement);
        return statement;
    }

    @Override
    public Statement createStatement(int resultSetType, int resultSetConcurrency)
            throws SQLException {
        return typed(space.seclume.internal.jdbc.ResultSetTypes.require(resultSetType, resultSetConcurrency), createStatement());
    }

    @Override
    public Statement createStatement(int resultSetType, int resultSetConcurrency,
                                     int resultSetHoldability) throws SQLException {
        return typed(space.seclume.internal.jdbc.ResultSetTypes.require(resultSetType, resultSetConcurrency), createStatement());
    }

    @Override
    public PreparedStatement prepareStatement(String sql, int resultSetType,
                                              int resultSetConcurrency) throws SQLException {
        sql = space.seclume.internal.jdbc.JdbcEscapes.translate(sql,
                space.seclume.internal.jdbc.JdbcEscapes.Dialect.MYSQL,
                !session().noBackslashEscapes());
        return typed(space.seclume.internal.jdbc.ResultSetTypes.require(resultSetType, resultSetConcurrency),
                prepareStatement(sql));
    }

    @Override
    public PreparedStatement prepareStatement(String sql, int resultSetType,
                                              int resultSetConcurrency, int resultSetHoldability)
            throws SQLException {
        sql = space.seclume.internal.jdbc.JdbcEscapes.translate(sql,
                space.seclume.internal.jdbc.JdbcEscapes.Dialect.MYSQL,
                !session().noBackslashEscapes());
        return typed(space.seclume.internal.jdbc.ResultSetTypes.require(resultSetType, resultSetConcurrency),
                prepareStatement(sql));
    }

    @Override
    public PreparedStatement prepareStatement(String sql, int autoGeneratedKeys)
            throws SQLException {
        sql = space.seclume.internal.jdbc.JdbcEscapes.translate(sql,
                space.seclume.internal.jdbc.JdbcEscapes.Dialect.MYSQL,
                !session().noBackslashEscapes());
        // MySQL sends the key along in the OK packet anyway; there is
        // nothing to request here.
        return prepareStatement(sql);
    }

    @Override
    public PreparedStatement prepareStatement(String sql, int[] columnIndexes)
            throws SQLException {
        sql = space.seclume.internal.jdbc.JdbcEscapes.translate(sql,
                space.seclume.internal.jdbc.JdbcEscapes.Dialect.MYSQL,
                !session().noBackslashEscapes());
        return prepareStatement(sql);
    }

    @Override
    public PreparedStatement prepareStatement(String sql, String[] columnNames)
            throws SQLException {
        sql = space.seclume.internal.jdbc.JdbcEscapes.translate(sql,
                space.seclume.internal.jdbc.JdbcEscapes.Dialect.MYSQL,
                !session().noBackslashEscapes());
        return prepareStatement(sql);
    }

    @Override
    public CallableStatement prepareCall(String sql) throws SQLException {
        sql = space.seclume.internal.jdbc.JdbcEscapes.translate(sql,
                space.seclume.internal.jdbc.JdbcEscapes.Dialect.MYSQL,
                !session().noBackslashEscapes());
        checkOpen();
        if (!CallSyntax.isCall(sql)) {
            // A plain query through prepareCall - Liquibase asks for its
            // schema this way. See QueryAsCallable.
            return new space.seclume.internal.jdbc.QueryAsCallable(prepareStatement(sql));
        }
        MyCallableStatement statement =
                new MyCallableStatement(this, CallSyntax.parse(sql));
        open.add(statement);
        return statement;
    }

    @Override
    public CallableStatement prepareCall(String sql, int a, int b) throws SQLException {
        sql = space.seclume.internal.jdbc.JdbcEscapes.translate(sql,
                space.seclume.internal.jdbc.JdbcEscapes.Dialect.MYSQL,
                !session().noBackslashEscapes());
        return typed(space.seclume.internal.jdbc.ResultSetTypes.require(a, b),
                prepareCall(sql));
    }

    @Override
    public CallableStatement prepareCall(String sql, int a, int b, int c) throws SQLException {
        sql = space.seclume.internal.jdbc.JdbcEscapes.translate(sql,
                space.seclume.internal.jdbc.JdbcEscapes.Dialect.MYSQL,
                !session().noBackslashEscapes());
        return typed(space.seclume.internal.jdbc.ResultSetTypes.require(a, b),
                prepareCall(sql));
    }

    /**
     * The statement, set to the result set type asked for - checked before
     * the statement was made, so a refused type leaves nothing open.
     */
    private static <T extends Statement> T typed(int type, T statement) {
        Statement target = statement instanceof space.seclume.internal.jdbc.QueryAsCallable call
                ? call.query() : statement;
        ((MyStatement) target).resultSetType(type);
        return statement;
    }

    // ---- transactions ----------------------------------------------------

    @Override
    public boolean getAutoCommit() throws SQLException {
        checkNotClosed();
        return autoCommit;
    }

    /**
     * The mode, without asking whether the connection is still open.
     *
     * <p>For the one caller that needs it after the connection has broken:
     * deciding whether a lost answer means a lost commit. There
     * {@code getAutoCommit()} would throw instead of answering.
     */
    boolean autoCommitNow() {
        return autoCommit;
    }

    @Override
    public void setAutoCommit(boolean value) throws SQLException {
        if (value) {
            space.seclume.internal.jdbc.BranchGuarded.refuse(inBranch, "setAutoCommit(true)");
        }
        checkOpen();
        if (value == autoCommit) {
            return;
        }
        if (value) {
            // Whatever the block still holds belongs to the open transaction.
            session.flushPipeline();
        }
        if (value && session.inTransaction()) {
            // JDBC says switching auto-commit on commits, and it has to happen
            // here rather than ride along with the next statement - because
            // there may not be one. Deferred, a transaction followed by
            // setAutoCommit(true) and close() was rolled back by the server
            // when the connection went away: the work reported as committed
            // was lost, with no exception anywhere. Measured, not supposed -
            // see CommitOutcomeTest. The other three drivers already sent it.
            commitNow();
        }
        if (!value && marker != null) {
            marker.prepare(this);
        }
        // With no transaction left to commit, this can share one SET with
        // changes to read-only and isolation before the next statement.
        session.runLater("autocommit", value ? "1" : "0");
        autoCommit = value;
    }

    /** Whether an XA resource has a branch open on this connection - see BranchGuarded. */
    private volatile java.util.function.BooleanSupplier inBranch =
            space.seclume.internal.jdbc.BranchGuarded.NONE;

    @Override
    public void guardBranch(java.util.function.BooleanSupplier open) {
        inBranch = open == null ? space.seclume.internal.jdbc.BranchGuarded.NONE : open;
    }

    @Override
    public void commit() throws SQLException {
        space.seclume.internal.jdbc.BranchGuarded.refuse(inBranch, "commit()");
        checkOpen();
        requireManualCommit("commit");
        // Whatever the block still holds belongs to this transaction.
        session.flushPipeline();
        if (session.hasPending() && !session.inTransaction()) {
            // The switch to manual mode never went out, so nothing was run in
            // a transaction and there is nothing to commit. Sending one anyway
            // would be a round trip for nothing.
            return;
        }
        commitNow();
    }

    private void commitNow() throws SQLException {
        if (marker != null && marker.due()) {
            marker.commit(this, session::execute, space.seclume.mysql.MyException::endsTheSession);
            return;
        }
        try {
            // A failure from here on is after COMMIT began to go out, and a
            // lost connection then means nobody knows whether it applied -
            // see TransactionResolutionUnknownException.
            session.execute("commit");
        } catch (SQLException failure) {
            throw space.seclume.TransactionResolutionUnknownException
                    .duringCommit(failure, space.seclume.mysql.MyException.endsTheSession(failure));
        }
    }

    @Override
    public void rollback() throws SQLException {
        space.seclume.internal.jdbc.BranchGuarded.refuse(inBranch, "rollback()");
        checkOpen();
        requireManualCommit("rollback");
        // Sent, so that a failure in the block is seen before it is discarded.
        session.flushPipeline();
        if (marker != null) {
            marker.rolledBack();
        }
        if (session.hasPending() && !session.inTransaction()) {
            return;
        }
        session.execute("rollback");
    }

    private space.seclume.internal.jdbc.CommitMarker marker;

    /**
     * What is done about a lost COMMIT - see CommitMarker. A session that got the mark and not
     * the COMMIT sits idle with the row locked: a user may end its own sessions, and that rolls
     * the transaction back.
     */
    MyConnection outcome(space.seclume.internal.jdbc.OutcomeMode mode, MySession.Settings to,
                         space.seclume.internal.jdbc.CommitMarker.Opener opener) {
        if (mode == space.seclume.internal.jdbc.OutcomeMode.TABLE) {
            long lost = session.connectionId();
            marker = new space.seclume.internal.jdbc.CommitMarker(
                    space.seclume.internal.jdbc.CommitMarker.Dialect.MYSQL,
                    to.host() + ":" + to.port() + "/" + to.database() + "|" + to.user(), opener,
                    asking -> {
                        try (Statement statement = asking.createStatement()) {
                            boolean sits;
                            try (ResultSet idle = statement.executeQuery("select 1 from "
                                    + "information_schema.processlist where id = " + lost
                                    + " and command = 'Sleep' and user = "
                                    + "substring_index(current_user(), '@', 1)")) {
                                sits = idle.next();
                            }
                            if (sits) {
                                statement.execute("kill " + lost);
                            }
                        }
                    });
        }
        return this;
    }

    /** Said by a statement about to run. */
    void ran(String sql) {
        if (marker != null && !autoCommit) {
            marker.ran(sql);
        }
    }

    private void requireManualCommit(String what) throws SQLException {
        if (autoCommit) {
            throw new SQLException("cannot " + what
                    + " while auto-commit is on - call setAutoCommit(false) first");
        }
    }

    @Override
    public int getTransactionIsolation() throws SQLException {
        checkNotClosed();
        askIsolation();
        return isolation;
    }

    /** The first time only. */
    private void askIsolation() throws SQLException {
        if (defaultIsolation == TRANSACTION_NONE && !isolationSet) {
            isolation = askedLevel("session");
            defaultIsolation = isolation;
        }
    }

    /**
     * What a session begins with. Where nobody has asked and another was set already, what the
     * server gives a new one. A pool that takes a connection in goes back to this at every
     * return: guessed, all of its borrowers were on REPEATABLE READ on a server that is told
     * to use READ COMMITTED.
     */
    int defaultIsolation() throws SQLException {
        askIsolation();
        return defaultIsolation != TRANSACTION_NONE ? defaultIsolation : askedLevel("global");
    }

    private int askedLevel(String scope) throws SQLException {
        try {
            return levelFrom("select @@" + scope + "." + session.transactionVariable("isolation"));
        } catch (SQLException unknownVariable) {
            if (unknownVariable.getErrorCode() != UNKNOWN_SYSTEM_VARIABLE) {
                throw unknownVariable;
            }
            return levelFrom("select @@" + scope + ".tx_isolation");
        }
    }

    private int levelFrom(String question) throws SQLException {
        try (Statement statement = createStatement();
             java.sql.ResultSet level = statement.executeQuery(question)) {
            return switch (level.next() ? level.getString(1) : "") {
                case "READ-UNCOMMITTED" -> TRANSACTION_READ_UNCOMMITTED;
                case "READ-COMMITTED" -> TRANSACTION_READ_COMMITTED;
                case "SERIALIZABLE" -> TRANSACTION_SERIALIZABLE;
                default -> TRANSACTION_REPEATABLE_READ;
            };
        }
    }

    /** An older server that does not say so, a proxy ahead of it perhaps. */
    private static final int UNKNOWN_SYSTEM_VARIABLE = 1193;

    @Override
    public void setTransactionIsolation(int level) throws SQLException {
        checkOpen();
        if (level == isolation && (defaultIsolation != TRANSACTION_NONE || isolationSet)) {
            return;                              // nothing to say to the server
        }

        String name = switch (level) {
            case TRANSACTION_READ_UNCOMMITTED -> "read uncommitted";
            case TRANSACTION_READ_COMMITTED -> "read committed";
            case TRANSACTION_REPEATABLE_READ -> "repeatable read";
            case TRANSACTION_SERIALIZABLE -> "serializable";
            default -> throw new SQLException("unknown transaction isolation level: " + level);
        };
        session.runLater("session " + session.transactionVariable("isolation"),
                "'" + name.toUpperCase(java.util.Locale.ROOT).replace(' ', '-') + "'");
        isolation = level;
        isolationSet = defaultIsolation == TRANSACTION_NONE;
    }

    @Override
    public boolean isReadOnly() throws SQLException {
        checkNotClosed();
        return readOnly;
    }

    @Override
    public void setReadOnly(boolean value) throws SQLException {
        checkOpen();
        if (value != readOnly) {
            session.runLater("session " + session.transactionVariable("read_only"),
                    value ? "1" : "0");
            readOnly = value;
        }
    }

    @Override
    public Savepoint setSavepoint() throws SQLException {
        space.seclume.internal.jdbc.BranchGuarded.refuse(inBranch, "setSavepoint()");
        return setSavepoint("zl_" + (++savepointCounter));
    }

    @Override
    public Savepoint setSavepoint(String name) throws SQLException {
        space.seclume.internal.jdbc.BranchGuarded.refuse(inBranch, "setSavepoint(String)");
        checkOpen();
        requireManualCommit("set a savepoint");
        String safe = requirePlainName(name);
        session.execute("savepoint " + safe);
        return new NamedSavepoint(safe);
    }

    @Override
    public void rollback(Savepoint savepoint) throws SQLException {
        checkOpen();
        session.execute("rollback to savepoint " + requirePlainName(savepoint.getSavepointName()));
    }

    @Override
    public void releaseSavepoint(Savepoint savepoint) throws SQLException {
        checkOpen();
        session.execute("release savepoint " + requirePlainName(savepoint.getSavepointName()));
    }

    /** A savepoint name goes into the SQL text; it has to be an identifier. */
    private static String requirePlainName(String name) throws SQLException {
        if (name == null || !name.matches("[A-Za-z_][A-Za-z0-9_$]*")) {
            throw new SQLException("not a plain savepoint name: " + name);
        }
        return name;
    }

    /** With MySQL a savepoint is just a name. */
    private record NamedSavepoint(String name) implements Savepoint {

        @Override
        public int getSavepointId() throws SQLException {
            throw new SQLFeatureNotSupportedException("this savepoint has a name, not an id");
        }

        @Override
        public String getSavepointName() {
            return name;
        }
    }

    // ---- state -----------------------------------------------------------

    @Override
    public DatabaseMetaData getMetaData() throws SQLException {
        checkOpen();
        return new MyDatabaseMetaData(this);
    }

    /** MySQL calls the database the "catalog" - there is no schema below it. */
    @Override
    public String getCatalog() throws SQLException {
        try (Statement statement = createStatement();
             ResultSet result = statement.executeQuery("select database()")) {
            return result.next() ? result.getString(1) : null;
        }
    }

    @Override
    public void setCatalog(String catalog) throws SQLException {
        checkOpen();
        if (catalog == null || catalog.isEmpty() || catalog.indexOf('\0') >= 0) {
            throw new SQLException("not a database name", "3D000");
        }
        session.useDatabase(catalog);
    }

    @Override
    public String getSchema() {
        // In MySQL catalog and schema are the same thing; JDBC still wants
        // an answer here, and null is the right one.
        return null;
    }

    @Override
    public void setSchema(String schema) throws SQLException {
        // MySQL has no schemas below the database - setCatalog switches that -
        // and JDBC says a driver without schemas silently ignores this, which
        // is what Connector/J does.
        checkOpen();
    }

    @Override
    public int getHoldability() {
        return ResultSet.CLOSE_CURSORS_AT_COMMIT;
    }

    @Override
    public void setHoldability(int holdability) throws SQLException {
        if (holdability != ResultSet.CLOSE_CURSORS_AT_COMMIT) {
            throw new SQLFeatureNotSupportedException(
                    "seclume closes result sets when the transaction ends");
        }
    }

    @Override
    public boolean isValid(int timeout) throws SQLException {
        // JDBC: a negative timeout is a SQLException, not a value to ignore.
        // It is the one argument check on this method, and it is worth having
        // because a caller that passes -1 means something by it - usually a
        // timeout it computed and got wrong - and silently treating it as "no
        // limit" hides that.
        if (timeout < 0) {
            throw new SQLException("a validation timeout cannot be negative: " + timeout,
                    "22023");
        }
        if (closed || !session.isOpen()) {
            return false;
        }
        return space.seclume.internal.jdbc.Validation.answers(session.transport(), timeout,
                session::ping);
    }

    /**
     * How often this connection has waited for the server.
     *
     * <p>See {@link space.seclume.RoundTrips}: the number does not
     * depend on the network, so it says the same thing on a laptop and in
     * production.
     */
    @Override
    public long roundTrips() {
        return session.roundTrips();
    }

    @Override
    public void close() {
        if (!closed) {
            closed = true;
            for (MyStatement statement : List.copyOf(open)) {
                statement.close();
            }
            open.clear();
            if (spare != null) {
                // The one block kept for the next statement - here it really
                // does go back, and deterministically.
                spare.close();
                spare = null;
            }
            session.close();
        }
    }

    @Override
    public boolean isClosed() {
        return closed || !session.isOpen();
    }

    /**
     * Back in its pool - see {@link space.seclume.internal.jdbc.Fronted#lent}:
     * what was made during a borrow is refused after it - see checkBorrow.
     */
    private final space.seclume.internal.jdbc.LentFlag parked =
            new space.seclume.internal.jdbc.LentFlag();

    @Override
    public void lent(boolean lent) {
        parked.lent(lent);
    }

    /**
     * Closed or not, and nothing else: for what reads this object's own state
     * and sends nothing - allowed on a connection back in its pool.
     */
    void checkNotClosed() throws SQLException {
        if (isClosed()) {
            throw new SQLException("this connection is closed", "08003");
        }
    }

    void checkOpen() throws SQLException {
        checkNotClosed();
        if (parked.parked()) {
            throw new SQLException("this connection is back in its pool: what unwrap() returned "
                    + "belongs to the borrow and is not to be used after it", "08003");
        }
    }

    /** Which borrow this connection is in - see {@link space.seclume.internal.jdbc.LentFlag#check}. */
    long borrow() {
        return parked.borrow();
    }

    /**
     * For what was made from this connection during one borrow and reaches the server later
     * - metadata, a LOB: refused once the connection is back in its pool or lent again.
     */
    void checkBorrow(long borrow) throws SQLException {
        checkOpen();
        parked.check(borrow);
    }

    @Override
    public SQLWarning getWarnings() {
        return null;
    }

    @Override
    public void clearWarnings() {
        // Warnings are not collected, so there is nothing to clear.
    }

    @Override
    public String nativeSQL(String sql) throws SQLException {
        checkOpen();
        return space.seclume.internal.jdbc.JdbcEscapes.translate(sql,
                space.seclume.internal.jdbc.JdbcEscapes.Dialect.MYSQL,
                !session().noBackslashEscapes());
    }

    @Override
    public Properties getClientInfo() {
        return new Properties();
    }

    @Override
    public String getClientInfo(String name) {
        return null;
    }

    @Override
    public void setClientInfo(String name, String value) throws SQLClientInfoException {
        throw new SQLClientInfoException("seclume does not set client info properties", Map.of());
    }

    @Override
    public void setClientInfo(Properties properties) throws SQLClientInfoException {
        throw new SQLClientInfoException("seclume does not set client info properties", Map.of());
    }

    @Override
    public Map<String, Class<?>> getTypeMap() {
        // A fresh, mutable one: JDBC's own example puts a mapping into it and
        // hands it back, and it is setTypeMap that says why that cannot work -
        // not an UnsupportedOperationException from an immutable map.
        return new java.util.HashMap<>();
    }

    @Override
    public void setTypeMap(Map<String, Class<?>> map) throws SQLException {
        if (map != null && !map.isEmpty()) {
            throw new SQLFeatureNotSupportedException("seclume has no custom type map");
        }
    }

    @Override
    public void abort(Executor executor) {
        close();
    }

    @Override
    public void setNetworkTimeout(Executor executor, int milliseconds) throws SQLException {
        checkOpen();
        if (milliseconds < 0) {
            throw new SQLException("a network timeout cannot be negative: " + milliseconds,
                    "22023");
        }
        // The executor is not needed: the watch that closes a connection
        // waiting too long is one thread for all of them - see
        // space.seclume.internal.NetworkTimeouts.
        try {
            session().transport().networkTimeout(milliseconds);
        } catch (java.io.IOException unsupported) {
            throw new SQLFeatureNotSupportedException(unsupported.getMessage());
        }
    }

    @Override
    public int getNetworkTimeout() throws SQLException {
        checkNotClosed();
        return session.transport().networkTimeoutMillis();   // it goes along when handed over
    }

    /**
     * Resets the session without logging in again - session variables,
     * temporary tables, prepared statements. Exactly what a pool needs when a
     * connection comes back.
     */
    public void reset() throws SQLException {
        checkOpen();
        session.resetConnection();
        sessionState.clear();
        autoCommit = true;
        readOnly = false;
    }

    @Override
    public Clob createClob() throws SQLException {
        // An empty one to write into and bind; the LOB is a value on this
        // server, and setBlob/setClob send it as one.
        checkOpen();
        return space.seclume.internal.jdbc.WritableLobs.text();
    }

    @Override
    public Blob createBlob() throws SQLException {
        // An empty one to write into and bind; the LOB is a value on this
        // server, and setBlob/setClob send it as one.
        checkOpen();
        return space.seclume.internal.jdbc.WritableLobs.binary();
    }

    @Override
    public NClob createNClob() throws SQLException {
        // An empty one to write into and bind; the LOB is a value on this
        // server, and setBlob/setClob send it as one.
        checkOpen();
        return space.seclume.internal.jdbc.WritableLobs.text();
    }

    @Override
    public SQLXML createSQLXML() throws SQLException {
        checkOpen();
        return space.seclume.internal.jdbc.XmlValue.writable();
    }

    @Override
    public Array createArrayOf(String typeName, Object[] elements) throws SQLException {
        throw large("ARRAY");
    }

    @Override
    public Struct createStruct(String typeName, Object[] attributes) throws SQLException {
        throw large("STRUCT");
    }

    private static SQLFeatureNotSupportedException large(String type) {
        return new SQLFeatureNotSupportedException("seclume does not create " + type + " values");
    }

    // ---- the pipeline block ---------------------------------------------

    /**
     * See {@link space.seclume.Pipeline} - this is the driver side.
     *
     * <p>Refused in auto-commit: each statement would commit on its own, and a
     * failure in the middle would leave the ones before it standing.
     */
    @Override
    public void beginPipeline() throws SQLException {
        if (isPipelining()) {
            throw new SQLException("a pipeline block is already open on this connection - "
                    + "a block does not nest; end the open one first", "HY010");
        }
        checkOpen();
        if (getAutoCommit()) {
            throw new SQLException("a pipeline block needs a transaction - in auto-commit "
                    + "every statement would commit on its own, and a failure in the middle "
                    + "would leave the ones before it standing. Call setAutoCommit(false) "
                    + "first.", "25000");
        }
        session.beginPipeline();
    }

    @Override
    public long[] endPipeline() throws SQLException {
        checkOpen();
        return session.endPipeline();
    }

    @Override
    public boolean isPipelining() {
        return session.isPipelining();
    }

    @Override
    public void flushPipeline() throws SQLException {
        checkOpen();
        session.flushPipeline();
    }

    @Override
    public <T> T unwrap(Class<T> iface) throws SQLException {
        if (iface.isInstance(this)) {
            return iface.cast(this);
        }
        if (iface.isInstance(session)) {
            return iface.cast(session);
        }
        throw new SQLException("not a wrapper for " + iface.getName());
    }

    /**
     * {@link space.seclume.Bulk#insert}: {@code LOAD DATA LOCAL} from the rows,
     * when this connection may ({@code loadDataLocal=true}); null otherwise,
     * which leaves them to batched inserts.
     *
     * <p>With LOCAL the server cannot stop the stream, so it does as with
     * IGNORE: a duplicate key is skipped and a value that does not fit is
     * converted, each with a warning. An insert would have refused them, and
     * so does this: the load runs behind a savepoint - in a transaction of its
     * own in auto-commit - and a load with warnings, or with fewer rows than
     * were sent, is rolled back to it and reported.
     */
    @Override
    public space.seclume.Bulk.Loaded bulkLoad(String table, String[] columns,
            java.util.Iterator<Object[]> rows) throws SQLException {
        checkOpen();
        space.seclume.Bulk.identifiers(table, columns);
        if (!session.loadsLocalData()) {
            return null;
        }
        boolean own = getAutoCommit();
        // A name of its own for each load: MySQL replaces a savepoint of the
        // same name, and one the application had set would be gone.
        String savepoint = "seclume_bulk_" + Long.toHexString(
                java.util.concurrent.ThreadLocalRandom.current().nextLong() & Long.MAX_VALUE);
        if (own) {
            setAutoCommit(false);
        } else {
            session.execute("savepoint " + savepoint);
        }
        boolean kept = false;
        Throwable failure = null;
        try {
            space.seclume.internal.jdbc.BulkText text = new space.seclume.internal.jdbc.BulkText(
                    rows, columns.length,
                    space.seclume.internal.jdbc.BulkText.Dialect.MYSQL_LOAD_DATA);
            long loaded;
            try {
                loaded = session.loadData("load data local infile 'seclume-bulk' into table "
                        + table + " character set utf8mb4 fields terminated by ',' optionally "
                        + "enclosed by '\"' escaped by '' lines terminated by 0x0a ("
                        + String.join(", ", columns) + ")", text);
            } catch (SQLException failed) {
                throw text.explain(failed);
            }
            int warnings = session.warnings();
            if (warnings > 0 || loaded != text.rows()) {
                throw new SQLException("LOAD DATA took " + loaded + " of " + text.rows()
                        + " rows with " + warnings + " warnings - a duplicate key or a value "
                        + "that does not fit, which an insert would have refused; nothing of "
                        + "the load was kept", loaded != text.rows() ? "23000" : "22000");
            }
            if (own) {
                commit();
            } else {
                session.execute("release savepoint " + savepoint);
            }
            kept = true;
            return new space.seclume.Bulk.Loaded(loaded, "LOAD DATA LOCAL");
        } catch (SQLException | RuntimeException | Error failed) {
            failure = failed;
            throw failed;
        } finally {
            if (!kept && !isClosed()) {
                undoTheLoad(own, savepoint, failure);
            } else if (kept && own && !isClosed()) {
                // Committed: nothing is open, and this commits nothing.
                setAutoCommit(true);
            }
        }
    }

    /**
     * Taking a load back that was not kept.
     *
     * <p>Only an undo that went through ends with auto-commit back on: turned
     * on with the transaction still open, it would commit the load this is
     * taking back. Where the undo failed, nobody knows what the transaction
     * holds, so the connection is closed - the server rolls back what a
     * connection that went away had open - and the failure says so, attached
     * to the load's own, which stays the one reported.
     */
    private void undoTheLoad(boolean own, String savepoint, Throwable failure) {
        try {
            if (own) {
                rollback();
                setAutoCommit(true);
            } else {
                session.execute("rollback to savepoint " + savepoint);
                session.execute("release savepoint " + savepoint);
            }
        } catch (SQLException | RuntimeException undo) {
            if (failure != null) {
                failure.addSuppressed(undo);
                failure.addSuppressed(new SQLException("the load could not be taken back, "
                        + "so the connection was closed and the server rolled back what it had "
                        + "open", "08003"));
            }
            close();
        }
    }

    @Override
    public boolean isWrapperFor(Class<?> iface) {
        return iface.isInstance(this) || iface.isInstance(session);
    }

    /**
     * How this connection proved who it was - see {@link Secured}.
     *
     * <p>Delegated rather than computed: the session is the only thing that
     * watched the login happen.
     */
    @Override
    public String authenticationMethod() {
        return session.authenticationMethod();
    }

    @Override
    public java.security.cert.X509Certificate serverCertificate() {
        return session.serverCertificate();
    }

    /** What is carrying this connection, or {@code null} in the clear. */
    @Override
    public String tlsDescription() {
        return session.tlsDescription();
    }

    @Override
    public Boolean serverAuthenticated() {
        return session.serverAuthenticated();
    }


    // ---- the flight recorder, see space.seclume.Flight -------------------

    @Override
    public java.util.List<space.seclume.Flight.Message> recent() {
        return session.recentMessages();
    }

    @Override
    public long messages() {
        return session.recordedMessages();
    }


    /**
     * The zone an {@code Instant} or {@code OffsetDateTime} is written in -
     * {@code connectionTimeZone}, the JVM's by default, as with Connector/J.
     */
    private java.time.ZoneId timeZone = java.time.ZoneId.systemDefault();

    MyConnection timeZone(java.time.ZoneId zone) {
        this.timeZone = zone;
        this.otherZone = !zone.equals(java.time.ZoneId.systemDefault());
        return this;
    }

    /** Whether {@link #timeZone} is another than the JVM's was when the connection was made. */
    private boolean otherZone;

    java.time.ZoneId timeZone() {
        return timeZone;
    }

    /**
     * The zone a {@code DATETIME} or {@code TIMESTAMP} names a point in time
     * in, read back or written as a {@code Timestamp} - the connection's, when
     * it is not the JVM's - or {@code null}: nothing to shift, the fields are
     * the JVM's wall clock already.
     */
    java.time.ZoneId wallClockZone() {
        return otherZone ? timeZone : null;
    }

    /** {@code zeroDateTimeBehavior} - EXCEPTION, as with Connector/J, unless set. */
    private MyResultSet.ZeroDates zeroDates = MyResultSet.ZeroDates.EXCEPTION;

    MyConnection zeroDates(MyResultSet.ZeroDates behaviour) {
        this.zeroDates = behaviour;
        return this;
    }

    MyResultSet.ZeroDates zeroDates() {
        return zeroDates;
    }

    /**
     * Sets the {@code sessionVariables} on the new session, which keeps the
     * statement for every reset. A server that refuses them ends the
     * connection: one without them is not what was configured.
     */
    MyConnection sessionVariables(String setStatement) throws SQLException {
        try {
            session.sessionVariables(setStatement, true);
        } catch (SQLException refused) {
            session.close();
            throw refused;
        }
        return this;
    }

    MyConnection rewriteBatchedInserts(boolean on) {
        this.rewriteBatchedInserts = on;
        return this;
    }

    boolean rewriteBatchedInserts() {
        return rewriteBatchedInserts;
    }
}
