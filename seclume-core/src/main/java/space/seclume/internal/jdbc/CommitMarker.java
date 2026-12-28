package space.seclume.internal.jdbc;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * {@code commitOutcome=table}: a transaction leaves a trace of its own, so that anybody can see
 * afterwards whether it was committed - on a database that keeps no record of outcomes, and
 * across a failover on one that does.
 *
 * <p>A table, {@value #TABLE}, has one row per connection with a number in it. Each transaction
 * that wrote raises the number of its connection right before its COMMIT, inside itself: the
 * raise is there exactly when the rest is. When the answer to the COMMIT is lost, a second
 * session locks the row and looks:
 *
 * <ul>
 *   <li>the new number: committed;</li>
 *   <li>the old one, or no row: not committed - and it <b>closes the row</b> (-1) in the same
 *       step. A COMMIT that is still on its way finds that its raise no longer applies, and
 *       does not commit. That makes the answer final;</li>
 *   <li>the lock is not to be had: the transaction is still under way.</li>
 * </ul>
 *
 * <p>After a failover to a replica that lacks the last transactions, the row there lacks the
 * raise as well, and the answer is the truth about the database that is there now.
 *
 * <p>The driver makes the table itself, in the schema the connection is in, and clears out the
 * rows of connections that are long gone. One round trip per transaction that wrote is the
 * price on MySQL; elsewhere it travels with the COMMIT.
 */
public final class CommitMarker {

    public static final String TABLE = "seclume_commit_outcome";

    /** The value of the option that asks for this. */
    public static final String OPTION = "table";

    private static final int DAYS_KEPT = 2;

    /** What differs between the databases. */
    public enum Dialect {
        POSTGRESQL("select pg_catalog.quote_ident(current_schema())",
                "create table if not exists %s (session varchar(32) primary key, "
                        + "number bigint not null, used timestamp not null)",
                "current_timestamp", "current_timestamp - interval '" + DAYS_KEPT + "' day",
                "select number from %s where session = '%s' for update", "",
                "set local lock_timeout = 1000") {
            @Override
            boolean locked(SQLException failure) {
                return "55P03".equals(failure.getSQLState());
            }
        },
        MYSQL("select concat('`', replace(database(), '`', '``'), '`')",
                "create table if not exists %s (session varchar(32) primary key, "
                        + "number bigint not null, used datetime not null) engine = InnoDB",
                "utc_timestamp()", "utc_timestamp() - interval " + DAYS_KEPT + " day",
                "select number from %s where session = '%s' for update", "",
                "set innodb_lock_wait_timeout = 1") {
            @Override
            boolean locked(SQLException failure) {
                return failure.getErrorCode() == 1205 || failure.getErrorCode() == 1213;
            }
        },
        SQLSERVER("select quotename(db_name()) + '.' + quotename(schema_name())",
                "if object_id('%2$s') is null create table %1$s (session varchar(32) not null "
                        + "primary key, number bigint not null, used datetime2 not null)",
                "sysutcdatetime()", "dateadd(day, -" + DAYS_KEPT + ", sysutcdatetime())",
                "select number from %s with (updlock, holdlock) where session = '%s'",
                " with (readpast)", "set lock_timeout 1000") {
            @Override
            boolean locked(SQLException failure) {
                return failure.getErrorCode() == 1222 || failure.getErrorCode() == 1205;
            }
        },
        ORACLE("select '\"' || replace(sys_context('userenv', 'current_schema'), '\"', '') "
                + "|| '\"' from dual",
                "create table %s (\"SESSION\" varchar2(32) primary key, \"NUMBER\" number(19) "
                        + "not null, used timestamp not null)",
                "sys_extract_utc(systimestamp)",
                "sys_extract_utc(systimestamp) - interval '" + DAYS_KEPT + "' day",
                "select \"NUMBER\" from %s where \"SESSION\" = '%s' for update wait 1", "", null) {
            @Override
            boolean locked(SQLException failure) {
                return failure.getErrorCode() == 30006 || failure.getErrorCode() == 54
                        || failure.getErrorCode() == 60;
            }

            @Override
            boolean exists(SQLException failure) {
                return failure.getErrorCode() == 955;
            }

            @Override
            String column(String name) {
                return "\"" + name.toUpperCase(java.util.Locale.ROOT) + "\"";
            }
        };

        private final String schema;
        private final String create;
        private final String now;
        private final String longAgo;
        private final String lock;
        private final String unlocked;
        private final String soon;

        Dialect(String schema, String create, String now, String longAgo, String lock,
                String unlocked, String soon) {
            this.schema = schema;
            this.create = create;
            this.now = now;
            this.longAgo = longAgo;
            this.lock = lock;
            this.unlocked = unlocked;
            this.soon = soon;
        }

        abstract boolean locked(SQLException failure);

        /** Whether the table could not be made because somebody else just did. */
        boolean exists(SQLException failure) {
            return false;
        }

        String column(String name) {
            return name;
        }
    }

    /** Opens a connection like the one that broke, without any of this. */
    @FunctionalInterface
    public interface Opener {
        Connection open() throws SQLException;
    }

    /** Ends the server's session of the connection that broke, if it sits idle there. */
    @FunctionalInterface
    public interface Ender {
        void endIfIdle(Connection asking) throws SQLException;
    }

    /** The tables made or found by this process, by server and user. */
    private static final Map<String, String> TABLES = new ConcurrentHashMap<>();

    private final Dialect dialect;
    private final String server;
    private final Opener opener;
    private final Ender ender;
    private final String session = UUID.randomUUID().toString().replace("-", "");
    private String table;
    private long last;
    private boolean wrote;

    /**
     * @param server which database this is, and for which user: the table is made once for it
     * @param ender null where the server's session cannot be ended
     */
    public CommitMarker(Dialect dialect, String server, Opener opener, Ender ender) {
        this.dialect = dialect;
        this.server = dialect + "|" + server;
        this.opener = opener;
        this.ender = ender;
    }

    /** Sees to the table; to be called outside a transaction, ahead of the first one. */
    public void prepare(Connection connection) throws SQLException {
        if (table != null || connection.isReadOnly()) {
            return;
        }
        String known = TABLES.get(server);
        if (known == null) {
            known = make(connection);
            if (TABLES.size() < 1000) {
                TABLES.put(server, known);
            }
        }
        table = known;
    }

    private String make(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            String schema = null;
            try (ResultSet rows = statement.executeQuery(dialect.schema)) {
                if (rows.next()) {
                    schema = rows.getString(1);
                }
            }
            if (schema == null) {
                throw new SQLException("commitOutcome=table needs a database or schema to keep "
                        + "its table in, and this connection is in none", "3D000");
            }
            String name = schema + "." + dialect.column(TABLE);
            try {
                // The name is quoted by the server; within a text it is quoted once more.
                statement.execute(String.format(java.util.Locale.ROOT, dialect.create, name,
                        name.replace("'", "''")));
            } catch (SQLException refused) {
                if (!there(statement, name)) {
                    throw new SQLException("commitOutcome=table: the table " + name
                            + " is not there and could not be made: " + refused.getMessage(),
                            refused.getSQLState(), refused.getErrorCode(), refused);
                }
            }
            clearOut(connection, statement, name);
            return name;
        }
    }

    private boolean there(Statement statement, String name) {
        // nosemgrep - the name is quoted by the server: make()
        try (ResultSet rows = statement.executeQuery("select count(*) from " + name
                + " where 1 = 0")) {
            return rows.next();
        } catch (SQLException absent) {
            return false;
        }
    }

    /** By key, a few at a time: a delete that scans would wait for every commit under way. */
    private void clearOut(Connection connection, Statement statement, String name) {
        try {
            List<String> gone = new ArrayList<>();
            statement.setMaxRows(1000);
            // nosemgrep - the name is quoted by the server: make()
            try (ResultSet rows = statement.executeQuery("select " + dialect.column("session")
                    + " from " + name + dialect.unlocked + " where used < " + dialect.longAgo)) {
                while (rows.next()) {
                    gone.add(rows.getString(1));
                }
            }
            statement.setMaxRows(0);
            if (gone.isEmpty()) {
                return;
            }
            // nosemgrep - the name is quoted by the server: make()
            try (PreparedStatement delete = connection.prepareStatement("delete from " + name
                    + " where " + dialect.column("session") + " = ? and used < "
                    + dialect.longAgo)) {
                for (String one : gone) {
                    delete.setString(1, one);
                    delete.executeUpdate(); // nosemgrep - the name is quoted by the server: make()
                }
            }
        } catch (SQLException another) {
            // Housekeeping: the next process does it.
        }
    }

    /** Said of every statement in a transaction; {@code null} for a batch. */
    public void ran(String sql) {
        wrote |= sql == null || mayWrite(sql);
    }

    /** Whether the open transaction has to leave a trace before it commits. */
    public boolean due() {
        return wrote && table != null;
    }

    /** The transaction ended without a commit. */
    public void rolledBack() {
        wrote = false;
    }

    /** The transaction was committed. */
    public void committed() {
        if (due()) {
            last++;
        }
        wrote = false;
    }

    /** Raises the number, in the open transaction. */
    private void mark(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            if (statement.executeUpdate(raise()) == 0) {
                statement.executeUpdate(first());
            }
        } catch (SQLException failure) {
            throw LostCommit.aheadOfCommit(failure);
        }
    }

    /**
     * The raise and the COMMIT in one message: committed only when it was raised. A session that
     * never gets it holds no lock on its row, and the question about it is settled at once.
     * MySQL runs one statement per message, see {@link #mark}.
     */
    String markAndCommit() {
        return switch (dialect) {
            // A row that is not raised divides by zero, and the server skips what is behind it.
            case POSTGRESQL -> "with raised as (insert into " + table + " as t (session, number, "
                    + "used) values ('" + session + "', " + (last + 1) + ", " + dialect.now
                    + ") on conflict (session) do update set number = excluded.number, used = "
                    + "excluded.used where t.number = " + last + " returning 1) "
                    + "select 1 / count(*) from raised; commit";
            // In a variable: an "if @@rowcount" sets @@rowcount itself.
            case SQLSERVER -> "if @@trancount > 0 begin declare @seclume_raised int; " + raise()
                    + "; set @seclume_raised = @@rowcount; if @seclume_raised = 0 begin " + first()
                    + "; set @seclume_raised = @@rowcount end; if @seclume_raised = 1 commit tran "
                    + "else raiserror('" + UNTRACED + "', 16, 1) end";
            case ORACLE -> "begin " + raise() + "; if sql%rowcount = 0 then " + first()
                    + "; end if; if sql%rowcount <> 1 then raise_application_error(-20000, '"
                    + UNTRACED + "'); end if; commit; end;";
            case MYSQL -> throw new IllegalStateException("one statement per message");
        };
    }

    private static final String UNTRACED = "commitOutcome=table: the transaction could not leave "
            + "its trace and was not committed";

    private String raise() {
        return "update " + table + " set " + dialect.column("number") + " = " + (last + 1)
                + ", used = " + dialect.now + " where " + dialect.column("session") + " = '"
                + session + "' and " + dialect.column("number") + " = " + last;
    }

    private String first() {
        return "insert into " + table + " (" + dialect.column("session") + ", "
                + dialect.column("number") + ", used) values ('" + session + "', " + (last + 1)
                + ", " + dialect.now + ")";
    }

    private LostCommit.Answer ask(long deadline) throws SQLException {
        try (Connection asking = space.seclume.internal.Transports.within(deadline, opener::open)) {
            try (Statement statement = asking.createStatement()) {
                if (dialect.soon != null && dialect != Dialect.POSTGRESQL) {
                    statement.execute(dialect.soon);
                }
                asking.setAutoCommit(false);
                if (dialect == Dialect.POSTGRESQL) {
                    statement.execute(dialect.soon);
                }
                LostCommit.Answer answer = look(statement);
                asking.commit();
                return answer;
            } catch (SQLException e) {
                roll(asking);
                if (!dialect.locked(e)) {
                    throw e;
                }
            }
            if (ender != null) {
                try {
                    asking.setAutoCommit(true);
                    ender.endIfIdle(asking);
                } catch (SQLException mayNot) {
                    // Then it is waited for, and stays unknown if that takes too long.
                }
            }
            return LostCommit.later("the transaction is still under way");
        }
    }

    private LostCommit.Answer look(Statement statement) throws SQLException {
        long found = 0;
        boolean row;
        try (ResultSet rows = statement.executeQuery(
                String.format(java.util.Locale.ROOT, dialect.lock, table, session))) {
            row = rows.next();
            if (row) {
                found = rows.getLong(1);
            }
        }
        if (row && found == last + 1) {
            return LostCommit.COMMITTED;
        }
        if (row && found == -1) {
            return LostCommit.NEVER;             // closed by a question whose own answer was lost
        }
        if (row && found != last) {
            return LostCommit.nobodyKnows("the trace of this connection was changed by somebody "
                    + "else");
        }
        statement.executeUpdate(row
                ? "update " + table + " set " + dialect.column("number") + " = -1, used = "
                        + dialect.now + " where " + dialect.column("session") + " = '" + session + "'"
                : "insert into " + table + " (" + dialect.column("session") + ", "
                        + dialect.column("number") + ", used) values ('" + session + "', -1, "
                        + dialect.now + ")");
        return LostCommit.NEVER;
    }

    private static void roll(Connection asking) {
        try {
            asking.rollback();
        } catch (SQLException broken) {
            // It is closed next either way.
        }
    }

    /**
     * Commits with a trace, and finds out about it when the answer is lost.
     *
     * @param commit sends what it is given - {@link #markAndCommit}, or a plain commit behind
     *            {@link #mark}
     * @param gaveUp whether a failure is the server ending the session, not refusing the commit
     */
    public void commit(Connection connection, Commit commit,
                       java.util.function.Predicate<SQLException> gaveUp) throws SQLException {
        String text = "commit";
        if (dialect == Dialect.MYSQL) {
            try {
                mark(connection);
            } catch (SQLException failure) {
                lookAgain();
                throw failure;
            }
        } else {
            text = markAndCommit();
        }
        try {
            commit.send(text);
        } catch (SQLException failure) {
            SQLException unknown = space.seclume.TransactionResolutionUnknownException
                    .duringCommit(failure, gaveUp.test(failure));
            if (!(unknown instanceof space.seclume.TransactionResolutionUnknownException)) {
                lookAgain();
                throw unknown;
            }
            LostCommit.settle(unknown, failure, this::ask);
        }
        committed();
    }

    /** The table may be gone, dropped under a running process: seen to again at the next chance. */
    private void lookAgain() {
        TABLES.remove(server);
        table = null;
        wrote = false;
    }

    /** Sends a commit and waits for the answer. */
    @FunctionalInterface
    public interface Commit {
        void send(String text) throws SQLException;
    }

    /**
     * Whether a statement may write, by its first word. A function that writes inside a
     * {@code select} goes unnoticed, and a lost commit behind it stays unknown.
     */
    public static boolean mayWrite(String sql) {
        int at = 0;
        while (at < sql.length() && (sql.charAt(at) <= ' ' || sql.charAt(at) == '(')) {
            at++;
        }
        for (String quiet : QUIET) {
            if (isWord(sql, at, quiet)) {
                return false;
            }
        }
        for (String leading : LEADING) {
            if (isWord(sql, at, leading)) {
                return WRITES.matcher(sql).find();
            }
        }
        return true;
    }

    /** The whole word: "set_status" is a procedure that is called by its name. */
    private static boolean isWord(String sql, int at, String word) {
        int end = at + word.length();
        return sql.regionMatches(true, at, word, 0, word.length()) && (end == sql.length()
                || !Character.isLetterOrDigit(sql.charAt(end)) && sql.charAt(end) != '_');
    }

    private static final String[] QUIET = {"select", "show", "values", "fetch", "close", "copy",
            "start", "commit", "rollback", "end", "abort", "savepoint", "release", "lock",
            "listen", "discard", "deallocate", "describe", "use"};

    /** What may have more behind it: a block, "set nocount on; insert", "explain analyze". */
    private static final String[] LEADING = {"set", "declare", "begin", "explain"};

    /** A block that only calls something has none of the words, so any block counts. */
    private static final java.util.regex.Pattern WRITES = java.util.regex.Pattern.compile(
            "\\b(insert|update|delete|merge|exec|execute|call|into|truncate|create|alter|drop)\\b"
                    + "|\\bbegin\\s+(?!tran|work\\b|isolation\\b|read\\b|deferrable\\b|not\\b)\\w",
            java.util.regex.Pattern.CASE_INSENSITIVE);
}
