package space.seclume.r2dbc;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import io.r2dbc.spi.Parameter;
import io.r2dbc.spi.Result;
import io.r2dbc.spi.Statement;
import reactor.core.publisher.Flux;

/**
 * A statement with the database's own placeholders, run as a JDBC prepared
 * statement - parameters always as parameters, never in the text.
 *
 * <p>Each {@link #add()} closes one set of bindings; {@link #execute()} runs
 * every set in order and answers one {@link Result} per set, each to be
 * consumed before the next is read, as R2DBC asks.
 */
final class SeclumeStatement implements Statement {

    /** Keep an explicit SQL type even when several types share one Java class. */
    private record Typed(int sqlType, Object value) {
    }

    private final Connection connection;
    private final Lane lane;
    private final String originalSql;
    private final Placeholders.Parsed parsed;
    private final List<Map<String, Object>> sets = new ArrayList<>();
    private Map<String, Object> current = new HashMap<>();
    private String[] generatedColumns;
    private int fetchSize;
    /** An add() with nothing bound after it - an error at execute(), as R2DBC asks. */
    private boolean trailingAdd;

    /** setStatementTimeout's bound, in seconds; 0 for none. */
    private final int queryTimeout;

    SeclumeStatement(Connection connection, Lane lane, String sql,
                     Placeholders.Dialect dialect) {
        this(connection, lane, sql, dialect, 0);
    }

    SeclumeStatement(Connection connection, Lane lane, String sql,
                     Placeholders.Dialect dialect, int queryTimeout) {
        this.queryTimeout = queryTimeout;
        if (sql == null) {
            throw new IllegalArgumentException("createStatement needs the statement's SQL text, and null was given");
        }
        this.connection = connection;
        this.lane = lane;
        this.originalSql = sql;
        this.parsed = Placeholders.parse(sql, dialect);
        this.dialect = dialect;
    }

    private final Placeholders.Dialect dialect;

    @Override
    public Statement add() {
        requireComplete();
        sets.add(current);
        current = new HashMap<>();
        trailingAdd = true;
        return this;
    }

    @Override
    public Statement bind(int index, Object value) {
        return bind(parsed.nameOf(index), value, true);
    }

    @Override
    public Statement bind(String name, Object value) {
        return bind(name, value, false);
    }

    @Override
    public Statement bindNull(int index, Class<?> type) {
        return bind(parsed.nameOf(index), new Typed(SqlTypes.of(requireType(type)), null), true);
    }

    @Override
    public Statement bindNull(String name, Class<?> type) {
        return bind(name, new Typed(SqlTypes.of(requireType(type)), null), false);
    }

    private static Class<?> requireType(Class<?> type) {
        if (type == null) {
            throw new IllegalArgumentException("bindNull(..., null) - the type of the null");
        }
        return type;
    }

    private Statement bind(String name, Object value, boolean exact) {
        if (name == null) {
            throw new IllegalArgumentException("bind(null, ...) - a parameter has a name");
        }
        if (value == null) {
            throw new IllegalArgumentException("bind(..., null) - R2DBC binds a null with bindNull");
        }
        Object plain = value instanceof Parameter parameter ? parameter.getValue() : value;
        if (plain != null && !(value instanceof Typed) && !SqlTypes.bindable(plain)) {
            throw new IllegalArgumentException("a " + plain.getClass().getName()
                    + " cannot be bound - convert it to a type the database has");
        }
        trailingAdd = false;
        String key = exact ? name : normalised(name);
        if (!parsed.positions().containsKey(key)) {
            throw new java.util.NoSuchElementException("no parameter '" + name + "' in this statement - "
                    + "it has " + parsed.positions().keySet());
        }
        if (value instanceof Parameter parameter) {
            io.r2dbc.spi.Type type = parameter.getType();
            if (type instanceof io.r2dbc.spi.R2dbcType standard) {
                plain = new Typed(SqlTypes.of(standard), plain);
            } else if (plain == null) {
                plain = new Typed(SqlTypes.of(type.getJavaType()), null);
            }
        }
        current.put(key, plain);
        return this;
    }

    /** "$1", ":name", "@name" or "name" - as the parse recorded it. */
    private String normalised(String name) {
        if (parsed.positions().containsKey(name)) {
            return name;
        }
        String bare = name.startsWith(":") || name.startsWith("@") ? name.substring(1) : name;
        String lower = bare.toLowerCase(Locale.ROOT);
        if (parsed.positions().containsKey(lower)) {
            return lower;
        }
        if (parsed.positions().containsKey("$" + bare)) {
            return "$" + bare;
        }
        return name;
    }

    private void requireComplete() {
        if (current.size() != parsed.positions().size()) {
            List<String> missing = new ArrayList<>(parsed.positions().keySet());
            missing.removeAll(current.keySet());
            throw new IllegalStateException("not every parameter is bound - missing " + missing);
        }
    }

    @Override
    public Statement returnGeneratedValues(String... columns) {
        if (columns == null) {
            throw new IllegalArgumentException("returnGeneratedValues takes column names - pass none for every generated column, not null");
        }
        for (String column : columns) {
            if (column == null) {
                throw new IllegalArgumentException("returnGeneratedValues with a null column");
            }
        }
        this.generatedColumns = columns.clone();
        return this;
    }

    @Override
    public Statement fetchSize(int rows) {
        if (rows < 0) {
            // R2DBC's contract; a negative size used to be ignored without a word.
            throw new IllegalArgumentException("fetchSize(" + rows + ") - a fetch size is 0 or more");
        }
        this.fetchSize = rows;
        return this;
    }

    @Override
    public Flux<Result> execute() {
        if (trailingAdd) {
            return Flux.error(new IllegalStateException("add() with nothing bound after it"));
        }
        // Not for Oracle: its "several statements" is one PL/SQL block - the
        // server runs no scripts - and a block's further results, the
        // cursors it returns with DBMS_SQL.RETURN_RESULT, come through run().
        if (parsed.compound() && parsed.positions().isEmpty() && generatedColumns == null
                && dialect != Placeholders.Dialect.ORACLE) {
            return lane.call(this::runScript).flatMapMany(Flux::fromIterable);
        }
        if (!current.isEmpty() || sets.isEmpty()) {
            requireComplete();
            sets.add(current);
            current = new HashMap<>();
        }
        List<Map<String, Object>> toRun = List.copyOf(sets);
        sets.clear();
        return Flux.fromIterable(toRun).concatMap(this::results);
    }

    /**
     * The results of one set of bindings. Whoever cancels while it runs - a timeout, a client
     * that hung up - gets none of them, and nobody closed them: each left a statement open
     * until the connection closed. The statement itself runs to its end: stopped at the
     * server, it would take the transaction with it; {@code setStatementTimeout} is for that.
     */
    private Flux<Result> results(Map<String, Object> set) {
        java.util.concurrent.atomic.AtomicBoolean gone =
                new java.util.concurrent.atomic.AtomicBoolean();
        return lane.call(() -> {
            List<Result> results = run(set);
            if (gone.get()) {
                results.forEach(SeclumeStatement::drop);
                return List.<Result>of();
            }
            return results;
        }).doOnCancel(() -> gone.set(true))
                .doOnDiscard(List.class, late -> {
                    for (Object result : late) {
                        dropLater(result);
                    }
                })
                .flatMapMany(Flux::fromIterable)
                .doOnDiscard(SeclumeResult.class, SeclumeStatement::dropLater);
    }

    /** On the lane. */
    private static void drop(Object result) {
        if (result instanceof SeclumeResult open) {
            open.closeQuietly();
        }
    }

    private static void dropLater(Object result) {
        if (result instanceof SeclumeResult open) {
            open.closeLater();
        }
    }

    /** Whether the rows of a statement are those it wrote: a {@code returning} hands them back. */
    private static final java.util.regex.Pattern WRITES = java.util.regex.Pattern.compile(
            "\\s*(?:insert|update|delete|merge)\\b", java.util.regex.Pattern.CASE_INSENSITIVE);

    /**
     * Several statements in one text, without parameters: each result read
     * in full, because the next one closes it - see {@link MaterializedResult}.
     */
    private List<Result> runScript() throws SQLException {
        List<Result> results = new ArrayList<>();
        try (java.sql.Statement statement = connection.createStatement()) {
            if (queryTimeout > 0) {
                statement.setQueryTimeout(queryTimeout);
            }
            boolean rows = statement.execute(originalSql);
            while (true) {
                if (rows) {
                    try (java.sql.ResultSet set = statement.getResultSet()) {
                        results.add(MaterializedResult.ofRows(set));
                    }
                } else {
                    long count = statement.getLargeUpdateCount();
                    if (count < 0) {
                        return results;
                    }
                    results.add(MaterializedResult.ofCount(count));
                }
                rows = statement.getMoreResults();
            }
        }
    }

    /**
     * The results a statement has after its own outcome, each read in full
     * because the next one closes it - see {@link MaterializedResult}. For a
     * block's implicit results that is one R2DBC result per returned cursor,
     * in the order the block returned them, and none for the block itself,
     * which has no count. Empty when there is nothing after the outcome.
     */
    private static List<Result> returnedResults(java.sql.Statement statement)
            throws SQLException {
        List<Result> results = new ArrayList<>();
        while (true) {
            if (statement.getMoreResults()) {
                try (java.sql.ResultSet set = statement.getResultSet()) {
                    results.add(MaterializedResult.ofRows(set));
                }
            } else {
                long count = statement.getLargeUpdateCount();
                if (count < 0) {
                    return results;
                }
                results.add(MaterializedResult.ofCount(count));
            }
        }
    }

    /** One set of bindings, on the lane: its result, or the results it returned. */
    private List<Result> run(Map<String, Object> set) throws SQLException {
        PreparedStatement statement = generatedColumns == null
                ? connection.prepareStatement(parsed.sql())
                : generatedColumns.length == 0
                        ? connection.prepareStatement(parsed.sql(),
                                java.sql.Statement.RETURN_GENERATED_KEYS)
                        : connection.prepareStatement(parsed.sql(), generatedColumns);
        long count;
        try {
            if (fetchSize > 0) {
                statement.setFetchSize(fetchSize);
            }
            if (queryTimeout > 0) {
                statement.setQueryTimeout(queryTimeout);
            }
            for (Map.Entry<String, int[]> parameter : parsed.positions().entrySet()) {
                Object value = set.get(parameter.getKey());
                // A Blob or Clob has one subscription. Read it on the lane once
                // for this binding, even when the SQL uses it several times.
                Object jdbc = SqlTypes.jdbcValue(value instanceof Typed typed ? typed.value() : value);
                for (int position : parameter.getValue()) {
                    if (value instanceof Typed bound) {
                        if (bound.value() == null) {
                            statement.setNull(position, bound.sqlType());
                        } else {
                            statement.setObject(position, jdbc, bound.sqlType());
                        }
                    } else {
                        statement.setObject(position, jdbc);
                    }
                }
            }
            if (statement.execute()) {
                return List.of(SeclumeResult.ofRows(lane, statement, statement.getResultSet(),
                        WRITES.matcher(originalSql).lookingAt() ? SeclumeResult.AS_MANY_AS_ROWS
                                : SeclumeResult.NO_COUNT));
            }
            if (generatedColumns != null) {
                long written = statement.getLargeUpdateCount();
                return List.of(SeclumeResult.ofRows(lane, statement,
                        statement.getGeneratedKeys(), written));
            }
            count = statement.getLargeUpdateCount();
            if (count < 0 && dialect == Placeholders.Dialect.ORACLE) {
                // No rows and no count is JDBC's "nothing more" - except
                // where the results are still ahead: a PL/SQL block that
                // returned cursors with DBMS_SQL.RETURN_RESULT answers just
                // so, on seclume as on ojdbc, and getMoreResults moves to the
                // first of them. Only for Oracle: elsewhere a count of -1
                // (SQL Server under NOCOUNT) has always been one result, and
                // what a procedure there returns after it is another change.
                List<Result> returned = returnedResults(statement);
                if (!returned.isEmpty()) {
                    statement.close();
                    return returned;
                }
            }
        } catch (SQLException | RuntimeException e) {
            statement.close();
            throw e;
        }
        return List.of(SeclumeResult.counted(lane, statement, count));
    }
}
