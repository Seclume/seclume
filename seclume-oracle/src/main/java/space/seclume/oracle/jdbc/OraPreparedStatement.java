package space.seclume.oracle.jdbc;

import java.sql.ParameterMetaData;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

import space.seclume.internal.jdbc.ParameterSetters;
import space.seclume.oracle.net.TtcBinds;

/**
 * A prepared statement for Oracle.
 *
 * <p>Oracle needs no separate preparation step on the wire: the text and the
 * values travel in the same message, and the server keeps the plan under the
 * text. So a prepared statement costs no round trip more than a plain one -
 * and it is still the one to use, because the values never enter the text.
 *
 * <p>JDBC's question mark becomes {@code :1}, {@code :2} and so on; see
 * {@link OraSqlRewriter} for why that is a read and not a replace.
 */
final class OraPreparedStatement extends OraStatement implements ParameterSetters.LocalTimestamps,
        space.seclume.SensitiveParameters {

    private final String originalSql;
    private final String sql;
    private final int parameterCount;
    private final TtcBinds parameters = new TtcBinds();
    private final space.seclume.internal.jdbc.Given given = new space.seclume.internal.jdbc.Given();
    private List<Object[]> batch;

    OraPreparedStatement(OraConnection connection, String sql) throws SQLException {
        super(connection);
        this.originalSql = sql;
        OraSqlRewriter.Rewritten rewritten = OraSqlRewriter.rewrite(sql);
        this.sql = rewritten.sql();
        this.parameterCount = rewritten.parameters();
    }

    // ---- executing -------------------------------------------------------

    @Override
    public boolean execute() throws SQLException {
        return run();
    }

    @Override
    public ResultSet executeQuery() throws SQLException {
        run();
        ResultSet result = currentResultSet();
        if (result == null) {
            throw new SQLException("the statement returned no rows: " + shape(originalSql)
                    + " - use executeUpdate for statements that do not select");
        }
        return result;
    }

    @Override
    public int executeUpdate() throws SQLException {
        return (int) Math.min(executeLargeUpdate(), Integer.MAX_VALUE);
    }

    @Override
    public long executeLargeUpdate() throws SQLException {
        checkOpen();
        if (connection.session().isPipelining() && keyColumns == null) {
            // Inside a pipeline block this goes out without waiting for the
            // answer - see Pipeline. Generated keys are excluded because
            // Oracle returns them through output binds, which have to be read
            // before the next call: a block that sent them anyway would hand
            // one statement's keys to another.
            given.all(parameterCount);
            return connection.session().pipelineExecute(currentSql(), parameters);
        }
        run();
        return Math.max(getLargeUpdateCount(), 0);
    }

    private boolean run() throws SQLException {
        checkOpen();
        given.all(parameterCount);
        if (keyColumns != null) {
            // Oracle hands the keys back through the into binds, so the
            // statement text and the bind list both grow by the columns asked
            // for - see OraStatement#withReturningInto. Once, not once per
            // execution: a second run would send one bind too many and the
            // server answers ORA-01006.
            int[] types = keyTypes();
            while (parameters.count() < parameterCount + keyColumns.length) {
                parameters.addOutput(types[parameters.count() - parameterCount]);
            }
            connection.session().expectReturning(keyColumns.length);
            boolean hasResult = run(OraStatement.withReturningInto(currentSql(), keyColumns,
                    parameterCount + 1), parameters);
            keepAsGeneratedKeys(java.util.List.of(keyColumns), types, lastReturned());
            return hasResult;
        }
        return run(currentSql(), parameters);
    }

    /** Lists bound to {@code in (?)}, by parameter index - see InLists; null for none. */
    private space.seclume.internal.jdbc.InLists.Bound[] lists;
    /** The statement text the lists were last applied to, and what it became. */
    private String listSource;
    private String listSql;

    /** The text to send: the statement's own, or its form for the bound lists. */
    private String currentSql() throws SQLException {
        if (!space.seclume.internal.jdbc.InLists.any(lists)) {
            return sql;
        }
        String applied = space.seclume.internal.jdbc.InLists.apply(originalSql, lists,
                space.seclume.internal.jdbc.InLists.Dialect.ORACLE);
        if (!applied.equals(listSource)) {
            listSource = applied;
            listSql = OraSqlRewriter.rewrite(applied).sql();
        }
        return listSql;
    }

    /** The columns whose keys the caller wants, or {@code null}. */
    private String[] keyColumns;

    void wantGeneratedKeys(String[] columns) {
        this.keyColumns = columns.clone();
        this.keyTypes = null;
    }

    /** The Oracle types of the key columns, as the server described them; once per statement. */
    private int[] keyTypes;

    private int[] keyTypes() {
        if (keyTypes == null) {
            keyTypes = connection.keyTypes(sql, keyColumns);
        }
        return keyTypes;
    }

    // ---- parameters ------------------------------------------------------

    @Override
    public void setParameter(int index, Object value) throws SQLException {
        checkOpen();
        if (index > parameterCount) {
            throw new SQLException("the statement has " + parameterCount
                    + " parameters, so " + index + " does not exist");
        }
        space.seclume.internal.jdbc.InLists.Bound list = space.seclume.internal.jdbc.InLists.of(
                value, space.seclume.internal.jdbc.InLists.Dialect.ORACLE);
        Object bound = list == null ? value : list.payload();
        space.seclume.oracle.net.TtcBinds.check(bound);
        lists = space.seclume.internal.jdbc.InLists.note(lists, index, list);
        parameters.set(index, bound);
        given.at(index);
    }

    @Override
    public void clearParameters() throws SQLException {
        checkOpen();
        parameters.clear();
        given.clear();
        lists = null;
    }

    // ---- batches ---------------------------------------------------------

    @Override
    public void addBatch() throws SQLException {
        checkOpen();
        space.seclume.internal.jdbc.InLists.refuseInBatch(lists);
        if (batch == null) {
            batch = new ArrayList<>();
        }
        given.all(parameterCount);
        Object[] snapshot = new Object[parameters.count()]; // seclume-allow: statement parameters, user payload and never a secret
        for (int i = 0; i < snapshot.length; i++) {
            snapshot[i] = space.seclume.internal.jdbc.BatchValues.detached(
                    parameters.get(i + 1));
        }
        batch.add(snapshot);
    }

    @Override
    public void clearBatch() throws SQLException {
        checkOpen();
        batch = null;
        super.clearBatch();
    }

    /**
     * The whole batch in <b>one</b> call.
     *
     * <p>Oracle runs a statement over an array of values: the message carries
     * the text once, the description of the variables once, and then one set
     * of values per row. Five hundred rows cost one round trip instead of five
     * hundred - and over a network that is not a percentage but a factor.
     *
     * <p>The description has to fit the widest row, so the values are walked
     * once to measure before they are written. That is cheap: the walk touches
     * the same objects the writing does.
     *
     * <p>What comes back is one number for the whole call, not one per row.
     * Where it equals the number of rows every row changed one, which is what
     * an insert does; anything else is reported as
     * {@code SUCCESS_NO_INFO}, because a made-up count per row would be worse
     * than an honest "the server did not say".
     */
    @Override
    public long[] executeLargeBatch() throws SQLException {
        checkOpen();
        if (batch == null || batch.isEmpty()) {
            return new long[0];
        }
        List<Object[]> values = batch;
        batch = null;
        long[] counts = new long[values.size()]; // seclume-allow: update counts, not a secret
        // A batch in auto-commit mode commits as it goes, so a lost answer
        // here is a lost commit - see inDoubt.
        underDeadline(null, () -> runBatch(values, counts));
        return counts;
    }

    private void runBatch(List<Object[]> values, long[] counts) throws SQLException {
        checkOpen();
        // Before anything is sent: the server waits for the rest of a row that is too short.
        for (int row = 0; row < values.size(); row++) {
            if (values.get(row).length < parameterCount) {
                throw new SQLException("batch row " + (row + 1) + " has " + values.get(row).length
                        + " values, the statement takes " + parameterCount, "07001");
            }
        }
        // The rows go out through the statement's own parameters; what the caller set behind
        // the last addBatch belongs to the next execution and is put back.
        Object[] own = new Object[parameters.count()]; // seclume-allow: statement parameters, user payload and never a secret
        for (int i = 0; i < own.length; i++) {
            own[i] = parameters.get(i + 1);
        }
        try {
            if (keyColumns != null) {
                runForKeys(values, counts);
                return;
            }
            for (int from = 0, to; from < counts.length; from = to) {
                to = space.seclume.oracle.net.TtcBinds.alike(values, from);
                runAlike(values, from, to, counts);
            }
        } finally {
            parameters.setAll(own);
        }
    }

    /** Rows that one description fits, in one call. */
    private void runAlike(List<Object[]> values, int from, int to, long[] counts)
            throws SQLException {
        // Described from the first row, also when the caller cleared its own values.
        parameters.setAll(values.get(from));
        long touched;
        try {
            touched = runArray(sql, parameters, to - from,
                    row -> parameters.setAll(values.get(from + row)));
        } catch (SQLException failure) {
            throw stopped(from, to, counts, failure);
        }
        java.util.Arrays.fill(counts, from, to,
                touched == to - from ? 1 : Statement.SUCCESS_NO_INFO);
    }

    /**
     * The server stops at the row it refuses, and what it has done before stays done - open in
     * the transaction, without auto-commit too: it commits what succeeds as a whole. So it is
     * committed here, as every other driver's rows before the refused one are, and said.
     */
    private SQLException stopped(int from, int to, long[] counts, SQLException failure)
            throws SQLException {
        if (failure instanceof java.sql.SQLNonTransientConnectionException) {
            return failure;
        }
        long touched = rowsOfArray;
        if (touched > 0 && connection.autoCommitNow()) {
            connection.session().commitWhatIsOpen();
        }
        // An insert of values does one row for each set; of anything else the server says how
        // many rows it changed, and not for how many sets.
        int done = from;
        if (INSERTS_VALUES.matcher(sql).find()) {
            done += (int) Math.min(touched, to - from - 1);
            java.util.Arrays.fill(counts, from, done, 1);
        }
        return space.seclume.internal.jdbc.BatchStopped.at(done, counts, failure);
    }

    private static final java.util.regex.Pattern INSERTS_VALUES = java.util.regex.Pattern.compile(
            "\\A\\s*insert\\s+into\\s(?!.*\\bselect\\b)",
            java.util.regex.Pattern.CASE_INSENSITIVE | java.util.regex.Pattern.DOTALL);

    /** With generated keys row by row: the server returns them for one execution at a time. */
    private void runForKeys(List<Object[]> values, long[] counts) throws SQLException {
        List<List<byte[]>> keys = new ArrayList<>();
        for (int row = 0; row < counts.length; row++) {
            parameters.setAll(values.get(row));
            try {
                run();
            } catch (SQLException failure) {
                keepKeysOfAll(keys);
                throw space.seclume.internal.jdbc.BatchStopped.at(row, counts, failure);
            }
            counts[row] = Math.max(getLargeUpdateCount(), 0);
            keys.add(lastReturned());
        }
        keepKeysOfAll(keys);
    }

    /** The keys of several executions as those of one: column by column, a value per row. */
    private void keepKeysOfAll(List<List<byte[]>> keys) {
        List<byte[]> all = new ArrayList<>();
        int columns = keyColumns.length;
        for (int column = 0; column < columns; column++) {
            for (List<byte[]> one : keys) {
                int rows = one.size() / columns;
                all.addAll(one.subList(column * rows, (column + 1) * rows));
            }
        }
        keepAsGeneratedKeys(List.of(keyColumns), keyTypes(), all);
    }

    @Override
    public int[] executeBatch() throws SQLException {
        long[] counts = executeLargeBatch();
        int[] small = new int[counts.length];
        for (int i = 0; i < counts.length; i++) {
            small[i] = (int) Math.min(counts[i], Integer.MAX_VALUE);
        }
        return small;
    }

    @Override
    public void addBatch(String otherSql) throws SQLException {
        throw new SQLException("this is a prepared statement - use addBatch() without SQL");
    }

    @Override
    public boolean execute(String otherSql) throws SQLException {
        throw new SQLException("this is a prepared statement - use execute() without SQL");
    }

    @Override
    public ResultSet executeQuery(String otherSql) throws SQLException {
        throw new SQLException("this is a prepared statement - use executeQuery() without SQL");
    }

    @Override
    public int executeUpdate(String otherSql) throws SQLException {
        throw new SQLException("this is a prepared statement - use executeUpdate() without SQL");
    }

    // ---- metadata --------------------------------------------------------

    /**
     * The columns are known once the statement has run. Oracle would describe
     * them beforehand, but that is a round trip nobody asked for - whoever
     * needs the description after {@code executeQuery} gets it from the
     * result.
     */
    @Override
    public ResultSetMetaData getMetaData() throws SQLException {
        checkOpen();
        ResultSet result = currentResultSet();
        return result == null ? null : result.getMetaData();
    }

    @Override
    public ParameterMetaData getParameterMetaData() throws SQLException {
        checkOpen();
        return space.seclume.internal.jdbc.PlaceholderMetaData.of(parameterCount);
    }

    // Streams, Blob and Clob as parameters: ParameterSetters reads them and
    // sends the value - the rule this driver had first, now shared by all four.

    /**
     * A {@code ROWID} as a parameter - its printed form, which Oracle turns
     * back into an address itself, as it does for {@code where rowid = '...'}.
     */
    @Override
    public void setRowId(int index, java.sql.RowId value) throws SQLException {
        setString(index, value == null ? null : value.toString());
    }

    /**
     * A statement named in a message, with its values taken out.
     *
     * <p>The text must not travel: a literal in it can be a password, a card
     * number or a person, and an exception message is precisely what ends up
     * in a log. The shape says which statement it was and carries none of
     * that - see {@link space.seclume.QueryFingerprint}.
     */
    private static String shape(String sql) {
        return space.seclume.QueryFingerprint.of(sql,
                space.seclume.QueryFingerprint.Dialect.ORACLE);
    }


    @Override
    public void setSensitive(int parameterIndex, java.lang.foreign.MemorySegment value)
            throws SQLException {
        setParameter(parameterIndex, new space.seclume.internal.jdbc.NativeValue(value));
    }

}
