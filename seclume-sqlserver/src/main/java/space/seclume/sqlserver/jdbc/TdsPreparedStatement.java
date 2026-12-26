package space.seclume.sqlserver.jdbc;

import java.sql.ParameterMetaData;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.ArrayList;
import java.util.List;

import space.seclume.sqlserver.tds.TdsParameters;
import space.seclume.sqlserver.tds.TdsSession;

/**
 * A prepared statement, run through {@code sp_executesql}.
 *
 * <p>SQL Server needs no separate preparation step for this: the text goes over
 * with every execution, and the server caches the plan under it. That is one
 * round trip less than {@code sp_prepare} plus {@code sp_execute}, and from the
 * second call on the plan is the same one - which is exactly what a prepared
 * statement is for.
 *
 * <p>JDBC's question mark becomes {@code @P0}, {@code @P1} and so on; see
 * {@link TdsSqlRewriter} for why that is a read and not a replace.
 *
 * <p>Parameters travel as parameters, never as text inside the SQL. SQL
 * injection is not a danger warded off here, it does not exist on this path.
 */
final class TdsPreparedStatement extends TdsStatement implements TdsSetters,
        space.seclume.SensitiveParameters {

    private final String originalSql;
    private final String sql;
    private final int parameterCount;
    private final TdsParameters parameters = new TdsParameters();
    private final space.seclume.internal.jdbc.Given given = new space.seclume.internal.jdbc.Given();
    /**
     * The handle the server gave this statement, once it has one.
     *
     * <p>Kept for the statement's lifetime, not per batch: the first batch
     * pays one round trip to compile, every batch after it sends handles only.
     * Given back in {@link #close()}.
     */
    private final TdsSession.Prepared prepared = new TdsSession.Prepared();
    private List<Object[]> batch;
    private final boolean wantsGeneratedKeys;

    TdsPreparedStatement(TdsConnection connection, String sql) throws SQLException {
        this(connection, sql, false);
    }

    /**
     * @param wantsGeneratedKeys whether the caller asked for the key an
     *                           identity column hands out - see
     *                           {@link #keyCarryingSql}
     */
    TdsPreparedStatement(TdsConnection connection, String sql, boolean wantsGeneratedKeys)
            throws SQLException {
        super(connection);
        this.originalSql = sql;
        TdsSqlRewriter.Rewritten rewritten = TdsSqlRewriter.rewrite(sql);
        this.sql = rewritten.sql();
        this.parameterCount = rewritten.parameters();
        this.wantsGeneratedKeys = wantsGeneratedKeys;
    }

    /**
     * The statement with its own {@code scope_identity()} behind it.
     *
     * <p><b>Why it has to travel with the statement rather than follow it.</b>
     * A prepared statement runs through {@code sp_executesql}, which is a
     * scope of its own. {@code SCOPE_IDENTITY()} asked afterwards, in a batch
     * of its own, therefore does not see that insert at all - it reports
     * whatever the outer scope last inserted, which is the previous statement's
     * key or nothing. Measured: inserting through a {@code Statement} and then
     * through a {@code PreparedStatement} gave rows 1 and 2, and asking
     * afterwards returned 1 both times. A wrong key, not an error, which is
     * the worst shape a bug can take here - so the select rides along inside
     * the same call, which is what the vendor driver does too.
     */
    private static String keyCarryingSql(String sql) {
        return sql + ";select scope_identity() as GENERATED_KEY";
    }

    /** Lists bound to {@code in (?)}, by parameter index - see InLists; null for none. */
    private space.seclume.internal.jdbc.InLists.Bound[] lists;
    /** The statement text the lists were last applied to, and what it became. */
    private String listSource;
    private String listSql;
    /** The compiled statement for the list form - a different text needs its own. */
    private TdsSession.Prepared listPrepared;

    /** The text to send: the statement's own, or its form for the bound lists. */
    private String currentSql() throws SQLException {
        if (!space.seclume.internal.jdbc.InLists.any(lists)) {
            return sql;
        }
        String applied = space.seclume.internal.jdbc.InLists.apply(originalSql, lists,
                space.seclume.internal.jdbc.InLists.Dialect.SQLSERVER);
        if (!applied.equals(listSource)) {
            listSource = applied;
            listSql = TdsSqlRewriter.rewrite(applied).sql();
            listPrepared = new TdsSession.Prepared();
        }
        return listSql;
    }

    // ---- executing -------------------------------------------------------

    /**
     * Counts and rows in the order the server sent them, as
     * {@code Statement.execute(String)} - see {@link ResultOrder}. With
     * generated keys, the {@code scope_identity()} select is the driver's and
     * not a result.
     */
    @Override
    public boolean execute() throws SQLException {
        run(ResultOrder.Method.EXECUTE, false);
        return currentResultSet() != null;
    }

    /**
     * Runs the statement and reads its answer the way {@code method} reads it.
     *
     * @param call whether this is the batch a {@code {call ...}} became - see
     *             {@link TdsCallableStatement}
     */
    final void run(ResultOrder.Method method, boolean call) throws SQLException {
        readNextAs(method, call);
        try {
            run();
        } finally {
            readNextAs(ResultOrder.Method.EXECUTE, false);
        }
    }

    /**
     * mssql-jdbc holds an insert's count from inside the call back only when
     * the statement carries generated keys, or in executeUpdate - a prepared
     * statement runs inside {@code sp_executesql}, so every count it has is
     * one "from inside a procedure", and holding them all back would lose
     * them. See {@link ResultOrder}.
     */
    @Override
    boolean holdsInserts(ResultOrder.Method method) {
        return wantsGeneratedKeys || method == ResultOrder.Method.UPDATE;
    }

    @Override
    public ResultSet executeQuery() throws SQLException {
        lazyWanted = true;
        try {
            run(ResultOrder.Method.QUERY, false);
        } finally {
            lazyWanted = false;
        }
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
        TdsSession session = connection.session();
        if (session.isPipelining() && !wantsGeneratedKeys && blockSize() <= 0) {
            // Inside a pipeline block this is buffered rather than sent - see
            // Pipeline. Generated keys and cursors are excluded because both
            // need an answer of their own, and a block that quietly sent them
            // anyway would be a block that sometimes saves a round trip and
            // sometimes does not, which is worse than one that never does.
            given.all(parameterCount);
            String text = currentSql();
            connection.sessionState().note(text);
            if (!encrypting(text)) {
                parameters.preferVarchar(VarcharParameters.of(connection, text, parameters));
            }
            return session.pipelineExecute(text.equals(sql) ? prepared : listPrepared, text,
                    parameters);
        }
        run(ResultOrder.Method.UPDATE, false);
        if (currentResultSet() != null) {
            refuseRows(originalSql);
        }
        return Math.max(getLargeUpdateCount(), 0);
    }

    private void run() throws SQLException {
        underDeadline(sql, this::runNow);
    }

    private void runNow() throws SQLException {
        checkOpen();
        given.all(parameterCount);
        TdsSession session = connection.session();
        String sql = currentSql();
        // The driver's own question about another statement's parameters is not asked
        // about in turn.
        boolean encrypted = encrypting(sql);
        parameters.preferVarchar(internal || encrypted ? null
                : VarcharParameters.of(connection, sql, parameters));
        try {
            runNow(session, sql);
        } catch (SQLException failure) {
            // A column encrypted since the answer, or a key rotated: asked again next time.
            if (!internal) {
                EncryptedParameters.forget(connection, sql);
            }
            throw failure;
        }
    }

    /**
     * Marks the parameters that go to Always Encrypted columns - see
     * {@link EncryptedParameters} - and says whether there are any. Those are
     * never sent as varchar: their declaration is the column's.
     */
    private boolean encrypting(String text) throws SQLException {
        space.seclume.sqlserver.tds.ParameterEncryption.Plan plan = internal ? null
                : EncryptedParameters.of(connection, text, parameters);
        parameters.encrypt(plan);
        return plan != null;
    }

    private void runNow(TdsSession session, String sql) throws SQLException {
        String declaration = parameters.declaration();
        // A fetch size means the server keeps the rows and hands them out in
        // blocks - see TdsStatement#openCursor. Only for a statement that
        // returns rows: SQL Server opens a cursor over nothing else (error
        // 16938), and a fetch size a framework sets on every statement made
        // each insert and update fail with it.
        if (blockSize() > 0 && !wantsGeneratedKeys && returnsRows(sql)) {
            openCursor(session, sql, declaration, parameters);
            return;
        }
        capturingGeneratedKeys = wantsGeneratedKeys;
        String statement = wantsGeneratedKeys ? keyCarryingSql(sql) : sql;
        // The text goes to the session state and the recording like any
        // other: without it a prepared sp_set_session_context left no trace,
        // and a pool that renews a broken connection did so without it.
        collectingSql(sql);
        collect(session, handler -> session.rpc(statement, declaration, parameters, handler));
    }

    /**
     * Whether the server opens a cursor over a statement: for a {@code select}, with or
     * without a common table expression in front. Not for one that writes behind its
     * {@code with}, for {@code select ... into}, nor for {@code for json} and {@code for xml},
     * which it refuses (16937, 16938).
     *
     * <p>Anything else runs as before and reads its result whole, which is
     * always correct and only costs memory for a result that is large.
     */
    static boolean returnsRows(String text) {
        boolean with = false;
        boolean selects = false;
        boolean clause = false;
        int depth = 0;
        int at = 0;
        while (at < text.length()) {
            char c = text.charAt(at);
            int behind = pastText(text, at, c);
            if (behind != at) {
                at = behind;
                continue;
            }
            if (!namePart(c)) {
                depth += c == '(' ? 1 : c == ')' ? -1 : 0;
                at++;
                continue;
            }
            int from = at;
            while (at < text.length() && namePart(text.charAt(at))) {
                at++;
            }
            // "(select 1) union (select 2)" is a query from its first bracket on.
            if (depth != 0 && (with || selects)) {
                continue;
            }
            String word = text.substring(from, at).toLowerCase(java.util.Locale.ROOT);
            if (!selects) {
                switch (word) {
                    case "select" -> selects = true;
                    case "insert", "update", "delete", "merge" -> {
                        return false;
                    }
                    default -> {
                        if (!with && !word.equals("with")) {
                            return false;
                        }
                        with = true;
                    }
                }
            } else if (word.equals("into")
                    || clause && (word.equals("json") || word.equals("xml") || word.equals("browse"))) {
                return false;
            }
            clause = word.equals("for");
        }
        return selects;
    }

    private static boolean namePart(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '@' || c == '#' || c == '$';
    }

    /** Behind a literal, a quoted name or a comment that begins here; {@code at} at code. */
    private static int pastText(String text, int at, char c) {
        String end = c == '\'' || c == '"' ? String.valueOf(c) : c == '[' ? "]"
                : text.startsWith("--", at) ? "\n" : text.startsWith("/*", at) ? "*/" : null;
        if (end == null) {
            return at;
        }
        int found = text.indexOf(end, at + (end.equals("*/") ? 2 : 1));
        return found < 0 ? text.length() : found + end.length();
    }

    // ---- parameters ------------------------------------------------------

    @Override
    public void setParameter(int index, Object value) throws SQLException {
        checkOpen();
        if (index > parameterCount) {
            throw new SQLException("the statement has " + parameterCount
                    + " parameters, so " + index + " does not exist");
        }
        if (value instanceof float[] vector) {
            if (!connection.session().vectors()) {
                throw new java.sql.SQLFeatureNotSupportedException("a float[] goes out as a "
                        + "vector(n), and this server did not say it takes one - SQL Server "
                        + "2025 does; bind the text form ([1.5,2,3]) instead", "0A000");
            }
            if (vector.length == 0
                    || vector.length > space.seclume.sqlserver.tds.TdsVector.MOST_ELEMENTS) {
                throw new SQLException("a vector has 1 to "
                        + space.seclume.sqlserver.tds.TdsVector.MOST_ELEMENTS + " elements, not "
                        + vector.length, "22003");
            }
        }
        space.seclume.internal.jdbc.InLists.Bound list = space.seclume.internal.jdbc.InLists.of(
                value, space.seclume.internal.jdbc.InLists.Dialect.SQLSERVER);
        lists = space.seclume.internal.jdbc.InLists.note(lists, index, list);
        parameters.set(index, list == null ? connection.bindable(value) : list.payload());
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
     * The whole batch in as few messages as the protocol allows.
     *
     * <p>TDS lets several RPCs travel in one request, separated by a single
     * byte - and each of them carries its own parameters <b>and their
     * types</b>. The old objection to bundling ("only with the same types
     * throughout") was about a different technique and does not apply here: a
     * batch in which one row passes {@code null} and the next a number is
     * fine.
     *
     * <p>Sent row by row this cost one round trip per row. That is the whole
     * of the time on any network worth the name.
     */
    @Override
    public long[] executeLargeBatch() throws SQLException {
        checkOpen();
        if (batch == null || batch.isEmpty()) {
            return new long[0];
        }
        List<Object[]> rows = batch;
        batch = null;
        // The rows go out through the statement's own parameters; what the caller set behind
        // the last addBatch belongs to the next execution and is put back.
        Object[] own = new Object[parameters.count()]; // seclume-allow: statement parameters, user payload and never a secret
        for (int i = 0; i < own.length; i++) {
            own[i] = parameters.get(i + 1);
        }
        long[][] counts = new long[1][];
        try {
            // Under the time limit like a single statement: the batch had none.
            underDeadline(null, () -> counts[0] = sendBatch(rows));
            return counts[0];
        } finally {
            parameters.clear();
            for (int i = 0; i < own.length; i++) {
                parameters.set(i + 1, own[i]);
            }
        }
    }

    private long[] sendBatch(List<Object[]> rows) throws SQLException {
        TdsSession session = connection.session();
        // Noted like every statement that runs - see collect.
        connection.sessionState().note(sql);
        // The first row decides which parameters are encrypted and which are
        // compared with varchar columns; the answer is about the statement, not
        // the values.
        parameters.clear();
        Object[] first = rows.get(0);
        for (int p = 0; p < first.length; p++) {
            parameters.set(p + 1, first[p]);
        }
        boolean encrypted = encrypting(sql);
        // A multi-row insert is a statement of its own, with parameters the
        // answer is not about: encrypted rows go one call each.
        if (!encrypted && connection.rewriteBatchedInserts() && rows.size() > 1
                && !wantsGeneratedKeys) {
            InsertBatch shape = InsertBatch.parse(originalSql);
            if (shape != null && shape.parameters() == parameterCount) {
                try {
                    return executeRewritten(session, shape, rows);
                } catch (SQLException failure) {
                    throw space.seclume.internal.jdbc.BatchStopped.at(0,
                            new long[0], failure); // seclume-allow: update counts, not a secret
                }
            }
        }
        parameters.clear();
        for (int p = 0; p < first.length; p++) {
            parameters.set(p + 1, first[p]);
        }
        parameters.preferVarchar(encrypted ? null
                : VarcharParameters.of(connection, sql, parameters));
        // A batch in auto-commit mode commits as it goes, so a lost answer
        // here is a lost commit - underDeadline says so.
        try {
            return session.rpcBatch(prepared, sql, parameters, rows.size(), row -> {
                Object[] values = rows.get(row);
                parameters.clear();
                for (int p = 0; p < values.length; p++) {
                    parameters.set(p + 1, values[p]);
                }
            });
        } catch (SQLException failure) {
            EncryptedParameters.forget(connection, sql);
            throw failure;
        }
    }

    /** At most this many rows in one {@code VALUES} list - SQL Server's own limit. */
    private static final int MOST_ROWS = 1000;
    /**
     * At most this many parameters in one statement: a request carries 2100,
     * and {@code sp_executesql} takes two of them for the text and the
     * declaration.
     */
    private static final int MOST_PARAMETERS = 2098;

    /**
     * A batch of a plain insert as multi-row inserts: blocks of the most rows
     * that fit - {@link #MOST_ROWS}, fewer when the parameters would pass
     * {@link #MOST_PARAMETERS} - and the rest in falling powers of two, so a
     * statement has a handful of shapes in the plan cache, and the rows keep
     * their order. All blocks travel together, as many to a request as fit.
     *
     * <p>What changes against row by row, and why it is not the default: a
     * block is one statement, so it succeeds or fails as a whole, commits as
     * a whole in auto-commit mode, and fires a statement trigger once for its
     * rows. The count per row is 1 when a block's count is its row count, and
     * {@code SUCCESS_NO_INFO} otherwise ({@code SET NOCOUNT ON}, an
     * {@code INSTEAD OF} trigger).
     */
    private long[] executeRewritten(TdsSession session, InsertBatch shape, List<Object[]> rows)
            throws SQLException {
        int width = shape.parameters();
        for (int i = 0; i < rows.size(); i++) {
            if (rows.get(i).length != width) {
                throw new SQLException("batch row " + (i + 1) + " has " + rows.get(i).length
                        + " values, the insert takes " + width, "07001");
            }
        }
        // Which parameters meet a varchar column is a question about the
        // single-row statement; every row of a block has the same answer.
        parameters.clear();
        for (int p = 0; p < width; p++) {
            parameters.set(p + 1, rows.get(0)[p]);
        }
        boolean[] varchar = VarcharParameters.of(connection, sql, parameters);
        int most = Integer.highestOneBit(Math.max(1, Math.min(MOST_ROWS,
                MOST_PARAMETERS / width)));
        List<Integer> sizes = new ArrayList<>();
        int left = rows.size();
        while (left >= most) {
            sizes.add(most);
            left -= most;
        }
        for (int size = most >> 1; size > 0; size >>= 1) {
            if (left >= size) {
                sizes.add(size);
                left -= size;
            }
        }
        List<String> texts = new ArrayList<>(sizes.size());
        List<String> declarations = new ArrayList<>(sizes.size());
        List<TdsParameters> values = new ArrayList<>(sizes.size());
        java.util.Map<Integer, String> textOf = new java.util.HashMap<>();
        int row = 0;
        for (int size : sizes) {
            TdsParameters block = new TdsParameters();
            for (int r = 0; r < size; r++) {
                Object[] one = rows.get(row + r);
                for (int p = 0; p < width; p++) {
                    block.set(r * width + p + 1, one[p]);
                }
            }
            if (varchar != null) {
                boolean[] flags = new boolean[size * width];
                for (int r = 0; r < size; r++) {
                    System.arraycopy(varchar, 0, flags, r * width, Math.min(width, varchar.length));
                }
                block.preferVarchar(flags);
            }
            String text = textOf.get(size);
            if (text == null) {
                text = TdsSqlRewriter.rewrite(shape.sql(size)).sql();
                textOf.put(size, text);
            }
            texts.add(text);
            declarations.add(block.declaration());
            values.add(block);
            row += size;
        }
        long[] reported = session.rpcGroup(texts, declarations, values);
        long[] counts = new long[rows.size()]; // seclume-allow: update counts, not a secret
        row = 0;
        for (int b = 0; b < sizes.size(); b++) {
            int size = sizes.get(b);
            long each = reported[b] == size ? 1 : SUCCESS_NO_INFO;
            java.util.Arrays.fill(counts, row, row + size, each);
            row += size;
        }
        return counts;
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

    /**
     * Closes the statement and gives its compiled handle back.
     *
     * <p>One round trip, and the alternative is worse: a pooled connection
     * that prepares and never unprepares fills the server's plan cache with
     * statements nobody will run again.
     */
    @Override
    public void close() {
        if (prepared.isPrepared()) {
            try {
                connection.session().unprepare(prepared.handle());
            } catch (SQLException ignored) {
                // A handle that cannot be given back is not worth failing a
                // close over - the connection closing takes it with it. And
                // close() does not throw here, because the one in TdsStatement
                // does not either.
            }
        }
        super.close();
    }

    @Override
    public void addBatch(String otherSql) throws SQLException {
        throw new SQLException("this is a prepared statement - use addBatch() without SQL");
    }

    /**
     * The key this insert produced - captured from the statement's own call,
     * never asked for afterwards.
     *
     * <p>Empty rather than wrong when the caller never asked for keys:
     * {@code prepareStatement(sql)} sends no {@code scope_identity()}, and
     * inventing one here would read another statement's identity. JDBC allows
     * an empty result for exactly this case.
     */
    @Override
    public ResultSet getGeneratedKeys() throws SQLException {
        checkOpen();
        ResultSet keys = capturedGeneratedKeys();
        if (keys != null) {
            return keys;
        }
        if (wantsGeneratedKeys) {
            throw new SQLException("the statement asked for generated keys and the server "
                    + "returned none - it inserted into no identity column");
        }
        throw new SQLException("this statement was not prepared for generated keys - "
                + "use prepareStatement(sql, Statement.RETURN_GENERATED_KEYS), because the key "
                + "has to be asked for inside the same call and cannot be fetched afterwards");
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

    @Override
    public long executeLargeUpdate(String otherSql) throws SQLException {
        throw new SQLException("this is a prepared statement - use executeLargeUpdate() without SQL");
    }

    // ---- metadata --------------------------------------------------------

    /**
     * The columns are only known once the statement has run - SQL Server would
     * describe them beforehand through {@code sp_describe_first_result_set},
     * but that is a second round trip that nobody asked for. Whoever needs the
     * description after {@code executeQuery} gets it from the result.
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
        return space.seclume.internal.jdbc.PlaceholderMetaData.ofText(originalSql);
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
                space.seclume.QueryFingerprint.Dialect.SQLSERVER);
    }


    @Override
    public void setSensitive(int parameterIndex, java.lang.foreign.MemorySegment value)
            throws SQLException {
        setParameter(parameterIndex, new space.seclume.internal.jdbc.NativeValue(value));
    }

}
