package space.seclume.postgresql.jdbc;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import space.seclume.internal.jdbc.CallSyntax;
import space.seclume.internal.jdbc.OutParameters;
import space.seclume.internal.jdbc.ParameterNames;
import space.seclume.postgresql.PgSession;

/**
 * {@code {call p(?, ?)}} on PostgreSQL.
 *
 * <p>PostgreSQL has no separate call protocol, and does not need one: a
 * procedure is invoked with {@code CALL} and <b>hands its output back as a
 * row</b>, one column per {@code OUT} or {@code INOUT} parameter, in
 * declaration order. A function is a query. So this is an ordinary prepared
 * statement with the escape syntax translated in front of it and that one
 * row read out behind it - which is why it extends
 * {@link PgPreparedStatement} rather than repeating parse, bind and execute.
 *
 * <ul>
 *   <li><code>{call p(?, ?)}</code> becomes {@code CALL p($1, $2)};
 *   <li><code>{? = call f(?)}</code> becomes {@code SELECT * FROM f($1)},
 *       and the return value is the first column.
 *   <li><code>{call f(?, ?)}</code> of a function becomes {@code SELECT * FROM f($1)}, without
 *       the arguments that are only registered as outputs: a function has none in their
 *       place. The catalog says once which of the two a name is; most code written for
 *       PostgreSQL before it had procedures calls functions this way.
 * </ul>
 *
 * <p><b>The renumbering is the part to be careful with.</b> In the second
 * form the caller counts the return value as parameter 1 and the argument as
 * parameter 2, while the statement that goes to the server has a single
 * placeholder. Every index therefore shifts by one on the way down, and back
 * on the way out. Getting that wrong binds the argument into nothing and
 * reads the result from a column that is not there.
 *
 * <p><b>A pure {@code OUT} parameter still has to be bound.</b> PostgreSQL
 * wants an argument in that position; NULL is what belongs there. It is
 * filled in at execution time and only where the caller bound nothing, so an
 * {@code INOUT} keeps the value it was given.
 */
final class PgCallableStatement extends PgPreparedStatement implements OutParameters {

    private final CallSyntax call;
    /** Registered outputs in ascending order - the order the row's columns arrive in. */
    private final List<Integer> outputs = new ArrayList<>(2);
    private Object[] values = new Object[0];
    /** Which of them are a {@code timestamptz}: a Timestamp as well, and a moment by itself. */
    private final java.util.BitSet moments = new java.util.BitSet();
    private boolean lastWasNull;

    PgCallableStatement(PgConnection connection, CallSyntax call) throws SQLException {
        super(connection, statementFor(call));
        this.call = call;
    }

    /** What actually goes to the server - see the class comment. */
    static String statementFor(CallSyntax call) {
        String arguments = "(" + call.arguments() + ")";
        return call.returnsValue()
                ? "select * from " + call.name() + arguments
                : "call " + call.name() + arguments;
    }

    // ---- the indexes ------------------------------------------------------

    /** The placeholder a caller's parameter number stands for. */
    private int wireIndex(int index) throws SQLException {
        int shifted = call.returnsValue() ? index - 1 : index;
        if (arguments != null && shifted > 0) {
            for (int i = 0; i < arguments.length; i++) {
                if (arguments[i] == shifted) {
                    return i + 1;
                }
            }
            throw new SQLException("parameter " + index + " is an output of a function, which "
                    + "takes no value in its place", "07009");
        }
        if (shifted < 1) {
            throw new SQLException("parameter 1 of this call is its return value - it is read "
                    + "with a getter after the call, not set before it");
        }
        return shifted;
    }

    @Override
    void set(int index, Object value) throws SQLException {
        super.set(wireIndex(index), value);
    }

    // ---- parameters by name ------------------------------------------------

    /**
     * The catalog question, asked once per statement.
     *
     * <p>{@code information_schema} is the standard place and PostgreSQL
     * keeps it honest: {@code specific_name} is unique per overload, which is
     * exactly what {@link ParameterNames#fromCatalog} needs to tell two
     * procedures of the same name apart. Position 0 is a function's return
     * value and is left out - JDBC counts it as parameter 1 by itself.
     *
     * <p>The schema is compared only when the call named one. A cast is
     * needed on the parameter because PostgreSQL will not infer the type of a
     * placeholder that appears only in {@code is null}.
     */
    private static final String PARAMETER_QUERY = """
            select p.specific_name, p.parameter_name, p.ordinal_position
              from information_schema.parameters p
              join information_schema.routines r
                on r.specific_schema = p.specific_schema
               and r.specific_name = p.specific_name
             where lower(r.routine_name) = lower(?)
               and (cast(? as text) is null
                    or lower(r.routine_schema) = lower(cast(? as text)))
               and p.ordinal_position > 0
             order by p.specific_name, p.ordinal_position""";

    private ParameterNames names;

    @Override
    public int indexOf(String parameterName) throws SQLException {
        checkOpen();
        if (names == null) {
            names = loadNames();
        }
        return names.indexOf(parameterName);
    }

    private ParameterNames loadNames() throws SQLException {
        String schema = null;
        String routine = call.name();
        int dot = routine.lastIndexOf('.');
        if (dot >= 0) {
            schema = routine.substring(0, dot);
            routine = routine.substring(dot + 1);
        }
        int arguments = call.parameters() - (call.returnsValue() ? 1 : 0);
        try (java.sql.PreparedStatement ask = connection.prepareStatement(PARAMETER_QUERY)) {
            ask.setString(1, unquoted(routine));
            ask.setString(2, schema == null ? null : unquoted(schema));
            ask.setString(3, schema == null ? null : unquoted(schema));
            try (ResultSet rows = ask.executeQuery()) {
                return ParameterNames.fromCatalog(rows, arguments, call.returnsValue());
            }
        }
    }

    /** A quoted identifier stands for itself; the quotes are not part of the name. */
    private static String unquoted(String identifier) {
        String text = identifier.trim();
        return text.length() > 1 && text.startsWith("\"") && text.endsWith("\"")
                ? text.substring(1, text.length() - 1)
                : text;
    }

    // ---- outputs ----------------------------------------------------------

    @Override
    public void registerOut(int index, int sqlType, int scale, String typeName)
            throws SQLException {
        checkOpen();
        if (index < 1) {
            throw new SQLException("parameter indexes start at 1, got " + index);
        }
        if (!outputs.contains(index)) {
            outputs.add(index);
            outputs.sort(Integer::compareTo);
        }
    }

    @Override
    public Object outValue(int index) throws SQLException {
        checkOpen();
        int at = outputs.indexOf(index);
        if (at < 0) {
            throw new SQLException("parameter " + index + " was not registered as an output - "
                    + "call registerOutParameter before the call, or the server never sent it");
        }
        if (at >= values.length) {
            throw new SQLException("the call returned " + values.length + " values and "
                    + "parameter " + index + " is the " + (at + 1) + "th output - the procedure's "
                    + "signature and the registration do not agree");
        }
        Object value = values[at];
        lastWasNull = value == null;
        return value;
    }

    @Override
    public boolean outIsMoment(int index) {
        return moments.get(Math.max(outputs.indexOf(index), 0));
    }

    @Override
    public boolean lastWasNull() {
        return lastWasNull;
    }

    // ---- executing ---------------------------------------------------------

    /** The placeholders a function is called with, by their number in the call; else null. */
    private int[] arguments;

    /** Whether each routine called so far is a function, by the URL and its name. */
    private static final java.util.Map<String, Boolean> FUNCTIONS =
            new java.util.concurrent.ConcurrentHashMap<>();

    private static final String KIND_QUERY = """
            select bool_and(p.prokind <> 'p')
              from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid = p.pronamespace
             where p.proname = ?
               and case when cast(? as text) is null then pg_catalog.pg_function_is_visible(p.oid)
                        when cast(? as text) = 'pg_temp' then n.nspname like 'pg\\_temp\\_%'
                        else n.nspname = cast(? as text) end""";

    private boolean isFunction() throws SQLException {
        String key = routine();
        Boolean known = FUNCTIONS.get(key);
        if (known == null && beforeProcedures()) {
            return true;
        }
        if (known == null) {
            int dot = call.name().lastIndexOf('.');
            String schema = dot < 0 ? null : folded(call.name().substring(0, dot));
            try (java.sql.PreparedStatement ask = connection.prepareStatement(KIND_QUERY)) {
                ask.setString(1, folded(call.name().substring(dot + 1)));
                for (int i = 2; i <= 4; i++) {
                    ask.setString(i, schema);
                }
                try (ResultSet kind = ask.executeQuery()) {
                    known = kind.next() && kind.getBoolean(1);
                    if (kind.wasNull()) {
                        return false;           // there is none yet: CALL says so
                    }
                }
            }
            if (FUNCTIONS.size() < 1024) {
                FUNCTIONS.put(key, known);
            }
        }
        return known;
    }

    /** PostgreSQL has procedures, and CALL, from 11 on. */
    private boolean beforeProcedures() throws SQLException {
        String version = connection.session().parameters().getOrDefault("server_version", "");
        int major = 0;
        int end = 0;
        while (end < version.length() && end < 4) {
            int digit = Character.digit(version.charAt(end), 10);
            if (digit < 0) {
                break;
            }
            major = major * 10 + digit;
            end++;
        }
        return end > 0 && end < 4 && major < 11;
    }

    /** An identifier as the catalog has it: in lower case unless it is quoted. */
    private static String folded(String identifier) {
        String text = identifier.trim();
        return text.startsWith("\"") ? unquoted(text) : text.toLowerCase(java.util.Locale.ROOT);
    }

    /** The call as a query, once it is known to be of a function. */
    private void asFunction() throws SQLException {
        if (call.returnsValue() || arguments != null || !isFunction()) {
            return;
        }
        String text = call.arguments();
        StringBuilder kept = new StringBuilder();
        java.util.stream.IntStream.Builder placeholders = java.util.stream.IntStream.builder();
        int counted = 0;
        for (String argument : PgSqlRewriter.arguments(text)) {
            int marks = PgSqlRewriter.rewrite(argument).parameters();
            if (argument.equals("?") && outputs.contains(counted + 1) && !given(counted + 1)) {
                counted++;
                continue;
            }
            kept.append(kept.isEmpty() ? "" : ", ").append(argument);
            for (int i = 0; i < marks; i++) {
                placeholders.add(++counted);
            }
        }
        int[] keep = placeholders.build().toArray();
        retext("select * from " + call.name() + "(" + kept + ")", keep);
        arguments = keep;
    }

    @Override
    public boolean execute() throws SQLException {
        asFunction();
        bindUnsetOutputs();
        boolean hasResult = called(super::execute);
        takeOutputs();
        // The row carrying the outputs is this call's own bookkeeping, not a
        // result the caller asked for. A procedure that also selects something
        // is a different matter, and PostgreSQL does not do that through CALL.
        return hasResult && outputs.isEmpty();
    }

    @Override
    public int executeUpdate() throws SQLException {
        execute();
        return Math.max(getUpdateCount(), 0);
    }

    @Override
    public ResultSet executeQuery() throws SQLException {
        if (!outputs.isEmpty()) {
            throw new SQLException("this call has output parameters - run it with execute() and "
                    + "read them with the getters");
        }
        asFunction();
        return called(super::executeQuery);
    }

    /** A batch is of calls of a function, too. */
    @Override
    public void addBatch() throws SQLException {
        checkOpen();
        asFunction();
        super.addBatch();
    }

    @Override
    public long[] executeLargeBatch() throws SQLException {
        return called(super::executeLargeBatch);
    }

    private interface Call<T> {
        T run() throws SQLException;
    }

    /**
     * Runs it, and forgets what the name was if the server says that it is the other of the
     * two: a function that has become a procedure was called as one for the life of the JVM.
     */
    private <T> T called(Call<T> run) throws SQLException {
        try {
            return run.run();
        } catch (SQLException e) {
            if (WRONG_OBJECT_TYPE.equals(e.getSQLState())) {
                FUNCTIONS.remove(routine());
            }
            throw e;
        }
    }

    private static final String WRONG_OBJECT_TYPE = "42809";

    private String routine() {
        return connection.url() + ' ' + call.name();
    }

    /**
     * NULL for every output the caller bound nothing to. PostgreSQL wants an
     * argument in that position, and an unbound trailing parameter would not
     * be sent at all.
     */
    private void bindUnsetOutputs() throws SQLException {
        for (int index : outputs) {
            if (call.returnsValue() && index == 1 || arguments != null) {
                continue;                     // it has no placeholder to bind
            }
            int wire = wireIndex(index);
            if (parameters().get(wire) == null) {
                super.set(wire, null);
            }
        }
    }

    /** Takes the one row the call answered with, then forgets it. */
    private void takeOutputs() throws SQLException {
        if (outputs.isEmpty()) {
            return;
        }
        ResultSet result = currentResultSet();
        if (result == null) {
            values = new Object[0];
            return;
        }
        List<Object> read = new ArrayList<>(outputs.size());
        if (result.next()) {
            java.sql.ResultSetMetaData columns = result.getMetaData();
            moments.clear();
            for (int column = 1; column <= columns.getColumnCount(); column++) {
                Object value = result.getObject(column);
                read.add(value);
                if (value instanceof java.sql.Timestamp) {
                    moments.set(column - 1, "timestamptz".equals(columns.getColumnTypeName(column)));
                }
            }
        }
        values = read.toArray();
    }

    /** The call's parameters, the return value counted - not the statement's underneath. */
    @Override
    public java.sql.ParameterMetaData getParameterMetaData() throws java.sql.SQLException {
        checkOpen();
        return space.seclume.internal.jdbc.PlaceholderMetaData.ofCall(call.totalParameters());
    }
}
