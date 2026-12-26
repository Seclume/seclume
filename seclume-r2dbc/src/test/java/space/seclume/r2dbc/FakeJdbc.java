package space.seclume.r2dbc;

import java.lang.reflect.Proxy;
import java.math.BigDecimal;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A JDBC connection without a server: what the R2DBC classes ask of it is
 * recorded call by call, and each statement executed takes the next of the
 * answers queued - a table of rows, an update count or a failure. For the
 * adapters between the two APIs, which the database tests only reach with a
 * server running.
 */
final class FakeJdbc {

    /** One column: its label, its {@code java.sql.Types}, its database type name. */
    record Column(String label, int type, String typeName, int precision, int scale,
                  int nullable) {

        Column(String label, int type, String typeName) {
            this(label, type, typeName, 0, 0, ResultSetMetaData.columnNullableUnknown);
        }
    }

    /** Rows to answer with, and what was done to the result set handed out for them. */
    static final class Table {
        final List<Column> columns;
        final List<Object[]> rows;
        final AtomicInteger nextCalls = new AtomicInteger();
        volatile boolean closed;
        volatile SQLException failOnNext;
        volatile SQLException failOnMetadata;

        /** A first row apart: a single Object[] would otherwise be taken as the array of rows. */
        Table(List<Column> columns, Object[] first, Object[]... more) {
            this.columns = columns;
            List<Object[]> all = new java.util.ArrayList<>();
            all.add(first);
            all.addAll(List.of(more));
            this.rows = List.copyOf(all);
        }

        /** No rows at all. */
        Table(List<Column> columns) {
            this.columns = columns;
            this.rows = List.of();
        }

        ResultSet resultSet() {
            int[] cursor = {-1};
            return (ResultSet) Proxy.newProxyInstance(FakeJdbc.class.getClassLoader(),
                    new Class<?>[] {ResultSet.class}, (self, method, args) -> switch (method.getName()) {
                        case "next" -> {
                            nextCalls.incrementAndGet();
                            if (failOnNext != null) {
                                throw failOnNext;
                            }
                            yield ++cursor[0] < rows.size();
                        }
                        case "getMetaData" -> {
                            if (failOnMetadata != null) {
                                throw failOnMetadata;
                            }
                            yield metadata(columns);
                        }
                        case "getObject" -> args.length == 1 ? value(cursor[0], args[0])
                                : convert(value(cursor[0], args[0]), (Class<?>) args[1]);
                        case "getBytes" -> (byte[]) value(cursor[0], args[0]);
                        case "getString" -> {
                            Object value = value(cursor[0], args[0]);
                            yield value == null ? null : String.valueOf(value);
                        }
                        case "close" -> {
                            closed = true;
                            yield null;
                        }
                        case "isClosed" -> closed;
                        case "hashCode" -> System.identityHashCode(self);
                        case "equals" -> self == args[0];
                        default -> throw new UnsupportedOperationException(method.getName());
                    });
        }

        private Object value(int row, Object column) throws SQLException {
            int index = column instanceof Integer i ? i - 1 : indexOf((String) column);
            if (row < 0 || row >= rows.size()) {
                throw new SQLException("not on a row", "24000");
            }
            if (index < 0 || index >= columns.size()) {
                throw new SQLException("no column " + column, "07009");
            }
            return rows.get(row)[index];
        }

        private int indexOf(String label) {
            for (int i = 0; i < columns.size(); i++) {
                if (columns.get(i).label().equalsIgnoreCase(label)) {
                    return i;
                }
            }
            return -1;
        }

        /** getObject(column, type), as a driver does it for the few types used here. */
        private static Object convert(Object value, Class<?> type) throws SQLException {
            if (value == null || type.isInstance(value)) {
                return value;
            }
            if (value instanceof Number number) {
                if (type == Integer.class) {
                    return number.intValue();
                }
                if (type == Long.class) {
                    return number.longValue();
                }
                if (type == BigDecimal.class) {
                    return new BigDecimal(number.toString());
                }
            }
            if (type == String.class) {
                return String.valueOf(value);
            }
            throw new SQLException("a " + value.getClass().getName() + " cannot be read as "
                    + type.getName(), "22018");
        }
    }

    static ResultSetMetaData metadata(List<Column> columns) {
        return (ResultSetMetaData) Proxy.newProxyInstance(FakeJdbc.class.getClassLoader(),
                new Class<?>[] {ResultSetMetaData.class}, (self, method, args) -> {
                    if (method.getName().equals("getColumnCount")) {
                        return columns.size();
                    }
                    Column column = columns.get((Integer) args[0] - 1);
                    return switch (method.getName()) {
                        case "getColumnLabel", "getColumnName" -> column.label();
                        case "getColumnType" -> column.type();
                        case "getColumnTypeName" -> column.typeName();
                        case "getPrecision" -> column.precision();
                        case "getScale" -> column.scale();
                        case "isNullable" -> column.nullable();
                        default -> throw new UnsupportedOperationException(method.getName());
                    };
                });
    }

    /** What the connection and its statements were asked, in order. */
    final List<String> calls = new CopyOnWriteArrayList<>();
    /** One per statement executed, or per further result of a script: a Table, a Long or an SQLException. */
    final Deque<Object> answers = new ArrayDeque<>();
    /** What getGeneratedKeys answers. */
    volatile Table generatedKeys;
    volatile boolean autoCommit = true;
    volatile int isolation = java.sql.Connection.TRANSACTION_READ_COMMITTED;
    volatile boolean readOnly;
    volatile String product = "PostgreSQL";
    volatile boolean valid = true;
    volatile SQLException failOnClose;
    /** A setter to fail once, by its call text - "setAutoCommit false", "rollback". */
    final java.util.Map<String, SQLException> failOnce = new java.util.concurrent.ConcurrentHashMap<>();
    final AtomicInteger openStatements = new AtomicInteger();

    FakeJdbc answer(Object... next) {
        answers.addAll(List.of(next));
        return this;
    }

    boolean closed() {
        return calls.contains("close");
    }

    java.sql.Connection connection() {
        return (java.sql.Connection) Proxy.newProxyInstance(FakeJdbc.class.getClassLoader(),
                new Class<?>[] {java.sql.Connection.class}, (self, method, given) -> {
                    Object[] args = given == null ? new Object[0] : given;
                    String name = method.getName();
                    SQLException once = failOnce.remove(name + (args.length == 1
                            && !(args[0] instanceof java.sql.Savepoint) ? " " + args[0] : ""));
                    if (once != null) {
                        calls.add(name + (args.length == 1 ? " " + args[0] : "") + " failed");
                        throw once;
                    }
                    switch (name) {
                        case "getAutoCommit":
                            return autoCommit;
                        case "getTransactionIsolation":
                            return isolation;
                        case "isClosed":
                            return closed();
                        case "isWrapperFor":
                            return false;
                        case "hashCode":
                            return System.identityHashCode(self);
                        case "equals":
                            return self == args[0];
                        case "toString":
                            return "FakeJdbc";
                        case "getMetaData":
                            return Proxy.newProxyInstance(FakeJdbc.class.getClassLoader(),
                                    new Class<?>[] {java.sql.DatabaseMetaData.class},
                                    (m, call, a) -> switch (call.getName()) {
                                        case "getDatabaseProductName" -> product;
                                        case "getDatabaseProductVersion" -> "17.1";
                                        default -> throw new UnsupportedOperationException(call.getName());
                                    });
                        case "isValid":
                            calls.add("isValid " + args[0]);
                            return valid;
                        case "createStatement":
                            calls.add("createStatement");
                            return statement();
                        case "prepareStatement":
                            calls.add("prepare " + args[0] + (args.length == 1 ? ""
                                    : args[1] instanceof String[] names ? " " + List.of(names)
                                    : " keys"));
                            return statement();
                        case "setSavepoint":
                            calls.add("setSavepoint " + args[0]);
                            String savepoint = (String) args[0];
                            return Proxy.newProxyInstance(FakeJdbc.class.getClassLoader(),
                                    new Class<?>[] {java.sql.Savepoint.class},
                                    (s, call, a) -> switch (call.getName()) {
                                        case "getSavepointName" -> savepoint;
                                        case "toString" -> savepoint;
                                        case "hashCode" -> System.identityHashCode(s);
                                        case "equals" -> s == a[0];
                                        default -> throw new UnsupportedOperationException(call.getName());
                                    });
                        case "releaseSavepoint":
                            calls.add("releaseSavepoint " + ((java.sql.Savepoint) args[0]).getSavepointName());
                            return null;
                        case "rollback":
                            calls.add(args.length == 0 ? "rollback"
                                    : "rollback " + ((java.sql.Savepoint) args[0]).getSavepointName());
                            return null;
                        case "setAutoCommit":
                            autoCommit = (Boolean) args[0];
                            calls.add("setAutoCommit " + args[0]);
                            return null;
                        case "setTransactionIsolation":
                            isolation = (Integer) args[0];
                            calls.add("setTransactionIsolation " + args[0]);
                            return null;
                        case "setReadOnly":
                            readOnly = (Boolean) args[0];
                            calls.add("setReadOnly " + args[0]);
                            return null;
                        case "isReadOnly":
                            return readOnly;
                        case "commit":
                            calls.add("commit");
                            return null;
                        case "close":
                            if (failOnClose != null) {
                                throw failOnClose;
                            }
                            calls.add("close");
                            return null;
                        default:
                            throw new UnsupportedOperationException(name);
                    }
                });
    }

    private java.sql.PreparedStatement statement() {
        openStatements.incrementAndGet();
        Object[] current = {null};
        boolean[] closed = {false};
        return (java.sql.PreparedStatement) Proxy.newProxyInstance(FakeJdbc.class.getClassLoader(),
                new Class<?>[] {java.sql.PreparedStatement.class}, (self, method, given) -> {
                    Object[] args = given == null ? new Object[0] : given;
                    String name = method.getName();
                    switch (name) {
                        case "execute":
                            calls.add("execute" + (args.length == 0 ? "" : " " + args[0]));
                            current[0] = answers.poll();
                            if (current[0] instanceof SQLException failure) {
                                throw failure;
                            }
                            return current[0] instanceof Table;
                        case "getMoreResults":
                            current[0] = answers.poll();
                            return current[0] instanceof Table;
                        case "getResultSet":
                            return current[0] instanceof Table table ? table.resultSet() : null;
                        case "getLargeUpdateCount":
                            return current[0] instanceof Long count ? count : -1L;
                        case "getGeneratedKeys":
                            return generatedKeys.resultSet();
                        case "setObject":
                            Object value = args[1];
                            calls.add("setObject " + args[0] + " " + (value instanceof byte[] bytes
                                    ? "bytes" + java.util.Arrays.toString(bytes) : value)
                                    + (args.length > 2 ? " type " + args[2] : ""));
                            return null;
                        case "setNull":
                            calls.add("setNull " + args[0] + " " + args[1]);
                            return null;
                        case "setFetchSize":
                            calls.add("setFetchSize " + args[0]);
                            return null;
                        case "setQueryTimeout":
                            calls.add("setQueryTimeout " + args[0]);
                            return null;
                        case "close":
                            if (!closed[0]) {
                                closed[0] = true;
                                openStatements.decrementAndGet();
                                calls.add("statement.close");
                            }
                            return null;
                        case "isClosed":
                            return closed[0];
                        case "hashCode":
                            return System.identityHashCode(self);
                        case "equals":
                            return self == args[0];
                        default:
                            throw new UnsupportedOperationException(name);
                    }
                });
    }
}
