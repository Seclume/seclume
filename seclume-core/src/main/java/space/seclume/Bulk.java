package space.seclume;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.Iterator;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Rows into a table the fastest way each database has, behind one call.
 *
 * {@snippet :
 * Bulk.Loaded loaded = Bulk.insert(connection, "orders", new String[] {"id", "total"}, rows);
 * }
 *
 * <ul>
 *   <li><b>PostgreSQL:</b> {@code COPY ... FROM STDIN} in CSV, the rows written
 *       as they are read.</li>
 *   <li><b>MySQL:</b> {@code LOAD DATA LOCAL} from that stream - only with
 *       {@code loadDataLocal=true} on the URL, and only the stream, never a
 *       file; without it, batched inserts. LOCAL turns what an insert would
 *       refuse - a duplicate key, a value that does not fit - into a warning;
 *       a load with any is rolled back and reported, so it means what the
 *       inserts would.</li>
 *   <li><b>SQL Server:</b> the bulk-load protocol ({@code INSERT BULK}), with
 *       constraints checked and triggers fired, as an insert would.</li>
 *   <li><b>Oracle</b>, and any other connection: a prepared insert in batches
 *       of 1000 - array DML on Oracle.</li>
 * </ul>
 *
 * <p>The rows are read once, in order, so a stream is fine. The table and the
 * columns are identifiers, not SQL: a name is letters, digits, {@code _} and
 * {@code $}, dotted for a schema, or quoted as the database quotes it; anything
 * else is refused. The values are typed as a parameter would be: strings,
 * numbers, booleans, the date and time types, {@code UUID}, {@code byte[]}.
 * A value the fast path cannot carry fails the load - it is not converted to
 * something else, and nothing of the load is kept. On MySQL that closes the
 * connection: a LOCAL stream cannot be broken off half way any other way.
 *
 * <p>Whether the rows commit is the connection's. In auto-commit COPY, LOAD
 * DATA and the bulk load commit as a whole; the batched inserts commit batch
 * by batch, so a failure keeps the batches before it - open a transaction
 * where that matters.
 */
public final class Bulk {

    /** What was loaded, and how. */
    public record Loaded(long rows, String method) {
    }

    /** The driver side: a connection with a faster way than batched inserts. */
    public interface Loading {
        /**
         * Loads the rows, or answers null to leave them to batched inserts -
         * before reading any of them.
         */
        Loaded bulkLoad(String table, String[] columns, Iterator<Object[]> rows)
                throws SQLException;
    }

    /** Rows per batch on the fallback path. */
    static final int BATCH = 1000;

    private static final Pattern NAME = Pattern.compile(
            "(?:[A-Za-z_][A-Za-z0-9_$]*|\"[^\"\\x00]+\"|`[^`\\x00]+`|\\[[^\\]\\x00]+\\])");
    private static final Pattern DOTTED = Pattern.compile(NAME.pattern() + "(?:\\." + NAME.pattern()
            + "){0,2}");

    private Bulk() {
    }

    /**
     * Loads {@code rows} into {@code columns} of {@code table}.
     *
     * @throws SQLException ({@code 42602}) for a table or column that is no
     *         identifier; whatever the load itself threw
     */
    public static Loaded insert(Connection connection, String table, String[] columns,
            Iterable<Object[]> rows) throws SQLException {
        Objects.requireNonNull(connection, "connection");
        Objects.requireNonNull(rows, "rows");
        identifiers(table, columns);
        Iterator<Object[]> source = rows.iterator();
        if (connection.isWrapperFor(Loading.class)) {
            Loaded loaded = connection.unwrap(Loading.class).bulkLoad(table, columns.clone(),
                    source);
            if (loaded != null) {
                return loaded;
            }
        }
        return batched(connection, table, columns, source);
    }

    /** The table and columns as identifiers, refused otherwise. */
    public static void identifiers(String table, String[] columns) throws SQLException {
        if (table == null || !DOTTED.matcher(table).matches()) {
            throw new SQLException("not a table name: " + printable(table), "42602");
        }
        if (columns == null || columns.length == 0) {
            throw new SQLException("no columns to load", "42602");
        }
        for (String column : columns) {
            if (column == null || !NAME.matcher(column).matches()) {
                throw new SQLException("not a column name: " + printable(column), "42602");
            }
        }
    }

    private static String printable(String name) {
        return name == null ? "null" : space.seclume.internal.ServerText.printable(name);
    }

    /** A prepared insert, executed in batches of {@link #BATCH}. */
    static Loaded batched(Connection connection, String table, String[] columns,
            Iterator<Object[]> rows) throws SQLException {
        StringBuilder sql = new StringBuilder("insert into ").append(table).append(" (")
                .append(String.join(", ", columns)).append(") values (");
        for (int i = 0; i < columns.length; i++) {
            sql.append(i == 0 ? "?" : ", ?");
        }
        sql.append(')');
        long loaded = 0;
        try (PreparedStatement insert = connection.prepareStatement(sql.toString())) {
            int pending = 0;
            while (rows.hasNext()) {
                Object[] row = row(rows.next(), columns.length);
                for (int i = 0; i < row.length; i++) {
                    insert.setObject(i + 1, row[i]);
                }
                insert.addBatch(); // nosemgrep - table and columns are checked to be identifiers: identifiers()
                if (++pending == BATCH) {
                    // nosemgrep - table and columns are checked to be identifiers: identifiers()
                    loaded += sum(insert.executeLargeBatch(), pending);
                    pending = 0;
                }
            }
            if (pending > 0) {
                // nosemgrep - table and columns are checked to be identifiers: identifiers()
                loaded += sum(insert.executeLargeBatch(), pending);
            }
        }
        return new Loaded(loaded, "batched insert");
    }

    /** A row of the width the columns name, refused otherwise. */
    public static Object[] row(Object[] row, int width) throws SQLException {
        if (row == null || row.length != width) {
            throw new SQLException("a row of " + (row == null ? "null" : row.length + " values")
                    + " for " + width + " columns", "22023");
        }
        return row;
    }

    private static long sum(long[] counts, int rows) {
        long sum = 0;
        for (long count : counts) {
            if (count == java.sql.Statement.SUCCESS_NO_INFO) {
                return rows;                  // done, count unknown: each row was one insert
            }
            sum += Math.max(count, 0);
        }
        return sum;
    }
}
