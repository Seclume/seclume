package space.seclume.bench;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.concurrent.TimeUnit;

import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.TearDown;
import org.openjdk.jmh.annotations.Warmup;
import org.openjdk.jmh.infra.Blackhole;

/**
 * Values beyond the int, text and decimal of {@link QueryBenchmark}: dates, floats, long
 * integers, NULLs and binary data, from a table of its own - PostgreSQL and MySQL only.
 *
 * <p>The table is temporary, so nothing stays behind and two runs do not meet.
 */
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Fork(value = 1, jvmArgs = {"--enable-native-access=ALL-UNNAMED"})
@Warmup(iterations = 4, time = 1)
@Measurement(iterations = 5, time = 1)
@State(Scope.Benchmark)
public class ValuesBenchmark {

    private static final int ROWS = 1000;

    @Param({"seclume", "vendor"})
    public String driver;

    /** The size of the one large binary value. */
    @Param({"1048576"})
    public int large;

    private Connection connection;
    private Statement text;
    private PreparedStatement typed;
    private PreparedStatement numbers;
    private PreparedStatement binary;
    private PreparedStatement insert;
    private PreparedStatement store;
    private byte[] value;

    @Setup(Level.Trial)
    public void open() throws SQLException {
        BenchDatabase database = BenchDatabase.fromSystemProperties();
        boolean postgres = switch (database.kind()) {
            case POSTGRESQL -> true;
            case MYSQL -> false;
            default -> throw new IllegalStateException("only for PostgreSQL and MySQL");
        };
        connection = "seclume".equals(driver) ? database.seclume().getConnection()
                : DriverManager.getConnection(database.vendorUrl(), database.vendorProperties());
        value = new byte[large];
        new java.util.SplittableRandom(1).nextBytes(value);
        text = connection.createStatement();
        String blob = postgres ? "bytea" : "longblob";
        text.execute("create temporary table zl_bench_values (id int, big bigint, price "
                + "numeric(12,2), ratio " + (postgres ? "float8" : "double") + ", made "
                + "timestamp(6) null, born date, name varchar(60), missing varchar(10), small "
                + blob + ")");
        text.execute("create temporary table zl_bench_large (data " + blob + ")");
        insert = connection.prepareStatement(
                "insert into zl_bench_values values (?, ?, ?, ?, ?, ?, ?, ?, ?)");
        store = connection.prepareStatement(postgres ? "select length(?::bytea)"
                : "select length(?)");
        connection.setAutoCommit(false);
        fill();
        try (PreparedStatement one = connection.prepareStatement(
                "insert into zl_bench_large values (?)")) {
            one.setBytes(1, value);
            one.executeUpdate();
        }
        connection.commit();
        typed = connection.prepareStatement("select id, big, price, ratio, made, born, name, "
                + "missing, small from zl_bench_values");
        numbers = connection.prepareStatement("select id, big, id, big, id, big, id, big, "
                + "ratio, ratio from zl_bench_values");
        binary = connection.prepareStatement("select data from zl_bench_large");
    }

    private void fill() throws SQLException {
        byte[] small = java.util.Arrays.copyOf(value, 64);
        java.time.LocalDateTime made = java.time.LocalDateTime.of(2026, 1, 1, 10, 11, 12, 345678000);
        for (int i = 0; i < ROWS; i++) {
            insert.setInt(1, i);
            insert.setLong(2, i * 1_000_000_007L);
            insert.setBigDecimal(3, java.math.BigDecimal.valueOf(i * 97L, 2));
            insert.setDouble(4, i / 7.0);
            insert.setObject(5, made.plusSeconds(i));
            insert.setObject(6, made.toLocalDate().plusDays(i));
            insert.setString(7, "a name of ordinary length " + i);
            insert.setNull(8, java.sql.Types.VARCHAR);
            insert.setBytes(9, small);
            insert.addBatch();
        }
        insert.executeBatch();
    }

    @TearDown(Level.Trial)
    public void close() throws SQLException {
        connection.close();
    }

    /** A thousand rows, each column by its own getter. */
    @Benchmark
    public void typedGetters(Blackhole hole) throws SQLException {
        try (ResultSet row = typed.executeQuery()) {
            while (row.next()) {
                hole.consume(row.getInt(1));
                hole.consume(row.getLong(2));
                hole.consume(row.getBigDecimal(3));
                hole.consume(row.getDouble(4));
                hole.consume(row.getTimestamp(5));
                hole.consume(row.getObject(6, java.time.LocalDate.class));
                hole.consume(row.getString(7));
                hole.consume(row.getString(8));
                hole.consume(row.wasNull());
                hole.consume(row.getBytes(9)); // seclume-allow: a column of the benchmark, not a secret
            }
        }
    }

    /** A thousand rows of ten numbers - keys, foreign keys, counters, sums. */
    @Benchmark
    public void numbers(Blackhole hole) throws SQLException {
        try (ResultSet row = numbers.executeQuery()) {
            while (row.next()) {
                for (int i = 1; i < 9; i += 2) {
                    hole.consume(row.getInt(i));
                    hole.consume(row.getLong(i + 1));
                }
                hole.consume(row.getDouble(9));
                hole.consume(row.getDouble(10));
            }
        }
    }

    /** The same rows as a mapper without types reads them, by name. */
    @Benchmark
    public void objectsByName(Blackhole hole) throws SQLException {
        try (ResultSet row = typed.executeQuery()) {
            while (row.next()) {
                hole.consume(row.getObject("id"));
                hole.consume(row.getObject("big"));
                hole.consume(row.getObject("price"));
                hole.consume(row.getObject("ratio"));
                hole.consume(row.getObject("made"));
                hole.consume(row.getObject("born"));
                hole.consume(row.getObject("name"));
                hole.consume(row.getObject("missing"));
            }
        }
    }

    /** The driver's own share of a scan: nothing is read but the first column. */
    @Benchmark
    public void firstColumn(Blackhole hole) throws SQLException {
        try (ResultSet row = typed.executeQuery()) {
            while (row.next()) {
                hole.consume(row.getInt(1));
            }
        }
    }

    /** The rows through a statement that is not prepared. */
    @Benchmark
    public void textStatement(Blackhole hole) throws SQLException {
        try (ResultSet row = text.executeQuery("select id, price, made, name, small "
                + "from zl_bench_values")) {
            while (row.next()) {
                hole.consume(row.getInt(1));
                hole.consume(row.getBigDecimal(2));
                hole.consume(row.getTimestamp(3));
                hole.consume(row.getString(4));
                hole.consume(row.getBytes(5)); // seclume-allow: a column of the benchmark, not a secret
            }
        }
    }

    /** One large binary value read. */
    @Benchmark
    public void largeRead(Blackhole hole) throws SQLException {
        try (ResultSet row = binary.executeQuery()) {
            row.next();
            hole.consume(row.getBytes(1)); // seclume-allow: a column of the benchmark, not a secret
        }
    }

    /** One large binary value sent; the server answers with its length. */
    @Benchmark
    public void largeWrite(Blackhole hole) throws SQLException {
        store.setBytes(1, value);
        try (ResultSet row = store.executeQuery()) {
            row.next();
            hole.consume(row.getInt(1));
        }
    }

    /** A thousand rows of nine columns as a batch, rolled back. */
    @Benchmark
    public void batch() throws SQLException {
        fill();
        connection.rollback();
    }
}
