package space.seclume.diff;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.BatchUpdateException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import space.seclume.Pipeline;
import space.seclume.SensitiveParameters;
import space.seclume.tck.TestHosts;

/**
 * A value that is refused, on all four: by the driver, which must not leave half a message
 * in the send buffer for the next statement to follow, and by the server, whose error must
 * not quote a value bound with setSensitive - whichever row of the batch it was in.
 */
@Timeout(300)
class RefusedValueTest {

    record Database(String name, String key, int port, String scheme, String database,
                    String user, String passwordFile, String options, String text,
                    String fromNothing) {

        @Override
        public String toString() {
            return name;
        }
    }

    static List<Database> databases() {
        return List.of(
                new Database("PostgreSQL", "pg", 5432, "postgresql", "seclume_test",
                        "seclume_test", ".local-pg-password", "&tls=off", "varchar", ""),
                new Database("MySQL", "mysql", 3307, "mysql", "seclume_test", "seclume_test",
                        ".local-mysql-password", "&tls=off&allowPublicKeyRetrieval=true"
                        + "&allowLegacyHashOverUnverifiedTls=true", "varchar", " from dual"),
                new Database("SQL Server", "mssql", 1433, "sqlserver", "master", "sa",
                        ".local-mssql-password", "&trustServerCertificate=true"
                        + "&allowCleartextOverUnverifiedTls=true", "varchar", ""),
                new Database("Oracle", "oracle", 1521, "oracle", "FREEPDB1", "seclume_test",
                        ".local-oracle-password", "&tls=off", "varchar2", " from dual"));
    }

    static List<Arguments> shapes() {
        return databases().stream().flatMap(database -> java.util.stream.Stream.of(
                Arguments.of(database, false), Arguments.of(database, true))).toList();
    }

    @ParameterizedTest(name = "{0}, rewritten {1}")
    @MethodSource("shapes")
    void theServersErrorQuotesNoRowsSensitiveValue(Database database, boolean rewritten)
            throws Exception {
        // One that comes back whole, and one long enough for a server to cut it short.
        for (String secret : List.of("DECOY_echo_7f3a", "DECOY_long_" + "4c1d9a07".repeat(16))) {
            for (boolean autoCommit : new boolean[] {true, false}) {
                try (Table table = new Table(database, rewritten); Arena arena = Arena.ofConfined();
                     PreparedStatement insert = table.insert(rewritten)) {
                    SensitiveParameters values = insert.unwrap(SensitiveParameters.class);
                    insert.setInt(1, 0);
                    values.setSensitive(2, in(arena, secret));
                    insert.executeUpdate();
                    table.connection.setAutoCommit(autoCommit);

                    insert.setInt(1, 1);
                    values.setSensitive(2, in(arena, secret));
                    says(secret, assertThrows(SQLException.class, insert::executeUpdate));
                    if (!autoCommit) {
                        table.connection.rollback();
                    }

                    // The refused one in the middle, so that it is neither the first the
                    // server saw nor the last the driver wrote.
                    for (int row = 0; row < 7; row++) {
                        insert.setInt(1, 10 + row);
                        values.setSensitive(2, in(arena, row == 3 ? secret : "DECOY_row_" + row));
                        insert.addBatch();
                    }
                    says(secret, assertThrows(SQLException.class, insert::executeBatch));
                    if (!autoCommit) {
                        table.connection.rollback();
                        table.connection.setAutoCommit(true);
                    }
                    table.works();
                }
            }
        }
    }

    /** The error is the duplicate, and nothing in it - or behind it - is the value. */
    private static void says(String secret, SQLException refused) {
        StringWriter everything = new StringWriter();
        for (Throwable t = refused; t != null; t = t.getCause()) {
            t.printStackTrace(new PrintWriter(everything));
            if (t instanceof space.seclume.postgresql.PgException pg) {
                everything.append(pg.detail());
            }
            if (t instanceof SQLException more && more.getNextException() != null) {
                more.getNextException().printStackTrace(new PrintWriter(everything));
            }
        }
        String said = everything.toString();
        assertTrue(said.toLowerCase(java.util.Locale.ROOT).contains("duplicate")
                || said.contains("ORA-00001"), said);
        assertFalse(said.contains(secret.substring(0, 15)), said);
    }

    @ParameterizedTest(name = "{0}, rewritten {1}")
    @MethodSource("shapes")
    void whatTheDriverRefusesCostsNoConnection(Database database, boolean rewritten)
            throws Exception {
        try (Table table = new Table(database, rewritten); Arena arena = Arena.ofConfined();
             PreparedStatement insert = table.insert(rewritten)) {
            SensitiveParameters values = insert.unwrap(SensitiveParameters.class);
            assertThrows(SQLException.class, () -> {
                insert.setInt(1, 1);
                insert.setObject(2, Duration.ofSeconds(1));
                insert.executeUpdate();
            });
            assertEquals(0, table.works());

            MemorySegment gone;
            try (Arena closed = Arena.ofConfined()) {
                gone = in(closed, "DECOY_closed_too_early");
            }
            insert.setInt(1, 1);
            values.setSensitive(2, gone);
            SQLException early = assertThrows(SQLException.class, insert::executeUpdate);
            assertEquals("HY010", early.getSQLState(), early.getMessage());
            assertEquals(0, table.works());

            // Behind two rows that are in order, and once more with the connection still good.
            int ran = 0;
            for (int round = 1; round <= 2; round++) {
                for (int row = 0; row < 4; row++) {
                    insert.setInt(1, 100 * round + row);
                    values.setSensitive(2, row == 2 ? gone : in(arena, "ok" + round + "_" + row));
                    insert.addBatch();
                }
                SQLException refused = assertThrows(SQLException.class, insert::executeBatch);
                assertEquals("HY010", refused.getSQLState(), refused.getMessage());
                int stands = table.works();
                if (refused instanceof BatchUpdateException batch) {
                    ran += batch.getUpdateCounts().length;
                    assertEquals(stands, ran, "the counts name other rows than the table has");
                }
            }
            insert.setInt(1, 1);
            insert.setString(2, "fine");
            assertEquals(1, insert.executeUpdate());
        }
    }

    /** What is set behind the last addBatch belongs to the next execution, not to the batch. */
    @ParameterizedTest(name = "{0}, rewritten {1}")
    @MethodSource("shapes")
    void aBatchLeavesTheStatementsOwnValuesAlone(Database database, boolean rewritten)
            throws Exception {
        try (Table table = new Table(database, rewritten); PreparedStatement insert = table.insert(rewritten)) {
            for (int row = 0; row < 3; row++) {
                insert.setInt(1, row);
                insert.setString(2, "row " + row);
                insert.addBatch();
            }
            insert.setInt(1, 7);
            insert.setString(2, "set behind the batch");
            insert.executeBatch();
            assertEquals(1, insert.executeUpdate());
            try (Statement statement = table.connection.createStatement();
                 ResultSet row = statement.executeQuery(
                         "select v from " + table.name + " where n = 7")) {
                assertTrue(row.next());
                assertEquals("set behind the batch", row.getString(1));
            }
        }
    }

    /** The same two in a pipeline block, whose statements wait in the send buffer together. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aPipelineBlockKeepsBothAsWell(Database database) throws Exception {
        String secret = "DECOY_block_7f3a";
        try (Table table = new Table(database, false); Arena arena = Arena.ofConfined();
             PreparedStatement insert = table.insert(false)) {
            SensitiveParameters values = insert.unwrap(SensitiveParameters.class);
            insert.setInt(1, 0);
            values.setSensitive(2, in(arena, secret));
            insert.executeUpdate();
            table.connection.setAutoCommit(false);
            says(secret, assertThrows(SQLException.class, () -> {
                try (Pipeline block = Pipeline.open(table.connection)) {
                    for (int row = 1; row < 7; row++) {
                        insert.setInt(1, row);
                        values.setSensitive(2, in(arena, row == 3 ? secret : "DECOY_row_" + row));
                        insert.executeUpdate();
                    }
                    assertEquals(0, block.counts().length, "known only when the block has ended");
                }
            }));
            table.connection.rollback();
            assertEquals(1, table.works());

            MemorySegment gone;
            try (Arena closed = Arena.ofConfined()) {
                gone = in(closed, "DECOY_closed_too_early");
            }
            try (Pipeline block = Pipeline.open(table.connection)) {
                for (int row = 1; row < 7; row++) {
                    insert.setInt(1, row);
                    values.setSensitive(2, row == 3 ? gone : in(arena, "in order " + row));
                    if (row == 3) {
                        assertEquals("HY010", assertThrows(SQLException.class,
                                insert::executeUpdate).getSQLState());
                    } else {
                        insert.executeUpdate();
                    }
                }
                block.flush();
            }
            table.connection.commit();
            assertEquals(6, table.works());
            table.connection.setAutoCommit(true);
        }
    }

    /** One array for every row of the loop, as a caller that spares allocations writes it. */
    @ParameterizedTest(name = "{0}, rewritten {1}")
    @MethodSource("shapes")
    void aReusedArrayIsAnotherRowEachTime(Database database, boolean rewritten)
            throws Exception {
        try (Table table = new Table(database, rewritten)) {
            String bytes = table.name + "_b";
            table.run("create table " + bytes + " (n int, b " + switch (database.key()) {
                case "pg" -> "bytea";
                case "oracle" -> "raw(4)";
                default -> "varbinary(4)";
            } + ")");
            try (PreparedStatement insert = table.connection.prepareStatement("insert into "
                    + bytes + (rewritten ? " values (?, ?)"
                            : " select ?, ?" + database.fromNothing()))) {
                byte[] same = new byte[1];
                for (int row = 0; row < 3; row++) {
                    same[0] = (byte) (row + 1);
                    insert.setInt(1, row);
                    insert.setBytes(2, same);
                    insert.addBatch();
                }
                insert.executeBatch();
                try (Statement statement = table.connection.createStatement();
                     ResultSet rows = statement.executeQuery(
                             "select n, b from " + bytes + " order by n")) {
                    for (int row = 0; row < 3; row++) {
                        assertTrue(rows.next());
                        assertEquals(row + 1, rows.getBytes(2)[0], "row " + row);
                    }
                }
            } finally {
                table.run("drop table " + bytes);
            }
        }
    }

    @ParameterizedTest(name = "{0}, rewritten {1}")
    @MethodSource("shapes")
    void aValueLongerThanMySqlsPacketCostsNoConnection(Database database, boolean rewritten)
            throws Exception {
        Assumptions.assumeTrue("mysql".equals(database.key()));
        try (Table table = new Table(database, rewritten); PreparedStatement insert = table.insert(rewritten)) {
            String tooLong = "y".repeat(17_000_000);
            insert.setInt(1, 1);
            insert.setString(2, tooLong);
            SQLException single = assertThrows(SQLException.class, insert::executeUpdate);
            assertEquals("54000", single.getSQLState(), single.getMessage());
            assertEquals(0, table.works());
            for (int row = 0; row < 4; row++) {
                insert.setInt(1, row);
                insert.setString(2, row == 2 ? tooLong : "row " + row);
                insert.addBatch();
            }
            BatchUpdateException batch =
                    assertThrows(BatchUpdateException.class, insert::executeBatch);
            assertEquals("54000", batch.getSQLState(), batch.getMessage());
            int stand = rewritten ? 0 : 2;         // rewritten, the four rows are one statement
            assertEquals(stand, batch.getUpdateCounts().length);
            assertEquals(stand, table.works());
            char[] select = new char[17_000_000];
            java.util.Arrays.fill(select, ' ');
            "select 1".getChars(0, 8, select, 0);
            try (Statement statement = table.connection.createStatement()) {
                SQLException text = assertThrows(SQLException.class,
                        () -> statement.execute(new String(select)));
                assertEquals("54000", text.getSQLState(), text.getMessage());
            }
            assertEquals(stand, table.works());
        }
    }

    private static MemorySegment in(Arena arena, String value) {
        byte[] bytes = value.getBytes(StandardCharsets.US_ASCII);
        MemorySegment segment = arena.allocate(bytes.length);
        MemorySegment.copy(bytes, 0, segment, ValueLayout.JAVA_BYTE, 0, bytes.length);
        return segment;
    }

    /** A table of its own, with its connection; dropped at the end. */
    private static final class Table implements AutoCloseable {

        final Connection connection;
        final String name = "refused_" + Long.toString(System.nanoTime(), 36);
        private final Database database;

        Table(Database database, boolean rewritten) throws Exception {
            this.database = database;
            String url = urlOf(database);
            Assumptions.assumeTrue(url != null, "no " + database.name() + " here");
            // Oracle has no such option: its batch is one statement anyway.
            connection = DriverManager.getConnection(url + (rewritten
                    && !"oracle".equals(database.key()) ? "&rewriteBatchedInserts=true" : ""));
            run("create table " + name + " (n int, v " + database.text() + "(200) unique)");
        }

        /** Row by row; {@code values (?, ?)} may be rewritten into statements of many rows. */
        PreparedStatement insert(boolean rewritten) throws SQLException {
            return connection.prepareStatement("insert into " + name + (rewritten
                    ? " values (?, ?)" : " select ?, ?" + database.fromNothing()));
        }

        /** The connection answers its own questions, and how many rows there are. */
        int works() throws SQLException {
            try (Statement statement = connection.createStatement()) {
                try (ResultSet row = statement.executeQuery(
                        "select 42" + database.fromNothing())) {
                    assertTrue(row.next());
                    assertEquals(42, row.getInt(1));
                }
                try (ResultSet row = statement.executeQuery("select count(*) from " + name)) {
                    assertTrue(row.next());
                    return row.getInt(1);
                }
            }
        }

        private void run(String sql) throws SQLException {
            try (Statement statement = connection.createStatement()) {
                statement.execute(sql);
            }
        }

        @Override
        public void close() throws SQLException {
            try (connection) {
                run("drop table " + name);
            }
        }
    }

    private static String urlOf(Database database) {
        String host = System.getProperty("seclume." + database.key() + ".host",
                TestHosts.database());
        int port = Integer.getInteger("seclume." + database.key() + ".port", database.port());
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(host, port), 2000);
        } catch (java.io.IOException unreachable) {
            return null;
        }
        for (Path candidate : List.of(Path.of(database.passwordFile()),
                Path.of("..", database.passwordFile()))) {
            if (Files.isReadable(candidate)) {
                return "jdbc:seclume:" + database.scheme() + "://" + host + ":" + port + "/"
                        + database.database() + "?user=" + database.user() + database.options()
                        + "&provider=file&path=" + candidate.toAbsolutePath().normalize()
                                .toString().replace('\\', '/');
            }
        }
        return null;
    }
}
