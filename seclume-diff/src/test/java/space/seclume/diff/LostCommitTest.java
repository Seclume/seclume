package space.seclume.diff;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLTransactionRollbackException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import space.seclume.TransactionResolutionUnknownException;
import space.seclume.tck.BreakableRelay;
import space.seclume.tck.TestHosts;

/**
 * A COMMIT whose answer is lost, and the driver finds out what became of it: committed, then
 * {@code commit()} returns; not committed, then it is a rollback and safe to repeat.
 *
 * <p>Every test looks at the table afterwards over a connection of its own. What the driver said
 * and what is there have to agree; that they do is all this is about.
 */
@Timeout(90)
class LostCommitTest {

    private record Database(String name, String scheme, int port, String database, String user,
                            String passwordFile, String options) {

        String url(String host, int at, Path password) {
            return "jdbc:seclume:" + scheme + "://" + host + ":" + at + "/" + database
                    + "?user=" + user + options
                    + "&provider=file&path=" + password.toString().replace('\\', '/');
        }

        /** MySQL marks in a message of its own, ahead of the COMMIT. */
        int markFirst() {
            return name.startsWith("MySQL") ? 1 : 0;
        }

        String table() {
            return "zl_lost_commit";
        }

        @Override
        public String toString() {
            return name;
        }
    }

    static List<Database> databases() {
        return List.of(
                new Database("PostgreSQL", "postgresql", 5432, "seclume_test", "seclume_test",
                        ".local-pg-password", "&tls=off"),
                new Database("PostgreSQL with a table", "postgresql", 5432, "seclume_test",
                        "seclume_test", ".local-pg-password", "&tls=off&commitOutcome=table"),
                new Database("MySQL with a table", "mysql", 3307, "seclume_test", "seclume_test",
                        ".local-mysql-password",
                        "&tls=off&allowPublicKeyRetrieval=true&commitOutcome=table"),
                new Database("SQL Server with a table", "sqlserver", 1433, "seclume_test", "sa",
                        ".local-mssql-password",
                        "&trustServerCertificate=true&commitOutcome=table"),
                new Database("Oracle with a table", "oracle", 1521, "FREEPDB1", "seclume_test",
                        ".local-oracle-password", "&tls=off&commitOutcome=table"));
    }

    /** What happens on the way at the COMMIT, and the work before it. */
    private interface Work {
        void with(Connection connection, BreakableRelay relay) throws SQLException, IOException;
    }

    private void through(Database database, Work work, List<Integer> expected) throws Exception {
        String host = System.getProperty("seclume." + key(database) + ".host", TestHosts.database());
        Assumptions.assumeTrue(host != null, "no host configured for " + database.name());
        int port = Integer.getInteger("seclume." + key(database) + ".port", database.port());
        Path password = passwordOf(database);
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(host, port), 2000);
        } catch (IOException unreachable) {
            Assumptions.abort("nothing on " + host + ":" + port);
        }
        try (Connection direct = DriverManager.getConnection(database.url(host, port, password))) {
            try (Statement statement = direct.createStatement()) {
                try {
                    statement.execute("drop table " + database.table());
                } catch (SQLException absent) {
                    // the ordinary case
                }
                statement.execute("create table " + database.table() + " (n int)");
            }
            try (BreakableRelay relay = BreakableRelay.to(host, port)) {
                try (Connection connection = DriverManager.getConnection(
                        database.url("127.0.0.1", relay.port(), password))) {
                    connection.setAutoCommit(false);
                    // The control: nothing is wrong with the way itself.
                    insert(connection, database, 1);
                    connection.commit();
                    work.with(connection, relay);
                }
                // While the relay is there: whatever the server still holds open holds locks.
                // SQL Server and Oracle let nobody end a session without a right to it.
                if (database.name().matches("(SQL Server|Oracle).*")) {
                    relay.cut();
                }
                try (Statement statement = direct.createStatement()) {
                    statement.executeUpdate("update " + database.table() + " set n = n");
                }
                assertEquals(expected, rows(direct, database));
            }
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void committedAndTheAnswerLostTheCommitReturns(Database database) throws Exception {
        through(database, (connection, relay) -> {
            insert(connection, database, 2);
            relay.after(database.markFirst());
            relay.swallowAnswersOfOpenConnections();
            connection.commit();
            assertTrue(relay.connections() > 1, "nobody asked");
        }, List.of(1, 2));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void theSameForAPlainStatementAndForSeveral(Database database) throws Exception {
        through(database, (connection, relay) -> {
            try (Statement statement = connection.createStatement()) {
                statement.execute("insert into " + database.table() + " values (2)");
                statement.execute("insert into " + database.table() + " values (3)");
            }
            relay.after(database.markFirst());
            relay.swallowAnswersOfOpenConnections();
            connection.commit();
        }, List.of(1, 2, 3));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void theSameForABatch(Database database) throws Exception {
        through(database, (connection, relay) -> {
            try (PreparedStatement insert = connection.prepareStatement(
                    "insert into " + database.table() + " values (?)")) {
                for (int n = 2; n < 5; n++) {
                    insert.setInt(1, n);
                    insert.addBatch();
                }
                insert.executeBatch();
            }
            // Behind a batch the driver may still have to ask or to mark ahead of the COMMIT,
            // and that exchange has to get through.
            insert(connection, database, 5);
            relay.after(database.markFirst());
            relay.swallowAnswersOfOpenConnections();
            connection.commit();
        }, List.of(1, 2, 3, 4, 5));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aCommitThatNeverArrivedIsARollback(Database database) throws Exception {
        through(database, (connection, relay) -> {
            insert(connection, database, 2);
            relay.after(database.markFirst());
            relay.dropRequestsOfOpenConnections();
            rolledBack(connection);
        }, List.of(1));
    }

    /** The server does not know that the client is gone: its session is open, with its locks. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aSessionThatWaitsForTheCommitForeverIsEnded(Database database) throws Exception {
        through(database, (connection, relay) -> {
            insert(connection, database, 2);
            relay.after(database.markFirst());
            relay.strandOpenConnections();
            rolledBack(connection);
        }, List.of(1));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void whenNobodyCanBeAskedItStaysUnknown(Database database) throws Exception {
        through(database, (connection, relay) -> {
            insert(connection, database, 2);
            relay.after(database.markFirst());
            relay.swallowAnswers();
            SQLException unknown = space.seclume.RequestDeadline.call(
                    java.time.Duration.ofSeconds(2),
                    () -> assertThrows(SQLException.class, connection::commit));
            assertInstanceOf(TransactionResolutionUnknownException.class, unknown);
            assertTrue(unknown.getMessage().contains("asked afterwards"), unknown.getMessage());
        }, List.of(1, 2));
    }

    /** Lost ahead of the COMMIT: the transaction went with the connection, and that is known. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aConnectionLostAheadOfTheCommitIsARollbackToo(Database database) throws Exception {
        Assumptions.assumeTrue(database.markFirst() > 0, "nothing goes ahead of the COMMIT here");
        through(database, (connection, relay) -> {
            insert(connection, database, 2);
            relay.dropRequestsOfOpenConnections();
            rolledBack(connection);
        }, List.of(1));
    }

    /** Nothing goes wrong: commits, rollbacks and a read in a row are what they are without it. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void oneTransactionAfterAnother(Database database) throws Exception {
        through(database, (connection, relay) -> {
            for (int n = 2; n < 6; n++) {
                insert(connection, database, n);
                connection.commit();
                insert(connection, database, 100 + n);
                connection.rollback();
                rows(connection, database);
                connection.commit();
            }
            insert(connection, database, 6);
            connection.setAutoCommit(true);
            insert(connection, database, 7);
            connection.setAutoCommit(false);
            insert(connection, database, 8);
            connection.commit();
            assertEquals(1, relay.connections());
        }, List.of(1, 2, 3, 4, 5, 6, 7, 8));
    }

    /**
     * A transaction given to {@code Retry} with a data source: the connection is lost under a
     * statement, then the COMMIT does not arrive, then it is all right - and it is there once.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void retryTakesAnotherConnectionAndTheWorkIsThereOnce(Database database) throws Exception {
        through(database, (connection, relay) -> {
            connection.close();
            java.util.concurrent.atomic.AtomicInteger runs =
                    new java.util.concurrent.atomic.AtomicInteger();
            space.seclume.Retry.standard().run(source(database, relay), transaction -> {
                int run = runs.incrementAndGet();
                insert(transaction, database, 2);
                if (run == 1) {
                    relay.dropRequestsOfOpenConnections();
                    insert(transaction, database, 3);
                }
                if (run == 2) {
                    relay.after(database.markFirst());
                    relay.dropRequestsOfOpenConnections();
                }
                return null;
            });
            assertEquals(3, runs.get());
        }, List.of(1, 2));
    }

    /** And never when nobody knows: the block ran once, and it was committed. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void retryDoesNotRepeatWhatMayHaveBeenCommitted(Database database) throws Exception {
        through(database, (connection, relay) -> {
            connection.close();
            java.util.concurrent.atomic.AtomicInteger runs =
                    new java.util.concurrent.atomic.AtomicInteger();
            SQLException unknown = assertThrows(SQLException.class,
                    () -> space.seclume.RequestDeadline.call(java.time.Duration.ofSeconds(3),
                            () -> space.seclume.Retry.standard().run(source(database, relay),
                                    transaction -> {
                                        runs.incrementAndGet();
                                        insert(transaction, database, 2);
                                        // The first mark of a connection makes its row, too.
                                        relay.after(2 * database.markFirst());
                                        relay.swallowAnswers();
                                        return null;
                                    })));
            assertInstanceOf(TransactionResolutionUnknownException.class, unknown);
            assertEquals(1, runs.get());
        }, List.of(1, 2));
    }

    /** New connections through the relay; nothing else of a data source is asked for here. */
    private static javax.sql.DataSource source(Database database, BreakableRelay relay) {
        return (javax.sql.DataSource) java.lang.reflect.Proxy.newProxyInstance(
                LostCommitTest.class.getClassLoader(), new Class<?>[] {javax.sql.DataSource.class},
                (proxy, method, arguments) -> {
                    if (!"getConnection".equals(method.getName())) {
                        throw new UnsupportedOperationException(method.getName());
                    }
                    return DriverManager.getConnection(database.url("127.0.0.1", relay.port(),
                            passwordOf(database)));
                });
    }

    /** The rows of connections that are long gone go, the others stay. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void theTableIsClearedOut(Database database) throws Exception {
        String host = System.getProperty("seclume." + key(database) + ".host", TestHosts.database());
        int port = Integer.getInteger("seclume." + key(database) + ".port", database.port());
        Assumptions.assumeTrue(host != null, "no host configured for " + database.name());
        Path password = passwordOf(database);
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(host, port), 2000);
        } catch (IOException unreachable) {
            Assumptions.abort("nothing on " + host + ":" + port);
        }
        space.seclume.internal.jdbc.CommitMarker.Dialect dialect = database.name().startsWith("Post")
                ? space.seclume.internal.jdbc.CommitMarker.Dialect.POSTGRESQL
                : database.name().startsWith("My")
                ? space.seclume.internal.jdbc.CommitMarker.Dialect.MYSQL
                : database.name().startsWith("SQL")
                ? space.seclume.internal.jdbc.CommitMarker.Dialect.SQLSERVER
                : space.seclume.internal.jdbc.CommitMarker.Dialect.ORACLE;
        boolean oracle = dialect == space.seclume.internal.jdbc.CommitMarker.Dialect.ORACLE;
        String session = oracle ? "\"SESSION\"" : "session";
        String table = oracle ? "\"SECLUME_COMMIT_OUTCOME\"" : "seclume_commit_outcome";
        String values = " (" + session + ", " + (oracle ? "\"NUMBER\"" : "number") + ", used) values ";
        try (Connection connection = DriverManager.getConnection(database.url(host, port, password));
             Statement statement = connection.createStatement()) {
            // Another name for the server each time: the process sees to a table once.
            new space.seclume.internal.jdbc.CommitMarker(dialect, "a" + System.nanoTime(), null, null)
                    .prepare(connection);
            statement.executeUpdate("delete from " + table + " where " + session
                    + " in ('longgone', 'recent')");
            String stamp = oracle || dialect
                    == space.seclume.internal.jdbc.CommitMarker.Dialect.POSTGRESQL ? "timestamp " : "";
            statement.executeUpdate("insert into " + table + values + "('longgone', 1, " + stamp
                    + "'2001-01-01 00:00:00')");
            statement.executeUpdate("insert into " + table + values + "('recent', 1, " + stamp
                    + "'2101-01-01 00:00:00')");
            new space.seclume.internal.jdbc.CommitMarker(dialect, "b" + System.nanoTime(), null, null)
                    .prepare(connection);
            List<String> left = new java.util.ArrayList<>();
            try (java.sql.ResultSet rows = statement.executeQuery("select " + session + " from "
                    + table + " where " + session + " in ('longgone', 'recent')")) {
                while (rows.next()) {
                    left.add(rows.getString(1));
                }
            }
            statement.executeUpdate("delete from " + table + " where " + session + " = 'recent'");
            assertEquals(List.of("recent"), left);
        }
    }

    /** The driver's own table is made in a database whose name has quotes in it, too. */
    @Test
    void aDatabaseNamedWithQuotesHasItsTable() throws Exception {
        Database database = databases().get(3);
        String host = System.getProperty("seclume.mssql.host", TestHosts.database());
        int port = Integer.getInteger("seclume.mssql.port", database.port());
        Assumptions.assumeTrue(host != null, "no host configured for " + database.name());
        Path password = passwordOf(database);
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(host, port), 2000);
        } catch (IOException unreachable) {
            Assumptions.abort("nothing on " + host + ":" + port);
        }
        String odd = "seclume it's]odd";
        String quoted = "[" + odd.replace("]", "]]") + "]";
        space.seclume.sqlserver.jdbc.TdsDataSource there =
                new space.seclume.sqlserver.jdbc.TdsDataSource();
        there.setUrl(database.url(host, port, password));
        there.setDatabase(odd);
        try (Connection direct = DriverManager.getConnection(database.url(host, port, password));
             Statement statement = direct.createStatement()) {
            statement.execute("drop database if exists " + quoted);
            statement.execute("create database " + quoted);
            try {
                for (int i = 0; i < 2; i++) {        // made, and then found
                    try (Connection connection = there.getConnection();
                         Statement work = connection.createStatement()) {
                        connection.setAutoCommit(false);
                        work.execute("create table t" + i + " (n int)");
                        connection.commit();
                    }
                }
                try (java.sql.ResultSet rows = statement.executeQuery("select count(*) from "
                        + quoted + ".dbo.seclume_commit_outcome where number = 1")) {
                    rows.next();
                    assertEquals(2, rows.getInt(1));
                }
            } finally {
                statement.execute("alter database " + quoted
                        + " set single_user with rollback immediate");
                statement.execute("drop database " + quoted);
            }
        }
    }

    private static void rolledBack(Connection connection) {
        SQLException said = assertThrows(SQLException.class, connection::commit);
        assertInstanceOf(SQLTransactionRollbackException.class, said, said.toString());
        assertEquals("40000", said.getSQLState());
        assertTrue(space.seclume.Retry.worthRetrying(said));
    }

    private static void insert(Connection connection, Database database, int n) throws SQLException {
        try (PreparedStatement insert = connection.prepareStatement(
                "insert into " + database.table() + " values (?)")) {
            insert.setInt(1, n);
            insert.executeUpdate();
        }
    }

    private static List<Integer> rows(Connection connection, Database database) throws SQLException {
        List<Integer> found = new ArrayList<>();
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(
                     "select n from " + database.table() + " order by n")) {
            while (rows.next()) {
                found.add(rows.getInt(1));
            }
        }
        return found;
    }

    private static String key(Database database) {
        return switch (database.scheme()) {
            case "postgresql" -> "pg";
            case "sqlserver" -> "mssql";
            default -> database.scheme();
        };
    }

    private static Path passwordOf(Database database) {
        String named = System.getProperty("seclume." + key(database) + ".passwordFile",
                database.passwordFile());
        for (Path candidate : List.of(Path.of(named), Path.of("..", named))) {
            if (Files.isReadable(candidate)) {
                return candidate.toAbsolutePath().normalize();
            }
        }
        return Assumptions.abort("no " + named);
    }
}
