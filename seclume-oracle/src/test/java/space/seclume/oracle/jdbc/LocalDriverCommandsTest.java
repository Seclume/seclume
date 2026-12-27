package space.seclume.oracle.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Savepoint;
import java.sql.Statement;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The statements the driver sends on its own - isolation level, savepoints, schema,
 * validation: the server has to have done what the driver says, and none may leave a cursor.
 */
class LocalDriverCommandsTest {

    private static final String HOST =
            System.getProperty("seclume.oracle.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.oracle.port", 1521);
    private static final String USER =
            System.getProperty("seclume.oracle.user", "seclume_test");
    private static final String SERVICE =
            System.getProperty("seclume.oracle.service", "FREEPDB1");

    /** More than open_cursors (300) allows, so one left open per call ends in ORA-01000. */
    private static final int OFTEN = 400;

    private static String url;

    @BeforeAll
    static void findTheServer() {
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-oracle-password"),
                Path.of("..", ".local-oracle-password"))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-oracle-password");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException e) {
            Assumptions.abort("no Oracle listener on " + HOST + ":" + PORT);
        }
        url = "jdbc:seclume:oracle://" + HOST + ":" + PORT + "/" + SERVICE
                + "?tls=off&user=" + USER + "&provider=file&path="
                + password.toString().replace('\\', '/');
    }

    /** Asked of the server's behaviour, not of the driver: does a transaction see new commits? */
    @Test
    void readCommittedIsBackAfterSerializable() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Connection other = DriverManager.getConnection(url)) {
            run(other, "begin execute immediate 'drop table zl_isolation purge'; "
                    + "exception when others then null; end;");
            run(other, "create table zl_isolation (n number)");
            try {
                assertTrue(seesNewCommits(connection, other), "a new session reads committed");
                connection.setTransactionIsolation(Connection.TRANSACTION_SERIALIZABLE);
                // A table younger than the snapshot is refused (ORA-01466): one commit later.
                Thread.sleep(4_000);
                assertEquals(false, seesNewCommits(connection, other));
                connection.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
                assertTrue(seesNewCommits(connection, other),
                        "the driver says read committed, the server is still serializable");
            } finally {
                run(other, "drop table zl_isolation purge");
            }
        }
    }

    @Test
    void savepointsAndValidationLeaveNoCursorOpen() throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            for (int i = 0; i < OFTEN; i++) {
                assertTrue(connection.isValid(5), "validation " + i);
            }
            connection.setAutoCommit(false);
            for (int i = 0; i < OFTEN; i++) {
                Savepoint savepoint = connection.setSavepoint();
                if (i % 2 == 0) {
                    connection.rollback(savepoint);
                }
            }
            assertEquals("1", one(connection, "select count(*) from dual"));
            connection.rollback();
        }
    }

    @Test
    void whatTheServerRefusesIsReported() throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            assertEquals(1435, assertThrows(SQLException.class,
                    () -> connection.setSchema("ZL_NO_SUCH_SCHEMA")).getErrorCode());
            connection.setAutoCommit(false);
            Savepoint gone = connection.setSavepoint("zl_gone");
            connection.rollback();
            assertEquals(1086, assertThrows(SQLException.class,
                    () -> connection.rollback(gone)).getErrorCode());
            assertEquals("1", one(connection, "select count(*) from dual"));
            connection.rollback();
        }
    }

    private static boolean seesNewCommits(Connection connection, Connection other)
            throws SQLException {
        connection.setAutoCommit(false);
        try {
            String before = one(connection, "select count(*) from zl_isolation");
            run(other, "insert into zl_isolation values (1)");
            return !before.equals(one(connection, "select count(*) from zl_isolation"));
        } finally {
            connection.rollback();
            connection.setAutoCommit(true);
        }
    }

    private static void run(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    private static String one(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(sql)) {
            rows.next();
            return rows.getString(1);
        }
    }
}
