package space.seclume.mysql;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.io.InputStream;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;

import org.junit.jupiter.api.Test;

import space.seclume.mysql.jdbc.MyConnection;
import space.seclume.mysql.jdbc.MyDataSource;
import space.seclume.secret.CallbackSecretProvider;

/**
 * LOAD DATA LOCAL whose source does not play along. The server waits for the end of the data:
 * without it, it took the next statement for a part of the file, and both sides waited.
 */
class LoadSourceTest {

    private static final String PASSWORD = "ein Testpasswort";

    /** Two rows, and then what a test does. */
    private abstract static class TwoRows extends InputStream {
        private boolean given;

        @Override
        public int read() {
            throw new IllegalStateException("not one by one");
        }

        @Override
        public int read(byte[] into, int at, int length) {
            if (given) {
                return then();
            }
            given = true;
            byte[] rows = "1\n2\n".getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(rows, 0, into, at, rows.length);
            return rows.length;
        }

        abstract int then();
    }

    private static Connection connect(FakeMySqlServer server) throws SQLException {
        byte[] bytes = PASSWORD.getBytes(StandardCharsets.UTF_8); // seclume-allow: a test password
        MyDataSource source = new MyDataSource();
        source.setHost("127.0.0.1");
        source.setPort(server.port());
        source.setTls("prefer");                    // the stand-in: native, no TLS
        source.setAllowLegacyHashOverUnverifiedTls(true);
        source.setDatabase("testdb");
        source.setUser("app");
        source.setLoadDataLocal(true);
        source.setSecretProvider(new CallbackSecretProvider(64, target -> {
            for (int i = 0; i < bytes.length; i++) {
                target.set(ValueLayout.JAVA_BYTE, i, bytes[i]);
            }
            return bytes.length;
        }));
        return source.getConnection();
    }

    @Test
    void aSourceThatThrowsDoesNotLeaveTheServerWaiting() throws Exception {
        try (FakeMySqlServer server = new FakeMySqlServer("app", PASSWORD)) {
            server.takingFiles().start();
            Connection connection = connect(server);
            IllegalStateException broke = assertThrows(IllegalStateException.class,
                    () -> connection.unwrap(MyConnection.class).loadData(
                            "load data local infile 'x' into table t", new TwoRows() {
                                @Override
                                int then() {
                                    throw new IllegalStateException("the source broke");
                                }
                            }));
            assertEquals("the source broke", broke.getMessage());
            assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
                if (!connection.isClosed()) {
                    try (Statement next = connection.createStatement()) {
                        next.executeUpdate("update accounts set v = 1");
                    }
                }
                connection.close();
            });
        }
    }

    @Test
    void aSourceCannotAskOnTheConnectionItLoadsOn() throws Exception {
        try (FakeMySqlServer server = new FakeMySqlServer("app", PASSWORD)) {
            server.takingFiles().start();
            Connection connection = connect(server);
            String[] state = {null};
            assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
                try {
                    connection.unwrap(MyConnection.class).loadData(
                            "load data local infile 'x' into table t", new TwoRows() {
                                @Override
                                int then() {
                                    try (Statement next = connection.createStatement();
                                         ResultSet rows = next.executeQuery("select next_block")) {
                                        return rows.next() ? -1 : -1;
                                    } catch (SQLException e) {
                                        state[0] = e.getSQLState();
                                        return -1;
                                    }
                                }
                            });
                } finally {
                    connection.close();
                }
            });
            assertEquals("55000", state[0]);
        }
    }
}
