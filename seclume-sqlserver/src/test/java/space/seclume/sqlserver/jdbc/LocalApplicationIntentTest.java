package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * {@code applicationIntent=ReadOnly} and {@code multiSubnetFailover=true}
 * against a real server: a standalone one routes nothing and takes the
 * read-only login as it is, and a host name with an address that does not
 * answer reaches the one that does.
 */
@Timeout(120)
class LocalApplicationIntentTest {

    private static final String HOST =
            System.getProperty("seclume.mssql.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.mssql.port", 1433);

    private static String rest;

    @BeforeAll
    static void findTheServer() {
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-mssql-password"),
                Path.of("..", ".local-mssql-password"))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-mssql-password");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException e) {
            Assumptions.abort("no SQL Server on " + HOST + ":" + PORT);
        }
        rest = ":" + PORT + "/master?user=sa&trustServerCertificate=true&provider=file&path="
                + password.toString().replace('\\', '/');
    }

    private static int one(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("select 1")) {
            row.next();
            return row.getInt(1);
        }
    }

    @Test
    void aReadOnlyLoginIsTakenByAServerThatRoutesNothing() throws SQLException {
        try (Connection connection = DriverManager.getConnection("jdbc:seclume:sqlserver://"
                + HOST + rest + "&applicationIntent=ReadOnly")) {
            assertEquals(1, one(connection));
        }
    }

    /**
     * The server listens on one address of {@code localhost} only: dialled
     * one after another a dead address comes first half the time; dialled at
     * once, the live one wins.
     */
    @Test
    void theAddressThatAnswersIsTaken() throws Exception {
        Assumptions.assumeTrue(InetAddress.getByName(HOST).isLoopbackAddress(),
                "the server is not on this machine");
        Assumptions.assumeTrue(InetAddress.getAllByName("localhost").length > 1,
                "localhost has one address here");
        try (Connection connection = DriverManager.getConnection("jdbc:seclume:sqlserver://"
                + "localhost" + rest + "&multiSubnetFailover=true&applicationIntent=readonly")) {
            assertEquals(1, one(connection));
        }
    }

    @Test
    void anUnknownIntentIsRefusedBeforeConnecting() {
        assertEquals("08001", assertThrows(SQLException.class, () -> DriverManager.getConnection(
                "jdbc:seclume:sqlserver://" + HOST + rest + "&applicationIntent=Sometimes"))
                .getSQLState());
    }
}
