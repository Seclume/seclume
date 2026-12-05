package space.seclume.sqlserver.jdbc;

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
import java.sql.Statement;
import java.util.List;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.sqlserver.tds.TdsSession;

/**
 * A SQL login against a real server under trustServerCertificate=true: refused
 * before the password is sent, logged in with allowCleartextOverUnverifiedTls,
 * and logged in without it once the server's key is pinned - a pin is a check.
 */
// Isolated: CI opts the whole JVM out, and the refusal is the default tested here.
@Isolated
@Timeout(60)
class LocalUncheckedPasswordTest {

    private static final String HOST =
            System.getProperty("seclume.mssql.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.mssql.port", 1433);

    private static String base;
    private static String optedOut;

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
        base = "jdbc:seclume:sqlserver://" + HOST + ":" + PORT + "/master?user=sa&provider=file"
                + "&path=" + password.toString().replace('\\', '/');
        optedOut = System.clearProperty(TdsSession.Settings.CLEARTEXT_PROPERTY);
    }

    @AfterAll
    static void putTheOptOutBack() {
        if (optedOut != null) {
            System.setProperty(TdsSession.Settings.CLEARTEXT_PROPERTY, optedOut);
        }
    }

    @Test
    void refusedUnderTrustServerCertificate() {
        SQLException refused = assertThrows(SQLException.class,
                () -> DriverManager.getConnection(base + "&trustServerCertificate=true").close());
        assertEquals("28000", refused.getSQLState(), refused.getMessage());
        assertTrue(refused.getMessage().contains("Nothing was sent"), refused.getMessage());
    }

    @Test
    void loggedInWithTheOptOut() throws Exception {
        assertLoggedIn(base + "&trustServerCertificate=true&allowCleartextOverUnverifiedTls=true");
    }

    @Test
    void loggedInToThePinnedKeyWithoutIt() throws Exception {
        assertLoggedIn(base + "&trustServerCertificate=true&tlsPin=" + space.seclume.sqlserver.tds.ServerKey.pin(HOST, PORT));
    }

    private static void assertLoggedIn(String url) throws SQLException {
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("select 1")) {
            assertTrue(rows.next());
            assertEquals(1, rows.getInt(1));
        }
    }
}
