package space.seclume.mysql.jdbc;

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
import java.sql.SQLException;
import java.util.List;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.mysql.MySession;

/**
 * Against a real MySQL, over TLS that checks nothing: the first answer is no
 * fast hash but an empty one under a plugin no server has, and the server
 * answers it by naming the account's own plugin - caching_sha2_password on
 * MySQL, mysql_native_password on MariaDB - which is then refused, nothing of
 * it sent. With the opt-out the same
 * login goes through.
 */
@Timeout(120)
@Isolated
class LocalNoFastHashTest {

    private static final String HOST =
            System.getProperty("seclume.mysql.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.mysql.port", 3307);
    private static final String USER = "seclume_test";

    private static String base;
    private static String optedOut;

    @BeforeAll
    static void findTheServer() {
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-mysql-password"),
                Path.of("..", ".local-mysql-password"))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-mysql-password");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException e) {
            Assumptions.abort("no MySQL on " + HOST + ":" + PORT);
        }
        base = "jdbc:seclume:mysql://" + HOST + ":" + PORT + "/seclume_test"
                + "?tls=require&user=" + USER + "&allowPublicKeyRetrieval=true&provider=file&path="
                + password.toString().replace('\\', '/');
        // The job's JVM may carry the opt-out; this test is about its absence.
        optedOut = System.clearProperty(MySession.Settings.LEGACY_HASH_PROPERTY);
    }

    @AfterAll
    static void putTheOptOutBack() {
        if (optedOut != null) {
            System.setProperty(MySession.Settings.LEGACY_HASH_PROPERTY, optedOut);
        }
    }

    @Test
    void theServerNamesTheAccountsPluginAndItIsRefused() {
        SQLException refused = assertThrows(SQLException.class,
                () -> DriverManager.getConnection(base).close());
        assertEquals("28000", refused.getSQLState(), refused.getMessage());
        // MySQL 8 names caching_sha2_password, MariaDB mysql_native_password:
        // whichever the account has, the server named it and it was refused.
        String message = refused.getMessage();
        assertTrue((message.contains("caching_sha2_password")
                || message.contains("mysql_native_password")
                || message.contains("client_ed25519"))
                && message.contains("allowLegacyHashOverUnverifiedTls"), message);
    }

    @Test
    void withTheOptOutItLogsIn() throws SQLException {
        try (Connection connection = DriverManager.getConnection(
                base + "&allowLegacyHashOverUnverifiedTls=true")) {
            assertTrue(connection.isValid(5));
        }
    }
}
