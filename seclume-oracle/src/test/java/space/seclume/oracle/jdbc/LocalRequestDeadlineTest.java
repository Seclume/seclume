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
import java.sql.SQLTimeoutException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.RequestDeadline;

/**
 * A request's deadline cancels the statement with a break, and the connection
 * lives on. A cross join, as in LocalCancelTest: dbms_session.sleep takes the
 * break only at its end.
 */
@Timeout(60)
class LocalRequestDeadlineTest {

    private static final String HOST =
            System.getProperty("seclume.oracle.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.oracle.port", 1521);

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
        url = "jdbc:seclume:oracle://" + HOST + ":" + PORT + "/"
                + System.getProperty("seclume.oracle.service", "FREEPDB1")
                + "?tls=off&user=seclume_test&provider=file&path="
                + password.toString().replace('\\', '/');
    }

    @Test
    void theStatementEndsWithTheRequest() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement()) {
            long started = System.nanoTime();
            SQLTimeoutException timeout = RequestDeadline.call(Duration.ofMillis(400),
                    () -> assertThrows(SQLTimeoutException.class,
                            () -> statement.execute("select count(*) from all_objects a, all_objects b")));
            long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
            assertTrue(took < 5000, "took " + took + " ms");
            assertTrue(timeout.getMessage().contains("request's deadline"), timeout.getMessage());
            try (ResultSet row = statement.executeQuery("select 1 from dual")) {
                row.next();
                assertEquals(1, row.getInt(1));
            }
        }
    }
}
