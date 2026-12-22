package space.seclume.postgresql.jdbc;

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
import space.seclume.tck.TestHosts;

/** A request's deadline cancels the statement through the protocol, and the connection lives on. */
@Timeout(60)
class LocalRequestDeadlineTest {

    private static String url;

    @BeforeAll
    static void findTheServer() {
        Path password = null;
        for (Path candidate : List.of(Path.of(TestHosts.postgresPasswordFile()),
                Path.of("..", TestHosts.postgresPasswordFile()))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no " + TestHosts.postgresPasswordFile());
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(
                    TestHosts.postgres(), TestHosts.postgresPort()), 2000);
        } catch (IOException e) {
            Assumptions.abort("no PostgreSQL on " + TestHosts.postgres()
                    + ":" + TestHosts.postgresPort());
        }
        url = "jdbc:seclume:postgresql://" + TestHosts.postgres()
                + ":" + TestHosts.postgresPort() + "/seclume_test"
                + "?tls=prefer&user=seclume_test&provider=file&path="
                + password.toString().replace('\\', '/');
    }

    @Test
    void theStatementEndsWithTheRequest() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement()) {
            statement.setQueryTimeout(30);
            long started = System.nanoTime();
            SQLTimeoutException timeout = RequestDeadline.call(Duration.ofMillis(400),
                    () -> assertThrows(SQLTimeoutException.class,
                            () -> statement.execute("select pg_sleep(10)")));
            long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
            assertTrue(took < 5000, "took " + took + " ms");
            assertTrue(timeout.getMessage().contains("request's deadline"), timeout.getMessage());
            try (ResultSet row = statement.executeQuery("select 1")) {
                row.next();
                assertEquals(1, row.getInt(1));
            }
        }
    }
}
