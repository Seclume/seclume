package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.r2dbc.core.DatabaseClient;

import io.r2dbc.spi.ConnectionFactory;
import reactor.core.Disposable;
import space.seclume.pool.PoolSettings;
import space.seclume.pool.SeclumePool;
import space.seclume.tck.TestHosts;

/**
 * Spring's {@link DatabaseClient} over seclume's pool, the way a WebFlux
 * application uses it - where a request is cancelled whenever its client goes
 * away, and a stream is cut short by {@code take} or {@code next}.
 *
 * <p>The R2DBC adapter's own tests (LocalR2dbcPostgresTest) cancel a borrow
 * through the SPI directly. Whether Spring, in between, holds on to a
 * connection it was handed after the cancellation - or registers a discard
 * hook of its own that releases it twice - only a run through Spring answers.
 * Each case uses a pool of one connection, so a connection not given back
 * shows as the next request timing out.
 */
@Timeout(120)
class LocalR2dbcDatabaseClientTest {

    private static final String HOST = System.getProperty("seclume.pgtls.host", TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.pgtls.port", 5433);
    private static final Duration WAIT = Duration.ofSeconds(10);

    private static String jdbcUrl;

    @BeforeAll
    static void server() {
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-pgtls-password"),
                Path.of("..", ".local-pgtls-password"))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-pgtls-password");
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException e) {
            Assumptions.abort("no PostgreSQL on " + HOST + ":" + PORT);
        }
        jdbcUrl = "jdbc:seclume:postgresql://" + HOST + ":" + PORT
                + "/seclume_test?tls=prefer&user=seclume_test&provider=file&path="
                + password.toString().replace('\\', '/') + "&trustServerCertificate=true";
    }

    private static SeclumePool poolOfOne() {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(WAIT);
        return new SeclumePool(new org.springframework.jdbc.datasource.DriverManagerDataSource(jdbcUrl),
                settings);
    }

    /** A request that gave up while it waited for the one connection does not keep it. */
    @Test
    void aRequestCancelledWhileWaitingLeavesTheConnection() throws Exception {
        try (SeclumePool pool = poolOfOne()) {
            ConnectionFactory factory = SeclumeConnectionFactory.over(pool, "postgresql");
            DatabaseClient client = client(factory);
            // Holds the one connection for a second.
            Disposable holding = client.sql("select pg_sleep(1)").fetch().rowsUpdated().subscribe();
            Thread.sleep(200);
            Disposable waiting = client.sql("select 1").map(row -> row.get(0, Integer.class))
                    .one().subscribe();
            Thread.sleep(200);
            waiting.dispose();                               // the client hung up
            Thread.sleep(1500);                              // the first request is done
            assertEquals(1, client.sql("select 1").map(row -> row.get(0, Integer.class))
                    .one().block(WAIT));
            holding.dispose();
            assertEquals(0, pool.statistics().active(), "a connection is still lent");
        }
    }

    /** A stream cut short after its first row gives the connection back. */
    @Test
    void aStreamCutShortGivesTheConnectionBack() {
        try (SeclumePool pool = poolOfOne()) {
            DatabaseClient client = client(
                    SeclumeConnectionFactory.over(pool, "postgresql"));
            for (int round = 0; round < 5; round++) {
                Integer first = client.sql("select generate_series(1, 100000)")
                        .map(row -> row.get(0, Integer.class)).all().take(1).blockFirst(WAIT);
                assertEquals(1, first);
            }
            // Had any round kept the connection, this would time out.
            assertEquals(42, client.sql("select 42").map(row -> row.get(0, Integer.class))
                    .one().block(WAIT));
            assertEquals(0, pool.statistics().active(), "a connection is still lent");
        }
    }

    /** A request cancelled while its rows arrive gives the connection back too. */
    @Test
    void aRequestCancelledMidStreamGivesTheConnectionBack() throws Exception {
        try (SeclumePool pool = poolOfOne()) {
            DatabaseClient client = client(
                    SeclumeConnectionFactory.over(pool, "postgresql"));
            Disposable streaming = client.sql("select generate_series(1, 2000000)")
                    .map(row -> row.get(0, Integer.class)).all()
                    .delayElements(Duration.ofMillis(1)).subscribe();
            Thread.sleep(300);
            streaming.dispose();
            assertEquals(7, client.sql("select 7").map(row -> row.get(0, Integer.class))
                    .one().block(WAIT));
            assertEquals(0, pool.statistics().active(), "a connection is still lent");
        }
    }

    /** Spring does not know the placeholders of a driver it has not heard of: they are named. */
    private static DatabaseClient client(io.r2dbc.spi.ConnectionFactory factory) {
        return DatabaseClient.builder().connectionFactory(factory)
                .bindMarkers(org.springframework.r2dbc.core.binding.BindMarkersFactory
                        .indexed("$", 1))
                .build();
    }
}
