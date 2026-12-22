package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.oracle.OracleInstance;
import space.seclume.oracle.fan.OracleFan;
import space.seclume.oracle.jdbc.OraConnection;
import space.seclume.oracle.jdbc.OraDataSource;

/**
 * Fast Application Notification against a real RAC database: two pools on two
 * services of one instance, the cluster's ONS subscribed to over TLS with its
 * key pinned. Stopping one service drains its pool - the free connection at
 * once, the lent one when it comes back, the borrower's work undisturbed - and
 * leaves the other pool alone.
 *
 * <p>Needs {@code -Dseclume.oracle.fan.ons=host:6200}, {@code
 * -Dseclume.oracle.fan.pin=sha256/...} and two services, {@code
 * -Dseclume.oracle.fan.services=fan_a,fan_b}, which the configured user may
 * stop and start ({@code DBMS_SERVICE}); skipped without them.
 */
@Timeout(300)
class LocalOracleFanTest {

    private String host;
    private int port;
    private String user;
    private Path password;
    private String ons;
    private String pin;
    private String serviceA;
    private String serviceB;

    @BeforeEach
    void findTheCluster() throws Exception {
        ons = System.getProperty("seclume.oracle.fan.ons");
        Assumptions.assumeTrue(ons != null, "no RAC ONS configured (seclume.oracle.fan.ons)");
        pin = System.getProperty("seclume.oracle.fan.pin");
        String[] services = System.getProperty("seclume.oracle.fan.services", "fan_a,fan_b")
                .split(",");
        serviceA = services[0].trim();
        serviceB = services[1].trim();
        host = System.getProperty("seclume.oracle.host");
        port = Integer.getInteger("seclume.oracle.port", 1521);
        user = System.getProperty("seclume.oracle.user", "system");
        for (Path candidate : List.of(Path.of(".local-oracle-password"),
                Path.of("..", ".local-oracle-password"))) {
            if (Files.isReadable(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(host != null && password != null, "no Oracle host or password");
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(host, port), 2000);
        } catch (IOException unreachable) {
            Assumptions.abort("no Oracle on " + host + ":" + port);
        }
    }

    private SeclumePool pool(String service) throws SQLException {
        OraDataSource source = new OraDataSource();
        source.setUrl("jdbc:seclume:oracle://" + host + ":" + port + "/" + service
                + "?tls=off&user=" + user + "&provider=file&path="
                + password.toString().replace('\\', '/'));
        PoolSettings settings = new PoolSettings();
        settings.setName("fan-" + service);
        settings.setMaximumPoolSize(4);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(Duration.ofSeconds(30));
        return new SeclumePool(source, settings);
    }

    private void service(String verb, String name) throws SQLException {
        try (SeclumePool admin = pool(serviceB);
             Connection connection = admin.getConnection();
             Statement statement = connection.createStatement()) {
            statement.execute("begin dbms_service." + verb + "_service('" + name
                    + "', dbms_service.all_instances); end;");
        }
    }

    /** The instance a connection is on, as the server reports it in SQL. */
    private static String instanceOf(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(
                     "select sys_context('userenv', 'instance_name') from dual")) {
            assertTrue(rows.next());
            return rows.getString(1);
        }
    }

    /**
     * What the login named is what SQL reports - on a connection of its own:
     * unwrapped, a pooled one is closed at its return, as it should be.
     */
    @Test
    void theLoginNamesTheInstanceAndService() throws Exception {
        OraDataSource source = new OraDataSource();
        source.setUrl("jdbc:seclume:oracle://" + host + ":" + port + "/" + serviceB
                + "?tls=off&user=" + user + "&provider=file&path="
                + password.toString().replace('\\', '/'));
        try (Connection connection = source.getConnection();
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(
                     "select sys_context('userenv', 'instance_name'), "
                             + "sys_context('userenv', 'service_name'), "
                             + "sys_context('userenv', 'server_host') from dual")) {
            OracleInstance instance = connection.unwrap(OraConnection.class).instance();
            assertNotNull(instance, "the login named no instance");
            assertTrue(rows.next());
            assertEquals(rows.getString(1), instance.instance());
            assertTrue(rows.getString(2).toLowerCase().startsWith(
                    instance.service().toLowerCase()), instance + " vs " + rows.getString(2));
            assertEquals(rows.getString(3).toLowerCase(), instance.host().toLowerCase());
        }
    }

    @Test
    void stoppingAServiceDrainsItsPoolAndOnlyIts() throws Exception {
        try (SeclumePool a = pool(serviceA); SeclumePool b = pool(serviceB)) {
            Connection lentA = a.getConnection();
            Connection idleA = a.getConnection();
            Connection lentB = b.getConnection();
            Connection idleB = b.getConnection();
            String instance = instanceOf(lentA);
            assertEquals(instance, instanceOf(lentB), "both services on the one instance");
            idleA.close();
            idleB.close();
            assertEquals(1, a.idleCount());

            Map<String, String> options = pin == null
                    ? Map.of(OracleFan.NODES, ons, OracleFan.TLS, "off")
                    : Map.of(OracleFan.NODES, ons, OracleFan.PIN, pin);
            try (OracleFan fan = OracleFan.subscribe(options, which -> {
                a.drain(which);
                b.drain(which);
            })) {
                Thread.sleep(2000);                          // subscribed
                service("stop", serviceA);
                try {
                    long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(90);
                    while (a.drained() == 0 && System.nanoTime() < until) {
                        Thread.sleep(100);
                    }
                    assertEquals(1, a.drained(), "the free connection of the stopped service "
                            + "(" + fan.events() + " events, " + fan.drains() + " drains)");
                    assertEquals(0, a.idleCount());
                    assertEquals(0, b.drained(), "the other service's pool was drained");
                    assertEquals(1, b.idleCount());

                    try (Statement statement = lentA.createStatement();
                         ResultSet rows = statement.executeQuery("select 1 from dual")) {
                        assertTrue(rows.next(), "the borrower's work was disturbed");
                    }
                    lentA.close();
                    assertEquals(0, a.totalCount(), "the lent one was kept after its return");
                    lentB.close();
                    assertEquals(2, b.totalCount());
                } finally {
                    service("start", serviceA);
                }
            }
        }
    }
}
