package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.CallableStatement;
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
 * leaves the other pool alone. An aborted instance and a planned stop with a
 * drain timeout are carried out by whoever runs the cluster, on request (see
 * {@link #cluster}).
 *
 * <p>Needs {@code -Dseclume.oracle.fan.ons=host:6200}, {@code
 * -Dseclume.oracle.fan.pin=sha256/...} and two services, {@code
 * -Dseclume.oracle.fan.services=fan_a,fan_b}, which the configured user may
 * stop and start ({@code DBMS_SERVICE}); skipped without them.
 */
@Timeout(900)
class LocalOracleFanTest {

    private String host;
    private int port;
    private String user;
    private Path password;
    private String ons;
    private String pin;
    private String serviceA;
    private String serviceB;
    /** Where the cluster takes orders the database's SQL cannot give: see {@link #cluster}. */
    private Path control;

    @BeforeEach
    void findTheCluster() throws Exception {
        ons = System.getProperty("seclume.oracle.fan.ons");
        Assumptions.assumeTrue(ons != null, "no RAC ONS configured (seclume.oracle.fan.ons)");
        pin = System.getProperty("seclume.oracle.fan.pin");
        String[] services = System.getProperty("seclume.oracle.fan.services", "fan_a,fan_b")
                .split(",");
        serviceA = services[0].trim();
        serviceB = services[1].trim();
        String controlDir = System.getProperty("seclume.oracle.fan.control");
        control = controlDir == null ? null : Path.of(controlDir);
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
             CallableStatement statement = connection.prepareCall(switch (verb) {
                 case "start" -> "begin dbms_service.start_service(?, dbms_service.all_instances); end;";
                 case "stop" -> "begin dbms_service.stop_service(?, dbms_service.all_instances); end;";
                 default -> throw new IllegalArgumentException(verb);
             })) {
            statement.setString(1, name);
            statement.execute();
        }
    }

    /**
     * Has the cluster do what only its tools can - abort the instance, stop
     * the ONS: the command goes into {@code request} in the control directory,
     * whoever runs the cluster carries it out and answers in {@code done} with
     * the exit code. Skipped without {@code -Dseclume.oracle.fan.control}.
     */
    private void cluster(String command) throws Exception {
        Assumptions.assumeTrue(control != null,
                "no cluster control (seclume.oracle.fan.control)");
        Path done = control.resolve("done");
        Files.deleteIfExists(done);
        Path request = control.resolve("request.tmp");
        Files.writeString(request, command);
        Files.move(request, control.resolve("request"),
                java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        long until = System.nanoTime() + TimeUnit.MINUTES.toNanos(10);
        while (!Files.exists(done)) {
            assertTrue(System.nanoTime() < until, "the cluster did not answer " + command);
            Thread.sleep(250);
        }
        String code = Files.readString(done).trim();
        Files.delete(done);
        assertEquals("0", code, command + " failed in the cluster");
    }

    private static void waitFor(java.util.function.BooleanSupplier condition, int seconds,
                                java.util.function.Supplier<String> what) throws Exception {
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds);
        while (!condition.getAsBoolean()) {
            assertTrue(System.nanoTime() < until, what);
            Thread.sleep(100);
        }
    }

    private OracleFan subscribe(SeclumePool... pools) {
        Map<String, String> options = pin == null
                ? Map.of(OracleFan.NODES, ons, OracleFan.TLS, "off")
                : Map.of(OracleFan.NODES, ons, OracleFan.PIN, pin);
        return OracleFan.subscribe(options, which -> {
            for (SeclumePool pool : pools) {
                pool.drain(which);
            }
        });
    }

    /** A connection through {@code pool}, once the service takes logins again. */
    private static void reachable(SeclumePool pool) throws Exception {
        long until = System.nanoTime() + TimeUnit.MINUTES.toNanos(5);
        while (true) {
            try (Connection connection = pool.getConnection()) {
                instanceOf(connection);
                return;
            } catch (SQLException notYet) {
                assertTrue(System.nanoTime() < until, "the service did not come back: " + notYet);
                Thread.sleep(2000);
            }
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

    /**
     * The instance fails - aborted, nothing shut down in order. Its
     * connections are dead whatever the pool thinks: the event drains the
     * free ones of both pools, the lent one fails its next call and is not
     * lent again.
     */
    @Test
    void anAbortedInstanceTakesTheConnectionsOfEveryPoolOnItWithIt() throws Exception {
        try (SeclumePool a = pool(serviceA); SeclumePool b = pool(serviceB)) {
            Connection lentA = a.getConnection();
            Connection idleA = a.getConnection();
            Connection idleB = b.getConnection();
            instanceOf(lentA);
            instanceOf(idleB);
            idleA.close();
            idleB.close();
            try (OracleFan fan = subscribe(a, b)) {
                Thread.sleep(2000);
                cluster("abort-instance");
                try {
                    waitFor(() -> a.drained() >= 1 && b.drained() >= 1, 120,
                            () -> "the abort drained a: " + a.drained() + ", b: " + b.drained()
                                    + " (" + fan.events() + " events)");
                    assertEquals(0, a.idleCount());
                    assertEquals(0, b.idleCount());
                    assertThrows(SQLException.class, () -> instanceOf(lentA),
                            "a call on the aborted instance answered");
                    lentA.close();
                    assertEquals(0, a.totalCount(), "the dead connection was kept");
                } finally {
                    cluster("start-instance");
                }
                reachable(a);
                reachable(b);
            }
        }
    }

    /**
     * Planned maintenance: the service is stopped with a drain timeout, so
     * the borrowers get time to finish. The free connection goes at once,
     * the lent one keeps working until it comes back.
     */
    @Test
    void aPlannedStopWithADrainTimeoutLetsTheBorrowerFinish() throws Exception {
        try (SeclumePool a = pool(serviceA)) {
            Connection lentA = a.getConnection();
            Connection idleA = a.getConnection();
            instanceOf(lentA);
            idleA.close();
            try (OracleFan fan = subscribe(a)) {
                Thread.sleep(2000);
                cluster("drain-stop-a");
                try {
                    waitFor(() -> a.drained() >= 1, 60,
                            () -> "the planned stop drained nothing (" + fan.events()
                                    + " events)");
                    assertEquals(0, a.idleCount());
                    assertEquals(instanceOf(lentA), instanceOf(lentA),
                            "the borrower's work was cut off inside the drain timeout");
                    lentA.close();
                    assertEquals(0, a.totalCount(), "the lent one was kept after its return");
                } finally {
                    Thread.sleep(15_000);                    // the stop runs out its timeout
                    service("start", serviceA);
                }
            }
        }
    }
}
