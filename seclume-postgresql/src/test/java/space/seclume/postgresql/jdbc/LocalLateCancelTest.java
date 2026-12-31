package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.tck.BreakableRelay;
import space.seclume.tck.TestHosts;

/** A cancellation that is slow, a server that is frozen, and one that lets nobody in. */
@Timeout(120)
class LocalLateCancelTest {

    private static String url;

    @BeforeAll
    static void theServer() {
        url = LocalServer.url().replace("tls=prefer", "tls=off");
    }

    private static String through(int port) {
        return url.replace(TestHosts.postgres() + ":" + TestHosts.postgresPort(),
                "127.0.0.1:" + port);
    }

    /** Relays the first connection as it is, and what each later one sends half a second late. */
    private static final class SlowSecond implements AutoCloseable {

        private final ServerSocket listener = new ServerSocket(0, 8,
                InetAddress.getLoopbackAddress());
        private final List<Socket> open = new CopyOnWriteArrayList<>();

        SlowSecond() throws IOException {
            Thread.ofVirtual().start(() -> {
                try {
                    for (int i = 0; ; i++) {
                        Socket client = listener.accept();
                        Socket server = new Socket(TestHosts.postgres(), TestHosts.postgresPort());
                        open.addAll(List.of(client, server));
                        long late = i == 0 ? 0 : 500;
                        Thread.ofVirtual().start(() -> pump(client, server, late));
                        Thread.ofVirtual().start(() -> pump(server, client, 0));
                    }
                } catch (IOException closed) {
                    // the end of the test
                }
            });
        }

        private static void pump(Socket from, Socket to, long late) {
            byte[] block = new byte[8192];
            try (from; to) {
                InputStream in = from.getInputStream();
                OutputStream out = to.getOutputStream();
                for (int n = in.read(block); n > 0; n = in.read(block)) {
                    Thread.sleep(late);
                    out.write(block, 0, n);
                }
            } catch (IOException closed) {
                // either side has gone
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        @Override
        public void close() throws IOException {
            listener.close();
            for (Socket socket : open) {
                socket.close();
            }
        }
    }

    /**
     * The first statement has ended by itself when its cancellation reaches the server. It
     * stopped the second one, which nobody had asked to stop.
     */
    @Test
    void aLateCancellationDoesNotHitTheNextStatement() throws Exception {
        try (SlowSecond relay = new SlowSecond();
             Connection c = DriverManager.getConnection(through(relay.listener.getLocalPort()));
             Statement first = c.createStatement(); Statement second = c.createStatement()) {
            Thread cancel = Thread.ofVirtual().start(() -> {
                try {
                    Thread.sleep(150);
                    first.cancel();
                } catch (SQLException | InterruptedException e) {
                    throw new IllegalStateException(e);
                }
            });
            try (ResultSet rows = first.executeQuery("select 1 from pg_sleep(0.4)")) {
                assertTrue(rows.next());
            }
            try (ResultSet rows = second.executeQuery("select 2 from pg_sleep(1)")) {
                assertTrue(rows.next());
                assertEquals(2, rows.getInt(1));
            }
            cancel.join();
            second.cancel();                       // nothing runs: nothing is sent, nothing breaks
            try (ResultSet rows = second.executeQuery("select 3")) {
                assertTrue(rows.next());
            }
        }
    }

    /** A write that ends as its time does is done; "was cancelled" made a caller repeat it. */
    @Test
    void aWriteThatWasDoneInTheEndIsNotCalledCancelled() throws Exception {
        try (SlowSecond relay = new SlowSecond();
             Connection c = DriverManager.getConnection(through(relay.listener.getLocalPort()));
             Statement s = c.createStatement()) {
            s.execute("create temp table done (v int)");
            s.setQueryTimeout(1);
            assertEquals(1, s.executeUpdate("insert into done select 1 from pg_sleep(1.2)"));
            s.setQueryTimeout(0);
            try (ResultSet rows = s.executeQuery("select count(*) from done")) {
                assertTrue(rows.next());
                assertEquals(1, rows.getInt(1));
            }
        }
    }

    @Test
    void isValidWaitsNoLongerThanItWasTold() throws Exception {
        try (BreakableRelay relay = BreakableRelay.to(TestHosts.postgres(),
                TestHosts.postgresPort());
             Connection c = DriverManager.getConnection(through(relay.port()))) {
            assertTrue(c.isValid(1));
            relay.delay(60_000);
            long before = System.nanoTime();
            assertFalse(c.isValid(1));
            long millis = (System.nanoTime() - before) / 1_000_000;
            assertTrue(millis >= 900 && millis < 10_000, millis + " ms");
            assertTrue(c.isClosed(), "its answer may still come");
        }
    }

    /** In a failed transaction every statement fails, and the connection is as good as before. */
    @Test
    void aConnectionInAFailedTransactionIsValid() throws Exception {
        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement()) {
            c.setAutoCommit(false);
            assertThrows(SQLException.class, () -> s.execute("select 1 / 0"));
            assertTrue(c.isValid(5));
            assertEquals("25P02", assertThrows(SQLException.class,
                    () -> s.execute("select 1")).getSQLState());
            c.rollback();
            assertTrue(c.isValid(5));
        }
    }

    /** The same for a statement that is running: the client is reading as the word comes. */
    @Test
    void theServersLastWordEndsARunningStatement() throws Exception {
        try (Connection victim = DriverManager.getConnection(url);
             Connection other = DriverManager.getConnection(url);
             Statement ask = victim.createStatement(); Statement look = other.createStatement()) {
            int pid;
            try (ResultSet rows = ask.executeQuery("select pg_backend_pid()")) {
                assertTrue(rows.next());
                pid = rows.getInt(1);
            }
            var running = new java.util.concurrent.FutureTask<>(() -> assertThrows(
                    SQLException.class, () -> ask.execute("select pg_sleep(30)")));
            Thread.ofPlatform().daemon().start(running);
            boolean seen = false;
            for (int i = 0; i < 500 && !seen; i++) {
                Thread.sleep(10);
                try (ResultSet rows = look.executeQuery("select 1 from pg_stat_activity where pid = "
                        + pid + " and state = 'active'")) {
                    seen = rows.next();
                }
            }
            assertTrue(seen, "the statement never ran");
            look.execute("select pg_terminate_backend(" + pid + ")");
            SQLException ended = running.get(20, java.util.concurrent.TimeUnit.SECONDS);
            assertEquals("57P01", ended.getSQLState(), ended.getMessage());
            assertFalse(ended.getMessage().contains("broke"), ended.getMessage());
            assertTrue(victim.isClosed() || !victim.isValid(1));
        }
    }

    /**
     * What the server says as it closes the connection is the reason, and is told. Windows
     * throws the word away when the next statement is sent behind the close: the server's end
     * answers with a reset, and what was received and not yet read goes with it. There the
     * connection's end is all there is to tell.
     */
    @Test
    void theServersLastWordIsTheReason() throws Exception {
        try (Connection victim = DriverManager.getConnection(url);
             Connection other = DriverManager.getConnection(url);
             Statement ask = victim.createStatement(); Statement kill = other.createStatement()) {
            int pid;
            try (ResultSet rows = ask.executeQuery("select pg_backend_pid()")) {
                assertTrue(rows.next());
                pid = rows.getInt(1);
            }
            kill.execute("select pg_terminate_backend(" + pid + ")");
            SQLException ended = assertThrows(SQLException.class, () -> ask.execute("select 1"));
            boolean windows = System.getProperty("os.name").startsWith("Windows");
            if (!windows || !"08006".equals(ended.getSQLState())) {
                assertEquals("57P01", ended.getSQLState(), ended.getMessage());
                assertFalse(ended.getMessage().contains("broke"), ended.getMessage());
            }
            assertTrue(victim.isClosed() || !victim.isValid(1));
        }
    }

    /** A server that starts up, shuts down or is full answers - and the next host is asked. */
    @Test
    void theNextHostIsAskedWhenThisOneLetsNobodyIn() throws Exception {
        for (String state : new String[] {"57P03", "57P01", "53300"}) {
            try (ServerSocket busy = new ServerSocket(0, 4, InetAddress.getLoopbackAddress())) {
                Thread.ofVirtual().start(() -> refuse(busy, state));
                String both = url.replace("//", "//127.0.0.1:" + busy.getLocalPort() + ",");
                try (Connection c = DriverManager.getConnection(both);
                     Statement s = c.createStatement()) {
                    assertTrue(s.execute("select 1"), state);
                }
            }
        }
    }

    private static void refuse(ServerSocket listener, String state) {
        try {
            while (true) {
                try (Socket client = listener.accept();
                     DataOutputStream out = new DataOutputStream(client.getOutputStream())) {
                    InputStream in = client.getInputStream();
                    in.readNBytes(java.nio.ByteBuffer.wrap(in.readNBytes(4)).getInt() - 4);
                    byte[] fields = ("SFATAL\0VFATAL\0C" + state + "\0Mnobody gets in\0\0")
                            .getBytes(StandardCharsets.UTF_8);
                    out.writeByte('E');
                    out.writeInt(fields.length + 4);
                    out.write(fields);
                    out.flush();
                }
            }
        } catch (IOException closed) {
            // the end of the test
        }
    }
}
