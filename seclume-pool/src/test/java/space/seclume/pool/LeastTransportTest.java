package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Isolated;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import space.seclume.internal.Transport;
import space.seclume.internal.TransportProvider;

/**
 * The drivers and the pool on a transport that offers no more than it must: it reads, writes and
 * closes, and has no network timeout - as one that carries sessions between machines. What a
 * driver asks of a transport beyond that is a convenience and may be refused. {@code isValid}
 * took the refusal for a server that did not answer, and closed every such connection.
 */
@Isolated("sets the context class loader's services")
@Timeout(120)
class LeastTransportTest {

    /** Offered under the name "least". */
    public static final class Least implements TransportProvider {

        @Override
        public String name() {
            return "least";
        }

        @Override
        public Transport connect(String host, int port, int connectTimeoutMillis)
                throws IOException {
            SocketChannel channel = SocketChannel.open(new InetSocketAddress(host, port));
            return new Transport() {
                @Override
                public int read(ByteBuffer into) throws IOException {
                    return channel.read(into);
                }

                @Override
                public int write(ByteBuffer from) throws IOException {
                    return channel.write(from);
                }

                @Override
                public boolean isOpen() {
                    return channel.isOpen();
                }

                @Override
                public void close() {
                    try {
                        channel.close();
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                }
            };
        }
    }

    private static ClassLoader before;
    private static URLClassLoader services;

    @BeforeAll
    static void offerIt(@TempDir Path directory) throws IOException {
        Path entry = directory.resolve("META-INF/services/" + TransportProvider.class.getName());
        Files.createDirectories(entry.getParent());
        Files.writeString(entry, Least.class.getName() + "\n");
        before = Thread.currentThread().getContextClassLoader();
        services = new URLClassLoader(new URL[] {directory.toUri().toURL()},
                LeastTransportTest.class.getClassLoader());
        Thread.currentThread().setContextClassLoader(services);
    }

    @AfterAll
    static void takeItBack() throws IOException {
        Thread.currentThread().setContextClassLoader(before);
        services.close();
    }

    static List<SessionResetTest.Db> databases() {
        return SessionResetTest.databases();
    }

    private static String url(SessionResetTest.Db db) {
        return SessionResetTest.url(db) + "&transport=least";
    }

    private static String ask(Connection c, String sql) throws SQLException {
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(sql)) {
            assertTrue(r.next());
            return r.getString(1);
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aConnectionIsAskedWithoutALimit(SessionResetTest.Db db) throws Exception {
        try (Connection c = DriverManager.getConnection(url(db))) {
            String session = ask(c, db.identity());
            assertTrue(c.isValid(5), "it answers, only the time cannot be limited");
            assertTrue(c.isValid(0));
            assertEquals(0, c.getNetworkTimeout());
            assertThrows(SQLFeatureNotSupportedException.class,
                    () -> c.setNetworkTimeout(Runnable::run, 5_000));
            c.setAutoCommit(false);
            assertEquals(session, ask(c, db.identity()));
            assertTrue(c.isValid(5), "in a transaction");
            c.rollback();
            c.setAutoCommit(true);
            try (Statement s = c.createStatement()) {
                s.setQueryTimeout(20);
                try (ResultSet r = s.executeQuery(db.identity())) {
                    assertTrue(r.next());
                    assertEquals(session, r.getString(1));
                }
            }
            assertFalse(c.isClosed());
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void thePoolKeepsItsConnection(SessionResetTest.Db db) throws Exception {
        PoolSettings settings = new PoolSettings();
        settings.setName("least");
        settings.setMaximumPoolSize(1);
        settings.setConnectionTimeout(Duration.ofSeconds(10));
        settings.setValidationBypassWindow(Duration.ZERO);
        try (SeclumePool pool = new SeclumePool(new SessionResetTest.UrlSource(url(db)), settings)) {
            String session = null;
            for (int i = 0; i < 4; i++) {
                try (Connection c = pool.getConnection()) {
                    String now = ask(c, db.identity());
                    if (session != null) {
                        SessionResetTest.assertSessionIdentity(db, session, now);
                    }
                    session = now;
                }
                Thread.sleep(20);
            }
        }
    }
}
