package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintWriter;
import java.sql.SQLException;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Logger;

import javax.sql.DataSource;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import io.r2dbc.spi.Connection;
import io.r2dbc.spi.ConnectionFactoryOptions;
import io.r2dbc.spi.R2dbcPermissionDeniedException;
import io.r2dbc.spi.Result;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * Connections from a DataSource, with the placeholders of the database named
 * or of the one each connection turns out to be on; a failed borrow as
 * R2DBC's exception; and the options of an R2DBC URL the provider takes or
 * refuses.
 */
@Timeout(60)
class ConnectionFactoryTest {

    private static final Duration WAIT = Duration.ofSeconds(30);

    /** Lends the fake's connection, through getConnection or - if ready - at once. */
    private static class Source implements DataSource {
        final FakeJdbc jdbc;
        final AtomicInteger borrowed = new AtomicInteger();
        volatile SQLException failure;

        Source(FakeJdbc jdbc) {
            this.jdbc = jdbc;
        }

        @Override
        public java.sql.Connection getConnection() throws SQLException {
            if (failure != null) {
                throw failure;
            }
            borrowed.incrementAndGet();
            return jdbc.connection();
        }

        @Override
        public java.sql.Connection getConnection(String user, String password) {
            throw new UnsupportedOperationException();
        }

        @Override
        public PrintWriter getLogWriter() {
            return null;
        }

        @Override
        public void setLogWriter(PrintWriter out) {
        }

        @Override
        public void setLoginTimeout(int seconds) {
        }

        @Override
        public int getLoginTimeout() {
            return 0;
        }

        @Override
        public Logger getParentLogger() {
            return Logger.getGlobal();
        }

        @Override
        public <T> T unwrap(Class<T> type) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean isWrapperFor(Class<?> type) {
            return false;
        }
    }

    /** A pool that has nothing ready: the borrow waits, through getConnection. */
    private static final class NothingReady extends Source implements space.seclume.ImmediateBorrow {
        final AtomicInteger asked = new AtomicInteger();

        NothingReady(FakeJdbc jdbc) {
            super(jdbc);
        }

        @Override
        public java.sql.Connection getConnectionIfReady() throws SQLException {
            asked.incrementAndGet();
            if (failure != null) {
                throw failure;
            }
            return null;
        }
    }

    @Test
    void aConnectionFromADataSourceSpeaksTheDatabaseNamed() {
        FakeJdbc jdbc = new FakeJdbc().answer(1L);
        jdbc.product = "something the name does not decide";
        Source source = new Source(jdbc);
        SeclumeConnectionFactory factory = SeclumeConnectionFactory.over(source, "sqlserver");
        assertEquals("Microsoft SQL Server", factory.getMetadata().getName());
        assertEquals("seclume", SeclumeConnectionFactory.over(source).getMetadata().getName());
        Connection connection = factory.create().block(WAIT);
        assertInstanceOf(SeclumeConnection.class, connection);
        Flux.from(connection.createStatement("delete from t where id = @id").bind("id", 1).execute())
                .concatMap(Result::getRowsUpdated).blockLast(WAIT);
        assertTrue(jdbc.calls.contains("prepare delete from t where id = ?"), jdbc.calls.toString());
        Mono.from(connection.close()).block(WAIT);
        assertTrue(jdbc.closed());
        assertEquals(1, source.borrowed.get());
    }

    @Test
    void withoutANameTheConnectionsOwnProductDecides() {
        FakeJdbc jdbc = new FakeJdbc().answer(1L);
        jdbc.product = "Oracle";
        Connection connection = SeclumeConnectionFactory.over(new Source(jdbc)).create().block(WAIT);
        Flux.from(connection.createStatement("delete from t where id = :id").bind("id", 1).execute())
                .concatMap(Result::getRowsUpdated).blockLast(WAIT);
        assertTrue(jdbc.calls.contains("prepare delete from t where id = ?"), jdbc.calls.toString());
        Mono.from(connection.close()).block(WAIT);
    }

    @Test
    void aProductWithoutPlaceholdersFailsTheBorrowAndClosesTheConnection() {
        FakeJdbc jdbc = new FakeJdbc();
        jdbc.product = "SQLite";
        StepVerifier.create(SeclumeConnectionFactory.over(new Source(jdbc)).create())
                .expectErrorSatisfies(failure -> {
                    assertInstanceOf(IllegalArgumentException.class, failure);
                    assertTrue(failure.getMessage().contains("SQLite"), failure.getMessage());
                })
                .verify(WAIT);
        assertTrue(jdbc.closed(), "the connection borrowed was not given back");
    }

    @Test
    void aFailedBorrowIsTheR2dbcExceptionOfItsState() {
        Source source = new Source(new FakeJdbc());
        source.failure = new SQLException("password authentication failed for user \"app\"", "28P01");
        StepVerifier.create(SeclumeConnectionFactory.over(source, "postgresql").create())
                .expectError(R2dbcPermissionDeniedException.class)
                .verify(WAIT);
    }

    @Test
    void aPoolWithNothingReadyIsWaitedFor() {
        FakeJdbc jdbc = new FakeJdbc();
        NothingReady source = new NothingReady(jdbc);
        Connection connection = SeclumeConnectionFactory.over(source, "postgresql").create().block(WAIT);
        assertEquals(1, source.asked.get(), "the pool was not asked for a ready connection first");
        assertEquals(1, source.borrowed.get());
        assertEquals("PostgreSQL", connection.getMetadata().getDatabaseProductName());
        Mono.from(connection.close()).block(WAIT);
    }

    @Test
    void aFailingReadyBorrowIsAnR2dbcException() {
        NothingReady source = new NothingReady(new FakeJdbc());
        source.failure = new SQLException("the pool is closed", "08003");
        StepVerifier.create(SeclumeConnectionFactory.over(source, "mysql").create())
                .expectError(io.r2dbc.spi.R2dbcNonTransientResourceException.class)
                .verify(WAIT);
        assertEquals(0, source.borrowed.get());
    }

    @Test
    void aMissingSourceOrContextIsRefused() {
        assertThrows(NullPointerException.class, () -> SeclumeConnectionFactory.over(null));
        assertThrows(NullPointerException.class, () -> SeclumeConnectionFactory.over(null, "mysql"));
        SeclumeConnectionFactory factory = SeclumeConnectionFactory.over(new Source(new FakeJdbc()));
        assertThrows(NullPointerException.class, () -> factory.withSessionContext(null));
        assertThrows(IllegalArgumentException.class,
                () -> SeclumeConnectionFactory.over(new Source(new FakeJdbc()), "db2"));
    }

    @Test
    void eachDatabasesNamesAreItsPlaceholders() {
        assertEquals(Placeholders.Dialect.POSTGRESQL, Placeholders.Dialect.of("PostgreSQL"));
        assertEquals(Placeholders.Dialect.POSTGRESQL, Placeholders.Dialect.of("postgres"));
        assertEquals(Placeholders.Dialect.MYSQL, Placeholders.Dialect.of("mysql"));
        assertEquals(Placeholders.Dialect.MYSQL, Placeholders.Dialect.of("mariadb"));
        assertEquals(Placeholders.Dialect.SQLSERVER, Placeholders.Dialect.of("sqlserver"));
        assertEquals(Placeholders.Dialect.SQLSERVER, Placeholders.Dialect.of("mssql"));
        assertEquals(Placeholders.Dialect.ORACLE, Placeholders.Dialect.of("oracle"));
        IllegalArgumentException unknown = assertThrows(IllegalArgumentException.class,
                () -> Placeholders.Dialect.of("db2"));
        assertTrue(unknown.getMessage().contains("'db2'"), unknown.getMessage());
    }

    @Test
    void aProductNameIsItsPlaceholders() {
        assertEquals(Placeholders.Dialect.POSTGRESQL, Placeholders.Dialect.ofProduct("PostgreSQL"));
        assertEquals(Placeholders.Dialect.POSTGRESQL, Placeholders.Dialect.ofProduct("CockroachDB"));
        assertEquals(Placeholders.Dialect.POSTGRESQL, Placeholders.Dialect.ofProduct("YugabyteDB"));
        assertEquals(Placeholders.Dialect.MYSQL, Placeholders.Dialect.ofProduct("MySQL"));
        assertEquals(Placeholders.Dialect.MYSQL, Placeholders.Dialect.ofProduct("MariaDB"));
        assertEquals(Placeholders.Dialect.SQLSERVER, Placeholders.Dialect.ofProduct("Microsoft SQL Server"));
        assertEquals(Placeholders.Dialect.ORACLE, Placeholders.Dialect.ofProduct("Oracle"));
        assertThrows(IllegalArgumentException.class, () -> Placeholders.Dialect.ofProduct(null));
        assertThrows(IllegalArgumentException.class, () -> Placeholders.Dialect.ofProduct("H2"));
    }

    // The provider: what an R2DBC URL's options become.

    private static ConnectionFactoryOptions.Builder options(String protocol) {
        return ConnectionFactoryOptions.builder()
                .option(ConnectionFactoryOptions.DRIVER, "seclume")
                .option(ConnectionFactoryOptions.PROTOCOL, protocol)
                .option(ConnectionFactoryOptions.HOST, "db.example.com");
    }

    @Test
    void sslOffIsTlsOffAndTheJdbcNameIsTheDriversOwn() {
        assertEquals("jdbc:seclume:sqlserver://db.example.com/?tls=off",
                SeclumeConnectionFactoryProvider.jdbcUrl(options("mssql")
                        .option(ConnectionFactoryOptions.SSL, false).build()));
        assertEquals("jdbc:seclume:postgresql://db.example.com/",
                SeclumeConnectionFactoryProvider.jdbcUrl(options("postgres")
                        .option(ConnectionFactoryOptions.SSL, true).build()),
                "ssl=true is the driver's default, not an option of its own");
        assertEquals("jdbc:seclume:mariadb://db.example.com/?tls=off",
                SeclumeConnectionFactoryProvider.jdbcUrl(ConnectionFactoryOptions.parse(
                        "r2dbc:seclume:mariadb://db.example.com?ssl=false")));
    }

    @Test
    void theOptionsOptionIsAppendedAsItIsAndTheOthersEncoded() {
        assertEquals("jdbc:seclume:oracle://db.example.com:1521/?user=app%40corp"
                        + "&service=orcl%2Fpdb&fetchSize=500&maxResultRows=10",
                SeclumeConnectionFactoryProvider.jdbcUrl(options("oracle")
                        .option(ConnectionFactoryOptions.PORT, 1521)
                        .option(ConnectionFactoryOptions.USER, "app@corp")
                        .option(io.r2dbc.spi.Option.valueOf("service"), "orcl/pdb")
                        .option(io.r2dbc.spi.Option.valueOf("options"), "fetchSize=500&maxResultRows=10")
                        .build()));
    }

    @Test
    void theOptionsOptionRefusesAControlCharacterOrAFragment() {
        assertThrows(IllegalArgumentException.class,
                () -> SeclumeConnectionFactoryProvider.checkedOptions("a=1#x"));
        assertThrows(IllegalArgumentException.class,
                () -> SeclumeConnectionFactoryProvider.checkedOptions("a=1\nb=2"));
        assertThrows(IllegalArgumentException.class,
                () -> SeclumeConnectionFactoryProvider.checkedOptions("client-cert=/tmp/x"));
        assertThrows(IllegalArgumentException.class,
                () -> SeclumeConnectionFactoryProvider.checkedOptions("PASSWORD"));
        assertEquals("a=1&&b", SeclumeConnectionFactoryProvider.checkedOptions("a=1&&b"),
                "an empty pair or one without a value is passed on");
    }

    @Test
    void aDatabaseWithoutASeclumeDriverIsRefused() {
        SeclumeConnectionFactoryProvider provider = new SeclumeConnectionFactoryProvider();
        assertEquals("seclume", provider.getDriver());
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> SeclumeConnectionFactoryProvider.jdbcUrl(options("db2").build()));
        assertTrue(refused.getMessage().contains("'db2'"), refused.getMessage());
        assertFalse(provider.supports(options("db2").build()));
        assertTrue(provider.supports(options("MySQL").build()), "the protocol's case does not matter");
        assertFalse(provider.supports(ConnectionFactoryOptions.builder()
                .option(ConnectionFactoryOptions.DRIVER, "seclume").build()), "no protocol");
        assertFalse(provider.supports(ConnectionFactoryOptions.builder()
                .option(ConnectionFactoryOptions.PROTOCOL, "mysql").build()), "no driver");
        assertThrows(IllegalStateException.class, () -> SeclumeConnectionFactoryProvider.jdbcUrl(
                ConnectionFactoryOptions.builder().option(ConnectionFactoryOptions.DRIVER, "seclume")
                        .option(ConnectionFactoryOptions.PROTOCOL, "mysql").build()),
                "no host");
    }
}
