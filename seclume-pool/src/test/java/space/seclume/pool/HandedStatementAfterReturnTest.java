package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * A statement kept past the return of its connection, over a driver that cannot list its
 * open statements (any driver but seclume's). It ran on the driver's connection, which by
 * then was the next borrower's: in their transaction, with their context. Now it refuses,
 * and the pool closed it at the return.
 */
class HandedStatementAfterReturnTest {

    private static PoolSettings settings() {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(Duration.ofSeconds(2));
        return settings;
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 64})
    void aStatementKeptPastTheReturnIsRefusedDuringTheNextBorrow(int capacity) throws Exception {
        PoolSettings config = settings();
        config.setStatementCacheSize(capacity);
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, config)) {
            PreparedStatement kept;
            Connection first;
            try (Connection handle = pool.getConnection()) {
                first = ((PooledConnection) handle).delegate();
                kept = handle.prepareStatement("update ledger set owner = ?");
                assertFalse(kept.execute(), "usable during the borrow");
            }
            StubDataSource.StubStatement behind =
                    source.handedOut().get(0).statementsHandedOut.get(0);
            assertTrue(behind.closed.get(), "the pool did not close what the borrow left open");
            try (Connection next = pool.getConnection()) {
                assertSame(first, ((PooledConnection) next).delegate(),
                        "a pool of one lends the same connection");
                SQLException refused = assertThrows(SQLException.class, kept::execute);
                assertEquals("08003", refused.getSQLState());
                assertThrows(SQLException.class, () -> kept.setString(1, "someone else"));
                assertTrue(kept.getConnection().isClosed());
                assertTrue(kept.isClosed());
            }
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 64})
    void jdbcUnwrapKeepsTheBorrowGuardAndAllowsReuse(int capacity) throws Exception {
        PoolSettings config = settings();
        config.setStatementCacheSize(capacity);
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, config)) {
            PreparedStatement retained;
            try (Connection handle = pool.getConnection();
                 Statement plain = handle.createStatement();
                 PreparedStatement prepared = handle.prepareStatement("select 1");
                 var call = handle.prepareCall("{call example()}")) {
                for (Statement statement : java.util.List.of(plain, prepared, call)) {
                    assertTrue(statement.isWrapperFor(Statement.class));
                    assertSame(statement, statement.unwrap(Statement.class));
                    assertThrows(SQLException.class, () -> statement.unwrap(Runnable.class));
                }
                assertSame(call, call.unwrap(java.sql.CallableStatement.class));
                retained = prepared.unwrap(PreparedStatement.class);
                assertSame(prepared, retained);
            }
            try (Connection next = pool.getConnection()) {
                assertFalse(next.isClosed());
                assertEquals(1, source.openedCount());
                assertEquals("08003", assertThrows(SQLException.class, retained::execute).getSQLState());
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"plain", "prepared", "cached", "callable"})
    void exposingAVendorStatementRetiresItsConnection(String kind) throws Exception {
        PoolSettings config = settings();
        config.setStatementCacheSize(kind.equals("cached") ? 64 : 0);
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, config)) {
            Connection first;
            try (Connection handle = pool.getConnection()) {
                first = ((PooledConnection) handle).delegate();
                if (kind.equals("plain")) {
                    try (Statement statement = handle.createStatement()) {
                        exposeVendorStatement(source, statement);
                    }
                } else if (kind.equals("callable")) {
                    try (Statement statement = handle.prepareCall("{call example()}")) {
                        exposeVendorStatement(source, statement);
                    }
                } else {
                    try (Statement statement = handle.prepareStatement("select 1")) {
                        exposeVendorStatement(source, statement);
                    }
                }
            }
            try (Connection next = pool.getConnection()) {
                assertNotSame(first, ((PooledConnection) next).delegate());
            }
        }
    }

    private static void exposeVendorStatement(StubDataSource source, Statement statement) throws SQLException {
        assertTrue(statement.isWrapperFor(StubDataSource.VendorStatement.class));
        assertSame(source.handedOut().getFirst().statementsHandedOut.getFirst().proxy,
                statement.unwrap(StubDataSource.VendorStatement.class));
    }

    @Test
    void aStatementClosedByTheBorrowerIsNotAProblem() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            try (Connection handle = pool.getConnection();
                 Statement statement = handle.createStatement()) {
                assertFalse(statement.execute("select 1"));
            }
            try (Connection next = pool.getConnection();
                 Statement statement = next.createStatement()) {
                assertFalse(statement.execute("select 1"));
            }
            assertEquals(1, source.openedCount(), "the connection was lent again");
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 64})
    void aFailedStatementCloseRetiresTheConnection(int capacity) throws Exception {
        PoolSettings config = settings();
        config.setStatementCacheSize(capacity);
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, config)) {
            StubDataSource.StubConnection first;
            PreparedStatement forgotten;
            try (Connection handle = pool.getConnection()) {
                forgotten = handle.prepareStatement("select 1");
                first = source.handedOut().getFirst();
                first.statementsHandedOut.getFirst().failClose = true;
            }
            try (forgotten) {
                first.statementsHandedOut.getFirst().failClose = false;
                try (Connection next = pool.getConnection()) {
                    assertNotSame(first.proxy, ((PooledConnection) next).delegate());
                    assertTrue(first.closed.get());
                }
            }
        }
    }

    /**
     * More statements still open than the pool keeps a list of: not all of them can be
     * closed, so the connection is not lent again.
     */
    @Test
    void aBorrowThatHandedOutTooManyToTrackIsNotLentAgain() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            Connection handle = pool.getConnection();
            Connection first = ((PooledConnection) handle).delegate();
            try {
                withOpenStatements(handle, 65, last -> {
                    handle.close();                      // given back with all 65 open
                    try (Connection next = pool.getConnection()) {
                        assertNotSame(first, ((PooledConnection) next).delegate());
                        assertThrows(SQLException.class, () -> last.execute("select 1"));
                    }
                });
            } finally {
                handle.close();                          // given back already: nothing happens
            }
        }
    }

    /** What runs while statements are open. */
    private interface WhileOpen {
        void run(Statement last) throws Exception;
    }

    /** Opens {@code count} statements, runs {@code then} with all of them open, and closes them. */
    private static void withOpenStatements(Connection handle, int count, WhileOpen then)
            throws Exception {
        try (Statement statement = handle.createStatement()) {
            if (count > 1) {
                withOpenStatements(handle, count - 1, then);
            } else {
                then.run(statement);
            }
        }
    }

    /**
     * Whether the statements handed out are closed by now is asked once 64 are listed, not
     * at each new one: a call on every earlier statement for each new one was a cost every
     * request paid, growing with the statements it ran.
     */
    @Test
    void theDriverIsNotAskedAboutEarlierStatementsAtEachNewOne() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings());
             Connection handle = pool.getConnection()) {
            for (int i = 0; i < 63; i++) {
                try (Statement statement = handle.createStatement()) {
                    assertNotNull(statement);
                }
            }
            assertEquals(63, source.handedOut().getFirst().statements.get());
            int asked = source.handedOut().getFirst().statementsHandedOut.stream()
                    .mapToInt(statement -> statement.closedAsked.get()).sum();
            assertEquals(0, asked, "the driver was asked about the earlier statements");
        }
    }

    /**
     * A request that runs a hundred statements and closes each - a JPA transaction - is no
     * reason to close its connection: only statements still open count towards the limit.
     */
    @Test
    void manyStatementsEachClosedDoNotRetireTheConnection() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            Connection first;
            Statement left;
            try (Connection handle = pool.getConnection()) {
                first = ((PooledConnection) handle).delegate();
                for (int i = 0; i < 100; i++) {
                    try (Statement tracked = handle.createStatement()) {
                        assertFalse(tracked.isClosed());
                    }
                }
                left = handle.createStatement();         // one forgotten: closed at the return
            }
            assertTrue(left.isClosed(), "the pool did not close the statement left open");
            try (Connection next = pool.getConnection()) {
                assertSame(first, ((PooledConnection) next).delegate(),
                        "a borrow of many closed statements cost a new login");
            }
            assertEquals(1, source.openedCount());
        }
    }
}
