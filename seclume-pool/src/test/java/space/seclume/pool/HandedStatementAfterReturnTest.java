package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
     * More statements than the pool keeps a list of: not all of them can be closed, so the
     * connection is not lent again.
     */
    @Test
    void aBorrowThatHandedOutTooManyToTrackIsNotLentAgain() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            var retained = new java.util.ArrayList<Statement>();
            try {
                Connection first;
                try (Connection handle = pool.getConnection()) {
                    first = ((PooledConnection) handle).delegate();
                    for (int i = 0; i < 70; i++) {
                        retained.add(handle.createStatement());
                    }
                }
                try (Connection next = pool.getConnection()) {
                    assertNotSame(first, ((PooledConnection) next).delegate());
                }
            } finally {
                for (Statement statement : retained) {
                    statement.close();
                }
            }
        }
    }
}
