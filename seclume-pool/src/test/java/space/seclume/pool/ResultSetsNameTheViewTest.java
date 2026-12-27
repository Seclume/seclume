package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;

import org.junit.jupiter.api.Test;

import space.seclume.Sensitive;

/**
 * A result set names the statement the borrower was handed, not the driver's. The driver's
 * statement of a cached prepared statement stays open in the connection's cache across the
 * return; reached through {@code ResultSet.getStatement()} and kept, it ran in the next
 * borrower's session and transaction, past the refusal the handed statements make after the
 * return.
 */
class ResultSetsNameTheViewTest {

    private static final String SQL = "select balance from account where tenant = ?";

    private static PoolSettings settings() {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(Duration.ofSeconds(2));
        return settings;
    }

    @Test
    void aNativeReaderStaysWithItsBorrowAndTheConnectionStaysInThePool() throws Exception {
        StubDataSource source = new StubDataSource();
        source.beforeReturn(connection -> connection.cacheable = true);
        try (SeclumePool pool = new SeclumePool(source, settings());
             var arena = java.lang.foreign.Arena.ofConfined()) {
            var target = arena.allocate(1);
            Sensitive kept;
            try (Connection handle = pool.getConnection();
                 PreparedStatement prepared = handle.prepareStatement(SQL)) {
                try (ResultSet rows = prepared.executeQuery()) {
                    kept = Sensitive.of(rows);
                    assertEquals(2, kept.length(2));
                    assertEquals(1, kept.readInto(1, target));
                    assertEquals(42, target.get(java.lang.foreign.ValueLayout.JAVA_BYTE, 0));
                    assertFalse(kept instanceof ResultSet, "the reader must not expose the driver");
                }
                assertThrows(SQLException.class, () -> kept.length(2));
            }
            try (Connection next = pool.getConnection()) {
                assertFalse(next.isClosed());
                assertEquals(1, source.handedOut().size());
                assertEquals("08003", assertThrows(SQLException.class, () -> kept.length(2)).getSQLState());
                assertEquals("08003", assertThrows(SQLException.class,
                        () -> kept.readInto(1, target)).getSQLState());
            }
        }
    }

    @Test
    void aStatementTakenFromACachedResultRefusesDuringTheNextBorrow() throws Exception {
        StubDataSource source = new StubDataSource();
        source.beforeReturn(connection -> connection.cacheable = true);
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            Statement kept;
            try (Connection handle = pool.getConnection();
                 PreparedStatement prepared = handle.prepareStatement(SQL);
                 ResultSet rows = prepared.executeQuery()) {
                kept = rows.getStatement();
                assertSame(prepared, kept, "the result named another statement than its own");
                assertSame(handle, kept.getConnection());
            }
            FakePreparedStatement behind = source.handedOut().getFirst().prepared.getFirst();
            try (Connection next = pool.getConnection();
                 PreparedStatement same = next.prepareStatement(SQL)) {
                assertEquals(1, source.handedOut().getFirst().prepared.size(),
                        "the cache did not hand the same statement on - the test proves nothing");
                SQLException refused = assertThrows(SQLException.class,
                        () -> ((PreparedStatement) kept).executeQuery());
                assertEquals("08003", refused.getSQLState());
                assertEquals(1, behind.executions.get(),
                        "the kept statement ran in the next borrower's session");
                assertNotSame(kept, same);
            }
        }
    }

    @Test
    void everyWayToAResultNamesTheHandedStatement() throws Exception {
        StubDataSource source = new StubDataSource();
        source.beforeReturn(connection -> connection.cacheable = true);
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            try (Connection handle = pool.getConnection();
                 PreparedStatement prepared = handle.prepareStatement(SQL)) {
                ResultSet first = prepared.executeQuery();
                assertSame(prepared, first.getStatement());
                assertSame(first, prepared.getResultSet(),
                        "the same result came back as two different objects");
                assertTrue(first.isWrapperFor(ResultSet.class));
                assertSame(first, first.unwrap(ResultSet.class));
            }
        }
    }
    /**
     * A result is a wrapper for what it is and for what the driver's result is, and for
     * nothing else. After the return it still unwraps to itself, but not to the driver's
     * result: that leads to the driver's statement and connection, the next borrower's.
     */
    @Test
    void aResultUnwrapsToTheDriversOnlyDuringTheBorrow() throws Exception {
        StubDataSource source = new StubDataSource();
        source.beforeReturn(connection -> connection.cacheable = true);
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            ResultSet kept;
            try (Connection handle = pool.getConnection();
                 PreparedStatement prepared = handle.prepareStatement(SQL);
                 ResultSet rows = prepared.executeQuery()) {
                assertTrue(rows.isWrapperFor(ResultSet.class));
                assertTrue(rows.isWrapperFor(FakePreparedStatement.VendorResult.class));
                assertFalse(rows.isWrapperFor(Runnable.class), "a wrapper for anything at all");
                kept = rows;
            }
            assertSame(kept, kept.unwrap(ResultSet.class), "its own type needs no driver object");
            SQLException refused = assertThrows(SQLException.class,
                    () -> kept.unwrap(FakePreparedStatement.VendorResult.class));
            assertEquals("08003", refused.getSQLState());
        }
    }
}
