package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;

import org.junit.jupiter.api.Test;

/**
 * A borrower that closes its connection and not its statements leaves nothing in the cache but
 * what the cache holds: it kept the defaults of each one, and with them the statement, for as
 * long as the connection lived (review, 31.12.2026).
 */
class ForgottenStatementsTest {

    /**
     * A driver that lists its open statements has them closed there, past the cache - which kept
     * the defaults of each, and with them the statement.
     */
    @Test
    void whatABorrowerForgotIsForgottenByTheCacheToo() throws SQLException {
        for (boolean lists : new boolean[] {true, false}) {
            PoolSettings settings = new PoolSettings();
            settings.setMaximumPoolSize(1);
            settings.setStatementCacheSize(2);
            StubDataSource source = new StubDataSource();
            source.beforeReturn(stub -> {
                stub.cacheable = true;
                stub.listsOpen = lists;
            });
            try (SeclumePool pool = new SeclumePool(source, settings)) {
                for (int i = 0; i < 100; i++) {
                    try (Connection connection = pool.getConnection()) {
                        returnWithOpenStatement(pool, connection, "select " + i % 5);
                    }
                }
                StatementCache cache = pool.entries.getFirst().statements(2);
                assertTrue(cache.size() > 0, "it keeps what was closed properly");
                assertEquals(cache.size(), cache.known(), "it knows more statements than it holds");
                assertTrue(cache.known() <= 2, "of 200 statements it still knows " + cache.known());
                // What it kept is still good for the next one: its defaults were not forgotten.
                try (Connection connection = pool.getConnection()) {
                    int before = source.handedOut().get(0).prepared.size();
                    for (int attempt = 0; attempt < 2; attempt++) {
                        try (PreparedStatement reused = connection.prepareStatement("select 'kept'")) {
                            assertNotNull(reused);
                        }
                    }
                    assertEquals(before, source.handedOut().get(0).prepared.size());
                }
            }
        }
    }

    private static void returnWithOpenStatement(SeclumePool pool, Connection connection, String sql)
            throws SQLException {
        try (PreparedStatement forgotten = connection.prepareStatement(sql)) {
            try (PreparedStatement closed = connection.prepareStatement("select 'kept'")) {
                closed.getMaxRows();
            }
            // Check the cache before the test's own cleanup can discard the forgotten statement.
            connection.close();
            assertTrue(forgotten.isClosed());
            StatementCache cache = pool.entries.getFirst().statements(2);
            assertEquals(cache.size(), cache.known(), "return must forget uncached statements");
        }
    }
}
