package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.SQLException;
import java.sql.Statement;

import org.junit.jupiter.api.Test;

class LargeStatementCountTest {
    @Test
    void keyOptionsDoNotNarrowTheUpdateCount() throws SQLException {
        long count = 1L + Integer.MAX_VALUE;
        // No session behind the connection: only the statement is closed.
        try (var statement = new TdsStatement(new TdsConnection(null, "test")) {
            @Override public long executeLargeUpdate(String sql) { return count; }
        }) {
            assertEquals(count, statement.executeLargeUpdate("update t set n = 1", Statement.NO_GENERATED_KEYS));
            assertEquals(count, statement.executeLargeUpdate("update t set n = 1", new int[] {1}));
            assertEquals(count, statement.executeLargeUpdate("update t set n = 1", new String[] {"id"}));
            assertEquals(Integer.MAX_VALUE, statement.executeUpdate("update t set n = 1"));
        }
    }

    @Test
    void preparedStatementsStillRejectReplacementSql() throws SQLException {
        try (var prepared = new TdsPreparedStatement(new TdsConnection(null, "test"), "select ?", false)) {
            assertThrows(SQLException.class, () -> prepared.executeLargeUpdate("other", Statement.NO_GENERATED_KEYS));
            assertThrows(SQLException.class, () -> prepared.executeLargeUpdate("other"));
        }
    }
}
