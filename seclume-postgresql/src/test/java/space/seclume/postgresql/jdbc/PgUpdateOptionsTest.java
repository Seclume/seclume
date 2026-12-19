package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.SQLException;
import java.sql.Statement;

import org.junit.jupiter.api.Test;

class PgUpdateOptionsTest {
    private static final String UPDATE = "update t set n = 1";

    /** Feed a second command tag through the real update count parser. */
    private static final class RecordingStatement extends PgStatement {
        private String sent;

        RecordingStatement() {
            super(new PgConnection(null, "test"));
        }

        @Override void checkOpen() { }

        @Override
        public long executeLargeUpdate(String sql) throws SQLException {
            execute(sql);
            return getLargeUpdateCount();
        }

        @Override
        public boolean execute(String sql) throws SQLException {
            sent = sql;
            completed("UPDATE 0");
            completed("UPDATE 2147483648");
            return getMoreResults();
        }
    }

    @Test
    void largeUpdatesKeepAllBitsAndSmallOnesSaturate() throws SQLException {
        long count = 1L + Integer.MAX_VALUE;
        assertEquals(count, new RecordingStatement().executeLargeUpdate(UPDATE, Statement.NO_GENERATED_KEYS));
        assertEquals(count, new RecordingStatement().executeLargeUpdate(UPDATE, Statement.RETURN_GENERATED_KEYS));
        assertEquals(count, new RecordingStatement().executeLargeUpdate(UPDATE, new int[] {1}));
        assertEquals(count, new RecordingStatement().executeLargeUpdate(UPDATE, new String[] {"id"}));
        assertEquals(Integer.MAX_VALUE, new RecordingStatement().executeUpdate(UPDATE, Statement.NO_GENERATED_KEYS));
    }

    @Test
    void bothUpdateMethodsRequestOnlyTheNamedColumns() throws SQLException {
        var statement = new RecordingStatement();
        String[] columns = {"id", "order number"};
        String expected = UPDATE + " returning \"id\", \"order number\"";
        statement.executeUpdate(UPDATE, columns);
        assertEquals(expected, statement.sent);
        var large = new RecordingStatement();
        large.executeLargeUpdate(UPDATE, columns);
        assertEquals(expected, large.sent);
    }

    @Test
    void preparedStatementsRejectReplacementSqlBeforeUsingTheSession() throws SQLException {
        var prepared = new PgPreparedStatement(new PgConnection(null, "test"), "select ?", "test", null);
        assertThrows(SQLException.class, () -> prepared.executeLargeUpdate(UPDATE));
        assertThrows(SQLException.class, () -> prepared.executeLargeUpdate(UPDATE, Statement.NO_GENERATED_KEYS));
    }
}
