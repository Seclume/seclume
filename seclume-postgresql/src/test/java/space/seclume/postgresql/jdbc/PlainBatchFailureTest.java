package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

class PlainBatchFailureTest {
    @Test
    void theNextBatchDoesNotRepeatAnEarlierSuccessfulUpdate() throws SQLException {
        List<String> sent = new ArrayList<>();
        var statement = new PgStatement(new PgConnection(null, "test")) {
            @Override void checkOpen() { }

            @Override
            public long executeLargeUpdate(String sql) throws SQLException {
                sent.add(sql);
                if (sql.equals("second")) {
                    throw new SQLException("refused", "23505");
                }
                return 1;
            }
        };
        statement.addBatch("first");
        statement.addBatch("second");
        statement.addBatch("third");
        SQLException failure = assertThrows(SQLException.class, statement::executeBatch);
        statement.addBatch("fourth");
        assertArrayEquals(new long[] {1}, statement.executeLargeBatch());
        assertEquals(List.of("first", "second", "fourth"), sent);
        assertEquals("23505", failure.getSQLState());
    }
}
