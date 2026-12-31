package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.*;

import java.sql.SQLException;
import java.time.Duration;

import io.r2dbc.spi.Option;
import io.r2dbc.spi.R2dbcException;
import io.r2dbc.spi.TransactionDefinition;
import io.r2dbc.spi.ValidationDepth;
import org.junit.jupiter.api.Test;

class FailedRestoreTest {
    @Test
    void failedRestoreCannotLeakReadOnlyIntoTheNextTransaction() throws SQLException {
        var jdbc = new FakeJdbc();
        var c = new SeclumeConnection(jdbc.connection(), new Lane(), Placeholders.Dialect.POSTGRESQL);
        var timeout = Duration.ofSeconds(5);
        try {
            c.beginTransaction(new TransactionDefinition() {
                @Override
                @SuppressWarnings("unchecked")
                public <T> T getAttribute(Option<T> key) {
                    return READ_ONLY.equals(key) ? (T) Boolean.TRUE : null;
                }
            }).block(timeout);
            jdbc.failOnce.put("setReadOnly false", new SQLException("restore", "HY000"));
            try {
                c.commitTransaction().block(timeout);
            } catch (R2dbcException cleanupFailure) {
                // Both a successful retry of cleanup and invalidating the connection are valid.
            }
            assertTrue(jdbc.calls.contains("commit"), jdbc.calls.toString());
            if (Boolean.TRUE.equals(c.validate(ValidationDepth.LOCAL).block(timeout))) {
                c.beginTransaction().block(timeout);
                boolean actual = jdbc.readOnly;
                c.rollbackTransaction().block(timeout);
                assertFalse(actual, jdbc.calls.toString());
            }
        } finally {
            c.close().block(timeout);
        }
    }
}
