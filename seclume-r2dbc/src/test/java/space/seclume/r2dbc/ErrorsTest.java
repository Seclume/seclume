package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.sql.SQLException;
import java.sql.SQLTimeoutException;
import java.sql.SQLTransientConnectionException;

import org.junit.jupiter.api.Test;

import io.r2dbc.spi.R2dbcBadGrammarException;
import io.r2dbc.spi.R2dbcDataIntegrityViolationException;
import io.r2dbc.spi.R2dbcException;
import io.r2dbc.spi.R2dbcNonTransientResourceException;
import io.r2dbc.spi.R2dbcPermissionDeniedException;
import io.r2dbc.spi.R2dbcRollbackException;
import io.r2dbc.spi.R2dbcTimeoutException;
import io.r2dbc.spi.R2dbcTransientResourceException;

/**
 * A JDBC failure reaches the subscriber as the R2DBC exception its SQLSTATE
 * class stands for - what Spring's translation and an application's
 * onErrorResume look at - with the message, the state and the vendor code
 * as the database gave them.
 */
class ErrorsTest {

    private static R2dbcException translated(SQLException failure) {
        R2dbcException translated = assertInstanceOf(R2dbcException.class, Errors.translate(failure));
        assertEquals(failure.getMessage(), translated.getMessage());
        assertEquals(failure.getSQLState(), translated.getSqlState());
        assertEquals(failure.getErrorCode(), translated.getErrorCode());
        assertSame(failure, translated.getCause());
        return translated;
    }

    @Test
    void eachSqlStateClassIsItsR2dbcException() {
        assertInstanceOf(R2dbcDataIntegrityViolationException.class,
                translated(new SQLException("duplicate key", "23505", 0)));
        assertInstanceOf(R2dbcBadGrammarException.class,
                translated(new SQLException("relation does not exist", "42P01", 0)));
        assertInstanceOf(R2dbcBadGrammarException.class,
                translated(new SQLException("Invalid object name 't'", "S0002", 208)));
        assertInstanceOf(R2dbcPermissionDeniedException.class,
                translated(new SQLException("password authentication failed", "28P01", 0)));
        assertInstanceOf(R2dbcRollbackException.class,
                translated(new SQLException("could not serialize access", "40001", 0)));
        assertInstanceOf(R2dbcNonTransientResourceException.class,
                translated(new SQLException("connection refused", "08001", 0)));
        assertInstanceOf(R2dbcNonTransientResourceException.class,
                translated(new SQLException("division by zero", "22012", 1476)));
    }

    @Test
    void aTransientFailureStaysTransient() {
        assertInstanceOf(R2dbcTransientResourceException.class,
                translated(new SQLTransientConnectionException("connection reset", "08006", 0)));
        assertInstanceOf(R2dbcTransientResourceException.class,
                translated(new java.sql.SQLTransientException("lock not available", "55P03", 0)));
    }

    @Test
    void aTimeoutOrACancelledQueryIsATimeout() {
        assertInstanceOf(R2dbcTimeoutException.class,
                translated(new SQLTimeoutException("query timed out", "HYT00", 0)));
        assertInstanceOf(R2dbcTimeoutException.class,
                translated(new SQLException("canceling statement due to user request", "57014", 0)));
        // The timeout wins over the state's class.
        assertInstanceOf(R2dbcTimeoutException.class,
                translated(new SQLTimeoutException("timed out", "23000", 0)));
    }

    @Test
    void aFailureWithoutAStateIsNonTransient() {
        assertInstanceOf(R2dbcNonTransientResourceException.class,
                translated(new SQLException("no state at all")));
        assertInstanceOf(R2dbcNonTransientResourceException.class,
                translated(new SQLException("a state too short", "2")));
    }

    @Test
    void whatIsNotAnSqlExceptionGoesThroughAsItIs() {
        IllegalStateException failure = new IllegalStateException("not JDBC's");
        assertSame(failure, Errors.translate(failure));
        R2dbcException already = new R2dbcBadGrammarException("already R2DBC's");
        assertSame(already, Errors.translate(already));
    }
}
