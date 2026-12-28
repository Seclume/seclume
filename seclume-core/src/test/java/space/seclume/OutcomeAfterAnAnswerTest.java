package space.seclume;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;

import org.junit.jupiter.api.Test;

/** An answer that ends the session instead of the commit says nothing about the commit. */
class OutcomeAfterAnAnswerTest {

    private static final SQLException KILLED =
            new SQLException("Cannot continue the execution because the session is in the kill state.",
                    "S0001", 596);

    @Test
    void aCommitAnsweredByTheEndOfTheSessionIsUnknown() {
        SQLException unknown = TransactionResolutionUnknownException.duringCommit(KILLED, true);
        assertInstanceOf(TransactionResolutionUnknownException.class, unknown);
        assertEquals("08007", unknown.getSQLState());
        assertSame(KILLED, unknown.getCause());
        assertTrue(unknown.getMessage().contains("kill state"), unknown.getMessage());
    }

    @Test
    void theSameErrorAsAnAnswerToTheCommitStaysWhatItIs() {
        assertSame(KILLED, TransactionResolutionUnknownException.duringCommit(KILLED));
        assertSame(KILLED, TransactionResolutionUnknownException.duringCommit(KILLED, false));
    }

    @Test
    void inAutoCommitItHoldsForAWriteAndNotForARead() {
        assertInstanceOf(TransactionResolutionUnknownException.class,
                TransactionResolutionUnknownException.duringAutoCommit(KILLED, "delete from t", true));
        assertSame(KILLED,
                TransactionResolutionUnknownException.duringAutoCommit(KILLED, "select 1", true));
        assertSame(KILLED,
                TransactionResolutionUnknownException.duringAutoCommit(KILLED, "delete from t", false));
    }

    @Test
    void anAnswerWithoutAStateIsNoObstacle() {
        SQLException bare = new SQLException("gone");
        assertInstanceOf(TransactionResolutionUnknownException.class,
                TransactionResolutionUnknownException.duringAutoCommit(bare, null, true));
        assertInstanceOf(TransactionResolutionUnknownException.class,
                TransactionResolutionUnknownException.duringCommit(bare, true));
    }
}
