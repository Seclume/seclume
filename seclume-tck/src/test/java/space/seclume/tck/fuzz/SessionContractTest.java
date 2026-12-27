package space.seclume.tck.fuzz;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.sql.SQLException;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.tck.fuzz.SessionContract.Ending;

/** The contract's own control: what a session may say of itself after a failure. */
@Timeout(60)
class SessionContractTest {

    private static Ending after(SQLException failure, boolean open) {
        return SessionContract.against(() -> {
            throw failure;
        }, () -> open).ending();
    }

    private static SQLException refusal(String state) {
        return new SQLException("no", state);
    }

    /** The server's reason, thrown because the stream ended behind it. */
    private static SQLException lastWord(String state) {
        SQLException said = refusal(state);
        said.addSuppressed(new IOException("the server closed the connection"));
        return said;
    }

    @Test
    void aRefusedStatementLeavesTheSessionOpen() {
        assertEquals(Ending.REFUSED, after(refusal("42601"), true));
        assertEquals(Ending.BREACHED, after(refusal("42601"), false));
    }

    @Test
    void aBrokenConnectionClosesTheSession() {
        assertEquals(Ending.REFUSED, after(refusal("08006"), false));
        assertEquals(Ending.BREACHED, after(refusal("08006"), true));
    }

    @Test
    void theServersLastWordClosesTheSessionWhateverItsState() {
        for (String state : new String[] {"57P01", "XX000", null}) {
            assertEquals(Ending.REFUSED, after(lastWord(state), false), state);
            assertEquals(Ending.BREACHED, after(lastWord(state), true), state);
        }
    }

    /** Only the end of the stream counts, not any failure on the way out. */
    @Test
    void anotherSuppressedFailureIsNoEndOfTheConnection() {
        SQLException refused = refusal("42601");
        refused.addSuppressed(new SQLException("the rollback failed", "25P02"));
        assertEquals(Ending.BREACHED, after(refused, false));
    }
}
