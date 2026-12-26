package space.seclume.internal.jdbc;

import java.sql.SQLException;
import java.util.BitSet;

/**
 * Which parameters of a statement were set. A null among the values is one the application
 * set; one it forgot was sent as NULL just the same, and stored.
 */
public final class Given {

    private final BitSet set = new BitSet();

    /** Nothing set yet. */
    public Given() {
    }

    /** The parameter with this 1-based index was set. */
    public void at(int index) {
        if (index > 0) {
            set.set(index - 1);
        }
    }

    /** Whether the parameter with this 1-based index was set. */
    public boolean has(int index) {
        return index > 0 && set.get(index - 1);
    }

    /** {@code clearParameters}. */
    public void clear() {
        set.clear();
    }

    /** Refuses to send {@code expected} parameters when one of them was never set. */
    public void all(int expected) throws SQLException {
        int first = set.nextClearBit(0);
        if (first < expected) {
            throw new SQLException("parameter " + (first + 1) + " of " + expected
                    + " was not set - setNull sends a NULL", "07001");
        }
    }
}
