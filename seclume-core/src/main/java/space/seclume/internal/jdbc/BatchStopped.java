package space.seclume.internal.jdbc;

import java.sql.BatchUpdateException;
import java.sql.SQLException;
import java.sql.SQLNonTransientConnectionException;
import java.util.Arrays;

/** What a batch of statement texts that stopped at a refused one throws. */
public final class BatchStopped {

    private BatchStopped() {
    }

    /**
     * The failure with the counts of the statements ahead of it. A lost connection stays what
     * it is: whether the statement ran is then unknown, and its own type says so.
     *
     * @param counts one per statement of the batch
     * @param ran how many of them have run
     */
    public static SQLException at(int ran, long[] counts, SQLException failure) {
        if (failure instanceof SQLNonTransientConnectionException
                || failure instanceof BatchUpdateException) {
            return failure;
        }
        return new BatchUpdateException(failure.getMessage(), failure.getSQLState(),
                failure.getErrorCode(), Arrays.copyOf(counts, ran), failure);
    }
}
