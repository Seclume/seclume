package space.seclume.postgresql.jdbc;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

import space.seclume.internal.jdbc.LostCommit;
import space.seclume.postgresql.PgSession;
import space.seclume.postgresql.PgSession.TransactionId;

/**
 * What became of a COMMIT whose answer was lost, by the number of its transaction.
 *
 * <p>PostgreSQL keeps the outcome of every recent transaction and tells it to anybody who has
 * the number ({@code txid_status}). The number is known here before the COMMIT goes out: the
 * first statement of a transaction that writes carries the question for it, in the same round
 * trip - see {@link PgSession#transactionId}.
 *
 * <p>An answer is taken only where it is about this transaction:
 *
 * <ul>
 *   <li>The server is of the same cluster and on the <b>same timeline</b>. A replica that was
 *       promoted may lack the last transactions of the old primary, and gives their numbers out
 *       a second time: "committed" there can be somebody else's.</li>
 *   <li>A transaction <b>still open</b> whose session sits idle never got the COMMIT. Its session
 *       is ended, which settles it; otherwise it would stay open, with its locks, until the
 *       server missed the client.</li>
 *   <li>One that waits for a <b>synchronous replica</b> is left alone and waited for. Ended, it
 *       would count as committed without being on the replica.</li>
 * </ul>
 */
final class PgCommitOutcome implements LostCommit.Question {

    /** Opens a session exactly like this connection's. */
    @FunctionalInterface
    interface SessionOpener {
        PgSession open() throws SQLException;
    }

    private final TransactionId transaction;
    private final SessionOpener opener;

    PgCommitOutcome(TransactionId transaction, SessionOpener opener) {
        this.transaction = transaction;
        this.opener = opener;
    }

    @Override
    public LostCommit.Answer ask(long deadline) throws SQLException {
        try (PgConnection asking = new PgConnection(
                space.seclume.internal.Transports.within(deadline, opener::open),
                "commit outcome", 0);
             Statement statement = asking.createStatement()) {
            statement.setQueryTimeout(5);
            // Numbers and hex digits only, checked when they were read.
            String said = one(statement, "select case when pg_catalog.pg_is_in_recovery() "
                    + "then 'standby' "
                    + "when (select system_identifier from pg_catalog.pg_control_system()) <> "
                    + transaction.cluster() + " then 'elsewhere' "
                    + "when " + PgSession.TIMELINE + " <> '" + transaction.timeline()
                    + "' then 'promoted' "
                    + "else coalesce(pg_catalog.txid_status(" + transaction.number()
                    + "), 'forgotten') end");
            return switch (said) {
                case "committed" -> LostCommit.COMMITTED;
                case "aborted" -> LostCommit.NEVER;
                case "standby" -> LostCommit.later("only a standby answered");
                case "elsewhere" -> LostCommit.nobodyKnows("the second session reached another "
                        + "database");
                case "promoted" -> LostCommit.nobodyKnows("a replica has taken over since, and "
                        + "it cannot tell what of the old primary's last moments it lacks");
                case "in progress" -> {
                    endIfItNeverGotTheCommit(statement);
                    yield LostCommit.later("the transaction is still under way");
                }
                default -> LostCommit.nobodyKnows("the server no longer knows this transaction");
            };
        }
    }

    private void endIfItNeverGotTheCommit(Statement statement) {
        try {
            one(statement, "select count(pg_catalog.pg_terminate_backend(pid))::text "
                    + "from pg_catalog.pg_stat_activity where pid = " + transaction.process()
                    + " and state like 'idle in transaction%' and backend_xid = '"
                    + (transaction.number() & 0xffffffffL) + "'::pg_catalog.xid");
        } catch (SQLException mayNot) {
            // Then it is waited for, and stays unknown if that takes too long.
        }
    }

    private static String one(Statement statement, String sql) throws SQLException {
        try (ResultSet rows = statement.executeQuery(sql)) {
            return rows.next() ? String.valueOf(rows.getString(1)) : "";
        }
    }
}
