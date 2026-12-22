package space.seclume.oracle.jdbc;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLTransactionRollbackException;
import java.sql.Statement;

import space.seclume.TransactionResolutionUnknownException;

/**
 * What became of a COMMIT whose answer was lost - asked of the server with
 * Oracle's Transaction Guard, not guessed.
 *
 * <p>A service created with {@code COMMIT_OUTCOME = TRUE} hands out the
 * logical id of every transaction before it starts (see TtcLtxid in the net
 * package). When the connection breaks before a COMMIT is answered, a second
 * session - opened exactly as the first, the same hosts, trust and transport -
 * calls {@code DBMS_APP_CONT.GET_LTXID_OUTCOME} with that id. Oracle's answer
 * is final in both directions: a transaction it reports as not committed is
 * <b>blocked</b> from committing later, so running it again cannot do the work
 * twice.
 *
 * <ul>
 *   <li><b>committed</b>: the commit returns, as it would have with the
 *       answer;</li>
 *   <li><b>not committed</b>: a {@link SQLTransactionRollbackException}
 *       (40000) - nothing of it was applied, and running it again is safe.</li>
 * </ul>
 *
 * <p>Everything else stays {@link TransactionResolutionUnknownException}, with
 * the reason added: a service without {@code COMMIT_OUTCOME} (no id was ever
 * handed out, and nothing is asked), a user without {@code EXECUTE} on
 * {@code DBMS_APP_CONT}, no second session, or a second session that reached
 * another database - bytes 4 to 7 of the id name the one it belongs to, and
 * the question is asked only where that is the database answering.
 */
final class CommitOutcome {

    /** The id is 56 bytes today; hex digits only, and not without bound. */
    private static final int MOST_HEX = 256;

    private CommitOutcome() {
    }

    /** Returns when the commit is known to have applied, throws otherwise. */
    static void settle(SQLException unknown, SQLException failure, String ltxid,
                       OraConnection.SessionOpener asker) throws SQLException {
        if (!hex(ltxid) || ltxid.length() < 16) {
            throw unknown;
        }
        String database = Long.toString(databaseId(ltxid));
        String said;
        try (OraConnection asking = new OraConnection(asker.open(), "commit outcome");
             Statement statement = asking.createStatement()) {
            // Both values are checked above: hex digits and a decimal number.
            // nosemgrep: java.lang.security.audit.formatted-sql-string.formatted-sql-string
            statement.execute("declare c boolean; u boolean; v varchar2(16); "
                    + "r sys_refcursor; begin "
                    + "if sys_context('USERENV', 'CON_DBID') = '" + database + "' then "
                    + "sys.dbms_app_cont.get_ltxid_outcome(hextoraw('" + ltxid + "'), c, u); "
                    + "v := case when c then 'committed' else 'uncommitted' end; "
                    + "else v := 'elsewhere'; end if; "
                    + "open r for select v from dual; dbms_sql.return_result(r); end;");
            said = null;
            if (statement.getMoreResults()) {
                try (ResultSet rows = statement.getResultSet()) {
                    if (rows.next()) {
                        said = rows.getString(1);
                    }
                }
            }
        } catch (SQLException cannotAsk) {
            String why = cannotAsk.getErrorCode() == 6550
                    && String.valueOf(cannotAsk.getMessage()).contains("DBMS_APP_CONT")
                    ? "this user may not ask - GRANT EXECUTE ON DBMS_APP_CONT would let the "
                            + "driver find out"
                    : cannotAsk.getErrorCode() != 0
                            ? "the server refused the question (ORA-" + String.format(
                                    java.util.Locale.ROOT, "%05d", cannotAsk.getErrorCode()) + ")"
                            : "no second session could ask the server";
            throw annotated(unknown, failure, why);
        } catch (RuntimeException cannotAsk) {
            throw annotated(unknown, failure, "no second session could ask the server");
        }
        if ("committed".equals(said)) {
            return;
        }
        if ("uncommitted".equals(said)) {
            throw new SQLTransactionRollbackException("the connection was lost during COMMIT, "
                    + "and the server says the transaction did not commit - and now never will: "
                    + "nothing of it was applied, so it can be run again", "40000", failure);
        }
        throw annotated(unknown, failure, "elsewhere".equals(said)
                ? "the second session reached another database"
                : "the server gave no answer");
    }

    /** Bytes 4 to 7 of the id, little-endian and unsigned - of an id that hex() accepted. */
    private static long databaseId(String ltxid) {
        long id = 0;
        for (int at = 14; at >= 8; at -= 2) {
            id = id << 8 | Character.digit(ltxid.charAt(at), 16) << 4
                    | Character.digit(ltxid.charAt(at + 1), 16);
        }
        return id;
    }

    private static boolean hex(String text) {
        if (text == null || text.isEmpty() || text.length() > MOST_HEX || text.length() % 2 != 0) {
            return false;
        }
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) {
                return false;
            }
        }
        return true;
    }

    private static SQLException annotated(SQLException unknown, SQLException failure, String why) {
        return new TransactionResolutionUnknownException(unknown.getMessage()
                + " (asked afterwards: " + why + ")", failure);
    }
}
