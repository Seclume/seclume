package space.seclume.postgresql.jdbc;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

import javax.transaction.xa.XAException;
import javax.transaction.xa.Xid;

import space.seclume.internal.jdbc.AbstractXaResource;
import space.seclume.internal.jdbc.XidText;

/**
 * Two-phase commit for PostgreSQL.
 *
 * <p>PostgreSQL does this in SQL and not in the protocol:
 * {@code PREPARE TRANSACTION 'name'} writes the open transaction to disk under
 * a name and ends it on this connection; {@code COMMIT PREPARED 'name'} or
 * {@code ROLLBACK PREPARED 'name'} finishes it later - from any connection,
 * and after a crash of the application, which is the whole point of the
 * exercise.
 *
 * <p>The name is the {@link Xid} in text; see {@link XidText} for why it is
 * hexadecimal.
 *
 * <p><b>One thing has to be set on the server:</b> {@code max_prepared_
 * transactions} is zero by default, and with it {@code PREPARE TRANSACTION}
 * fails. That is not this driver's doing, and the error says so plainly rather
 * than hiding behind a bare {@code XAER_RMERR}.
 */
final class PgXaResource extends AbstractXaResource {

    private final PgConnection session;

    PgXaResource(PgConnection session) {
        super(session);
        this.session = session;
    }

    @Override
    protected void begin(Xid xid) throws SQLException {
        // PREPARE TRANSACTION requires fewer than 200 bytes. XidText is ASCII.
        if (XidText.of(xid).length() >= 200) {
            throw new Refused(XAException.XAER_INVAL,
                    "PostgreSQL requires a transaction name shorter than 200 bytes");
        }
        disableAutoCommit();
    }

    /** The same transaction is still open: there is nothing to take up. */
    @Override
    protected void rejoin(Xid xid, int flags) {
    }

    /**
     * Rolls back a transaction the server has given up, and says so. PostgreSQL answers
     * {@code COMMIT} and {@code PREPARE TRANSACTION} in one with {@code ROLLBACK} and without
     * an error: taken for done, the other databases' branches were committed, and this was not.
     */
    private void refuseIfFailed() throws SQLException {
        if (session.session().transactionStatus() == 'E') {
            leave();
            throw new Refused(XAException.XA_RBROLLBACK, "a statement of the transaction had "
                    + "failed, so the server rolled it back");
        }
    }

    /** The last statement of the transaction: refused - by a deferred constraint - it is over. */
    private void decide(Decision last) throws SQLException {
        try {
            last.send();
        } catch (SQLException refused) {
            if (session.session().isOpen()) {
                leave();
            }
            throw refused;
        }
    }

    private interface Decision {
        void send() throws SQLException;
    }

    /** Out of the branch, whatever became of it. */
    private void leave() throws SQLException {
        if (session.session().transactionStatus() != 'I') {
            session.rollback();
        }
        restoreAutoCommit();
        // PREPARE ends the server transaction without going through JDBC
        // commit() or rollback(). Manual mode still needs its next BEGIN.
        if (!session.getAutoCommit() && session.session().transactionStatus() == 'I') {
            session.session().queueBegin();
        }
    }

    @Override
    protected void finish(Xid xid) {
        // Nothing: the transaction stays open on this connection until prepare
        // or rollback. PostgreSQL has no notion of suspending one.
    }

    @Override
    protected void prepareBranch(Xid xid) throws SQLException {
        refuseIfFailed();
        decide(() -> run("prepare transaction " + quoted(XidText.of(xid))));
        boolean prepared = !"ROLLBACK".equals(session.session().lastCommandTag());
        leave();
        if (!prepared) {
            throw new Refused(XAException.XA_RBROLLBACK, "the server rolled the transaction "
                    + "back instead of preparing it");
        }
    }

    @Override
    protected void commitOnePhase(Xid xid) throws SQLException {
        refuseIfFailed();
        decide(session::commit);
        restoreAutoCommit();
    }

    @Override
    protected void commitPrepared(Xid xid) throws SQLException {
        finishPrepared("commit prepared ", xid);
    }

    @Override
    protected void rollbackBranch(Xid xid, boolean open) throws SQLException {
        if (open) {
            leave();
            return;
        }
        finishPrepared("rollback prepared ", xid);
    }

    /** A prepared transaction must be finished outside the next local one. */
    private void finishPrepared(String command, Xid xid) throws SQLException {
        session.session().aheadOfTransaction(() -> {
            run(command + quoted(XidText.of(xid)));
            return null;
        });
    }

    @Override
    protected Xid[] scan() throws SQLException {
        return session.session().aheadOfTransaction(this::preparedTransactions);
    }

    private Xid[] preparedTransactions() throws SQLException {
        List<Xid> found = new ArrayList<>();
        try (Statement statement = session.createStatement();
             ResultSet rows = statement.executeQuery("select gid from pg_prepared_xacts")) {
            while (rows.next()) {
                Xid xid = XidText.parse(rows.getString(1));
                if (xid != null) {
                    // Names this driver did not write belong to somebody else;
                    // handing them out would invite a foreign transaction to be
                    // rolled back by mistake.
                    found.add(xid);
                }
            }
        }
        return found.toArray(new Xid[0]);
    }

    @Override
    protected int codeOf(SQLException cause) {
        String state = cause.getSQLState();
        if (state == null) {
            return 0;
        }
        return switch (state) {
            case "42704" -> XAException.XAER_NOTA;                 // no such prepared one
            case "42710" -> XAException.XAER_DUPID;
            case "40P01" -> XAException.XA_RBDEADLOCK;
            default -> state.startsWith("23") ? XAException.XA_RBINTEGRITY
                    : state.startsWith("40") ? XAException.XA_RBROLLBACK : 0;
        };
    }

    /**
     * 55000, {@code object_not_in_prerequisite_state} - matched by state and
     * not by text, because the text arrives in the server's language.
     */
    @Override
    protected boolean twoPhaseDisabled(SQLException cause) {
        return "55000".equals(cause.getSQLState());
    }

    @Override
    protected String twoPhaseHint() {
        return "the server refuses prepared transactions: max_prepared_transactions is 0. "
                + "Set it to at least the number of concurrent distributed transactions "
                + "and restart the server - without it there is no two-phase commit.";
    }
}
