package space.seclume.internal.jdbc;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Arrays;

import javax.transaction.xa.XAException;
import javax.transaction.xa.XAResource;
import javax.transaction.xa.Xid;

/**
 * What all four databases have in common about two-phase commit.
 *
 * <p>The protocol on the wire could hardly be more different - PostgreSQL uses
 * {@code PREPARE TRANSACTION}, MySQL an {@code XA} statement family, Oracle a
 * package, SQL Server a stored procedure - but the bookkeeping above it is the
 * same everywhere: which branch is open on this connection, which call is
 * allowed when, and how a {@link SQLException} turns into an
 * {@link XAException} that says something useful.
 *
 * <p>So that part lives here once. A driver says what the four steps mean on
 * its server and nothing else; the state machine, the checks and the error
 * texts are shared, which is the only way they stay identical across drivers.
 */
public abstract class AbstractXaResource implements XAResource {

    /** The session this branch runs on. */
    protected final Connection connection;

    private Xid active;
    /** {@link #end} was called on the open branch: its work is over, its outcome open. */
    private boolean ended;
    private boolean rollbackOnly;
    private boolean autoCommitBefore = true;
    /** One of this resource's own steps is running: the connection lets it commit. */
    private volatile boolean deciding;
    private int timeoutSeconds;

    /**
     * The branch open on a connection, as text - what another process needs to
     * carry the branch on when the session itself is handed to it. Transfer
     * all four fields. The current session mode alone cannot tell us which
     * mode to restore when the branch finishes.
     *
     * @param xid   {@link XidText#of} of the branch's Xid
     * @param ended whether {@code end} was called on it
     * @param rollbackOnly whether a participant ended with {@code TMFAIL}
     * @param autoCommitBefore the mode to restore on drivers that disable auto-commit
     */
    public record Branch(String xid, boolean ended, boolean rollbackOnly, boolean autoCommitBefore) {
        /** Defaults used by older callers that only supplied the name and end state. */
        public Branch(String xid, boolean ended) {
            this(xid, ended, false, true);
        }
    }

    protected AbstractXaResource(Connection connection) {
        this.connection = connection;
    }

    /** For drivers that run the branch with auto-commit temporarily disabled. */
    protected final void disableAutoCommit() throws SQLException {
        autoCommitBefore = connection.getAutoCommit();
        connection.setAutoCommit(false);
    }

    protected final void restoreAutoCommit() throws SQLException {
        connection.setAutoCommit(autoCommitBefore);
    }

    /** Opens the branch on the server - the transaction starts here. */
    protected abstract void begin(Xid xid) throws SQLException;

    /**
     * Takes up the work on a branch this connection ended - {@code TMJOIN} or
     * {@code TMRESUME}. Refused where the server has no such thing: taken for done, the
     * statements that followed ran outside of the branch, or were refused one by one.
     */
    protected void rejoin(Xid xid, int flags) throws SQLException {
        throw new Refused(XAException.XAER_INVAL, "this server does not take a branch up again "
                + "whose work was ended - leave it open until it is prepared");
    }

    /** Ends the work on the branch; nothing is decided yet. */
    protected abstract void finish(Xid xid) throws SQLException;

    /** Writes the branch to disk so it survives a crash. */
    protected abstract void prepareBranch(Xid xid) throws SQLException;

    /** Finishes a branch that was prepared - possibly from another session. */
    protected abstract void commitPrepared(Xid xid) throws SQLException;

    /** Commits without a prepare, for the single-database case. */
    protected abstract void commitOnePhase(Xid xid) throws SQLException;

    /**
     * Discards the branch.
     *
     * @param open whether it is still the branch of this connection - a
     *             prepared one is rolled back by name instead
     */
    protected abstract void rollbackBranch(Xid xid, boolean open) throws SQLException;

    /** Everything prepared and unfinished on this server. */
    protected abstract Xid[] scan() throws SQLException;

    /** Called by {@link #prepareBranch}: the branch wrote nothing and is over with it. */
    protected final void wroteNothing() {
        wroteNothing = true;
    }

    private boolean wroteNothing;

    /**
     * The XA code of a server's error, 0 for one that says nothing in particular. A manager
     * decides by it: whether the branch is rolled back, unknown, or to be asked about again.
     */
    protected int codeOf(SQLException cause) {
        return 0;
    }

    /** A failure that is of the driver's own finding, with its XA code. */
    protected static final class Refused extends SQLException {

        private static final long serialVersionUID = 1L;

        private final int code;

        public Refused(int code, String message) {
            super(message, "XA000");
            this.code = code;
        }
    }

    /** {@code XA_RB...}: the server has rolled the branch back and forgotten it. */
    protected static boolean rolledBack(int code) {
        return code >= XAException.XA_RBBASE && code <= XAException.XA_RBEND;
    }

    private XAException refused(String what, SQLException cause) {
        String state = cause.getSQLState();
        int code = cause instanceof Refused own ? own.code
                // Nobody knows what the server did. A manager asks again after this, and took
                // the plain error to mean that the branch was rolled back.
                : state != null && state.startsWith("08") ? XAException.XAER_RMFAIL
                : codeOf(cause);
        return failed(code == 0 ? XAException.XAER_RMERR : code, what, cause);
    }

    /**
     * Whether the server has two-phase commit switched off rather than having
     * refused this particular transaction. Some do by default, and then saying
     * so is worth far more than the server's own wording.
     */
    protected boolean twoPhaseDisabled(SQLException cause) {
        return false;
    }

    /** What to say when it is off - a driver names the setting to change. */
    protected String twoPhaseHint() {
        return "the server refuses prepared transactions";
    }

    @Override
    public final void start(Xid xid, int flags) throws XAException {
        if (flags == TMRESUME || flags == TMJOIN) {
            require(xid);
            if (ended) {
                try {
                    deciding(() -> rejoin(xid, flags));
                } catch (SQLException e) {
                    throw refused("the branch could not be taken up again", e);
                }
                ended = false;
            }
            return;                              // the same branch again, and still open
        }
        if (active != null) {
            throw error(XAException.XAER_PROTO,
                    "this connection is already in a distributed transaction");
        }
        if (xid == null || tooLong(xid.getGlobalTransactionId(), Xid.MAXGTRIDSIZE)
                || tooLong(xid.getBranchQualifier(), Xid.MAXBQUALSIZE)) {
            throw error(XAException.XAER_INVAL, "missing or oversized transaction id");
        }
        guard();
        deciding = true;
        try {
            begin(xid);
        } catch (SQLException e) {
            throw refused("could not open the transaction", e);
        } finally {
            deciding = false;
        }
        active = xid;
        ended = false;
        rollbackOnly = false;
    }

    private static boolean tooLong(byte[] part, int limit) {
        return part != null && part.length > limit;
    }

    /**
     * Tells the connection when a branch is open, so that it refuses to end it on
     * its own - see BranchGuarded. Its own steps pass: they are how the branch ends.
     */
    private void guard() {
        if (connection instanceof BranchGuarded guarded) {
            guarded.guardBranch(() -> active != null && !deciding);
        }
    }

    /** One of this resource's steps, which the connection lets end the branch. */
    private void deciding(Step step) throws SQLException {
        deciding = true;
        try {
            step.run();
        } finally {
            deciding = false;
        }
    }

    private interface Step {
        void run() throws SQLException;
    }

    @Override
    public final void end(Xid xid, int flags) throws XAException {
        require(xid);
        if (flags == TMFAIL) {
            rollbackOnly = true;               // sticky across a rejoin or a failed finish
        }
        try {
            deciding(() -> finish(xid));
        } catch (SQLException e) {
            throw refused("could not end the transaction", e);
        }
        ended = true;
    }

    /** Report a rollback only once the driver has actually performed it. */
    private void requireCommittable(Xid xid) throws XAException {
        require(xid);
        if (rollbackOnly) {
            rollback(xid);
            throw error(XAException.XA_RBROLLBACK, "a participant ended the branch with TMFAIL");
        }
    }

    @Override
    public final int prepare(Xid xid) throws XAException {
        requireCommittable(xid);
        try {
            wroteNothing = false;
            deciding(() -> prepareBranch(xid));
            active = null;
            return wroteNothing ? XA_RDONLY : XA_OK;
        } catch (SQLException e) {
            if (twoPhaseDisabled(e)) {
                throw error(XAException.XAER_RMERR, twoPhaseHint());
            }
            throw over(refused("the prepare failed", e));
        }
    }

    @Override
    public final void commit(Xid xid, boolean onePhase) throws XAException {
        try {
            if (onePhase) {
                requireCommittable(xid);
                deciding(() -> commitOnePhase(xid));
                active = null;
                return;
            }
            if (active != null && sameXid(active, xid)) {
                throw error(XAException.XAER_PROTO, "this branch has not been prepared");
            }
            deciding(() -> commitPrepared(xid));
        } catch (SQLException e) {
            XAException failure = refused("the commit failed", e);
            throw onePhase ? over(failure) : failure;
        }
    }

    /** With a branch the server has rolled back the connection is free for the next. */
    private XAException over(XAException failure) {
        if (rolledBack(failure.errorCode)) {
            active = null;
        }
        return failure;
    }

    @Override
    public final void rollback(Xid xid) throws XAException {
        boolean open = active != null && sameXid(active, xid);
        try {
            deciding(() -> rollbackBranch(xid, open));
            if (open) {
                active = null;
            }
        } catch (SQLException e) {
            XAException failure = refused("the rollback failed", e);
            throw open ? over(failure) : failure;
        }
    }

    /**
     * What is still lying around prepared - after a crash of the application,
     * this is how the transaction manager learns what it has to finish.
     */
    @Override
    public final Xid[] recover(int flag) throws XAException {
        if ((flag & TMSTARTRSCAN) == 0) {
            return new Xid[0];                   // scan() returned the entire set on start
        }
        try {
            return scan();
        } catch (SQLException e) {
            throw refused("could not list the prepared transactions", e);
        }
    }

    /**
     * None of these four servers keeps heuristic decisions: a prepared branch
     * is either finished or still there. So there is nothing to forget, and
     * saying so is more honest than pretending.
     */
    @Override
    public void forget(Xid xid) throws XAException {
        throw error(XAException.XAER_NOTA,
                "this server has no heuristic decisions, so there is nothing to forget - "
                + "an unfinished branch shows up in recover() and is ended with commit or "
                + "rollback");
    }

    /**
     * Only the very same connection.
     *
     * <p>Two sessions on one server could in principle share a branch, but all
     * four of these servers tie the open transaction to the session, so
     * joining them would be a promise this could not keep.
     */
    @Override
    public boolean isSameRM(XAResource other) {
        return this == other;
    }

    @Override
    public final int getTransactionTimeout() {
        return timeoutSeconds;
    }

    @Override
    public final boolean setTransactionTimeout(int seconds) {
        this.timeoutSeconds = seconds;
        return false;                            // not passed on to the server
    }

    /** The branch that is open on this connection, or {@code null}. */
    protected final Xid active() {
        return active;
    }

    /**
     * The branch open on this connection, described - or {@code null} when none
     * is. Taken together with the session, when the session is handed over
     * inside the branch.
     */
    public final Branch branch() {
        return active == null ? null
                : new Branch(XidText.of(active), ended, rollbackOnly, autoCommitBefore);
    }

    /**
     * Carries on a branch that was open on this session where it came from - see
     * {@link #branch()}: the transaction manager's next call on this resource
     * finds it open, as it left it. Only on a resource with no branch of its own,
     * over the session that was handed over.
     */
    public final void continueBranch(Branch branch) throws XAException {
        if (active != null) {
            throw error(XAException.XAER_PROTO,
                    "this connection is already in a distributed transaction");
        }
        Xid xid = XidText.parse(branch.xid());
        if (xid == null) {
            throw error(XAException.XAER_INVAL, "not a branch this driver wrote: "
                    + branch.xid());
        }
        continued(branch.ended());
        guard();
        active = xid;
        ended = branch.ended();
        rollbackOnly = branch.rollbackOnly();
        autoCommitBefore = branch.autoCommitBefore();
    }

    /** What a driver keeps of its own about a branch that was carried on - see continueBranch. */
    protected void continued(boolean wasEnded) {
    }

    /**
     * Whether a branch is open on this connection: started, and neither
     * prepared nor ended with a commit or rollback. While it is, the
     * connection's own commit and rollback are refused.
     */
    public final boolean inBranch() {
        return active != null;
    }

    /** One statement, no result - what most of these steps come down to. */
    protected final void run(String sql) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    /** A name in single quotes, doubled inside - never a value from a user. */
    protected static String quoted(String name) {
        return "'" + name.replace("'", "''") + "'";
    }

    private void require(Xid xid) throws XAException {
        if (active == null || !sameXid(active, xid)) {
            throw error(XAException.XAER_NOTA, "this connection is not in that transaction");
        }
    }

    private static boolean sameXid(Xid one, Xid other) {
        return other != null && one.getFormatId() == other.getFormatId()
                && samePart(one.getGlobalTransactionId(), other.getGlobalTransactionId())
                && samePart(one.getBranchQualifier(), other.getBranchQualifier());
    }

    /** The handover format represents a missing qualifier as an empty one. */
    private static boolean samePart(byte[] one, byte[] other) {
        if (one == null || other == null) {
            return (one == null || one.length == 0) && (other == null || other.length == 0);
        }
        return Arrays.equals(one, other);
    }

    /** An XA error that keeps the cause - a manager logs one, a human reads both. */
    protected static XAException failed(int code, String what, SQLException cause) {
        XAException failure = error(code, what + ": " + cause.getMessage());
        failure.initCause(cause);
        return failure;
    }

    protected static XAException error(int code, String message) {
        XAException failure = new XAException(message);
        failure.errorCode = code;
        return failure;
    }
}
