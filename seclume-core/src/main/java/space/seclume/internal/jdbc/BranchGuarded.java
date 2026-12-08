package space.seclume.internal.jdbc;

import java.sql.SQLException;
import java.util.function.BooleanSupplier;

/**
 * A driver's connection that refuses to end a distributed transaction's branch
 * on its own: {@code commit()}, {@code rollback()}, {@code setAutoCommit(true)}
 * and a savepoint are the transaction manager's business while a branch is
 * open on it (JDBC 4.3, 12.4). On PostgreSQL the branch <i>is</i> the session's
 * transaction - a commit here would commit it outside two-phase commit.
 *
 * <p>The connection itself refuses, not only the handle an XA connection hands
 * out: whoever holds the connection - an application that keeps it, or a
 * process the session was handed to - gets the same answer. The XA resource
 * on the connection says when a branch is open ({@link AbstractXaResource}),
 * and lets its own steps through.
 */
public interface BranchGuarded {

    /** No resource has said anything: nothing is refused. */
    BooleanSupplier NONE = () -> false;

    /** From now on, {@code open} says whether a branch is open on this connection. */
    void guardBranch(BooleanSupplier open);

    /** Throws when {@code open} says a branch is open - {@code what} names the call. */
    static void refuse(BooleanSupplier open, String what) throws SQLException {
        if (open.getAsBoolean()) {
            throw new SQLException(what + " inside a distributed transaction - the "
                    + "transaction manager ends the branch, with commit or rollback on its "
                    + "XAResource", "2D000");
        }
    }
}
