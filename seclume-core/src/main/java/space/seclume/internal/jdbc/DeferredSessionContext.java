package space.seclume.internal.jdbc;

import java.sql.SQLException;

import space.seclume.SessionContext;

/** A driver that collects context values for one server confirmation. */
public interface DeferredSessionContext extends SessionContext {

    /** Confirm all values before the pool hands the session to a borrower. */
    void confirmSessionContext() throws SQLException;
}
