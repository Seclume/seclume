package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLClientInfoException;
import java.time.Duration;
import java.util.Map;
import java.util.Properties;

import org.junit.jupiter.api.Test;

/**
 * What a borrower set on the driver's connection object - client info, holdability, a type
 * map - lives there and no server-side reset clears it. It is put back at the return, like
 * catalog and schema, and carried over when a broken connection is rebuilt. And a handle that
 * went back reaches nothing of the next borrower's connection: not its client info, not an
 * abort.
 */
class SessionSettingsOnReturnTest {

    private static PoolSettings settings() {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(Duration.ofSeconds(2));
        return settings;
    }

    @Test
    void aReturnedHandleCannotAbortTheNextBorrowersConnection() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            Connection first = pool.getConnection();
            first.close();
            try (Connection next = pool.getConnection()) {
                first.abort(Runnable::run);              // a late timeout watchdog
                assertFalse(source.handedOut().getFirst().closed.get(),
                        "the next borrower's session was aborted by a returned handle");
                assertFalse(next.isClosed());
                next.setAutoCommit(false);
            }
            assertEquals(1, source.openedCount());
        }
    }

    @Test
    void aReturnedHandleCannotLabelTheNextBorrowersSession() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            Connection first = pool.getConnection();
            first.close();
            try (Connection next = pool.getConnection()) {
                assertThrows(SQLClientInfoException.class,
                        () -> first.setClientInfo("ClientUser", "alice"));
                Properties all = new Properties();
                all.setProperty("ClientUser", "alice");
                assertThrows(SQLClientInfoException.class, () -> first.setClientInfo(all));
                assertNull(source.handedOut().getFirst().clientInfo.get("ClientUser"),
                        "a returned handle labelled the next borrower's session");
                assertFalse(next.isClosed());
            }
        }
    }

    @Test
    void clientInfoHoldabilityAndTypeMapArePutBackAtTheReturn() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            StubDataSource.StubConnection stub;
            try (Connection handle = pool.getConnection()) {
                stub = source.handedOut().getFirst();
                stub.clientInfo.put("ApplicationName", "billing");
                handle.setClientInfo("ClientUser", "alice");
                handle.setClientInfo("ApplicationName", "reports");
                handle.setHoldability(ResultSet.HOLD_CURSORS_OVER_COMMIT);
                handle.setTypeMap(Map.of("ADDRESS", String.class));
                assertEquals("alice", stub.clientInfo.get("ClientUser"));
            }
            assertNull(stub.clientInfo.get("ClientUser"), "the next borrower ran as alice");
            assertEquals("billing", stub.clientInfo.get("ApplicationName"));
            assertEquals(ResultSet.CLOSE_CURSORS_AT_COMMIT, stub.holdability,
                    "the next borrower's cursors would stay open across commits");
            assertEquals(Map.of(), stub.typeMap);
            try (Connection next = pool.getConnection()) {
                assertSame(stub.proxy, ((PooledConnection) next).delegate(), "lent again");
            }
        }
    }

    /** The whole set at once replaces what was there: what the borrower dropped comes back. */
    @Test
    void clientInfoSetAsAWholeIsPutBackAsAWhole() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            StubDataSource.StubConnection stub;
            try (Connection handle = pool.getConnection()) {
                stub = source.handedOut().getFirst();
                stub.clientInfo.put("ApplicationName", "billing");
                Properties all = new Properties();
                all.setProperty("ClientUser", "alice");
                handle.setClientInfo(all);
                assertNull(stub.clientInfo.get("ApplicationName"));
            }
            assertEquals(Map.of("ApplicationName", "billing"), stub.clientInfo);
        }
    }

    /** What cannot be put back is not lent on: the connection is closed instead. */
    @Test
    void aSettingThatCannotBePutBackRetiresTheConnection() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            StubDataSource.StubConnection stub;
            try (Connection handle = pool.getConnection()) {
                stub = source.handedOut().getFirst();
                handle.setHoldability(ResultSet.HOLD_CURSORS_OVER_COMMIT);
                stub.broken = true;                      // the restore fails
            }
            try (Connection next = pool.getConnection()) {
                assertNotSame(stub.proxy, ((PooledConnection) next).delegate());
            }
        }
    }

    @Test
    void aRebuiltConnectionGetsTheBorrowersSettingsBack() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            try (Connection handle = pool.getConnection()) {
                handle.setHoldability(ResultSet.HOLD_CURSORS_OVER_COMMIT);
                handle.setTypeMap(Map.of("ADDRESS", String.class));
                handle.setClientInfo("ClientUser", "alice");
                handle.setNetworkTimeout(Runnable::run, 700);
                source.handedOut().getFirst().broken = true;
                handle.getAutoCommit();                  // rebuilt underneath
                StubDataSource.StubConnection renewed = source.handedOut().get(1);
                assertSame(renewed.proxy, ((PooledConnection) handle).delegate());
                assertEquals(ResultSet.HOLD_CURSORS_OVER_COMMIT, renewed.holdability);
                assertEquals(Map.of("ADDRESS", String.class), renewed.typeMap);
                assertEquals("alice", renewed.clientInfo.get("ClientUser"));
                assertEquals(700, renewed.networkTimeout, "the borrower's timeout was lost");
            }
        }
    }
    /** Set as a whole, the client info replaces what was set before - on a rebuilt connection too. */
    @Test
    void aRebuiltConnectionGetsTheClientInfoSetAsAWhole() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            try (Connection handle = pool.getConnection()) {
                handle.setClientInfo("ApplicationName", "billing");
                Properties all = new Properties();
                all.setProperty("ClientUser", "alice");
                handle.setClientInfo(all);
                source.handedOut().getFirst().broken = true;
                handle.getAutoCommit();                  // rebuilt underneath
                StubDataSource.StubConnection renewed = source.handedOut().get(1);
                assertSame(renewed.proxy, ((PooledConnection) handle).delegate());
                assertEquals(Map.of("ClientUser", "alice"), renewed.clientInfo);
            }
        }
    }

    /**
     * Client info reaches the session - a driver may send it to the server: a borrow that
     * did nothing else is reset at the return like any other.
     */
    @Test
    void aBorrowThatOnlySetClientInfoIsResetAtTheReturn() throws Exception {
        StubDataSource source = new StubDataSource();
        PoolSettings settings = settings();
        settings.setResetSql("discard all");
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            try (Connection handle = pool.getConnection()) {
                assertFalse(handle.isClosed());
            }
            StubDataSource.StubConnection stub = source.handedOut().getFirst();
            assertEquals(0, stub.statements.get(), "a borrow that did nothing was reset");
            try (Connection handle = pool.getConnection()) {
                handle.setClientInfo("ClientUser", "alice");
            }
            assertEquals(1, stub.statements.get(), "the reset did not run");
        }
    }
}
