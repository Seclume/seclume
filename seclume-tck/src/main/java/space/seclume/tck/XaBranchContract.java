package space.seclume.tck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

import javax.sql.DataSource;
import javax.transaction.xa.XAException;
import javax.transaction.xa.XAResource;
import javax.transaction.xa.Xid;

import org.junit.jupiter.api.Assumptions;

import space.seclume.internal.jdbc.AbstractXaResource;
import space.seclume.internal.jdbc.XidText;

/** PostgreSQL and Oracle temporarily disable auto-commit on the working session. */
public final class XaBranchContract {

    private XaBranchContract() {
    }

    @FunctionalInterface
    public interface Factory {
        AbstractXaResource resource(Connection connection) throws SQLException;
    }

    private enum Decision { COMMIT, ROLLBACK, FAILED, PREPARE }

    /** Replace the XA resource over the same live session, just as on handover. */
    public static void check(DataSource source, Factory factory) throws Exception {
        String table = "xa_mode_" + Long.toHexString(System.nanoTime());
        try (Connection observer = source.getConnection();
             Statement check = observer.createStatement()) {
            check.execute("create table " + table + " (n int)");
            try (Connection session = source.getConnection();
                 Statement work = session.createStatement()) {
                // seclume-allow: unique test table name used as a transaction id
                byte[] global = table.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                int id = 0;
                int committed = 0;
                for (Decision decision : Decision.values()) {
                    for (boolean move : new boolean[] {false, true}) {
                        for (boolean before : new boolean[] {true, false}) {
                            session.setAutoCommit(before);
                            // seclume-allow: synthetic branch qualifier
                            Xid xid = new XidText.Recovered(0x7a10, global, new byte[] {(byte) ++id});
                            AbstractXaResource first = factory.resource(session);
                            first.start(xid, XAResource.TMNOFLAGS);
                            work.execute("insert into " + table + " values (1)");
                            first.end(xid, decision == Decision.FAILED ? XAResource.TMFAIL : XAResource.TMSUCCESS);
                            AbstractXaResource owner = move ? factory.resource(session) : first;
                            if (move) {
                                owner.continueBranch(first.branch());
                            }
                            decide(decision, xid, owner, factory, observer);
                            if (decision == Decision.COMMIT) {
                                committed++;
                            }
                            String scenario = decision + ", handover=" + move + ", autoCommit=" + before;
                            assertEquals(before, session.getAutoCommit(), scenario);
                            if (!before) {
                                work.execute("insert into " + table + " values (2)");
                                session.rollback();
                            }
                            try (ResultSet rows = check.executeQuery("select count(*) from " + table)) {
                                rows.next();
                                assertEquals(committed, rows.getInt(1), scenario);
                            }
                        }
                    }
                }
            } finally {
                check.execute("drop table " + table);
            }
        }
    }

    private static void decide(Decision decision, Xid xid, AbstractXaResource owner,
            Factory factory, Connection observer) throws SQLException, XAException {
        switch (decision) {
            case COMMIT -> owner.commit(xid, true);
            case ROLLBACK -> owner.rollback(xid);
            case FAILED -> assertEquals(XAException.XA_RBROLLBACK,
                    assertThrows(XAException.class, () -> owner.commit(xid, true)).errorCode);
            case PREPARE -> {
                try {
                    assertEquals(XAResource.XA_OK, owner.prepare(xid));
                } catch (XAException e) {
                    Assumptions.assumeFalse(String.valueOf(e.getMessage()).contains("max_prepared_transactions"),
                            "prepared transactions disabled on this server");
                    throw e;
                }
                factory.resource(observer).rollback(xid);
            }
        }
    }
}
