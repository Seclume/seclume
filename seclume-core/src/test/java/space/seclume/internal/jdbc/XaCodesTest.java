package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import javax.transaction.xa.XAException;
import javax.transaction.xa.XAResource;
import javax.transaction.xa.Xid;

import org.junit.jupiter.api.Test;

/** What a transaction manager is told: it decides about the other databases by it. */
class XaCodesTest {

    private static final Xid ONE = new XidText.Recovered(1, new byte[] {1}, new byte[] {1});
    private static final Xid TWO = new XidText.Recovered(1, new byte[] {2}, new byte[] {1});

    /** A resource whose next step fails as it is told; an error's number is its XA code. */
    private static class Branch extends AbstractXaResource {

        final List<String> ran = new ArrayList<>();
        SQLException next;
        boolean writesNothing;

        Branch() {
            super(null);
        }

        private void step(String name) throws SQLException {
            ran.add(name);
            SQLException failure = next;
            next = null;
            if (failure != null) {
                throw failure;
            }
        }

        @Override
        protected void begin(Xid xid) throws SQLException {
            step("begin");
        }

        @Override
        protected void finish(Xid xid) throws SQLException {
            step("finish");
        }

        @Override
        protected void prepareBranch(Xid xid) throws SQLException {
            step("prepare");
            if (writesNothing) {
                wroteNothing();
            }
        }

        @Override
        protected void commitPrepared(Xid xid) throws SQLException {
            step("commitPrepared");
        }

        @Override
        protected void commitOnePhase(Xid xid) throws SQLException {
            step("commitOnePhase");
        }

        @Override
        protected void rollbackBranch(Xid xid, boolean open) throws SQLException {
            step("rollback" + (open ? " open" : ""));
        }

        @Override
        protected Xid[] scan() throws SQLException {
            step("scan");
            return new Xid[0];
        }

        @Override
        protected int codeOf(SQLException cause) {
            return cause.getErrorCode();
        }
    }

    private interface Call {
        void on(XAResource resource) throws XAException;
    }

    private static int code(Branch branch, SQLException failure, Call call) {
        branch.next = failure;
        XAException told = assertThrows(XAException.class, () -> call.on(branch));
        assertSame(failure, failure == null ? null : told.getCause());
        return told.errorCode;
    }

    /** The branch may still be prepared: "rolled back" left its locks standing for good. */
    @Test
    void aLostConnectionIsNoRollback() {
        SQLException lost = new SQLException("gone", "08006", XAException.XAER_NOTA);
        Branch branch = new Branch();
        for (Call call : List.<Call>of(r -> r.start(ONE, 0), r -> r.commit(ONE, false),
                r -> r.rollback(ONE), r -> r.recover(XAResource.TMSTARTRSCAN))) {
            assertEquals(XAException.XAER_RMFAIL, code(branch, lost, call));
        }
    }

    @Test
    void theServersOwnCodeIsPassedOn() throws Exception {
        Branch branch = new Branch();
        assertEquals(XAException.XAER_NOTA, code(branch, new SQLException("unknown", "XAE04",
                XAException.XAER_NOTA), r -> r.commit(ONE, false)));
        assertEquals(XAException.XAER_RMERR, code(branch, new SQLException("what", "42000", 0),
                r -> r.commit(ONE, false)));
        assertEquals(XAException.XAER_DUPID, code(branch, new SQLException("twice", null,
                XAException.XAER_DUPID), r -> r.start(ONE, 0)));
        assertEquals(XAException.XAER_PROTO, code(branch, new AbstractXaResource.Refused(
                XAException.XAER_PROTO, "mine"), r -> r.commit(ONE, false)));
        assertFalse(branch.inBranch());
    }

    /** With a branch the server has rolled back the connection takes the next one. */
    @Test
    void aBranchThatWasRolledBackIsOver() throws Exception {
        for (int rolledBack : new int[] {XAException.XA_RBBASE, XAException.XA_RBDEADLOCK,
            XAException.XA_RBEND}) {
            Branch branch = new Branch();
            branch.start(ONE, 0);
            branch.end(ONE, XAResource.TMSUCCESS);
            assertEquals(rolledBack, code(branch, new SQLException("no", "XA", rolledBack),
                    r -> r.prepare(ONE)));
            assertFalse(branch.inBranch());
            branch.start(TWO, 0);
            assertEquals(rolledBack, code(branch, new SQLException("no", "XA", rolledBack),
                    r -> r.end(TWO, XAResource.TMFAIL)));
            assertTrue(branch.inBranch(), "ended with it, and to be rolled back by the manager");
            assertEquals(rolledBack, code(branch, new SQLException("no", "XA", rolledBack),
                    r -> r.commit(TWO, true)));
            assertFalse(branch.inBranch());
        }
        Branch branch = new Branch();
        branch.start(ONE, 0);
        for (int other : new int[] {XAException.XA_RBBASE - 1, XAException.XA_RBEND + 1, 0}) {
            code(branch, new SQLException("no", "XA", other), r -> r.prepare(ONE));
            assertTrue(branch.inBranch(), "code " + other);
        }
        branch.rollback(ONE);
        assertFalse(branch.inBranch());
    }

    @Test
    void failedWorkCanOnlyRollBackEvenAfterHandover() throws Exception {
        for (boolean move : new boolean[] {false, true}) {
            for (Call decision : List.<Call>of(r -> r.prepare(ONE), r -> r.commit(ONE, true))) {
                Branch first = new Branch();
                first.start(ONE, 0);
                first.end(ONE, XAResource.TMFAIL);
                Branch owner = move ? new Branch() : first;
                if (move) {
                    owner.continueBranch(first.branch());
                }
                assertEquals(XAException.XA_RBROLLBACK, code(owner, null, decision));
                assertEquals(move ? List.of("rollback open") : List.of("begin", "finish", "rollback open"),
                        owner.ran);
                assertFalse(owner.inBranch());
                owner.start(TWO, 0);
                owner.end(TWO, XAResource.TMSUCCESS);
                owner.commit(TWO, true);
                assertEquals("commitOnePhase", owner.ran.getLast());
            }
        }
    }

    @Test
    void aDecisionMustNameTheFailedBranchBeforeRollingItBack() throws Exception {
        Branch branch = new Branch();
        branch.start(ONE, 0);
        branch.end(ONE, XAResource.TMFAIL);
        assertEquals(XAException.XAER_NOTA, code(branch, null, r -> r.prepare(TWO)));
        assertEquals(XAException.XAER_NOTA, code(branch, null, r -> r.commit(TWO, true)));
        assertEquals(List.of("begin", "finish"), branch.ran);
        branch.rollback(ONE);
        assertEquals("rollback open", branch.ran.getLast());
    }

    @Test
    void aFailedRollbackDoesNotReportSuccessOrPermitALaterCommit() throws Exception {
        Branch branch = new Branch();
        branch.start(ONE, 0);
        branch.end(ONE, XAResource.TMFAIL);
        assertEquals(XAException.XAER_RMFAIL, code(branch, new SQLException("lost", "08006"),
                r -> r.prepare(ONE)));
        assertTrue(branch.inBranch());
        assertEquals(XAException.XA_RBROLLBACK, code(branch, null, r -> r.commit(ONE, true)));
        assertEquals(List.of("begin", "finish", "rollback open", "rollback open"), branch.ran);
    }

    @Test
    void aRejoinCannotClearAFailureOrCommitTheOpenBranchAsPrepared() throws Exception {
        Branch branch = new Branch() {
            @Override
            protected void rejoin(Xid xid, int flags) {
                ran.add("rejoin");
            }
        };
        branch.start(ONE, 0);
        branch.end(ONE, XAResource.TMFAIL);
        branch.start(ONE, XAResource.TMJOIN);
        branch.end(ONE, XAResource.TMSUCCESS);
        assertEquals(XAException.XAER_PROTO, code(branch, null, r -> r.commit(ONE, false)));
        branch.commit(TWO, false);
        assertEquals(XAException.XA_RBROLLBACK, code(branch, null, r -> r.prepare(ONE)));
        assertEquals(List.of("begin", "finish", "rejoin", "finish", "commitPrepared", "rollback open"),
                branch.ran);
    }

    @Test
    void invalidXidPartsAreRefusedBeforeStarting() {
        Branch branch = new Branch();
        for (Xid tooLong : List.of(new XidText.Recovered(1, new byte[65], new byte[0]),
                new XidText.Recovered(1, new byte[1], new byte[65]))) {
            assertEquals(XAException.XAER_INVAL, code(branch, null, r -> r.start(tooLong, 0)));
        }
        assertTrue(branch.ran.isEmpty());
    }

    @Test
    void aCompleteScanIsReturnedOnlyOnce() throws Exception {
        Branch branch = new Branch() {
            @Override
            protected Xid[] scan() throws SQLException {
                super.scan();
                return new Xid[] {ONE, TWO};
            }
        };
        for (int flags : new int[] {XAResource.TMSTARTRSCAN, XAResource.TMSTARTRSCAN,
                XAResource.TMSTARTRSCAN | XAResource.TMENDRSCAN}) {
            assertArrayEquals(new Xid[] {ONE, TWO}, branch.recover(flags));
            assertEquals(0, branch.recover(XAResource.TMNOFLAGS).length);
            assertEquals(0, branch.recover(XAResource.TMNOFLAGS).length);
            assertEquals(0, branch.recover(XAResource.TMENDRSCAN).length);
        }
        assertEquals(List.of("scan", "scan", "scan"), branch.ran);
    }

    @Test
    void formatAndBothPartsIdentifyTheBranch() throws Exception {
        Branch branch = new Branch();
        branch.start(ONE, 0);
        for (Xid different : List.of(TWO, new XidText.Recovered(2, new byte[] {1}, new byte[] {1}),
                new XidText.Recovered(1, new byte[] {1}, new byte[] {2}))) {
            assertEquals(XAException.XAER_NOTA, code(branch, null,
                    r -> r.end(different, XAResource.TMFAIL)));
        }
        branch.commit(ONE, true);
        Xid unqualified = new XidText.Recovered(1, new byte[] {1}, null);
        branch.start(unqualified, 0);
        assertEquals(XAException.XAER_NOTA, code(branch, null, r -> r.prepare(ONE)));
        branch.end(unqualified, XAResource.TMSUCCESS);
        Branch next = new Branch();
        next.continueBranch(branch.branch());
        next.rollback(unqualified);
        assertEquals(List.of("rollback open"), next.ran);
        next.start(ONE, 0);
        assertEquals(XAException.XAER_NOTA, code(next, null, r -> r.prepare(unqualified)));
        assertEquals(XAException.XA_RBROLLBACK, code(next,
                new SQLException("rolled back", "XA", XAException.XA_RBROLLBACK), r -> r.commit(ONE, true)));
        assertFalse(next.inBranch());
    }

    @Test
    void theLongestXaNameRoundTripsWithItsHighNibbles() {
        byte[] global = new byte[Xid.MAXGTRIDSIZE];
        byte[] qualifier = new byte[Xid.MAXBQUALSIZE];
        global[0] = (byte) 0xf1;
        qualifier[qualifier.length - 1] = (byte) 0xa2;
        Xid xid = new XidText.Recovered(Integer.MIN_VALUE, global, qualifier);
        String text = XidText.of(xid);
        assertEquals(269, text.length());
        assertTrue(text.startsWith("-2147483648:f1"));
        assertTrue(text.endsWith("a2"));
        Xid recovered = XidText.parse(text);
        assertEquals(xid.getFormatId(), recovered.getFormatId());
        assertArrayEquals(global, recovered.getGlobalTransactionId());
        assertArrayEquals(qualifier, recovered.getBranchQualifier());
    }

    @Test
    void fullLengthIdsCanBeEndedCarriedAndRolledBack() throws Exception {
        Branch branch = new Branch();
        Xid xid = new XidText.Recovered(1, new byte[64], new byte[64]);
        branch.start(xid, 0);
        branch.end(new XidText.Recovered(1, new byte[64], new byte[64]), XAResource.TMSUCCESS);
        assertEquals(259, branch.branch().xid().length());
        Branch owner = new Branch();
        owner.continueBranch(branch.branch());
        owner.rollback(xid);
        assertEquals(List.of("rollback open"), owner.ran);
        assertFalse(owner.inBranch());
    }

    /** A manager commits what was prepared, and this one is not there any more. */
    @Test
    void aBranchThatWroteNothingIsFinishedByItsPrepare() throws Exception {
        Branch branch = new Branch();
        branch.writesNothing = true;
        branch.start(ONE, 0);
        branch.end(ONE, XAResource.TMSUCCESS);
        assertEquals(XAResource.XA_RDONLY, branch.prepare(ONE));
        branch.writesNothing = false;
        branch.start(TWO, 0);
        branch.end(TWO, XAResource.TMSUCCESS);
        assertEquals(XAResource.XA_OK, branch.prepare(TWO));
    }

    /** Taken for done, what followed ran outside of the branch. */
    @Test
    void aBranchThatWasEndedIsTakenUpAgainOnlyWhereTheServerDoes() throws Exception {
        Branch branch = new Branch();
        assertEquals(XAException.XAER_NOTA, code(branch, null, r -> r.start(ONE, XAResource.TMJOIN)));
        branch.start(ONE, 0);
        branch.start(ONE, XAResource.TMJOIN);
        assertEquals(XAException.XAER_NOTA, code(branch, null, r -> r.start(TWO, XAResource.TMJOIN)));
        branch.end(ONE, XAResource.TMSUSPEND);
        XAException refused = assertThrows(XAException.class,
                () -> branch.start(ONE, XAResource.TMRESUME));
        assertEquals(XAException.XAER_INVAL, refused.errorCode);
        assertEquals(List.of("begin", "finish"), branch.ran);
        List<Integer> flags = new ArrayList<>();
        Branch joins = new Branch() {
            @Override
            protected void rejoin(Xid xid, int how) {
                flags.add(how);
            }
        };
        joins.start(ONE, 0);
        joins.end(ONE, XAResource.TMSUSPEND);
        joins.start(ONE, XAResource.TMRESUME);
        assertFalse(joins.branch().ended());
        joins.start(ONE, XAResource.TMJOIN);
        assertEquals(List.of(XAResource.TMRESUME), flags);
    }
}
