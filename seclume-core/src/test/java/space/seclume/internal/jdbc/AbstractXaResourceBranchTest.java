package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;

import javax.transaction.xa.XAException;
import javax.transaction.xa.XAResource;
import javax.transaction.xa.Xid;

import org.junit.jupiter.api.Test;

/**
 * What the XA resource every driver shares keeps about a branch: each of its
 * steps reaching the driver, the connection told when a branch is open - and
 * let through while one of the resource's own steps runs - and a branch
 * described and continued on another resource over the same session.
 */
class AbstractXaResourceBranchTest {

    /** A driver's connection as far as the guard goes: it keeps what it was told. */
    private static final class Guarded {
        final List<BooleanSupplier> told = new ArrayList<>();

        Connection connection() {
            return (Connection) Proxy.newProxyInstance(BranchGuarded.class.getClassLoader(),
                    new Class<?>[] {Connection.class, BranchGuarded.class},
                    (proxy, method, arguments) -> switch (method.getName()) {
                        case "guardBranch" -> {
                            told.add((BooleanSupplier) arguments[0]);
                            yield null;
                        }
                        case "hashCode" -> System.identityHashCode(proxy);
                        case "equals" -> proxy == arguments[0];
                        case "toString" -> "guarded";
                        default -> throw new AssertionError("not for this test: " + method);
                    });
        }

        /** Whether the connection would refuse a commit now. */
        boolean refuses() {
            assertEquals(1, told.size(), "the connection was told " + told.size() + " times");
            return told.get(0).getAsBoolean();
        }
    }

    /**
     * A resource whose steps do nothing on a server: each one notes its name,
     * and whether the connection would have refused a commit while it ran.
     */
    private static final class Steps extends AbstractXaResource {
        final List<String> ran = new ArrayList<>();
        final Guarded guarded;
        Boolean continuedEnded;

        Steps(Guarded guarded) {
            super(guarded.connection());
            this.guarded = guarded;
        }

        private void step(String name) {
            ran.add(name + (guarded.told.isEmpty() || !guarded.refuses() ? "" : " refused"));
        }

        @Override
        protected void begin(Xid xid) {
            step("begin");
        }

        @Override
        protected void finish(Xid xid) {
            step("finish");
        }

        @Override
        protected void prepareBranch(Xid xid) {
            step("prepare");
        }

        @Override
        protected void commitPrepared(Xid xid) {
            step("commitPrepared");
        }

        @Override
        protected void commitOnePhase(Xid xid) {
            step("commitOnePhase");
        }

        @Override
        protected void rollbackBranch(Xid xid, boolean open) {
            step("rollback" + (open ? " open" : ""));
        }

        @Override
        protected Xid[] scan() {
            return new Xid[0];
        }

        @Override
        protected void continued(boolean wasEnded) {
            continuedEnded = wasEnded;
        }
    }

    private static Xid xid(int branch) {
        return new Xid() {
            @Override
            public int getFormatId() {
                return 4660;
            }

            @Override
            public byte[] getGlobalTransactionId() {
                return new byte[] {1, 2, 3};
            }

            @Override
            public byte[] getBranchQualifier() {
                return new byte[] {(byte) branch};
            }
        };
    }

    @Test
    void startTellsTheConnectionAndItsStepsPassTheGuard() throws Exception {
        Guarded guarded = new Guarded();
        Steps resource = new Steps(guarded);
        assertNull(resource.branch());
        assertFalse(resource.inBranch());

        Xid xid = xid(1);
        resource.start(xid, XAResource.TMNOFLAGS);
        assertTrue(guarded.refuses(), "the connection was not told the branch is open");
        assertTrue(resource.inBranch());

        resource.end(xid, XAResource.TMSUCCESS);
        assertTrue(guarded.refuses(), "ended, not prepared: the branch is still open");
        assertEquals(XAResource.XA_OK, resource.prepare(xid));
        assertFalse(guarded.refuses(), "prepared: the branch has left the connection");
        assertFalse(resource.inBranch());
        resource.commit(xid, false);

        assertEquals(List.of("begin", "finish", "prepare", "commitPrepared"), resource.ran,
                "a step did not reach the driver, or ran refused");
    }

    @Test
    void aOnePhaseCommitAndARollbackReachTheDriverUnrefused() throws Exception {
        Guarded guarded = new Guarded();
        Steps resource = new Steps(guarded);
        Xid first = xid(1);
        resource.start(first, XAResource.TMNOFLAGS);
        resource.end(first, XAResource.TMSUCCESS);
        resource.commit(first, true);
        assertFalse(guarded.refuses());
        assertNull(resource.branch());

        Steps other = new Steps(new Guarded());
        Xid second = xid(2);
        other.start(second, XAResource.TMNOFLAGS);
        other.rollback(second);
        assertFalse(other.guarded.refuses());

        assertEquals(List.of("begin", "finish", "commitOnePhase"), resource.ran);
        assertEquals(List.of("begin", "rollback open"), other.ran);
    }

    @Test
    void aBranchIsDescribedWithWhetherItWasEnded() throws Exception {
        Steps resource = new Steps(new Guarded());
        Xid xid = xid(3);
        resource.start(xid, XAResource.TMNOFLAGS);
        AbstractXaResource.Branch open = resource.branch();
        assertNotNull(open);
        assertEquals(XidText.of(xid), open.xid());
        assertFalse(open.ended());

        resource.end(xid, XAResource.TMSUCCESS);
        assertTrue(resource.branch().ended());
    }

    @Test
    void aBranchContinuedOnAnotherResourceIsOpenThereAsItWasLeft() throws Exception {
        Steps where = new Steps(new Guarded());
        Xid xid = xid(4);
        where.start(xid, XAResource.TMNOFLAGS);
        where.end(xid, XAResource.TMSUCCESS);
        AbstractXaResource.Branch branch = where.branch();

        Guarded guarded = new Guarded();
        Steps here = new Steps(guarded);
        here.continueBranch(branch);
        assertTrue(guarded.refuses(), "the connection was not told the continued branch is open");
        assertTrue(here.inBranch());
        assertEquals(Boolean.TRUE, here.continuedEnded, "the driver was not told it was ended");
        assertEquals(branch, here.branch());

        assertEquals(XAResource.XA_OK, here.prepare(xid));      // the manager's next call finds it
        assertFalse(guarded.refuses());
        assertEquals(List.of("prepare"), here.ran);
    }

    @Test
    void aBranchNotEndedIsContinuedAsNotEnded() throws Exception {
        Steps here = new Steps(new Guarded());
        here.continueBranch(new AbstractXaResource.Branch(XidText.of(xid(5)), false));
        assertEquals(Boolean.FALSE, here.continuedEnded);
        assertFalse(here.branch().ended());
        assertFalse(here.branch().rollbackOnly());
        assertTrue(here.branch().autoCommitBefore());
        here.end(xid(5), XAResource.TMSUCCESS);
        assertTrue(here.branch().ended());
    }

    @Test
    void aResourceWithABranchOfItsOwnTakesNoOther() throws Exception {
        Steps here = new Steps(new Guarded());
        here.start(xid(6), XAResource.TMNOFLAGS);
        XAException refused = assertThrows(XAException.class,
                () -> here.continueBranch(
                        new AbstractXaResource.Branch(XidText.of(xid(7)), false)));
        assertEquals(XAException.XAER_PROTO, refused.errorCode);
        assertEquals(XidText.of(xid(6)), here.branch().xid());
        assertNull(here.continuedEnded);
    }

    @Test
    void aBranchThisDriverDidNotWriteIsRefused() {
        Guarded guarded = new Guarded();
        Steps here = new Steps(guarded);
        XAException refused = assertThrows(XAException.class,
                () -> here.continueBranch(new AbstractXaResource.Branch("not a xid", false)));
        assertEquals(XAException.XAER_INVAL, refused.errorCode);
        assertFalse(here.inBranch());
        assertTrue(guarded.told.isEmpty(), "the connection was told of a branch that is not open");
        assertNull(here.continuedEnded);
    }

    /** A connection that is no BranchGuarded is left alone - the XA handle guards it instead. */
    @Test
    void aConnectionWithoutTheGuardIsLeftAlone() throws Exception {
        Connection plain = (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                new Class<?>[] {Connection.class}, (proxy, method, arguments) -> {
                    throw new AssertionError("reached the connection: " + method);
                });
        AbstractXaResource resource = new AbstractXaResource(plain) {
            @Override
            protected void begin(Xid xid) {
            }

            @Override
            protected void finish(Xid xid) {
            }

            @Override
            protected void prepareBranch(Xid xid) {
            }

            @Override
            protected void commitPrepared(Xid xid) {
            }

            @Override
            protected void commitOnePhase(Xid xid) {
            }

            @Override
            protected void rollbackBranch(Xid xid, boolean open) {
            }

            @Override
            protected Xid[] scan() throws SQLException {
                return new Xid[0];
            }
        };
        resource.start(xid(8), XAResource.TMNOFLAGS);
        assertTrue(resource.inBranch());
        resource.end(xid(8), XAResource.TMSUCCESS);
        assertEquals(XAResource.XA_OK, resource.prepare(xid(8)));
        assertFalse(resource.inBranch());
    }
}
