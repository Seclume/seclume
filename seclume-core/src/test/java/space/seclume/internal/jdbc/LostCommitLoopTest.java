package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.sql.SQLTransactionRollbackException;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.RequestDeadline;
import space.seclume.TransactionResolutionUnknownException;

/** What is done with the answers about a lost COMMIT, and which statements are worth a trace. */
@Timeout(20)
class LostCommitLoopTest {

    private final SQLException failure = new SQLException("broke", "08006");
    private final SQLException unknown =
            TransactionResolutionUnknownException.duringCommit(failure);

    @Test
    void askedAgainUntilSomebodyKnows() throws SQLException {
        AtomicInteger asked = new AtomicInteger();
        LostCommit.settle(unknown, failure, deadline -> switch (asked.incrementAndGet()) {
            case 1 -> throw new SQLException("no session", "08001");
            case 2 -> LostCommit.later("still under way");
            default -> LostCommit.COMMITTED;
        });
        assertEquals(3, asked.get());
    }

    @Test
    void notCommittedIsARollbackWithTheCause() {
        SQLException said = assertThrows(SQLTransactionRollbackException.class,
                () -> LostCommit.settle(unknown, failure, deadline -> LostCommit.NEVER));
        assertEquals("40000", said.getSQLState());
        assertSame(failure, said.getCause());
    }

    @Test
    void whatNobodyKnowsIsNotAskedTwice() {
        AtomicInteger asked = new AtomicInteger();
        SQLException said = assertThrows(SQLException.class,
                () -> LostCommit.settle(unknown, failure, deadline -> {
                    asked.incrementAndGet();
                    return LostCommit.nobodyKnows("another cluster");
                }));
        assertInstanceOf(TransactionResolutionUnknownException.class, said);
        assertTrue(said.getMessage().contains("another cluster"), said.getMessage());
        assertEquals(1, asked.get());
    }

    @Test
    void itEndsWithTheRequestsDeadline() throws Exception {
        long began = System.nanoTime();
        RequestDeadline.call(Duration.ofMillis(300), () -> assertThrows(
                TransactionResolutionUnknownException.class, () -> LostCommit.settle(unknown,
                        failure, deadline -> LostCommit.later("still under way"))));
        assertTrue(System.nanoTime() - began < Duration.ofSeconds(5).toNanos());
    }

    @Test
    void withNoTimeLeftNobodyIsAsked() {
        AtomicInteger asked = new AtomicInteger();
        SQLException said = assertThrows(TransactionResolutionUnknownException.class,
                () -> LostCommit.settle(unknown, failure, deadline -> {
                    asked.incrementAndGet();
                    return LostCommit.COMMITTED;
                }, System.nanoTime() - 1_000_000));
        assertEquals(0, asked.get());
        assertTrue(said.getMessage().contains("no time left"), said.getMessage());
    }

    /**
     * 20 ms, 40, 80, 160, 320: a server that recovers is not asked without a pause. Each is
     * measured, for a busy machine makes it longer and never shorter; how many questions fit
     * into a time says nothing there.
     */
    @Test
    void thePausesBetweenTheQuestionsGrow() throws SQLException {
        java.util.List<Long> asked = new java.util.ArrayList<>();
        LostCommit.settle(unknown, failure, deadline -> {
            asked.add(System.nanoTime());
            return asked.size() < 6 ? LostCommit.later("still under way") : LostCommit.COMMITTED;
        }, System.nanoTime() + Duration.ofSeconds(15).toNanos());
        assertEquals(6, asked.size());
        for (int i = 1; i < asked.size(); i++) {
            long pause = (asked.get(i) - asked.get(i - 1)) / 1_000_000;
            // Windows wakes a sleeper up to a tick of its clock early.
            assertTrue(pause >= (20L << i - 1) - 2, "pause " + i + " was " + pause + " ms");
        }
    }

    /** The pause has grown to half a second; the last one ends with the deadline all the same. */
    @Test
    void theLastPauseEndsWithTheDeadline() {
        AtomicInteger asked = new AtomicInteger();
        long end = System.nanoTime() + Duration.ofMillis(900).toNanos();
        assertThrows(TransactionResolutionUnknownException.class,
                () -> LostCommit.settle(unknown, failure, deadline -> {
                    if (asked.incrementAndGet() == 6) {
                        // This one takes until shortly before the deadline.
                        java.util.concurrent.locks.LockSupport.parkNanos(
                                deadline - System.nanoTime() - 10_000_000);
                    }
                    return LostCommit.later("still under way");
                }, end));
        long late = (System.nanoTime() - end) / 1_000_000;
        assertTrue(late < 350, late + " ms late");
    }

    @Test
    void aheadOfTheCommitALostConnectionIsARollback() {
        assertInstanceOf(SQLTransactionRollbackException.class, LostCommit.aheadOfCommit(failure));
        SQLException refused = new SQLException("no such table", "42P01");
        assertSame(refused, LostCommit.aheadOfCommit(refused));
    }

    @Test
    void whichStatementsMayWrite() {
        for (String sql : new String[] {"insert into t values (1)", "  UPDATE t set n = 1",
                "with x as (delete from t returning *) select * from x", "/* c */ select 1",
                "begin insert into t values (1); end;", "begin book_order(1); end;",
                "declare n number; begin raise_salary(1); end;", "set nocount on; insert t values (1)",
                "set nocount on\nexec book_order", "explain analyze insert into t values (1)",
                "set_status", "selection", "{call p()}", "", "  "}) {
            assertTrue(CommitMarker.mayWrite(sql), sql);
        }
        for (String sql : new String[] {"select 1", " select 1", "(select 1) union (select 2)", "SELECT\n1",
                "set lock_timeout 1000", "begin", "begin tran", "begin transaction",
                "begin isolation level serializable", "explain select 1", "show tables", "commit"}) {
            assertFalse(CommitMarker.mayWrite(sql), sql);
        }
    }

    @Test
    void theOption() throws SQLException {
        assertSame(OutcomeMode.ASK, OutcomeMode.of(null, true));
        assertSame(OutcomeMode.OFF, OutcomeMode.of(" ", false));
        assertSame(OutcomeMode.TABLE, OutcomeMode.of("Table", false));
        assertThrows(SQLException.class, () -> OutcomeMode.of("ask", false));
        assertTrue(assertThrows(SQLException.class, () -> OutcomeMode.of("yes", true))
                .getMessage().endsWith("it is ask, table or off"));
        assertTrue(assertThrows(SQLException.class, () -> OutcomeMode.of("yes", false))
                .getMessage().endsWith("it is table or off"));
    }
}
