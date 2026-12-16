package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;

/**
 * The flag behind {@link Fronted#lent}: release and acquire instead of a
 * volatile, and still what the pool told it, on the pool's thread and on the
 * thread of whoever kept the driver connection past its borrow.
 */
class LentFlagTest {

    @Test
    void onlyLendingStartsANewBorrow() throws java.sql.SQLException {
        LentFlag flag = new LentFlag();
        long first = flag.borrow();
        flag.check(first);
        flag.lent(false);
        assertEquals(first, flag.borrow());
        assertEquals("08003", assertThrows(java.sql.SQLException.class, () -> flag.check(first)).getSQLState());
        flag.lent(true);
        assertEquals(first + 1, flag.borrow());
        flag.check(first + 1);
        assertEquals("08003", assertThrows(java.sql.SQLException.class, () -> flag.check(first)).getSQLState());
    }

    @Test
    void aConnectionNoPoolToldIsLent() {
        assertFalse(new LentFlag().parked());
    }

    @Test
    void itIsWhatThePoolSaidLast() {
        LentFlag flag = new LentFlag();
        flag.lent(false);
        assertTrue(flag.parked(), "back in the pool");
        flag.lent(true);
        assertFalse(flag.parked(), "lent again");
        flag.lent(false);
        assertTrue(flag.parked(), "back again");
    }

    /**
     * A holder spinning on another thread sees the pool park the connection:
     * a plain field could be read once and kept in a register for good.
     */
    @Test
    void anotherThreadSeesTheConnectionParked() throws InterruptedException {
        LentFlag flag = new LentFlag();
        CountDownLatch spinning = new CountDownLatch(1);
        CountDownLatch saw = new CountDownLatch(1);
        AtomicBoolean stop = new AtomicBoolean();
        Thread holder = new Thread(() -> {
            spinning.countDown();
            while (!flag.parked()) {
                if (stop.get()) {
                    return;
                }
                Thread.onSpinWait();
            }
            saw.countDown();
        }, "holder");
        holder.setDaemon(true);
        holder.start();
        assertTrue(spinning.await(10, TimeUnit.SECONDS));
        flag.lent(false);
        boolean seen = saw.await(10, TimeUnit.SECONDS);
        stop.set(true);
        assertTrue(seen, "the holder's thread never saw the connection parked");
    }
}
