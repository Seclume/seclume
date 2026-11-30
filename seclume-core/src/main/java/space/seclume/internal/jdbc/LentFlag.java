package space.seclume.internal.jdbc;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;

/**
 * Whether a driver connection is back in its pool - see {@link Fronted#lent}.
 * Written twice on every borrow (the pool lends, the pool parks it again) and
 * read on every call that reaches the server.
 *
 * <p>Release and acquire, not volatile. A volatile write is a full fence on
 * x86 - a locked instruction, some ten nanoseconds - and two of them on every
 * borrow were the largest part of what a borrow and return cost (MySQL
 * nightly benchmark: seclume's pool over seclume's driver went from 0.89 of
 * HikariCP's time to about 1.05 with them). What the flag has to guarantee
 * does not need the fence: a holder of the driver connection who reads it
 * after the pool parked the connection sees it parked, and release/acquire
 * makes the write visible to later reads on every thread, in order with what
 * the pool wrote before it. The window a volatile would not close either - a
 * call that read the flag an instant before the pool wrote it - is no wider.
 */
public final class LentFlag {

    private static final VarHandle PARKED;

    static {
        try {
            PARKED = MethodHandles.lookup().findVarHandle(LentFlag.class, "parked", boolean.class);
        } catch (ReflectiveOperationException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    /** Lent until a pool says otherwise: a connection no pool ever told is lent. */
    @SuppressWarnings("unused")      // through PARKED
    private boolean parked;

    /** A flag for one driver connection, lent. */
    public LentFlag() {
    }

    /** What {@link Fronted#lent} was told. */
    public void lent(boolean lent) {
        PARKED.setRelease(this, !lent);
    }

    /** Whether the connection is back in its pool, and calls that reach the server are refused. */
    public boolean parked() {
        return (boolean) PARKED.getAcquire(this);
    }
}
