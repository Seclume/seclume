package space.seclume.internal.jdbc;

import java.lang.foreign.MemorySegment;

/**
 * A parameter whose bytes are in native memory and must stay there.
 *
 * <p>What {@link space.seclume.SensitiveParameters} puts into a driver's
 * parameter list. Every encoder here already knows how to write a byte string;
 * this is the same thing with the bytes somewhere a heap dump cannot see, and
 * each driver's encoder gains one branch for it.
 *
 * <p><b>It holds the caller's segment and does not copy.</b> Copying would
 * need somewhere to copy to, and the only somewhere that is not the heap is
 * another native allocation with a lifetime of its own - locked, wiped,
 * owned by whom. The caller already has one, usually a
 * {@link space.seclume.secret.SecretScope}, so the contract is instead that it
 * stays open until the statement has executed. That is the same contract a
 * {@code byte[]} parameter has and nobody writes down, made explicit here
 * because the consequence of breaking it is louder.
 */
public record NativeValue(MemorySegment memory) {

    public NativeValue {
        if (memory == null) {
            throw new IllegalArgumentException("a native parameter needs a segment");
        }
    }

    /**
     * This value, when its bytes can still be read by this thread.
     *
     * <p>Asked before a message is begun. Found only while it is being written, a closed
     * segment leaves half a message in the send buffer, and the next request goes out
     * behind it.
     */
    public NativeValue readable() throws java.sql.SQLException {
        if (!memory.scope().isAlive() || !memory.isAccessibleBy(Thread.currentThread())) {
            throw new java.sql.SQLException("a sensitive parameter's memory "
                    + (memory.scope().isAlive() ? "belongs to another thread"
                            : "was closed before the statement ran")
                    + " - keep it open until the statement has executed; nothing of this "
                    + "execution was sent", "HY010");
        }
        return this;
    }

    /** The values of both lists; mostly there are none, and then nothing is allocated. */
    public static java.util.List<NativeValue> both(java.util.List<NativeValue> some,
                                                   java.util.List<NativeValue> more) {
        if (more.isEmpty()) {
            return some;
        }
        if (some.isEmpty()) {
            return more;
        }
        // A list that belongs to nobody else grows in place: copied for each row, a batch
        // of n rows would copy n * n / 2 values.
        Gathered all = some instanceof Gathered own ? own : new Gathered(some);
        all.addAll(more);
        return all;
    }

    /** A list {@link #both} made, and may therefore add to. */
    private static final class Gathered extends java.util.ArrayList<NativeValue> {
        private static final long serialVersionUID = 1L;

        Gathered(java.util.List<NativeValue> first) {
            super(first);
        }
    }

    /** How many bytes will go on the wire. */
    public int length() {
        return (int) memory.byteSize();
    }
}
