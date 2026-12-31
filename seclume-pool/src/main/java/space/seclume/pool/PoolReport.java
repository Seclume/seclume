package space.seclume.pool;

import java.util.ArrayList;
import java.util.List;

/**
 * Who holds what, as text for a human: the message of a borrow that ran out of
 * time, and the report of a pool. Read from the entries as they are at that
 * moment, without holding anything up.
 */
final class PoolReport {

    private PoolReport() {
    }

    /**
     * What to say when nobody got a connection in time.
     *
     * <p>"request timed out after 30000ms" is true and useless. The question
     * at that moment is always the same - <b>who is holding them</b> - and the
     * pool is the only one who knows. So the message names the state and the
     * three connections that have been out the longest, with the stack trace
     * of their borrow if leak detection is on; and if it is off, it says that
     * too, because that is the setting to change before the next incident.
     */
    static String timedOut(SeclumePool pool) {
        PoolSettings settings = pool.settings();
        long now = System.nanoTime();
        StringBuilder text = new StringBuilder(512); // seclume-allow: a message for a human, no payload in it
        text.append(settings.getName()).append(" - no connection available within ")
                .append(settings.getConnectionTimeout()).append(" (")
                .append(pool.activeCount()).append(" of ").append(settings.getMaximumPoolSize())
                .append(" in use, ").append(pool.idleCount()).append(" free, ")
                .append(pool.waitingCount()).append(" waiting)");
        List<PoolEntry> holders = new ArrayList<>();
        for (PoolEntry entry : List.copyOf(pool.entries)) {
            if (entry.state() == PoolEntry.State.IN_USE) {
                holders.add(entry);
            }
        }
        // Only a borrow that was timed has an age to be ranked by. The others said the time since
        // the clock's own zero, days for a connection out for a moment.
        List<PoolEntry> timed = new ArrayList<>(holders);
        timed.removeIf(entry -> !entry.borrowedSince());
        timed.sort((a, b) -> Long.compare(b.borrowedNanos(now), a.borrowedNanos(now)));
        boolean watched = !settings.getLeakDetectionThreshold().isZero();
        for (int i = 0; i < Math.min(3, timed.size()); i++) {
            PoolEntry entry = timed.get(i);
            text.append(System.lineSeparator()).append("  out for ")
                    .append(entry.borrowedNanos(now) / 1_000_000L)
                    .append(" ms");
            Throwable where = entry.borrowTrace();
            if (where != null) {
                StackTraceElement[] stack = where.getStackTrace();
                for (int line = 0; line < Math.min(6, stack.length); line++) {
                    text.append(System.lineSeparator()).append("      at ")
                            .append(stack[line]);
                }
            }
        }
        if (!holders.isEmpty() && !watched) {
            text.append(System.lineSeparator())
                    .append("  (no stack traces")
                    .append(timed.isEmpty() ? " and no times" : "")
                    .append(": leak detection is off - set ")
                    .append("leak-detection-threshold to see where the connections ")
                    .append("were borrowed")
                    .append(timed.isEmpty() ? ", and how long ago" : "").append(')');
        }
        return text.toString();
    }

    /** See {@link SeclumePool#report}. */
    static String report(SeclumePool pool) {
        PoolSettings settings = pool.settings();
        long now = System.nanoTime();
        StringBuilder text = new StringBuilder(); // seclume-allow: a report for a human, no payload in it
        text.append(settings.getName()).append(": ").append(pool.totalCount()).append(" connections, ")
                .append(pool.activeCount()).append(" out, ").append(pool.idleCount()).append(" free, ")
                .append(pool.waitingCount()).append(" waiting; maximum ")
                .append(settings.getMaximumPoolSize());
        long handedOn = pool.detached.sum();
        long takenIn = pool.adopted.sum();
        if (handedOn + takenIn > 0) {
            // Only when it happened at all: a pool nobody hands anything on
            // through should not report the seam in every line it writes.
            text.append("; handed on ").append(handedOn).append(", taken in ").append(takenIn);
        }
        text.append('\n');
        int number = 0;
        for (PoolEntry entry : List.copyOf(pool.entries)) {
            boolean out = entry.state() == PoolEntry.State.IN_USE;
            text.append("  #").append(++number).append(' ').append(entry.state())
                    .append(", opened ").append(millis(entry.ageNanos(now))).append(" ms ago");
            if (out && entry.borrowedSince()) {
                text.append(", out for ").append(millis(entry.borrowedNanos(now))).append(" ms");
            } else if (out) {
                text.append(", out, not timed");
            } else {
                text.append(", idle for ").append(millis(entry.idleNanos(now))).append(" ms");
            }
            text.append('\n');
            Throwable where = entry.borrowTrace();
            if (out && where != null) {
                for (StackTraceElement line : where.getStackTrace()) {
                    text.append("      at ").append(line).append('\n');
                }
            } else if (out) {
                text.append("      (no stack: leak detection is off - set "
                        + "leak-detection-threshold to get one)\n");
            }
        }
        return text.toString();
    }

    private static long millis(long nanos) {
        return nanos / 1_000_000L;
    }
}
