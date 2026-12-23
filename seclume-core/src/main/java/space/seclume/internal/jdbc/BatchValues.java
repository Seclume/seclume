package space.seclume.internal.jdbc;

/** The values of a batch's row, as they are when the row is added. */
public final class BatchValues {

    private BatchValues() {
    }

    /**
     * A value of the row as it is now, not as the caller's object will be
     * when the batch is sent.
     *
     * <p>The setters keep the caller's object, and the row is encoded only at
     * {@code executeBatch}: a loop that reuses one {@code byte[]} or one
     * {@code Timestamp} for every row changed the rows already added. The
     * mutable types are copied; the immutable ones are shared.
     */
    public static Object detached(Object value) {
        return switch (value) {
            case byte[] bytes -> bytes.clone();
            case java.sql.Timestamp t -> {
                java.sql.Timestamp copy = new java.sql.Timestamp(t.getTime());
                copy.setNanos(t.getNanos());
                yield copy;
            }
            case java.sql.Date d -> new java.sql.Date(d.getTime());
            case java.sql.Time t -> new java.sql.Time(t.getTime());
            case StringBuilder text -> text.toString();
            case StringBuffer text -> text.toString();
            case null, default -> value;
        };
    }
}
