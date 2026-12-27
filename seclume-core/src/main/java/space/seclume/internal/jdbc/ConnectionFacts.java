package space.seclume.internal.jdbc;

/**
 * What a JDBC connection knows about itself that the server session does not
 * say - handed from a connection that gives its session up to the one that
 * takes it over.
 *
 * <p>The server keeps the transaction, the isolation it runs under and every
 * plan it has prepared. The connection object keeps its own copy of some of
 * that, and the counters it names things by. A connection put on a taken-over
 * session without these reports auto-commit where a transaction is open, the
 * default isolation where another one is in force, and names its next prepared
 * statement {@code seclume_1} although the server still holds a plan of that
 * name.
 *
 * @param autoCommit  whether the connection commits every statement - false
 *                    inside an open transaction
 * @param readOnly    what {@code setReadOnly} last said
 * @param isolation   a {@code Connection.TRANSACTION_*} constant
 * <p>And what it was configured with that lives in the connection object
 * alone, not in the server session: how it reads and writes values
 * ({@code connectionTimeZone}, {@code zeroDateTimeBehavior},
 * {@code sendTimeAsDatetime}, {@code oracle.jdbc.J2EE13Compliant}), how it
 * batches, and {@code proxyMode=transaction}. A connection taken up again
 * without them read the same column differently than before it was written
 * down - and one behind a transaction pooler set session state the next
 * client would see. Session-level settings the server keeps
 * ({@code currentSchema}, the capabilities of a MySQL login) need no entry.
 *
 * @param statements  the last number used in a server-side statement name
 * @param savepoints  the last number used in a savepoint name
 * @param options     those settings, by the URL option's name and as its text;
 *                    none for one made without them, which then has the
 *                    defaults
 */
public record ConnectionFacts(boolean autoCommit, boolean readOnly, int isolation,
                              long statements, int savepoints,
                              java.util.Map<String, String> options) {

    public ConnectionFacts {
        options = options == null ? java.util.Map.of()
                : java.util.Map.copyOf(new java.util.HashMap<>(options));
    }

    /** Without options: the connection taken up again has the defaults. */
    public ConnectionFacts(boolean autoCommit, boolean readOnly, int isolation,
                           long statements, int savepoints) {
        this(autoCommit, readOnly, isolation, statements, savepoints, java.util.Map.of());
    }

    /** The settings, by the URL option's name - a view no caller can change. */
    @Override
    public java.util.Map<String, String> options() {
        return java.util.Collections.unmodifiableMap(options);
    }

    /** The option's text, or {@code null} when it was not written down. */
    public String option(String name) {
        return options.get(name);
    }

    /** Writes the result limit down, which is configured and not known to the server. */
    public static void limit(java.util.Map<String, String> options, ResultLimit limit) {
        if (limit.isSet()) {
            options.put("maxResultBytes", Long.toString(limit.maxBytes()));
            options.put("maxResultRows", Long.toString(limit.maxRows()));
        }
    }

    /** The result limit written down, or none. */
    public ResultLimit limit() {
        return ResultLimit.of(limitValue("maxResultBytes"), limitValue("maxResultRows"));
    }

    private long limitValue(String name) {
        String value = option(name);
        try {
            return value == null ? 0 : Long.parseLong(value);
        } catch (NumberFormatException invalid) {
            // A malformed handover must never disable a result limit.
            throw new IllegalArgumentException("invalid result limit for " + name);
        }
    }

    /** What a fresh connection would have - auto-commit on, nothing named yet. */
    public static ConnectionFacts fresh(int isolation) {
        return new ConnectionFacts(true, false, isolation, 0, 0);
    }
}
