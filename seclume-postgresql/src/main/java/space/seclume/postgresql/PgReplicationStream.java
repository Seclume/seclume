package space.seclume.postgresql;

import java.sql.SQLException;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Logical replication: the changes of a slot, as the server decodes them.
 *
 * {@snippet :
 * // jdbc:seclume:postgresql://db/app?replication=database&...
 * try (PgReplicationStream changes = connection.unwrap(PgConnection.class)
 *         .startLogicalReplication("orders_slot", PgReplicationStream.lsn("0/0"),
 *                 Map.of("proto_version", "1", "publication_names", "orders"))) {
 *     for (PgReplicationStream.Change change; (change = changes.read()) != null; ) {
 *         handle(change.data());
 *         changes.acknowledge(change.lsn());   // the server may let go of what is before
 *     }
 * }
 * }
 *
 * <p>The slot is made with SQL beforehand
 * ({@code pg_create_logical_replication_slot}), with the output plugin that
 * decides what {@link Change#data} holds: {@code pgoutput}'s binary messages,
 * {@code test_decoding}'s or {@code wal2json}'s text. This stream hands them
 * on as they come; it decodes none of them.
 *
 * <p>The connection is the stream's until it is closed: anything else on it
 * is refused. Keepalives are answered while {@link #read} waits, at once when
 * the server asks for an answer. Where this client stands goes out with each
 * {@link #acknowledge}, and otherwise from inside {@code read} whenever a
 * message arrives ten seconds or more after the last report - a {@code read}
 * that waits on a quiet server sends nothing until the server's next
 * keepalive, which the server sends within half its
 * {@code wal_sender_timeout}. A caller that stops reading for longer than
 * that timeout is cut off.
 */
public final class PgReplicationStream implements AutoCloseable {

    /**
     * One message of the slot's plugin.
     *
     * <p>Its bytes are its own: what {@link #data} hands out is a copy, and
     * {@link #copyTo} writes them into a buffer the caller keeps.
     */
    public static final class Change {

        private final long lsn;
        private final long end;
        private final byte[] data;

        /**
         * @param lsn the position it starts at - what {@link #acknowledge} takes
         * @param end where the server's WAL ended when it sent it
         * @param data the plugin's message, copied
         */
        public Change(long lsn, long end, byte[] data) {
            this(lsn, end, data.clone(), true);
        }

        /** Takes {@code data} as it is: the driver's own array, nobody else holds it. */
        private Change(long lsn, long end, byte[] data, boolean owned) {
            this.lsn = lsn;
            this.end = end;
            this.data = data;
        }

        /** A message read off the wire - its array is handed over, not copied again. */
        static Change received(long lsn, long end, byte[] data) {
            return new Change(lsn, end, data, true);
        }

        /** The position it starts at - what {@link #acknowledge} takes. */
        public long lsn() {
            return lsn;
        }

        /** Where the server's WAL ended when it sent it. */
        public long end() {
            return end;
        }

        /** The plugin's message, as it sent it - a copy each time. */
        public byte[] data() {
            return data.clone();
        }

        /** How many bytes the message has. */
        public int size() {
            return data.length;
        }

        /**
         * Writes the message into {@code target} at its position, which moves
         * past it - without a copy of its own.
         *
         * @throws java.nio.BufferOverflowException if it does not fit
         */
        public void copyTo(java.nio.ByteBuffer target) {
            target.put(data);
        }

        /** The position as PostgreSQL writes it, {@code 16/B374D848}. */
        public String position() {
            return PgReplicationStream.lsn(lsn);
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Change that && lsn == that.lsn && end == that.end
                    && java.util.Arrays.equals(data, that.data);
        }

        @Override
        public int hashCode() {
            return (Long.hashCode(lsn) * 31 + Long.hashCode(end)) * 31 + java.util.Arrays.hashCode(data);
        }

        @Override
        public String toString() {
            return "Change[" + position() + ", " + data.length + " bytes]";
        }
    }

    private static final Pattern SLOT = Pattern.compile("[a-z0-9_]{1,63}");
    private static final Pattern OPTION = Pattern.compile("[A-Za-z_][A-Za-z0-9_-]{0,62}");

    private final PgSession session;
    /** Which of the session's streams this is - see PgSession.replicationStream. */
    private final long stream;
    private boolean closed;

    private PgReplicationStream(PgSession session) {
        this.session = session;
        this.stream = session.replicationStream();
    }

    /** Whether the session still runs this stream, not one started after it ended. */
    private boolean running() {
        return stream != 0 && session.replicationStream() == stream;
    }

    /**
     * Starts the slot's stream at {@code from} on a replication connection.
     * For {@code PgConnection.startLogicalReplication}.
     */
    public static PgReplicationStream start(PgSession session, String slot, long from,
            Map<String, String> options) throws SQLException {
        session.startReplication(command(slot, from, options), from);
        return new PgReplicationStream(session);
    }

    /**
     * The command, with the slot and the option names as identifiers and the
     * values as quoted strings - refused otherwise ({@code 42602}).
     */
    static String command(String slot, long from, Map<String, String> options)
            throws SQLException {
        if (slot == null || !SLOT.matcher(slot).matches()) {
            throw new SQLException("a slot name is lower-case letters, digits and _, not "
                    + (slot == null ? "null" : "'" + space.seclume.internal.ServerText.printable(slot)
                    + "'"), "42602");
        }
        StringBuilder command = new StringBuilder("START_REPLICATION SLOT ").append(slot)
                .append(" LOGICAL ").append(lsn(from));
        if (options != null && !options.isEmpty()) {
            command.append(" (");
            boolean first = true;
            for (Map.Entry<String, String> option : new java.util.TreeMap<>(options).entrySet()) {
                String name = option.getKey();
                String value = option.getValue();
                if (name == null || !OPTION.matcher(name).matches()) {
                    throw new SQLException("not an option name: '"
                            + space.seclume.internal.ServerText.printable(String.valueOf(name))
                            + "'", "42602");
                }
                if (value == null || value.indexOf('\0') >= 0) {
                    throw new SQLException("option " + name + " has no value it can send",
                            "42602");
                }
                command.append(first ? "" : ", ").append('"').append(name).append("\" '")
                        .append(value.replace("'", "''")).append('\'');
                first = false;
            }
            command.append(')');
        }
        return command.toString();
    }

    /**
     * The next change, waiting for it; null once the server has ended the
     * stream.
     */
    public Change read() throws SQLException {
        requireOpen();
        if (!running()) {
            return null;                 // ended - what runs now is another stream's
        }
        return session.readReplication();
    }

    /**
     * Everything up to {@code lsn} is safe on this side - the server may let
     * go of the WAL before it, and a stream started again begins after it.
     */
    public void acknowledge(long lsn) throws SQLException {
        requireOpen();
        if (!running()) {
            throw new SQLException("this replication stream has ended - an acknowledgement "
                    + "now would speak for another stream", "55000");
        }
        session.acknowledgeReplication(lsn);
    }

    /** Ends the stream; the connection takes statements again. */
    @Override
    public void close() throws SQLException {
        if (closed) {
            return;
        }
        closed = true;
        if (session.isOpen() && running()) {
            session.stopReplication();
        }
    }

    private void requireOpen() throws SQLException {
        if (closed) {
            throw new SQLException("this replication stream is closed", "55000");
        }
    }

    /** {@code 16/B374D848} as a number. */
    public static long lsn(String position) {
        int slash = position == null ? -1 : position.indexOf('/');
        if (slash <= 0 || slash == position.length() - 1 || slash > 8
                || position.length() - slash - 1 > 8) {
            throw new IllegalArgumentException("not a WAL position: " + position);
        }
        // Hex digits and nothing else: parseLong would take a sign, and 0/-1
        // came back as the highest position there is.
        for (int i = 0; i < position.length(); i++) {
            if (i != slash && Character.digit(position.charAt(i), 16) < 0) {
                throw new IllegalArgumentException("not a WAL position: " + position);
            }
        }
        return (Long.parseLong(position.substring(0, slash), 16) << 32)
                | Long.parseLong(position.substring(slash + 1), 16);
    }

    /** A number as PostgreSQL writes the position. */
    public static String lsn(long position) {
        return Long.toHexString(position >>> 32).toUpperCase(java.util.Locale.ROOT) + "/"
                + Long.toHexString(position & 0xffff_ffffL).toUpperCase(java.util.Locale.ROOT);
    }
}
