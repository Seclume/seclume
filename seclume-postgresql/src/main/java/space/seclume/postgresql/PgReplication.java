package space.seclume.postgresql;

import java.io.IOException;
import java.sql.SQLException;

import space.seclume.postgresql.wire.PgChannel;
import space.seclume.internal.WireBuffer;

/**
 * The logical replication stream of a {@link PgSession}: what it receives, and
 * what it tells the server about where the caller stands. The session keeps
 * whether a stream runs, because every other command asks for that; the
 * caller's side of it is {@link PgReplicationStream}.
 */
final class PgReplication {

    /** How often the server hears where this client stands, at the least. */
    private static final long STATUS_NANOS = java.util.concurrent.TimeUnit.SECONDS.toNanos(10);
    /** Microseconds from 1970 to 2000-01-01, PostgreSQL's epoch. */
    private static final long PG_EPOCH_MICROS = 946_684_800_000_000L;

    private final PgSession session;
    private final PgChannel channel;

    /** The last position received, the last one the caller has made safe, and when told. */
    private long replicationReceived;
    private long replicationFlushed;
    private long replicationToldAt;

    PgReplication(PgSession session, PgChannel channel) {
        this.session = session;
        this.channel = channel;
    }

    /** See {@link PgSession#startReplication}. */
    void start(String command, long from) throws SQLException {
        session.flushPipeline();
        try {
            session.flushPending();
            WireBuffer out = session.command(PgProtocol.QUERY);
            out.putCString(command);
            channel.end();
            channel.flush();
            SQLException failure = null;
            while (true) {
                byte tag = channel.nextMessage();
                switch (tag) {
                    case PgProtocol.COPY_BOTH_RESPONSE -> {
                        channel.endMessage();
                        session.replicating = true;
                        session.replicationStarts++;
                        replicationReceived = from;
                        replicationFlushed = from;
                        replicationToldAt = System.nanoTime();
                        return;
                    }
                    case PgProtocol.ERROR_RESPONSE -> {
                        SQLException error = session.readError();
                        if (failure == null) {
                            failure = error;
                        }
                    }
                    case PgProtocol.READY_FOR_QUERY -> {
                        session.ready();
                        channel.endMessage();
                        throw failure != null ? failure : new SQLException("the server did "
                                + "not start a replication stream", "08P01");
                    }
                    case PgProtocol.ROW_DESCRIPTION, PgProtocol.DATA_ROW,
                         PgProtocol.COMMAND_COMPLETE -> channel.endMessage();
                    default -> session.handleAsynchronous(tag);
                }
            }
        } catch (IOException | WireBuffer.Truncated e) {
            throw session.brokenConnection("the connection broke while starting replication", e);
        }
    }

    /** See {@link PgSession#readReplication}. */
    PgReplicationStream.Change read() throws SQLException {
        try {
            while (true) {
                if (System.nanoTime() - replicationToldAt > STATUS_NANOS) {
                    sendReplicationStatus(false);
                }
                byte tag = channel.nextMessage();
                switch (tag) {
                    case PgProtocol.COPY_DATA -> {
                        WireBuffer in = channel.message();
                        byte kind = in.getByte();
                        if (kind == 'w') {
                            long start = longOf(in);
                            long end = longOf(in);
                            longOf(in);                       // the server's clock
                            int length = channel.messageRemaining();
                            byte[] data = new byte[length]; // seclume-allow: the database's changes, application data, not a secret
                            java.lang.foreign.MemorySegment.copy(in.segment(), in.position(),
                                    java.lang.foreign.MemorySegment.ofArray(data), 0, length);
                            channel.endMessage();
                            replicationReceived = PgSession.later(replicationReceived, start);
                            if (System.nanoTime() - replicationToldAt > STATUS_NANOS) {
                                // A wait that ran past the interval reports
                                // now - not at the next read, however late.
                                sendReplicationStatus(false);
                            }
                            return PgReplicationStream.Change.received(start, end, data);
                        }
                        if (kind == 'k') {
                            long end = longOf(in);
                            longOf(in);
                            boolean reply = in.getByte() != 0;
                            channel.endMessage();
                            replicationReceived = PgSession.later(replicationReceived, end);
                            if (reply) {
                                sendReplicationStatus(false);
                            }
                            continue;
                        }
                        channel.endMessage();
                        throw WireBuffer.malformed("a replication message of kind "
                                + (kind & 0xff));
                    }
                    case PgProtocol.COPY_DONE -> {
                        channel.endMessage();
                        finishReplication(false);
                        return null;
                    }
                    case PgProtocol.ERROR_RESPONSE -> {
                        SQLException error = session.readError();
                        session.replicating = false;
                        throw session.brokenConnection("the server ended the replication stream: "
                                + error.getMessage(), new IOException(error));
                    }
                    default -> session.handleAsynchronous(tag);
                }
            }
        } catch (IOException | WireBuffer.Truncated e) {
            throw session.brokenConnection("the connection broke while streaming changes", e);
        }
    }

    /** See {@link PgSession#acknowledgeReplication}. */
    void acknowledge(long lsn) throws SQLException {
        replicationFlushed = PgSession.later(replicationFlushed, lsn);
        replicationReceived = PgSession.later(replicationReceived, replicationFlushed);
        try {
            sendReplicationStatus(false);
        } catch (IOException | WireBuffer.Truncated e) {
            throw session.brokenConnection("the connection broke while acknowledging changes", e);
        }
    }

    /** See {@link PgSession#stopReplication}. */
    void stop() throws SQLException {
        try {
            sendReplicationStatus(false);
            channel.begin(PgProtocol.COPY_DONE);
            channel.end();
            channel.flush();
            finishReplication(true);
        } catch (IOException | WireBuffer.Truncated e) {
            throw session.brokenConnection("the connection broke while ending replication", e);
        }
    }

    private void finishReplication(boolean weEnded) throws IOException, SQLException {
        boolean doneSent = !weEnded;
        if (!weEnded) {
            channel.begin(PgProtocol.COPY_DONE);      // our half of the stream, too
            channel.end();
            channel.flush();
        }
        SQLException failure = null;
        while (true) {
            byte tag = channel.nextMessage();
            switch (tag) {
                case PgProtocol.COPY_DATA, PgProtocol.COPY_DONE, PgProtocol.COMMAND_COMPLETE,
                     PgProtocol.ROW_DESCRIPTION, PgProtocol.DATA_ROW -> channel.endMessage();
                case PgProtocol.ERROR_RESPONSE -> {
                    SQLException error = session.readError();
                    if (failure == null) {
                        failure = error;
                    }
                }
                case PgProtocol.READY_FOR_QUERY -> {
                    session.ready();
                    channel.endMessage();
                    session.replicating = false;
                    if (failure != null && !doneSent) {
                        throw failure;
                    }
                    return;
                }
                default -> session.handleAsynchronous(tag);
            }
        }
    }

    private void sendReplicationStatus(boolean replyNow) throws IOException, SQLException {
        WireBuffer out = channel.begin(PgProtocol.COPY_DATA);
        out.putByte((byte) 'r');
        putLong(out, replicationReceived);            // written
        putLong(out, replicationFlushed);             // flushed
        putLong(out, replicationFlushed);             // applied
        putLong(out, System.currentTimeMillis() * 1000 - PG_EPOCH_MICROS); // seclume-allow: the status message carries the wall-clock time the protocol asks for, it measures nothing
        out.putByte((byte) (replyNow ? 1 : 0));
        channel.end();
        channel.flush();
        replicationToldAt = System.nanoTime();
    }

    private static long longOf(WireBuffer in) {
        return ((long) in.getInt() << 32) | (in.getInt() & 0xffff_ffffL);
    }

    private static void putLong(WireBuffer out, long value) {
        out.putInt((int) (value >>> 32));
        out.putInt((int) value);
    }
}
