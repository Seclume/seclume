package space.seclume.postgresql;

import java.io.IOException;
import java.sql.SQLException;
import java.util.List;

import space.seclume.postgresql.wire.PgChannel;
import space.seclume.internal.WireBuffer;

/**
 * {@code COPY} from and to a stream of the caller's, on a {@link PgSession}.
 *
 * <p>One object for one COPY. While the caller's stream is read or written the
 * session takes no other statement - see {@link PgSession#loading}.
 */
final class PgCopy {

    /** How much of the caller's stream goes into one CopyData message. */
    private static final int COPY_CHUNK = 64 * 1024;

    private final PgSession session;
    private final PgChannel channel;

    PgCopy(PgSession session, PgChannel channel) {
        this.session = session;
        this.channel = channel;
    }

    /** What stopped the caller's stream, once the server's answer has been read to its end. */
    private static SQLException streamFailed(String doing, Throwable failed) {
        if (failed instanceof RuntimeException own) {
            throw own;                      // the caller's, and the session is in step
        }
        if (failed instanceof Error own) {
            throw own;
        }
        return new SQLException(doing + failed.getMessage(), "58030", failed);
    }

    /** See {@link PgSession#copyIn}. */
    long copyIn(String sql, java.io.InputStream data) throws SQLException {
        PgSession.noNul(sql);
        session.flushPipeline();
        Throwable reading = null;
        try {
            // What waits is settled first, in a round trip of its own: behind a setting that
            // failed, the COPY would still run and wait for data nobody sends.
            session.flushPending();
            WireBuffer out = session.command(PgProtocol.QUERY);
            out.putCString(sql);
            channel.end();
            channel.flush();
            session.fields = List.of();
            SQLException failure = null;
            while (true) {
                byte tag = channel.nextMessage();
                switch (tag) {
                    case PgProtocol.COPY_IN_RESPONSE -> {
                        channel.endMessage();
                        reading = streamIn(data);
                    }
                    case PgProtocol.COPY_OUT_RESPONSE -> {
                        // Thrown here, the rows the server streams next were read by
                        // whoever called next (review, 15.12.2026): they are read to the
                        // end and dropped, and the failure is thrown at ReadyForQuery.
                        channel.endMessage();
                        if (failure == null) {
                            failure = new SQLException("copyIn was given a COPY ... TO "
                                    + "statement - use copyOut", "42601");
                        }
                    }
                    case PgProtocol.COPY_DATA, PgProtocol.COPY_DONE -> channel.endMessage();
                    case PgProtocol.COPY_BOTH_RESPONSE -> throw session.unaskedCopyBoth();
                    case PgProtocol.COMMAND_COMPLETE -> {
                        session.lastCommandTag = session.commandComplete();
                        channel.endMessage();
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
                        session.settleParses();
                        if (reading != null) {
                            throw streamFailed("reading the data for COPY failed - nothing "
                                    + "was copied: ", reading);
                        }
                        if (failure != null) {
                            throw failure;
                        }
                        return copiedRows();
                    }
                    default -> session.handleAsynchronous(tag);
                }
            }
        } catch (IOException | WireBuffer.Truncated e) {
            throw session.brokenConnection("the connection broke during COPY", e);
        }
    }

    /**
     * Sends the caller's stream as CopyData, then CopyDone - or CopyFail when
     * the stream could not be read. What stopped it is returned, whatever it was: thrown
     * from here, it left the server waiting for the rest.
     */
    private Throwable streamIn(java.io.InputStream data) throws IOException {
        byte[] chunk = new byte[COPY_CHUNK]; // seclume-allow: the caller's bulk data, not a secret
        java.lang.foreign.MemorySegment view = java.lang.foreign.MemorySegment.ofArray(chunk);
        while (true) {
            int read;
            session.loading = true;
            try {
                read = data.read(chunk);
            } catch (Throwable failed) {
                session.refuseCopy("the client could not read its data: "
                        + failed.getClass().getSimpleName());
                return failed;
            } finally {
                session.loading = false;
            }
            if (read < 0) {
                break;
            }
            if (read > 0) {
                WireBuffer out = channel.begin(PgProtocol.COPY_DATA);
                out.putBytes(view, 0, read);
                channel.end();
                channel.flush();
            }
        }
        channel.begin(PgProtocol.COPY_DONE);
        channel.end();
        channel.flush();
        return null;
    }

    /** See {@link PgSession#copyOut}. */
    long copyOut(String sql, java.io.OutputStream sink) throws SQLException {
        PgSession.noNul(sql);
        session.flushPipeline();
        Throwable writing = null;
        try {
            // What waits is settled first, in a round trip of its own: behind a setting that
            // failed, the COPY would still run and wait for data nobody sends.
            session.flushPending();
            WireBuffer out = session.command(PgProtocol.QUERY);
            out.putCString(sql);
            channel.end();
            channel.flush();
            session.fields = List.of();
            SQLException failure = null;
            byte[] chunk = new byte[0]; // seclume-allow: the caller's bulk data, not a secret
            while (true) {
                byte tag = channel.nextMessage();
                switch (tag) {
                    case PgProtocol.COPY_OUT_RESPONSE, PgProtocol.COPY_DONE ->
                            channel.endMessage();
                    case PgProtocol.COPY_DATA -> {
                        int length = channel.messageRemaining();
                        if (writing == null) {
                            if (chunk.length < length) {
                                chunk = new byte[Math.max(length, 8192)]; // seclume-allow: the caller's bulk data, not a secret
                            }
                            WireBuffer in = channel.message();
                            java.lang.foreign.MemorySegment.copy(in.segment(), in.position(),
                                    java.lang.foreign.MemorySegment.ofArray(chunk), 0, length);
                            session.loading = true;
                            try {
                                sink.write(chunk, 0, length);
                            } catch (Throwable failed) {
                                writing = failed;
                            } finally {
                                session.loading = false;
                            }
                        }
                        channel.endMessage();
                    }
                    case PgProtocol.COPY_BOTH_RESPONSE -> throw session.unaskedCopyBoth();
                    case PgProtocol.COPY_IN_RESPONSE -> {
                        channel.endMessage();
                        WireBuffer fail = session.command(PgProtocol.COPY_FAIL);
                        fail.putCString("copyOut was given a COPY ... FROM statement");
                        channel.end();
                        channel.flush();
                        if (failure == null) {
                            failure = new SQLException("copyOut was given a COPY ... FROM "
                                    + "statement - use copyIn", "42601");
                        }
                    }
                    case PgProtocol.COMMAND_COMPLETE -> {
                        session.lastCommandTag = session.commandComplete();
                        channel.endMessage();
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
                        session.settleParses();
                        if (failure != null) {
                            throw failure;
                        }
                        if (writing != null) {
                            throw streamFailed("writing the COPY output failed: ", writing);
                        }
                        return copiedRows();
                    }
                    default -> session.handleAsynchronous(tag);
                }
            }
        } catch (IOException | WireBuffer.Truncated e) {
            throw session.brokenConnection("the connection broke during COPY", e);
        }
    }

    /** The count in the last command tag, {@code COPY 42}. */
    private long copiedRows() {
        String tag = session.lastCommandTag;
        if (tag != null && tag.startsWith("COPY ")) {
            try {
                return Long.parseLong(tag.substring(5).trim());
            } catch (NumberFormatException ignored) {
                // a server that does not count - none known
            }
        }
        return -1;
    }
}
