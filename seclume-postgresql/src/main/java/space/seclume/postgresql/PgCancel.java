package space.seclume.postgresql;

import java.io.IOException;
import java.sql.SQLException;
import java.sql.SQLNonTransientConnectionException;

import space.seclume.postgresql.PgSession.Settings;
import space.seclume.postgresql.wire.PgChannel;
import space.seclume.internal.WireBuffer;

/**
 * The connection beside a {@link PgSession} that a cancellation goes out on -
 * see {@link PgSession#cancel}. It runs on another thread than the statement,
 * so it is handed what it needs and has no session to touch.
 */
final class PgCancel {

    /** How long the end of a statement waits at most for its cancellation to have arrived. */
    private static final int CANCEL_WAIT_MILLIS = 2_000;

    private PgCancel() {
    }

    /**
     * Connects to {@code where} and asks it to stop what the server process runs.
     *
     * @param channel the connection to be cancelled, asked only whether it still waits
     * @param run the execution to stop, or null for whatever runs
     */
    static void send(PgChannel channel, Settings where, int process, int key,
                     space.seclume.internal.jdbc.CancelGate.Run run) throws SQLException {
        PgChannel aside;
        try {
            aside = PgChannel.connect(where.host(), where.port(),
                    where.connectTimeoutMillis());
        } catch (IOException | WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException("cannot reach "
                    + where.host() + ":" + where.port() + " to cancel", "08001", e);
        }
        try {
            PgLogin.negotiateTls(aside, where);
            space.seclume.internal.jdbc.CancelGate.send(run, () -> {
                if (channel.isAwaitingAnswer()) {
                    deliver(aside, process, key);
                }
            });
        } catch (WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException(
                    "the cancellation could not be sent: " + e.getMessage(), "08006", e);
        } finally {
            aside.close();
        }
    }

    /** Sends the request and waits for the server to close: by then the backend has it. */
    private static void deliver(PgChannel aside, int process, int key) throws SQLException {
        try {
            aside.sendCancelRequest(process, key);
        } catch (IOException e) {
            throw new SQLNonTransientConnectionException(
                    "the cancellation could not be sent: " + e.getMessage(), "08006", e);
        }
        space.seclume.internal.Transport stream = aside.transport();
        java.nio.ByteBuffer nothing = java.nio.ByteBuffer.allocateDirect(256);
        try {
            stream.networkTimeout(CANCEL_WAIT_MILLIS);
            while (stream.read(nothing) >= 0) {
                nothing.clear();
            }
        } catch (IOException late) {
            // It is on its way, and more there is not to know.
        }
    }
}
