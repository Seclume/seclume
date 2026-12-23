package space.seclume.postgresql;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.internal.jdbc.TlsMode;
import space.seclume.secret.CallbackSecretProvider;

/**
 * A replication stream against a scripted server.
 *
 * <p>A stream the server ended, and the one started after it on the same
 * connection:
 * <p>The old stream object still took itself for open: its {@code read()}
 * took the new stream's first change, its {@code acknowledge} sent a
 * position for the new stream, and its {@code close()} ended the new one.
 * Each stream now knows which start it was.
 */
@Timeout(60)
class ReplicationStreamWireTest {

    private static void writeInt(OutputStream out, int value) throws IOException {
        out.write(new byte[] {(byte) (value >>> 24), (byte) (value >>> 16),
            (byte) (value >>> 8), (byte) value});
    }

    private static void writeLong(OutputStream out, long value) throws IOException {
        writeInt(out, (int) (value >>> 32));
        writeInt(out, (int) value);
    }

    private static void message(OutputStream out, char tag, byte[] body) throws IOException {
        out.write(tag);
        writeInt(out, 4 + body.length);
        out.write(body);
    }

    private static void change(OutputStream out, long lsn, String data) throws IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write('w');
        writeLong(body, lsn);
        writeLong(body, lsn);
        writeLong(body, 0);
        body.write(data.getBytes(StandardCharsets.US_ASCII));
        message(out, 'd', body.toByteArray());
    }

    private static void startAnswer(OutputStream out) throws IOException {
        message(out, 'W', new byte[] {0, 0, 0});
    }

    private static void endAnswer(OutputStream out) throws IOException {
        message(out, 'c', new byte[0]);
        message(out, 'C', "START_REPLICATION\0".getBytes(StandardCharsets.US_ASCII));
        message(out, 'Z', new byte[] {'I'});
        out.flush();
    }

    /** One message the client sent: its tag and its body. */
    private record Sent(char tag, byte[] body) {
        long flushed() {
            // a status update: 'r', written, flushed, applied, clock, reply
            long value = 0;
            for (int i = 9; i < 17; i++) {
                value = (value << 8) | (body[i] & 0xff);
            }
            return value;
        }
    }

    private static Sent next(DataInputStream in) throws IOException {
        char tag = (char) in.readByte();
        return new Sent(tag, in.readNBytes(in.readInt() - 4));
    }

    @Test
    void anEndedStreamLeavesItsSuccessorAlone() throws Exception {
        List<Sent> afterTheSecondStart = new CopyOnWriteArrayList<>();
        try (ServerSocket listener = new ServerSocket()) {
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            CompletableFuture<Void> served = CompletableFuture.runAsync(() -> {
                try (Socket socket = listener.accept();
                     DataInputStream in = new DataInputStream(socket.getInputStream())) {
                    OutputStream out = socket.getOutputStream();
                    in.readNBytes(in.readInt() - 4);                      // startup
                    message(out, 'R', new byte[] {0, 0, 0, 0});
                    message(out, 'Z', new byte[] {'I'});
                    out.flush();
                    assertEquals('Q', next(in).tag());                   // the first stream
                    startAnswer(out);
                    change(out, 0x1, "first stream");
                    endAnswer(out);                                       // and the server ends it
                    Sent done;
                    do {
                        done = next(in);
                    } while (done.tag() == 'd');
                    assertEquals('c', done.tag(), "the client's half of the end");
                    assertEquals('Q', next(in).tag());                   // the second stream
                    startAnswer(out);
                    change(out, 0xB, "second stream, first change");
                    change(out, 0x1D, "second stream, second change");
                    out.flush();
                    while (true) {
                        Sent sent = next(in);
                        afterTheSecondStart.add(sent);
                        if (sent.tag() == 'c') {
                            endAnswer(out);
                            return;
                        }
                    }
                } catch (IOException gone) {
                    // the client went
                }
            });
            PgSession.Settings settings = settings(listener.getLocalPort());
            try (PgSession session = PgSession.open(settings)) {
                PgReplicationStream first = PgReplicationStream.start(session, "a", 0, Map.of());
                assertEquals(1, first.read().lsn());
                assertNull(first.read(), "the server ended it");

                PgReplicationStream second = PgReplicationStream.start(session, "b", 0, Map.of());
                assertNull(first.read(), "the ended stream does not take its successor's change");
                assertEquals("55000", assertThrows(java.sql.SQLException.class,
                        () -> first.acknowledge(5)).getSQLState());
                first.close();                                            // and does not end it

                PgReplicationStream.Change change = second.read();
                assertNotNull(change);
                assertEquals(0xB, change.lsn());
                assertArrayEquals("second stream, first change".getBytes(StandardCharsets.US_ASCII),
                        change.data());
                assertEquals(0x1D, second.read().lsn());
                assertArrayEquals("second stream, first change".getBytes(StandardCharsets.US_ASCII),
                        change.data(), "an earlier change keeps its bytes after later reads");
                second.acknowledge(0x1D);
                second.close();
            } finally {
                served.get(10, java.util.concurrent.TimeUnit.SECONDS);
            }
        }
        assertEquals('c', afterTheSecondStart.get(afterTheSecondStart.size() - 1).tag());
        for (Sent sent : afterTheSecondStart) {
            if (sent.tag() == 'd') {
                assertEquals('r', (char) sent.body()[0], "only status updates");
                assertTrue(sent.flushed() == 0 || sent.flushed() == 0x1D,
                        "a position the second stream made safe, not the first's 5: "
                                + Long.toHexString(sent.flushed()));
            }
        }
        assertEquals(1, afterTheSecondStart.stream().filter(s -> s.tag() == 'c').count(),
                "one end, the second stream's own");
    }

    private static PgSession.Settings settings(int port) {
        return new PgSession.Settings("127.0.0.1", port, "app", "app",
                new CallbackSecretProvider(64, target -> {
                    byte[] bytes = "decoy-password".getBytes(StandardCharsets.US_ASCII); // seclume-allow: a test password
                    MemorySegment.copy(bytes, 0, target, ValueLayout.JAVA_BYTE, 0, bytes.length);
                    return bytes.length;
                }),
                "seclume-test", 5_000, HostList.of("127.0.0.1", port),
                ResultLimit.NONE, TlsMode.OFF, space.seclume.internal.jdbc.TlsStack.AUTO,
                null, false, RequireAuth.of(null)).withReplication(true);
    }

    /**
     * A change that comes after a quiet wait past the status interval is
     * reported at once, while the caller holds it - not at its next read.
     */
    @Test
    void aChangeAfterALongQuietReportsAtOnce() throws Exception {
        CompletableFuture<Sent> reported = new CompletableFuture<>();
        try (ServerSocket listener = new ServerSocket()) {
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            CompletableFuture<Void> served = CompletableFuture.runAsync(() -> {
                try (Socket socket = listener.accept();
                     DataInputStream in = new DataInputStream(socket.getInputStream())) {
                    OutputStream out = socket.getOutputStream();
                    in.readNBytes(in.readInt() - 4);
                    message(out, 'R', new byte[] {0, 0, 0, 0});
                    message(out, 'Z', new byte[] {'I'});
                    out.flush();
                    assertEquals('Q', next(in).tag());
                    startAnswer(out);
                    out.flush();
                    Thread.sleep(10_500);                                // quiet
                    change(out, 0xC, "late change");
                    out.flush();
                    reported.complete(next(in));
                    Sent done;
                    do {
                        done = next(in);
                    } while (done.tag() == 'd');
                    endAnswer(out);
                } catch (IOException | InterruptedException gone) {
                    reported.completeExceptionally(gone);
                }
            });
            try (PgSession session = PgSession.open(settings(listener.getLocalPort()))) {
                PgReplicationStream stream = PgReplicationStream.start(session, "a", 0, Map.of());
                assertEquals(0xC, stream.read().lsn());
                // the caller works on the change now; the report has gone already
                Sent status = reported.get(5, java.util.concurrent.TimeUnit.SECONDS);
                assertEquals('d', status.tag());
                assertEquals('r', (char) status.body()[0]);
                assertEquals(0, status.flushed(), "nothing was acknowledged");
                stream.close();
            } finally {
                served.get(10, java.util.concurrent.TimeUnit.SECONDS);
            }
        }
    }
}
