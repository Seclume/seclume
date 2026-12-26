package space.seclume.sqlserver.tds;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Function;

import space.seclume.internal.Transport;
import space.seclume.internal.jdbc.ConnectionFacts;
import space.seclume.sqlserver.jdbc.TdsConnection;

/**
 * A SQL Server of a few lines: every whole request goes to a function, and what it returns
 * comes back in packets. For what the driver sends and when, which a real server never says.
 */
final class ScriptedSqlServer implements Transport {

    /** A request: its type, its body, and the readable text in it. */
    record Request(int type, byte[] body) {

        /** The number of the system procedure a remote call names, or -1. */
        public int procedure() {
            return type == 3 && (body[22] & 0xff) == 0xff ? body[24] : -1;
        }

        /** The UTF-16 text of the body, what is no text left out. */
        public String text() {
            StringBuilder text = new StringBuilder();
            for (int i = 0; i + 1 < body.length; i++) {
                int c = body[i] & 0xff;
                if (c >= 32 && c < 127 && body[i + 1] == 0) {
                    text.append((char) c);
                    i++;
                }
            }
            return text.toString();
        }
    }

    private static final int PACKET = 1000;

    private final Function<Request, byte[]> script;
    private final List<Request> requests = new ArrayList<>();
    private final ByteArrayOutputStream pending = new ByteArrayOutputStream();
    private final ByteArrayOutputStream body = new ByteArrayOutputStream();
    private final ArrayDeque<ByteBuffer> answers = new ArrayDeque<>();
    private boolean open = true;

    public ScriptedSqlServer(Function<Request, byte[]> script) {
        this.script = script;
    }

    /** A connection to this server, logged in and in auto-commit mode. */
    public Connection connect() {
        return connect(session());
    }

    public TdsSession session() {
        return TdsSession.resume(this, 4096, "master", "scripted", 16);
    }

    public static Connection connect(TdsSession session) {
        return TdsConnection.resume(session,
                ConnectionFacts.fresh(Connection.TRANSACTION_READ_COMMITTED));
    }

    public List<Request> requests() {
        return requests;
    }

    /** How long a read waits for an answer that another thread's request may bring. */
    private long patience;

    /** A cancellation comes from another thread: its answer is waited for. */
    public ScriptedSqlServer patient() {
        patience = 5_000;
        return this;
    }

    private Runnable beforeRead;

    /** Run once when the driver reads next: its request is out, and nothing of the answer in. */
    public void beforeTheAnswer(Runnable run) {
        beforeRead = run;
    }

    @Override
    public synchronized int write(ByteBuffer from) {
        int written = from.remaining();
        byte[] bytes = new byte[written];
        from.get(bytes);
        pending.writeBytes(bytes);
        byte[] all = pending.toByteArray();
        int at = 0;
        while (all.length - at >= 8) {
            int length = (all[at + 2] & 0xff) << 8 | (all[at + 3] & 0xff);
            if (all.length - at < length) {
                break;
            }
            body.write(all, at + 8, length - 8);
            if ((all[at + 1] & 1) != 0) {
                Request request = new Request(all[at] & 0xff, body.toByteArray());
                body.reset();
                requests.add(request);
                answer(script.apply(request));
            }
            at += length;
        }
        pending.reset();
        pending.write(all, at, all.length - at);
        notifyAll();
        return written;
    }

    private void answer(byte[] tokens) {
        for (int at = 0; at < tokens.length; at += PACKET) {
            int size = Math.min(PACKET, tokens.length - at);
            answers.add(ByteBuffer.allocate(size + 8).put((byte) 4)
                    .put((byte) (at + size == tokens.length ? 1 : 0)).putShort((short) (size + 8))
                    .putInt(0).put(tokens, at, size).flip());
        }
    }

    @Override
    public synchronized int read(ByteBuffer into) throws IOException {
        Runnable now = beforeRead;
        beforeRead = null;
        if (now != null) {
            now.run();
        }
        if (answers.isEmpty() && patience > 0) {
            try {
                wait(patience);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        ByteBuffer next = answers.peek();
        if (next == null) {
            throw new IOException("the driver waits for an answer to nothing it asked");
        }
        int size = Math.min(into.remaining(), next.remaining());
        into.put(next.slice(next.position(), size));
        next.position(next.position() + size);
        if (!next.hasRemaining()) {
            answers.remove();
        }
        return size;
    }

    @Override
    public boolean isOpen() {
        return open;
    }

    @Override
    public void close() {
        open = false;
    }

    /** The tokens of an answer, one after the other. */
    static final class Answer {

        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        private Answer little(long value, int bytes) {
            for (int i = 0; i < bytes; i++) {
                out.write((int) (value >> (8 * i)));
            }
            return this;
        }

        public Answer done(int status, int command, long rows) {
            return little(0xfd, 1).little(status, 2).little(command, 2).little(rows, 8);
        }

        /** ENVCHANGE: a transaction began. */
        public Answer begun(long descriptor) {
            return little(0xe3, 1).little(11, 2).little(8, 1).little(8, 1).little(descriptor, 8)
                    .little(0, 1);
        }

        /** ENVCHANGE: it was committed (9) or rolled back (10). */
        public Answer ended(int how, long descriptor) {
            return little(0xe3, 1).little(11, 2).little(how, 1).little(0, 1).little(8, 1)
                    .little(descriptor, 8);
        }

        /** One column of nullable integers called {@code name}. */
        public Answer integers(String name) {
            little(0x81, 1).little(1, 2).little(0, 4).little(1, 2).little(0x26, 1).little(4, 1)
                    .little(name.length(), 1);
            out.writeBytes(name.getBytes(StandardCharsets.UTF_16LE));
            return this;
        }

        public Answer integer(int value) {
            return little(0xd1, 1).little(4, 1).little(value, 4);
        }

        /** The end of one call of a request, or of a statement in it. */
        public Answer doneInCall(int status, int command, long rows) {
            return little(0xff, 1).little(status, 2).little(command, 2).little(rows, 8);
        }

        public Answer doneCall(int status) {
            return little(0xfe, 1).little(status, 2).little(0xe0, 2).little(0, 8);
        }

        /** An integer a call hands back in an output parameter. */
        public Answer returned(int value) {
            return little(0xac, 1).little(0, 2).little(0, 1).little(1, 1).little(0, 4).little(0, 2)
                    .little(0x26, 1).little(4, 1).little(4, 1).little(value, 4);
        }

        /** An error of a statement. */
        public Answer error(int number, String text) {
            byte[] said = text.getBytes(StandardCharsets.UTF_16LE);
            little(0xaa, 1).little(4 + 1 + 1 + 2 + said.length + 1 + 1 + 4, 2).little(number, 4)
                    .little(1, 1).little(16, 1).little(text.length(), 2);
            out.writeBytes(said);
            return little(0, 1).little(0, 1).little(1, 4);
        }

        public byte[] bytes() {
            return Arrays.copyOf(out.toByteArray(), out.size());
        }
    }
}
