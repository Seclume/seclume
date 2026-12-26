package space.seclume.oracle.jdbc;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import space.seclume.internal.Transport;
import space.seclume.internal.WireBuffer;
import space.seclume.internal.jdbc.ConnectionFacts;
import space.seclume.oracle.OracleSession;
import space.seclume.oracle.net.OracleColumn;
import space.seclume.oracle.net.OracleNumber;

/**
 * An Oracle of a few lines: every request goes to a function, and what it returns is the
 * answer. For what the driver asks and when, and for answers a real server gives only with
 * another character set, a table of thousands of rows or a bad day.
 */
final class ScriptedOracleServer implements Transport {

    /** The functions of the calls the driver makes. */
    static final int FETCH = 5;
    static final int COMMIT = 14;
    static final int ROLLBACK = 15;
    static final int EXECUTE = 94;

    /** One call of the driver, what it carries in front of it left aside. */
    record Request(int function, byte[] body) {

        String text() {
            return new String(body, StandardCharsets.ISO_8859_1);
        }
    }

    private static final int PACKET = 8000;

    private final Function<Request, byte[]> script;
    private final List<Request> requests = new ArrayList<>();
    private final ByteArrayOutputStream written = new ByteArrayOutputStream();
    private ByteBuffer answer = ByteBuffer.allocate(0);
    private boolean open = true;

    ScriptedOracleServer(Function<Request, byte[]> script) {
        this.script = script;
    }

    Connection connect(boolean autoCommit) {
        return OraConnection.resume(OracleSession.resume(this, 319, 3, false),
                new ConnectionFacts(autoCommit, false, Connection.TRANSACTION_READ_COMMITTED,
                        0, 0, Map.of()));
    }

    List<Request> requests() {
        return requests;
    }

    long calls(int function) {
        return requests.stream().filter(r -> r.function() == function).count();
    }

    @Override
    public int read(ByteBuffer into) throws IOException {
        if (!answer.hasRemaining()) {
            if (written.size() == 0) {
                throw new IOException("the driver waits for an answer to nothing it asked");
            }
            byte[] sent = unpacked(written.toByteArray());
            written.reset();
            Request request = new Request(sent[0] == 3 ? sent[1] & 0xff : -1, sent);
            if (sent[0] == 17) {
                // Cursors given back ride in front: 17, 105, a sequence, a list - and the call
                // behind them begins with a 3 and its function.
                for (int at = 3; at + 1 < sent.length; at++) {
                    int function = sent[at + 1] & 0xff;
                    if (sent[at] == 3 && (function == EXECUTE || function == FETCH
                            || function == COMMIT || function == ROLLBACK)) {
                        request = new Request(function, Arrays.copyOfRange(sent, at, sent.length));
                        break;
                    }
                }
            }
            requests.add(request);
            answer = ByteBuffer.wrap(packed(script.apply(request)));
        }
        int size = Math.min(into.remaining(), answer.remaining());
        into.put(answer.slice(answer.position(), size));
        answer.position(answer.position() + size);
        return size;
    }

    private static byte[] unpacked(byte[] sent) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        ByteBuffer packets = ByteBuffer.wrap(sent);
        while (packets.remaining() >= 8) {
            int start = packets.position();
            int length = packets.getInt();
            body.write(sent, start + 10, length - 10);
            packets.position(start + length);
        }
        return body.toByteArray();
    }

    private static byte[] packed(byte[] body) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int at = 0; at < body.length; at += PACKET) {
            int size = Math.min(PACKET, body.length - at);
            out.writeBytes(ByteBuffer.allocate(10 + size).putInt(10 + size).put((byte) 6)
                    .put((byte) 0).putShort((short) 0)
                    .putShort((short) (at + size == body.length ? 0x2000 : 0))
                    .put(body, at, size).array());
        }
        return out.toByteArray();
    }

    @Override
    public int write(ByteBuffer from) {
        int size = from.remaining();
        while (from.hasRemaining()) {
            written.write(from.get());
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

    static OracleColumn column(String name, int type, int size) {
        boolean text = type == OracleColumn.TYPE_VARCHAR || type == OracleColumn.TYPE_CLOB;
        return new OracleColumn(name, type, 0, type == OracleColumn.TYPE_NUMBER ? -127 : 0, size,
                size, text ? 873 : 0, true);
    }

    static byte[] number(String value) {
        try (WireBuffer out = new WireBuffer(64)) {
            OracleNumber.encodeText(out, value);
            byte[] bytes = new byte[out.position() - 1];
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] = out.getByte(i + 1);
            }
            return bytes;
        }
    }

    static byte[] text(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    /** The messages of an answer, one after the other. */
    static final class Answer {

        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        Answer put(int... bytes) {
            for (int b : bytes) {
                out.write(b);
            }
            return this;
        }

        /** Oracle's number of variable width: how many bytes, then those. */
        Answer count(long value) {
            int bytes = (64 - Long.numberOfLeadingZeros(value) + 7) / 8;
            out.write(bytes);
            for (int i = bytes - 1; i >= 0; i--) {
                out.write((int) (value >>> (8 * i)));
            }
            return this;
        }

        /** A value: its length and its bytes, in chunks where they are more than 252. */
        Answer value(byte[] value) {
            if (value.length <= 252) {
                out.write(value.length);
                out.writeBytes(value);
                return this;
            }
            out.write(0xfe);
            for (int at = 0; at < value.length; at += 200) {
                int size = Math.min(200, value.length - at);
                count(size);
                out.write(value, at, size);
            }
            return count(0);
        }

        Answer describe(OracleColumn... columns) {
            put(16, 0).count(100).count(columns.length).put(0);
            int place = 1;
            for (OracleColumn column : columns) {
                put(column.type(), 0, column.precision(), column.scale())
                        .count(column.bufferSize()).count(0).count(0).count(0).count(0)
                        .count(column.charset()).put(column.charset() == 0 ? 0 : 1)
                        .count(column.maxSize()).count(0).put(1, column.name().length())
                        .count(column.name().length()).value(text(column.name()))
                        .count(0).count(0).count(place++).count(0).put(0, 0).count(0).count(0)
                        .put(0, 0);
            }
            return count(0).put(0).count(0).count(0).count(0).count(0).put(0);
        }

        Answer header() {
            return put(6, 0).count(0).count(0).count(0).count(0).count(0).put(0);
        }

        Answer row(byte[]... values) {
            put(7);
            for (byte[] value : values) {
                value(value);
            }
            return this;
        }

        /** The values of a call's output binds, each with a return code. */
        Answer outputs(byte[]... values) {
            put(7);
            for (byte[] value : values) {
                value(value).count(0);
            }
            return this;
        }

        byte[] end(int error, long rows, int cursor) {
            put(4).count(1).count(1).count(rows).count(error).count(0).count(0).count(cursor)
                    .count(0).put(0, 0, 0, 0, 0, 0).count(0).count(0).put(0).count(0).count(0)
                    .count(0).put(0, 0).count(0).count(0).count(0).count(0).count(0).count(0)
                    .count(error).count(rows).count(0).count(0);
            if (error != 0) {
                value(text("ORA-0" + error));
            }
            return out.toByteArray();
        }
    }
}
