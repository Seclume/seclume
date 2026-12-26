package space.seclume.nats;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.ByteBuffer;

import space.seclume.internal.NetworkTimeouts;
import space.seclume.internal.Transport;

/**
 * The socket the NATS client opened, as seclume's TLS - or, without TLS, the
 * CONNECT line - writes to it: through its streams, which take arrays only.
 */
final class SocketStreamTransport implements Transport, NetworkTimeouts.Watched {

    private final Socket socket;
    private final InputStream in;
    private final OutputStream out;

    /** How long a write may take, in milliseconds; 0 for as long as it does. */
    private final int writeTimeout;
    /** When the write under way began; 0 while there is none. */
    private volatile long writingSince;

    SocketStreamTransport(Socket socket, InputStream in, OutputStream out, int writeTimeout) {
        this.socket = socket;
        this.in = in;
        this.out = out;
        this.writeTimeout = writeTimeout;
        NetworkTimeouts.watch(this, writeTimeout);
    }

    @Override
    public long busySince() {
        return writingSince;
    }

    @Override
    public int timeoutMillis() {
        return writeTimeout;
    }

    /** A server that stopped reading: the write fails, and the client opens another connection. */
    @Override
    public void expire() {
        close();
    }

    private void send(byte[] bytes, int from, int length) throws IOException {
        long now = System.nanoTime();
        writingSince = now == 0 ? 1 : now;
        try {
            out.write(bytes, from, length);
            out.flush();
        } finally {
            writingSince = 0;
        }
    }

    @Override
    public int read(ByteBuffer into) throws IOException {
        int rem = into.remaining();
        if (rem == 0) {
            return 0;
        }
        if (into.hasArray()) {
            int n = in.read(into.array(), into.arrayOffset() + into.position(), rem);
            if (n > 0) {
                into.position(into.position() + n);
            }
            return n;
        }
        byte[] buf = new byte[Math.min(rem, 16 * 1024)];
        int n = in.read(buf, 0, buf.length);
        if (n > 0) {
            into.put(buf, 0, n);
        }
        return n;
    }

    @Override
    public int write(ByteBuffer from) throws IOException {
        int rem = from.remaining();
        if (rem == 0) {
            return 0;
        }
        if (from.hasArray()) {
            send(from.array(), from.arrayOffset() + from.position(), rem);
            from.position(from.limit());
            return rem;
        }
        // Native bytes - the CONNECT line with the password, when there is no
        // TLS - and a stream that takes an array: one of its own, wiped as
        // soon as the stream has had it, however that ended.
        byte[] buf = new byte[rem]; // seclume-allow: the stream takes an array; wiped below
        try {
            from.get(buf);
            send(buf, 0, rem);
        } finally {
            java.util.Arrays.fill(buf, (byte) 0);
        }
        return rem;
    }

    @Override
    public boolean isOpen() {
        return !socket.isClosed();
    }

    @Override
    public void close() {
        NetworkTimeouts.forget(this);
        try {
            socket.close();
        } catch (IOException ignored) {
            // On close an error has no consequences.
        }
    }
}
