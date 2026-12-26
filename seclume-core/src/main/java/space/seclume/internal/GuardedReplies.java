package space.seclume.internal;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;

import space.seclume.secret.SecretScope;

/**
 * What a server says until a login is over, for a client library that reads from a stream of
 * its own and makes a {@code String} of what it does not like. A server that repeats the
 * password in its refusal had it in the exception, in the log and in the heap dump after all.
 *
 * <p>The answers are read into native memory, one line or one frame at a time and never less,
 * so that a secret cut in two is found as well; the secret is overwritten there
 * ({@link EchoMask}), and only then the client gets them. From the answer on that ends the login
 * nothing is looked at any more.
 */
public final class GuardedReplies implements AutoCloseable {

    /** Where the bytes come from. */
    @FunctionalInterface
    public interface Source {
        int read(ByteBuffer into) throws IOException;
    }

    /** How the protocol cuts its answers. */
    public interface Units {

        /**
         * The length of the first answer in {@code data}, or -1 where more of it is to come.
         *
         * @throws IOException if that is no answer of the protocol
         */
        int first(MemorySegment data, int length) throws IOException;

        /** Whether the login is over with this answer. */
        boolean last(MemorySegment answer, int length);

        /**
         * Whether the server may repeat in it what it was sent. One that says something else is
         * left as it is: four letters of a password - {@code PONG}, {@code port} - may stand
         * in any answer, and masked the client could not read it.
         */
        default boolean mayRepeat(MemorySegment answer, int length) {
            return true;
        }
    }

    private static final int FIRST = 4 * 1024;
    /** No answer to a login is that long. */
    private static final int MOST = 1024 * 1024;

    private final Units units;
    private SecretScope[] secrets = {};              // guarded by this
    private boolean closed;                          // guarded by this

    // Of the thread that reads alone. Left to the collector: that thread may be waiting for
    // bytes in it when another closes the connection. Nothing but masked answers stays there.
    private MemorySegment data = Arena.ofAuto().allocate(FIRST);
    private int filled;
    private int ready;
    private int taken;
    private boolean last;

    public GuardedReplies(Units units) {
        this.units = units;
    }

    /**
     * Said before the secret goes out, in each of the forms it is sent in. A copy, which is
     * wiped when the login is over or the connection closed.
     */
    public synchronized void sending(MemorySegment secret, int length) {
        if (closed || length <= 0) {
            return;
        }
        SecretScope copy = SecretScope.allocateShared(length);
        MemorySegment.copy(secret, 0, copy.segment(), 0, length);
        copy.length(length);
        secrets = java.util.Arrays.copyOf(secrets, secrets.length + 1);
        secrets[secrets.length - 1] = copy;
    }

    /** Whether the login is over and all of its answers are taken: read past this one from now on. */
    public boolean over() {
        return last && empty();
    }

    /** Whether nothing is here that was not taken: behind it the connection may change its state. */
    public boolean empty() {
        return taken == filled;
    }

    /** As {@link java.io.InputStream#read(byte[], int, int)}. */
    public int read(byte[] target, int offset, int length, Source source) throws IOException {
        if (length == 0) {
            return 0;
        }
        while (taken == ready) {
            if (ready != 0) {
                forgetTaken();
            }
            if (!next()) {
                makeRoom();
                int read = source.read(data.asByteBuffer().position(filled));
                if (read < 0) {
                    if (filled == 0) {
                        return -1;
                    }
                    maskAnswer(filled);              // half of one, and there is no more
                    ready = filled;
                } else {
                    filled += read;
                }
            }
        }
        int count = Math.min(length, ready - taken);
        MemorySegment.copy(data, ValueLayout.JAVA_BYTE, taken, target, offset, count);
        taken += count;
        return count;
    }

    /** Makes the first answer that is there whole ready. */
    private boolean next() throws IOException {
        int end = filled == 0 ? -1 : units.first(data.asSlice(0, filled), filled);
        if (end == -1) {
            return false;
        }
        boolean over = units.last(data.asSlice(0, end), end);
        maskAnswer(end);
        if (over) {
            last = true;
            close();
            end = filled;                            // what came with it is none of the login's
        }
        ready = end;
        return true;
    }

    private synchronized void maskAnswer(int length) {
        if (units.mayRepeat(data.asSlice(0, length), length)) {
            for (SecretScope secret : secrets) {
                EchoMask.mask(data, length, secret.segment(), secret.length());
            }
        }
    }

    private void forgetTaken() {
        MemorySegment.copy(data, ready, data, 0, filled - ready);
        data.asSlice(filled - ready, ready).fill((byte) 0);
        filled -= ready;
        ready = 0;
        taken = 0;
    }

    private void makeRoom() throws IOException {
        if (filled < data.byteSize()) {
            return;
        }
        if (filled >= MOST) {
            throw new IOException("the server's answer to the login is longer than " + MOST
                    + " bytes");
        }
        MemorySegment larger = Arena.ofAuto().allocate(data.byteSize() * 4);
        MemorySegment.copy(data, 0, larger, 0, filled);
        data.fill((byte) 0);
        data = larger;
    }

    /** The copies of the secret go; what was read already is still given out. */
    @Override
    public synchronized void close() {
        closed = true;
        for (SecretScope secret : secrets) {
            secret.close();
        }
        secrets = new SecretScope[0];
    }
}
