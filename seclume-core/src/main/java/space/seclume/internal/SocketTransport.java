package space.seclume.internal;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;

/**
 * The {@link Transport} every driver has been using all along, now behind the
 * interface: a blocking {@link SocketChannel}.
 *
 * <p>This is the implementation to compare the FFM one against, and the one to
 * fall back to. It stays the default for as long as the other has not earned
 * the place by measurement - the design note claims the syscall route brings
 * buffers that never pass through the Java heap and one indirection fewer on
 * the hot path, and a claim of that shape is exactly what this project does not
 * take on trust.
 */
public final class SocketTransport implements Transport, NetworkTimeouts.Watched {

    private final SocketChannel channel;

    /** See {@link #networkTimeout}; 0 for none. */
    private volatile int timeoutMillis;
    /** When the read under way began; 0 while none waits. */
    private volatile long readingSince;
    /**
     * And the write. Two, because two threads can be at it - a cancellation writes while the
     * statement's own thread waits in a read: with one between them, the end of the write
     * said that nothing was waiting, and the read had no timeout any more.
     */
    private volatile long writingSince;
    /** Closed by the watch rather than by anybody else. */
    private volatile boolean timedOut;
    /** When bytes last went either way - for saying why a connection ended. */
    private volatile long lastTraffic = System.nanoTime();

    /**
     * Silence longer than this, then a broken connection: the failure says so,
     * because that is what an idle timeout somewhere in between looks like.
     */
    static volatile long quietMillis = 30_000;

    /** After this much silence the platform starts asking whether the peer is still there. */
    static final int KEEPALIVE_IDLE_SECONDS = 60;

    private SocketTransport(SocketChannel channel) {
        this.channel = channel;
    }

    /**
     * Opens a connection, with the socket options every driver wants.
     *
     * <p>{@code TCP_NODELAY} because a handshake consists of small messages
     * that have to leave at once - with Nagle each one waits for the next.
     *
     * <p>{@code SO_KEEPALIVE}, probing after a minute of silence where the
     * platform lets that be set: a pooled connection sits idle for minutes,
     * and every firewall, NAT and load balancer on the way forgets an idle
     * flow sooner or later - Azure's after four minutes - without telling
     * either end. The next statement then meets a connection that is gone,
     * as "Communications link failure" or "Got minus one from a read call".
     * A probe a minute keeps the flow alive in all of them, and finds a peer
     * that really went away.
     */
    public static SocketTransport connect(String host, int port, int connectTimeoutMillis)
            throws IOException {
        SocketChannel channel = SocketChannel.open();
        boolean interrupted = Thread.interrupted();             // as read() has it
        try {
            channel.socket().connect(new InetSocketAddress(host, port), connectTimeoutMillis);
            channel.configureBlocking(true);
            channel.setOption(StandardSocketOptions.TCP_NODELAY, Boolean.TRUE);
            keepAlive(channel);
            return new SocketTransport(channel);
        } catch (IOException e) {
            channel.close();
            throw e;
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static void keepAlive(SocketChannel channel) throws IOException {
        channel.setOption(StandardSocketOptions.SO_KEEPALIVE, Boolean.TRUE);
        java.util.Set<java.net.SocketOption<?>> supported = channel.supportedOptions();
        if (supported.contains(jdk.net.ExtendedSocketOptions.TCP_KEEPIDLE)) {
            channel.setOption(jdk.net.ExtendedSocketOptions.TCP_KEEPIDLE, KEEPALIVE_IDLE_SECONDS);
        }
        if (supported.contains(jdk.net.ExtendedSocketOptions.TCP_KEEPINTERVAL)) {
            channel.setOption(jdk.net.ExtendedSocketOptions.TCP_KEEPINTERVAL, 10);
        }
        if (supported.contains(jdk.net.ExtendedSocketOptions.TCP_KEEPCOUNT)) {
            channel.setOption(jdk.net.ExtendedSocketOptions.TCP_KEEPCOUNT, 5);
        }
    }

    /** Whether keepalive is on - for the tests. */
    boolean keepsAlive() throws IOException {
        return channel.getOption(StandardSocketOptions.SO_KEEPALIVE);
    }

    /**
     * What a connection that ended after a long silence says about it.
     *
     * @param end what the driver would have seen - null for an end of stream
     */
    private IOException afterSilence(long quietNanos, IOException end) {
        long seconds = quietNanos / 1_000_000_000L;
        return new IOException("the connection was cut after " + seconds + " s without "
                + "traffic - that matches an idle timeout between here and the server (a "
                + "firewall, a NAT, a load balancer) or the server's own (wait_timeout, "
                + "idle_session_timeout); keepalive probes after " + KEEPALIVE_IDLE_SECONDS
                + " s keep most of them from happening"
                + (end == null ? "" : ": " + end.getMessage()), end);
    }

    /** Wraps a channel somebody else opened - for tests over a loopback pair. */
    public static SocketTransport wrap(SocketChannel channel) {
        return new SocketTransport(channel);
    }

    /**
     * This end's address, as the peer sees the connection - Oracle's Kerberos
     * exchange names it; null when the socket cannot say.
     */
    public java.net.InetAddress localAddress() {
        try {
            return channel.getLocalAddress() instanceof java.net.InetSocketAddress local
                    ? local.getAddress() : null;
        } catch (IOException closed) {
            return null;
        }
    }

    /**
     * Sets aside an interrupt from before this call; the thread has it back at the end. A
     * {@code SocketChannel} closes itself under a thread that was interrupted already, so the
     * rollback in a {@code finally} after an {@code InterruptedException} broke the connection
     * instead of rolling back - the drivers on {@code java.net.Socket} do not know this. An
     * interrupt that arrives while the call waits still ends it, and the connection with it:
     * a wait somebody gave up on.
     */
    @Override
    public int read(ByteBuffer into) throws IOException {
        boolean interrupted = Thread.interrupted();
        try {
            return reading(into);
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /** See {@link #readPatience}; 0 for none. */
    private volatile int patienceMillis;

    /**
     * How long a read waits for a first byte before it gives up <b>without ending the
     * connection</b>, as {@link java.net.Socket#setSoTimeout} has it: for a client library that
     * takes such a timeout for "nothing yet" and asks again, where {@link #networkTimeout} is
     * the end. A write waits as long as it takes. 0 is for ever.
     */
    public void readPatience(int millis) {
        patienceMillis = Math.max(0, millis);
    }

    /**
     * Through the socket adaptor, which alone has a read that gives up: it goes by way of an
     * array, so only while nothing is there.
     */
    private int patiently(ByteBuffer into, int millis) throws IOException {
        java.net.Socket socket = channel.socket();
        socket.setSoTimeout(millis);
        byte[] some = new byte[Math.min(into.remaining(), 4096)]; // seclume-allow: what the peer sent, ciphertext under TLS
        int read = socket.getInputStream().read(some, 0, some.length);
        if (read > 0) { // mutation-equivalent: (>= for >) asked for one byte or more it never gives none
            into.put(some, 0, read);
            lastTraffic = System.nanoTime();
        }
        return read;
    }

    private int reading(ByteBuffer into) throws IOException {
        int patience = patienceMillis;
        if (patience > 0 && into.hasRemaining() && bytesWaiting() == 0) {
            return patiently(into, patience);
        }
        long quiet = System.nanoTime() - lastTraffic;
        int read;
        if (timeoutMillis == 0) {
            try {
                read = channel.read(into);
            } catch (IOException e) {
                throw quiet > quietMillis * 1_000_000L ? afterSilence(quiet, e) : e;
            }
        } else {
            readingSince = System.nanoTime();
            try {
                read = channel.read(into);
            } catch (IOException e) {
                throw timedOut ? timeout(e)
                        : quiet > quietMillis * 1_000_000L ? afterSilence(quiet, e) : e;
            } finally {
                readingSince = 0;
            }
        }
        if (read < 0 && quiet > quietMillis * 1_000_000L) {
            // An end of stream after a long silence is not the server
            // finishing a conversation - it is somebody in between, or the
            // server, having given up on an idle connection.
            throw afterSilence(quiet, null);
        }
        if (read > 0) {
            lastTraffic = System.nanoTime();
        }
        return read;
    }

    /** With an interrupt from before set aside, as {@link #read} does. */
    @Override
    public int write(ByteBuffer from) throws IOException {
        boolean interrupted = Thread.interrupted();
        try {
            return writing(from);
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private int writing(ByteBuffer from) throws IOException {
        long quiet = System.nanoTime() - lastTraffic;
        int written;
        if (timeoutMillis == 0) {
            try {
                written = channel.write(from);
            } catch (IOException e) {
                throw quiet > quietMillis * 1_000_000L ? afterSilence(quiet, e) : e;
            }
        } else {
            writingSince = System.nanoTime();
            try {
                written = channel.write(from);
            } catch (IOException e) {
                throw timedOut ? timeout(e)
                        : quiet > quietMillis * 1_000_000L ? afterSilence(quiet, e) : e;
            } finally {
                writingSince = 0;
            }
        }
        if (written > 0) {
            lastTraffic = System.nanoTime();
        }
        return written;
    }

    private boolean carriesSecrets;

    /** For a connection to a secret manager, see {@link Transport#carriesSecrets}. */
    SocketTransport forSecrets() {
        carriesSecrets = true;
        return this;
    }

    @Override
    public boolean carriesSecrets() {
        return carriesSecrets;
    }

    /**
     * Watched from now on: a read or write waiting longer than this closes
     * the connection. The blocking calls stay what they were; the waiting is
     * noticed by {@link NetworkTimeouts}, not measured here.
     */
    @Override
    public int networkTimeoutMillis() {
        return timeoutMillis;
    }

    @Override
    public void networkTimeout(int millis) throws IOException {
        if (millis < 0) {
            throw new IOException("a network timeout cannot be negative: " + millis);
        }
        if (!channel.isOpen()) {
            throw new IOException("the connection is closed");
        }
        timeoutMillis = millis;
        NetworkTimeouts.watch(this, millis);
    }

    @Override
    public long busySince() {
        long reading = readingSince;
        long writing = writingSince;
        // The one that has waited longer; nanoTime has no order but by difference.
        return reading == 0 || (writing != 0 && writing - reading < 0) ? writing : reading;
    }

    @Override
    public int timeoutMillis() {
        return timeoutMillis;
    }

    @Override
    public void expire() {
        timedOut = true;
        close();
    }

    private java.net.SocketTimeoutException timeout(IOException cause) {
        java.net.SocketTimeoutException timeout = new java.net.SocketTimeoutException(
                "no answer within the network timeout of " + timeoutMillis
                        + " ms - the connection was closed");
        timeout.initCause(cause);
        return timeout;
    }

    /**
     * Through the socket adaptor, which is the only route the JDK offers.
     *
     * <p>{@code SocketChannel} has no {@code sendUrgentData} of its own; the
     * adaptor {@link SocketChannel#socket()} returns does, and it reaches the
     * same descriptor. Measured rather than assumed - the adaptor declines
     * several things and this is not one of them.
     */
    @Override
    public void sendUrgent(int value) throws IOException {
        channel.socket().sendUrgentData(value);
    }

    @Override
    public boolean isOpen() {
        return channel.isOpen();
    }

    /** The socket's input stream, for {@link #bytesWaiting} only: FIONREAD, nothing read. */
    private java.io.InputStream probe;

    @Override
    public int bytesWaiting() {
        try {
            java.io.InputStream in = probe;
            if (in == null) {
                in = channel.socket().getInputStream();
                probe = in;
            }
            return in.available();
        } catch (IOException | RuntimeException e) {
            return -1;
        }
    }

    /**
     * One read that does not wait: nothing to read means the peer is still
     * there. Three system calls, and only after {@code quietMillis} of
     * silence - a connection used a moment ago is not asked.
     */
    @Override
    public synchronized boolean goneWhileQuiet(long quietMillis) {
        if (!channel.isOpen()) {
            return true;
        }
        if (System.nanoTime() - lastTraffic < quietMillis * 1_000_000L || busySince() != 0) {
            return false;
        }
        try {
            channel.configureBlocking(false);
            try {
                return channel.read(ByteBuffer.allocateDirect(1)) != 0;
            } finally {
                channel.configureBlocking(true);
            }
        } catch (IOException | RuntimeException e) {
            return true;
        }
    }

    @Override
    public void close() {
        NetworkTimeouts.forget(this);
        try {
            channel.close();
        } catch (IOException ignored) {
            // On close an error has no consequences.
        }
    }
}
