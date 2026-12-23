package space.seclume.sqlserver.tds;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * mssql-jdbc's {@code multiSubnetFailover=true}: an availability group's
 * listener that spans subnets has one address per subnet, and only the one in
 * the primary's subnet answers. Dialled one after another, every dead address
 * costs a whole connect timeout; dialled at once, the live one answers first.
 *
 * <p>Only the TCP connect races. The TLS handshake and the login run on the
 * winner alone, with the certificate checked against the host name, not the
 * address; every other connection is closed as soon as it is not needed.
 */
final class MultiSubnet {

    /** More addresses than any listener has: past this, the rest are not dialled. */
    static final int MOST_ADDRESSES = 64;

    /** Taken by an interrupted caller: whoever connects after that closes its own. */
    private static final Object ABANDONED = new Object();

    private MultiSubnet() {
    }

    static TdsChannel connect(String host, int port, int connectTimeoutMillis)
            throws IOException {
        InetAddress[] addresses = InetAddress.getAllByName(host);
        if (addresses.length <= 1) { // mutation-equivalent: one address in the race is the one that wins it
            return TdsChannel.connect(host, port, connectTimeoutMillis);
        }
        int count = Math.min(addresses.length, MOST_ADDRESSES);
        String transport = space.seclume.internal.Transports.chosen();
        List<String> dialled = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            dialled.add(addresses[i].getHostAddress());
        }
        return race(host, port, dialled,
                address -> TdsChannel.connect(address, port, connectTimeoutMillis, transport));
    }

    /** Opens the TCP connection to one address. */
    @FunctionalInterface
    interface Dial {
        TdsChannel dial(String address) throws IOException;
    }

    /**
     * Dials every address at once: the first to connect wins and the rest are
     * closed; only when every one has failed is that the answer.
     */
    static TdsChannel race(String host, int port, List<String> addresses, Dial dial)
            throws IOException {
        int count = addresses.size();
        AtomicReference<Object> won = new AtomicReference<>();
        AtomicInteger left = new AtomicInteger(count);
        CountDownLatch decided = new CountDownLatch(1);
        List<Exception> failures = new ArrayList<>();
        for (String address : addresses) {
            Thread.ofVirtual().name("seclume-multisubnet-connect").start(() -> {
                try {
                    TdsChannel channel = dial.dial(address);
                    if (won.compareAndSet(null, channel)) {
                        decided.countDown();
                    } else {
                        channel.close();
                    }
                } catch (IOException | RuntimeException e) {
                    synchronized (failures) {
                        failures.add(e);
                    }
                } finally {
                    if (left.decrementAndGet() == 0) {
                        decided.countDown();
                    }
                }
            });
        }
        try {
            decided.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            if (!won.compareAndSet(null, ABANDONED) && won.get() instanceof TdsChannel channel) {
                channel.close();
            }
            throw new InterruptedIOException("interrupted while connecting to " + host);
        }
        if (won.get() instanceof TdsChannel channel) {
            return channel;
        }
        IOException none = new IOException("none of the " + count + " addresses of " + host
                + " answered on port " + port);
        synchronized (failures) {
            failures.forEach(none::addSuppressed);
        }
        throw none;
    }
}
