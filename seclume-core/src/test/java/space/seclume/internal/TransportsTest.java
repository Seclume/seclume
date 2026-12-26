package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;

import org.junit.jupiter.api.Test;

/**
 * Choosing a transport, and the two ways that choice can go wrong quietly.
 *
 * <p>No server anywhere in here: what is being checked is which class gets
 * asked, not whether a connection succeeds.
 */
class TransportsTest {

    /**
     * An unknown name is refused, and the message says what is on offer.
     *
     * <p>This library opens sockets. Anything else arrives as a
     * {@link TransportProvider} on the class path, and when none answers to
     * the name asked for, saying so is the whole job - somebody who asks for a
     * transport and quietly gets another one debugs the wrong thing for an
     * afternoon.
     */
    @Test
    void anUnknownTransportSaysWhatIsOnOffer() {
        IOException failure = assertThrows(IOException.class,
                () -> Transports.open("quantum", "127.0.0.1", 1, 10));
        assertTrue(failure.getMessage().contains("socket"), failure.getMessage());
        assertTrue(failure.getMessage().contains("class path"), failure.getMessage());
    }

    /**
     * And "-if-available" falls back rather than failing.
     *
     * <p>Which is what a test run across platforms needs: the name is asked
     * for, nothing answers to it, and the connection is opened the ordinary
     * way - here against a closed port, so it fails for that reason and no
     * other.
     */
    @Test
    void theFallbackReachesATransportWhenNobodyOffersTheName() {
        IOException failure = assertThrows(IOException.class,
                () -> Transports.open("something-if-available", "127.0.0.1", 1, 200));
        assertTrue(failure.getMessage() != null && !failure.getMessage().isBlank(),
                "a refused connection should say something");
    }

    /**
     * The URL option names a transport for one connection, the properties
     * winning over the URL as they do for every other option.
     *
     * <p>Documented from the start and read by no driver until 25.09.2026: a
     * connection that asked for {@code transport=splice} got a socket, and the
     * only way to choose was the system property - for every connection in the
     * process at once.
     */
    @Test
    void theUrlOptionNamesTheTransportOfOneConnection() {
        assertEquals("splice", Transports.option(
                "jdbc:seclume:postgresql://h:5432/db?user=u&transport=splice&tls=require", null));
        assertEquals(null, Transports.option("jdbc:seclume:postgresql://h:5432/db?user=u", null));
        assertEquals(null, Transports.option("jdbc:seclume:postgresql://h:5432/db", null));
        java.util.Properties properties = new java.util.Properties();
        properties.setProperty("transport", "socket");
        assertEquals("socket", Transports.option(
                "jdbc:seclume:postgresql://h:5432/db?transport=splice", properties));
    }

    /** The choice holds for the opens inside, on this thread, and ends with them. */
    @Test
    void aChosenTransportIsAskedForAndThenForgotten() throws Exception {
        IOException inside = assertThrows(IOException.class, () -> {
            try {
                Transports.using("quantum", () -> {
                    try {
                        return Transports.open(null, "127.0.0.1", 1, 10);
                    } catch (IOException e) {
                        throw new java.sql.SQLException(e.getMessage(), e);
                    }
                });
            } catch (java.sql.SQLException e) {
                throw (IOException) e.getCause();
            }
        });
        assertTrue(inside.getMessage().contains("'quantum'"), inside.getMessage());
        // Afterwards the system property decides again - a socket, refused by a closed port.
        IOException after = assertThrows(IOException.class,
                () -> Transports.open(null, "127.0.0.1", 1, 200));
        assertTrue(!after.getMessage().contains("quantum"), after.getMessage());
        assertDoesNotThrow(() -> Transports.using(null, () -> "no transport named"));
    }

    /** How long a silent server is waited for: what is left for whoever waits, a second at least. */
    @Test
    void aServersSilenceIsBoundByWhoeverWaits() throws Exception {
        assertEquals(0, Transports.silence(0));
        assertEquals(700, Transports.silence(700));
        long now = System.nanoTime();
        int bounded = Transports.within(now + 5_000_000_000L, () -> Transports.silence(30_000));
        assertTrue(bounded > 2_000 && bounded <= 5_000, "five seconds: " + bounded);
        assertEquals(700, Transports.within(now + 60_000_000_000L, () -> {
            assertEquals(1_000, Transports.within(now - 1, () -> Transports.silence(30_000)),
                    "none left: a second");
            assertEquals(1_000, Transports.within(now - 1, () -> Transports.silence(0)));
            int again = Transports.silence(90_000);
            assertTrue(again > 30_000 && again <= 60_000, "the outer one holds again: " + again);
            return Transports.silence(700);
        }));
        assertEquals(30_000, Transports.silence(30_000), "and no longer than that");
    }

    /** The login is watched with the same bound as the connect. */
    @Test
    void theLoginsSilenceIsBoundToo() throws Exception {
        // Nobody accepts them: with room for one, macOS and Windows leave the second outside.
        try (java.net.ServerSocket server = new java.net.ServerSocket(0, 50,
                java.net.InetAddress.getLoopbackAddress())) {
            try (Transport opened = Transports.open("socket", "127.0.0.1", server.getLocalPort(),
                    7_000)) {
                assertEquals(7_000, opened.networkTimeoutMillis());
            }
            try (Transport opened = Transports.within(System.nanoTime() + 3_000_000_000L, () -> {
                try {
                    return Transports.open("socket", "127.0.0.1", server.getLocalPort(), 7_000);
                } catch (IOException e) {
                    throw new java.sql.SQLException(e);
                }
            })) {
                assertTrue(opened.networkTimeoutMillis() <= 3_000,
                        "ms: " + opened.networkTimeoutMillis());
            }
        }
    }
}
