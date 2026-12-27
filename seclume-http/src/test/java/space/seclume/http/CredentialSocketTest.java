package space.seclume.http;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

/**
 * What a client's writes become on the wire - how many TLS records, and which bytes - against
 * the JDK's TLS as the server, with a relay between the two that counts the records.
 */
@Timeout(60)
class CredentialSocketTest {

    private static TestPki pki;

    @TempDir
    Path dir;
    private SSLServerSocket listener;
    private ServerSocket relay;
    /** Records with application data in them from the client, handshake and all. */
    private final AtomicInteger records = new AtomicInteger();
    private Socket client;
    private SSLSocket server;

    @BeforeAll
    static void certificate() throws Exception {
        pki = TestPki.generate();
    }

    /** The client's socket, connected to {@link #server} through the relay. */
    private Socket connect(String... protocols) throws Exception {
        listener = (SSLServerSocket) pki.serverContext().getServerSocketFactory()
                .createServerSocket(0, 5, InetAddress.getLoopbackAddress());
        if (protocols.length > 0) {
            listener.setEnabledProtocols(protocols);
        }
        relay = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
        Thread.ofPlatform().daemon().start(() -> {
            try (Socket from = relay.accept();
                 Socket to = new Socket(InetAddress.getLoopbackAddress(), listener.getLocalPort());
                 DataInputStream in = new DataInputStream(from.getInputStream())) {
                Thread.ofPlatform().daemon().start(() -> {
                    try {
                        to.getInputStream().transferTo(from.getOutputStream());
                    } catch (IOException over) {
                        // the test is
                    }
                });
                OutputStream out = to.getOutputStream();
                while (true) {
                    byte[] header = new byte[5];
                    in.readFully(header);
                    byte[] body = in.readNBytes((header[3] & 0xff) << 8 | header[4] & 0xff);
                    if (header[0] == 23) {
                        records.incrementAndGet();
                    }
                    byte[] record = java.util.Arrays.copyOf(header, 5 + body.length);
                    System.arraycopy(body, 0, record, 5, body.length);
                    out.write(record);
                }
            } catch (IOException over) {
                // the test is
            }
        });
        Thread accepting = Thread.ofPlatform().daemon().start(() -> {
            try {
                server = (SSLSocket) listener.accept();
                server.startHandshake();
            } catch (IOException e) {
                // the test finds no server
            }
        });
        client = SeclumeSslSocketFactory.of("tlsPin=" + pki.pin())
                .createSocket("localhost", relay.getLocalPort());
        accepting.join();
        // What does not come is a failure here, and not a test that never ends.
        client.setSoTimeout(5_000);
        server.setSoTimeout(5_000);
        records.set(0);
        return client;
    }

    @AfterEach
    void close() throws IOException {
        for (AutoCloseable one : new AutoCloseable[] {client, server, relay, listener}) {
            try {
                if (one != null) {
                    one.close();
                }
            } catch (Exception over) {
                // closed is closed
            }
        }
    }

    private String placeholder(String secret) throws IOException {
        Path file = Files.createTempFile(dir, "secret", ".txt");
        Files.writeString(file, secret);
        return SeclumeSslSocketFactory.placeholder("provider=file&path="
                + file.toString().replace('\\', '/'), List.of("localhost:" + relay.getLocalPort()));
    }

    private String received(int length) throws IOException {
        return new String(server.getInputStream().readNBytes(length), StandardCharsets.ISO_8859_1);
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static final String CHUNKS = "5\r\nhello\r\n1a;x=y\r\nabcdefghijklmnopqrstuvwxyz\r\n"
            + "0\r\nX-Sum: 1\r\n\r\n";

    /** Two chunks were eight records and as many system calls, and with Nagle's 40 ms of waiting. */
    @Test
    void whatIsWrittenAtOnceGoesInOneRecord() throws Exception {
        OutputStream out = connect().getOutputStream();
        assertTrue(client.getTcpNoDelay());
        String plain = "PUT /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" + CHUNKS
                + "GET /b HTTP/1.1\r\nHost: x\r\n\r\n";
        out.write(ascii(plain));
        assertEquals(plain, received(plain.length()));
        assertEquals(1, records.get());

        // With a secret to be written the head is a record of its own; what is ahead of it and
        // what comes behind it are one each.
        String placeholder = placeholder("the-token");
        String asked = "GET /c HTTP/1.1\r\n\r\nPUT /d HTTP/1.1\r\nAuthorization: Bearer "
                + placeholder + "\r\nTransfer-Encoding: chunked\r\n\r\n" + CHUNKS;
        out.write(ascii(asked));
        String expected = asked.replace(placeholder, "the-token");
        assertEquals(expected, received(expected.length()));
        assertEquals(4, records.get());
    }

    @Test
    void howeverTheWritesFallTheBytesAreTheSame() throws Exception {
        OutputStream out = connect().getOutputStream();
        String placeholder = placeholder("the-token");
        String body = "hello world";
        String request = "PUT /d HTTP/1.1\r\nX-Api-Key: " + placeholder
                + "\r\nTransfer-Encoding: chunked\r\n\r\n" + CHUNKS
                + "POST /e HTTP/1.1\r\nContent-Length: " + body.length() + "\r\n\r\n" + body
                + "GET /f HTTP/1.1\r\n\r\n";
        String expected = request.replace(placeholder, "the-token");
        for (int size : new int[] {1, 2, 7, 40, 90, 1000}) {
            byte[] bytes = ascii(request);
            for (int at = 0; at < bytes.length; at += size) {
                out.write(bytes, at, Math.min(size, bytes.length - at));
            }
            assertEquals(expected, received(expected.length()), size + " bytes at a time");
        }
    }

    private static final String UPGRADE = "GET /exec HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\n"
            + "Upgrade: websocket\r\n\r\n";

    private void answer(String text) throws IOException {
        // In pieces: the status line is not in one read either.
        for (byte[] piece : new byte[][] {ascii(text.substring(0, 5)), ascii(text.substring(5))}) {
            server.getOutputStream().write(piece);
            server.getOutputStream().flush();
        }
        assertEquals(text, new String(client.getInputStream().readNBytes(text.length()),
                StandardCharsets.ISO_8859_1));
    }

    /** The frames of a WebSocket were held as the beginning of a request that never ended. */
    @Test
    void afterAnUpgradeEverythingPasses() throws Exception {
        OutputStream out = connect().getOutputStream();
        out.write(ascii(UPGRADE));
        assertEquals(UPGRADE, received(UPGRADE.length()));
        answer("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n");
        byte[] frame = {(byte) 0x82, 5, 'h', 'e', 'l', 'l', 'o', 0, 0x0d, 0x0a, 0x0d, 0x0a};
        out.write(frame);
        assertArrayEquals(frame, server.getInputStream().readNBytes(frame.length));
        // And nothing in it is a request any more, whatever it looks like.
        String placeholder = placeholder("the-token");
        String text = "GET / HTTP/1.1\r\nAuthorization: Bearer " + placeholder + "\r\n\r\n";
        out.write(ascii(text));
        assertEquals(text, received(text.length()));
    }

    @Test
    void anUpgradeThatIsRefusedLeavesHttpAsItWas() throws Exception {
        OutputStream out = connect().getOutputStream();
        out.write(ascii(UPGRADE));
        assertEquals(UPGRADE, received(UPGRADE.length()));
        answer("HTTP/1.1 403 Forbidden\r\nContent-Length: 12\r\n\r\nHTTP/1.1 101");
        String placeholder = placeholder("the-token");
        out.write(ascii("GET / HTTP/1.1\r\nAuthorization: Bearer " + placeholder + "\r\n\r\n"));
        String expected = "GET / HTTP/1.1\r\nAuthorization: Bearer the-token\r\n\r\n";
        assertEquals(expected, received(expected.length()));
    }

    /** A secret file of two lines put its second one into the request as a header. */
    @Test
    void aSecretOfTwoLinesIsNotWrittenIntoAHead() throws Exception {
        OutputStream out = connect().getOutputStream();
        String placeholder = placeholder("first-line\r\nX-Second: line");
        IOException refused = assertThrows(IOException.class, () -> out.write(ascii(
                "GET / HTTP/1.1\r\nX-Api-Key: " + placeholder + "\r\n\r\n")));
        assertTrue(refused.getMessage().contains("line break"), refused.getMessage());
        assertFalse(refused.getMessage().contains("first-line"), refused.getMessage());
        // What was asked for next would go out without the head that is missing in front of it.
        assertThrows(IOException.class, () -> out.write(ascii("DELETE / HTTP/1.1\r\n\r\n")));
        String came = new String(server.getInputStream().readNBytes(400),
                StandardCharsets.ISO_8859_1);                 // to its end, and no timeout
        assertFalse(came.contains("DELETE") || came.contains("second"), came);
    }

    @Test
    void theSessionSaysWhatTheConnectionIs() throws Exception {
        SSLSocket modern = (SSLSocket) connect();
        assertEquals("TLSv1.3", modern.getSession().getProtocol());
        assertEquals(server.getSession().getCipherSuite(), modern.getSession().getCipherSuite());
        assertArrayEquals(new String[] {"TLSv1.3", "TLSv1.2"}, modern.getEnabledProtocols());
        modern.setEnabledProtocols(new String[] {"TLSv1.3"});
        assertArrayEquals(new String[] {"TLSv1.3"}, modern.getEnabledProtocols());
        assertEquals(2, modern.getEnabledCipherSuites().length);
        modern.startHandshake();
        assertFalse(modern.isClosed());
        close();

        SSLSocket old = (SSLSocket) connect("TLSv1.2");
        assertEquals("TLSv1.2", old.getSession().getProtocol());
        assertEquals(server.getSession().getCipherSuite(), old.getSession().getCipherSuite());
        old.setEnabledProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
        old.startHandshake();
        old.setEnabledProtocols(new String[] {"TLSv1.3"});
        SSLException refused = assertThrows(SSLException.class, old::startHandshake);
        assertTrue(refused.getMessage().contains("TLS 1.2 at most"), refused.getMessage());
        assertTrue(old.isClosed());
        assertThrows(IOException.class, old::getOutputStream);
    }

    /** HTTP/2: a frame's header and its payload were a record each. */
    @Test
    void framesThatPassAreOnePiece() throws Exception {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        AtomicInteger pieces = new AtomicInteger();
        ByteArrayOutputStream written = new ByteArrayOutputStream();
        written.writeBytes(ascii("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
        written.writeBytes(new byte[] {0, 0, 0, 4, 0, 0, 0, 0, 0});              // SETTINGS
        for (int i = 0; i < 100; i++) {
            written.writeBytes(new byte[] {0, 0, 5, 0, 0, 0, 0, 0, 1});            // DATA
            written.writeBytes(ascii("hello"));
        }
        // HEADERS of one field, "a: b", a literal without indexing; and DATA behind it
        written.writeBytes(new byte[] {0, 0, 5, 1, 4, 0, 0, 0, 3, 0, 1, 'a', 1, 'b'});
        written.writeBytes(new byte[] {0, 0, 2, 0, 1, 0, 0, 0, 3, 'o', 'k'});
        byte[] all = written.toByteArray();
        for (int size : new int[] {all.length, 1, 3, 10, 500}) {
            wire.reset();
            pieces.set(0);
            Http2Requests requests = new Http2Requests(bytes -> {
                byte[] piece = new byte[bytes.remaining()];
                bytes.get(piece);
                wire.writeBytes(piece);
                pieces.incrementAndGet();
            }, "localhost:1");
            for (int at = 0; at < all.length; at += size) {
                requests.consume(all, at, Math.min(size, all.length - at));
            }
            assertArrayEquals(all, wire.toByteArray(), size + " bytes at a time");
            if (size == all.length) {
                assertEquals(3, pieces.get());
            }
        }
    }

}
