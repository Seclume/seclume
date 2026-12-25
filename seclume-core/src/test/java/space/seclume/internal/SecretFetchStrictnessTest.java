package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

import org.junit.jupiter.api.Test;

/**
 * What SecretFetch reads as a response, held to the letter: a chunk whose data
 * is longer or shorter than its size, a transfer coding other than chunked,
 * and a head sent a byte at a time. The bodies are public filler.
 */
class SecretFetchStrictnessTest {

    private static SecretFetch.Source pieces(byte[] answer, int piece) {
        ByteBuffer remaining = ByteBuffer.wrap(answer);
        return into -> {
            if (!remaining.hasRemaining()) {
                return -1;
            }
            int n = Math.min(Math.min(piece, into.remaining()), remaining.remaining());
            into.put(remaining.slice(remaining.position(), n));
            remaining.position(remaining.position() + n);
            return n;
        };
    }

    private static String read(String response, int piece) throws IOException {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment body = arena.allocate(1024);
            SecretFetch.Response answer = SecretFetch.readResponse(
                    pieces(response.getBytes(StandardCharsets.ISO_8859_1), piece), body);
            return new String(body.asSlice(0, answer.bodyLength()).toArray(ValueLayout.JAVA_BYTE),
                    StandardCharsets.ISO_8859_1);
        }
    }

    private static String refusal(String response) {
        return assertThrows(IOException.class, () -> read(response, 7)).getMessage();
    }

    private static final String CHUNKED = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";

    @Test
    void wellFormedChunksAreReadWhateverThePieces() throws IOException {
        String response = CHUNKED + "4\r\nabcd\r\n3;ext=1\r\nefg\r\n0\r\n\r\n";
        for (int piece : new int[] {1, 2, 3, 7, 64, 4096}) {
            assertEquals("abcdefg", read(response, piece), "pieces of " + piece);
        }
        assertEquals("ab", read("HTTP/1.1 200 OK\r\nTransfer-Encoding:  Chunked \r\n\r\n2\r\nab\r\n0\r\n\r\n", 5),
                "the coding's name in any case, with blanks around it");
    }

    @Test
    void aChunkLongerOrShorterThanItsSizeIsRefused() {
        assertEquals("a chunk is not as long as its size says",
                refusal(CHUNKED + "3\r\nabcd\r\n0\r\n\r\n"), "four bytes where three were said");
        assertEquals("a chunk is not as long as its size says",
                refusal(CHUNKED + "5\r\nabcd\r\n0\r\n\r\n"), "four bytes where five were said");
        assertEquals("a chunk is not as long as its size says",
                refusal(CHUNKED + "4\r\nabcdX\n0\r\n\r\n"), "no CRLF after the data");
        assertEquals("a chunk is not as long as its size says",
                refusal(CHUNKED + "4\r\nabcd"), "the data and then the end of the connection");
    }

    @Test
    void anotherTransferCodingIsRefusedNotReadAsPlain() {
        for (String coding : new String[] {"gzip", "gzip, chunked", "identity", "chunked, gzip"}) {
            String response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: " + coding + "\r\nContent-Length: 2\r\n\r\nab";
            assertEquals("the response has Transfer-Encoding " + coding + " - only chunked is read",
                    refusal(response), coding);
        }
    }

    /** The buffer begins at 16 KB and grows with the answer, up to what an answer may be. */
    @Test
    void anAnswerOfAnyLengthArrivesWhole() throws IOException {
        for (int whole : new int[] {16 * 1024 - 1, 16 * 1024, 16 * 1024 + 1, 64 * 1024 - 1, 64 * 1024,
            64 * 1024 + 1, 150_000, SecretFetch.MAX_RESPONSE}) {
            String head = "HTTP/1.1 200 OK\r\nContent-Length: ";
            int length = whole - head.length() - 4 - 6;
            length = whole - head.length() - 4 - Integer.toString(length).length();
            StringBuilder body = new StringBuilder(length);
            while (body.length() < length) {
                body.append((char) ('a' + body.length() % 23));
            }
            String response = head + length + "\r\n\r\n" + body;
            assertEquals(whole, response.length());
            for (int piece : new int[] {997, 16_384, Integer.MAX_VALUE}) {
                try (Arena arena = Arena.ofConfined()) {
                    MemorySegment into = arena.allocate(SecretFetch.MAX_RESPONSE);
                    SecretFetch.Response answer = SecretFetch.readResponse(
                            pieces(response.getBytes(StandardCharsets.ISO_8859_1), piece), into);
                    assertEquals(length, answer.bodyLength(), whole + " in pieces of " + piece);
                    assertEquals(-1, into.asSlice(0, length).mismatch(MemorySegment.ofArray(
                            body.toString().getBytes(StandardCharsets.ISO_8859_1))));
                }
            }
        }
    }

    /** A byte more than an answer may have is not waited for, and the answer is refused. */
    @Test
    void aLongerAnswerIsRefusedAndNotReadOn() {
        String response = "HTTP/1.1 200 OK\r\nContent-Length: " + SecretFetch.MAX_RESPONSE + "\r\n\r\n"
                + "x".repeat(SecretFetch.MAX_RESPONSE);
        long[] taken = new long[1];
        SecretFetch.Source all = pieces(response.getBytes(StandardCharsets.ISO_8859_1), 4096);
        SecretFetch.Source counted = into -> {
            int n = all.read(into);
            taken[0] += Math.max(n, 0);
            return n;
        };
        try (Arena arena = Arena.ofConfined()) {
            assertThrows(IOException.class, () -> SecretFetch.readResponse(counted,
                    arena.allocate(2L * SecretFetch.MAX_RESPONSE)));
        }
        assertEquals(SecretFetch.MAX_RESPONSE, taken[0]);
    }

    @Test
    void aHeadSentAByteAtATimeIsReadInLinearTime() {
        // A quarter mebibyte of header bytes with no end, one byte per read:
        // refused as no response, and quickly - not after a scan of the whole
        // buffer for every byte.
        StringBuilder head = new StringBuilder("HTTP/1.1 200 OK\r\n");
        while (head.length() < SecretFetch.MAX_RESPONSE - 300) {
            head.append("X-Filler: ").append("f".repeat(80)).append("\r\n");
        }
        String endless = head.toString();
        IOException e = assertTimeoutPreemptively(Duration.ofSeconds(15),
                () -> assertThrows(IOException.class, () -> read(endless, 1)));
        assertEquals("the secret manager sent no complete HTTP response", e.getMessage());
        String complete = head + "Content-Length: 3\r\n\r\nabc";
        assertEquals("abc", assertTimeoutPreemptively(Duration.ofSeconds(15), () -> read(complete, 1)),
                "and the same head, ended, gives its body");
    }
}
