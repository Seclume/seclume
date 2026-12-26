package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import space.seclume.secret.SecretScope;

/** The answers to a login, read by a client that makes a String of what it does not like. */
class GuardedRepliesTest {

    private static final String SECRET = "decoy-Password-77";

    /** Lines, of which PONG is the one that ends the login. */
    private static final class Lines implements GuardedReplies.Units {
        @Override
        public int first(MemorySegment data, int length) throws IOException {
            for (int i = 0; i < length; i++) {
                if (data.get(ValueLayout.JAVA_BYTE, i) == '\n') {
                    return i + 1;
                }
                if (data.get(ValueLayout.JAVA_BYTE, i) == '#') {
                    throw new IOException("no line");
                }
            }
            return -1;
        }

        @Override
        public boolean last(MemorySegment answer, int length) {
            return length >= 4 && answer.get(ValueLayout.JAVA_BYTE, 0) == 'P'
                    && answer.get(ValueLayout.JAVA_BYTE, 1) == 'O';
        }
    }

    private static GuardedReplies.Source pieces(String text, int piece) {
        ByteBuffer all = ByteBuffer.wrap(text.getBytes(StandardCharsets.ISO_8859_1));
        return into -> {
            if (!all.hasRemaining()) {
                return -1;
            }
            int n = Math.min(Math.min(piece, into.remaining()), all.remaining());
            for (int i = 0; i < n; i++) {
                into.put(all.get());
            }
            return n;
        };
    }

    /** The copies it holds. The count of all open scopes changes with other tests' threads. */
    private static SecretScope[] copies(GuardedReplies replies) throws Exception {
        java.lang.reflect.Field held = GuardedReplies.class.getDeclaredField("secrets");
        held.setAccessible(true);
        return (SecretScope[]) held.get(replies);
    }

    private static void sending(GuardedReplies replies, String secret) {
        try (Arena arena = Arena.ofConfined()) {
            byte[] bytes = secret.getBytes(StandardCharsets.UTF_8);
            MemorySegment segment = arena.allocate(bytes.length);
            MemorySegment.copy(bytes, 0, segment, ValueLayout.JAVA_BYTE, 0, bytes.length);
            replies.sending(segment, bytes.length);
        }
    }

    private static String readAll(GuardedReplies replies, GuardedReplies.Source source, int each)
            throws IOException {
        StringBuilder out = new StringBuilder();
        byte[] target = new byte[each + 2];
        while (!replies.over()) {
            int n = replies.read(target, 1, each, source);
            if (n < 0) {
                break;
            }
            assertEquals(0, target[0] | target[each + 1], "outside of what was asked for");
            out.append(new String(target, 1, n, StandardCharsets.ISO_8859_1));
        }
        return out.toString();
    }

    @Test
    void theSecretIsTakenOutHoweverTheServerCutsIt() throws Exception {
        String masked = "*".repeat(SECRET.length());
        String answer = "-ERR 'no " + SECRET + " here'\n+OK\n\nx" + SECRET + "\n";
        for (int piece : new int[] {1, 2, 3, 7, 4096}) {
            for (int each : new int[] {1, 5, 1000}) {
                try (GuardedReplies replies = new GuardedReplies(new Lines())) {
                    sending(replies, SECRET);
                    assertEquals(answer.replace(SECRET, masked),
                            readAll(replies, pieces(answer, piece), each), piece + "/" + each);
                    assertFalse(replies.over());
                }
            }
        }
    }

    /** Behind the end of the login nothing is looked at: a row may well say the same word. */
    @Test
    void fromTheEndOfTheLoginOnEverythingPasses() throws Exception {
        String behind = "MSG " + SECRET + "\nMSG half";
        GuardedReplies replies = new GuardedReplies(new Lines());
        sending(replies, SECRET);
        sending(replies, "another-form");
        SecretScope[] copies = copies(replies);
        assertEquals(2, copies.length);
        String said = "A " + SECRET + " another-form\nPONG\n" + behind;
        assertEquals("A " + "*".repeat(SECRET.length()) + " " + "*".repeat(12) + "\nPONG\n" + behind,
                readAll(replies, pieces(said, 4096), 9));
        assertTrue(replies.over());
        assertEquals(0, copies(replies).length);
        for (SecretScope copy : copies) {
            assertThrows(IllegalStateException.class, copy::secret, "a copy outlived the login");
        }
    }

    /** What the connection ends in the middle of is searched as well. */
    @Test
    void halfAnAnswerIsMaskedToo() throws Exception {
        try (GuardedReplies replies = new GuardedReplies(new Lines())) {
            sending(replies, SECRET);
            assertEquals("bad: ********", readAll(replies, pieces("bad: decoy-Pa", 3), 100));
            assertEquals(-1, replies.read(new byte[4], 0, 4, pieces("", 1)));
        }
    }

    /** A line longer than the buffer begins with, and one no server would send. */
    @Test
    void aLongAnswerArrivesAndAnEndlessOneIsRefused() throws Exception {
        String line = "x".repeat(20_000) + SECRET + "y".repeat(50_000) + "\n";
        try (GuardedReplies replies = new GuardedReplies(new Lines())) {
            sending(replies, SECRET);
            assertEquals(line.replace(SECRET, "*".repeat(SECRET.length())),
                    readAll(replies, pieces(line, 1500), 8192));
        }
        try (GuardedReplies replies = new GuardedReplies(new Lines())) {
            int[] taken = new int[1];
            GuardedReplies.Source endless = into -> {
                int n = into.remaining();
                taken[0] += n;
                while (into.hasRemaining()) {
                    into.put((byte) 'x');
                }
                return n;
            };
            assertTrue(assertThrows(IOException.class,
                    () -> replies.read(new byte[10], 0, 10, endless)).getMessage()
                    .contains("longer than 1048576 bytes"));
            assertEquals(1 << 20, taken[0], "and no more of it is taken in");
        }
    }

    /** One answer behind another in a buffer that is full, and a read that brings nothing. */
    @Test
    void whatIsBehindAnAnswerMovesToTheFront() throws Exception {
        String first = "a".repeat(2_999) + "\n";
        String second = "b".repeat(2_000) + SECRET + "b".repeat(3_000) + "\n";
        try (GuardedReplies replies = new GuardedReplies(new Lines())) {
            sending(replies, SECRET);
            sending(replies, "");
            assertEquals(1, copies(replies).length, "nothing is no secret");
            GuardedReplies.Source full = pieces(first + second + "POONG\n", 1 << 20);
            boolean[] empty = {true};
            GuardedReplies.Source source = into -> {
                empty[0] = !empty[0];
                return empty[0] ? full.read(into) : 0;
            };
            assertEquals((first + second).replace(SECRET, "*".repeat(SECRET.length()))
                    + "POONG\n", readAll(replies, source, 8192));
        }
    }

    /** A client's read timeout in the middle of an answer loses nothing. */
    @Test
    void aReadThatGivesUpIsGoneOnWith() throws Exception {
        GuardedReplies.Source inner = pieces("one " + SECRET + "\n", 5);
        int[] calls = new int[1];
        GuardedReplies.Source source = into -> {
            if (calls[0]++ % 2 == 0) {
                throw new java.net.SocketTimeoutException("nothing yet");
            }
            return inner.read(into);
        };
        try (GuardedReplies replies = new GuardedReplies(new Lines())) {
            sending(replies, SECRET);
            StringBuilder out = new StringBuilder();
            byte[] target = new byte[64];
            for (int n = 0; n >= 0; ) {
                try {
                    n = replies.read(target, 0, 64, source);
                    out.append(new String(target, 0, Math.max(n, 0), StandardCharsets.ISO_8859_1));
                } catch (java.net.SocketTimeoutException again) {
                    // as the client does
                }
            }
            assertEquals("one " + "*".repeat(SECRET.length()) + "\n", out.toString());
        }
    }

    /** A password of four letters is a word that an answer without it may have of its own. */
    @Test
    void anAnswerThatRepeatsNothingIsLeftAsItIs() throws Exception {
        GuardedReplies replies = new GuardedReplies(new GuardedReplies.Units() {
            private final Lines lines = new Lines();

            @Override
            public int first(MemorySegment data, int length) throws IOException {
                return lines.first(data, length);
            }

            @Override
            public boolean last(MemorySegment answer, int length) {
                return lines.last(answer, length);
            }

            @Override
            public boolean mayRepeat(MemorySegment answer, int length) {
                return answer.get(ValueLayout.JAVA_BYTE, 0) == '-';
            }
        });
        sending(replies, "PONG");
        assertEquals("INFO PONG\n-ERR ****\nPONG\n",
                readAll(replies, pieces("INFO PONG\n-ERR PONG\nPONG\n", 3), 64));
        assertTrue(replies.over(), "known as the last, whatever the password is");
    }

    @Test
    void nothingIsKeptOfASecretSaidToAClosedOne() throws Exception {
        GuardedReplies replies = new GuardedReplies(new Lines());
        replies.close();
        sending(replies, SECRET);
        sending(replies, "");
        assertEquals(0, copies(replies).length);
        assertEquals(0, replies.read(new byte[0], 0, 0, pieces("x", 1)));
        assertThrows(IOException.class, () -> replies.read(new byte[4], 0, 4, pieces("a#\n", 9)));
    }
}
