package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.List;

import org.junit.jupiter.api.Test;

/** What a server's error quotes of a sensitive value: whole, twice, or cut short. */
class SensitiveEchoTest {

    private static final String SECRET = "whsec_0123456789abcdef_and_more";

    @Test
    void wholeAndCutShortAreMasked() {
        both("Key (k)=(" + SECRET + ") already exists",
                "Key (k)=(" + "*".repeat(SECRET.length()) + ") already exists");
        both(SECRET + SECRET, "*".repeat(2 * SECRET.length()));
        both("row (" + SECRET.substring(0, 20) + "...)", "row (" + "*".repeat(20) + "...)");
        // The message itself ends in the middle of the value, and is shorter than it.
        both("'" + SECRET.substring(0, 17), "'" + "*".repeat(17));
    }

    @Test
    void aSharedBeginningIsLeftAlone() {
        both("whsec_ is how they begin", "whsec_ is how they begin");
        both(SECRET.substring(0, 15) + "!", SECRET.substring(0, 15) + "!");
    }

    @Test
    void aPartialMatchCannotHideAnotherValuesFullMatch() {
        String prefix = "unit_test_record_";
        String first = prefix + "first_row";
        String second = prefix + "second_row";
        for (List<String> order : List.of(List.of(first, second), List.of(second, first))) {
            both(order, "(" + second + ") " + prefix + "...",
                    "(" + "*".repeat(second.length()) + ") " + "*".repeat(prefix.length()) + "...");
        }
        both(List.of("abcd", "cdef"), "(abcdef)", "(******)");
        both(List.of("abcd", "abcdef"), "(abcdef)", "(******)");
        try (Arena arena = Arena.ofConfined()) {
            var value = new NativeValue(in(arena, "abcd", StandardCharsets.UTF_8));
            MemorySegment narrow = in(arena, "abcdabcd", StandardCharsets.UTF_8);
            MemorySegment wide = in(arena, "abcdabcd", StandardCharsets.UTF_16LE);
            assertEquals(1, SensitiveEcho.mask(narrow, 4, 8, List.of(value)));
            assertEquals(1, SensitiveEcho.maskWide(wide, 8, 16, List.of(value)));
            assertEquals("abcd****", read(narrow, StandardCharsets.UTF_8));
            assertEquals("abcd****", read(wide, StandardCharsets.UTF_16LE));
        }
    }

    @Test
    void valuesOfSeveralRowsAreAllLookedFor() {
        try (Arena arena = Arena.ofConfined()) {
            List<NativeValue> values = List.of();
            for (int row = 0; row < 5; row++) {
                values = NativeValue.both(values, List.of(
                        new NativeValue(in(arena, "value_" + row, StandardCharsets.UTF_8))));
            }
            values = NativeValue.both(values, List.of());
            assertEquals(5, values.size());
            MemorySegment text = in(arena, "value_0 value_3 value_4 value_5",
                    StandardCharsets.UTF_8);
            assertEquals(3, SensitiveEcho.mask(text, 0, text.byteSize(), values));
            assertEquals("******* ******* ******* value_5", read(text, StandardCharsets.UTF_8));
        }
    }

    @Test
    void memoryThatIsGoneIsRefusedBeforeAnythingIsWritten() {
        NativeValue gone;
        try (Arena arena = Arena.ofConfined()) {
            gone = new NativeValue(arena.allocate(8));
        }
        assertEquals("HY010", assertThrows(SQLException.class, gone::readable).getSQLState());
    }

    private static void both(String message, String masked) {
        both(SECRET, message, masked);
    }

    private static void both(String value, String message, String masked) {
        both(List.of(value), message, masked);
    }

    private static void both(List<String> inputs, String message, String masked) {
        try (Arena arena = Arena.ofConfined()) {
            List<NativeValue> values = inputs.stream()
                    .map(value -> new NativeValue(in(arena, value, StandardCharsets.UTF_8))).toList();
            MemorySegment narrow = in(arena, message, StandardCharsets.UTF_8);
            SensitiveEcho.mask(narrow, 0, narrow.byteSize(), values);
            assertEquals(masked, read(narrow, StandardCharsets.UTF_8));
            MemorySegment wide = in(arena, message, StandardCharsets.UTF_16LE);
            SensitiveEcho.maskWide(wide, 0, wide.byteSize(), values);
            assertEquals(masked, read(wide, StandardCharsets.UTF_16LE));
        }
    }

    private static MemorySegment in(Arena arena, String text, Charset charset) {
        byte[] bytes = text.getBytes(charset);
        MemorySegment segment = arena.allocate(bytes.length);
        MemorySegment.copy(bytes, 0, segment, ValueLayout.JAVA_BYTE, 0, bytes.length);
        return segment;
    }

    private static String read(MemorySegment segment, Charset charset) {
        return new String(segment.toArray(ValueLayout.JAVA_BYTE), charset);
    }

    /** The shortest value looked for, the shortest piece of a long one, and one less of each. */
    @Test
    void theShortestThatIsMasked() {
        both("abcd", "(abcd) (abc)", "(****) (abc)");
        both("abc", "(abc)", "(abc)");
        both(SECRET, SECRET.substring(0, 16) + "!", "*".repeat(16) + "!");
    }

    /** The search goes on behind what it masked, and ends where it was told to. */
    @Test
    void theSearchCountsEachOnceAndStaysInItsRange() {
        try (Arena arena = Arena.ofConfined()) {
            List<NativeValue> stars =
                    List.of(new NativeValue(in(arena, "****", StandardCharsets.UTF_8)));
            MemorySegment narrow = in(arena, "********", StandardCharsets.UTF_8);
            assertEquals(2, SensitiveEcho.mask(narrow, 0, 8, stars));
            MemorySegment wide = in(arena, "********", StandardCharsets.UTF_16LE);
            assertEquals(2, SensitiveEcho.maskWide(wide, 0, 16, stars));

            List<NativeValue> value =
                    List.of(new NativeValue(in(arena, "abcd", StandardCharsets.UTF_8)));
            MemorySegment cut = in(arena, "abcd", StandardCharsets.UTF_16LE);
            assertEquals(0, SensitiveEcho.maskWide(cut, 0, 7, value), "half a character");
            assertEquals("abcd", read(cut, StandardCharsets.UTF_16LE));
            assertEquals(1, SensitiveEcho.maskWide(cut, 0, 8, value));
        }
    }

    @Test
    void aRefusalSaysWhichOfTheTwoItWas() throws Exception {
        NativeValue gone;
        try (Arena arena = Arena.ofConfined()) {
            gone = new NativeValue(arena.allocate(8));
        }
        String closed = assertThrows(SQLException.class, gone::readable).getMessage();
        assertEquals(true, closed.contains("was closed before"), closed);
        try (Arena arena = Arena.ofConfined()) {
            NativeValue here = new NativeValue(arena.allocate(8));
            java.util.concurrent.FutureTask<String> elsewhere = new java.util.concurrent.FutureTask<>(
                    () -> assertThrows(SQLException.class, here::readable).getMessage());
            Thread.ofPlatform().start(elsewhere).join();
            assertEquals(true, elsewhere.get().contains("belongs to another thread"),
                    elsewhere.get());
        }
    }
}
