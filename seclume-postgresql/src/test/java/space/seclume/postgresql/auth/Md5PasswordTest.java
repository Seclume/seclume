package space.seclume.postgresql.auth;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** The answer to {@code md5}, against the JDK's own MD5 and the formula in PostgreSQL's manual. */
class Md5PasswordTest {

    @ParameterizedTest
    @CsvSource({"secret, bob, 01020304", "s, b, 00000000", "pässwörd, user@example, ff80007f",
            "a much longer password than one block of the digest holds - sixty-four bytes, u, 9a8b7c6d"})
    void theAnswerIsTheFormulas(String password, String user, String salt) throws Exception {
        byte[] p = password.getBytes(StandardCharsets.UTF_8);
        byte[] u = user.getBytes(StandardCharsets.UTF_8);
        byte[] s = HexFormat.of().parseHex(salt);
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        md5.update(p);
        String inner = HexFormat.of().formatHex(md5.digest(u));
        md5.update(inner.getBytes(StandardCharsets.US_ASCII));
        byte[] expected = ("md5" + HexFormat.of().formatHex(md5.digest(s)) + "\0")
                .getBytes(StandardCharsets.US_ASCII);

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment target = arena.allocate(Md5Password.RESPONSE_LENGTH + 4L);
            target.fill((byte) 0x55);
            int length = Md5Password.response(arena.allocateFrom(ValueLayout.JAVA_BYTE, p),
                    arena.allocateFrom(ValueLayout.JAVA_BYTE, u),
                    arena.allocateFrom(ValueLayout.JAVA_BYTE, s), target);
            assertEquals(36, length);
            assertArrayEquals(expected, target.asSlice(0, length).toArray(ValueLayout.JAVA_BYTE));
            assertEquals(0x55, target.get(ValueLayout.JAVA_BYTE, length), "written past the answer");
        }
    }
}
