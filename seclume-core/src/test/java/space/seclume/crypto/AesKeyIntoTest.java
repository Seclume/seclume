package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

import org.junit.jupiter.api.Test;

/** Round keys into memory of the caller's: too little is refused, and says how much it takes. */
class AesKeyIntoTest {

    @Test
    void tooLittleRoomSaysHowMuchItTakes() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment key = arena.allocate(16);
            IllegalArgumentException small = assertThrows(IllegalArgumentException.class,
                    () -> new AesKey(key, 0, 16, arena.allocate(100)));
            // AES-128: 11 round keys of four 4-byte words.
            assertTrue(small.getMessage().contains("take 176 bytes, not 100"), small.getMessage());
            new AesKey(key, 0, 16, arena.allocate(176)).close();
        }
    }
}
