package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.secret.SecretScope;

/** The Java cipher gives back the secret memory its round keys took, and only that it took. */
@Isolated
class JavaAesGcmCloseTest {

    @Test
    void closingGivesTheRoundKeysMemoryBack() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment key = arena.allocate(16);
            long before = SecretScope.open();
            JavaAesGcm cipher = new JavaAesGcm(key, 0, 16);
            assertEquals(before + 1, SecretScope.open(), "the round keys took no secret memory");
            cipher.close();
            assertEquals(before, SecretScope.open(), "the round keys' memory was kept after close");

            MemorySegment state = arena.allocate(JavaAesGcm.stateSize(16));
            JavaAesGcm inState = new JavaAesGcm(key, 0, 16, state);
            assertEquals(before, SecretScope.open(), "memory of its own beside the state given");
            inState.close();
            assertEquals(before, SecretScope.open());
        }
    }
}
