package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

/**
 * What a record cipher keeps of its key is in the secret memory it was
 * given, and nowhere the library chose: CNG's key object and the Java
 * version's round keys. The first round key of AES is the key itself, so the
 * key's bytes are found in that memory while the cipher is open - and the
 * memory is zero once it is closed.
 *
 * <p>CNG put its key object on its own heap when it was handed a NULL buffer:
 * pinned by nothing, kept out of no crash dump. Against that, the key is not
 * in the state segment at all, and the CNG test fails.
 */
class CipherStateTest {

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void theCngKeyObjectIsInTheMemoryItWasGiven() {
        try (Arena arena = Arena.ofShared()) {
            MemorySegment key = key(arena);
            MemorySegment state = arena.allocate(AesGcmCipher.stateSize(32));
            byte[] sealed;
            try (CngAesGcm cipher = new CngAesGcm(key, 0, 32, state)) {
                assertTrue(contains(state, key), "the key is not in the memory CNG was given");
                sealed = seal(arena, cipher);
            }
            assertTrue(allZero(state), "the key object was left behind after close");
            try (JavaAesGcm reference = new JavaAesGcm(key, 0, 32)) {
                assertArrayEquals(seal(arena, reference), sealed, "CNG no longer agrees");
            }
        }
    }

    @Test
    void theJavaRoundKeysAreInTheMemoryTheyWereGiven() {
        try (Arena arena = Arena.ofShared()) {
            MemorySegment key = key(arena);
            MemorySegment state = arena.allocate(JavaAesGcm.stateSize(32));
            try (JavaAesGcm cipher = new JavaAesGcm(key, 0, 32, state)) {
                assertTrue(contains(state, key), "the round keys are not in the memory given");
                try (JavaAesGcm own = new JavaAesGcm(key, 0, 32)) {
                    assertArrayEquals(seal(arena, own), seal(arena, cipher));
                }
            }
            assertTrue(allZero(state), "the round keys were left behind after close");
        }
    }

    @Test
    void tooLittleMemoryIsRefusedBeforeTheKeyGoesAnywhere() {
        try (Arena arena = Arena.ofShared()) {
            MemorySegment key = key(arena);
            assertThrows(IllegalArgumentException.class,
                    () -> new JavaAesGcm(key, 0, 32, arena.allocate(JavaAesGcm.stateSize(32) - 1)));
            if (space.seclume.internal.Platform.isWindows()) {
                MemorySegment small = arena.allocate(16);
                assertThrows(IllegalArgumentException.class, () -> new CngAesGcm(key, 0, 32, small));
                assertTrue(allZero(small));
            }
        }
    }

    /** Room for every cipher this platform may choose, the Java fallback included. */
    @Test
    void theStateSizeCoversEveryCipherHere() {
        for (int length : new int[] {16, 32}) {
            long size = AesGcmCipher.stateSize(length);
            assertTrue(size >= JavaAesGcm.stateSize(length));
            if (space.seclume.internal.Platform.isWindows()) {
                assertTrue(size >= CngAesGcm.stateSize());
            }
        }
        assertEquals(176, JavaAesGcm.stateSize(16));
        assertEquals(240, JavaAesGcm.stateSize(32));
    }

    private static MemorySegment key(Arena arena) {
        MemorySegment key = arena.allocate(32);
        for (int i = 0; i < 32; i++) {
            key.set(ValueLayout.JAVA_BYTE, i, (byte) (0x5A ^ (i * 37 + 11)));
        }
        return key;
    }

    private static byte[] seal(Arena arena, AesGcmCipher cipher) {
        MemorySegment nonce = arena.allocate(AesGcm.NONCE);
        nonce.fill((byte) 7);
        MemorySegment aad = arena.allocate(13);
        aad.fill((byte) 3);
        MemorySegment in = arena.allocate(100);
        in.fill((byte) 0x42);
        MemorySegment out = arena.allocate(100 + AesGcm.TAG);
        cipher.encrypt(nonce, 0, aad, 0, 13, in, 0, 100, out, 0);
        return out.toArray(ValueLayout.JAVA_BYTE);
    }

    private static boolean contains(MemorySegment haystack, MemorySegment needle) {
        for (long at = 0; at + needle.byteSize() <= haystack.byteSize(); at++) {
            if (haystack.asSlice(at, needle.byteSize()).mismatch(needle) == -1) {
                return true;
            }
        }
        return false;
    }

    private static boolean allZero(MemorySegment segment) {
        for (long i = 0; i < segment.byteSize(); i++) {
            if (segment.get(ValueLayout.JAVA_BYTE, i) != 0) {
                return false;
            }
        }
        return true;
    }
}
