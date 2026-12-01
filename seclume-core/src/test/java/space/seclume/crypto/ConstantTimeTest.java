package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.Random;

import org.junit.jupiter.api.Test;

import space.seclume.internal.Platform;

/**
 * The comparison's answers: equal ranges are equal, a single flipped bit
 * anywhere is not, whichever path - OpenSSL's CRYPTO_memcmp for native memory,
 * the Java loop for the rest - gives the answer. Its timing is
 * ConstantTimeLeakageTest's.
 */
class ConstantTimeTest {

    @Test
    void openSslIsUsedForNativeMemoryWhereItIsLoaded() {
        System.out.println("  ConstantTime here: " + ConstantTime.implementation());
        assertEquals(LibCrypto.available() ? "openssl" : "java", ConstantTime.implementation());
        if (Platform.isLinux()) {
            // CI's Linux jobs have OpenSSL 3: the native path must be the one taken there.
            assertEquals("openssl", ConstantTime.implementation());
        }
    }

    @Test
    void everyLengthOffsetAndFlippedBitAgreesWithTheDefinition() {
        Random random = new Random(20261201);
        try (Arena arena = Arena.ofConfined()) {
            for (int round = 0; round < 3000; round++) {
                int length = random.nextInt(80);
                int aOffset = random.nextInt(9);
                int bOffset = random.nextInt(9);
                byte[] content = new byte[length];
                random.nextBytes(content);
                MemorySegment a = arena.allocate(aOffset + length + 3);
                MemorySegment b = arena.allocate(bOffset + length + 5);
                MemorySegment.copy(content, 0, a, ValueLayout.JAVA_BYTE, aOffset, length);
                MemorySegment.copy(content, 0, b, ValueLayout.JAVA_BYTE, bOffset, length);
                // Bytes outside the ranges differ and must not count.
                a.set(ValueLayout.JAVA_BYTE, a.byteSize() - 1, (byte) 1);
                b.set(ValueLayout.JAVA_BYTE, b.byteSize() - 1, (byte) 2);
                assertTrue(ConstantTime.equals(a, aOffset, b, bOffset, length));
                assertTrue(ConstantTime.javaEquals(a, aOffset, b, bOffset, length));
                if (length == 0) {
                    continue;
                }
                long at = random.nextInt(length);
                byte flip = (byte) (1 << random.nextInt(8));
                b.set(ValueLayout.JAVA_BYTE, bOffset + at,
                        (byte) (b.get(ValueLayout.JAVA_BYTE, bOffset + at) ^ flip));
                assertFalse(ConstantTime.equals(a, aOffset, b, bOffset, length),
                        "length " + length + ", bit flipped at " + at);
                assertFalse(ConstantTime.javaEquals(a, aOffset, b, bOffset, length),
                        "length " + length + ", bit flipped at " + at);
                // Heap memory takes the Java path and gives the same answer.
                MemorySegment heapA = MemorySegment.ofArray(a.toArray(ValueLayout.JAVA_BYTE));
                assertFalse(ConstantTime.equals(heapA, aOffset, b, bOffset, length));
            }
        }
    }

    @Test
    void theSignBitAloneIsADifference() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment a = arena.allocate(8);
            MemorySegment b = arena.allocate(8);
            b.set(ValueLayout.JAVA_BYTE, 7, (byte) 0x80);
            assertFalse(ConstantTime.javaEquals(a, 0, b, 0, 8));
            assertFalse(ConstantTime.equals(a, b));
        }
    }

    @Test
    void aRangeOutsideItsSegmentIsRefusedNotRead() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment a = arena.allocate(16);
            MemorySegment b = arena.allocate(16);
            assertThrows(IndexOutOfBoundsException.class, () -> ConstantTime.equals(a, 8, b, 0, 16));
            assertThrows(IndexOutOfBoundsException.class, () -> ConstantTime.equals(a, 0, b, -1, 4));
            assertThrows(IndexOutOfBoundsException.class, () -> ConstantTime.equals(a, 0, b, 0, -1));
        }
    }

    @Test
    void differentLengthsAreNeverEqual() {
        try (Arena arena = Arena.ofConfined()) {
            assertFalse(ConstantTime.equals(arena.allocate(16), arena.allocate(17)));
            assertTrue(ConstantTime.equals(arena.allocate(0), arena.allocate(0)));
        }
    }
}
