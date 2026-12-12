package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.Random;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import space.seclume.internal.Platform;

/**
 * The kernel's AES-GCM (AF_ALG) agrees byte for byte with the constant-time
 * Java version on every shape of record, refuses a changed byte and leaves no
 * plaintext behind then, and keeps nothing of the key in this process: the
 * memory the key was read from is the only copy, and it can be wiped at once.
 *
 * <p>Where the kernel has no AF_ALG for AEAD, or a sandbox refuses its socket,
 * there is nothing to test; that answer itself is checked to say why.
 */
class KernelAesGcmTest {

    @BeforeEach
    void needsTheKernels() {
        Assumptions.assumeTrue(Platform.isLinux(), "AF_ALG is Linux's");
        Assumptions.assumeTrue(KernelAesGcm.unavailable() == null,
                "no AF_ALG AEAD here: " + KernelAesGcm.unavailable());
    }

    @Test
    void agreesWithTheJavaVersionOnEveryShape() {
        Random random = new Random(20261211);
        try (Arena arena = Arena.ofShared()) {
            for (int keyLength : new int[] {16, 32}) {
                MemorySegment key = bytes(arena, random, keyLength);
                try (KernelAesGcm kernel = new KernelAesGcm(key, 0, keyLength);
                     JavaAesGcm java = new JavaAesGcm(key, 0, keyLength)) {
                    for (int length : new int[] {0, 1, 15, 16, 17, 255, 4096, 16_384, 16_401}) {
                        for (int aadLength : new int[] {0, 5, 13}) {
                            MemorySegment nonce = bytes(arena, random, AesGcm.NONCE);
                            MemorySegment aad = bytes(arena, random, aadLength);
                            MemorySegment plain = bytes(arena, random, length);
                            MemorySegment sealed = arena.allocate(length + AesGcm.TAG);
                            MemorySegment expected = arena.allocate(length + AesGcm.TAG);
                            kernel.encrypt(nonce, 0, aad, 0, aadLength, plain, 0, length, sealed, 0);
                            java.encrypt(nonce, 0, aad, 0, aadLength, plain, 0, length, expected, 0);
                            assertEquals(-1, sealed.mismatch(expected),
                                    "sealed differently: " + keyLength + "/" + length + "/" + aadLength);
                            MemorySegment opened = arena.allocate(Math.max(1, length));
                            assertTrue(kernel.decrypt(nonce, 0, aad, 0, aadLength, sealed, 0, length,
                                    opened, 0));
                            assertEquals(-1, opened.asSlice(0, length).mismatch(plain));
                        }
                    }
                }
            }
        }
    }

    /**
     * An empty record without additional data is still checked: with no room to receive into
     * the kernel would return 0 without looking at the tag, and the record would open.
     */
    @Test
    void anEmptyRecordWithAForgedTagIsRefused() {
        Random random = new Random(12);
        try (Arena arena = Arena.ofShared();
             KernelAesGcm kernel = new KernelAesGcm(bytes(arena, random, 32), 0, 32)) {
            MemorySegment nonce = bytes(arena, random, AesGcm.NONCE);
            MemorySegment none = arena.allocate(0);
            MemorySegment sealed = arena.allocate(AesGcm.TAG);
            kernel.encrypt(nonce, 0, none, 0, 0, none, 0, 0, sealed, 0);
            assertTrue(kernel.decrypt(nonce, 0, none, 0, 0, sealed, 0, 0, none, 0));
            sealed.set(ValueLayout.JAVA_BYTE, 3,
                    (byte) (sealed.get(ValueLayout.JAVA_BYTE, 3) ^ 1));
            assertFalse(kernel.decrypt(nonce, 0, none, 0, 0, sealed, 0, 0, none, 0));
            // and the socket is clean for the next record
            MemorySegment again = arena.allocate(16 + AesGcm.TAG);
            kernel.encrypt(nonce, 0, none, 0, 0, bytes(arena, random, 16), 0, 16, again, 0);
        }
    }

    @Test
    void aChangedByteIsRefusedAndNothingIsLeft() {
        Random random = new Random(7);
        try (Arena arena = Arena.ofShared();
             KernelAesGcm kernel = new KernelAesGcm(bytes(arena, random, 32), 0, 32)) {
            MemorySegment nonce = bytes(arena, random, AesGcm.NONCE);
            MemorySegment aad = bytes(arena, random, 13);
            MemorySegment plain = bytes(arena, random, 300);
            MemorySegment sealed = arena.allocate(300 + AesGcm.TAG);
            kernel.encrypt(nonce, 0, aad, 0, 13, plain, 0, 300, sealed, 0);
            for (long at : new long[] {0, 299, 300, 315}) {
                MemorySegment changed = arena.allocate(sealed.byteSize());
                changed.copyFrom(sealed);
                changed.set(ValueLayout.JAVA_BYTE, at, (byte) (changed.get(ValueLayout.JAVA_BYTE, at) ^ 1));
                MemorySegment out = arena.allocate(300);
                out.fill((byte) 0x55);
                assertFalse(kernel.decrypt(nonce, 0, aad, 0, 13, changed, 0, 300, out, 0));
                assertArrayEquals(new byte[300], out.toArray(ValueLayout.JAVA_BYTE),
                        "plaintext left after a refused tag, byte " + at);
            }
            MemorySegment otherAad = arena.allocate(13);
            otherAad.copyFrom(aad);
            otherAad.set(ValueLayout.JAVA_BYTE, 0, (byte) (aad.get(ValueLayout.JAVA_BYTE, 0) ^ 1));
            assertFalse(kernel.decrypt(nonce, 0, otherAad, 0, 13, sealed, 0, 300,
                    arena.allocate(300), 0));
        }
    }

    /** The key is the kernel's after setsockopt: wiping the only copy here changes nothing. */
    @Test
    void theKeyIsNotNeededHereOnceGiven() {
        Random random = new Random(11);
        try (Arena arena = Arena.ofShared()) {
            MemorySegment key = bytes(arena, random, 32);
            MemorySegment copy = arena.allocate(32);
            copy.copyFrom(key);
            try (KernelAesGcm kernel = new KernelAesGcm(key, 0, 32);
                 JavaAesGcm java = new JavaAesGcm(copy, 0, 32)) {
                key.fill((byte) 0);
                MemorySegment nonce = bytes(arena, random, AesGcm.NONCE);
                MemorySegment plain = bytes(arena, random, 64);
                MemorySegment a = arena.allocate(64 + AesGcm.TAG);
                MemorySegment b = arena.allocate(64 + AesGcm.TAG);
                kernel.encrypt(nonce, 0, nonce, 0, 0, plain, 0, 64, a, 0);
                java.encrypt(nonce, 0, nonce, 0, 0, plain, 0, 64, b, 0);
                assertEquals(-1, a.mismatch(b));
            }
        }
    }

    @Test
    void inPlaceAndClosed() {
        Random random = new Random(3);
        try (Arena arena = Arena.ofShared()) {
            KernelAesGcm kernel = new KernelAesGcm(bytes(arena, random, 16), 0, 16);
            MemorySegment nonce = bytes(arena, random, AesGcm.NONCE);
            MemorySegment buffer = arena.allocate(100 + AesGcm.TAG);
            MemorySegment plain = bytes(arena, random, 100);
            buffer.asSlice(0, 100).copyFrom(plain);
            kernel.encrypt(nonce, 0, nonce, 0, 0, buffer, 0, 100, buffer, 0);
            assertTrue(kernel.decrypt(nonce, 0, nonce, 0, 0, buffer, 0, 100, buffer, 0));
            assertEquals(-1, buffer.asSlice(0, 100).mismatch(plain));
            assertEquals("kernel", kernel.implementation());
            assertFalse(kernel.released(), "the native memory went before close");
            kernel.close();
            kernel.close();
            IllegalStateException closed = assertThrows(IllegalStateException.class,
                    () -> kernel.encrypt(nonce, 0, nonce, 0, 0, buffer, 0, 1, buffer, 0));
            assertTrue(closed.getMessage().contains("its socket was closed"),
                    "refused for another reason than the closed key: " + closed.getMessage());
            IllegalStateException closedToo = assertThrows(IllegalStateException.class,
                    () -> kernel.decrypt(nonce, 0, nonce, 0, 0, buffer, 0, 1, buffer, 0));
            assertTrue(closedToo.getMessage().contains("its socket was closed"),
                    "refused for another reason than the closed key: " + closedToo.getMessage());
            assertTrue(kernel.released(), "the native memory was kept after close");
        }
    }

    private static MemorySegment bytes(Arena arena, Random random, int length) {
        byte[] value = new byte[length];
        random.nextBytes(value);
        MemorySegment out = arena.allocate(Math.max(1, length));
        out.asSlice(0, length).copyFrom(MemorySegment.ofArray(value));
        return out.asSlice(0, length);
    }
}
