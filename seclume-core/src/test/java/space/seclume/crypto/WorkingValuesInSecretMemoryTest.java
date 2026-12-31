package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.internal.Entropy;
import space.seclume.internal.OffHeapIo;
import space.seclume.internal.OwnMemory;
import space.seclume.internal.SecretMemory;
import space.seclume.secret.SecretScope;

/**
 * What an algorithm works with is as secret as what it is given: while one runs on one thread,
 * over and over, another reads the process's own memory the way root would, and looks for the
 * secret and for what is made of it. The crash job does this to whole logins, forty times, and
 * found the password in the block of a SHA-256 in one run of many (25.12.2026); here an
 * algorithm does nothing else, and one that uses ordinary memory is caught in the first reads.
 */
@Isolated("reads the memory of the whole process, for its own values only")
class WorkingValuesInSecretMemoryTest {

    private static final int READS = 8;

    @FunctionalInterface
    private interface Work {
        void once(Arena arena) throws IOException;
    }

    /** Whether {@code looked} turned up in ordinary memory while {@code work} ran. */
    private static boolean seen(MemorySegment looked, Work work) throws Exception {
        return seen(looked, work, null);
    }

    private static final class Control {
        final CompletableFuture<Long> ready = new CompletableFuture<>();
        final CompletableFuture<Void> inspected = new CompletableFuture<>();
    }

    private static boolean seen(MemorySegment looked, Work work, Control control) throws Exception {
        assumeTrue(SecretMemory.inUse(), "no secret pages here: nothing to be in or out of");
        AtomicBoolean stop = new AtomicBoolean();
        AtomicReference<Throwable> failure = new AtomicReference<>();
        // Where the C library gives this thread its memory: looked at whatever its size.
        CompletableFuture<Long> its = control == null ? new CompletableFuture<>() : control.ready;
        Thread worker = Thread.ofPlatform().start(() -> {
            try {
                if (control == null) {
                    try (Arena arena = Arena.ofConfined()) {
                        its.complete(arena.allocate(24).address());
                    }
                }
                while (!stop.get()) {
                    try (Arena arena = Arena.ofConfined()) {
                        work.once(arena);
                    }
                }
            } catch (Throwable t) {
                failure.set(t);
                its.completeExceptionally(t);
            }
        });
        try {
            for (int i = 0; i < READS; i++) {
                if (inMemory(looked, its.join())) {
                    return true;
                }
            }
            return false;
        } finally {
            stop.set(true);
            if (control != null) {
                control.inspected.complete(null);
            }
            worker.join();
            if (failure.get() != null) {
                throw new AssertionError("the work itself failed", failure.get());
            }
        }
    }

    /** One pass over what this process has allocated outside the Java heap. */
    private static boolean inMemory(MemorySegment looked, long its) throws IOException {
        long first = looked.get(ValueLayout.JAVA_LONG_UNALIGNED, 0);
        int length = (int) looked.byteSize();
        // The copy read is in secret memory as well, or the search would find itself.
        try (SecretScope copy = SecretScope.allocateConfined(64 * 1024)) {
            MemorySegment piece = copy.segment();
            for (String line : Files.readAllLines(Path.of("/proc/self/maps"))) {
                String[] parts = line.split("\\s+");
                String[] range = parts[0].split("-");
                long at = Long.parseUnsignedLong(range[0], 16);
                long end = Long.parseUnsignedLong(range[1], 16);
                if (!parts[1].startsWith("rw") || !parts[4].equals("0")
                        || end - at > 16 << 20 && (its < at || its >= end)) {
                    continue;                       // no data of ours, a file's, or the heap
                }
                while (at < end) {
                    long room = Math.min(piece.byteSize(), end - at);
                    int read = (int) OwnMemory.read(at, piece.asSlice(0, room));
                    if (read == 0) {
                        break;                      // secret pages, a guard page, gone by now
                    }
                    for (int i = 0; i <= read - length; i++) {
                        if (piece.get(ValueLayout.JAVA_LONG_UNALIGNED, i) == first
                                && MemorySegment.mismatch(piece, i, i + length, looked, 0, length)
                                        < 0) {
                            return true;
                        }
                    }
                    at += read < piece.byteSize() || read < length ? read : read - length;
                }
            }
        }
        return false;
    }

    private static SecretScope random(int length) {
        SecretScope scope = SecretScope.allocate(length);
        Entropy.fill(scope.segment().asSlice(0, length));
        scope.length(length);
        return scope;
    }

    /** Keep the positive control present for a whole pass, independent of thread scheduling. */
    @Test
    void anOrdinaryBufferIsFound() throws Exception {
        try (SecretScope secret = random(24)) {
            Control control = new Control();
            assertTrue(seen(secret.secret(), arena -> {
                MemorySegment copy = arena.allocate(24);
                try {
                    MemorySegment.copy(secret.segment(), 0, copy, 0, 24);
                    control.ready.complete(copy.address());
                    control.inspected.join();
                } finally {
                    copy.fill((byte) 0);
                }
            }, control));
        }
    }

    @Test
    void aHashDoesNotLeaveWhatItHashes() throws Exception {
        for (HashAlgorithm algorithm : HashAlgorithm.values()) {
            try (SecretScope secret = random(24); SecretScope out = SecretScope.allocate(64)) {
                assertFalse(seen(secret.secret(),
                        arena -> algorithm.hash(secret.segment(), 0, 24, out.segment(), 0)),
                        algorithm.name());
            }
        }
    }

    @Test
    void anRsaPaddingDoesNotLeaveTheMessage() throws Exception {
        byte[] modulus = new java.math.BigInteger(1024, new java.util.Random(7)).setBit(1023)
                .setBit(0).toByteArray();
        try (SecretScope secret = random(24); SecretScope out = SecretScope.allocate(128)) {
            MemorySegment n = MemorySegment.ofArray(modulus).asSlice(modulus.length - 128);
            MemorySegment e = MemorySegment.ofArray(new byte[] {1, 0, 1});
            Work oaep = arena -> {
                try (RsaPublicKey key = RsaPublicKey.of(n, e)) {
                    Rsa.encryptOaep(key, HashAlgorithm.SHA_1, secret.segment(), 0, 24,
                            out.segment(), 0);
                }
            };
            Work pkcs1 = arena -> {
                try (RsaPublicKey key = RsaPublicKey.of(n, e)) {
                    Rsa.encryptPkcs1(key, secret.segment(), 0, 24, out.segment(), 0);
                }
            };
            assertFalse(seen(secret.secret(), oaep), "OAEP");
            assertFalse(seen(secret.secret(), pkcs1), "PKCS#1");
        }
    }

    @Test
    void aDerivedKeyIsWhereItWasAskedForOnly() throws Exception {
        try (SecretScope secret = random(32); SecretScope out = SecretScope.allocate(32)) {
            MemorySegment into = out.segment().asSlice(0, 32);
            out.length(32);
            Hkdf.expand(HashAlgorithm.SHA_256, secret.secret(), null, into, 0, 32);
            assertFalse(seen(into, arena -> Hkdf.expand(HashAlgorithm.SHA_256, secret.secret(),
                    null, into, 0, 32)), "HKDF");
        }
    }

    @Test
    void aBlockOfAesIsNowhereElse() throws Exception {
        try (SecretScope raw = random(32); SecretScope plain = random(16);
             SecretScope sealed = SecretScope.allocate(32);
             SecretScope again = SecretScope.allocate(16);
             AesKey key = new AesKey(raw.secret());
             Arena outside = Arena.ofShared()) {
            MemorySegment zero = outside.allocate(16);
            // With an IV of zero the first block of CBC is worked on as it is.
            assertFalse(seen(plain.secret(), arena -> Aes.cbcEncrypt(key, zero, plain.segment(),
                    0, sealed.segment(), 0, 16)), "CBC encrypting");
            assertFalse(seen(plain.secret(), arena -> Aes.cbcDecrypt(key, zero, sealed.segment(),
                    0, again.segment(), 0, 16)), "CBC decrypting");
            // The key of GHASH is the zero block encrypted; whoever has it makes tags.
            MemorySegment h = again.segment().asSlice(0, 16);
            h.fill((byte) 0);
            Aes.encryptBlock(key, h);
            assertFalse(seen(h, arena -> AesGcm.encrypt(key, zero, 0, zero, 0, 0,
                    plain.segment(), 0, 16, sealed.segment(), 0)), "GCM encrypting");
            assertFalse(seen(h, arena -> AesGcm.decrypt(key, zero, 0, zero, 0, 0,
                    sealed.segment(), 0, 16, plain.segment(), 0)), "GCM decrypting");
        }
    }

    @Test
    void aSignaturesNoncePrefixIsNowhere() throws Exception {
        try (SecretScope seed = random(32); SecretScope expanded = SecretScope.allocate(64);
             SecretScope signature = SecretScope.allocate(64);
             Arena outside = Arena.ofShared()) {
            HashAlgorithm.SHA_512.hash(seed.segment(), 0, 32, expanded.segment(), 0);
            MemorySegment message = outside.allocate(8);
            assertFalse(seen(expanded.segment().asSlice(32, 32), arena -> Ed25519.sign(
                    seed.segment(), 0, 32, message, 0, 8, signature.segment(), 0)));
        }
    }

    @Test
    void aFileIsReadIntoSecretMemoryAlone(@TempDir Path dir) throws Exception {
        try (SecretScope secret = random(32); SecretScope into = SecretScope.allocate(32)) {
            Path file = dir.resolve("secret");
            try (FileChannel channel = FileChannel.open(file, StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE)) {
                OffHeapIo.writeFully(channel, secret.segment(), 32);
            }
            assertFalse(seen(secret.secret(), arena -> {
                try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ)) {
                    OffHeapIo.readFully(channel, into.segment());
                }
            }));
        }
    }
}
