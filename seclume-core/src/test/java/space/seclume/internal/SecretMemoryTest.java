package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.secret.SecretScope;

/**
 * Secret pages: what {@code memfd_secret} promises, checked where the kernel
 * has it - a block is not readable through {@code /proc/self/mem}, while the
 * memory beside it is - and the pool around it: blocks wiped and taken back,
 * chunks added and given back to the kernel before a checkpoint. Where the
 * kernel has none, that is said and the secret goes where it went before.
 * Isolated: the pool is the process's, and the tests count its blocks.
 */
@Isolated
class SecretMemoryTest {

    private static final byte[] PATTERN = "secret-pages-pattern-42".getBytes(
            java.nio.charset.StandardCharsets.US_ASCII);

    @Test
    void theSettingIsOnOffOrRequired() {
        assertEquals(SecretMemory.Mode.ON, SecretMemory.mode(null));
        assertEquals(SecretMemory.Mode.ON, SecretMemory.mode(""));
        assertEquals(SecretMemory.Mode.ON, SecretMemory.mode("TRUE"));
        assertEquals(SecretMemory.Mode.OFF, SecretMemory.mode("false"));
        assertEquals(SecretMemory.Mode.REQUIRED, SecretMemory.mode("required"));
        IllegalStateException wrong = assertThrows(IllegalStateException.class,
                () -> SecretMemory.mode("sometimes"));
        assertTrue(wrong.getMessage().contains("true, false or required"), wrong.getMessage());
    }

    /** Where the kernel has none, that is said, and nothing is handed out. */
    @Test
    void withoutSecretPagesTheReasonIsSaid() {
        Assumptions.assumeFalse(SecretMemory.inUse(), "this kernel has secret pages");
        assertNotNull(SecretMemory.unavailableBecause());
        try (Arena arena = Arena.ofConfined()) {
            assertNull(SecretMemory.allocate(64, arena));
        }
        if (!Platform.isLinux()) {
            assertTrue(SecretMemory.unavailableBecause().contains("Linux"),
                    SecretMemory.unavailableBecause());
        }
    }

    /**
     * The point of it: a secret block cannot be read through /proc/self/mem -
     * nor, then, by another process or root through it - while a page of
     * ordinary native memory beside it can.
     *
     * <p>In a JVM of its own, opened up with {@code -Dseclume.dumpable=true}:
     * a process closed to others (the default, {@link ProcessHardening}) may
     * not open its own /proc/self/mem either, and the control would fail for
     * a reason that is not the one tested here.
     */
    @Test
    void aSecretBlockIsNotReadableThroughProcMem() throws Exception {
        Assumptions.assumeTrue(SecretMemory.inUse(), "no secret pages here: "
                + SecretMemory.unavailableBecause());
        Process child = new ProcessBuilder(
                java.nio.file.Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "--enable-native-access=ALL-UNNAMED", "-Dseclume.dumpable=true",
                "-cp", System.getProperty("java.class.path"), ProcMemProbe.class.getName())
                .redirectErrorStream(true).start();
        String out = new String(child.getInputStream().readAllBytes(),
                java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(child.waitFor(60, java.util.concurrent.TimeUnit.SECONDS));
        assertTrue(out.contains("ordinary read: true"),
                "the control: ordinary memory is readable through /proc/self/mem\n" + out);
        assertTrue(out.contains("secret read: false"),
                "a secret block was read through /proc/self/mem\n" + out);
        assertTrue(out.contains("itself: true"), "the process itself reads it\n" + out);
    }

    /** The child of {@link #aSecretBlockIsNotReadableThroughProcMem()}. */
    public static final class ProcMemProbe {
        public static void main(String[] args) throws IOException {
            if (!SecretMemory.inUse()) {
                System.out.println("no secret pages: " + SecretMemory.unavailableBecause());
                return;
            }
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment secret = SecretMemory.allocate(PATTERN.length, arena);
                MemorySegment.copy(PATTERN, 0, secret, ValueLayout.JAVA_BYTE, 0, PATTERN.length);
                MemorySegment ordinary = arena.allocate(PATTERN.length);
                MemorySegment.copy(PATTERN, 0, ordinary, ValueLayout.JAVA_BYTE, 0, PATTERN.length);
                System.out.println("ordinary read: " + java.util.Arrays.equals(PATTERN,
                        read(ordinary.address(), PATTERN.length)));
                byte[] seen = null;
                try {
                    seen = read(secret.address(), PATTERN.length);
                } catch (IOException refused) {
                    // what memfd_secret promises
                }
                System.out.println("secret read: " + (seen != null
                        && java.util.Arrays.equals(PATTERN, seen)));
                System.out.println("itself: " + java.util.Arrays.equals(PATTERN,
                        secret.asSlice(0, PATTERN.length).toArray(ValueLayout.JAVA_BYTE)));
            }
        }
    }

    private static byte[] read(long address, int length) throws IOException {
        try (RandomAccessFile memory = new RandomAccessFile("/proc/self/mem", "r")) {
            memory.seek(address);
            byte[] out = new byte[length];
            memory.readFully(out);
            return out;
        }
    }

    /**
     * Blocks are wiped when given back, the pool grows by chunks and takes a
     * secret larger than a chunk, and before a checkpoint the chunks nothing
     * is lent from go back to the kernel.
     */
    @Test
    void blocksAreWipedTakenBackAndIdleChunksReleased() {
        Assumptions.assumeTrue(SecretMemory.inUse(), "no secret pages here: "
                + SecretMemory.unavailableBecause());
        SecretMemory.releaseIdle();
        int lentBefore = SecretMemory.lent();
        long address;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment block = SecretMemory.allocate(PATTERN.length, arena);
            address = block.address();
            MemorySegment.copy(PATTERN, 0, block, ValueLayout.JAVA_BYTE, 0, PATTERN.length);
            assertEquals(lentBefore + 1, SecretMemory.lent());
        }
        assertEquals(lentBefore, SecretMemory.lent(), "the block was not taken back");
        // Still mapped, now free: it was wiped on the way back.
        byte[] after = MemorySegment.ofAddress(address).reinterpret(PATTERN.length)
                .toArray(ValueLayout.JAVA_BYTE);
        assertArrayEquals(new byte[PATTERN.length], after, "a block went back with its secret");

        List<Arena> arenas = new ArrayList<>();
        try {
            // More than one chunk's worth of 4 KiB blocks, and one larger than a chunk.
            for (int i = 0; i < 20; i++) {
                Arena arena = Arena.ofConfined();
                arenas.add(arena);
                assertNotNull(SecretMemory.allocate(4096, arena));
            }
            Arena large = Arena.ofConfined();
            arenas.add(large);
            MemorySegment big = SecretMemory.allocate(SecretMemory.CHUNK + 1, large);
            assertEquals(SecretMemory.CHUNK + 1, big.byteSize());
            big.set(ValueLayout.JAVA_BYTE, SecretMemory.CHUNK, (byte) 7);
            assertTrue(SecretMemory.chunks() >= 2, "twenty 4 KiB blocks fit no single chunk");
        } finally {
            arenas.forEach(Arena::close);
        }
        assertEquals(lentBefore, SecretMemory.lent());
        if (lentBefore == 0) {
            assertTrue(secretMappings() > 0, "no secret mapping in /proc/self/maps");
            assertTrue(SecretMemory.releaseIdle() >= 2);
            assertEquals(0, SecretMemory.chunks(), "an idle chunk stayed mapped");
            assertEquals(0, secretMappings(), "a chunk released stayed in /proc/self/maps");
        }
    }

    /** An arena that takes nothing any more gives nothing back either: the block goes back at once. */
    @Test
    void aBlockAnArenaRefusesIsNotLost() throws Exception {
        Assumptions.assumeTrue(SecretMemory.inUse(), "no secret pages here: "
                + SecretMemory.unavailableBecause());
        int lent = SecretMemory.lent();
        Arena closed = Arena.ofConfined();
        closed.close();
        assertThrows(IllegalStateException.class, () -> SecretMemory.allocate(32, closed));
        assertThrows(IllegalStateException.class,
                () -> SecretMemory.allocate(SecretMemory.CHUNK + 1, closed));
        try (Arena mine = Arena.ofConfined()) {
            java.util.concurrent.atomic.AtomicReference<Throwable> refused =
                    new java.util.concurrent.atomic.AtomicReference<>();
            Thread other = new Thread(() -> {
                try {
                    SecretMemory.allocate(32, mine);
                } catch (Throwable e) {
                    refused.set(e);
                }
            });
            other.start();
            other.join();
            assertTrue(refused.get() instanceof WrongThreadException, "" + refused.get());
        }
        assertEquals(lent, SecretMemory.lent());
    }

    /** The secret mappings the kernel lists for this process. */
    private static long secretMappings() {
        try {
            return java.nio.file.Files.readAllLines(java.nio.file.Path.of("/proc/self/maps"))
                    .stream().filter(line -> line.contains("secretmem")).count();
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /**
     * The pool itself, on ordinary pages where the kernel has no secret ones:
     * blocks of every size a secret has never overlap, keep what is written
     * to them, come back wiped, the pool grows chunk by chunk and splits a
     * new chunk down to the size asked for (a null block in CI before), takes
     * a secret larger than a chunk, and gives idle chunks back.
     */
    @Test
    void thePoolHandsOutBlocksThatNeverOverlap() {
        SecretMemory.useForTests(length -> Arena.global().allocate(length, 4096).address());
        try {
            List<Arena> arenas = new ArrayList<>();
            List<MemorySegment> blocks = new ArrayList<>();
            int[] sizes = {1, 15, 16, 17, 31, 32, 100, 255, 256, 1000, 4096, 5000, 30_000,
                (int) SecretMemory.CHUNK, (int) SecretMemory.CHUNK + 1, 3};
            for (int round = 0; round < 3; round++) {
                for (int size : sizes) {
                    Arena arena = Arena.ofConfined();
                    arenas.add(arena);
                    MemorySegment block = SecretMemory.allocate(size, arena);
                    assertNotNull(block, "size " + size);
                    assertEquals(size, block.byteSize());
                    assertArrayEquals(new byte[size], block.toArray(ValueLayout.JAVA_BYTE),
                            "a block came out not wiped");
                    block.fill((byte) (blocks.size() + 1));
                    blocks.add(block);
                }
            }
            for (int i = 0; i < blocks.size(); i++) {
                MemorySegment block = blocks.get(i);
                for (int j = i + 1; j < blocks.size(); j++) {
                    MemorySegment other = blocks.get(j);
                    assertTrue(block.address() + block.byteSize() <= other.address()
                            || other.address() + other.byteSize() <= block.address(),
                            "two blocks overlap");
                }
                byte expected = (byte) (i + 1);
                for (long at = 0; at < block.byteSize(); at++) {
                    assertEquals(expected, block.get(ValueLayout.JAVA_BYTE, at), "block " + i);
                }
            }
            assertEquals(blocks.size(), SecretMemory.lent());
            assertTrue(SecretMemory.chunks() >= 2);
            arenas.forEach(Arena::close);
            assertEquals(0, SecretMemory.lent(), "a block was not taken back");
            assertTrue(SecretMemory.releaseIdle() >= 2);
            assertEquals(0, SecretMemory.chunks());
            // And again after the release: a fresh chunk, split down once more.
            try (Arena arena = Arena.ofConfined()) {
                assertNotNull(SecretMemory.allocate(24, arena));
            }
        } finally {
            SecretMemory.useForTests(null);
        }
    }

    /**
     * Pages for the pool from one stretch of ordinary memory, one after the
     * other - so that two chunks are neighbours, as mappings of the kernel's
     * can be, and a block at a chunk's very end is told from the next one's
     * first. Each request noted; fails while {@code full}.
     */
    private static final class Pages implements java.util.function.LongUnaryOperator {
        final List<Long> lengths = new ArrayList<>();
        final List<Long> bases = new ArrayList<>();
        private final MemorySegment stretch = Arena.global().allocate(SecretMemory.CHUNK * 96, 4096);
        private long used;
        volatile boolean full;

        @Override
        public long applyAsLong(long length) {
            if (full) {
                return -12;                                   // ENOMEM: the memlock limit
            }
            lengths.add(length);
            long base = stretch.address() + used;
            used += length;
            bases.add(base);
            return base;
        }
    }

    /**
     * Small blocks come out of one chunk in a fixed order - the lower half of
     * every split first - and as many as fit in a chunk need no second one.
     */
    @Test
    void blocksComeOutOfAChunkInOrderAndFillIt() {
        Pages pages = new Pages();
        SecretMemory.useForTests(pages);
        List<Arena> arenas = new ArrayList<>();
        try {
            assertEquals(0, SecretMemory.chunks(), "the pool did not start empty");
            assertEquals(0, SecretMemory.lent());
            long[] offsets = new long[5];
            int[] sizes = {16, 16, 16, 16, 32};
            for (int i = 0; i < sizes.length; i++) {
                Arena arena = Arena.ofConfined();
                arenas.add(arena);
                offsets[i] = SecretMemory.allocate(sizes[i], arena).address() - pages.bases.get(0);
            }
            assertArrayEquals(new long[] {0, 16, 32, 48, 64}, offsets, "blocks out of order");
            assertEquals(1, SecretMemory.chunks());
            assertEquals(List.of(SecretMemory.CHUNK), pages.lengths);
            assertEquals(5, SecretMemory.lent());
            arenas.forEach(Arena::close);
            arenas.clear();
            assertEquals(0, SecretMemory.lent());
            assertEquals(1, SecretMemory.releaseIdle());
            assertEquals(0, SecretMemory.chunks());

            // Sixty-four of 1 KiB fill one chunk exactly; the sixty-fifth needs a second.
            for (int i = 0; i < 64; i++) {
                Arena arena = Arena.ofConfined();
                arenas.add(arena);
                SecretMemory.allocate(1024, arena);
            }
            assertEquals(1, SecretMemory.chunks(), "64 KiB of 1 KiB blocks took more than a chunk");
            Arena one = Arena.ofConfined();
            arenas.add(one);
            SecretMemory.allocate(1024, one);
            assertEquals(2, SecretMemory.chunks());
            // Every block of the first chunk back, one of the second still lent:
            // only the first is released.
            for (int i = 0; i < 64; i++) {
                arenas.get(i).close();
            }
            assertEquals(1, SecretMemory.lent());
            assertEquals(1, SecretMemory.releaseIdle(), "a chunk in use was released");
            assertEquals(1, SecretMemory.chunks());
            one.close();
            assertEquals(1, SecretMemory.releaseIdle());
        } finally {
            for (Arena arena : arenas) {
                if (arena.scope().isAlive()) {
                    arena.close();
                }
            }
            SecretMemory.useForTests(null);
        }
    }

    /**
     * A block given back is used again, and comes out wiped even when
     * something wrote into it meanwhile; a secret larger than a chunk gets a
     * mapping of whole chunks of its own, given back on close.
     */
    @Test
    void aBlockIsReusedWipedAndALargeSecretMapsWholeChunks() {
        Pages pages = new Pages();
        SecretMemory.useForTests(pages);
        try {
            long address;
            try (Arena arena = Arena.ofConfined()) {
                address = SecretMemory.allocate(100, arena).address();
            }
            MemorySegment.ofAddress(address).reinterpret(128).fill((byte) 0x5a);
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment again = SecretMemory.allocate(100, arena);
                assertEquals(address, again.address(), "the free block was not used again");
                assertArrayEquals(new byte[100], again.toArray(ValueLayout.JAVA_BYTE),
                        "a block was handed out unwiped");
            }
            int chunks = SecretMemory.chunks();
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment large = SecretMemory.allocate(SecretMemory.CHUNK * 2 + 1, arena);
                assertEquals(SecretMemory.CHUNK * 2 + 1, large.byteSize());
                assertEquals(SecretMemory.CHUNK * 3, pages.lengths.get(pages.lengths.size() - 1),
                        "not rounded up to whole chunks");
                assertEquals(chunks, SecretMemory.chunks(), "a large secret counted as a chunk");
                assertEquals(1, SecretMemory.lent());
            }
            assertEquals(0, SecretMemory.lent(), "the large mapping was not given back");
            try (Arena arena = Arena.ofConfined()) {
                int before = SecretMemory.chunks();
                SecretMemory.allocate(SecretMemory.CHUNK, arena);
                assertEquals(before + 1, SecretMemory.chunks(),
                        "a secret of exactly a chunk is no large one: it takes a chunk");
            }
            try (Arena arena = Arena.ofConfined()) {
                SecretMemory.allocate(SecretMemory.CHUNK * 2, arena);
                assertEquals(SecretMemory.CHUNK * 2, pages.lengths.get(pages.lengths.size() - 1),
                        "two chunks exactly were rounded up to three");
            }
        } finally {
            SecretMemory.useForTests(null);
        }
    }

    /**
     * Two chunks side by side: releasing the first keeps the free block at the
     * very start of the second - the next one handed out - and takes nothing
     * of the second's.
     */
    @Test
    void releasingAChunkKeepsItsNeighboursFreeBlocks() {
        Pages pages = new Pages();
        SecretMemory.useForTests(pages);
        List<Arena> first = new ArrayList<>();
        try {
            for (int i = 0; i < 64; i++) {
                Arena arena = Arena.ofConfined();
                first.add(arena);
                SecretMemory.allocate(1024, arena);
            }
            Arena start = Arena.ofConfined();
            long atStart = SecretMemory.allocate(1024, start).address();
            Arena next = Arena.ofConfined();
            SecretMemory.allocate(1024, next);
            assertEquals(2, SecretMemory.chunks());
            assertEquals(pages.bases.get(1).longValue(), atStart, "the second chunk's first block");
            assertEquals(pages.bases.get(0) + SecretMemory.CHUNK, atStart, "the chunks are not neighbours");
            start.close();                                       // free, at the second chunk's start
            first.forEach(Arena::close);
            assertEquals(1, SecretMemory.releaseIdle());
            assertEquals(1, SecretMemory.chunks());
            try (Arena again = Arena.ofConfined()) {
                assertEquals(atStart, SecretMemory.allocate(1024, again).address(),
                        "the free block at the second chunk's start was lost with the first chunk");
                assertEquals(1, SecretMemory.chunks());
            }
            next.close();
        } finally {
            SecretMemory.useForTests(null);
        }
    }

    /**
     * At the limit, with every page free but cut into small blocks: a larger secret went to
     * ordinary locked pages, or was refused where secret ones are required.
     */
    @Test
    void idleChunksMakeRoomForALargerSecret() {
        Pages pages = new Pages();
        // Two chunks and no more, until one is given back.
        SecretMemory.useForTests(length -> {
            pages.full = SecretMemory.chunks() * SecretMemory.CHUNK + length
                    > 2 * SecretMemory.CHUNK;
            return pages.applyAsLong(length);
        });
        try {
            List<Arena> small = new ArrayList<>();
            int each = (int) SecretMemory.CHUNK / 4;
            for (int i = 0; i < 8; i++) {
                small.add(Arena.ofConfined());
                assertTrue(SecretMemory.allocate(each, small.get(i)) != null, "block " + i);
            }
            assertEquals(2, SecretMemory.chunks());
            try (Arena arena = Arena.ofConfined()) {
                assertNull(SecretMemory.allocate(SecretMemory.CHUNK, arena), "nothing is idle");
            }
            small.subList(0, 4).forEach(Arena::close);
            try (Arena arena = Arena.ofConfined()) {
                assertTrue(SecretMemory.allocate(SecretMemory.CHUNK, arena) != null,
                        "a whole chunk was free, and not used");
            }
            small.subList(4, 8).forEach(Arena::close);
            try (Arena arena = Arena.ofConfined()) {
                assertTrue(SecretMemory.allocate(2 * SecretMemory.CHUNK, arena) != null,
                        "a mapping of its own, larger than a chunk");
            }
            assertEquals(0, SecretMemory.lent());
        } finally {
            SecretMemory.useForTests(null);
        }
    }

    /** No room for another chunk: the secret goes where it went before, and nothing breaks. */
    @Test
    void withoutRoomForAChunkTheSecretGoesToLockedPages() {
        Assumptions.assumeTrue(SecretMemory.MODE == SecretMemory.Mode.ON, "not the default here");
        Pages pages = new Pages();
        SecretMemory.useForTests(pages);
        try {
            pages.full = true;
            try (Arena arena = Arena.ofConfined()) {
                assertNull(SecretMemory.allocate(64, arena), "no chunk, yet a block");
                assertNull(SecretMemory.allocate(SecretMemory.CHUNK + 1, arena));
            }
            assertEquals(0, SecretMemory.lent());
        } finally {
            SecretMemory.useForTests(null);
        }
    }

    /** Nothing more always fits; past a finite memlock limit nothing does. */
    @Test
    void theMemlockLimitIsLookedAtFirst() throws IOException {
        assertTrue(SecretMemory.memlockLeaves(0));
        Assumptions.assumeTrue(Platform.isLinux(), "/proc is Linux's");
        boolean unlimited = java.nio.file.Files.readAllLines(java.nio.file.Path.of("/proc/self/limits"))
                .stream().anyMatch(line -> line.startsWith("Max locked memory") && line.contains("unlimited"));
        assertEquals(unlimited, SecretMemory.memlockLeaves(Long.MAX_VALUE / 2),
                "a finite memlock limit leaves room for any length, or an unlimited one does not");
    }

    /**
     * Decided as at a process's first secret: one chunk mapped then and kept,
     * the decision not taken twice, and the chunk unmapped when released.
     */
    @Test
    void theFirstSecretDecidesOnceWithOneChunkMapped() throws IOException {
        Assumptions.assumeTrue(SecretMemory.inUse(), "no secret pages here");
        long before = secretMappings();
        SecretMemory.decideAgainForTests();
        try {
            assertNull(SecretMemory.unavailableBecause());
            assertEquals(1, SecretMemory.chunks(), "the chunk mapped when deciding is not in the pool");
            assertTrue(SecretMemory.inUse());
            assertEquals(1, SecretMemory.chunks(), "decided again, and another chunk mapped");
            assertEquals(before + 1, secretMappings(), "the chunk is not a secret mapping");
            assertEquals(1, SecretMemory.releaseIdle());
            assertEquals(before, secretMappings(), "a released chunk stayed mapped");
        } finally {
            SecretMemory.useForTests(null);
        }
    }

    /** Refused: not in use, the reason said as given, and nothing lent - locked pages instead. */
    @Test
    void whereTheyAreRefusedTheReasonIsSaidAndNothingLent() {
        Assumptions.assumeTrue(SecretMemory.MODE == SecretMemory.Mode.ON, "not the default here");
        SecretMemory.refuseForTests("refused, as a test");
        try (Arena arena = Arena.ofConfined()) {
            assertFalse(SecretMemory.inUse());
            assertEquals("refused, as a test", SecretMemory.unavailableBecause());
            assertNull(SecretMemory.allocate(64, arena));
            assertEquals(0, SecretMemory.lent());
        } finally {
            SecretMemory.useForTests(null);
        }
    }

    /**
     * The limit and what is locked read as the kernel writes them - in bytes
     * and in kB - on any machine, whatever its own limit is.
     */
    @Test
    void theMemlockLimitIsReadAsTheKernelWritesIt() {
        List<String> limits = List.of(
                "Limit                     Soft Limit           Hard Limit           Units",
                "Max locked memory         8388608              8388608              bytes");
        List<String> status = List.of("Name:\tjava", "VmLck:\t    1024 kB", "VmPin:\t       0 kB");
        long left = 8_388_608L - 1024 * 1024;
        assertTrue(SecretMemory.memlockLeaves(left, limits, status), "exactly what is left");
        assertFalse(SecretMemory.memlockLeaves(left + 1, limits, status), "a byte past the limit");
        List<String> unlimited = List.of(
                "Max locked memory         unlimited            unlimited            bytes");
        assertTrue(SecretMemory.memlockLeaves(Long.MAX_VALUE / 2, unlimited, status));
        assertTrue(SecretMemory.memlockLeaves(1L << 40, List.of(), status), "no limit said: the kernel decides");
        assertTrue(SecretMemory.memlockLeaves(1L << 40, limits, List.of()), "nothing locked said: the kernel decides");
    }

    /** Exactly what the soft memlock limit leaves fits; a page more does not. */
    @Test
    void theMemlockLimitIsMetExactly() throws IOException {
        Assumptions.assumeTrue(Platform.isLinux(), "/proc is Linux's");
        long limit = -1;
        long locked = -1;
        for (String line : java.nio.file.Files.readAllLines(java.nio.file.Path.of("/proc/self/limits"))) {
            if (line.startsWith("Max locked memory")) {
                String soft = line.substring("Max locked memory".length()).trim().split(" +")[0];
                Assumptions.assumeFalse(soft.equals("unlimited"), "no limit to meet");
                limit = number(soft);
            }
        }
        for (String line : java.nio.file.Files.readAllLines(java.nio.file.Path.of("/proc/self/status"))) {
            if (line.startsWith("VmLck:")) {
                locked = number(line.substring(6).trim().split(" +")[0]) * 1024;
            }
        }
        Assumptions.assumeTrue(limit > locked + 4096, "the limit is reached already");
        assertTrue(SecretMemory.memlockLeaves(limit - locked), "what is left does not fit");
        assertFalse(SecretMemory.memlockLeaves(limit - locked + 4096), "a page past the limit fits");
    }

    private static long number(String text) {
        try {
            return Long.parseLong(text);
        } catch (NumberFormatException e) {
            throw new AssertionError("not a number: " + text, e);
        }
    }

    /** What is said for each errno. */
    @Test
    void eachRefusalIsNamed() {
        assertTrue(SecretMemory.reason(38).contains("ENOSYS"));
        assertTrue(SecretMemory.reason(12).contains("memlock"));
        assertTrue(SecretMemory.reason(11).contains("memlock"));
        assertTrue(SecretMemory.reason(1).contains("EPERM"));
        assertTrue(SecretMemory.reason(100_000).contains("could not be called"));
        assertTrue(SecretMemory.reason(5).contains("errno 5"));
    }

    /**
     * Where the kernel offers them by default - Linux 6.5 on - they are in
     * use: a test that only skips where they are not would not notice them
     * switched off by mistake.
     */
    @Test
    void onLinuxSixFiveTheyAreInUse() {
        Assumptions.assumeTrue(Platform.isLinux(), "Linux only");
        String[] version = System.getProperty("os.version").split("[.-]");
        long major = number(version[0]);
        long minor = number(version[1]);
        Assumptions.assumeTrue(major > 6 || (major == 6 && minor >= 5), "before 6.5 a boot option");
        Assumptions.assumeTrue(SecretMemory.MODE != SecretMemory.Mode.OFF, "opted out");
        assertTrue(SecretMemory.inUse(), "Linux " + System.getProperty("os.version")
                + " has secret pages, and they are not used: " + SecretMemory.unavailableBecause());
        assertNull(SecretMemory.unavailableBecause());
    }

    /** Where they are in use, a secret scope's bytes lie in a secret mapping of this process. */
    @Test
    void aSecretScopeLivesInASecretMappingWhereTheyAreInUse() throws IOException {
        Assumptions.assumeTrue(SecretMemory.inUse(), "no secret pages here: "
                + SecretMemory.unavailableBecause());
        try (SecretScope scope = SecretScope.allocate(64)) {
            long address = scope.segment().address();
            boolean inside = false;
            for (String line : java.nio.file.Files.readAllLines(java.nio.file.Path.of("/proc/self/maps"))) {
                if (!line.contains("secretmem")) {
                    continue;
                }
                String[] range = line.substring(0, line.indexOf(' ')).split("-");
                long from = Long.parseUnsignedLong(range[0], 16);
                long to = Long.parseUnsignedLong(range[1], 16);
                inside |= address >= from && address < to;
            }
            assertTrue(inside, "a secret scope is not in a secret mapping");
        }
    }

    /** A secret scope uses them where they are, and works the same where they are not. */
    @Test
    void aSecretScopeWorksEitherWay() {
        try (SecretScope scope = SecretScope.allocate(PATTERN.length)) {
            MemorySegment.copy(PATTERN, 0, scope.segment(), ValueLayout.JAVA_BYTE, 0,
                    PATTERN.length);
            scope.length(PATTERN.length);
            assertArrayEquals(PATTERN, scope.secret().toArray(ValueLayout.JAVA_BYTE));
        }
        try (Arena arena = Arena.ofConfined(); SecretScope scope = SecretScope.in(arena, 32)) {
            assertEquals(32, scope.segment().byteSize());
        }
    }
}
