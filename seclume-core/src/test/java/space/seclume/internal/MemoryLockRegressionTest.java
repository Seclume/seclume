package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.secret.SecretScope;

/**
 * MemoryLock after the audit of 27.09.2026: the real page size, native calls
 * under the same monitor as the counting, counts given back whatever mlock
 * said, and the fail-closed mode.
 *
 * <p>Isolated: two tests switch the operating system's answers off for the
 * whole JVM, and a login running beside them would see that.
 */
@Isolated
@Timeout(120)
class MemoryLockRegressionTest {

    /** The locked pages are what is tested here, also where secret pages are in use. */
    @org.junit.jupiter.api.BeforeEach
    void lockedPages() {
        SecretMemory.offForTests = true;
    }

    @AfterEach
    void restore() {
        SecretMemory.offForTests = false;
        MemoryLock.failLockForTests = false;
        MemoryLock.failExcludeForTests = false;
        MemoryLock.requireForTests(false);
    }

    @Test
    void thePageSizeIsTheOperatingSystemsAndAPowerOfTwo() {
        long page = MemoryLock.pageSize();
        assertTrue(page >= 4096, "page size " + page);
        assertEquals(1, Long.bitCount(page), "page size " + page);
    }

    /**
     * mlock failing (RLIMIT_MEMLOCK) used to leave the page counted forever:
     * SecretScope skipped the unlock when the lock had not taken.
     */
    @Test
    void aScopeWhosePageCouldNotBeLockedGivesItsCountBack() {
        MemoryLock.failLockForTests = true;
        int before = MemoryLock.pagesInUse();
        for (int i = 0; i < 50; i++) {
            try (SecretScope scope = SecretScope.allocate(64)) {
                assertFalse(scope.isLocked());
            }
        }
        assertEquals(before, MemoryLock.pagesInUse(), "pages stayed counted after close");
    }

    /**
     * A scope whose page was locked gives the page back when it closes.
     *
     * <p>Three pages long: a page is counted once however many secrets lie on
     * it, and a small scope can land on a page another live secret has
     * locked already - the count then stays where it was although nothing is
     * wrong (seen on Windows, whose heap packs small blocks closer). Three
     * pages hold at least one whole page that no other block can share.
     */
    @Test
    void aLockedScopeGivesItsPageBackOnClose() {
        int before = MemoryLock.pagesInUse();
        try (SecretScope scope = SecretScope.allocate(Math.toIntExact(3 * MemoryLock.pageSize()))) {
            Assumptions.assumeTrue(scope.isLocked(), "memory cannot be locked here");
            assertTrue(MemoryLock.pagesInUse() > before, "a locked page is not counted");
        }
        assertEquals(before, MemoryLock.pagesInUse(), "the page stayed counted after close");
    }

    @Test
    void failClosedRefusesAnUnlockablePageAndLeavesNothingBehind() {
        MemoryLock.requireForTests(true);
        MemoryLock.failLockForTests = true;
        int pages = MemoryLock.pagesInUse();
        long open = SecretScope.open();

        IllegalStateException refused = assertThrows(IllegalStateException.class,
                () -> SecretScope.allocate(64));

        assertTrue(refused.getMessage().contains("locked into RAM"), refused.getMessage());
        // Locking is switched on here, so the hint for the switched-off case would mislead.
        assertFalse(refused.getMessage().contains("seclume.mlock=false"), refused.getMessage());
        assertEquals(pages, MemoryLock.pagesInUse(), "the refused segment's pages stayed counted");
        assertEquals(open, SecretScope.open(), "a refused scope counts as opened");
    }

    @Test
    void failClosedRefusesAPageThatCannotBeKeptOutOfDumps() {
        MemoryLock.requireForTests(true);
        MemoryLock.failExcludeForTests = true;
        int pages = MemoryLock.pagesInUse();

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment segment = arena.allocate(64);
            IllegalStateException refused = assertThrows(IllegalStateException.class,
                    () -> MemoryLock.lock(segment));
            assertTrue(refused.getMessage().contains("crash dumps"), refused.getMessage());
        }
        assertEquals(pages, MemoryLock.pagesInUse());
    }

    /** The refusal is counted by rule and the setting that asked for it - never a value. */
    @Test
    void aRefusedPageIsRecordedAsAProtectionRefusal() throws Exception {
        List<String> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
        try (jdk.jfr.consumer.RecordingStream stream = new jdk.jfr.consumer.RecordingStream()) {
            stream.enable("space.seclume.ProtectionRefused");
            stream.onEvent("space.seclume.ProtectionRefused", event -> seen.add(
                    event.getString("rule") + " " + event.getString("setting")));
            stream.startAsync();
            MemoryLock.requireForTests(true);
            MemoryLock.failLockForTests = true;
            // strict is not set in this JVM, so the setting that asked is mlock.required
            String expected = "memory-lock seclume.mlock.required";
            long deadline = System.nanoTime() + java.time.Duration.ofSeconds(30).toNanos();
            while (!seen.contains(expected) && System.nanoTime() < deadline) {
                try (Arena arena = Arena.ofConfined()) {
                    MemorySegment segment = arena.allocate(64);
                    assertThrows(IllegalStateException.class, () -> MemoryLock.lock(segment));
                }
                Thread.sleep(100);
            }
            assertTrue(seen.contains(expected), seen.toString());
        }
    }

    /**
     * {@code seclume.mlock.required} is read as the other settings are: without case or
     * spaces, and a value that is neither true nor false holds the protection - it is
     * refused at the first secret, and until then nothing is let through unprotected.
     */
    @Test
    void aRequiredThatIsNoneOfTheValuesFailsClosed() {
        assertTrue(MemoryLock.required(" TRUE ", false), "a templated true read as false");
        assertTrue(MemoryLock.required("yes", false), "a mistyped value let pages through");
        assertTrue(MemoryLock.required("1", false), "a mistyped value let pages through");
        assertFalse(MemoryLock.required(" False ", false));
        assertFalse(MemoryLock.required(null, false));
        assertTrue(MemoryLock.required("false", true), "strict holds it whatever it says");
    }

    /** The same for {@code seclume.mlock}: only false switches it off. */
    @Test
    void anMlockThatIsNoneOfTheValuesLeavesItOnAndIsRefused() {
        assertTrue(MemoryLock.enabled(null));
        assertTrue(MemoryLock.enabled(" TRUE "));
        assertTrue(MemoryLock.enabled("yes"), "a mistyped value switched locking off");
        assertTrue(MemoryLock.enabled(""), "an empty value switched locking off");
        assertFalse(MemoryLock.enabled(" FALSE "));

        assertEquals(null, MemoryLock.invalid(null, null));
        assertEquals(null, MemoryLock.invalid(" true ", "FALSE"));
        String mlock = MemoryLock.invalid("yes", null);
        assertTrue(mlock != null && mlock.startsWith("seclume.mlock is true or false")
                && mlock.contains("no secret is made"), String.valueOf(mlock));
        String required = MemoryLock.invalid("false", "on");
        assertTrue(required != null && required.startsWith("seclume.mlock.required is true or "
                + "false") && required.contains("'on'"), String.valueOf(required));
        assertTrue(MemoryLock.invalid("", null) != null, "an empty value was let through");
    }

    @Test
    void theDefaultStaysAWarningWhenTheOperatingSystemRefuses() {
        MemoryLock.failLockForTests = true;
        MemoryLock.failExcludeForTests = true;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment segment = arena.allocate(64);
            assertFalse(MemoryLock.lock(segment), "reported as pinned although it was not");
            MemoryLock.unlock(segment);
        }
    }

    /**
     * The operating system's own refusal, not the test switch: mlock of page
     * zero, which Linux never maps for this process (vm.mmap_min_addr), fails
     * with ENOMEM, and lock must report the page as not pinned. In this JVM,
     * because the limit tests' child JVMs are out of mutation testing's sight.
     */
    @Test
    void aPageTheKernelRefusesToLockIsReportedAsNotPinned() {
        Assumptions.assumeTrue(Platform.isLinux(), "Linux only");
        int before = MemoryLock.pagesInUse();
        MemorySegment unmapped = MemorySegment.NULL.reinterpret(MemoryLock.pageSize());
        boolean pinned = MemoryLock.lock(unmapped);
        try {
            assertFalse(pinned, "an unmapped page was reported as pinned");
        } finally {
            MemoryLock.unlock(unmapped);
        }
        assertEquals(before, MemoryLock.pagesInUse(), "the refused page stayed counted");
    }

    /**
     * Many secrets arriving and leaving on one page, while one stays: the
     * page must stay counted - and on Linux, excluded from dumps - for as long
     * as that one lives.
     */
    @Test
    void aLiveSecretKeepsItsPageThroughAStormOfOthers() throws Exception {
        long page = MemoryLock.pageSize();
        try (Arena arena = Arena.ofShared()) {
            MemorySegment whole = arena.allocate(page, page);
            MemorySegment keeper = whole.asSlice(0, 32);
            int before = MemoryLock.pagesInUse();
            MemoryLock.lock(keeper);
            try {
                int threads = 8;
                CyclicBarrier start = new CyclicBarrier(threads);
                AtomicReference<Throwable> failure = new AtomicReference<>();
                Thread[] workers = new Thread[threads];
                for (int t = 0; t < threads; t++) {
                    MemorySegment mine = whole.asSlice(64 + 64L * t, 32);
                    workers[t] = Thread.ofPlatform().start(() -> {
                        try {
                            start.await();
                            for (int i = 0; i < 2_000; i++) {
                                MemoryLock.lock(mine);
                                try {
                                    Thread.onSpinWait();
                                } finally {
                                    MemoryLock.unlock(mine);
                                }
                            }
                        } catch (Throwable e) {
                            failure.compareAndSet(null, e);
                        }
                    });
                }
                for (Thread worker : workers) {
                    worker.join();
                }
                if (failure.get() != null) {
                    throw new AssertionError(failure.get());
                }
                assertEquals(before + 1, MemoryLock.pagesInUse(),
                        "the live secret's page was released by the others");
                if (MemoryLock.canExcludeFromDumps() && Files.isReadable(Path.of("/proc/self/smaps"))) {
                    assertTrue(vmFlags(keeper.address()).contains("dd"),
                            "the live secret's page is back in core dumps");
                }
            } finally {
                MemoryLock.unlock(keeper);
            }
            assertEquals(before, MemoryLock.pagesInUse());
        }
    }

    @Test
    void onLinuxAnExcludedPageCarriesTheDontDumpFlag() throws IOException {
        Assumptions.assumeTrue(MemoryLock.canExcludeFromDumps()
                && Files.isReadable(Path.of("/proc/self/smaps")), "Linux only");
        long page = MemoryLock.pageSize();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment segment = arena.allocate(page, page).asSlice(0, 16);
            MemoryLock.lock(segment);
            try {
                assertTrue(vmFlags(segment.address()).contains("dd"),
                        "MADV_DONTDUMP did not take - page size " + page);
            } finally {
                MemoryLock.unlock(segment);
            }
        }
    }

    /** The VmFlags line of the mapping that contains {@code address}, from /proc/self/smaps. */
    private static String vmFlags(long address) throws IOException {
        List<String> lines = Files.readAllLines(Path.of("/proc/self/smaps"));
        boolean inside = false;
        for (String line : lines) {
            int dash = line.indexOf('-');
            int space = line.indexOf(' ');
            if (dash > 0 && space > dash && line.substring(0, dash).matches("[0-9a-f]+")) {
                long start = Long.parseUnsignedLong(line.substring(0, dash), 16);
                long end = Long.parseUnsignedLong(line.substring(dash + 1, space), 16);
                inside = Long.compareUnsigned(address, start) >= 0
                        && Long.compareUnsigned(address, end) < 0;
            } else if (inside && line.startsWith("VmFlags:")) {
                return line;
            }
        }
        return "";
    }
}
