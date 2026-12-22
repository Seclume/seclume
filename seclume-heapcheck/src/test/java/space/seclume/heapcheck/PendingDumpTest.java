package space.seclume.heapcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * What a stopped check does with its dump, and what the next check does with
 * the dump of one that was killed outright.
 */
class PendingDumpTest {

    @Test
    void aKilledChecksDumpIsDeletedByTheNextOnly(@TempDir Path directory) throws Exception {
        Instant old = Instant.now().minus(Duration.ofHours(2));
        Path abandoned = Files.writeString(directory.resolve("seclume-heapcheck-123456.hprof"), "x");
        Files.setLastModifiedTime(abandoned, FileTime.from(old));
        Path random = Files.writeString(directory.resolve("seclume-heapcheck-ab12cd.hprof"), "x");
        Files.setLastModifiedTime(random, FileTime.from(old));
        Path running = Files.writeString(directory.resolve("seclume-heapcheck-654321.hprof"), "x");
        Path other = Files.writeString(directory.resolve("seclume-heapcheck-notes.hprof"), "x");
        Files.setLastModifiedTime(other, FileTime.from(old));
        Path folder = Files.createDirectory(directory.resolve("seclume-heapcheck-99.hprof"));
        Files.setLastModifiedTime(folder, FileTime.from(old));

        assertEquals(2, PendingDump.sweep(directory, Instant.now().minus(PendingDump.ABANDONED)));
        assertFalse(Files.exists(abandoned));
        assertFalse(Files.exists(random));
        assertTrue(Files.exists(running), "the dump of a check that may still run was deleted");
        assertTrue(Files.exists(other), "a file not named as this check names its dumps");
        assertTrue(Files.isDirectory(folder));
    }

    /** The hook waits until the process has finished writing, then deletes. */
    @Test
    void aStoppedCheckWaitsForTheDumpToBeFinished() throws Exception {
        AtomicInteger attempts = new AtomicInteger();
        PendingDump pending = PendingDump.arm("test", () -> {
            attempts.incrementAndGet();
            return true;
        }, Duration.ofSeconds(30));
        try {
            Thread writer = new Thread(() -> {
                try {
                    Thread.sleep(700);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                pending.dumped();
            });
            writer.start();
            pending.stopped();
            writer.join();
            assertTrue(attempts.get() >= 3, "deleted before the dump was finished: "
                    + attempts.get() + " attempt(s)");
        } finally {
            pending.disarm();
        }
    }

    @Test
    void aDisarmedDumpIsNotTouched() {
        AtomicInteger attempts = new AtomicInteger();
        PendingDump pending = PendingDump.arm("test", () -> {
            attempts.incrementAndGet();
            return true;
        });
        pending.disarm();
        pending.stopped();
        assertEquals(0, attempts.get());
    }
    /**
     * A disarm while the hook deletes returns only once the hook is done: what it deletes
     * through may be closed right after.
     */
    @Test
    void aDisarmWaitsForTheRunningHook() throws Exception {
        java.util.concurrent.CountDownLatch deleting = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean deleted = new java.util.concurrent.atomic.AtomicBoolean();
        PendingDump pending = PendingDump.arm("test", () -> {
            deleting.countDown();
            java.util.concurrent.locks.LockSupport.parkNanos(Duration.ofMillis(300).toNanos());
            deleted.set(true);
            return true;
        }, Duration.ofSeconds(30));
        pending.dumped();
        Thread hook = new Thread(pending::stopped);
        hook.start();
        assertTrue(deleting.await(10, java.util.concurrent.TimeUnit.SECONDS), "the hook did not start");
        pending.disarm();
        assertTrue(deleted.get(), "disarm returned while the hook was still deleting");
        hook.join();
    }
}
