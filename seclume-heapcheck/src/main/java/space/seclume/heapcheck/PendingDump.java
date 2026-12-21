package space.seclume.heapcheck;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Duration;
import java.time.Instant;

/**
 * The heap dump this check asked for, deleted when the check is stopped before
 * it is done with it - Ctrl-C, SIGTERM, the timeout of a CI job or of a
 * {@code kubectl debug} session.
 *
 * <p>A signal runs the shutdown hooks and then halts: the {@code finally} that
 * deletes the dump in the ordinary course never runs. So from the moment its
 * path is chosen until the check has deleted it, a hook does. The process may
 * still be writing the dump when the check is stopped - its {@code jcmd} child
 * is not stopped with it, and on Windows a file that is being written cannot
 * be deleted - so the hook waits for the dump to be finished, for a while, and
 * deletes it then.
 *
 * <p>A check that is killed outright (SIGKILL) runs no hook at all; what such a
 * check leaves is removed by the next one, see {@link #sweep}.
 */
final class PendingDump {

    /** Deletes the dump; true when no file is left at its name. */
    interface Deletion {
        boolean delete() throws IOException;
    }

    /** How long a stopped check waits for the process to finish its dump. */
    static final Duration PATIENCE = Duration.ofSeconds(60);

    /**
     * How old a dump of this check's naming has to be before another check
     * takes it as left behind: twice the longest a dump may take.
     */
    static final Duration ABANDONED = Duration.ofHours(1);

    private final String where;
    private final Deletion deletion;
    private final Duration patience;
    private final Thread hook;
    private final Object lock = new Object();
    private volatile boolean dumping = true;
    /** Under {@link #lock}. */
    private boolean disarmed;
    /** Under {@link #lock}: the hook is deleting, and disarm waits for it. */
    private boolean running;

    private PendingDump(String where, Deletion deletion, Duration patience) {
        this.where = where;
        this.deletion = deletion;
        this.patience = patience;
        this.hook = new Thread(this::stopped, "seclume-heapcheck-pending-dump");
    }

    /**
     * Deletes {@code where} through {@code deletion} if the check is stopped
     * from now on, until {@link #disarm()}.
     */
    static PendingDump arm(String where, Deletion deletion) {
        return arm(where, deletion, PATIENCE);
    }

    static PendingDump arm(String where, Deletion deletion, Duration patience) {
        PendingDump pending = new PendingDump(where, deletion, patience);
        Runtime.getRuntime().addShutdownHook(pending.hook);
        return pending;
    }

    /** The process is no longer writing the dump - it finished, or it refused. */
    void dumped() {
        dumping = false;
    }

    /**
     * The check deleted the dump itself, or keeps it on purpose. Waits for a
     * hook that runs already: what it deletes through may be closed after this.
     */
    void disarm() {
        dumping = false;
        boolean interrupted = false;
        synchronized (lock) {
            disarmed = true;
            while (running) {
                try {
                    lock.wait();
                } catch (InterruptedException e) {
                    interrupted = true;         // the hook's deletion still has to end first
                }
            }
            try {
                Runtime.getRuntime().removeShutdownHook(hook);
            } catch (IllegalStateException shuttingDown) {
                // the hook ran, and is done
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    /** What the hook does; package-private for the test that stands in for a signal. */
    void stopped() {
        synchronized (lock) {
            if (disarmed) {
                return;
            }
            running = true;
        }
        try {
            deleteWhenWritten();
        } finally {
            synchronized (lock) {
                running = false;
                lock.notifyAll();
            }
        }
    }

    /**
     * Tries until the dump is finished and deleted, or the patience is spent - outside the
     * lock, so that it does not sleep holding it.
     */
    private void deleteWhenWritten() {
        System.err.println("stopped - deleting the heap dump at " + where
                + (dumping ? " once the process has finished writing it" : ""));
        long deadline = System.nanoTime() + patience.toNanos();
        while (true) {
            boolean writing = dumping;
            boolean gone;
            try {
                gone = deletion.delete();
            } catch (IOException | RuntimeException notYet) {
                gone = false;                   // still being written, on Windows
            }
            if (gone && !writing) {
                return;
            }
            if (System.nanoTime() - deadline > 0) {
                System.err.println("could not delete the heap dump at " + where
                        + (writing ? " - the process was still writing it" : "")
                        + "; delete it by hand, it contains everything the process "
                        + "had in memory");
                return;
            }
            try {
                Thread.sleep(200);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    /**
     * Deletes the dumps a killed check left in {@code directory}: files named
     * as this check names its dumps, regular files, last written before
     * {@code before}. Says what it deleted; what cannot be deleted - another
     * user's, or one a running check holds open - is left alone.
     *
     * @return how many were deleted
     */
    static int sweep(Path directory, Instant before) {
        int deleted = 0;
        try (DirectoryStream<Path> files = Files.newDirectoryStream(directory,
                "seclume-heapcheck-*.hprof")) {
            for (Path file : files) {
                if (!file.getFileName().toString().matches("seclume-heapcheck-[0-9a-f]+\\.hprof")) {
                    continue;
                }
                try {
                    BasicFileAttributes attributes = Files.readAttributes(file,
                            BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                    if (attributes.isRegularFile()
                            && attributes.lastModifiedTime().toInstant().isBefore(before)) {
                        Files.delete(file);
                        deleted++;
                        System.err.println("deleted " + file + ", a heap dump an earlier check "
                                + "was stopped before it could delete it");
                    }
                } catch (IOException leftAlone) {
                    // not this user's to delete, or in use
                }
            }
        } catch (IOException | RuntimeException unreadable) {
            // nothing to sweep here
        }
        return deleted;
    }
}
