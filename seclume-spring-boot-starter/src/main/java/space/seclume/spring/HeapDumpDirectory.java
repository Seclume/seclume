package space.seclume.spring;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.Set;

/**
 * Where {@code /actuator/heapdump} takes its dumps and redacts them: a
 * directory of this user's under the temporary one, with a directory of its
 * own for each running JVM, which holds a lock on it for as long as it runs.
 *
 * <p>A JVM that stops while it redacts - killed, out of memory, a shutdown
 * that does not wait - leaves the dump and its partial copy behind. They are
 * removed when the context closes and, for a JVM that did not get that far,
 * at the next start of any JVM of the same user: a run directory whose lock
 * nobody holds is no one's any more. Only files named the way this class and
 * the redaction name them are deleted; anything else is left where it is.
 */
final class HeapDumpDirectory implements AutoCloseable {

    private static final System.Logger LOG = System.getLogger(HeapDumpDirectory.class.getName());

    /** What a dump taken for the endpoint is called: {@code heap-raw-<random>.hprof}. */
    static final String RAW = "heap-raw-";
    /** What its redacted copy is called: {@code heap-redacted-<random>.hprof}. */
    static final String REDACTED = "heap-redacted-";
    private static final String DUMP_SUFFIX = ".hprof";
    /** The redaction's partial copy, as {@code Redactor} names it. */
    private static final String PARTIAL_PREFIX = ".seclume-redact-";
    private static final String PARTIAL_SUFFIX = ".part";
    private static final String RUN = "run-";
    private static final String LOCK = ".lock";

    private final Path base;
    private Path run;
    private FileChannel lockChannel;
    private FileLock lock;

    HeapDumpDirectory(Path base) {
        this.base = base.toAbsolutePath();
    }

    /** {@code <java.io.tmpdir>/seclume-heapdump-<user>}. */
    static HeapDumpDirectory forThisUser() {
        return new HeapDumpDirectory(Path.of(System.getProperty("java.io.tmpdir"),
                "seclume-heapdump-" + System.getProperty("user.name", "user")
                        .replaceAll("[^A-Za-z0-9._-]", "_")));
    }

    /** The directory of all runs. */
    Path base() {
        return base;
    }

    /** Whether {@code name} is one this endpoint or its redaction gives a file. */
    static boolean isOwn(String name) {
        return (name.startsWith(RAW) || name.startsWith(REDACTED)) && name.endsWith(DUMP_SUFFIX)
                || name.startsWith(PARTIAL_PREFIX) && name.endsWith(PARTIAL_SUFFIX);
    }

    /**
     * Removes what runs no JVM holds any more left behind.
     *
     * @return how many files were deleted
     */
    int sweep() throws IOException {
        if (!Files.exists(base, LinkOption.NOFOLLOW_LINKS)) {
            return 0;
        }
        checkOwned();
        int deleted = 0;
        try (DirectoryStream<Path> runs = Files.newDirectoryStream(base, RUN + "*")) {
            for (Path other : runs) {
                if (other.equals(currentRun())
                        || !Files.isDirectory(other, LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                deleted += sweepIfAbandoned(other);
            }
        }
        return deleted;
    }

    private synchronized Path currentRun() {
        return run;
    }

    private static int sweepIfAbandoned(Path other) throws IOException {
        int deleted;
        try (FileChannel channel = FileChannel.open(other.resolve(LOCK), StandardOpenOption.CREATE,
                StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
            FileLock held;
            try {
                held = channel.tryLock();
            } catch (OverlappingFileLockException thisJvm) {
                return 0;                          // another context of this JVM uses it
            }
            if (held == null) {
                return 0;                          // a running JVM uses it
            }
            try {
                deleted = deleteOwn(other);
            } finally {
                held.release();
            }
        }
        removeIfOnlyLockLeft(other);
        if (deleted > 0) {
            LOG.log(System.Logger.Level.WARNING, "seclume: deleted " + deleted + " heap dump "
                    + "file(s) a stopped JVM left in " + other + " while it redacted");
        }
        return deleted;
    }

    /** Deletes the files of {@code directory} this class or the redaction named. */
    private static int deleteOwn(Path directory) throws IOException {
        int deleted = 0;
        try (DirectoryStream<Path> files = Files.newDirectoryStream(directory)) {
            for (Path file : files) {
                if (isOwn(file.getFileName().toString())
                        && Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                        && Files.deleteIfExists(file)) {
                    deleted++;
                }
            }
        }
        return deleted;
    }

    private static void removeIfOnlyLockLeft(Path directory) {
        try {
            try (DirectoryStream<Path> files = Files.newDirectoryStream(directory)) {
                for (Path file : files) {
                    if (!file.getFileName().toString().equals(LOCK)) {
                        return;                    // not only ours: left as it is
                    }
                }
            }
            Files.deleteIfExists(directory.resolve(LOCK));
            Files.deleteIfExists(directory);
        } catch (IOException e) {
            // Still in use, or gone already: the next sweep looks again.
        }
    }

    /**
     * This JVM's own directory, made and locked the first time it is asked
     * for.
     */
    synchronized Path run() throws IOException {
        if (run != null && Files.isDirectory(run, LinkOption.NOFOLLOW_LINKS)) {
            return run;
        }
        releaseRun();
        ensureBase();
        IOException last = null;
        // Another JVM's sweep may take a run directory between its making and
        // its lock: that one is given up and another made.
        for (int attempt = 0; attempt < 3; attempt++) {
            Path made = Files.createTempDirectory(base, RUN);
            try {
                FileChannel channel = FileChannel.open(made.resolve(LOCK),
                        StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE,
                        LinkOption.NOFOLLOW_LINKS);
                FileLock held = channel.tryLock();
                if (held == null) {
                    channel.close();
                    continue;
                }
                lockChannel = channel;
                lock = held;
                run = made;
                return made;
            } catch (IOException e) {
                last = e;
            }
        }
        throw new IOException("no directory of its own for the heap dump in " + base, last);
    }

    /** Makes the base directory, owner-only, or checks the one there. */
    private void ensureBase() throws IOException {
        try {
            if (posix()) {
                Files.createDirectory(base, PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rwx------")));
            } else {
                Files.createDirectory(base);
            }
        } catch (FileAlreadyExistsException there) {
            // checked below
        }
        checkOwned();
    }

    private boolean posix() {
        return base.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    /**
     * The base directory is a directory, not a link, this user's, and - where
     * the file system says - nobody else's: dumps hold every secret.
     */
    private void checkOwned() throws IOException {
        BasicFileAttributes attributes = Files.readAttributes(base, BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isDirectory() || attributes.isSymbolicLink()) {
            throw new IOException(base + " is not a directory; heap dumps are not taken there");
        }
        UserPrincipal owner = Files.getOwner(base, LinkOption.NOFOLLOW_LINKS);
        UserPrincipal self = currentUser(base.getParent());
        if (!owner.equals(self)) {
            throw new IOException(base + " belongs to " + owner.getName() + ", not to "
                    + self.getName() + "; heap dumps are not taken there");
        }
        if (posix()) {
            Set<PosixFilePermission> permissions = Files.getFileAttributeView(base,
                    PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS).readAttributes()
                    .permissions();
            if (!PosixFilePermissions.fromString("rwx------").containsAll(permissions)) {
                throw new IOException(base + " is open to others ("
                        + PosixFilePermissions.toString(permissions)
                        + "); heap dumps are not taken there - make it rwx------ or remove it");
            }
        }
    }

    /** Who this process is, as the file system says: the owner of a file it makes. */
    private static UserPrincipal currentUser(Path directory) throws IOException {
        Path probe = Files.createTempFile(directory, ".seclume-owner-", ".probe");
        try {
            return Files.getOwner(probe, LinkOption.NOFOLLOW_LINKS);
        } finally {
            Files.deleteIfExists(probe);
        }
    }

    /** Deletes this JVM's files - a redaction still running fails on it - and its directory. */
    @Override
    public synchronized void close() {
        if (run == null) {
            return;
        }
        try {
            int deleted = deleteOwn(run);
            if (deleted > 0) {
                LOG.log(System.Logger.Level.INFO, "seclume: deleted " + deleted
                        + " heap dump file(s) of a redaction stopped by the shutdown");
            }
        } catch (NoSuchFileException gone) {
            // removed already
        } catch (IOException e) {
            LOG.log(System.Logger.Level.WARNING, "seclume: the heap dump files in " + run
                    + " could not all be deleted - the next start removes them: " + e);
        }
        Path closed = run;
        releaseRun();
        removeIfOnlyLockLeft(closed);
    }

    private void releaseRun() {
        try {
            if (lock != null) {
                lock.release();
            }
            if (lockChannel != null) {
                lockChannel.close();
            }
        } catch (IOException e) {
            // closed with the JVM at the latest
        }
        lock = null;
        lockChannel = null;
        run = null;
    }
}
