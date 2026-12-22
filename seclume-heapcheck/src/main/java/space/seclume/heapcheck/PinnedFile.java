package space.seclume.heapcheck;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Locale;
import java.util.Objects;

/**
 * A heap dump in this file system, opened once and checked to be a regular
 * file, and the path every reader uses from then on.
 *
 * <p>The process that wrote the dump owns it, and in a directory it can write
 * - a volume both share, a {@code --keep-dump} folder - it can rename the file
 * and put a link or a FIFO in its place at any time. A check of the path
 * followed by readers that open the path again would each follow what is there
 * then: the check, often root, would scan one of its own files, and
 * {@code --redact} would write it out as the "redacted dump".
 *
 * <ul>
 *   <li><b>Linux</b>: opened with {@code O_PATH} (a FIFO does not block it),
 *       then the descriptor and the name are both a regular file and the same
 *       one; readers use {@code /proc/self/fd/<n>}, which is that file whatever
 *       happens to the name.</li>
 *   <li><b>Windows</b>: opened without following a link and without letting
 *       anyone delete or rename it while it is open, so the name stays this
 *       file until {@link #close()}.</li>
 *   <li>Elsewhere the name is checked without following a link, as before,
 *       and read by its name.</li>
 * </ul>
 */
final class PinnedFile implements AutoCloseable {

    /** The name does not hold a regular file - or no longer the one opened. */
    static final class NotARegularFile extends IOException {
        private static final long serialVersionUID = 1L;

        NotARegularFile(Path name) {
            super("the heap dump at " + name + " is not a regular file - a link or something "
                    + "else was put in its place; nothing was read");
        }
    }

    private final Path reader;
    private final long size;
    private final boolean byDescriptor;
    private final AutoCloseable held;

    private PinnedFile(Path reader, long size, boolean byDescriptor, AutoCloseable held) {
        this.reader = reader;
        this.size = size;
        this.byDescriptor = byDescriptor;
        this.held = held;
    }

    /**
     * {@code name} opened and pinned.
     *
     * @throws NotARegularFile if it is a link, a FIFO, a directory, or was
     *         swapped while it was opened
     * @throws IOException if it cannot be opened
     */
    static PinnedFile of(Path name) throws IOException {
        String system = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (system.startsWith("linux") && Files.isDirectory(Path.of("/proc/self/fd"))) {
            return Linux.pin(name);
        }
        if (system.startsWith("windows")) {
            FileChannel channel = FileChannel.open(name, StandardOpenOption.READ,
                    LinkOption.NOFOLLOW_LINKS, noShareDelete());
            try {
                BasicFileAttributes attributes = Files.readAttributes(name,
                        BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (!attributes.isRegularFile()) {
                    throw new NotARegularFile(name);
                }
                return new PinnedFile(name, attributes.size(), false, channel);
            } catch (IOException | RuntimeException e) {
                channel.close();
                throw e;
            }
        }
        BasicFileAttributes attributes = Files.readAttributes(name, BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isRegularFile()) {
            throw new NotARegularFile(name);
        }
        return new PinnedFile(name, attributes.size(), false, () -> { });
    }

    /**
     * Windows' {@code FILE_SHARE_DELETE} left out: {@code jdk.unsupported}'s
     * {@code ExtendedOpenOption.NOSHARE_DELETE}, looked up by name.
     */
    private static java.nio.file.OpenOption noShareDelete() throws IOException {
        try {
            for (Object option : Class.forName("com.sun.nio.file.ExtendedOpenOption")
                    .getEnumConstants()) {
                if (option.toString().equals("NOSHARE_DELETE")) {
                    return (java.nio.file.OpenOption) option;
                }
            }
        } catch (ClassNotFoundException | RuntimeException missing) {
            throw new IOException("cannot open the heap dump so that it stays in place: "
                    + "no jdk.unsupported in this runtime", missing);
        }
        throw new IOException("cannot open the heap dump so that it stays in place: "
                + "this runtime has no NOSHARE_DELETE");
    }

    /** The path to read the file by, valid until {@link #close()}. */
    Path reader() {
        return reader;
    }

    long size() {
        return size;
    }

    /**
     * Whether the reader is the file itself rather than its name: then the
     * name can be deleted at once and the file is still read to the end.
     */
    boolean byDescriptor() {
        return byDescriptor;
    }

    @Override
    public void close() {
        try {
            held.close();
        } catch (Exception ignored) {
            // nothing left to do with it
        }
    }

    /** {@code openat(2)} and {@code close(2)}, looked up only on Linux. */
    private static final class Linux {
        private static final int AT_FDCWD = -100;
        private static final int O_PATH = 0x200000;       // the same on x86-64 and AArch64
        private static final int O_CLOEXEC = 0x80000;
        private static final StructLayout CALL_STATE = Linker.Option.captureStateLayout();
        private static final VarHandle ERRNO = CALL_STATE.varHandle(
                MemoryLayout.PathElement.groupElement("errno"));
        private static final MethodHandle OPENAT;
        private static final MethodHandle CLOSE;

        static {
            Linker linker = Linker.nativeLinker();
            // int openat(int dirfd, const char *path, int flags, ...): no mode
            // without O_CREAT, and the variadic convention is the plain one on
            // x86-64 and AArch64 Linux for these arguments.
            OPENAT = linker.downcallHandle(linker.defaultLookup().find("openat").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_INT),
                    Linker.Option.captureCallState("errno"));
            // Its result is of no use: a descriptor that failed to close has nothing left to do.
            CLOSE = MethodHandles.dropReturn(linker.downcallHandle(
                    linker.defaultLookup().find("close").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT)));
        }

        static PinnedFile pin(Path name) throws IOException {
            int fd;
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment state = arena.allocate(CALL_STATE);
                fd = (int) OPENAT.invokeExact(state, AT_FDCWD,
                        arena.allocateFrom(name.toString()), O_PATH | O_CLOEXEC);
                if (fd < 0) {
                    throw new IOException("cannot open " + name + " (errno "
                            + (int) ERRNO.get(state, 0L) + ")");
                }
            } catch (IOException e) {
                throw e;
            } catch (Throwable t) {
                throw new IOException("cannot open " + name, t);
            }
            int opened = fd;
            try {
                Path reader = Path.of("/proc/self/fd/" + opened);
                // The descriptor's file - the magic link followed - and what is
                // at the name now, without following: both regular, and one file.
                BasicFileAttributes pinned = Files.readAttributes(reader, BasicFileAttributes.class);
                BasicFileAttributes named = Files.readAttributes(name, BasicFileAttributes.class,
                        LinkOption.NOFOLLOW_LINKS);
                if (!pinned.isRegularFile() || !named.isRegularFile()
                        || pinned.fileKey() == null
                        || !Objects.equals(pinned.fileKey(), named.fileKey())) {
                    throw new NotARegularFile(name);
                }
                return new PinnedFile(reader, pinned.size(), true, () -> close(opened));
            } catch (IOException | RuntimeException e) {
                close(opened);
                throw e;
            }
        }

        private static void close(int fd) {
            try {
                CLOSE.invokeExact(fd);
            } catch (Throwable ignored) {
                // nothing left to do with it
            }
        }
    }
}
