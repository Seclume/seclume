package space.seclume.heapdump;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Stream;

/**
 * The heap dumps a JVM leaves behind - {@code -XX:+HeapDumpOnOutOfMemoryError}
 * into {@code -XX:HeapDumpPath} - and the Flight Recorder recordings
 * ({@code -XX:StartFlightRecording:dumponexit=true,filename=...}), redacted
 * where they lie.
 *
 * <p>A dump written on an {@code OutOfMemoryError} is the one nobody asked
 * for: it lands on a volume, outlives the container, is copied into a ticket,
 * and holds every secret the process had. Here each finished dump in a folder
 * is redacted with {@link Redactor} into a copy next to it -
 * {@code java_pid1.hprof} becomes {@code java_pid1-20261030T001500Z.redacted.hprof},
 * stamped with the dump's time, so that the next dump of a process with the
 * same pid finds its name free - and the original is deleted. A recording
 * becomes {@code <name>-<time>.redacted.jfr} the same way; see {@link Recordings}.
 *
 * <p>Only a <b>finished</b> dump is touched: HotSpot ends one with a
 * {@code HEAP DUMP END} record, and a dump still being written does not end
 * with one yet; a recording is finished when every chunk in it is, the last
 * one ending where the file does. Watching also waits for the size to stay the same between two
 * looks. A dump that cannot be made clean keeps its original - with a failure
 * in the outcome - unless {@link Settings#deleteUnredactable()} says to delete
 * it, which loses the dump but not the secrets.
 */
public final class DumpFolder {

    /** What a redacted copy's name ends with. */
    public static final String REDACTED = ".redacted.hprof";
    /** What a redacted recording's name ends with. */
    public static final String REDACTED_RECORDING = ".redacted.jfr";
    private static final byte[] HEADER = "JAVA PROFILE ".getBytes(StandardCharsets.US_ASCII); // seclume-allow: the format's own name
    private static final int HEAP_DUMP_END = 0x2c;
    private static final DateTimeFormatter STAMP =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
    /** A partial copy older than this was left by a redaction that died. */
    private static final Duration STALE_PART = Duration.ofHours(1);

    private DumpFolder() {
    }

    /**
     * How the dumps are redacted.
     *
     * @param needles            named secrets
     * @param discover           whether to look for credentials of known shapes
     * @param ignore             detectors left out
     * @param deleteUnredactable delete a dump that cannot be made clean, rather than keep it
     * @param offHeap            the application's own secrets, searched without a heap
     *                           copy, or {@code null}
     */
    public record Settings(List<Redactor.Needle> needles, boolean discover, Set<String> ignore,
            boolean deleteUnredactable, OffHeapSecrets offHeap) {

        public Settings {
            needles = List.copyOf(needles);
            ignore = Set.copyOf(ignore);
            if (needles.isEmpty() && offHeap == null && !discover) {
                throw new IllegalArgumentException("nothing to redact: name a secret or discover");
            }
        }

        public Settings(List<Redactor.Needle> needles, boolean discover, Set<String> ignore,
                boolean deleteUnredactable) {
            this(needles, discover, ignore, deleteUnredactable, null);
        }

        /** Discovery alone - what an application can do with its own dumps. */
        public static Settings discovery(Set<String> ignore) {
            return new Settings(List.of(), true, ignore, false);
        }

        /** The same, with the application's own secrets, kept off the heap, looked for too. */
        public Settings with(OffHeapSecrets secrets) {
            return new Settings(needles, discover, ignore, deleteUnredactable, secrets);
        }
    }

    /**
     * One dump: where its redacted copy went, or why there is none.
     *
     * @param redacted the copy, or {@code null}
     * @param report   what was overwritten, or {@code null}
     * @param failure  why the dump is not redacted, or {@code null}
     * @param deleted  whether the original is gone
     */
    public record Outcome(Path original, Path redacted, Redactor.Report report, String failure,
            boolean deleted) {

        public boolean ok() {
            return failure == null;
        }

        /** One line for a log: counts and names, never a value. */
        public String describe() {
            if (ok()) {
                return original + " redacted to " + redacted.getFileName() + " - "
                        + report.regions() + " place(s) overwritten, " + report.stringHashes()
                        + " String hash(es) cleared" + report.stays()
                        + "; the original is deleted";
            }
            return original + " NOT redacted - " + failure + (deleted
                    ? "; the dump is deleted" : "; the dump is kept and still holds its secrets");
        }
    }

    /**
     * Whether {@code file} is an HPROF dump that was written to its end - the
     * header, and the {@code HEAP DUMP END} record HotSpot writes last - or a
     * Flight Recorder recording whose every chunk is finished.
     */
    public static boolean complete(Path file) throws IOException {
        if (recording(file)) {
            return Recordings.complete(file);
        }
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            return complete(channel);
        }
    }

    /** Whether the file {@code open} is an HPROF dump that was written to its end. */
    public static boolean complete(FileChannel open) throws IOException {
        long size = open.size();
        if (size < HEADER.length + 9) {
            return false;
        }
        // seclume-allow: the file's header and last record - structure, no secret
        ByteBuffer head = ByteBuffer.allocate(HEADER.length);
        open.read(head, 0);
        if (!java.util.Arrays.equals(head.array(), HEADER)) {
            return false;
        }
        // seclume-allow: the file's header and last record - structure, no secret
        ByteBuffer tail = ByteBuffer.allocate(9);
        open.read(tail, size - 9);
        tail.flip();
        if ((tail.get() & 0xff) != HEAP_DUMP_END) {
            return false;
        }
        tail.getInt();                        // the time offset, whatever it is
        return tail.getInt() == 0;            // a record without a body
    }

    /**
     * Whether {@code dump} is packed and was written to within the last minute. Where a dump
     * ends is seen in it; of a packed one nothing says that whoever writes it is done, and it
     * is not deleted from under them.
     */
    private static boolean perhapsBeingPacked(Path dump) {
        try {
            return packedAs(dump) != null && Files.getLastModifiedTime(dump,
                    LinkOption.NOFOLLOW_LINKS).toInstant().isAfter(Instant.now().minusSeconds(60));
        } catch (IOException e) {
            return false;                         // the redaction says what is wrong with it
        }
    }

    /**
     * What packed the file {@code open}, or {@code null} for one not packed. A dump HotSpot
     * wrote with {@code HeapDumpGzipLevel} holds its secrets as any other does, and they are
     * not found by looking for them.
     */
    public static String packedAs(FileChannel open) throws IOException {
        // seclume-allow: the first bytes of a file say its format, no secret
        ByteBuffer head = ByteBuffer.allocate(4);
        open.read(head, 0);
        int four = head.getInt(0);
        return four >>> 16 == 0x1f8b ? "gzip" : four == 0x504b0304 ? "zip"
                : four == 0x28b52ffd ? "zstd" : four == 0xfd377a58 ? "xz"
                : four == 0x04224d18 ? "lz4" : four >>> 8 == 0x425a68 ? "bzip2" : null;
    }

    static String packedAs(Path file) throws IOException {
        try (FileChannel open = FileChannel.open(file, StandardOpenOption.READ,
                LinkOption.NOFOLLOW_LINKS)) {
            return packedAs(open);
        }
    }

    /** Whether {@code file} is named as a recording: {@code .jfr}. */
    private static boolean recording(Path file) {
        return file.getFileName().toString().endsWith(".jfr");
    }

    /** The dumps and recordings in {@code folder} that wait for redaction - finished or not. */
    public static List<Path> candidates(Path folder) throws IOException {
        return candidates(folder, name -> false);
    }

    /**
     * The same, with the files whose name {@code named} accepts as well,
     * whatever their extension: {@code -XX:HeapDumpPath=/dumps/heap.bin} has
     * HotSpot write a dump under exactly that name.
     */
    public static List<Path> candidates(Path folder, java.util.function.Predicate<String> named)
            throws IOException {
        java.util.Objects.requireNonNull(named);
        try (Stream<Path> files = Files.list(folder)) {
            // A link is no dump: followed, it read - and deleted - a file
            // anywhere the process could reach.
            return files.filter(file -> Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS))
                    .filter(file -> {
                        String name = file.getFileName().toString();
                        return (name.endsWith(".hprof") || name.endsWith(".jfr")
                                        || name.endsWith(".hprof.gz") || named.test(name))
                                && !name.endsWith(REDACTED) && !name.endsWith(REDACTED_RECORDING)
                                && !name.endsWith(REDACTED + ".gz")       // packed since
                                && !name.startsWith(".");
                    })
                    .sorted()
                    .toList();
        }
    }

    /**
     * Where the redacted copy of {@code dump} goes: its name, the dump's time,
     * {@code .redacted.hprof} - or {@code .redacted.jfr} for a recording. A
     * dump named without {@code .hprof} keeps its whole name.
     */
    static Path target(Path dump) throws IOException {
        String name = dump.getFileName().toString();
        boolean recording = recording(dump);
        String extension = recording ? ".jfr" : ".hprof";
        String base = name.endsWith(extension)
                ? name.substring(0, name.length() - extension.length()) : name;
        String suffix = recording ? REDACTED_RECORDING : REDACTED;
        String stamp = STAMP.format(Files.getLastModifiedTime(dump, LinkOption.NOFOLLOW_LINKS).toInstant());
        Path target = dump.resolveSibling(base + "-" + stamp + suffix);
        for (int i = 2; Files.exists(target); i++) {
            target = dump.resolveSibling(base + "-" + stamp + "-" + i + suffix);
        }
        return target;
    }

    /** Redacts one finished dump and deletes it; see the class comment for what happens on failure. */
    public static Outcome redact(Path dump, Settings settings) {
        return redact(dump, settings, false);
    }

    /**
     * @param again whether it is tried again where the JVM, and not the dump, is why it failed:
     *              it is kept until then, whatever the settings say of one that cannot be redacted
     */
    private static Outcome redact(Path dump, Settings settings, boolean again) {
        Path target = null;
        try {
            String packed = packedAs(dump);
            if (packed != null) {
                String why = "it is packed with " + packed + ", and nothing is "
                        + "found in it - unpack it, or have the JVM write it without "
                        + "-XX:HeapDumpGzipLevel";
                return settings.deleteUnredactable() && perhapsBeingPacked(dump)
                        ? new Outcome(dump, null, null, why + "; written to within the last "
                                + "minute, it is not deleted yet", false)
                        : refused(dump, settings, why);
            }
            if (!complete(dump)) {
                return new Outcome(dump, null, null, recording(dump)
                        ? "not a finished Flight Recorder recording" : "not a finished HPROF dump",
                        false);
            }
            target = target(dump);
            Redactor.Report report = Redactor.redact(dump, target, settings.needles(),
                    settings.offHeap(), settings.discover(), settings.ignore());
            Files.delete(dump);
            return new Outcome(dump, target, report, null, true);
        } catch (IOException | RuntimeException | Error e) {
            // An Error too: the JVM that has just written a dump has often no memory left. It
            // ended the thread that watches, and every dump stayed as it was from then on.
            String failure = e instanceof Redactor.Incomplete ? e.getMessage()
                    : e.getClass().getSimpleName() + ": " + e.getMessage();
            if (again && e instanceof Error) {
                return new Outcome(dump, null, null, failure + AGAIN, false);
            }
            return refused(dump, settings, failure);
        }
    }

    /** One that cannot be redacted: kept, or deleted where that was asked for. */
    private static Outcome refused(Path dump, Settings settings, String why) {
        String failure = why;
        boolean deleted = false;
        if (settings.deleteUnredactable()) {
            try {
                deleted = Files.deleteIfExists(dump);
            } catch (IOException couldNot) {
                failure += "; and it could not be deleted: " + couldNot.getMessage();
            }
        }
        return new Outcome(dump, null, null, failure, deleted);
    }

    /**
     * The dumps in {@code folder} that end before their end: being written, or left so by a
     * JVM that was killed over it. They are not redacted, and hold what they hold.
     */
    public static List<Path> unfinished(Path folder) throws IOException {
        List<Path> unfinished = new ArrayList<>();
        for (Path dump : candidates(folder)) {
            if (!due(dump)) {
                unfinished.add(dump);
            }
        }
        return unfinished;
    }

    private static final String AGAIN = " - it is tried again";
    /** How often a dump is tried that the JVM had no memory for. */
    private static final int TRIES = 10;

    /** Every finished dump in {@code folder}, redacted once. */
    public static List<Outcome> redactAll(Path folder, Settings settings) throws IOException {
        removeStaleParts(folder);
        List<Outcome> outcomes = new ArrayList<>();
        for (Path dump : candidates(folder)) {
            if (due(dump)) {
                outcomes.add(redact(dump, settings));
            }
        }
        return outcomes;
    }

    /**
     * Whether to take {@code dump} on now: finished - or not to be opened at
     * all, another user's dump in a shared folder, which {@link #redact}
     * reports as the failure it is and deletes where that is asked for. Left
     * to throw here, it stopped the look, and every dump after it.
     */
    private static boolean due(Path dump) {
        try {
            return complete(dump) || packedAs(dump) != null;
        } catch (IOException | RuntimeException e) {
            return true;
        }
    }

    /**
     * Partial copies left by a redaction that died - they hold what was not
     * overwritten yet. Only old ones: a young one may be another redaction's.
     */
    static void removeStaleParts(Path folder) throws IOException {
        Instant before = Instant.now().minus(STALE_PART);
        try (Stream<Path> files = Files.list(folder)) {
            for (Path part : files.filter(file -> Redactor.isPartialCopy(
                    file.getFileName().toString())).toList()) {
                if (Files.getLastModifiedTime(part, LinkOption.NOFOLLOW_LINKS).toInstant().isBefore(before)) {
                    Files.deleteIfExists(part);
                }
            }
        }
    }

    /**
     * Watches {@code folder}: every {@code interval} it looks, the first time
     * one interval from now, and a dump that is finished and has not grown
     * since the last look is redacted. Each
     * outcome goes to {@code listener}. Close it to stop.
     */
    public static Watch watch(Path folder, Settings settings, Duration interval,
            Consumer<Outcome> listener) {
        return watch(folder, name -> false, settings, interval, listener);
    }

    /**
     * The same, taking the files whose name {@code named} accepts as dumps
     * too, whatever their extension - see {@link #candidates(Path, java.util.function.Predicate)}.
     * A folder that does not exist yet is looked for at every look.
     */
    public static Watch watch(Path folder, java.util.function.Predicate<String> named,
            Settings settings, Duration interval, Consumer<Outcome> listener) {
        java.util.Objects.requireNonNull(settings);
        return watch(folder, named, () -> settings, interval, listener);
    }

    /**
     * The same, with the settings asked for anew for every dump it takes on - for a watch that
     * outlives its secrets: a password rotated since the watch began was not looked for.
     */
    public static Watch watch(Path folder, java.util.function.Predicate<String> named,
            java.util.function.Supplier<Settings> settings, Duration interval,
            Consumer<Outcome> listener) {
        return new Watch(folder, java.util.Objects.requireNonNull(named),
                java.util.Objects.requireNonNull(settings), interval,
                listener);
    }

    /** A folder being watched, on a daemon thread of its own. */
    public static final class Watch implements AutoCloseable {

        private final Path folder;
        private final java.util.function.Predicate<String> named;
        private final java.util.function.Supplier<Settings> settings;
        private final Consumer<Outcome> listener;
        private final Map<Path, Long> sizes = new HashMap<>();
        /** Dumps that could not be redacted, by when they were written: tried again only if rewritten. */
        private final Map<Path, Instant> failed = new HashMap<>();
        /** How often a dump was tried in vain for want of memory. */
        private final Map<Path, Integer> tries = new HashMap<>();
        /** Dumps that wait for the settings to be there, and were said to. */
        private final java.util.Set<Path> waiting = new java.util.HashSet<>();
        /** For how many looks an unfinished dump has had the same size. */
        private final Map<Path, Integer> still = new HashMap<>();
        private final int looksToAMinute;
        private final Thread thread;
        private volatile boolean closed;

        private Watch(Path folder, java.util.function.Predicate<String> named,
                java.util.function.Supplier<Settings> settings, Duration interval,
                Consumer<Outcome> listener) {
            this.folder = folder;
            this.named = named;
            this.settings = settings;
            this.listener = listener;
            long millis = Math.max(100, interval.toMillis());
            this.looksToAMinute = (int) Math.max(1, 60_000 / millis);
            // A look, then one an interval later: a dump is taken at the
            // second look that finds it finished and the same size.
            this.thread = new Thread(() -> {
                while (!closed) {
                    try {
                        Thread.sleep(millis);
                    } catch (InterruptedException e) {
                        return;
                    }
                    try {
                        checkNow();
                    } catch (Throwable noMemory) {
                        // The next look may have some; without this thread nobody looks.
                    }
                }
            }, "seclume-dump-folder " + folder);
            thread.setDaemon(true);
            thread.start();
        }

        /**
         * One look: redacts what has been finished since the last one, and
         * returns how many dumps it took on.
         */
        public synchronized int checkNow() {
            int taken = 0;
            try {
                if (!Files.isDirectory(folder)) {
                    return 0;
                }
                removeStaleParts(folder);
                Map<Path, Long> seen = new HashMap<>();
                List<Path> candidates = candidates(folder, named);
                failed.keySet().retainAll(candidates);
                tries.keySet().retainAll(candidates);
                waiting.retainAll(candidates);
                still.keySet().retainAll(candidates);
                for (Path dump : candidates) {
                    java.nio.file.attribute.BasicFileAttributes attributes;
                    try {
                        attributes = Files.readAttributes(dump,
                                java.nio.file.attribute.BasicFileAttributes.class,
                                LinkOption.NOFOLLOW_LINKS);
                    } catch (IOException gone) {
                        continue;                 // gone since the listing: nothing to redact
                    }
                    long size = attributes.size();
                    Instant written = attributes.lastModifiedTime().toInstant();
                    if (written.equals(failed.get(dump))) {
                        continue;                 // said once; not again every few seconds
                    }
                    seen.put(dump, size);
                    Long before = sizes.get(dump);
                    if (before == null || before != size) {
                        still.remove(dump);
                        continue;
                    }
                    if (!due(dump)) {
                        if (still.merge(dump, 1, Integer::sum) == looksToAMinute) {
                            tell(new Outcome(dump, null, null, "it is not a finished dump and has "
                                    + "not grown for a minute - what wrote it has probably ended",
                                    false));
                        }
                        continue;
                    }
                    Settings now;
                    try {
                        now = settings.get();
                    } catch (RuntimeException notNow) {
                        if (waiting.add(dump)) {
                            tell(new Outcome(dump, null, null, "what to look for is not known "
                                    + "now: " + notNow.getMessage() + AGAIN, false));
                        }
                        continue;
                    }
                    if (now.deleteUnredactable() && perhapsBeingPacked(dump)) {
                        continue;             // at a later look, and said then
                    }
                    int tried = tries.merge(dump, 1, Integer::sum);
                    Outcome outcome = redact(dump, now, tried < TRIES);
                    if (!outcome.ok() && outcome.failure().endsWith(AGAIN)) {
                        if (tried == 1) {
                            tell(outcome);
                        }
                        continue;             // as it was seen, for the next look
                    }
                    if (!outcome.ok() && !outcome.deleted()) {
                        failed.put(dump, written);
                    }
                    tell(outcome);
                    seen.remove(dump);
                    taken++;
                }
                sizes.clear();
                sizes.putAll(seen);
            } catch (IOException | RuntimeException e) {
                tell(new Outcome(folder, null, null, "the folder could not be read: "
                        + e.getMessage(), false));
            }
            return taken;
        }

        /** What a listener throws is its own affair, and stops no look. */
        private void tell(Outcome outcome) {
            try {
                listener.accept(outcome);
            } catch (RuntimeException e) {
                System.getLogger("space.seclume.heapdump").log(System.Logger.Level.WARNING,
                        "the listener of a watched dump folder failed", e);
            }
        }

        @Override
        public void close() {
            closed = true;
            thread.interrupt();
        }
    }
}
