package space.seclume.heapdump;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64; // seclume-allow: the searcher encodes the pattern it hunts for
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Makes a heap dump safe to hand on: a copy in which every credential that
 * can be found is overwritten, checked again before it is let out.
 *
 * <p>A heap dump is needed - for a memory leak, for a vendor's support - and
 * it carries every secret the process held. Taking the secrets out by hand
 * means opening it in a tool, which is the exposure one wanted to avoid. This
 * does it in one pass over the file:
 *
 * <ol>
 *   <li>finds the secrets: the ones named ({@link Needle}, in every encoding
 *       they can lie in) and, if asked, the ones of a known shape
 *       ({@link Discovery}) - every occurrence, not the first few;
 *   <li>finds, for what discovery found, its echoes: the same value - and
 *       its parts, a JWT's segments, a key's lines, a token without its
 *       prefix - wherever else it lies, where it has no shape to be known by:
 *       the password of a URL in a configuration field of its own, the
 *       payload a JWT library split off;
 *   <li>writes a copy, readable by its owner only, and overwrites in it the
 *       value of each - the password of a URL rather than the URL, all of a
 *       PEM block - with {@code *} in the occurrence's own encoding, or zero
 *       bytes for a binary secret. Nothing moves: the dump stays a dump, the
 *       objects are where they were, a {@code String} keeps its length;
 *   <li>clears the {@code hash} field of every {@code String} whose text was
 *       overwritten, since a 32-bit hash of a password confirms a guess;
 *   <li>searches the copy again, the same way. If anything is still found
 *       the copy is deleted and the redaction fails: a half-redacted dump is
 *       worse than none, because it is trusted.
 * </ol>
 *
 * <p><b>What it does not reach.</b> A secret it cannot find - unnamed and of
 * no known shape, split across objects, compressed, encrypted with a key
 * that is also in the dump - stays. The check at the end proves that what
 * was looked for is gone, not that nothing else is there. Name what you know
 * ({@link Needle}); the shapes catch what you did not think of.
 */
public final class Redactor {

    private static final int WINDOW = 8 * 1024 * 1024;
    /** The same where the window is an array: of a heap that may just have run out. */
    private static final int HEAP_WINDOW = 1024 * 1024;

    /** What the name of a partial copy begins with. */
    private static final String PARTIAL_PREFIX = ".seclume-redact-";
    /** What the name of a partial copy ends with. */
    private static final String PARTIAL_SUFFIX = ".part";

    /** The most occurrences one redaction overwrites before it gives up as a sign of something wrong. */
    static final int MOST_REGIONS = 10_000_000;

    /**
     * A discovered value shorter than this is not looked for elsewhere: a
     * short password would match by chance - in the dump's own structure,
     * which overwriting would break.
     */
    static final int SHORTEST_ECHO = 8;

    /** Parts of a discovered value shorter than this are not looked for on their own. */
    static final int SHORTEST_PIECE = 16;

    /** The most echo patterns; past it the dump is mostly credentials. */
    static final int MOST_ECHOES = 1_000_000;

    private Redactor() {
    }

    /** How the bytes of an occurrence are replaced. */
    public enum Fill {
        /** One byte per character: {@code *}. */
        ASCII,
        /** {@code 00 2A} per character, as a {@code char[]} lies in a dump. */
        UTF16_BE,
        /** {@code 2A 00} per character. */
        UTF16_LE,
        /** Zero bytes: a binary secret, a key. */
        ZERO,
        /**
         * {@code *} per character in as many bytes as the character had, each
         * character a LEB128 number as a Flight Recorder string holds it: the
         * string keeps its number of characters and every byte that follows
         * stays where it was.
         */
        VARINT_CHARS;

        void write(byte[] out) {
            if (this == VARINT_CHARS) {
                throw new IllegalStateException("a fill by character needs the pattern it covers");
            }
            for (int i = 0; i < out.length; i++) {
                out[i] = switch (this) {
                    case ASCII -> (byte) '*';
                    case UTF16_BE -> (i % 2 == 0) ? 0 : (byte) '*';
                    case UTF16_LE -> (i % 2 == 0) ? (byte) '*' : 0;
                    default -> 0;
                };
            }
        }

        /**
         * The bytes that overwrite an occurrence of {@code pattern}. Only the
         * bit of each byte that says whether its character goes on is taken
         * from the pattern, never its value.
         */
        byte[] over(byte[] pattern) {
            byte[] out = new byte[pattern.length];
            if (this != VARINT_CHARS) {
                write(out);
                return out;
            }
            boolean first = true;
            for (int i = 0; i < pattern.length; i++) {
                boolean more = (pattern[i] & 0x80) != 0;
                out[i] = (byte) ((more ? 0x80 : 0) | (first ? '*' : 0));
                first = !more;
            }
            return out;
        }

        /** The same for a pattern in native memory. */
        byte[] over(java.lang.foreign.MemorySegment pattern) {
            byte[] out = new byte[(int) pattern.byteSize()];
            if (this != VARINT_CHARS) {
                write(out);
                return out;
            }
            boolean first = true;
            for (int i = 0; i < out.length; i++) {
                boolean more = (pattern.get(java.lang.foreign.ValueLayout.JAVA_BYTE, i) & 0x80)
                        != 0;
                out[i] = (byte) ((more ? 0x80 : 0) | (first ? '*' : 0));
                first = !more;
            }
            return out;
        }

        static Fill of(String encoding) {
            return encoding.endsWith("UTF-16BE") ? UTF16_BE
                    : encoding.endsWith("UTF-16LE") ? UTF16_LE : ASCII;
        }
    }

    /**
     * A named secret, as the patterns it can lie in: text as UTF-8, UTF-16 in
     * both byte orders and Base64 - and as Latin-1 where it is that but not
     * ASCII, since a {@code String} of such characters lies in a dump one byte
     * per character, not as UTF-8; bytes as they are and as Base64. Built by
     * the caller from wherever the secret is - in a process of its own, since
     * searching for a secret means holding it.
     *
     * @param label    what the secret is called in a report - a file name,
     *                 never the value
     * @param patterns the byte patterns, each with how it is overwritten
     */
    public record Needle(String label, List<Pattern> patterns) {

        /** One encoding of a secret. */
        public record Pattern(String encoding, byte[] bytes, Fill fill) {
        }

        /**
         * A secret that is text - in every encoding {@link Encodings} names,
         * and, where it is not ASCII, character by character as a Flight
         * Recorder string holds it ({@link Fill#VARINT_CHARS}).
         */
        public static Needle text(String label, String secret) {
            if (secret.isEmpty()) {
                throw new IllegalArgumentException("an empty secret matches everywhere");
            }
            // The searcher holds what it hunts for - in its own process, which
            // is why a Needle is built by a caller that is not the application.
            List<Pattern> patterns = new ArrayList<>();
            Encodings.ofText(secret).forEach((encoding, bytes) ->
                    patterns.add(new Pattern(encoding, bytes, Fill.of(encoding))));
            byte[] recorded = Encodings.recordedChars(secret);
            if (recorded != null) {
                patterns.add(new Pattern("Flight Recorder characters", recorded,
                        Fill.VARINT_CHARS));
            }
            return new Needle(label, List.copyOf(patterns));
        }

        /** A secret that is bytes - a key. */
        public static Needle bytes(String label, byte[] secret) {
            if (secret.length == 0) {
                throw new IllegalArgumentException("an empty secret matches everywhere");
            }
            List<Pattern> patterns = new ArrayList<>();
            Encodings.ofBytes(secret).forEach((encoding, bytes) ->
                    patterns.add(new Pattern(encoding, bytes,
                            encoding.equals("bytes") ? Fill.ZERO : Fill.of(encoding))));
            return new Needle(label, List.copyOf(patterns));
        }
    }

    /**
     * What a redaction did. Counts and names, never values.
     *
     * @param named        per named secret: how many occurrences were overwritten
     * @param discovered   what discovery found in the original, or {@code null}
     * @param regions      byte ranges overwritten, in all
     * @param echoes       of those, copies or parts of a discovered value
     *                     found elsewhere, outside anything discovery matched
     * @param stringHashes {@code String} hash fields cleared
     * @param notLookedFor settings of a recording that say secret and are too short to be
     *                     looked for ({@link Recordings#notLookedFor}): they are in the copy
     */
    public record Report(Map<String, Long> named, Discovery.Result discovered, long regions,
            long echoes, long stringHashes, List<String> notLookedFor) {

        public Report(Map<String, Long> named, Discovery.Result discovered, long regions,
                long echoes, long stringHashes) {
            this(named, discovered, regions, echoes, stringHashes, List.of());
        }

        /** What a line that says that it is redacted has to say as well; mostly nothing. */
        String stays() {
            return notLookedFor.isEmpty() ? "" : "; NOT LOOKED FOR, and still in it: "
                    + String.join(", ", notLookedFor).replaceAll("[^\\x20-\\x7e]", "?")
                    + " - too short to be told from other text";
        }

        /** Whether there was anything to overwrite. */
        public boolean changed() {
            return regions > 0;
        }
    }

    /** Thrown when the copy still held something after it was redacted; the copy is gone. */
    public static final class Incomplete extends IOException {
        private static final long serialVersionUID = 1L;

        Incomplete(String message) {
            super(message);
        }
    }

    /**
     * A byte range to overwrite.
     *
     * @param over what to write there, shared by every occurrence of one
     *             pattern, or {@code null} for what {@code fill} writes
     */
    record Region(long position, int length, Fill fill, byte[] over) {

        Region(long position, int length, Fill fill) {
            this(position, length, fill, null);
        }

        /** The bytes written over this range. */
        byte[] replacement() {
            if (over != null) {
                return over;
            }
            byte[] bytes = new byte[length];
            fill.write(bytes);
            return bytes;
        }
    }

    /**
     * Redacts {@code dump} into {@code out}, which must not exist.
     *
     * @param needles  named secrets
     * @param discover whether to look for credentials of known shapes as well
     * @param ignore   detectors to leave out of that
     * @throws Incomplete when the check of the copy still finds something
     */
    public static Report redact(Path dump, Path out, List<Needle> needles, boolean discover,
            Set<String> ignore) throws IOException {
        return redact(dump, out, needles, null, discover, ignore);
    }

    /**
     * The same, with named secrets that stay in native memory as well - see
     * {@link OffHeapSecrets}. They are opened for this redaction and wiped
     * when it is over, whatever its outcome.
     *
     * @param offHeap the application's own secrets, or {@code null}
     */
    public static Report redact(Path dump, Path out, List<Needle> needles,
            OffHeapSecrets offHeap, boolean discover, Set<String> ignore) throws IOException {
        return recordRedaction(String.valueOf(dump.getFileName()), () -> {
            try (FileChannel from = FileChannel.open(dump, StandardOpenOption.READ,
                    java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                if (offHeap == null) {
                    return redactOnly(from, out, needles, List.of(), discover, ignore);
                }
                try (OffHeapSecrets.Opened opened = offHeap.open()) {
                    return redactOnly(from, out, needles, opened.needles(), discover, ignore);
                }
            }
        });
    }

    /**
     * Redacts an already opened dump from the beginning, preserving its position.
     * The caller owns the channel and must keep it open until the copy is complete.
     * This lets a caller use a file pinned inside another process's file system.
     */
    public static Report redactChannel(FileChannel source, Path out, List<Needle> needles,
            boolean discover, Set<String> ignore) throws IOException {
        java.util.Objects.requireNonNull(source);
        return recordRedaction("open channel",
                () -> redactOnly(source, out, needles, List.of(), discover, ignore));
    }

    @FunctionalInterface
    private interface Redaction {
        Report run() throws IOException;
    }

    private static Report recordRedaction(String name, Redaction redaction) throws IOException {
        RedactionEvent event = new RedactionEvent();
        event.begin();
        try {
            Report report = redaction.run();
            event.end();
            if (event.shouldCommit()) {
                event.dump = name;
                event.succeeded = true;
                event.places = report.regions();
                event.echoes = report.echoes();
                event.stringHashes = report.stringHashes();
                event.reason = "";
                event.commit();
            }
            return report;
        } catch (IOException | RuntimeException | Error e) {
            event.end();
            if (event.shouldCommit()) {
                event.dump = name;
                event.succeeded = false;
                event.reason = e.getMessage() == null ? e.getClass().getSimpleName()
                        : e.getMessage();
                event.commit();
            }
            throw e;
        }
    }

    private static Report redactOnly(FileChannel from, Path out, List<Needle> needles,
            List<OffHeapSecrets.Needle> offHeap, boolean discover, Set<String> ignore)
            throws IOException {
        if (Files.exists(out)) {
            throw new IOException(out + " exists already; a redaction does not overwrite a file");
        }
        Path partial = partialCopy(out.toAbsolutePath().getParent());
        boolean done = false;
        try {
            restrict(partial);
            // Into the file made above, not over it: replacing it would make
            // a new file with the default permissions.
            try (FileChannel to = FileChannel.open(partial, StandardOpenOption.WRITE,
                         StandardOpenOption.TRUNCATE_EXISTING, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                long size = from.size();
                for (long at = 0; at < size; ) {
                    long copied = from.transferTo(at, size - at, to);
                    if (copied == 0) {
                        throw new IOException("the dump could not be copied in full");
                    }
                    at += copied;
                }
            }
            // All parsers (including JFR) now see the same private snapshot.
            boolean recording = Recordings.isRecording(partial);
            List<String> notLookedFor = recording ? Recordings.notLookedFor(partial) : List.of();
            if (recording) {
                // A Flight Recorder file carries the environment, the system
                // properties and the command line in events of their own: a value
                // under a name that says secret is looked for as a named one.
                List<Needle> all = new ArrayList<>(needles);
                all.addAll(Recordings.needles(partial));
                needles = all;
            }
            if (needles.isEmpty() && offHeap.isEmpty() && !discover) {
                throw new IllegalArgumentException("nothing to redact: name a secret or discover");
            }
            List<Region> regions = new ArrayList<>();
            Map<String, Long> named = new LinkedHashMap<>();
            long[] places = find(partial, needles, offHeap, regions, WINDOW);
            for (int i = 0; i < places.length; i++) {
                named.merge(i < needles.size() ? needles.get(i).label()
                        : offHeap.get(i - needles.size()).label(), places[i], Long::sum);
            }
            Discovery.Result discovered = null;
            Echoes echoes = null;
            long echoed = 0;
            if (discover) {
                List<Region> found = new ArrayList<>();
                discovered = Discovery.scan(partial, ignore, at -> add(found,
                        new Region(at.valuePosition(), at.valueLength(), Fill.of(at.encoding()))));
                regions.addAll(found);
                echoes = Echoes.of(partial, found);
                if (echoes != null) {
                    Covered covered = new Covered(found);
                    List<Region> elsewhere = new ArrayList<>();
                    echoes.find(partial, elsewhere, HEAP_WINDOW);
                    for (Region region : elsewhere) {
                        if (!covered.covers(region)) {
                            add(regions, region);
                            echoed++;
                        }
                    }
                }
            }

            long[] starts = regions.stream().mapToLong(Region::position).distinct().toArray();
            // A String's cached hash is a heap dump's; a recording has none.
            List<Long> hashes = starts.length == 0 || recording ? List.of()
                    : Attribution.analyse(partial, starts).stringHashes();
            // What is overwritten in a heap dump is values; its structure, read
            // before and after, has to come out the same.
            boolean heapDump = !recording && starts.length > 0;
            long structure = 0;
            List<Region> writes = regions;
            if (heapDump) {
                InsideValues inside = new InsideValues(regions);
                structure = structure(partial, "the dump", inside);
                writes = inside.pieces();
            }

            try (FileChannel channel = FileChannel.open(partial, StandardOpenOption.WRITE,
                    java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                for (Region region : writes) {
                    write(channel, region.position(), region.replacement());
                }
                for (long hash : hashes) {
                    write(channel, hash, new byte[4]);
                }
                channel.force(true);
            }
            check(partial, needles, offHeap, discover, ignore, echoes, heapDump ? writes : null);
            if (recording) {
                // Overwritten in place, every length kept - and read back to be sure.
                Recordings.readable(partial);
            } else if (heapDump && structure(partial, "the redacted copy") != structure) {
                throw new Incomplete("an overwritten place was part of the dump's structure, "
                        + "not a value: the redacted copy no longer reads as the heap dump it was "
                        + "- it was deleted, not handed out");
            }
            publish(partial, out);
            done = true;
            return new Report(Map.copyOf(named), discovered, regions.size(), echoed,
                    hashes.size(), notLookedFor);
        } finally {
            if (!done) {
                Files.deleteIfExists(partial);
            }
        }
    }

    /**
     * A new, empty partial copy in {@code directory}: a dot-file, so that no
     * one takes it for a dump, named so that {@link #isPartialCopy} knows it
     * when a redaction that died has left it behind.
     */
    static Path partialCopy(Path directory) throws IOException {
        return Files.createTempFile(directory, PARTIAL_PREFIX, ".dump" + PARTIAL_SUFFIX);
    }

    /** Whether {@code name} is that of a partial copy, whatever the kind of dump. */
    static boolean isPartialCopy(String name) {
        return name.startsWith(PARTIAL_PREFIX) && name.endsWith(PARTIAL_SUFFIX);
    }

    /** {@link Attribution#structure}, or why {@code what} cannot be read to its end. */
    private static long structure(Path dump, String what) throws Incomplete {
        return structure(dump, what, null);
    }

    private static long structure(Path dump, String what, Attribution.Values values)
            throws Incomplete {
        try {
            return Attribution.structure(dump, values);
        } catch (IOException e) {
            throw new Incomplete(what + " does not read as a heap dump to its end ("
                    + e.getMessage() + ") - the copy was deleted, not handed out");
        }
    }

    /**
     * The regions cut to the values they lie in. A search of the file meets a
     * secret wherever its bytes are, so a match can run on past the end of the
     * value holding it into the tag, id or length of the record after it.
     * Those bytes are no secret, and written over they break the dump - which
     * the read-back then refuses, keeping every secret it held. What is
     * overwritten is the part of each region inside a value, where every
     * secret byte is; {@link #check} searches the copy again afterwards, and
     * a secret that is still there fails the redaction.
     */
    private static final class InsideValues implements Attribution.Values {

        private final Region[] sorted;
        private final long[] starts;
        private final int longest;
        private final List<Region> pieces = new ArrayList<>();

        InsideValues(List<Region> regions) {
            sorted = regions.toArray(Region[]::new);
            Arrays.sort(sorted, java.util.Comparator.comparingLong(Region::position));
            starts = new long[sorted.length];
            int max = 0;
            for (int i = 0; i < sorted.length; i++) {
                starts[i] = sorted[i].position();
                max = Math.max(max, sorted[i].length());
            }
            longest = max;
        }

        @Override
        public void value(long position, long length) {
            long end = position + length;
            for (int i = firstFrom(position - longest); i < sorted.length && starts[i] < end; i++) {
                Region region = sorted[i];
                long regionEnd = region.position() + region.length();
                long from = Math.max(region.position(), position);
                long to = Math.min(regionEnd, end);
                if (from >= to) {
                    continue;
                }
                if (from == region.position() && to == regionEnd) {
                    pieces.add(region);
                } else {
                    byte[] whole = region.replacement();
                    pieces.add(new Region(from, (int) (to - from), region.fill(),
                            Arrays.copyOfRange(whole, (int) (from - region.position()),
                                    (int) (to - region.position()))));
                }
            }
        }

        /** The index of the first region that begins at {@code position} or later. */
        private int firstFrom(long position) {
            int low = 0;
            int high = starts.length;
            while (low < high) {
                int middle = (low + high) >>> 1;
                if (starts[middle] < position) {
                    low = middle + 1;
                } else {
                    high = middle;
                }
            }
            return low;
        }

        List<Region> pieces() {
            return pieces;
        }
    }

    /**
     * Gives the checked copy its name without replacing a file that appeared
     * there meanwhile: a link fails if the name is taken, where a rename on
     * POSIX would replace it. A file system without links gets the rename.
     */
    private static void publish(Path partial, Path out) throws IOException {
        try {
            Files.createLink(out, partial);
        } catch (java.nio.file.FileAlreadyExistsException taken) {
            throw new IOException(out + " exists already; a redaction does not overwrite a file",
                    taken);
        } catch (UnsupportedOperationException | java.nio.file.FileSystemException noLinks) {
            Files.move(partial, out, StandardCopyOption.ATOMIC_MOVE);
            return;
        }
        Files.delete(partial);
    }

    /**
     * Owner only, where the file system has such a thing: the copy holds
     * secrets until it is done. On Windows the copy is made next to the
     * output, in a directory the caller chose - a share, a ticket folder - and
     * took that directory's ACL, readable by whoever may read there; it is cut
     * down to its owner before a byte is in it. A file system with neither
     * (FAT, exFAT) protects the copy no less than the dump beside it.
     */
    static void restrict(Path file) throws IOException {
        try {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
            return;
        } catch (UnsupportedOperationException notPosix) {
            // Windows: by ACL, below
        }
        java.nio.file.attribute.AclFileAttributeView acl = Files.getFileAttributeView(file,
                java.nio.file.attribute.AclFileAttributeView.class,
                java.nio.file.LinkOption.NOFOLLOW_LINKS);
        if (acl == null) {
            return;
        }
        acl.setAcl(List.of(java.nio.file.attribute.AclEntry.newBuilder()
                .setType(java.nio.file.attribute.AclEntryType.ALLOW)
                .setPrincipal(acl.getOwner())
                .setPermissions(java.util.EnumSet.allOf(
                        java.nio.file.attribute.AclEntryPermission.class))
                .build()));
    }

    private static void write(FileChannel channel, long position, byte[] bytes)
            throws IOException {
        ByteBuffer buffer = ByteBuffer.wrap(bytes);
        long at = position;
        while (buffer.hasRemaining()) {
            at += channel.write(buffer, at);
        }
    }

    /**
     * How many places the regions found for one secret - since {@code first} -
     * are: one that lies inside another, found in another of its encodings or
     * twice, is no place of its own. Base64 found whole and its stretch inside
     * a longer one are one place, counted once. Sorted by where they begin,
     * longest first, a region is a place of its own when it reaches past all
     * before it - one sort, not every region against every other.
     */
    static long places(List<Region> regions, int first) {
        if (regions.size() <= first) {
            return 0;
        }
        List<Region> sorted = new ArrayList<>(regions.subList(first, regions.size()));
        sorted.sort((a, b) -> a.position() != b.position()
                ? Long.compare(a.position(), b.position())
                : Integer.compare(b.length(), a.length()));
        long places = 0;
        long reach = Long.MIN_VALUE;
        for (Region region : sorted) {
            long end = region.position() + region.length();
            if (end > reach) {
                // In "00 61 00 62 00" the text lies in one byte order from the first byte on
                // and in the other from the second: that is one place.
                boolean otherOrder = region.position() < reach && end == reach + 1
                        && (region.fill() == Fill.UTF16_BE || region.fill() == Fill.UTF16_LE);
                places += otherOrder ? 0 : 1;
                reach = end;
            }
        }
        return places;
    }

    private static void add(List<Region> regions, Region region) {
        if (regions.size() >= MOST_REGIONS) {
            throw tooMany();
        }
        regions.add(region);
    }

    private static IllegalStateException tooMany() {
        return new IllegalStateException("more than " + MOST_REGIONS + " places to "
                + "overwrite - a dump that is mostly secret is not one to hand on");
    }

    /** The redacted copy, searched as the original was. Anything found is a failure. */
    static void check(Path copy, List<Needle> needles, boolean discover,
            Set<String> ignore) throws IOException {
        check(copy, needles, List.of(), discover, ignore, null, null);
    }

    private static void check(Path copy, List<Needle> needles,
            List<OffHeapSecrets.Needle> offHeap, boolean discover, Set<String> ignore,
            Echoes echoes, List<Region> written) throws IOException {
        List<Region> left = new ArrayList<>();
        List<String> where = new ArrayList<>();
        long[] places = find(copy, needles, offHeap, left, WINDOW);
        for (int i = 0; i < places.length; i++) {
            if (places[i] > 0) {
                where.add(i < needles.size() ? needles.get(i).label()
                        : offHeap.get(i - needles.size()).label());
            }
        }
        if (echoes != null && echoes.find(copy, left, HEAP_WINDOW) > 0) {
            where.add("copies or parts of a discovered credential");
        }
        if (discover) {
            List<Region> found = new ArrayList<>();
            Discovery.Result again = Discovery.scan(copy, ignore, at -> found.add(
                    new Region(at.valuePosition(), at.valueLength(), null)));
            if (!again.clean() && (written == null || inAValue(copy, found, written))) {
                where.add("discovered: " + String.join(", ",
                        again.valuesByDetector().keySet()));
            }
        }
        if (!where.isEmpty()) {
            throw new Incomplete("the redacted copy still holds what was looked for ("
                    + String.join("; ", where) + ") - it was deleted, not handed out");
        }
    }

    /**
     * Whether any of {@code found} - credential shapes discovery meets in the
     * redacted copy of a heap dump - has a byte inside a value that was not
     * overwritten. A shape the search puts together from the end of a value,
     * overwritten now, and the tag and id of the record after it, or from
     * those alone, is the dump's structure: what the JVM wrote about its
     * objects, the same as in the original, and no one's secret. Anything else
     * is a secret still there. A copy whose structure cannot be read counts as
     * one that holds it.
     */
    private static boolean inAValue(Path copy, List<Region> found, List<Region> written) {
        long[][] done = merged(written);
        Region[] sorted = found.toArray(Region[]::new);
        Arrays.sort(sorted, java.util.Comparator.comparingLong(Region::position));
        long[] starts = new long[sorted.length];
        int longest = 0;
        for (int i = 0; i < sorted.length; i++) {
            starts[i] = sorted[i].position();
            longest = Math.max(longest, sorted[i].length());
        }
        int reach = longest;
        boolean[] left = {false};
        try {
            Attribution.structure(copy, (position, length) -> {
                long end = position + length;
                for (int i = firstFrom(starts, position - reach); i < sorted.length && starts[i] < end; i++) {
                    long from = Math.max(sorted[i].position(), position);
                    long to = Math.min(sorted[i].position() + sorted[i].length(), end);
                    if (from < to && !covered(done, from, to)) {
                        left[0] = true;
                    }
                }
            });
        } catch (IOException unreadable) {
            return true;
        }
        return left[0];
    }

    /** The regions as sorted, merged {start, end} ranges. */
    private static long[][] merged(List<Region> regions) {
        long[][] ranges = regions.stream()
                .map(r -> new long[] {r.position(), r.position() + r.length()})
                .sorted(java.util.Comparator.comparingLong(r -> r[0]))
                .toArray(long[][]::new);
        List<long[]> out = new ArrayList<>();
        for (long[] range : ranges) {
            if (!out.isEmpty() && range[0] <= out.get(out.size() - 1)[1]) {
                long[] last = out.get(out.size() - 1);
                last[1] = Math.max(last[1], range[1]);
            } else {
                out.add(range.clone());
            }
        }
        return out.toArray(long[][]::new);
    }

    /** Whether {@code [from, to)} lies inside one of the merged {@code ranges}. */
    private static boolean covered(long[][] ranges, long from, long to) {
        int low = 0;
        int high = ranges.length - 1;
        while (low <= high) {
            int middle = (low + high) >>> 1;
            if (ranges[middle][1] <= from) {
                low = middle + 1;
            } else if (ranges[middle][0] > from) {
                high = middle - 1;
            } else {
                return to <= ranges[middle][1];
            }
        }
        return false;
    }

    /** The index of the first of the sorted {@code starts} at {@code position} or later. */
    private static int firstFrom(long[] starts, long position) {
        int low = 0;
        int high = starts.length;
        while (low < high) {
            int middle = (low + high) >>> 1;
            if (starts[middle] < position) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        return low;
    }

    /**
     * Every occurrence of every pattern of {@code needle}, added to
     * {@code regions}; how many there were.
     */
    static long find(Path dump, Needle needle, List<Region> regions) throws IOException {
        return find(dump, needle, regions, WINDOW);
    }

    /** The same in windows of {@code windowSize} - small ones for the tests. */
    static long find(Path dump, Needle needle, List<Region> regions, int windowSize)
            throws IOException {
        try (FileChannel channel = FileChannel.open(dump, StandardOpenOption.READ,
                java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            return find(channel, needle, regions, windowSize);
        }
    }

    /** The same over an open channel. */
    static long find(FileChannel dump, Needle needle, List<Region> regions, int windowSize)
            throws IOException {
        return find(dump, List.of(needle), List.of(), regions, windowSize)[0];
    }

    /** The same for a secret held in native memory. */
    static long find(Path dump, OffHeapSecrets.Needle needle, List<Region> regions,
            int windowSize) throws IOException {
        return find(dump, List.of(), List.of(needle), regions, windowSize)[0];
    }

    /** The same over an open channel. */
    static long find(FileChannel channel, OffHeapSecrets.Needle needle, List<Region> regions,
            int windowSize) throws IOException {
        return find(channel, List.of(), List.of(needle), regions, windowSize)[0];
    }

    /** See {@link #find(FileChannel, List, List, List, int)}. */
    private static long[] find(Path dump, List<Needle> needles,
            List<OffHeapSecrets.Needle> offHeap, List<Region> regions, int windowSize)
            throws IOException {
        try (FileChannel channel = FileChannel.open(dump, StandardOpenOption.READ,
                java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            return find(channel, needles, offHeap, regions, windowSize);
        }
    }

    /**
     * Every occurrence of every pattern of every secret, added to {@code regions}, in one
     * reading of the file: a gigabyte took a minute for each secret, and each was read for
     * twice. The file is read in native windows, so that nothing of what matches is copied to
     * the heap - which may be full: that is when a dump is written. They are zeroed before
     * they are let go.
     *
     * @return how many places each secret was found in, those of {@code needles} first
     */
    private static long[] find(FileChannel channel, List<Needle> needles,
            List<OffHeapSecrets.Needle> offHeap, List<Region> regions, int windowSize)
            throws IOException {
        long[] places = new long[needles.size() + offHeap.size()];
        if (places.length == 0) {
            return places;
        }
        try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
            Search search = new Search(places.length, regions);
            for (int i = 0; i < needles.size(); i++) {
                for (Needle.Pattern pattern : needles.get(i).patterns()) {
                    search.lookFor(i, java.lang.foreign.MemorySegment.ofArray(pattern.bytes()),
                            pattern.fill());
                }
            }
            for (int i = 0; i < offHeap.size(); i++) {
                for (OffHeapSecrets.Pattern pattern : offHeap.get(i).patterns()) {
                    search.lookFor(needles.size() + i, pattern.bytes(), pattern.fill());
                }
            }
            long size = channel.size();
            int longest = search.longest;
            java.lang.foreign.MemorySegment window = arena.allocate(
                    Math.min((long) windowSize + longest, Math.max(size, 1)));
            try {
                long start = 0;
                while (start < size) {
                    int length = (int) Math.min(window.byteSize(), size - start);
                    ByteBuffer into = window.asSlice(0, length).asByteBuffer();
                    int read;
                    do {
                        read = channel.read(into, start + into.position());
                    } while (read >= 0 && into.hasRemaining());
                    if (into.hasRemaining()) {
                        throw changed(start + into.position(), size);
                    }
                    boolean last = start + length >= size;
                    int acceptBelow = last ? length : length - longest + 1;
                    search.window(window, length, acceptBelow, start);
                    if (last) {
                        break;
                    }
                    start += acceptBelow;
                }
            } finally {
                window.fill((byte) 0);
            }
            for (int i = 0; i < places.length; i++) {
                places[i] = places(search.found.get(i), 0);
                regions.addAll(search.found.get(i));
            }
        }
        return places;
    }

    /** The patterns of one reading, by the two bytes they begin with. */
    private static final class Search {

        /** One pattern of the secret number {@code secret}. */
        private record Candidate(int secret, java.lang.foreign.MemorySegment bytes, Fill fill,
                byte[] over) {
        }

        /** For every two bytes, where in {@link #candidates} their patterns are; 0 for none. */
        private final char[] beginning = new char[1 << 16]; // seclume-allow: indexes, no character of a secret
        private final List<List<Candidate>> candidates = new ArrayList<>(List.of(List.of()));
        private final List<List<Region>> found = new ArrayList<>();
        private int regions;
        private int longest = 1;

        Search(int secrets, List<Region> known) {
            for (int i = 0; i < secrets; i++) {
                found.add(new ArrayList<>());
            }
            regions = known.size();
        }

        void lookFor(int secret, java.lang.foreign.MemorySegment bytes, Fill fill) {
            Candidate one = new Candidate(secret, bytes, fill,
                    fill == Fill.VARINT_CHARS ? fill.over(bytes) : null);
            longest = Math.max(longest, (int) bytes.byteSize());
            int first = (bytes.get(java.lang.foreign.ValueLayout.JAVA_BYTE, 0) & 0xff) << 8;
            if (bytes.byteSize() > 1) {
                add(first | bytes.get(java.lang.foreign.ValueLayout.JAVA_BYTE, 1) & 0xff, one);
                return;
            }
            for (int second = 0; second < 256; second++) {
                add(first | second, one);
            }
        }

        private void add(int two, Candidate one) {
            if (beginning[two] == 0) {
                beginning[two] = (char) candidates.size();
                candidates.add(new ArrayList<>(2));
            }
            candidates.get(beginning[two]).add(one);
        }

        /** @param acceptBelow a match is taken only if it begins below this */
        void window(java.lang.foreign.MemorySegment window, int length, int acceptBelow,
                long start) {
            int here = window.get(java.lang.foreign.ValueLayout.JAVA_BYTE, 0) & 0xff;
            for (int i = 0; i < acceptBelow; i++) {
                // The file's last byte stands alone; a pattern of one byte is found at it too.
                int next = i + 1 < length
                        ? window.get(java.lang.foreign.ValueLayout.JAVA_BYTE, i + 1) & 0xff : 0;
                int at = beginning[here << 8 | next];
                here = next;
                if (at != 0) {
                    compare(candidates.get(at), window, length, i, start);
                }
            }
        }

        private void compare(List<Candidate> possible, java.lang.foreign.MemorySegment window,
                int length, int at, long start) {
            for (int c = 0; c < possible.size(); c++) {
                Candidate one = possible.get(c);
                int size = (int) one.bytes().byteSize();
                if (at + size <= length && java.lang.foreign.MemorySegment.mismatch(window, at,
                        at + size, one.bytes(), 0, size) == -1) {
                    if (++regions > MOST_REGIONS) {
                        throw tooMany();
                    }
                    found.get(one.secret()).add(new Region(start + at, size, one.fill(),
                            one.over()));
                }
            }
        }
    }

    /** What is done with one window of the file. */
    private interface Window {
        /**
         * @param acceptBelow a match is taken only if it begins below this:
         *                    the rest is repeated at the start of the next window
         * @param start       where the window begins in the file
         */
        void search(byte[] window, int length, int acceptBelow, long start);
    }

    /**
     * The file in windows that overlap by {@code longest - 1} bytes, so that a
     * match of up to {@code longest} bytes is whole in the window it begins in
     * and taken from that one only.
     */
    private static void windows(Path file, int longest, int windowSize, Window each)
            throws IOException {
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            windows(channel, longest, windowSize, each);
        }
    }

    private static void windows(FileChannel channel, int longest, int windowSize, Window each)
            throws IOException {
        long size = channel.size();
        byte[] window = new byte[(int) Math.min((long) windowSize + longest,
                Math.max(size, 1))];
        long start = 0;
        while (start < size) {
            int wanted = (int) Math.min(window.length, size - start);
            int length = read(channel, window, start, wanted);
            if (length < wanted) {
                // Taken as the end, the next window would begin before
                // this one did, again and again.
                throw changed(start + length, size);
            }
            boolean last = start + length >= size;
            int acceptBelow = last ? length : length - longest + 1;
            each.search(window, length, acceptBelow, start);
            if (last) {
                break;
            }
            start += acceptBelow;
        }
    }

    /** A file that ends before the size it had when its reading began. */
    static IOException changed(long endsAt, long size) {
        return new IOException("the dump changed while it was read: it ends at " + endsAt
                + " and had " + size + " bytes");
    }

    private static int read(FileChannel channel, byte[] into, long from, int length)
            throws IOException {
        ByteBuffer buffer = ByteBuffer.wrap(into, 0, length);
        int total = 0;
        while (buffer.hasRemaining()) {
            int n = channel.read(buffer, from + total);
            if (n < 0) {
                break;
            }
            total += n;
        }
        return total;
    }

    /**
     * What discovery found, as patterns to find it again where it has no
     * shape: the whole value (as text in each encoding and as Base64) and its
     * parts - split where a credential's structure splits it, at dots and
     * line breaks, and once more without a prefix such as {@code ghp_} or
     * {@code xoxb-}. All of it is ASCII: discovery matches nothing else.
     *
     * <p>Searched for in one pass however many there are: a two-byte prefix
     * filter, then the four-byte prefix, then those that begin with it ({@link Alike}).
     */
    static final class Echoes {

        private final long[] firstTwo = new long[65536 / 64];
        private final Map<Integer, Alike> byPrefix = new HashMap<>();
        private final int longest;

        /**
         * The patterns that begin with the same four bytes, in the order of their bytes. The tokens
         * of one issuer are all of them alike for forty characters and more, and each place was
         * compared with every one: 32 000 took 38 seconds, twice as many four times that.
         *
         * <p>Whatever of them stands at a place begins the bytes there, and so it also begins the
         * last pattern that is not behind those bytes: it is that one, or one of those that one
         * begins with.
         */
        private static final class Alike {

            private final Needle.Pattern[] sorted;
            /** The longest other pattern each one begins with, or -1. */
            private final int[] within;

            Alike(List<Needle.Pattern> patterns) {
                sorted = patterns.toArray(Needle.Pattern[]::new);
                Arrays.sort(sorted, (a, b) -> Arrays.compareUnsigned(a.bytes(), b.bytes()));
                within = new int[sorted.length];
                for (int i = 0; i < sorted.length; i++) {
                    byte[] one = sorted[i].bytes();
                    int before = i - 1;
                    while (before >= 0 && !begins(before, one, 0, one.length)) {
                        before = within[before];
                    }
                    within[i] = before;
                }
            }

            private boolean begins(int pattern, byte[] data, int at, int end) {
                byte[] p = sorted[pattern].bytes();
                return at + p.length <= end && Arrays.equals(data, at, at + p.length, p, 0, p.length);
            }

            /** The longest pattern that stands at {@code at} of {@code data}, or -1. */
            int longestAt(byte[] data, int at, int end) {
                int low = 0;
                int high = sorted.length;
                while (low < high) {
                    int middle = (low + high) >>> 1;
                    byte[] p = sorted[middle].bytes();
                    if (Arrays.compareUnsigned(p, 0, p.length, data, at, end) <= 0) {
                        low = middle + 1;
                    } else {
                        high = middle;
                    }
                }
                int found = low - 1;
                while (found >= 0 && !begins(found, data, at, end)) {
                    found = within[found];
                }
                return found;
            }
        }

        private Echoes(Set<ByteBuffer> wholes, Set<ByteBuffer> pieces) {
            Map<Integer, List<Needle.Pattern>> all = new HashMap<>();
            int most = 0;
            for (ByteBuffer value : wholes) {
                byte[] ascii = bytes(value);
                most = Math.max(most, addText(ascii, all));
                // Every encoding a named secret is looked for in: an URL's
                // password lies in Basic base64("app:" + password) too, at
                // whatever offset "app:" leaves it, and a token as URL-safe
                // Base64. Only aligned, padded Base64 was looked for, and the
                // copy that kept the others passed its own check.
                String text = new String(ascii, java.nio.charset.StandardCharsets.ISO_8859_1); // seclume-allow: the searcher holds what it hunts for
                for (Map.Entry<String, byte[]> form : Encodings.ofText(text).entrySet()) {
                    String label = form.getKey();
                    byte[] pattern = form.getValue();
                    if (label.startsWith("UTF-") || label.equals("ISO-8859-1")
                            || pattern.length < 4) {
                        continue;                          // the plain forms: addText's
                    }
                    most = Math.max(most, register(new Needle.Pattern(label, pattern,
                            Fill.of(label)), all));
                }
            }
            for (ByteBuffer piece : pieces) {
                if (!wholes.contains(piece)) {
                    most = Math.max(most, addText(bytes(piece), all));
                }
            }
            longest = most;
            all.forEach((prefix, patterns) -> byPrefix.put(prefix, new Alike(patterns)));
        }

        /** The echoes of {@code found} in {@code dump}, or {@code null} if there are none to look for. */
        static Echoes of(Path dump, List<Region> found) throws IOException {
            Set<ByteBuffer> wholes = new LinkedHashSet<>();
            Set<ByteBuffer> pieces = new LinkedHashSet<>();
            try (FileChannel channel = FileChannel.open(dump, StandardOpenOption.READ, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                for (Region region : found) {
                    byte[] raw = new byte[region.length()];
                    if (read(channel, raw, region.position(), raw.length) != raw.length) {
                        throw changed(region.position(), channel.size());
                    }
                    byte[] ascii = narrow(raw, region.fill());
                    if (ascii.length >= SHORTEST_ECHO) {
                        wholes.add(ByteBuffer.wrap(ascii));
                    }
                    pieces(ascii, pieces);
                    if (3 * (wholes.size() + pieces.size()) > MOST_ECHOES) {
                        throw new IllegalStateException("more than " + MOST_ECHOES / 3
                                + " distinct credentials and parts of them - a dump that is "
                                + "mostly credentials is not one to hand on");
                    }
                }
            }
            return wholes.isEmpty() && pieces.isEmpty() ? null : new Echoes(wholes, pieces);
        }

        /** One byte per character, from however the occurrence lay. */
        static byte[] narrow(byte[] raw, Fill fill) {
            if (fill != Fill.UTF16_BE && fill != Fill.UTF16_LE) {
                return raw;
            }
            byte[] out = new byte[raw.length / 2];
            for (int i = 0; i < out.length; i++) {
                out[i] = raw[2 * i + (fill == Fill.UTF16_BE ? 1 : 0)];
            }
            return out;
        }

        /**
         * The parts of a value as a library would hold them apart: split at
         * dots and white space, and each part once more without a prefix of
         * letters and an underscore or dash.
         */
        static void pieces(byte[] ascii, Set<ByteBuffer> into) {
            int from = 0;
            for (int i = 0; i <= ascii.length; i++) {
                if (i == ascii.length || splits(ascii[i])) {
                    byte[] part = Arrays.copyOfRange(ascii, from, i);
                    if (part.length < ascii.length) {
                        piece(part, into);
                    }
                    int body = prefix(part);
                    if (body > 0) {
                        piece(Arrays.copyOfRange(part, body, part.length), into);
                    }
                    from = i + 1;
                }
            }
            int body = prefix(ascii);
            if (body > 0) {
                piece(Arrays.copyOfRange(ascii, body, ascii.length), into);
            }
        }

        private static void piece(byte[] part, Set<ByteBuffer> into) {
            if (part.length >= SHORTEST_PIECE) {
                into.add(ByteBuffer.wrap(part));
            }
        }

        private static boolean splits(byte b) {
            return b == '.' || b == ' ' || b == '\t' || b == '\r' || b == '\n';
        }

        /** Where the body begins after up to two prefixes such as {@code sk_live_}; 0 if there is none. */
        static int prefix(byte[] part) {
            int at = 0;
            for (int round = 0; round < 2; round++) {
                int letters = 0;
                while (at + letters < part.length && letters <= 6
                        && letter(part[at + letters])) {
                    letters++;
                }
                if (letters < 2 || letters > 6 || at + letters + 1 >= part.length
                        || (part[at + letters] != '_' && part[at + letters] != '-')) {
                    break;
                }
                at += letters + 1;
            }
            return at;
        }

        private static boolean letter(byte b) {
            return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z');
        }

        private static byte[] bytes(ByteBuffer value) {
            byte[] out = new byte[value.remaining()];
            value.duplicate().get(out);
            return out;
        }

        private int addText(byte[] ascii, Map<Integer, List<Needle.Pattern>> all) {
            byte[] be = new byte[2 * ascii.length];
            byte[] le = new byte[2 * ascii.length];
            for (int i = 0; i < ascii.length; i++) {
                be[2 * i + 1] = ascii[i];
                le[2 * i] = ascii[i];
            }
            register(new Needle.Pattern("ASCII", ascii, Fill.ASCII), all);
            register(new Needle.Pattern("UTF-16BE", be, Fill.UTF16_BE), all);
            return register(new Needle.Pattern("UTF-16LE", le, Fill.UTF16_LE), all);
        }

        private int register(Needle.Pattern pattern, Map<Integer, List<Needle.Pattern>> all) {
            byte[] p = pattern.bytes();
            int two = ((p[0] & 0xff) << 8) | (p[1] & 0xff);
            firstTwo[two >>> 6] |= 1L << (two & 63);
            all.computeIfAbsent(prefix4(p, 0), k -> new ArrayList<>()).add(pattern);
            return p.length;
        }

        private static int prefix4(byte[] data, int at) {
            return ((data[at] & 0xff) << 24) | ((data[at + 1] & 0xff) << 16)
                    | ((data[at + 2] & 0xff) << 8) | (data[at + 3] & 0xff);
        }

        /** Every occurrence of every echo in {@code file}, added to {@code regions}; how many. */
        long find(Path file, List<Region> regions, int windowSize) throws IOException {
            long[] count = new long[1];
            windows(file, longest, windowSize, (window, length, acceptBelow, start) -> {
                for (int i = 0; i < acceptBelow && i + 3 < length; i++) {
                    int two = ((window[i] & 0xff) << 8) | (window[i + 1] & 0xff);
                    if ((firstTwo[two >>> 6] & (1L << (two & 63))) == 0) {
                        continue;
                    }
                    Alike alike = byPrefix.get(prefix4(window, i));
                    if (alike == null) {
                        continue;
                    }
                    for (int at = alike.longestAt(window, i, length); at >= 0;
                            at = alike.within[at]) {
                        Needle.Pattern pattern = alike.sorted[at];
                        add(regions, new Region(start + i, pattern.bytes().length, pattern.fill()));
                        count[0]++;
                    }
                }
            });
            return count[0];
        }
    }

    /** The byte ranges discovery matched, to tell an echo elsewhere from the match itself. */
    static final class Covered {

        private final long[] starts;
        private final long[] ends;

        Covered(List<Region> regions) {
            long[][] sorted = regions.stream()
                    .map(r -> new long[] {r.position(), r.position() + r.length()})
                    .sorted((a, b) -> Long.compare(a[0], b[0])).toArray(long[][]::new);
            List<long[]> merged = new ArrayList<>();
            for (long[] range : sorted) {
                long[] last = merged.isEmpty() ? null : merged.get(merged.size() - 1);
                if (last != null && range[0] <= last[1]) {
                    last[1] = Math.max(last[1], range[1]);
                } else {
                    merged.add(range.clone());
                }
            }
            starts = merged.stream().mapToLong(r -> r[0]).toArray();
            ends = merged.stream().mapToLong(r -> r[1]).toArray();
        }

        boolean covers(Region region) {
            int at = Arrays.binarySearch(starts, region.position());
            int index = at >= 0 ? at : -at - 2;
            return index >= 0 && region.position() + region.length() <= ends[index];
        }
    }
}
