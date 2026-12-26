package space.seclume.heapdump;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A folder as {@code -XX:HeapDumpPath} leaves it: finished dumps are redacted
 * and gone, one still being written is left alone, a copy never takes the
 * name the next dump of the same pid will want.
 */
class DumpFolderTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    private static String alnum(int length) {
        String letters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < length; i++) {
            out.append(letters.charAt(RANDOM.nextInt(letters.length())));
        }
        return out.toString();
    }

    /** A finished dump holding a GitHub token in a byte[]; or unfinished, without the end record. */
    private static byte[] dump(String token, boolean finished) {
        TestHprof h = new TestHprof(8);
        h.byteArray(0x500, token.getBytes(StandardCharsets.US_ASCII), new long[1]);
        h.finish();
        if (finished) {
            h.end();
        }
        return h.file.toByteArray();
    }

    private static boolean contains(byte[] data, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= data.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (data[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private static List<String> names(Path folder) throws IOException {
        try (Stream<Path> files = Files.list(folder)) {
            return files.map(f -> f.getFileName().toString()).sorted().toList();
        }
    }

    @Test
    void aFinishedDumpIsRedactedNextToItselfAndThenGone(@TempDir Path folder) throws IOException {
        String body = alnum(36);
        Path dump = Files.write(folder.resolve("java_pid1.hprof"), dump("ghp_" + body, true));
        Files.setLastModifiedTime(dump, FileTime.from(Instant.parse("2026-10-30T00:15:00Z")));

        List<DumpFolder.Outcome> outcomes = DumpFolder.redactAll(folder,
                DumpFolder.Settings.discovery(Set.of()));

        assertEquals(1, outcomes.size());
        DumpFolder.Outcome outcome = outcomes.get(0);
        assertTrue(outcome.ok(), outcome.describe());
        assertEquals(List.of("java_pid1-20261030T001500Z.redacted.hprof"), names(folder),
                "the original is still there, or the copy has another name");
        byte[] copy = Files.readAllBytes(outcome.redacted());
        assertFalse(contains(copy, body.getBytes(StandardCharsets.US_ASCII)));
        assertTrue(DumpFolder.complete(outcome.redacted()), "the copy is a dump no more");
        assertFalse(outcome.describe().contains(body), outcome.describe());
        // A redacted copy is not taken for a dump the next time.
        assertEquals(List.of(), DumpFolder.redactAll(folder,
                DumpFolder.Settings.discovery(Set.of())));
    }

    /**
     * A dump under a name with no {@code .hprof} - the one {@code HeapDumpPath}
     * gave - is taken when it is named, and its copy keeps the whole name.
     */
    @Test
    void aDumpUnderAnyNameIsTakenWhenNamed(@TempDir Path folder) throws IOException {
        Path dump = Files.write(folder.resolve("heap.bin"), dump("ghp_" + alnum(36), true));
        Files.setLastModifiedTime(dump, FileTime.from(Instant.parse("2026-10-30T00:15:00Z")));
        assertEquals(List.of(), DumpFolder.candidates(folder), "only .hprof unless named");
        assertEquals(List.of(dump), DumpFolder.candidates(folder, "heap.bin"::equals));
        try (DumpFolder.Watch watch = DumpFolder.watch(folder, "heap.bin"::equals,
                DumpFolder.Settings.discovery(Set.of()), java.time.Duration.ofHours(1),
                outcome -> { })) {
            assertEquals(0, watch.checkNow());
            assertEquals(1, watch.checkNow());
        }
        assertEquals(List.of("heap.bin-20261030T001500Z.redacted.hprof"), names(folder));
    }

    @Test
    void theNextDumpOfTheSamePidFindsItsNameFreeAndItsCopyANewOne(@TempDir Path folder)
            throws IOException {
        Instant when = Instant.parse("2026-10-30T00:15:00Z");
        for (int round = 0; round < 2; round++) {
            Path dump = Files.write(folder.resolve("java_pid1.hprof"),
                    dump("ghp_" + alnum(36), true));
            Files.setLastModifiedTime(dump, FileTime.from(when));
            assertTrue(DumpFolder.redactAll(folder, DumpFolder.Settings.discovery(Set.of()))
                    .get(0).ok());
        }
        assertEquals(List.of("java_pid1-20261030T001500Z-2.redacted.hprof",
                "java_pid1-20261030T001500Z.redacted.hprof"), names(folder));
    }

    /** HotSpot's own dump ends with the record looked for, and a cut one does not. */
    @Test
    void aRealDumpIsFinishedOnlyWhenWrittenToItsEnd(@TempDir Path folder) throws IOException {
        Path dump = folder.resolve("self.hprof");
        java.lang.management.ManagementFactory.getPlatformMXBean(
                com.sun.management.HotSpotDiagnosticMXBean.class).dumpHeap(dump.toString(), true);
        assertTrue(DumpFolder.complete(dump));
        Path cut = folder.resolve("cut.hprof");
        try (var in = Files.newInputStream(dump); var out = Files.newOutputStream(cut)) {
            out.write(in.readNBytes((int) Math.min(Files.size(dump) - 1, 1 << 20)));
        }
        assertFalse(DumpFolder.complete(cut));
    }

    @Test
    void aDumpStillBeingWrittenIsLeftAlone(@TempDir Path folder) throws IOException {
        byte[] whole = dump("ghp_" + alnum(36), true);
        Path dump = Files.write(folder.resolve("java_pid7.hprof"),
                Arrays.copyOf(whole, whole.length - 9));
        assertFalse(DumpFolder.complete(dump));
        assertEquals(List.of(), DumpFolder.redactAll(folder,
                DumpFolder.Settings.discovery(Set.of())));
        assertEquals(List.of("java_pid7.hprof"), names(folder));
        Files.writeString(folder.resolve("notes.hprof"), "not a dump at all");
        assertFalse(DumpFolder.complete(folder.resolve("notes.hprof")));
    }

    @Test
    void aDumpThatCannotBeMadeCleanIsKeptOrDeletedAsSaid(@TempDir Path folder)
            throws IOException {
        // A token in a file with an end record but no readable structure: found,
        // and the String hashes cannot be looked for - so no copy.
        byte[] raw = ("JAVA PROFILE 1.0.2\0 ghp_" + alnum(36) + " ")
                .getBytes(StandardCharsets.US_ASCII);
        byte[] broken = Arrays.copyOf(raw, raw.length + 9);
        broken[raw.length] = 0x2c;
        Path dump = Files.write(folder.resolve("java_pid3.hprof"), broken);
        DumpFolder.Outcome kept = DumpFolder.redactAll(folder,
                DumpFolder.Settings.discovery(Set.of())).get(0);
        assertFalse(kept.ok());
        assertFalse(kept.deleted());
        assertTrue(Files.exists(dump));
        assertTrue(kept.describe().contains("still holds its secrets"), kept.describe());

        DumpFolder.Outcome deleted = DumpFolder.redactAll(folder,
                new DumpFolder.Settings(List.of(), true, Set.of(), true)).get(0);
        assertFalse(deleted.ok());
        assertTrue(deleted.deleted());
        assertEquals(List.of(), names(folder), "the dump or a partial copy is still there");
    }

    @Test
    void aStalePartialCopyIsRemovedAFreshOneIsNot(@TempDir Path folder) throws IOException {
        Path stale = Files.writeString(folder.resolve(".seclume-redact-1.hprof.part"), "old");
        Files.setLastModifiedTime(stale, FileTime.from(Instant.now().minus(Duration.ofHours(2))));
        Path fresh = Files.writeString(folder.resolve(".seclume-redact-2.hprof.part"), "new");
        DumpFolder.redactAll(folder, DumpFolder.Settings.discovery(Set.of()));
        assertFalse(Files.exists(stale));
        assertTrue(Files.exists(fresh), "a redaction in progress lost its copy");
    }

    /** The partial copy a redaction makes itself, left by one that died, goes too. */
    @Test
    void aStalePartialCopyAsTheRedactionNamesItIsRemoved(@TempDir Path folder)
            throws IOException {
        Path stale = Redactor.partialCopy(folder);
        Files.writeString(stale, "the dump, not overwritten yet");
        Files.setLastModifiedTime(stale, FileTime.from(Instant.now().minus(Duration.ofHours(2))));
        Path fresh = Redactor.partialCopy(folder);
        DumpFolder.redactAll(folder, DumpFolder.Settings.discovery(Set.of()));
        assertFalse(Files.exists(stale), "a dead redaction's copy is still there");
        assertTrue(Files.exists(fresh), "a redaction in progress lost its copy");
        try (DumpFolder.Watch watch = DumpFolder.watch(folder,
                DumpFolder.Settings.discovery(Set.of()), Duration.ofHours(1), outcome -> { })) {
            Files.setLastModifiedTime(fresh, FileTime.from(Instant.now().minus(Duration.ofHours(2))));
            watch.checkNow();
            assertFalse(Files.exists(fresh), "the watch left a dead redaction's copy");
        }
    }

    /** A secret rotated while the watch runs is looked for from the next dump on. */
    @Test
    void theWatchAsksForItsSettingsWithEveryDump(@TempDir Path folder) throws IOException {
        java.util.concurrent.atomic.AtomicInteger asked =
                new java.util.concurrent.atomic.AtomicInteger();
        try (DumpFolder.Watch watch = DumpFolder.watch(folder, name -> false, () -> {
            asked.incrementAndGet();
            return DumpFolder.Settings.discovery(Set.of());
        }, Duration.ofHours(1), outcome -> { })) {
            for (int dump = 1; dump <= 2; dump++) {
                Files.write(folder.resolve("java_pid" + dump + ".hprof"),
                        dump("ghp_" + alnum(36), true));
                watch.checkNow();
                assertEquals(1, watch.checkNow());
                assertEquals(dump, asked.get());
            }
        }
    }

    /** Watching: a dump is taken once it is finished and has stopped growing - and a failure is said once. */
    @Test
    void theWatchTakesADumpOnceItHasStoppedGrowing(@TempDir Path folder) throws Exception {
        List<DumpFolder.Outcome> outcomes = new CopyOnWriteArrayList<>();
        try (DumpFolder.Watch watch = DumpFolder.watch(folder,
                DumpFolder.Settings.discovery(Set.of()), Duration.ofHours(1), outcomes::add)) {
            byte[] whole = dump("ghp_" + alnum(36), true);
            Path dump = folder.resolve("java_pid9.hprof");
            Files.write(dump, Arrays.copyOf(whole, whole.length / 2));
            assertEquals(0, watch.checkNow(), "half a dump was taken");
            Files.write(dump, whole);
            assertEquals(0, watch.checkNow(), "taken while it had just grown");
            assertEquals(1, watch.checkNow(), "a finished dump that stopped growing was left");
            assertTrue(outcomes.get(outcomes.size() - 1).ok());
            assertTrue(names(folder).stream().allMatch(n -> n.endsWith(".redacted.hprof")));

            byte[] raw = ("JAVA PROFILE 1.0.2\0 ghp_" + alnum(36) + " ")
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] broken = Arrays.copyOf(raw, raw.length + 9);
            broken[raw.length] = 0x2c;
            Files.write(folder.resolve("java_pid10.hprof"), broken);
            List<Integer> takes = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                takes.add(watch.checkNow());
            }
            assertEquals(List.of(0, 1, 0, 0), takes, "a dump that fails is tried once");
            assertNull(outcomes.get(outcomes.size() - 1).redacted());
        }
    }

    /**
     * A dump the redaction cannot open - another user's, mode 0600, in a shared
     * folder - is one failed dump: reported once, deleted where that is asked
     * for, and the dumps after it are redacted all the same.
     */
    @Test
    void aDumpThatCannotBeOpenedStopsNothingElse(@TempDir Path folder) throws Exception {
        String token = "ghp_" + alnum(36);
        Path unreadable = Files.write(folder.resolve("java_pid1.hprof"), dump("ghp_" + alnum(36), true));
        Path readable = Files.write(folder.resolve("java_pid2.hprof"), dump(token, true));
        Runnable restore = denyReading(unreadable);
        try {
            List<DumpFolder.Outcome> outcomes = new CopyOnWriteArrayList<>();
            try (DumpFolder.Watch watch = DumpFolder.watch(folder,
                    DumpFolder.Settings.discovery(Set.of()), Duration.ofHours(1), outcomes::add)) {
                List<Integer> takes = new ArrayList<>();
                for (int i = 0; i < 4; i++) {
                    takes.add(watch.checkNow());
                }
                assertEquals(List.of(0, 2, 0, 0), takes, "both dumps taken on once");
                assertEquals(2, outcomes.size(), outcomes.toString());
                DumpFolder.Outcome failed = outcomes.get(0);
                assertEquals(unreadable, failed.original());
                assertFalse(failed.ok());
                assertFalse(failed.deleted());
                assertTrue(outcomes.get(1).ok(), outcomes.get(1).describe());
            }
            assertTrue(Files.exists(unreadable), "kept unless deleting is asked for");
            assertFalse(Files.exists(readable));
            for (String name : names(folder)) {
                if (name.endsWith(".redacted.hprof")) {
                    assertFalse(contains(Files.readAllBytes(folder.resolve(name)),
                            token.getBytes(StandardCharsets.US_ASCII)), "the token is still there");
                }
            }

            Files.write(folder.resolve("java_pid3.hprof"), dump("ghp_" + alnum(36), true));
            List<DumpFolder.Outcome> all = DumpFolder.redactAll(folder,
                    new DumpFolder.Settings(List.of(), true, Set.of(), true));
            assertEquals(2, all.size(), all.toString());
            assertTrue(all.get(0).deleted(), all.get(0).describe());
            assertTrue(all.get(1).ok(), all.get(1).describe());
            assertFalse(Files.exists(unreadable), "--delete-unredactable left the dump it could not open");
        } finally {
            restore.run();
        }
    }

    /** Takes the right to read {@code file} from its owner; the returned action gives it back. */
    private static Runnable denyReading(Path file) throws IOException {
        java.nio.file.attribute.AclFileAttributeView acl = Files.getFileAttributeView(file,
                java.nio.file.attribute.AclFileAttributeView.class);
        if (acl != null) {
            List<java.nio.file.attribute.AclEntry> original = acl.getAcl();
            List<java.nio.file.attribute.AclEntry> denied = new ArrayList<>();
            denied.add(java.nio.file.attribute.AclEntry.newBuilder()
                    .setType(java.nio.file.attribute.AclEntryType.DENY)
                    .setPrincipal(Files.getOwner(file))
                    .setPermissions(java.nio.file.attribute.AclEntryPermission.READ_DATA).build());
            denied.addAll(original);
            acl.setAcl(denied);
            assumeFalse(Files.isReadable(file), "the file system ignores the deny entry");
            return () -> {
                try {
                    if (Files.exists(file)) {
                        acl.setAcl(original);
                    }
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            };
        }
        Files.setPosixFilePermissions(file,
                java.nio.file.attribute.PosixFilePermissions.fromString("-w-------"));
        assumeFalse(Files.isReadable(file), "root reads every file");
        return () -> { };
    }

    /**
     * A dump is written when the heap has run out, and redacting it needs some: the error ended
     * the thread that watches, and this dump and every later one kept their secrets.
     */
    @Test
    void aJvmWithoutMemoryTriesAgain(@TempDir Path folder) throws Exception {
        int[] opened = {0};
        int[] fails = {2};
        OffHeapSecrets noMemoryAtFirst = () -> {
            if (opened[0]++ < fails[0]) {
                throw new OutOfMemoryError("Java heap space");
            }
            return new OffHeapSecrets.Opened() {
                @Override
                public List<OffHeapSecrets.Needle> needles() {
                    return List.of();
                }

                @Override
                public void close() {
                }
            };
        };
        DumpFolder.Settings settings = new DumpFolder.Settings(List.of(), true, Set.of(), true,
                noMemoryAtFirst);
        List<DumpFolder.Outcome> told = new java.util.concurrent.CopyOnWriteArrayList<>();
        try (DumpFolder.Watch watch = DumpFolder.watch(folder, settings, java.time.Duration.ofHours(1),
                told::add)) {
            Files.write(folder.resolve("java_pid1.hprof"), dump("ghp_" + alnum(36), true));
            assertEquals(0, watch.checkNow());
            assertEquals(0, watch.checkNow());
            assertEquals(0, watch.checkNow());
            assertEquals(1, told.size(), "said once, not at every look");
            assertFalse(told.get(0).deleted(), "the dump is not why");
            assertTrue(told.get(0).describe().contains("tried again"), told.get(0).describe());
            assertEquals(1, watch.checkNow());
            assertTrue(told.get(1).ok(), told.get(1).describe());

            // With no memory for good it is one that cannot be redacted, and goes.
            opened[0] = 0;
            fails[0] = Integer.MAX_VALUE;
            Files.write(folder.resolve("java_pid2.hprof"), dump("ghp_" + alnum(36), true));
            int looks = 1;
            for (watch.checkNow(); watch.checkNow() == 0; looks++) {
                assertTrue(looks < 50, "tried for ever");
            }
            assertTrue(told.getLast().deleted());
            assertFalse(Files.exists(folder.resolve("java_pid2.hprof")));
        }
        // Asked for once, there is no next time.
        Path dump = Files.write(folder.resolve("java_pid3.hprof"), dump("ghp_" + alnum(36), true));
        assertTrue(DumpFolder.redact(dump, settings).deleted());
    }

    /** The watch goes on whatever its listener throws and whatever a look runs into. */
    @Test
    void theWatchOutlivesItsListener(@TempDir Path folder) throws Exception {
        java.util.concurrent.CountDownLatch told = new java.util.concurrent.CountDownLatch(2);
        try (DumpFolder.Watch watch = DumpFolder.watch(folder, DumpFolder.Settings.discovery(Set.of()),
                java.time.Duration.ofMillis(100), outcome -> {
                    told.countDown();
                    throw told.getCount() == 1 ? new IllegalStateException("mine")
                            : new IllegalArgumentException("mine");
                })) {
            assertEquals(0, watch.checkNow());
            for (long left = 1; left >= 0; left--) {
                Files.write(folder.resolve("java_pid" + left + ".hprof"),
                        dump("ghp_" + alnum(36), true));
                long until = System.nanoTime() + 20_000_000_000L;
                while (told.getCount() > left && System.nanoTime() < until) {
                    Thread.sleep(20);
                }
            }
            assertEquals(0, told.getCount());
        }
    }

    /** {@code HeapDumpGzipLevel} packs the dump: it was never taken on, and nobody was told. */
    @Test
    void aPackedDumpIsSaidNotToBeRedacted(@TempDir Path folder) throws Exception {
        byte[] whole = dump("ghp_" + alnum(36), true);
        java.io.ByteArrayOutputStream packed = new java.io.ByteArrayOutputStream();
        try (var gzip = new java.util.zip.GZIPOutputStream(packed)) {
            gzip.write(whole);
        }
        Files.write(folder.resolve("java_pid1.hprof.gz"), packed.toByteArray());
        Files.write(folder.resolve("java_pid2.hprof"), packed.toByteArray());
        List<DumpFolder.Outcome> outcomes = DumpFolder.redactAll(folder,
                DumpFolder.Settings.discovery(Set.of()));
        assertEquals(2, outcomes.size());
        for (DumpFolder.Outcome outcome : outcomes) {
            assertFalse(outcome.ok());
            assertTrue(outcome.describe().contains("packed with gzip"), outcome.describe());
            assertTrue(Files.exists(outcome.original()));
        }
        DumpFolder.Settings strict = new DumpFolder.Settings(List.of(), true, Set.of(), true);
        // Written just now: whoever writes it may not be done, and nothing in it says so.
        for (DumpFolder.Outcome young : DumpFolder.redactAll(folder, strict)) {
            assertFalse(young.deleted());
            assertTrue(young.describe().contains("not deleted yet"), young.describe());
        }
        List<DumpFolder.Outcome> told = new java.util.concurrent.CopyOnWriteArrayList<>();
        try (DumpFolder.Watch watch = DumpFolder.watch(folder, strict,
                java.time.Duration.ofHours(1), told::add)) {
            for (int look = 0; look < 12; look++) {
                assertEquals(0, watch.checkNow());
            }
            assertEquals(List.of(), told);
            for (String name : names(folder)) {
                Files.setLastModifiedTime(folder.resolve(name), java.nio.file.attribute.FileTime
                        .from(java.time.Instant.now().minusSeconds(61)));
            }
            assertEquals(2, watch.checkNow());
            assertTrue(told.size() == 2 && told.stream().allMatch(DumpFolder.Outcome::deleted));
        }
        assertEquals(List.of(), names(folder));
        // Redacted, and packed since: nothing to be done about it, and nothing to be deleted.
        Files.write(folder.resolve("app-20261225T000000Z.redacted.hprof.gz"), packed.toByteArray());
        assertEquals(List.of(), DumpFolder.candidates(folder, name -> true));
        assertEquals(List.of(), DumpFolder.unfinished(folder));
        Files.delete(folder.resolve("app-20261225T000000Z.redacted.hprof.gz"));
        String[][] formats = {{"zip", "504b0304"}, {"zstd", "28b52ffd"}, {"xz", "fd377a585a00"},
            {"lz4", "04224d18"}, {"bzip2", "425a6839"}, {null, "4a415641"}, {null, "1f"}, {null, ""}};
        for (String[] format : formats) {
            assertEquals(format[0], DumpFolder.packedAs(Files.write(folder.resolve("x"),
                    java.util.HexFormat.of().parseHex(format[1]))));
        }
    }

    /** A JVM killed over its dump leaves one without an end, and what is in it stays. */
    @Test
    void aDumpThatIsNeverFinishedIsSaid(@TempDir Path folder) throws Exception {
        byte[] whole = dump("ghp_" + alnum(36), true);
        Path cut = Files.write(folder.resolve("java_pid1.hprof"),
                Arrays.copyOf(whole, whole.length - 9));
        assertEquals(List.of(cut), DumpFolder.unfinished(folder));
        List<DumpFolder.Outcome> told = new java.util.concurrent.CopyOnWriteArrayList<>();
        try (DumpFolder.Watch watch = DumpFolder.watch(folder,
                DumpFolder.Settings.discovery(Set.of()), java.time.Duration.ofSeconds(20),
                told::add)) {
            for (int look = 0; look < 3; look++) {
                watch.checkNow();
            }
            assertEquals(0, told.size(), "it may be being written");
            for (int look = 0; look < 5; look++) {
                watch.checkNow();
            }
            assertEquals(1, told.size());
            assertTrue(told.get(0).describe().contains("not grown for a minute"),
                    told.get(0).describe());
            Files.write(cut, whole);
            watch.checkNow();
            assertEquals(1, watch.checkNow());
            assertTrue(told.get(1).ok(), told.get(1).describe());
        }
        assertEquals(List.of(), DumpFolder.unfinished(folder));
    }

    /** While what to look for cannot be read, a dump waits: a copy with a rotated secret is none. */
    @Test
    void aDumpWaitsForWhatIsToBeLookedFor(@TempDir Path folder) throws Exception {
        boolean[] known = {false};
        List<DumpFolder.Outcome> told = new java.util.concurrent.CopyOnWriteArrayList<>();
        try (DumpFolder.Watch watch = DumpFolder.watch(folder, name -> false, () -> {
            if (!known[0]) {
                throw new IllegalStateException("a secret file cannot be read");
            }
            return DumpFolder.Settings.discovery(Set.of());
        }, java.time.Duration.ofHours(1), told::add)) {
            Files.write(folder.resolve("java_pid1.hprof"), dump("ghp_" + alnum(36), true));
            for (int look = 0; look < 4; look++) {
                assertEquals(0, watch.checkNow());
            }
            assertEquals(1, told.size());
            assertTrue(told.get(0).describe().contains("cannot be read"), told.get(0).describe());
            known[0] = true;
            assertEquals(1, watch.checkNow());
            assertTrue(told.get(1).ok());
        }
    }
}
