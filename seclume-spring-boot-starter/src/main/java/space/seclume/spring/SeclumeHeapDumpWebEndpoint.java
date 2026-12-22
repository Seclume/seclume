package space.seclume.spring;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.springframework.boot.actuate.management.HeapDumpWebEndpoint;

import space.seclume.heapdump.Discovery;
import space.seclume.heapdump.Redactor;

/**
 * {@code /actuator/heapdump} that serves a redacted copy, never the dump
 * itself.
 *
 * <p>Spring Boot's endpoint hands out the whole heap: every credential the
 * application holds, to whoever may call the endpoint, as a file that then
 * lives on in a ticket or a laptop. This one takes the dump the same way,
 * redacts it with {@link Redactor} - every credential of a known shape and
 * its copies and parts elsewhere overwritten, the {@code String} hashes of
 * what went cleared, the copy searched again - and serves the copy. The
 * dump itself is deleted before the response starts.
 *
 * <p>It fails closed: if the copy cannot be made clean - the check still
 * finds something, the dump's structure cannot be read (OpenJ9 writes no
 * HPROF) - the response is 500 and nothing is served. Only shapes are looked
 * for; the secrets themselves are not known here, and would not be put on
 * this heap to look for them. A credential of no known shape is not touched.
 *
 * <p>The dump is taken into a directory of this user's under the temporary
 * one ({@link HeapDumpDirectory}), not beside other files there. What a
 * redaction left when the JVM stopped in the middle of it - the dump and its
 * partial copy - is deleted when the context closes, or at the next start.
 */
public class SeclumeHeapDumpWebEndpoint extends HeapDumpWebEndpoint implements AutoCloseable {

    private static final System.Logger LOG =
            System.getLogger(SeclumeHeapDumpWebEndpoint.class.getName());

    private final Set<String> ignore;
    private final Source source;
    private final space.seclume.heapdump.OffHeapSecrets secrets;
    private final HeapDumpDirectory directory;

    /** Where the dump comes from, if not from the JVM: a test's file, whatever {@code live} asks. */
    @FunctionalInterface
    interface Source {
        File dump() throws IOException, InterruptedException;
    }

    /**
     * @param ignore detectors to leave out, as {@code seclume-heapcheck
     *               --ignore} takes them
     */
    public SeclumeHeapDumpWebEndpoint(Set<String> ignore) {
        this(ignore, null, null);
    }

    /**
     * @param secrets the application's own secrets, looked for as well without
     *                a copy on the heap ({@link RedactionSecrets}), or {@code null}
     */
    public SeclumeHeapDumpWebEndpoint(Set<String> ignore,
            space.seclume.heapdump.OffHeapSecrets secrets) {
        this(ignore, null, secrets);
    }

    /** With the dump taken by {@code source} rather than by the JVM - for tests. */
    SeclumeHeapDumpWebEndpoint(Set<String> ignore, Source source) {
        this(ignore, source, null);
    }

    SeclumeHeapDumpWebEndpoint(Set<String> ignore, Source source,
            space.seclume.heapdump.OffHeapSecrets secrets) {
        this(ignore, source, secrets, HeapDumpDirectory.forThisUser());
    }

    SeclumeHeapDumpWebEndpoint(Set<String> ignore, Source source,
            space.seclume.heapdump.OffHeapSecrets secrets, HeapDumpDirectory directory) {
        for (String id : ignore) {
            if (!Discovery.ids().contains(id)) {
                throw new IllegalArgumentException("seclume.heapdump.ignore: no detector '" + id
                        + "' - known are " + String.join(", ", Discovery.ids()));
            }
        }
        this.ignore = Set.copyOf(ignore);
        this.source = source;
        this.secrets = secrets;
        this.directory = directory;
        try {
            directory.sweep();
        } catch (IOException | RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "seclume: what a stopped JVM left in "
                    + directory.base() + " while it redacted a heap dump could not be "
                    + "removed - " + e.getMessage());
        }
    }

    @Override
    protected HeapDumper createHeapDumper() throws HeapDumperUnavailableException {
        if (source != null) {
            return live -> redacted(source.dump().toPath());
        }
        com.sun.management.HotSpotDiagnosticMXBean hotSpot;
        try {
            hotSpot = java.lang.management.ManagementFactory.getPlatformMXBean(
                    com.sun.management.HotSpotDiagnosticMXBean.class);
        } catch (RuntimeException | LinkageError notHotSpot) {
            hotSpot = null;
        }
        if (hotSpot == null) {
            // Only HotSpot writes HPROF, the one kind of dump that can be redacted.
            throw new HeapDumperUnavailableException("seclume redacts HPROF heap dumps, "
                    + "which this JVM does not write", null);
        }
        com.sun.management.HotSpotDiagnosticMXBean jvm = hotSpot;
        return live -> {
            Path dump = directory.run().resolve(HeapDumpDirectory.RAW
                    + java.util.UUID.randomUUID() + ".hprof");
            try {
                jvm.dumpHeap(dump.toString(), live == null || live);
            } catch (IOException | RuntimeException e) {
                Files.deleteIfExists(dump);
                throw e;
            }
            return redacted(dump);
        };
    }

    /**
     * Deletes the files of a redaction still running - it fails on that, and
     * nothing is served - so that a shutdown leaves no dump behind.
     */
    @Override
    public void close() {
        directory.close();
    }

    /** The redacted copy of {@code dump}, which is deleted whatever happens. */
    File redacted(Path dump) throws IOException {
        Path out = null;
        try {
            Path beside = dump.toAbsolutePath().getParent();
            out = Files.createTempFile(beside, HeapDumpDirectory.REDACTED, ".hprof");
            Files.delete(out);                    // Redactor makes it, owner-only
            Redactor.Report report = Redactor.redact(dump, out, List.of(), secrets, true,
                    ignore);
            LOG.log(System.Logger.Level.INFO, () -> "seclume: heap dump redacted - "
                    + report.regions() + " place(s) overwritten"
                    + (report.discovered() == null || report.discovered().clean() ? ""
                            : " (" + new TreeSet<>(report.discovered().valuesByDetector()
                                    .keySet()) + ")")
                    + ", " + report.stringHashes() + " String hash(es) cleared");
            File served = out.toFile();
            out = null;
            return served;
        } catch (Redactor.Incomplete incomplete) {
            LOG.log(System.Logger.Level.WARNING, "seclume: heap dump not served - "
                    + incomplete.getMessage());
            throw incomplete;
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "seclume: heap dump not served - " + e);
            throw new IOException("the heap dump could not be redacted", e);
        } catch (IOException e) {
            LOG.log(System.Logger.Level.WARNING, "seclume: heap dump not served - " + e);
            throw e;
        } finally {
            Files.deleteIfExists(dump);
            if (out != null) {
                Files.deleteIfExists(out);
            }
        }
    }
}
