package space.seclume.spring;

import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Pattern;

import space.seclume.heapdump.DumpFolder;

/**
 * The dumps this JVM writes on an {@code OutOfMemoryError}, redacted where they
 * land - and the ones a previous run of it left there.
 *
 * <p>With {@code -XX:+HeapDumpOnOutOfMemoryError} the JVM writes everything it
 * holds, every secret included, to {@code -XX:HeapDumpPath} (its working
 * directory if that is not set). The folder is watched: a dump that is
 * finished and has stopped growing is redacted next to itself by
 * {@link DumpFolder} - every credential of a known shape and its copies
 * overwritten - and the original is deleted. A dump from before a restart,
 * which is where most of them are found, goes the same way once the
 * application is up. Nothing is watched when the JVM writes no dumps.
 *
 * <p>{@code HeapDumpPath} naming a file - {@code /dumps/heap.bin} - has HotSpot
 * write the dump under exactly that name ({@code %p} the pid, a second dump
 * {@code .1} appended), whatever its extension: that name is watched in its
 * folder. One that does not exist at the start may become a directory before
 * the error; it is watched as one as well.
 *
 * <p>It runs in the application's own JVM, on a daemon thread, after the
 * error - if the JVM survives it - or at the next start. A JVM that exits on
 * the error ({@code -XX:+ExitOnOutOfMemoryError}) leaves the dump to the next
 * start, or to {@code seclume-heapcheck --watch} beside it.
 */
public final class OomDumpRedaction implements AutoCloseable {

    private static final System.Logger LOG = System.getLogger(OomDumpRedaction.class.getName());

    /** What the JVM was told about dumps. */
    record VmOptions(boolean dumpOnOutOfMemory, String heapDumpPath, boolean packed) {

        VmOptions(boolean dumpOnOutOfMemory, String heapDumpPath) {
            this(dumpOnOutOfMemory, heapDumpPath, false);
        }

        /** This JVM's, or none if it does not say (not HotSpot). */
        static VmOptions current() {
            try {
                com.sun.management.HotSpotDiagnosticMXBean hotSpot = ManagementFactory
                        .getPlatformMXBean(com.sun.management.HotSpotDiagnosticMXBean.class);
                return new VmOptions(
                        Boolean.parseBoolean(hotSpot.getVMOption("HeapDumpOnOutOfMemoryError")
                                .getValue()),
                        hotSpot.getVMOption("HeapDumpPath").getValue(),
                        !"0".equals(hotSpot.getVMOption("HeapDumpGzipLevel").getValue()));
            } catch (RuntimeException | LinkageError notHotSpot) {
                return new VmOptions(false, "");
            }
        }
    }

    /**
     * Where dumps are written: a folder, and the file name in it that
     * {@code HeapDumpPath} gives - or {@code null} for the dumps
     * ({@code .hprof}) under whatever name.
     */
    record Place(Path folder, String name) {

        /** The names this place takes besides {@code .hprof}: the given one, its pid and sequence. */
        Predicate<String> names() {
            if (name == null) {
                return any -> false;
            }
            StringBuilder regex = new StringBuilder();
            for (int i = 0; i < name.length(); i++) {
                char c = name.charAt(i);
                if (c == '%' && i + 1 < name.length() && name.charAt(i + 1) == 'p') {
                    regex.append("[0-9]+");
                    i++;
                } else if (c == '%' && i + 1 < name.length() && name.charAt(i + 1) == '%') {
                    regex.append(Pattern.quote("%"));
                    i++;
                } else {
                    regex.append(Pattern.quote(String.valueOf(c)));
                }
            }
            Pattern pattern = Pattern.compile(regex + "(\\.[0-9]+)?(\\.gz)?");
            return candidate -> pattern.matcher(candidate).matches();
        }

        @Override
        public String toString() {
            return name == null ? folder.toString() : folder.resolve(name).toString();
        }
    }

    private final List<Place> places;
    private final List<DumpFolder.Watch> watches;

    private OomDumpRedaction(List<Place> places, List<DumpFolder.Watch> watches) {
        this.places = List.copyOf(places);
        this.watches = List.copyOf(watches);
    }

    /**
     * Where to look: the folder configured, for dumps under the name this JVM
     * gives them as well, and where this JVM writes them - {@code HeapDumpPath} if it is a directory; the file it names,
     * under that name, otherwise, and the path as a directory too while it
     * does not exist; the working directory if it is empty - or nothing when
     * the JVM writes none.
     */
    static List<Place> places(String configured, VmOptions vm) {
        List<Place> own = own(vm);
        if (configured == null || configured.isBlank()) {
            return own;
        }
        // Beside the JVM's places, not in place of them: a dump nobody moved, or moved under a
        // name without .hprof, kept its secrets.
        Path folder = Path.of(configured.trim());
        List<Place> places = new ArrayList<>();
        for (Place place : own) {
            if (place.name() != null) {
                places.add(new Place(folder, place.name()));
            }
        }
        if (places.isEmpty()) {
            places.add(new Place(folder, null));
        }
        for (Place place : own) {
            if (!same(place.folder(), folder)) {
                places.add(place);
            }
        }
        return places;
    }

    private static boolean same(Path one, Path other) {
        return one.toAbsolutePath().normalize().equals(other.toAbsolutePath().normalize());
    }

    /** Where this JVM writes its dumps; nothing when it writes none. */
    private static List<Place> own(VmOptions vm) {
        String path = vm.heapDumpPath() == null ? "" : vm.heapDumpPath().trim();
        if (!vm.dumpOnOutOfMemory()) {
            return List.of();
        }
        if (path.isEmpty()) {
            return List.of(new Place(Path.of(System.getProperty("user.dir")), null));
        }
        Path named = Path.of(path).toAbsolutePath();
        if (Files.isDirectory(named)) {
            return List.of(new Place(named, null));
        }
        List<Place> places = new ArrayList<>();
        if (named.getParent() != null) {
            places.add(new Place(named.getParent(), named.getFileName().toString()));
        }
        if (!Files.exists(named)) {
            places.add(new Place(named, null));   // a directory made before the error
        }
        return places;
    }

    /**
     * What keeps the dumps of a JVM like {@code vm} from being redacted, or {@code null}. Said
     * at the start: after an OutOfMemoryError it is too late to change it.
     */
    static String unredactable(VmOptions vm) {
        return vm.dumpOnOutOfMemory() && vm.packed()
                ? "-XX:HeapDumpGzipLevel packs the dumps of this JVM, and a packed one is not "
                        + "redacted: its secrets stay in it. Set it to 0" : null;
    }

    /** Starts watching {@code folder} - or nothing, if it is {@code null}. */
    static OomDumpRedaction start(Path folder, Set<String> ignore, Duration interval) {
        return start(folder == null ? List.of() : List.of(new Place(folder, null)), ignore,
                interval, null);
    }

    /** Starts watching every place, with the application's own secrets looked for too, off the heap. */
    static OomDumpRedaction start(List<Place> places, Set<String> ignore, Duration interval,
            space.seclume.heapdump.OffHeapSecrets secrets) {
        if (places.isEmpty()) {
            return new OomDumpRedaction(List.of(), List.of());
        }
        DumpFolder.Settings settings = DumpFolder.Settings.discovery(ignore).with(secrets);
        List<DumpFolder.Watch> watches = new ArrayList<>();
        for (Place place : places) {
            watches.add(DumpFolder.watch(place.folder(), place.names(), settings, interval,
                    outcome -> {
                        if (outcome.ok()) {
                            LOG.log(System.Logger.Level.INFO, "seclume: " + outcome.describe());
                        } else {
                            LOG.log(System.Logger.Level.WARNING, "seclume: " + outcome.describe());
                        }
                    }));
        }
        LOG.log(System.Logger.Level.INFO, "seclume: heap dumps written to " + String.join(" and ",
                places.stream().map(Place::toString).toList())
                + " are redacted once they are written");
        return new OomDumpRedaction(places, watches);
    }

    /** The first folder watched, or {@code null}. */
    public Path folder() {
        return places.isEmpty() ? null : places.get(0).folder();
    }

    /** Every place watched. */
    List<Place> places() {
        return places;
    }

    /** For tests: look now. */
    int checkNow() {
        int taken = 0;
        for (DumpFolder.Watch watch : watches) {
            taken += watch.checkNow();
        }
        return taken;
    }

    @Override
    public void close() {
        watches.forEach(DumpFolder.Watch::close);
    }
}
