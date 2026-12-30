package space.seclume.heapcheck;

import space.seclume.heapdump.Attribution;
import space.seclume.heapdump.Discovery;
import space.seclume.heapdump.DumpFolder;
import space.seclume.heapdump.Recordings;
import space.seclume.heapdump.Redactor;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest; // seclume-allow: the checksum of a dump - no secret
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat; // seclume-allow: the checksum of a dump, as hex - no secret
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import space.seclume.tck.HeapDumpScanner;

/**
 * Proves for <b>any</b> running Java process whether a secret is in its heap.
 *
 * <pre>{@code
 * java -jar seclume-heapcheck.jar --pid 4711 --secret-file /run/secrets/db
 * java -jar seclume-heapcheck.jar --dump app.hprof --secret-dir /run/secrets/app \
 *         --report heapcheck.md --report heapcheck.json
 * }</pre>
 *
 * <p>This works on applications that have never heard of this library, and that
 * is the point: the problem it is about - the database password sitting in the
 * heap, and therefore in every heap dump that goes to a vendor's support - is
 * widely known and almost never <b>shown</b>. A number on a slide convinces
 * nobody; the byte offset in your own process does.
 *
 * <p>What it does: attaches to the process, asks it for a heap dump, searches
 * that dump for the secret in every encoding it could be in, prints what it
 * found, and deletes the dump again. The dump is the most dangerous file on the
 * machine while it exists, so it exists for as short a time as possible and in
 * a place only this user can read.
 *
 * <p>For an audit it checks several secrets at once - {@code --secret-file}
 * again and again, or {@code --secret-dir} for a mounted Kubernetes secret -
 * in a dump it takes itself or one that exists already ({@code --dump}, say
 * the one {@code -XX:+HeapDumpOnOutOfMemoryError} wrote), and writes what it
 * found as a report ({@code --report}: SARIF for {@code .sarif} or {@code .sarif.json},
 * JSON for {@code .json}, one HTML page for {@code .html}, Markdown otherwise) that names secrets only by their files.
 *
 * <p><b>The secret is never a command-line argument.</b> Arguments are visible
 * to every process on the machine - {@code ps} shows them, and on Linux so does
 * {@code /proc}. It comes from a file, and that file is the one the application
 * itself reads.
 */
public final class HeapCheck {

    /** For the names of dumps a process writes where others may look. */
    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

    private HeapCheck() {
    }

    /**
     * What the command line asked for.
     *
     * @param discover whether to look for credentials of known shapes as well
     *                 as - or instead of - the named ones
     * @param ignore   detectors to leave out of the discovery
     * @param attribute whether to work out what holds each raw finding -
     *                 three more passes over the dump, on by default
     * @param redact   where to write a copy of the dump with every secret found
     *                 overwritten, or {@code null}
     * @param dumpDir  where the process writes its dump, as the process sees the
     *                 file system; {@code null} for the temporary directory
     * @param inTarget whether the paths given are in the <b>process's</b> file
     *                 system - this check runs beside it, in a container of its
     *                 own ({@code kubectl debug --target}) - and are reached
     *                 through {@code /proc/<pid>/root}
     */
    record Options(String pid, Path dumpFile, List<Path> secretFiles, List<Path> reports,
                   Path keep, boolean discover, Set<String> ignore, boolean attribute,
                   Path redact, Path dumpDir, boolean inTarget) {

        Options(String pid, Path dumpFile, List<Path> secretFiles, List<Path> reports,
                Path keep, boolean discover, Set<String> ignore, boolean attribute,
                Path redact) {
            this(pid, dumpFile, secretFiles, reports, keep, discover, ignore, attribute, redact,
                    null, false);
        }

        /**
         * Where a path of the process's file system is from here: under
         * {@code /proc/<pid>/root}, with every link on the way resolved inside
         * that root - see {@link #inRoot}.
         */
        Path local(Path path) {
            if (!inTarget) {
                return path;
            }
            Path absolute = path.isAbsolute() ? path : Path.of("/").resolve(path);
            return inRoot(Path.of("/proc", pid, "root"), absolute.getRoot().relativize(absolute));
        }

        Options(String pid, Path dumpFile, List<Path> secretFiles, List<Path> reports,
                Path keep) {
            this(pid, dumpFile, secretFiles, reports, keep, false, Set.of(), true, null);
        }

        Options(String pid, Path dumpFile, List<Path> secretFiles, List<Path> reports,
                Path keep, boolean discover, Set<String> ignore) {
            this(pid, dumpFile, secretFiles, reports, keep, discover, ignore, true, null);
        }

        Options(String pid, Path dumpFile, List<Path> secretFiles, List<Path> reports,
                Path keep, boolean discover, Set<String> ignore, boolean attribute) {
            this(pid, dumpFile, secretFiles, reports, keep, discover, ignore, attribute, null);
        }
    }

    public static void main(String[] arguments) {
        String pid = null;
        Path dumpFile = null;
        Path keep = null;
        List<Path> secretFiles = new ArrayList<>();
        List<Path> reports = new ArrayList<>();
        boolean discover = false;
        boolean attribute = true;
        Path redact = null;
        Path dumpDir = null;
        boolean inTarget = false;
        List<Path> secretDirs = new ArrayList<>();
        Path redactDir = null;
        Path watch = null;
        java.time.Duration interval = java.time.Duration.ofSeconds(10);
        boolean deleteUnredactable = false;
        Set<String> ignore = new LinkedHashSet<>();
        for (int i = 0; i < arguments.length; i++) {
            switch (arguments[i]) {
                case "--discover" -> discover = true;
                case "--no-attribution" -> attribute = false;
                case "--redact" -> redact = Path.of(next(arguments, ++i, "--redact"));
                case "--ignore" -> ignore.add(next(arguments, ++i, "--ignore"));
                case "--list-detectors" -> {
                    System.out.print(Discovery.describe());
                    System.exit(0);
                }
                case "--pid" -> pid = next(arguments, ++i, "--pid");
                case "--dump" -> dumpFile = Path.of(next(arguments, ++i, "--dump"));
                case "--secret-file" -> secretFiles.add(Path.of(next(arguments, ++i,
                        "--secret-file")));
                case "--secret-dir" -> secretDirs.add(Path.of(next(arguments, ++i,
                        "--secret-dir")));
                case "--dump-dir" -> dumpDir = Path.of(next(arguments, ++i, "--dump-dir"));
                case "--in-target" -> inTarget = true;
                case "--redact-dir" -> redactDir = Path.of(next(arguments, ++i, "--redact-dir"));
                case "--watch" -> watch = Path.of(next(arguments, ++i, "--watch"));
                case "--interval" -> interval = seconds(next(arguments, ++i, "--interval"));
                case "--delete-unredactable" -> deleteUnredactable = true;
                case "--report" -> reports.add(Path.of(next(arguments, ++i, "--report")));
                case "--keep-dump" -> keep = Path.of(next(arguments, ++i, "--keep-dump"));
                // Somebody typing this is one keystroke from putting a password
                // where every process on the machine can read it. Saying
                // "unknown option" would be true and useless.
                case "--secret", "--password" -> {
                    System.err.println(arguments[i] + " does not exist, and on purpose: a "
                            + "secret as an argument is visible to every process on this "
                            + "machine. Put it in a file and pass --secret-file <path>.");
                    System.exit(2);
                }
                default -> {
                    System.err.println("unknown option " + arguments[i]);
                    usage();
                    System.exit(2);
                }
            }
        }
        if (!ignore.isEmpty() && !discover) {
            System.err.println("--ignore leaves a detector out of --discover, which was not "
                    + "asked for");
            System.exit(2);
            return;
        }
        for (String id : ignore) {
            if (!Discovery.ids().contains(id)) {
                System.err.println("--ignore " + id + ": no such detector - known are "
                        + String.join(", ", Discovery.ids()));
                System.exit(2);
                return;
            }
        }
        if (inTarget && !Files.isDirectory(Path.of("/proc/self/root"))) {
            System.err.println("--in-target reads the process's files through "
                    + "/proc/<pid>/root, which this operating system does not have - it is "
                    + "for a container beside the process on Linux (kubectl debug --target)");
            System.exit(2);
            return;
        }
        if (inTarget && (pid == null || keep != null)) {
            System.err.println("--in-target is for a process this check runs beside, given "
                    + "by --pid; its dump stays where the process is and is deleted there, "
                    + "so --keep-dump does not go with it");
            System.exit(2);
            return;
        }
        if (dumpDir != null && (pid == null || !dumpDir.isAbsolute())) {
            System.err.println("--dump-dir is where a process given by --pid writes its dump, "
                    + "an absolute path: the process resolves a relative one against its own "
                    + "working directory");
            System.exit(2);
            return;
        }
        if (redactDir != null || watch != null) {
            if (pid != null || dumpFile != null || redact != null || keep != null
                    || !reports.isEmpty() || inTarget || dumpDir != null
                    || (redactDir != null && watch != null)) {
                System.err.println("--redact-dir and --watch redact the dumps in a folder: "
                        + "one of the two, with --secret-file, --secret-dir, --discover and "
                        + "--ignore - not with a process, a dump or a report");
                System.exit(2);
                return;
            }
            try {
                for (Path dir : secretDirs) {
                    secretFiles.addAll(directory(dir, false));
                }
            } catch (IllegalArgumentException unusable) {
                System.err.println(unusable.getMessage());
                System.exit(2);
                return;
            }
            if (secretFiles.isEmpty() && !discover) {
                System.err.println("nothing to redact: name a secret or --discover");
                System.exit(2);
                return;
            }
            System.exit(folder(redactDir != null ? redactDir : watch, watch != null, interval,
                    secretFiles, discover, Set.copyOf(ignore), deleteUnredactable));
            return;
        }
        if (deleteUnredactable) {
            System.err.println("--delete-unredactable goes with --redact-dir or --watch");
            System.exit(2);
            return;
        }
        Options mapping = new Options(pid, null, List.of(), List.of(), null, false, Set.of(),
                true, null, null, inTarget);
        try {
            for (Path dir : secretDirs) {
                for (Path file : directory(mapping.local(dir), inTarget)) {
                    secretFiles.add(dir.resolve(file.getFileName().toString()));
                }
            }
        } catch (IllegalArgumentException unusable) {
            System.err.println(unusable.getMessage());
            System.exit(2);
            return;
        }
        // A recording names its own secrets - its environment, properties and arguments.
        if ((pid == null) == (dumpFile == null)
                || (secretFiles.isEmpty() && !discover && !recording(dumpFile))) {
            if (pid != null && dumpFile != null) {
                System.err.println("--pid and --dump both given - one of them, please: a "
                        + "process to dump, or a dump that exists");
            }
            usage();
            System.exit(2);
            return;
        }
        if (dumpFile != null && keep != null) {
            System.err.println("--keep-dump is for a dump this tool takes; --dump is kept "
                    + "anyway");
            System.exit(2);
            return;
        }
        // The JVM writes its dump itself and refuses a path that is taken, so
        // the file there was deleted first - whatever it was. Refused instead,
        // as --redact refuses.
        if (keep != null && Files.exists(keep, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            System.err.println("--keep-dump " + keep + ": the file exists, and a dump "
                    + "does not replace one");
            System.exit(2);
            return;
        }
        if (redact != null && Files.exists(redact)) {
            System.err.println("--redact " + redact + ": the file exists, and a redaction "
                    + "does not overwrite one");
            System.exit(2);
            return;
        }
        System.exit(run(new Options(pid, dumpFile, secretFiles, reports, keep, discover,
                Set.copyOf(ignore), attribute, redact, dumpDir, inTarget)));
    }

    /** Whether {@code file} is a Flight Recorder recording; no when it cannot be read. */
    private static boolean recording(Path file) {
        try {
            return file != null && Files.isRegularFile(file) && Recordings.isRecording(file);
        } catch (IOException unreadable) {
            return false;
        }
    }

    /** {@code 30s}, {@code 5m}, {@code 1h} or plain seconds. */
    static java.time.Duration seconds(String text) {
        String value = text.trim().toLowerCase(java.util.Locale.ROOT);
        long unit = 1;
        if (value.endsWith("s")) {
            value = value.substring(0, value.length() - 1);
        } else if (value.endsWith("m")) {
            unit = 60;
            value = value.substring(0, value.length() - 1);
        } else if (value.endsWith("h")) {
            unit = 3600;
            value = value.substring(0, value.length() - 1);
        }
        try {
            long amount = Long.parseLong(value);
            if (amount > 0) {
                return java.time.Duration.ofSeconds(Math.multiplyExact(amount, unit));
            }
        } catch (NumberFormatException | ArithmeticException notADuration) {
            // said below, with what was given
        }
        System.err.println("--interval " + text + ": a duration such as 10s, 5m or 1h");
        System.exit(2);
        return java.time.Duration.ZERO;
    }

    /**
     * Reads the files' secrets and adds those not known yet, so that a rotated one is looked
     * for beside its predecessor. False when a file could not be read.
     */
    private static boolean readInto(List<Secret> secrets, List<Path> files) {
        boolean all = true;
        for (Path file : files) {
            Secret secret = Secret.read(file, file);
            if (secret == null) {
                all = false;
            } else if (secrets.stream().noneMatch(known -> known.source().equals(secret.source())
                    && java.util.Objects.equals(known.text(), secret.text())
                    && java.util.Arrays.equals(known.bytes(), secret.bytes()))) {
                secrets.add(secret);
            }
        }
        return all;
    }

    private static List<Redactor.Needle> needles(List<Secret> secrets) {
        List<Redactor.Needle> needles = new ArrayList<>();
        for (Secret secret : secrets) {
            needles.add(secret.binary() ? Redactor.Needle.bytes(secret.source(), secret.bytes())
                    : Redactor.Needle.text(secret.source(), secret.text()));
        }
        return needles;
    }

    /**
     * The dumps in {@code folder}, redacted where they lie: once, or - with
     * {@code watch} - every dump that is finished there from now on, until the
     * process is stopped. 0 when every dump taken was redacted, 2 otherwise.
     */
    static int folder(Path folder, boolean watch, java.time.Duration interval,
            List<Path> secretFiles, boolean discover, Set<String> ignore,
            boolean deleteUnredactable) {
        if (!Files.isDirectory(folder)) {
            System.err.println("no folder at " + folder);
            return 2;
        }
        List<Secret> secrets = new ArrayList<>();
        if (!readInto(secrets, secretFiles)) {
            return 2;
        }
        DumpFolder.Settings settings = new DumpFolder.Settings(needles(secrets), discover,
                ignore, deleteUnredactable);
        if (watch) {
            System.out.println("watching " + folder + " every " + interval.toSeconds()
                    + "s: a finished heap dump or recording is redacted next to itself "
                    + "and deleted");
            // Read again for every dump: a secret is rotated while this runs, and the dump of
            // that hour may hold the old one, the new one or both. While a file cannot be read
            // the dump waits: looked for as it was, a secret that had been rotated stayed in the
            // copy, and the original was deleted.
            DumpFolder.Watch watching = DumpFolder.watch(folder, name -> false, () -> {
                if (!readInto(secrets, secretFiles)) {
                    throw new IllegalStateException("a secret file cannot be read");
                }
                return new DumpFolder.Settings(needles(secrets), discover, ignore,
                        deleteUnredactable);
            }, interval,
                    outcome -> (outcome.ok() ? System.out : System.err)
                            .println(outcome.describe()));
            Runtime.getRuntime().addShutdownHook(new Thread(watching::close));
            try {
                Thread.currentThread().join();       // until the process is stopped
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return 0;
        }
        try {
            List<DumpFolder.Outcome> outcomes = DumpFolder.redactAll(folder, settings);
            if (outcomes.isEmpty()) {
                System.out.println("no finished heap dump or recording in " + folder);
            }
            boolean failed = false;
            for (Path unfinished : DumpFolder.unfinished(folder)) {
                System.err.println(unfinished + " NOT redacted - it has no end: it is being "
                        + "written, or what wrote it was stopped. It is kept, with its secrets");
                failed = true;
            }
            for (DumpFolder.Outcome outcome : outcomes) {
                (outcome.ok() ? System.out : System.err).println(outcome.describe());
                failed |= !outcome.ok();
            }
            return failed ? 2 : 0;
        } catch (IOException e) {
            System.err.println("could not read " + folder + " - " + e.getMessage());
            return 2;
        }
    }

    /** The one-process, one-secret check, as it always was. */
    static int run(String pid, Path secretFile, Path keep) {
        return run(new Options(pid, null, List.of(secretFile), List.of(), keep));
    }

    /** Links followed at most, as the kernel does before it gives up (ELOOP). */
    private static final int MAX_LINKS = 40;

    /**
     * {@code inside} under {@code root}, resolved as the process sees it.
     *
     * <p>Through {@code /proc/<pid>/root} the kernel goes on from a link's
     * target in this file system, not in the process's: an absolute link the
     * process placed - a dump at {@code /tmp/d.hprof -> /etc/shadow} - would
     * have this check read, and delete, a file of the host. So each link on
     * the way is read here and resolved inside {@code root}: an absolute
     * target from {@code root}, and {@code ..} never above it - what
     * {@code openat2(RESOLVE_IN_ROOT)} does. A component that does not exist
     * yet (the dump before the JVM writes it) ends the resolution; the rest
     * is taken as it stands.
     */
    static Path inRoot(Path root, Path inside) {
        java.util.ArrayDeque<String> todo = new java.util.ArrayDeque<>();
        for (Path name : inside) {
            todo.addLast(name.toString());
        }
        List<String> done = new ArrayList<>();
        int links = 0;
        while (!todo.isEmpty()) {
            String name = todo.pollFirst();
            if (name.isEmpty() || name.equals(".")) {
                continue;
            }
            if (name.equals("..")) {
                if (!done.isEmpty()) {
                    done.remove(done.size() - 1);
                }
                continue;
            }
            Path candidate = join(root, done).resolve(name);
            if (!Files.isSymbolicLink(candidate)) {
                done.add(name);
                if (!Files.exists(candidate, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                    done.addAll(todo);
                    break;
                }
                continue;
            }
            if (++links > MAX_LINKS) {
                throw new IllegalArgumentException("more than " + MAX_LINKS + " links on the "
                        + "way to " + inside + " in the process's file system");
            }
            Path target;
            try {
                target = Files.readSymbolicLink(candidate);
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
            if (target.isAbsolute() || target.toString().startsWith("/")) {
                done.clear();
            }
            List<String> parts = new ArrayList<>();
            for (Path part : target) {
                parts.add(part.toString());
            }
            for (int i = parts.size() - 1; i >= 0; i--) {
                todo.addFirst(parts.get(i));
            }
        }
        return join(root, done);
    }

    private static Path join(Path root, List<String> names) {
        Path joined = root;
        for (String name : names) {
            joined = joined.resolve(name);
        }
        return joined;
    }

    static int run(Options options) {
        // --in-target: the process's files opened by the kernel inside its
        // root, never by a path walked here first - see RootedFiles.
        RootedFiles rooted = null;
        if (options.inTarget()) {
            try {
                rooted = RootedFiles.of(options.pid());
            } catch (IOException e) {
                System.err.println("cannot open the file system of process " + options.pid()
                        + " - " + e.getMessage());
                // Not dumpable - seclume's default from the first secret - the kernel shows
                // another process of the user neither /proc/<pid>/root nor its namespaces.
                System.err.println("an application on seclume is closed to other processes of "
                        + "its user from its first secret: run this as root (or with "
                        + "CAP_SYS_PTRACE), start the application with -Dseclume.dumpable=true "
                        + "for the check, or check a dump it wrote itself with --dump");
                return 2;
            }
        }
        try {
            return run(options, rooted);
        } finally {
            if (rooted != null) {
                rooted.close();
            }
        }
    }

    private static int run(Options options, RootedFiles rooted) {
        List<Secret> secrets = new ArrayList<>();
        for (Path file : options.secretFiles()) {
            Path from;
            try {
                from = rooted != null ? rooted.open(file) : options.local(file);
            } catch (IOException e) {
                System.err.println("cannot read " + file + " - " + e.getMessage());
                return 2;
            }
            if (from == null) {
                System.err.println("cannot read " + file + " - it is not there in the file "
                        + "system of process " + options.pid());
                return 2;
            }
            Secret secret = Secret.read(file, from);
            if (secret == null) {
                return 2;
            }
            secrets.add(secret);
        }

        boolean takesDump = options.dumpFile() == null;
        Path dump = null;
        Path pendingDump = null;
        PendingDump pending = null;
        PinnedFile pinned = null;
        Path named = null;          // the dump's name here; dump is what it is read by
        boolean notShared = false;
        try {
            AuditReport.Target target;
            if (takesDump) {
                // The name as the process writes it, and the file as it is
                // read here - the same file, unless the process is in another
                // container.
                Path writtenAs;
                if (options.keep() != null) {
                    writtenAs = options.keep();
                } else if (options.dumpDir() != null || options.inTarget()) {
                    Path directory = options.dumpDir() != null ? options.dumpDir()
                            : Path.of("/tmp");
                    byte[] random = new byte[8];
                    RANDOM.nextBytes(random);
                    // seclume-allow: a random file name - no secret
                    writtenAs = directory.resolve("seclume-heapcheck-" + HexFormat.of()
                            .formatHex(random) + ".hprof");
                } else {
                    writtenAs = Files.createTempFile("seclume-heapcheck-", ".hprof");
                }
                FileSystemSight sight = options.inTarget() || options.keep() != null
                        || options.dumpDir() != null ? FileSystemSight.SAME
                        : fileSystemOf(options.pid());
                if (sight != FileSystemSight.SAME) {
                    // The process writes the dump into its own temporary directory: it
                    // would not be found here, the check would fail - and the dump,
                    // with everything the process holds, would stay there. (With
                    // --dump-dir or --keep-dump the path may be a volume both share.)
                    // Where that cannot be told, it is not assumed away.
                    Files.deleteIfExists(writtenAs);
                    System.err.println("process " + options.pid() + (sight == FileSystemSight.OTHER
                            ? " sees another file system than this check (another container)"
                            : " may see another file system than this check - its mount "
                            + "namespace cannot be read here")
                            + ": its dump would be written there and not be found here. Run "
                            + "with --in-target, which reads it through /proc/" + options.pid()
                            + "/root and deletes it there, or with a --dump-dir both share");
                    return 2;
                }
                pendingDump = writtenAs;
                if (!options.inTarget() && options.keep() == null) {
                    // What a check that was killed outright left behind.
                    Path writtenHere = options.local(writtenAs).getParent();
                    if (writtenHere != null) {
                        PendingDump.sweep(writtenHere,
                                Instant.now().minus(PendingDump.ABANDONED));
                    }
                }
                // The JVM insists on writing the dump itself.
                if (rooted != null) {
                    RootedFiles in = rooted;
                    pending = PendingDump.arm(writtenAs.toString(), () -> {
                        in.delete(writtenAs);
                        return !in.exists(writtenAs);
                    });
                    rooted.delete(writtenAs);
                } else {
                    dump = options.local(writtenAs);
                    Path here = dump;
                    if (options.keep() == null) {
                        pending = PendingDump.arm(here.toString(), () -> {
                            Files.deleteIfExists(here);
                            return !Files.exists(here, java.nio.file.LinkOption.NOFOLLOW_LINKS);
                        });
                    }
                    Files.deleteIfExists(dump);
                }
                System.out.println("asking process " + options.pid() + " for a heap dump ...");
                ProcessHeap.Jvm jvm;
                try {
                    jvm = ProcessHeap.dump(options.pid(), writtenAs);
                } finally {
                    if (pending != null) {
                        pending.dumped();
                    }
                }
                target = new AuditReport.Target(options.pid(), jvm, null);
                if (rooted != null) {
                    dump = rooted.open(writtenAs);
                    if (dump == null) {
                        System.err.println("process " + options.pid() + " wrote no dump at "
                                + writtenAs + " in its file system; nothing was checked");
                        return 2;
                    }
                    // Read by its descriptor from here on: the name can go at once,
                    // and nothing is left under it if this check is killed.
                    rooted.delete(writtenAs);
                }
                if (options.dumpDir() != null
                        && !Files.exists(dump, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                    // --dump-dir names a directory both are meant to share; one
                    // that is not shared left the dump in the process's file
                    // system, and "could not check ... NoSuchFile" said nothing
                    // of where it went.
                    System.err.println(notSharedMessage(options.pid(), writtenAs, dump));
                    notShared = true;
                    return 2;
                }
            } else {
                dump = options.dumpFile();
                if (!Files.isRegularFile(dump)) {
                    System.err.println("no heap dump at " + dump);
                    return 2;
                }
                target = new AuditReport.Target(null, null, dump.toString());
            }
            // The process owns its dump and can put a link, a FIFO or another
            // file in its place at any time: opened once, checked on what was
            // opened, and every reader reads that. (Opened in the process's
            // root, it is pinned already - see RootedFiles.)
            long size;
            if (rooted == null) {
                try {
                    pinned = PinnedFile.of(dump);
                } catch (PinnedFile.NotARegularFile swapped) {
                    System.err.println(swapped.getMessage());
                    return 2;
                }
                named = dump;
                dump = pinned.reader();
                size = pinned.size();
                if (takesDump && options.keep() == null && pinned.byDescriptor()) {
                    // Read by its descriptor from here on: the name can go at once,
                    // and nothing is left under it if this check is killed.
                    deleteQuietly(named);
                }
            } else {
                size = Files.size(dump);
            }
            String packed;
            boolean whole;
            try (FileChannel open = FileChannel.open(dump)) {
                packed = DumpFolder.packedAs(open);
                whole = DumpFolder.complete(open);
            }
            if (packed != null) {
                // Searched as it is, it holds nothing anybody looks for, and that was exit 0.
                System.err.println((named == null ? dump : named) + " is packed with " + packed
                        + " - unpack it first: nothing is found in a packed file");
                return 2;
            }
            // A recording holds the environment, the system properties and the
            // command line: what is named secret there is looked for as well.
            boolean recording = !takesDump && Recordings.isRecording(dump);
            if (recording ? !Recordings.complete(dump) : !whole) {
                // Half of one, or something else altogether: that nothing is found in it says
                // nothing, and was exit 0.
                System.err.println((named == null ? dump : named) + " is no finished "
                        + (recording ? "recording" : "heap dump or recording")
                        + " - it is empty, cut off or something else, and was not searched");
                return 2;
            }
            List<Secret> recorded = new ArrayList<>();
            List<String> notLookedFor = new ArrayList<>();
            if (recording) {
                // The names are the recorded process's: a recording from elsewhere
                // may carry escape sequences in them, which redrew the terminal.
                Recordings.secretSettings(dump).forEach((label, value) -> recorded.add(
                        new Secret(space.seclume.internal.ServerText.printable(label)
                                + " (in the recording)", value.strip(), null)));
                for (String label : Recordings.notLookedFor(dump)) {
                    notLookedFor.add(space.seclume.internal.ServerText.printable(label));
                    System.err.println("NOT LOOKED FOR: " + notLookedFor.getLast()
                            + " - its name says secret, and its value is so short that it would "
                            + "be found everywhere" + (options.redact() == null ? ""
                                    : "; it stays in the redacted copy"));
                }
            }
            if (secrets.isEmpty() && recorded.isEmpty() && !options.discover()) {
                // Nothing to look for: "not found" would be true of anything, and
                // exit 0 would pass a gate that checked nothing.
                System.err.println("the recording names no secret - no environment variable, "
                        + "system property or argument named like one - and none was given: "
                        + "name one with --secret-file or --secret-dir, or add --discover");
                return 2;
            }
            System.out.println((recording ? "recording is " : "dump is ")
                    + size / (1024 * 1024) + " MB, searching for "
                    + (secrets.size() + recorded.size()) + " secret(s)"
                    + (recorded.isEmpty() ? "" : " - " + recorded.size()
                            + " of them named by the recording itself")
                    + (options.discover() ? " and for credentials of known shapes" : ""));
            List<AuditReport.SecretResult> results = new ArrayList<>();
            for (Secret secret : secrets) {
                results.add(new AuditReport.SecretResult(secret.source(),
                        secret.binary(), secret.scan(dump, !recording)));
            }
            for (Secret secret : recorded) {
                results.add(new AuditReport.SecretResult(secret.source(), false,
                        secret.scan(dump, false)));
            }
            Discovery.Result discovery = options.discover()
                    ? Discovery.scan(dump, options.ignore()) : null;
            // What holds a finding is a heap's question; a recording has no heap.
            Map<Long, String> heldBy = options.attribute() && !recording
                    ? attribute(dump, results, discovery) : Map.of();
            AuditReport report = new AuditReport(Instant.now(), host(),
                    target, new AuditReport.Dump(size, sha256(dump), !takesDump
                            || options.keep() != null), results, discovery, heldBy,
                    notLookedFor);
            print(report, recording);
            for (Path file : options.reports()) {
                String name = file.getFileName().toString().toLowerCase(java.util.Locale.ROOT);
                Files.writeString(file, name.endsWith(".sarif") || name.endsWith(".sarif.json")
                        ? report.sarif() : name.endsWith(".json") ? report.json()
                        : name.endsWith(".html") ? HtmlReport.of(report) : report.markdown(),
                        StandardCharsets.UTF_8);
                System.out.println("report written to " + file);
            }
            if (options.redact() != null) {
                return redact(dump, options, secrets, rooted != null && takesDump
                        || pinned != null && pinned.byDescriptor());
            }
            return report.clean() ? 0 : 1;
        } catch (IOException | RuntimeException e) {
            System.err.println("could not check " + (takesDump ? "process " + options.pid()
                    : options.dumpFile()) + " - " + e.getMessage());
            return 2;
        } finally {
            if (pinned != null) {
                pinned.close();                 // on Windows it cannot be deleted while open
            }
            if (named == null) {
                named = dump;
            }
            if (rooted != null) {
                if (takesDump && pendingDump != null) {
                    deleteInRoot(rooted, pendingDump);
                }
            } else if (takesDump && options.keep() == null && named != null) {
                deleteQuietly(named);
                boolean deletedThere = leftInProcess(options.pid(), pendingDump, named);
                if (notShared && deletedThere) {
                    System.err.println("the dump was deleted in process " + options.pid()
                            + "'s file system");
                }
            } else if (takesDump && named != null) {
                System.out.println();
                System.out.println("the dump was kept at " + named
                        + " - it contains everything the process had in memory, "
                        + "including these secrets. Delete it when you are done.");
            }
            if (pending != null) {
                pending.disarm();
            }
        }
    }

    /**
     * Writes the redacted copy and says what went. 0 when it is written and
     * checked - the copy is then safe to hand on as far as anything looked for
     * goes, whatever the original held; 2 when it could not be made clean.
     */
    private static int redact(Path dump, Options options, List<Secret> secrets, boolean pinned)
            throws IOException {
        List<Redactor.Needle> needles = new ArrayList<>();
        for (Secret secret : secrets) {
            needles.add(secret.binary()
                    ? Redactor.Needle.bytes(secret.source(), secret.bytes())
                    : Redactor.Needle.text(secret.source(), secret.text()));
        }
        System.out.println();
        System.out.println("writing a redacted copy to " + options.redact() + " ...");
        try {
            Redactor.Report redacted;
            if (pinned) {
                // RootedFiles or PinnedFile holds this descriptor until run() returns. Its
                // /proc link is the pinned file, even if the process has replaced the name.
                try (FileChannel source = FileChannel.open(dump)) {
                    redacted = Redactor.redactChannel(source, options.redact(), needles,
                            options.discover(), options.ignore());
                }
            } else {
                redacted = Redactor.redact(dump, options.redact(), needles,
                        options.discover(), options.ignore());
            }
            System.out.println("REDACTED - " + redacted.regions() + " place(s) overwritten"
                    + (redacted.echoes() > 0 ? " (" + redacted.echoes() + " of them copies or "
                            + "parts of a discovered credential, found where it has no shape)"
                            : "")
                    + ", " + redacted.stringHashes() + " String hash(es) cleared; the copy was "
                    + "searched again and holds none of what was looked for.");
            System.out.println("That covers the secrets named and the shapes discovery "
                    + "knows; a secret of no known shape that was not named is not touched.");
            return 0;
        } catch (Redactor.Incomplete incomplete) {
            System.err.println("NOT REDACTED - " + incomplete.getMessage());
            return 2;
        }
    }

    /**
     * What holds each raw finding. Not worth failing the check over: a dump
     * whose structure cannot be read still answered the question of whether
     * the secret is in it, so a failure here is said and the report goes on
     * without holders.
     */
    private static Map<Long, String> attribute(Path dump,
            List<AuditReport.SecretResult> results, Discovery.Result discovery) {
        List<Long> offsets = new ArrayList<>();
        for (AuditReport.SecretResult result : results) {
            for (var finding : result.findings()) {
                if ("raw file".equals(finding.source())) {
                    offsets.add(finding.position());
                }
            }
        }
        if (discovery != null) {
            for (Discovery.Found found : discovery.found()) {
                for (Discovery.Occurrence at : found.occurrences()) {
                    offsets.add(at.position());
                }
            }
        }
        if (offsets.isEmpty()) {
            return Map.of();
        }
        try {
            System.out.println("working out what holds " + offsets.size() + " finding(s) ...");
            return Attribution.of(dump,
                    offsets.stream().mapToLong(Long::longValue).toArray());
        } catch (IOException | RuntimeException e) {
            System.err.println("could not work out what holds the findings - "
                    + e.getMessage() + "; the report goes on without it");
            return Map.of();
        }
    }

    private static void print(AuditReport report, boolean recording) {
        String where = report.target().pid() != null
                ? "the heap of process " + report.target().pid()
                : recording ? "the recording" : "the heap dump";
        for (AuditReport.SecretResult secret : report.secrets()) {
            System.out.println();
            if (!secret.found()) {
                System.out.println("NOT FOUND - the secret from " + secret.source()
                        + " is not in " + where + ".");
                continue;
            }
            System.out.println("FOUND - the secret from " + secret.source() + " is in "
                    + where + ", " + secret.findings().size() + " time(s):");
            for (var finding : secret.findings()) {
                String holder = "raw file".equals(finding.source())
                        ? report.holderAt(finding.position()) : null;
                // A holder is a class and a field name from the dump - whoever wrote it chose them.
                System.out.println("  " + finding + (holder == null ? ""
                        : " - held by " + space.seclume.internal.ServerText.printable(holder)));
            }
        }
        if (report.discovery() != null) {
            System.out.println();
            if (report.discovery().clean()) {
                System.out.println("DISCOVERED nothing - no credential of a known shape is in "
                        + where + ".");
            }
            for (Discovery.Found found : report.discovery().found()) {
                System.out.println("DISCOVERED - a " + found.detector().name() + " (`"
                        + found.detector().id() + "`, value #" + found.value() + ") is in "
                        + where + ", " + found.count() + " time(s):");
                for (Discovery.Occurrence at : found.occurrences()) {
                    String holder = report.holderAt(at.position());
                    System.out.println("  " + at + (holder == null ? ""
                            : " - held by " + space.seclume.internal.ServerText.printable(holder)));
                }
            }
        }
        System.out.println();
        if (report.clean()) {
            System.out.println("That is a statement about this moment, not a guarantee: "
                    + "a secret can arrive in the heap later, and one that was there "
                    + "may have been overwritten already.");
        } else if (recording) {
            System.out.println("Every recording of this process carries these credentials - "
                    + "including the one that goes to a vendor's support. --redact <copy.jfr> "
                    + "writes one that does not.");
        } else {
            System.out.println("Every heap dump of this process carries these credentials - "
                    + "including the one that goes to a vendor's support.");
        }
    }

    /** A secret to look for: text, or - when the file is not UTF-8 - bytes, a key. */
    private record Secret(String source, String text, byte[] bytes) {

        boolean binary() {
            return bytes != null;
        }

        /**
         * Over the raw file, and - in a heap dump, which has a heap - through its
         * objects. A file over 2 GB cannot be mapped at once: it is searched raw,
         * in windows. Every array's content lies in the file as it is, so that
         * search finds what the pass through the objects would, and more.
         */
        List<space.seclume.tck.HeapDumpScanner.Finding> scan(Path dump, boolean heap)
                throws IOException {
            if (Files.size(dump) > Integer.MAX_VALUE) {
                return RawSearch.search(dump, binary()
                        ? space.seclume.tck.SecretEncodings.ofBytes(bytes)
                        : space.seclume.tck.SecretEncodings.ofText(text));
            }
            if (!heap) {
                return binary() ? space.seclume.tck.HeapDumpScanner.scanRawBytes(dump, bytes)
                        : space.seclume.tck.HeapDumpScanner.scanRaw(dump, text);
            }
            return binary() ? space.seclume.tck.HeapDumpScanner.scanBytes(dump, bytes)
                    : space.seclume.tck.HeapDumpScanner.scan(dump, text);
        }

        /**
         * The secret in {@code file}, read at {@code from} - the same file, or
         * that file in another container's file system - or null after saying
         * why not.
         */
        static Secret read(Path file, Path from) {
            byte[] content;
            try {
                // The one place in this repository where a secret goes to the
                // heap on purpose: it is the pattern being searched for, and this
                // process is the searcher, not the one under examination.
                content = Files.readAllBytes(from); // seclume-allow: the searcher needs the pattern it hunts for
            } catch (IOException e) {
                System.err.println("cannot read " + file + " - " + e.getMessage());
                return null;
            }
            String text;
            try {
                text = StandardCharsets.UTF_8.newDecoder() // seclume-allow: the searcher needs the pattern it hunts for
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(content)).toString().strip();
            } catch (CharacterCodingException e) {
                return new Secret(file.toString(), null, content);
            }
            if (text.isEmpty()) {
                System.err.println(file + " is empty - without a secret there is nothing "
                        + "to look for, and a check that looks for nothing always passes");
                return null;
            }
            return new Secret(file.toString(), text, null);
        }
    }

    /**
     * Every entry of a mounted secret, Kubernetes' {@code ..data} and other
     * dot-files left out. Each one is a secret to look for: one that is not a
     * readable regular file - a directory, a link that leads nowhere - stops
     * the check, which would otherwise pass without it. Beside the process
     * ({@code inTarget}) a link is the process's to resolve, inside its root,
     * when the file is read; here it may lead nowhere, so names are all that is
     * taken, and reading them says what is wrong.
     *
     * @throws IllegalArgumentException saying why the directory cannot be used
     */
    static List<Path> directory(Path directory, boolean inTarget) {
        List<Path> found;
        try (Stream<Path> files = Files.list(directory)) {
            found = files.filter(file -> !file.getFileName().toString().startsWith("."))
                    .sorted()
                    .toList();
        } catch (IOException e) {
            throw new IllegalArgumentException("cannot list " + directory + " - " + e.getMessage());
        }
        if (found.isEmpty()) {
            throw new IllegalArgumentException("no secret files in " + directory);
        }
        if (!inTarget) {
            for (Path file : found) {
                if (!Files.isRegularFile(file) || !Files.isReadable(file)) {
                    throw new IllegalArgumentException(file + " in --secret-dir " + directory
                            + " is not a readable file - a directory, a link that leads nowhere "
                            + "or a file this check may not read - and a check without it could "
                            + "pass while it is in the heap: name the secrets with --secret-file "
                            + "instead. Nothing was checked");
                }
            }
        }
        return found;
    }

    private static String sha256(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[1 << 16];
            for (int n; (n = in.read(buffer)) > 0; ) {
                digest.update(buffer, 0, n);
            }
            return HexFormat.of().formatHex(digest.digest()); // seclume-allow: a dump's checksum - no secret
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("every JDK has SHA-256", e);
        }
    }

    private static String host() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (IOException e) {
            return "unknown";
        }
    }

    /** Whether a process sees the file system this check sees. */
    enum FileSystemSight {
        SAME, OTHER,
        /** Linux, and the process's mount namespace cannot be read. */
        UNKNOWN
    }

    /**
     * Which file system the process sees: another one on Linux when its mount
     * namespace differs; the same one where there are no mount namespaces.
     * When its namespace cannot be read - an LSM that allows the attach and
     * not this - that is said, not taken for the same.
     */
    static FileSystemSight fileSystemOf(String pid) {
        Path mine = Path.of("/proc/self/ns/mnt");
        if (!Files.exists(mine, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                || !Files.isDirectory(Path.of("/proc", pid))) {
            // No mount namespaces here; or no such process - the attach says so.
            return FileSystemSight.SAME;
        }
        try {
            return Files.readSymbolicLink(mine).equals(
                    Files.readSymbolicLink(Path.of("/proc", pid, "ns", "mnt")))
                    ? FileSystemSight.SAME : FileSystemSight.OTHER;
        } catch (IOException | UnsupportedOperationException | SecurityException unreadable) {
            // A process that closed itself (dumpable 0, as seclume does) keeps its
            // namespace from its own user. Its mount table is still readable: the
            // same table, mount for mount and by the same mount ids, is the same
            // namespace - the dump is found here.
            try {
                return sameMounts(Files.readString(Path.of("/proc/self/mountinfo")), // seclume-allow: the mount table - paths and devices, no secret
                        Files.readString(Path.of("/proc", pid, "mountinfo"))) // seclume-allow: the same
                        ? FileSystemSight.SAME : FileSystemSight.UNKNOWN;
            } catch (IOException | UnsupportedOperationException | SecurityException unknown) {
                return FileSystemSight.UNKNOWN;
            }
        }
    }

    /**
     * Two mount tables of one namespace: equal line for line, mount ids
     * included - another namespace has mounts of its own ids even where it
     * copied every mount. Empty tables say nothing.
     */
    static boolean sameMounts(String mine, String theirs) {
        return !mine.isBlank() && mine.equals(theirs);
    }

    /** Whether the process may see another file system: another, or not known. */
    static boolean otherFileSystem(String pid) {
        return fileSystemOf(pid) != FileSystemSight.SAME;
    }

    /**
     * The dump as the process wrote it, if it is not the file deleted here -
     * a process whose file system changed under the check - deleted there, or
     * named as left behind.
     */
    private static boolean leftInProcess(String pid, Path writtenAs, Path deletedHere) {
        if (writtenAs == null || pid == null || !otherFileSystem(pid)) {
            return false;
        }
        Path absolute = writtenAs.toAbsolutePath();
        Path there = Path.of("/proc", pid, "root").resolve(
                absolute.getRoot().relativize(absolute).toString());
        if (there.equals(deletedHere)) {
            return false;
        }
        // Inside the process's root, by the kernel: a link the process put on
        // the way must not lead the deletion into this file system.
        try (RootedFiles rooted = RootedFiles.of(pid)) {
            return rooted.delete(writtenAs);
        } catch (IOException e) {
            System.err.println("process " + pid + " wrote its dump to " + writtenAs + " in its "
                    + "own file system, and it could not be deleted - delete it by hand, it "
                    + "contains everything the process had in memory");
            return false;
        }
    }

    /** What a --dump-dir that is not shared with the process is reported as. */
    static String notSharedMessage(String pid, Path writtenAs, Path lookedFor) {
        return "process " + pid + " wrote its dump to " + writtenAs + ", and it is not at "
                + lookedFor + " here: --dump-dir has to be a directory this check and the "
                + "process share (the same volume mounted in both), or run with --in-target, "
                + "which reads the dump through /proc/" + pid + "/root. Nothing was checked";
    }

    private static void deleteInRoot(RootedFiles rooted, Path dump) {
        try {
            rooted.delete(dump);
        } catch (IOException e) {
            System.err.println("could not delete " + dump + " in the process's file system - "
                    + "delete it by hand, it contains everything the process had in memory");
        }
    }

    private static void deleteQuietly(Path dump) {
        try {
            Files.deleteIfExists(dump);
        } catch (IOException e) {
            System.err.println("could not delete " + dump + " - delete it by hand, it "
                    + "contains everything the process had in memory");
        }
    }

    private static String next(String[] arguments, int at, String option) {
        if (at >= arguments.length) {
            System.err.println(option + " needs a value");
            usage();
            System.exit(2);
        }
        return arguments[at];
    }

    private static void usage() {
        System.err.println("""
                usage: java -jar seclume-heapcheck.jar (--pid <pid> | --dump <file.hprof|file.jfr>)
                                                       [--secret-file <path> | --secret-dir <dir>]...
                                                       [--discover [--ignore <detector>]...]
                                                       [--report <file>]... [--keep-dump <path>]
                                                       [--redact <copy.hprof>]
                                                       [--dump-dir <dir>] [--in-target]
                       java -jar seclume-heapcheck.jar (--redact-dir <dir> | --watch <dir>)
                                                       [--secret-file ... | --secret-dir ...]
                                                       [--discover [--ignore ...]]
                                                       [--interval 10s] [--delete-unredactable]
                       java -jar seclume-heapcheck.jar --list-detectors

                  --pid          the Java process to examine; its heap is dumped, searched
                                 and the dump deleted again
                  --dump         a heap dump that exists already - from
                                 -XX:+HeapDumpOnOutOfMemoryError, jcmd, a support case -
                                 or a Flight Recorder recording (.jfr): its environment
                                 variables, system properties and arguments named like
                                 a secret are looked for without naming them
                  --secret-file  a file holding a secret to look for - never the secret
                                 itself as an argument, because arguments are visible to
                                 every process on this machine; may be given again
                  --secret-dir   every file in this directory is a secret - a mounted
                                 Kubernetes secret, say
                  --discover     also look for credentials nobody named, by their shape:
                                 private keys, JWTs, cloud and platform tokens, passwords
                                 in URLs. Reports say which kind, how often and where -
                                 never the value. At least one of --secret-file,
                                 --secret-dir and --discover is needed
                  --ignore       leave one detector out of --discover; may be given again
                  --list-detectors  the detectors --discover uses, and their ids
                  --redact       write a copy of the dump here with every secret found -
                                 named, and with --discover the shapes - overwritten and
                                 the copy checked again; exit 0 when it is clean, 2 when
                                 it could not be made so (the copy is then deleted)
                  --no-attribution  do not work out what holds each finding (a field, a
                                 static, an array, unreferenced) - three more passes
                                 over the dump, which a very large one may not want
                  --report       SARIF for .sarif or .sarif.json, JSON for .json,
                                 a page to open in a browser for .html,
                                 Markdown otherwise; may be given again. It names
                                 secrets by their files and holds none of them
                  --keep-dump    with --pid: write the dump here and keep it
                  --dump-dir     with --pid: the directory the process writes its dump
                                 to (absolute, as the process sees it); the temporary
                                 directory by default
                  --redact-dir   redact every finished heap dump in this folder next to
                                 itself (name-<time>.redacted.hprof) and delete it:
                                 the dumps -XX:+HeapDumpOnOutOfMemoryError leaves in
                                 -XX:HeapDumpPath - and every finished recording
                                 (name-<time>.redacted.jfr). Exit 0 when all were redacted
                  --watch        the same, for every dump finished there from now on,
                                 until stopped - beside the application, a sidecar
                  --interval     how often --watch looks (10s); a dump is taken when it
                                 is finished and has not grown since the last look
                  --delete-unredactable  a dump that cannot be made clean is deleted
                                 rather than kept
                  --in-target    with --pid: this check runs beside the process, in a
                                 container of its own (kubectl debug --target): the
                                 secret files and --dump-dir are in the process's file
                                 system and are read through /proc/<pid>/root; reports
                                 name them as given. The dump is deleted in place

                exit code: 0 nothing found, 1 a secret is in the heap - named or
                discovered -, 2 the check could not run. With --redact: 0 the copy
                is written and clean, 2 it could not be made so.""");
    }
}
