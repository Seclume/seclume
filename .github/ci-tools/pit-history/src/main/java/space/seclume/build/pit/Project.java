package space.seclume.build.pit;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

/**
 * The classes and resources of the directories on the test classpath - the
 * module's own code and tests, and any other module's output there as a
 * directory - and, for a set of classes a test starts from, every class of
 * them it can reach.
 *
 * <p>Reach is read from the constant pools (see {@link ClassFile}): a class
 * reaches every class whose name or descriptor appears in its pool, in a
 * literal too, its enclosing and nested classes, and every class a resource of
 * these directories names (a {@code META-INF/services} file, a Spring imports
 * file). Where that cannot be sure, the closure says so instead of guessing:
 * <ul>
 * <li><b>open</b> - a reached class loads classes by a name made at run time
 *     ({@code Class.forName}, a {@code loadClass}, a {@code defineClass} whose
 *     argument is not a string constant - a constant's class is reached as
 *     any literal's is),
 *     uses a framework that finds classes by scanning packages, or cannot be
 *     read. Then every class here counts.</li>
 * <li><b>reads the repository</b> - a reached class works with files and can
 *     get at the repository's: see {@link #readsRepository}. Then every file
 *     git tracks counts.</li>
 * </ul>
 */
final class Project {

    /** Calls that load a class by a name the constant pool need not hold. */
    private static final Set<String> LOADING_NAMES = Set.of("loadClass", "findClass",
            "findSystemClass", "defineClass", "defineHiddenClass",
            "defineHiddenClassWithClassData", "findBootstrapClassOrNull");

    /**
     * Frameworks that find classes by scanning a package - a component scan, a
     * suite of a package, an entity scan - which no constant pool records.
     */
    private static final List<String> SCANNING = List.of("org/springframework/", "io/micronaut/",
            "io/quarkus/", "io/helidon/", "org/jboss/weld/", "jakarta/enterprise/", "javax/enterprise/",
            "io/github/classgraph/", "org/reflections/", "org/junit/platform/suite/",
            "org/glassfish/jersey/", "org/hibernate/", "com/google/common/reflect/ClassPath",
            "org/apache/xbean/finder/", "org/eclipse/microprofile/");

    /** Owners whose calls work with files. */
    private static final List<String> FILE_OWNERS = List.of("java/nio/file/", "java/io/File",
            "java/io/RandomAccessFile", "java/nio/channels/FileChannel",
            "java/nio/channels/AsynchronousFileChannel", "java/util/zip/ZipFile",
            "java/util/jar/JarFile");

    /**
     * Calls that find where a class itself lies - in the build's output, in the
     * repository. Making a path absolute is not among them: the path it makes
     * absolute is one the rules here have already seen made.
     */
    private static final Set<String> LOCATING_CALLS = Set.of(
            "java/lang/Class.getProtectionDomain", "java/security/CodeSource.getLocation");

    /** A resource's URL, and a path of it: together a class's location too. */
    private static final Set<String> RESOURCE_CALLS = Set.of("java/lang/Class.getResource",
            "java/lang/ClassLoader.getResource", "java/lang/ClassLoader.getResources",
            "java/lang/ClassLoader.getSystemResource");
    private static final Set<String> URL_TO_PATH = Set.of("java/net/URL.toURI", "java/net/URL.getPath",
            "java/net/URL.getFile");

    /** Calls that make a path of a string: "" or "." given to one is the working directory. */
    private static final Set<String> PATH_CALLS = Set.of("java/nio/file/Path.of", "java/nio/file/Paths.get",
            "java/nio/file/Path.resolve", "java/nio/file/Path.resolveSibling", "java/nio/file/FileSystem.getPath",
            "java/io/File.<init>", "java/io/FileInputStream.<init>", "java/io/FileOutputStream.<init>",
            "java/io/FileReader.<init>", "java/io/FileWriter.<init>", "java/io/RandomAccessFile.<init>",
            "java/io/PrintWriter.<init>", "java/io/PrintStream.<init>", "java/util/zip/ZipFile.<init>",
            "java/util/jar/JarFile.<init>");

    /** Properties and variables that name the project's or the checkout's directory. */
    private static final Set<String> PLACES = Set.of("user.dir", "basedir", "project.basedir",
            "maven.multiModuleProjectDirectory", "GITHUB_WORKSPACE", "PWD", "CI_PROJECT_DIR");

    private final NavigableMap<String, Path> classes = new TreeMap<>();
    private final Set<String> main = new HashSet<>();
    private final List<Path> resources;
    private final Set<Path> testResources = new HashSet<>();
    private final Path module;
    private final Path repository;
    private final Map<String, Facts> facts = new HashMap<>();
    private final Map<String, Boolean> pathExists = new HashMap<>();
    private Set<String> resourceRoots;
    /** Why a resource of these directories can lead a test to the repository's files; null: none can. */
    private String resourceReads;
    private Path realRepository;

    /** What one class reaches, and why it opens or reads the repository (null: it does not). */
    private record Facts(Set<String> reaches, String opens, String readsRepository, String hash) {
    }

    /**
     * The classes a set of starting classes reaches, and the two cases above:
     * {@code openedBy} and {@code readBy} name each class that causes one, and why.
     * An open closure holds every class, so every class that can read the
     * repository is in its {@code readBy}, reached by name or not.
     */
    record Closure(Set<String> classes, Set<String> openedBy, Set<String> readBy) {
        boolean open() {
            return !openedBy.isEmpty();
        }

        boolean readsRepository() {
            return !readBy.isEmpty();
        }
    }

    /**
     * @param directories the classpath's directories, in classpath order
     * @param mainDirectories those of them that hold code under test, not tests
     */
    Project(Collection<Path> directories, Collection<Path> mainDirectories, Path module, Path repository) {
        this.module = module.toAbsolutePath().normalize();
        this.repository = repository.toAbsolutePath().normalize();
        Set<Path> mains = new HashSet<>();
        mainDirectories.forEach(d -> mains.add(d.toAbsolutePath().normalize()));
        List<Path> found = new ArrayList<>();
        for (Path dir : directories) {
            if (!Files.isDirectory(dir)) {
                continue;
            }
            boolean isMain = mains.contains(dir.toAbsolutePath().normalize());
            try (Stream<Path> walk = Files.walk(dir)) {
                walk.filter(Files::isRegularFile).sorted().forEach(file -> {
                    String relative = dir.relativize(file).toString().replace('\\', '/');
                    if (relative.endsWith(".class")) {
                        String name = relative.substring(0, relative.length() - 6).replace('/', '.');
                        // The first directory on the classpath wins, as it does for the JVM.
                        if (classes.putIfAbsent(name, file) == null && isMain) {
                            main.add(name);
                        }
                    } else {
                        found.add(file);
                        if (!isMain) {
                            testResources.add(file);
                        }
                    }
                });
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
        resources = List.copyOf(found);
    }

    Set<String> classNames() {
        return classes.navigableKeySet();
    }

    List<Path> resources() {
        return resources;
    }

    /** SHA-256 of a class file, hex; null when the class is not here. */
    String hash(String className) {
        return classes.containsKey(className) ? facts(className).hash() : null;
    }

    Closure closure(Collection<String> roots) {
        Set<String> seen = new TreeSet<>();
        Deque<String> todo = new ArrayDeque<>();
        for (String root : roots) {
            add(root, seen, todo);
        }
        for (String root : resourceRoots()) {
            add(root, seen, todo);
        }
        Set<String> openedBy = new TreeSet<>();
        Set<String> readBy = new TreeSet<>();
        if (resourceReads != null) {
            readBy.add(resourceReads);
        }
        while (!todo.isEmpty()) {
            String name = todo.pop();
            Facts f = facts(name);
            if (f.opens() != null) {
                openedBy.add(name + " (" + f.opens() + ")");
            }
            if (f.readsRepository() != null) {
                readBy.add(name + " (" + f.readsRepository() + ")");
            }
            for (String next : f.reaches()) {
                add(next, seen, todo);
            }
        }
        if (openedBy.isEmpty()) {
            return new Closure(seen, openedBy, readBy);
        }
        // Open: any class may run, so any class that can read the repository counts as well.
        for (String name : classNames()) {
            if (!seen.contains(name)) {
                String reads = facts(name).readsRepository();
                if (reads != null) {
                    readBy.add(name + " (" + reads + ")");
                }
            }
        }
        return new Closure(classNames(), openedBy, readBy);
    }

    private void add(String name, Set<String> seen, Deque<String> todo) {
        if (classes.containsKey(name) && seen.add(name)) {
            todo.push(name);
        }
    }

    private Facts facts(String name) {
        Facts known = facts.get(name);
        if (known != null) {
            return known;
        }
        byte[] bytes;
        try {
            bytes = Files.readAllBytes(classes.get(name));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        String hash = Hashing.sha256(bytes);
        Set<String> reaches = new HashSet<>(family(name));
        Facts result;
        try {
            ClassFile file = ClassFile.read(bytes);
            List<String> tokens = new ArrayList<>();
            for (String s : file.strings()) {
                tokens(s, tokens);
            }
            for (String t : tokens) {
                match(t, reaches);
            }
            String opens = file.callsWithComputedArgument().stream().filter(Project::loadsByName).sorted()
                    .findFirst().map(c -> c + " with a name made at run time")
                    .or(() -> tokens.stream().map(t -> t.replace('.', '/'))
                            .filter(t -> SCANNING.stream().anyMatch(t::startsWith)).sorted().findFirst()
                            .map(t -> "uses " + t + ", which can find classes by scanning"))
                    .orElse(null);
            result = new Facts(Set.copyOf(reaches), opens, readsRepository(file, main.contains(name)), hash);
        } catch (ClassFile.Unreadable e) {
            result = new Facts(Set.copyOf(reaches), "unreadable: " + e.getMessage(),
                    "unreadable: " + e.getMessage(), hash);
        }
        facts.put(name, result);
        return result;
    }

    /**
     * Whether a class can lead a test to the repository's files, and how.
     *
     * <p>A path in the repository is reached from the working directory (a
     * relative path), from a property or variable that names the checkout, or
     * from a class's own location. So a class counts when
     * <ul>
     * <li>it hands a literal straight to a call that makes a path
     *     ({@link #PATH_CALLS}), and the literal names a path that exists in
     *     the repository, read from the module or from the top;</li>
     * <li>a literal of it that looks like a path - a separator in it, or a
     *     file's extension - or a piece of one in a concatenation, names such a
     *     path, whether or not this class opens it: another may. A single word
     *     ("src", "KEYS") is a path only where it is handed to such a call:
     *     elsewhere it is a word;</li>
     * <li>it names one of the properties or variables of {@link #PLACES};</li>
     * <li>it hands "" or "." - the working directory - straight to a call that
     *     makes a path ({@link #PATH_CALLS});</li>
     * <li>it is a test that works with files and finds its own class's
     *     location: its protection domain, or a resource's URL as a path.</li>
     * </ul>
     */
    private String readsRepository(ClassFile file, boolean isMain) {
        Optional<String> place = file.strings().stream().filter(PLACES::contains).sorted().findFirst();
        if (place.isPresent()) {
            return "names " + place.get();
        }
        Optional<String> cwd = file.literalArguments().entrySet().stream()
                .filter(e -> PATH_CALLS.contains(e.getKey()))
                .filter(e -> e.getValue().stream().anyMatch(v -> v.matches("\\.*")))
                .map(Map.Entry::getKey).sorted().findFirst();
        if (cwd.isPresent()) {
            return "the working directory, to " + cwd.get();
        }
        Optional<String> handed = file.literalArguments().entrySet().stream()
                .filter(e -> PATH_CALLS.contains(e.getKey()))
                .flatMap(e -> e.getValue().stream().filter(this::namesRepositoryPath)
                        .map(v -> "the path \"" + v + "\", to " + e.getKey()))
                .sorted().findFirst();
        if (handed.isPresent()) {
            return handed.get();
        }
        if (!isMain && file.calls().stream().anyMatch(c -> FILE_OWNERS.stream().anyMatch(c::startsWith))) {
            Optional<String> locating = file.calls().stream().filter(LOCATING_CALLS::contains).sorted().findFirst();
            if (locating.isPresent()) {
                return locating.get();
            }
            if (file.calls().stream().anyMatch(RESOURCE_CALLS::contains)
                    && file.calls().stream().anyMatch(URL_TO_PATH::contains)) {
                return "a resource's location as a path";
            }
        }
        return file.strings().stream().filter(Project::looksLikePath).filter(this::namesRepositoryPath).sorted()
                .findFirst().map(p -> "the path \"" + p + "\"").orElse(null);
    }

    /** A text for people next to the fixtures: a README, a licence, Markdown. */
    private static boolean isDocument(Path resource) {
        String name = resource.getFileName().toString().toUpperCase(java.util.Locale.ROOT);
        return name.endsWith(".MD") || name.startsWith("README") || name.startsWith("LICENSE")
                || name.startsWith("NOTICE");
    }

    /** A separator, or a name with a file's extension: "src/main", "pom.xml". */
    static boolean looksLikePath(String s) {
        for (String piece : s.split("\u0001")) {
            if (piece.indexOf('/') >= 0 || piece.indexOf('\\') >= 0 || piece.matches("[^\\s]+\\.[A-Za-z0-9]{1,8}")) {
                return true;
            }
        }
        return false;
    }

    private static boolean loadsByName(String call) {
        if (call.equals("java/lang/Class.forName")) {
            return true;
        }
        String method = call.substring(call.lastIndexOf('.') + 1);
        return LOADING_NAMES.contains(method);
    }

    /** The enclosing classes of a nested class and the classes nested in a class. */
    private Set<String> family(String name) {
        Set<String> family = new HashSet<>();
        for (int i = name.lastIndexOf('$'); i > 0; i = name.lastIndexOf('$', i - 1)) {
            family.add(name.substring(0, i));
        }
        family.addAll(classes.subMap(name + "$", true, name + "$\uffff", true).keySet());
        return family;
    }

    /** The name-like pieces of a string, dotted: candidates for a class name. */
    private static void tokens(String s, List<String> into) {
        int start = -1;
        for (int i = 0; i <= s.length(); i++) {
            char c = i < s.length() ? s.charAt(i) : ' ';
            boolean part = Character.isJavaIdentifierPart(c) && c != '\u0001' || c == '/' || c == '.';
            if (part && start < 0) {
                start = i;
            } else if (!part && start >= 0) {
                String dotted = s.substring(start, i).replace('/', '.');
                while (dotted.endsWith(".")) {
                    dotted = dotted.substring(0, dotted.length() - 1);
                }
                if (!dotted.isEmpty()) {
                    into.add(dotted);
                    if (dotted.length() > 1 && dotted.charAt(0) == 'L') {   // a descriptor's Lpkg/Name
                        into.add(dotted.substring(1));
                    }
                }
                start = -1;
            }
        }
    }

    private void match(String dotted, Set<String> into) {
        if (classes.containsKey(dotted)) {
            into.add(dotted);
        }
    }

    private Set<String> resourceRoots() {
        if (resourceRoots == null) {
            Set<String> roots = new HashSet<>();
            for (Path resource : resources) {
                try {
                    if (Files.size(resource) <= 4 << 20) {
                        List<String> tokens = new ArrayList<>();
                        tokens(new String(Files.readAllBytes(resource), StandardCharsets.ISO_8859_1), tokens);
                        tokens.forEach(t -> match(t, roots));
                        // A test's fixture may give it a path to open; the
                        // README, NOTICE and service files code under test ships
                        // are text and names for the JVM.
                        if (resourceReads == null && testResources.contains(resource) && !isDocument(resource)) {
                            String text = new String(Files.readAllBytes(resource), StandardCharsets.UTF_8);
                            for (String piece : text.split("[\\s\"'<>,;=()\\[\\]{}`|]+")) {
                                if (looksLikePath(piece) && namesRepositoryPath(piece)) {
                                    resourceReads = "the resource " + resource.getFileName() + " names the path \""
                                            + piece + "\"";
                                    break;
                                }
                            }
                        }
                    }
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }
            resourceRoots = Set.copyOf(roots);
        }
        return resourceRoots;
    }

    /**
     * Whether a literal, or a piece of a concatenation's recipe (split at its
     * U+0001 holes), read as a path from the module or the repository's top,
     * is in the repository. "", "." and ".." are left to the rule for calls
     * that make a path: as words in a text they are no path.
     */
    private boolean namesRepositoryPath(String literal) {
        if (literal.length() > 300 || literal.indexOf('\0') >= 0 || literal.indexOf('\n') >= 0) {
            return false;
        }
        for (String piece : literal.split("\u0001")) {
            String p = piece;
            while (p.startsWith("/") || p.startsWith("\\")) {
                p = p.substring(1);
            }
            if (!p.matches("\\.*") && exists(p)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether a relative path names a file or directory of the repository, by
     * its exact name: Windows finds "KEYS" for "keys" and the directory
     * itself for "...", Linux - where the CI runs - does not, and neither
     * counts. A path into a build's output (a directory named target) does not
     * count either: what is there is made from the tracked files, which the
     * repository's hash holds, and from the classpath, which the keys hold.
     */
    private boolean exists(String relative) {
        return pathExists.computeIfAbsent(relative, s -> {
            for (Path base : List.of(module, repository)) {
                try {
                    Path p = base.resolve(s).normalize();
                    if (!p.startsWith(repository) || !Files.exists(p, LinkOption.NOFOLLOW_LINKS)) {
                        continue;
                    }
                    Path inRepository = repository.relativize(p);
                    boolean output = false;
                    for (Path part : inRepository) {
                        output |= part.toString().equals("target");
                    }
                    if (output) {
                        continue;
                    }
                    Path real = p.toRealPath(LinkOption.NOFOLLOW_LINKS);
                    if (realRepository().relativize(real).toString().equals(inRepository.toString())) {
                        return true;
                    }
                } catch (InvalidPathException | IOException e) {
                    continue;
                }
            }
            return false;
        });
    }

    private Path realRepository() {
        if (realRepository == null) {
            try {
                realRepository = repository.toRealPath(LinkOption.NOFOLLOW_LINKS);
            } catch (IOException e) {
                realRepository = repository;
            }
        }
        return realRepository;
    }
}
