package space.seclume.build.pit;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * One hash over everything a run's results depend on that is the same for all
 * of its mutants: PIT, its plugins and this one, the JDK, the settings that
 * change how a mutant is run or judged, every jar on the test classpath by its
 * content, and every resource of the classpath's directories.
 *
 * <p>Settings that only choose which mutants or which tests there are
 * (target classes and tests, excluded classes and methods) are left out:
 * which tests run against a mutant is part of the mutant's own key, and
 * a mutant that does not exist is not looked up.
 */
final class RunInputs {

    private RunInputs() {
    }

    /**
     * @param classpath the test classpath, in order
     * @param settings named settings, as strings; the caller leaves out this
     *                 plugin's own feature, which may differ between a run that
     *                 writes the history and one that checks it
     */
    static String hash(List<String> classpath, Map<String, String> settings, ClassLoader tool) {
        Hashing.Builder b = new Hashing.Builder();
        b.add("seclume-pit-history", "1");
        for (String key : List.of("java.version", "java.vendor", "java.vm.name", "java.vm.version",
                "os.name", "os.arch", "file.encoding", "native.encoding")) {
            b.add(key, System.getProperty(key));
        }
        new TreeMap<>(settings).forEach(b::add);
        try {
            for (Path jar : toolJars(tool)) {
                b.add("tool", jar.getFileName().toString(), Hashing.jar(jar));
            }
            for (String element : classpath) {
                Path p = Path.of(element);
                if (Files.isDirectory(p)) {
                    b.add("directory");                  // its classes are in each mutant's key,
                    Project resources = new Project(List.of(p), List.of(), p, p);   // its resources here
                    for (Path r : resources.resources()) {
                        b.add("resource", p.relativize(r).toString().replace('\\', '/'), Hashing.file(r));
                    }
                } else if (Files.isRegularFile(p)) {
                    b.add("file", p.getFileName().toString(),
                            element.endsWith(".jar") || element.endsWith(".zip") ? Hashing.jar(p) : Hashing.file(p));
                } else {
                    b.add("absent", element);
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return b.done();
    }

    /**
     * The jars PIT and its plugins - this one among them - run from: the URL
     * class loaders up the chain (Maven's), else the JVM's class path - the
     * application class loader is no URLClassLoader since JDK 9.
     */
    static Collection<Path> toolJars(ClassLoader loader) {
        return toolJars(loader, System.getProperty("java.class.path", ""));
    }

    static Collection<Path> toolJars(ClassLoader loader, String classPath) {
        List<Path> jars = new ArrayList<>();
        boolean urlLoaders = false;
        for (ClassLoader l = loader; l != null; l = l.getParent()) {
            if (l instanceof URLClassLoader u) {
                urlLoaders = true;
                for (URL url : u.getURLs()) {
                    try {
                        Path p = Path.of(url.toURI());
                        if (Files.isRegularFile(p)) {
                            jars.add(p);
                        }
                    } catch (URISyntaxException | IllegalArgumentException e) {
                        throw new IllegalStateException("a tool classpath entry that is no file: " + url, e);
                    }
                }
            }
        }
        if (!urlLoaders) {
            for (String element : classPath.split(java.io.File.pathSeparator)) {
                if (!element.isEmpty() && Files.isRegularFile(Path.of(element))) {
                    jars.add(Path.of(element));
                }
            }
        }
        if (jars.isEmpty()) {
            throw new IllegalStateException("PIT's own jars could not be found");
        }
        return jars;
    }
}
