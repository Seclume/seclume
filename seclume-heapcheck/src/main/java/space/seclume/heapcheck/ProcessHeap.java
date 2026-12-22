package space.seclume.heapcheck;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Properties;

import com.sun.tools.attach.AttachNotSupportedException;
import com.sun.tools.attach.VirtualMachine;

/**
 * A heap dump of <b>another</b> process.
 *
 * <p>The attach API joins the target process and the JDK's {@code jcmd} asks
 * it for the dump through the attach mechanism alone - nothing is started in
 * the process, and nothing the process names is connected to. A runtime
 * without {@code jcmd} (a JRE) is refused. No agent to install, no tool outside
 * the JDK, nothing that has to be prepared in advance -
 * which matters, because the whole point is to examine a process that was not
 * built with this in mind.
 *
 * <p>The dump is written by the <b>target</b> process, so the path is one it
 * can write, as it sees the file system - which is not this one when the
 * check runs in a container beside it - and the file belongs to its user.
 */
final class ProcessHeap {

    private ProcessHeap() {
    }

    /**
     * What the report says about the process: its JVM, and what it runs - the
     * main class or jar only, because the rest of the command line can hold
     * exactly what is being looked for.
     */
    record Jvm(String version, String vendor, String main) {
    }

    /**
     * Asks the process to write its heap to {@code target}, a path in the
     * process's file system that holds no file yet.
     *
     * @return what the process is
     * @throws IOException if the process cannot be attached to or refuses
     */
    static Jvm dump(String pid, Path target) throws IOException {
        VirtualMachine machine;
        try {
            machine = VirtualMachine.attach(pid);
        } catch (AttachNotSupportedException e) {
            throw new IOException("cannot attach to process " + pid + " - it has to be a "
                    + "Java process of the same user, and on some systems the same JDK "
                    + "version: " + e.getMessage(), e);
        }
        try {
            Properties properties = machine.getSystemProperties();
            String command = properties.getProperty("sun.java.command", "").strip();
            int space = command.indexOf(' ');
            Jvm jvm = new Jvm(properties.getProperty("java.runtime.version",
                    properties.getProperty("java.version", "?")),
                    properties.getProperty("java.vm.vendor", "?"),
                    space < 0 ? command : command.substring(0, space));
            // The attach mechanism alone, never JMX: a management agent's
            // address is the examined process's to say - an endpoint of its
            // choosing, whose stub and every reply this check would
            // deserialize - and starting one would leave an RMI connector open
            // in the process for the rest of its life. Without jcmd (a JRE)
            // the dump is refused rather than taken another way.
            jcmd(pid, target);
            return jvm;
        } finally {
            machine.detach();
        }
    }

    /**
     * {@code jcmd <pid> GC.heap_dump -all <target>}: the dump through the
     * attach mechanism's diagnostic command, with this JDK's {@code jcmd}.
     * {@code -all} is {@code live = false}: unreachable objects as well. What
     * jcmd prints - where it dumped, how many bytes - is read only to explain a
     * failure.
     */
    static void jcmd(String pid, Path target) throws IOException {
        if (!pid.matches("[0-9]{1,10}")) {
            throw new IOException("a process id is a number, not '" + pid + "'");
        }
        Path jcmd = jcmdPath();
        if (!java.nio.file.Files.isExecutable(jcmd)) {
            throw new IOException("no jcmd in " + jcmd.getParent() + " - this needs a JDK, not a JRE");
        }
        String path = quoted(target.toAbsolutePath().toString());
        Path output = java.nio.file.Files.createTempFile("seclume-heapcheck-jcmd", ".txt");
        try {
            Process process = new ProcessBuilder(jcmd.toString(), pid, "GC.heap_dump", "-all",
                    path)
                    .redirectErrorStream(true)
                    .redirectOutput(output.toFile())
                    .start();
            boolean finished;
            try {
                finished = process.waitFor(30, java.util.concurrent.TimeUnit.MINUTES);
            } catch (InterruptedException e) {
                process.destroyForcibly();
                Thread.currentThread().interrupt();
                throw new IOException("interrupted while process " + pid + " was dumping its heap", e);
            }
            if (!finished) {
                process.destroyForcibly();
                throw new IOException("jcmd did not finish within 30 minutes");
            }
            java.util.List<String> said = java.nio.file.Files.readAllLines(output);
            // Judged by what the JVM says when it is done, never by words in a
            // line: jcmd echoes the path, and a folder named failed/ read as a
            // refused dump. jcmd exits 0 when the command failed as well.
            boolean created = said.stream().anyMatch(line -> line.startsWith("Heap dump file created"));
            if (process.exitValue() != 0 || !created) {
                throw new IOException("jcmd exited " + process.exitValue() + ": "
                        + String.join(" ", said.subList(Math.max(0, said.size() - 3), said.size())));
            }
        } finally {
            java.nio.file.Files.deleteIfExists(output);
        }
    }

    /**
     * The path as one argument of the diagnostic command: jcmd joins its
     * arguments with spaces and the JVM splits them again, so a path with a
     * space - C:\Users\First Last - became two arguments and the dump was
     * refused. Quoted, it stays one.
     */
    static String quoted(String path) throws IOException {
        if (path.indexOf('\'') < 0) {
            return "'" + path + "'";
        }
        if (path.indexOf('"') < 0) {
            return '"' + path + '"';
        }
        throw new IOException("a dump path with both kinds of quotes cannot be passed to jcmd: "
                + space.seclume.internal.ServerText.printable(path));
    }

    private static Path jcmdPath() {
        boolean windows = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT)
                .startsWith("windows");
        return Path.of(System.getProperty("java.home"), "bin", windows ? "jcmd.exe" : "jcmd");
    }
}
