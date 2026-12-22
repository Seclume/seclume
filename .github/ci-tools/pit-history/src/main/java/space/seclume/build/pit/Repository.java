package space.seclume.build.pit;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/** The repository a module is in, and one hash over every file git tracks in it. */
final class Repository {

    private final Path root;
    private Optional<String> hash;

    Repository(Path root) {
        this.root = root.toAbsolutePath().normalize();
    }

    Path root() {
        return root;
    }

    /** The nearest directory above {@code start} with a .git (a directory, or a worktree's file). */
    static Path rootAbove(Path start) {
        for (Path p = start.toAbsolutePath().normalize(); p != null; p = p.getParent()) {
            if (Files.exists(p.resolve(".git"))) {
                return p;
            }
        }
        return start.toAbsolutePath().normalize();
    }

    /**
     * Each tracked file's path and content as the working tree has it, in git's
     * order. Empty when git cannot list them: then nothing that depends on the
     * repository's files can be taken over.
     */
    synchronized Optional<String> hash() {
        if (hash == null) {
            hash = compute();
        }
        return hash;
    }

    private Optional<String> compute() {
        byte[] listing;
        Process git = null;
        try {
            git = new ProcessBuilder("git", "-c", "core.quotepath=off", "ls-files", "-z", "--cached")
                    .directory(root.toFile()).redirectErrorStream(false)
                    .redirectError(ProcessBuilder.Redirect.DISCARD).start();
            try (InputStream in = git.getInputStream()) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                in.transferTo(out);
                listing = out.toByteArray();
            }
            if (!git.waitFor(5, TimeUnit.MINUTES) || git.exitValue() != 0) {
                return Optional.empty();
            }
        } catch (IOException e) {
            return Optional.empty();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        } finally {
            // A git that hangs (a lock, a credential prompt) is not left to
            // the end of the JVM.
            if (git != null && git.isAlive()) {
                git.destroyForcibly();
            }
        }
        String[] paths = new String(listing, StandardCharsets.UTF_8).split("\0");
        Arrays.sort(paths);
        Hashing.Builder b = new Hashing.Builder();
        for (String path : paths) {
            if (path.isEmpty()) {
                continue;
            }
            Path file = root.resolve(path);
            try {
                b.add(path, Files.isRegularFile(file) ? Hashing.file(file) : "absent");
            } catch (IOException e) {
                return Optional.empty();
            }
        }
        return Optional.of(b.done());
    }
}
