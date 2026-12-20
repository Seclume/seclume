package space.seclume.build.pit;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** SHA-256 over bytes, over a jar's entries, and as a builder over named parts. */
final class Hashing {

    private Hashing() {
    }

    static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static String sha256(byte[] bytes) {
        return HexFormat.of().formatHex(sha256().digest(bytes));
    }

    static String file(Path file) throws IOException {
        MessageDigest digest = sha256();
        try (InputStream in = Files.newInputStream(file)) {
            byte[] buffer = new byte[1 << 16];
            for (int n; (n = in.read(buffer)) > 0; ) {
                digest.update(buffer, 0, n);
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    /**
     * A jar by what is in it: each entry's name and content, in name order -
     * not its bytes, which hold the time each entry was written.
     */
    static String jar(Path jar) throws IOException {
        Builder b = new Builder();
        try (ZipFile zip = new ZipFile(jar.toFile())) {
            List<ZipEntry> entries = new ArrayList<>(Collections.list(zip.entries()));
            entries.sort((a, c) -> a.getName().compareTo(c.getName()));
            for (ZipEntry e : entries) {
                if (e.isDirectory()) {
                    continue;
                }
                MessageDigest digest = sha256();
                try (InputStream in = zip.getInputStream(e)) {
                    byte[] buffer = new byte[1 << 16];
                    for (int n; (n = in.read(buffer)) > 0; ) {
                        digest.update(buffer, 0, n);
                    }
                }
                b.add(e.getName(), HexFormat.of().formatHex(digest.digest()));
            }
        }
        return b.done();
    }

    /** Named parts, each length-prefixed so that no two lists of parts hash alike. */
    static final class Builder {
        private final MessageDigest digest = sha256();

        Builder add(String... parts) {
            for (String part : parts) {
                byte[] bytes = String.valueOf(part).getBytes(StandardCharsets.UTF_8);
                digest.update(Integer.toString(bytes.length).getBytes(StandardCharsets.US_ASCII));
                digest.update((byte) ':');
                digest.update(bytes);
            }
            digest.update((byte) ';');
            return this;
        }

        String done() {
            return HexFormat.of().formatHex(digest.digest());
        }
    }
}
