package space.seclume.tck;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Base64; // seclume-allow: the searcher encodes the pattern it hunts for
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Searches a heap dump for a secret - on both routes an
 * Angreifer nehmen wuerde.
 *
 * <ol>
 *   <li><b>Raw</b>, byte by byte over the whole file: this is
 *       {@code strings | grep} and finds what no longer belongs to any live
 *       object.</li>
 *   <li><b>Structured</b>, over every primitive array: this is MAT or OQL and
 *       finds what the raw scan misses because of an encoding.</li>
 * </ol>
 *
 * <p>The search covers every form a password can end up in on the heap: UTF-8
 * (every {@code byte[]} read from a file, and a compact {@code String} of
 * ASCII), Latin-1 (a compact {@code String} of characters up to U+00FF that
 * are not all ASCII - one byte each, not UTF-8), UTF-16BE (how a {@code char[]} sits in the
 * file, since hprof is big-endian throughout), UTF-16LE (how it would arrive
 * from Windows) and Base64 (how secrets travel through configuration).
 *
 * <p>A finding <b>never</b> names the content it found, only its kind, place
 * and length. A test report gets passed around; the secret does not belong in
 * it.
 */
public final class HeapDumpScanner {

    /** A finding: where, and in which encoding. */
    public record Finding(String source, String encoding, long position, int length) {
        @Override
        public String toString() {
            return source + ": " + encoding + " match of " + length
                    + " bytes at " + position;
        }
    }

    private HeapDumpScanner() {
    }

    /**
     * The raw scan for a secret that is bytes, over a file of any format - a
     * Flight Recorder recording, say, which has no heap to walk.
     */
    public static List<Finding> scanRawBytes(Path file, byte[] secret) throws IOException {
        return raw(file, SecretEncodings.ofBytes(secret));
    }

    /**
     * Both searches for a secret that is bytes rather than text - a DER key, a
     * raw key - as it is and in base64; an empty list means it is not in the dump.
     */
    public static List<Finding> scanBytes(Path dump, byte[] secret) throws IOException {
        Map<String, byte[]> needles = SecretEncodings.ofBytes(secret);
        List<Finding> findings = new ArrayList<>(raw(dump, needles));
        HprofParser.forEachPrimitiveArray(dump, (objectId, type, data) -> {
            if (findings.size() <= 50 && type == HprofParser.PrimitiveType.BYTE) {
                for (Map.Entry<String, byte[]> needle : needles.entrySet()) {
                    check(findings, data, needle.getValue(), "byte[] " + objectId,
                            needle.getKey());
                }
            }
        });
        return findings;
    }

    /** Both searches; an empty list means the secret is not in the dump. */
    public static List<Finding> scan(Path dump, String secret) throws IOException {
        List<Finding> findings = new ArrayList<>();
        findings.addAll(scanRaw(dump, secret));
        findings.addAll(scanStructured(dump, secret));
        return findings;
    }

    /** The raw scan over the whole file. */
    public static List<Finding> scanRaw(Path dump, String secret) throws IOException {
        return raw(dump, needles(secret));
    }

    private static List<Finding> raw(Path dump, Map<String, byte[]> needles) throws IOException {
        List<Finding> findings = new ArrayList<>();
        try (FileChannel channel = FileChannel.open(dump, StandardOpenOption.READ)) {
            ByteBuffer buffer = channel.map(FileChannel.MapMode.READ_ONLY, 0, channel.size());
            search(buffer, buffer.limit(), 0, needles, findings);
        }
        return findings;
    }

    /** The most findings of one search: after that the file is full of it, and that is known. */
    private static final int MOST_FINDINGS = 50;

    /**
     * Looks for all of {@code needles} in one reading of {@code data} - each in a reading of
     * its own, a secret in two dozen encodings took minutes in a dump of gigabytes.
     *
     * @param starts   a match is taken only if it begins below this: the rest of a window is
     *                 repeated at the start of the next
     * @param base     where {@code data} begins in the file
     * @param findings takes what is found, up to a bound
     * @return whether the bound was reached
     */
    public static boolean search(ByteBuffer data, int starts, long base,
            Map<String, byte[]> needles, List<Finding> findings) {
        List<List<Map.Entry<String, byte[]>>> candidates = new ArrayList<>();
        candidates.add(List.of());
        char[] beginning = new char[1 << 16]; // seclume-allow: indexes, no character of a secret
        for (Map.Entry<String, byte[]> needle : needles.entrySet()) {
            byte[] bytes = needle.getValue();
            if (bytes.length == 0) {
                continue;
            }
            // One byte alone may be followed by any, and by none at the end of the file.
            for (int second = bytes.length > 1 ? bytes[1] & 0xff : 0;
                    second <= (bytes.length > 1 ? bytes[1] & 0xff : 0xff); second++) {
                int two = (bytes[0] & 0xff) << 8 | second;
                if (beginning[two] == 0) {
                    beginning[two] = (char) candidates.size();
                    candidates.add(new ArrayList<>(2));
                }
                candidates.get(beginning[two]).add(needle);
            }
        }
        int limit = data.limit();
        int here = limit > 0 ? data.get(0) & 0xff : 0;
        for (int i = 0; i < starts && i < limit; i++) {
            int next = i + 1 < limit ? data.get(i + 1) & 0xff : 0;
            int at = beginning[here << 8 | next];
            here = next;
            if (at == 0) {
                continue;
            }
            for (Map.Entry<String, byte[]> needle : candidates.get(at)) {
                if (matches(data, i, needle.getValue())) {
                    findings.add(new Finding("raw file", needle.getKey(), base + i,
                            needle.getValue().length));
                    if (findings.size() > MOST_FINDINGS) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static boolean matches(ByteBuffer data, int at, byte[] needle) {
        if (at + needle.length > data.limit()) {
            return false;
        }
        for (int i = 2; i < needle.length; i++) {
            if (data.get(at + i) != needle[i]) {
                return false;
            }
        }
        return true;
    }

    /** The structured scan over every {@code byte[]} and {@code char[]}. */
    public static List<Finding> scanStructured(Path dump, String secret) throws IOException {
        List<Finding> findings = new ArrayList<>();
        Map<String, byte[]> needles = needles(secret);
        byte[] utf16be = needles.get("UTF-16BE");

        HprofParser.forEachPrimitiveArray(dump, (objectId, type, data) -> {
            if (findings.size() > 50) {
                return;
            }
            switch (type) {
                case BYTE -> needles.forEach((encoding, needle) -> {
                    if (!encoding.startsWith("UTF-16")) {
                        check(findings, data, needle, "byte[] " + objectId, encoding);
                    }
                });
                case CHAR -> check(findings, data, utf16be, "char[] " + objectId,
                        "UTF-16BE");
                default -> {
                    // The other types cannot carry a password.
                }
            }
        });
        return findings;
    }

    private static void check(List<Finding> findings, ByteBuffer data, byte[] needle,
                              String source, String encoding) {
        long position = indexOf(data, needle, 0);
        if (position >= 0) {
            findings.add(new Finding(source, encoding, position, needle.length));
        }
    }

    /**
     * Every encoding the same secret can appear in.
     *
     * <p>The one place in this repository where a secret is deliberately put
     * into heap objects: this is the <b>searcher</b>, and it has to build the
     * very byte patterns it looks for. It runs in the test JVM and never in
     * the one being examined - the probe under the microscope is a child
     * process, and its heap is what the dump is of.
     */
    private static Map<String, byte[]> needles(String secret) {
        return SecretEncodings.ofText(secret);
    }

    /** Naive search jumping on the first byte - fast enough for a few needles. */
    private static long indexOf(ByteBuffer haystack, byte[] needle, int from) {
        if (needle.length == 0) {
            return -1;
        }
        int limit = haystack.limit() - needle.length;
        byte first = needle[0];
        outer:
        for (int i = Math.max(from, 0); i <= limit; i++) {
            if (haystack.get(i) != first) {
                continue;
            }
            for (int j = 1; j < needle.length; j++) {
                if (haystack.get(i + j) != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }
}
