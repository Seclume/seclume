package space.seclume.heapcheck;

import java.io.IOException;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import space.seclume.tck.HeapDumpScanner;

/**
 * The raw search over a file of any size: {@code strings | grep}, in mapped
 * windows of at most {@link #WINDOW} bytes with {@code long} positions. A
 * {@code MappedByteBuffer} cannot hold more than {@code Integer.MAX_VALUE}
 * bytes, and a production heap's dump is larger than that.
 *
 * <p>Each window reaches past its end by the needle's length less one, so a
 * match across the boundary is found - and counted only in the window it
 * starts in. Like {@link HeapDumpScanner}, it stops after 51 findings.
 */
final class RawSearch {

    /** The most that is mapped at once. */
    static final long WINDOW = 1L << 30;

    private static final int MAX_FINDINGS = 50;

    private RawSearch() {
    }

    static List<HeapDumpScanner.Finding> search(Path file, Map<String, byte[]> needles)
            throws IOException {
        return search(file, needles, WINDOW);
    }

    static List<HeapDumpScanner.Finding> search(Path file, Map<String, byte[]> needles,
            long window) throws IOException {
        List<HeapDumpScanner.Finding> findings = new ArrayList<>();
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ)) {
            long size = channel.size();
            for (Map.Entry<String, byte[]> entry : needles.entrySet()) {
                byte[] needle = entry.getValue();
                if (needle.length == 0) {
                    continue;
                }
                for (long start = 0; start + needle.length <= size; start += window) {
                    long length = Math.min(size - start, window + needle.length - 1);
                    MappedByteBuffer data = channel.map(FileChannel.MapMode.READ_ONLY, start,
                            length);
                    int last = (int) Math.min(window - 1, length - needle.length);
                    for (int i = indexOf(data, needle, 0, last); i >= 0;
                            i = indexOf(data, needle, i + 1, last)) {
                        findings.add(new HeapDumpScanner.Finding("raw file", entry.getKey(),
                                start + i, needle.length));
                        if (findings.size() > MAX_FINDINGS) {
                            return findings;
                        }
                    }
                }
            }
        }
        return findings;
    }

    /** The first match starting in {@code from..last}, or -1. */
    private static int indexOf(MappedByteBuffer data, byte[] needle, int from, int last) {
        byte first = needle[0];
        outer:
        for (int i = from; i <= last; i++) {
            if (data.get(i) != first) {
                continue;
            }
            for (int j = 1; j < needle.length; j++) {
                if (data.get(i + j) != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }
}
