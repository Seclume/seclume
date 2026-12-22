package space.seclume.heapdump;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A match that runs past the end of the value holding it - into the tag and id
 * of the record after it, which are bytes like any other to a search of the
 * file - is overwritten inside the value only. Written over in full, the
 * structure behind it broke, and the copy was refused as unreadable: a real
 * dump redacted with discovery on Linux kept every secret it held.
 */
class StructureOverlapTest {

    @TempDir
    Path directory;

    @Test
    void aMatchReachingIntoTheNextRecordIsOverwrittenInsideItsValueOnly() throws IOException {
        TestHprof h = new TestHprof(8);
        byte[] tail = "a value ending in TAILSECRET".getBytes(StandardCharsets.US_ASCII);
        h.byteArray(0x500, tail, new long[1]);
        h.byteArray(0x600, "the next array".getBytes(StandardCharsets.US_ASCII), new long[1]);
        h.finish();
        h.end();
        byte[] original = h.file.toByteArray();
        Path dump = Files.write(directory.resolve("java_pid1.hprof"), original);

        // The secret as a search of the file meets it: the value's last bytes,
        // then the next record's tag (0x23) and the first bytes of its id.
        ByteArrayOutputStream needle = new ByteArrayOutputStream();
        needle.writeBytes("TAILSECRET".getBytes(StandardCharsets.US_ASCII));
        needle.write(0x23);
        TestHprof.u4(needle, 0);
        byte[] secret = needle.toByteArray();
        assertTrue(indexOf(original, secret) >= 0, "the test dump does not hold the needle");

        Path out = directory.resolve("java_pid1.redacted.hprof");
        Redactor.Report report = Redactor.redact(dump, out,
                List.of(Redactor.Needle.bytes("spanning", secret)), false, Set.of());

        assertEquals(1L, report.named().get("spanning"));
        byte[] copy = Files.readAllBytes(out);
        assertEquals(original.length, copy.length);
        assertEquals(-1, indexOf(copy, secret), "the needle is still in the copy");
        assertEquals(-1, indexOf(copy, "TAILSECRET".getBytes(StandardCharsets.US_ASCII)));
        assertEquals(Attribution.structure(dump), Attribution.structure(out),
                "the structure behind the value was overwritten");
    }

    /**
     * Discovery meets the same: a password parameter at the end of a value
     * runs on into the tag and id of the next record. The value's part is
     * overwritten; what the search makes of the structure behind it - the same
     * as in the original - fails no redaction.
     */
    @Test
    void aDiscoveredShapeRunningIntoTheNextRecordIsOverwrittenInsideItsValue() throws IOException {
        TestHprof h = new TestHprof(8);
        h.byteArray(0x500, "jdbc:x://db/app?password=Kq7Lm2Zr9"
                .getBytes(StandardCharsets.US_ASCII), new long[1]);
        // The next record: tag 0x23 ('#'), then an id that reads as text.
        h.byteArray(0x4142434445464748L, "next".getBytes(StandardCharsets.US_ASCII), new long[1]);
        h.finish();
        h.end();
        byte[] original = h.file.toByteArray();
        Path dump = Files.write(directory.resolve("java_pid2.hprof"), original);
        assertTrue(Discovery.scan(dump, Set.of()).valuesByDetector()
                .containsKey("url-password-parameter"), "the test dump holds no password parameter");

        Path out = directory.resolve("java_pid2.redacted.hprof");
        Redactor.redact(dump, out, List.of(), true, Set.of());

        byte[] copy = Files.readAllBytes(out);
        assertEquals(-1, indexOf(copy, "Kq7Lm2Zr9".getBytes(StandardCharsets.US_ASCII)),
                "the password is still in the copy");
        assertEquals(Attribution.structure(dump), Attribution.structure(out));
    }

    private static int indexOf(byte[] data, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= data.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (data[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }
}
