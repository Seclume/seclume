package space.seclume.oracle.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.List;
import java.util.SplittableRandom;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;
import space.seclume.oracle.net.OracleColumn;
import space.seclume.oracle.net.TtcRow;

/**
 * Text through a reused array, as in the other drivers - and exactly the text
 * the decoders gave before: one replacement character per bad UTF-8 lead
 * byte, a lone UTF-16 surrogate kept as it came. The references below are
 * the decoders as they were.
 */
class OraTextScratchTest {

    private static final int AL32UTF8 = 873;
    private static final int AL16UTF16 = 2000;

    /** One result set holding {@code value} in a VARCHAR2 of that character set. */
    private static String read(byte[] value, int charset) throws SQLException {
        OracleColumn column = new OracleColumn("T", OracleColumn.TYPE_VARCHAR, 4000, 0, 255,
                255, charset, true);
        try (WireBuffer in = new WireBuffer(value.length + 3)) {
            // Short values only: a byte of length, as the server sends up to 253.
            org.junit.jupiter.api.Assertions.assertTrue(value.length < 0xfe);
            in.putByte((byte) value.length);
            for (byte b : value) {
                in.putByte(b);
            }
            return readRow(in, column);
        }
    }

    private static String readRow(WireBuffer in, OracleColumn column) throws SQLException {
        TtcRow row = new TtcRow(in, List.of(column));
        row.read(0, null);
        try (OraResultBlock block = new OraResultBlock(List.of(column))) {
            block.append(row);
            try (OraResultSet rows = new OraResultSet(block, null)) {
                assertTrue(rows.next());
                String first = rows.getString(1);
                assertEquals(first, rows.getString(1), "read twice through the same arrays");
                return first;
            }
        }
    }

    /** The UTF-8 decoder as it was. */
    private static String oldUtf8(byte[] bytes) {
        int length = bytes.length;
        StringBuilder text = new StringBuilder(length);
        int i = 0;
        while (i < length) {
            int first = bytes[i] & 0xff;
            i++;
            if (first < 0x80) {
                text.append((char) first);
                continue;
            }
            int following = first >= 0xf8 ? -1 : first >= 0xf0 ? 3 : first >= 0xe0 ? 2
                    : first >= 0xc0 ? 1 : -1;
            int end = i + following;
            if (following < 0 || end > length) {
                text.append('�');
                continue;
            }
            int point = first & (0x3f >> following);
            for (int at = i; at < end; at++) {
                int next = bytes[at] & 0xff;
                if ((next & 0xc0) != 0x80) {
                    point = -1;
                    break;
                }
                point = (point << 6) | (next & 0x3f);
            }
            int least = following == 1 ? 0x80 : following == 2 ? 0x800 : 0x10000;
            if (point < least || point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)) {
                point = -1;
            }
            if (point < 0) {
                text.append('�');
                continue;
            }
            i += following;
            text.appendCodePoint(point);
        }
        return text.toString();
    }

    /** The UTF-16 decoder as it was. */
    private static String oldUtf16(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length / 2);
        for (int i = 0; i + 1 < bytes.length; i += 2) {
            text.append((char) (((bytes[i] & 0xff) << 8) | (bytes[i + 1] & 0xff)));
        }
        return text.toString();
    }

    @Test
    void everyValueReadsAsItAlwaysDid() throws SQLException {
        SplittableRandom random = new SplittableRandom(20261202);
        // An empty string is NULL in Oracle, and comes back so.
        assertEquals(null, read(new byte[0], AL32UTF8));
        String[] samples = {"a", "text-123", "Grüße", "東京 🙂", "x".repeat(120),
            "ä".repeat(100)};
        for (String sample : samples) {
            byte[] utf8 = sample.getBytes(StandardCharsets.UTF_8);
            assertEquals(sample, read(utf8, AL32UTF8));
            byte[] utf16 = sample.getBytes(StandardCharsets.UTF_16BE);
            assertEquals(sample, read(utf16, AL16UTF16));
        }
        for (int round = 0; round < 20_000; round++) {
            byte[] bytes = new byte[random.nextInt(1, 40)];
            int kind = random.nextInt(3);
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] = (byte) (kind == 0 ? random.nextInt(0x20, 0x7f)        // ASCII
                        : kind == 1 ? random.nextInt(0x60, 0xe0)                 // some above
                        : random.nextInt(256));                                  // anything
            }
            assertEquals(oldUtf8(bytes), read(bytes, AL32UTF8), "UTF-8, round " + round);
            assertEquals(oldUtf16(bytes), read(bytes, AL16UTF16), "UTF-16, round " + round);
        }
        // A lone high surrogate, then a lone low one: kept, not replaced.
        byte[] lone = {(byte) 0xd8, 0x00, 0x00, 'a', (byte) 0xdc, 0x01};
        assertEquals("\ud800a\udc01", read(lone, AL16UTF16));
    }

    @Test
    void anAsciiValueCostsItsString() throws Exception {
        OracleColumn column = new OracleColumn("T", OracleColumn.TYPE_VARCHAR, 4000, 0, 255,
                255, AL32UTF8, true);
        byte[] value = "text-123".getBytes(StandardCharsets.US_ASCII);
        try (WireBuffer in = new WireBuffer(16)) {
            in.putByte((byte) value.length);
            for (byte b : value) {
                in.putByte(b);
            }
            TtcRow row = new TtcRow(in, List.of(column));
            row.read(0, null);
            try (OraResultBlock block = new OraResultBlock(List.of(column))) {
                block.append(row);
                try (OraResultSet rows = new OraResultSet(block, null)) {
                    assertTrue(rows.next());
                    Object threads = java.lang.management.ManagementFactory.getThreadMXBean();
                    Method allocatedSoFar = Class.forName("com.sun.management.ThreadMXBean")
                            .getMethod("getCurrentThreadAllocatedBytes");
                    String[] kept = new String[10_000];
                    for (int i = 0; i < 20_000; i++) {
                        kept[i % kept.length] = rows.getString(1);
                    }
                    long before = (long) allocatedSoFar.invoke(threads);
                    for (int i = 0; i < kept.length; i++) {
                        kept[i] = rows.getString(1);
                    }
                    long perValue = ((long) allocatedSoFar.invoke(threads) - before)
                            / kept.length;
                    assertEquals("text-123", kept[kept.length - 1]);
                    assertTrue(perValue <= 56, perValue + " bytes per value");
                }
            }
        }
    }
}
