package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.MemorySegment;
import java.lang.reflect.Method;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;

/**
 * Text read through a result set's scratch array: one array per value fewer,
 * and the same text - whatever came through the array before, in either
 * width, and with the bounds checked before the array is touched.
 */
class TdsTextScratchTest {

    private static final Charset CP1252 = Charset.forName("windows-1252");

    private static int put(WireBuffer in, String text, Charset charset) {
        int at = in.position();
        in.putBytes(MemorySegment.ofArray(text.getBytes(charset)));
        return at;
    }

    @Test
    void theSameTextWithAndWithoutScratch() {
        TdsValues.Scratch scratch = new TdsValues.Scratch();
        try (WireBuffer in = new WireBuffer(64)) {
            String longText = "Ä".repeat(200) + "€ end";
            int a = put(in, longText, StandardCharsets.UTF_16LE);
            int b = put(in, "Preis 5 €", CP1252);
            int c = put(in, "東京 🙂", StandardCharsets.UTF_16LE);
            int d = put(in, "ok", CP1252);
            int end = in.position();
            for (int round = 0; round < 2; round++) {
                for (TdsValues.Scratch with : new TdsValues.Scratch[] {scratch, null}) {
                    assertEquals(longText, TdsValues.asText(in, TdsTypes.NVARCHAR, a, b - a, 0,
                            CP1252, with));
                    assertEquals("Preis 5 €", TdsValues.asText(in, TdsTypes.BIGVARCHAR, b, c - b,
                            0, CP1252, with));
                    assertEquals("東京 🙂", TdsValues.asText(in, TdsTypes.NVARCHAR, c, d - c, 0,
                            CP1252, with));
                    assertEquals("ok", TdsValues.asText(in, TdsTypes.BIGVARCHAR, d, end - d, 0,
                            CP1252, with), "nothing left over from the longer values");
                    assertEquals("", TdsValues.asText(in, TdsTypes.BIGVARCHAR, d, 0, 0, CP1252,
                            with));
                }
            }
            assertThrows(WireBuffer.Truncated.class, () -> TdsValues.asText(in,
                    TdsTypes.BIGVARCHAR, d, 1 << 20, 0, CP1252, scratch),
                    "a length past the buffer, before any array is made for it");
        }
    }

    @Test
    void everyWindowsCodePageReadsAsItsOwnDecoderReadsIt() {
        byte[] all = new byte[256];
        for (int i = 0; i < all.length; i++) {
            all[i] = (byte) i;
        }
        for (String name : new String[] {"windows-1250", "windows-1251", "windows-1252",
                "windows-1253", "windows-1254", "windows-1255", "windows-1256", "windows-1257",
                "windows-1258", "ISO-8859-1", "US-ASCII"}) {
            Charset charset = Charset.forName(name);
            assertTrue(TdsValues.asciiCompatible(charset), name);
            try (WireBuffer in = new WireBuffer(512)) {
                in.putBytes(MemorySegment.ofArray(all));
                TdsValues.Scratch scratch = new TdsValues.Scratch();
                // The ASCII half alone - the short way - and then with every byte above it.
                assertEquals(new String(all, 0, 128, charset), TdsValues.asText(in,
                        TdsTypes.BIGVARCHAR, 0, 128, 0, charset, scratch), name);
                assertEquals(new String(all, charset), TdsValues.asText(in,
                        TdsTypes.BIGVARCHAR, 0, 256, 0, charset, scratch), name);
                for (int i = 0; i < 256; i++) {
                    assertEquals(new String(all, i, 1, charset), TdsValues.asText(in,
                            TdsTypes.BIGVARCHAR, i, 1, 0, charset, scratch), name + " byte " + i);
                }
            }
        }
        for (String name : new String[] {"windows-31j", "GBK", "x-windows-949", "x-windows-950",
                "UTF-8"}) {
            assertTrue(!TdsValues.asciiCompatible(Charset.forName(name)),
                    name + " is left to its own decoder");
        }
    }

    /** The array is kept while a value fits it, and grows to at least twice its size. */
    @Test
    void theScratchArrayGrowsSeldom() {
        TdsValues.Scratch scratch = new TdsValues.Scratch();
        byte[] first = scratch.take(64);
        assertEquals(64, first.length);
        assertTrue(first == scratch.take(64), "a value as long as the array fits it");
        assertTrue(first == scratch.take(1));
        assertEquals(128, scratch.take(65).length, "doubled, not one byte more");
        assertEquals(1000, scratch.take(1000).length, "or as long as the value, if that is more");
    }

    /**
     * A sql_variant holding single-byte text carries its own collation: the
     * text is read in that, not in the column's code page.
     */
    @Test
    void variantTextIsReadInItsOwnCollation() {
        byte[] text = "Grüße €".getBytes(StandardCharsets.UTF_8);
        try (WireBuffer in = new WireBuffer(64)) {
            in.putByte((byte) TdsTypes.BIGVARCHAR);
            in.putByte((byte) 7);                       // collation (5) and max length (2)
            int utf8 = 1 << 26 | 0x0409;                // a UTF-8 collation, en-US
            in.putByte((byte) utf8);
            in.putByte((byte) (utf8 >>> 8));
            in.putByte((byte) (utf8 >>> 16));
            in.putByte((byte) (utf8 >>> 24));
            in.putByte((byte) 0);                       // no sort id
            in.putByte((byte) 100);
            in.putByte((byte) 0);
            in.putBytes(MemorySegment.ofArray(text));
            for (TdsValues.Scratch with : new TdsValues.Scratch[] {new TdsValues.Scratch(), null}) {
                assertEquals("Grüße €", TdsValues.asText(in, TdsTypes.SQLVARIANT, 0,
                        in.position(), 0, StandardCharsets.ISO_8859_1, with));
            }
        }
    }

    /** A length no buffer holds is refused before an array is made for it, without scratch too. */
    @Test
    void aLengthPastTheBufferMakesNoArray() {
        try (WireBuffer in = new WireBuffer(64)) {
            put(in, "short", StandardCharsets.UTF_16LE);
            assertThrows(WireBuffer.Truncated.class, () -> TdsValues.asText(in,
                    TdsTypes.NVARCHAR, 0, Integer.MAX_VALUE - 1, 0, CP1252, null));
            assertThrows(WireBuffer.Truncated.class, () -> TdsValues.asText(in,
                    TdsTypes.BIGVARCHAR, 0, Integer.MAX_VALUE - 1, 0, CP1252, null));
        }
    }

    @Test
    void aValueCostsItsString() throws Exception {
        Object threads = java.lang.management.ManagementFactory.getThreadMXBean();
        Method allocatedSoFar = Class.forName("com.sun.management.ThreadMXBean")
                .getMethod("getCurrentThreadAllocatedBytes");
        TdsValues.Scratch scratch = new TdsValues.Scratch();
        try (WireBuffer in = new WireBuffer(64)) {
            int at = put(in, "text-123", CP1252);
            String[] kept = new String[10_000];
            for (int i = 0; i < 20_000; i++) {
                kept[i % kept.length] = TdsValues.asText(in, TdsTypes.BIGVARCHAR, at, 8, 0,
                        CP1252, scratch);
            }
            long before = (long) allocatedSoFar.invoke(threads);
            for (int i = 0; i < kept.length; i++) {
                kept[i] = TdsValues.asText(in, TdsTypes.BIGVARCHAR, at, 8, 0, CP1252, scratch);
            }
            long perValue = ((long) allocatedSoFar.invoke(threads) - before) / kept.length;
            assertEquals("text-123", kept[kept.length - 1]);
            // A String of eight Latin-1 characters is 48 bytes; the array on the
            // way added 24 more.
            assertTrue(perValue <= 56, perValue + " bytes per value");
        }
    }
}
