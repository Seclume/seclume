package space.seclume.oracle.net;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;

/**
 * The whole answer to a query, against a known answer.
 *
 * <p>The bytes are a {@code python-oracledb} exchange with Oracle Free 23ai for
 * {@code select 42 as answer, 'abc' as text from dual}. Everything has to fall
 * into place at once here: the column description, the row header with its bit
 * vector, the row itself, and Oracle's number format. One field miscounted
 * anywhere and the values come out as plausible nonsense - which is why the
 * expected values are spelled out rather than merely counted.
 */
class TtcResultTest {

    private static final String EXPECTED =
            "10179778C2F43A22195C26D0F8A724BB1E90787E090708072D01050102820200008101"
            + "0200000000000000000106010606414E5357455200000000000000000000608000000103"
            + "00000000020369010103023FFE01040104045445585400000101000000000000000107"
            + "07787E090708072D00021FE801020102000622010200010200000007"
            + "02C12B03616263";

    @Test
    void readsTheColumnsAndTheRowOfTheAnswer() throws Exception {
        byte[] bytes = new byte[EXPECTED.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) Integer.parseInt(EXPECTED.substring(i * 2, i * 2 + 2), 16);
        }
        try (WireBuffer in = new WireBuffer(bytes.length + 16)) {
            for (byte b : bytes) {
                in.putByte(b);
            }
            in.position(0);
            in.limit(bytes.length);

            List<String> values = new ArrayList<>();
            TtcResult result = new TtcResult();
            result.read(in, 0, bytes.length, row -> {
                for (int i = 0; i < row.columnCount(); i++) {
                    values.add(row.text(i));
                }
                // The number also has to come out without a detour through text.
                values.add(Long.toString(row.number(0)));
            });

            assertEquals(List.of("ANSWER", "TEXT"),
                    result.columns().stream().map(OracleColumn::name).toList());
            assertEquals(1, result.rowCount());
            assertEquals(List.of("42", "abc", "42"), values);
        }
    }

    /**
     * The same answer with the last value's length raised from 3 to 5, and
     * two bytes after the answer in the buffer - as the next packet's would
     * be. The row's end is wherever its lengths say; read past the end of the
     * answer it came back as "abcXY". It is refused now.
     */
    @Test
    void aRowThatRunsPastTheEndOfTheAnswerIsRefused() throws Exception {
        String tampered = EXPECTED.substring(0, EXPECTED.length() - 8) + "05616263";
        byte[] bytes = new byte[tampered.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) Integer.parseInt(tampered.substring(i * 2, i * 2 + 2), 16);
        }
        try (WireBuffer in = new WireBuffer(bytes.length + 16)) {
            for (byte b : bytes) {
                in.putByte(b);
            }
            in.putByte((byte) 'X');
            in.putByte((byte) 'Y');
            in.position(0);
            in.limit(bytes.length + 2);

            List<String> values = new ArrayList<>();
            TtcResult result = new TtcResult();
            RuntimeException refused = assertThrows(RuntimeException.class,
                    () -> result.read(in, 0, bytes.length, row -> values.add(row.text(1))));
            assertTrue(refused.getMessage().contains("a row that runs 2 bytes past the end of "
                    + "the answer"), refused.getMessage());
            assertEquals(List.of(), values, "the row reached the handler");
        }
    }

    // ---- implicit results ---------------------------------------------------

    /**
     * The tail of the answer Oracle Free 23ai sent seclume for a block that
     * returned two cursors with {@code DBMS_SQL.RETURN_RESULT} - one over
     * {@code select 'x' as w from dual}, one over a two-column select that
     * finds nothing: the {@code IMPLICIT_RESULT} message (27), then the return
     * parameters, the closing status and the end of the response. The rows
     * are not in it; they are fetched from the two cursor numbers.
     */
    private static final String IMPLICIT =
            "1B010200010101018260800000010100000000020369010101023FFE01010101"
            + "015700000000000000000000010707787E0B1D10303000021FE8000000010500"
            + "0104010282020000810102000000000000000001010101014B00000000000000"
            + "000000020000810102000000000000000001010101014D000001010000000000"
            + "0000010707787E0B1D10303000021FE80000000106080106040126FC7D000104"
            + "010200000000000403010005021F1F01010000000104002F0000000000000000"
            + "000000000400010100000000000101012F001D";

    private static WireBuffer bufferOf(String hex) {
        byte[] bytes = java.util.HexFormat.of().parseHex(hex);
        WireBuffer in = new WireBuffer(bytes.length + 16);
        for (byte b : bytes) {
            in.putByte(b);
        }
        in.position(0);
        in.limit(bytes.length);
        return in;
    }

    @Test
    void readsTheCursorsABlockReturned() throws Exception {
        try (WireBuffer in = bufferOf(IMPLICIT)) {
            TtcResult result = new TtcResult();
            result.read(in, 0, in.limit(), null);

            List<TtcResult.Cursor> cursors = result.implicitResults();
            assertEquals(2, cursors.size());
            assertEquals(5, cursors.get(0).id());
            assertEquals(List.of("W"), cursors.get(0).columns().stream()
                    .map(OracleColumn::name).toList());
            assertEquals(6, cursors.get(1).id());
            // An empty result still describes its columns.
            assertEquals(List.of("K", "M"), cursors.get(1).columns().stream()
                    .map(OracleColumn::name).toList());
            // And the walk went on past them to the call's end: before, it
            // stopped at the message and the status behind it was never read.
            assertTrue(result.ended());
            assertEquals(0, result.errorNumber());
            assertEquals(0, result.rowCount());
        }
    }

    /** The second bit of the call status, which the closing message begins with. */
    @Test
    void saysWhetherATransactionIsOpenBehindTheCall() throws Exception {
        String status = "0403010005021F1F";
        assertEquals(IMPLICIT.indexOf(status), IMPLICIT.lastIndexOf(status));
        for (boolean open : new boolean[] {false, true}) {
            String answer = open ? IMPLICIT.replace(status, "0403010007021F1F") : IMPLICIT;
            try (WireBuffer in = bufferOf(answer)) {
                TtcResult result = new TtcResult();
                result.read(in, 0, in.limit(), null);
                assertTrue(result.ended());
                assertEquals(open, result.transactionOpen());
            }
        }
        assertFalse(new TtcResult().transactionOpen());
    }

    /** A count off the wire larger than the answer could hold is refused before anything is built. */
    @Test
    void aHostileCountIsRefused() {
        try (WireBuffer in = bufferOf("1B047FFFFFFF00" + "1D")) {
            RuntimeException refused = assertThrows(RuntimeException.class,
                    () -> new TtcResult().read(in, 0, in.limit(), null));
            assertTrue(refused.getMessage().contains("implicit results"), refused.getMessage());
        }
    }

    /** A cursor without a number cannot be fetched from: refused, not handed out. */
    @Test
    void aReturnedCursorWithoutANumberIsRefused() {
        // One result, no skipped bytes, a description of no columns, number 0.
        try (WireBuffer in = bufferOf("1B0101" + "00" + "0000" + "00" + "1D000000")) {
            RuntimeException refused = assertThrows(RuntimeException.class,
                    () -> new TtcResult().read(in, 0, in.limit(), null));
            assertTrue(refused.getMessage().contains("cursor number 0"), refused.getMessage());
        }
    }

    /** Cut off in the middle: the walk runs out, it does not read beyond. */
    @Test
    void aTruncatedMessageRunsOutInsteadOfReadingOn() {
        String cut = IMPLICIT.substring(0, 60);
        try (WireBuffer in = bufferOf(cut)) {
            assertThrows(WireBuffer.Truncated.class,
                    () -> new TtcResult().read(in, 0, in.limit(), null));
        }
    }
}
