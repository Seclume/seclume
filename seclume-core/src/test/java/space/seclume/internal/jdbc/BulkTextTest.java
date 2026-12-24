package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.Bulk;

class BulkTextTest {

    private static String text(BulkText.Dialect dialect, Object[]... rows) throws IOException {
        BulkText stream = new BulkText(List.of(rows).iterator(), rows[0].length, dialect);
        return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
    }

    @Test
    void postgresqlCsvKeepsNullAndEmptyApart() throws IOException {
        assertEquals(",\"\",\"a \"\"b\"\",\nc\",t,\\x00ff,\"10:00:00\",\"2026-12-22 10:00:00\"\n",
                text(BulkText.Dialect.POSTGRESQL_CSV, new Object[] {null, "", "a \"b\",\nc",
                    true, new byte[] {0, -1}, LocalTime.of(10, 0),
                    LocalDateTime.of(2026, 12, 22, 10, 0)}));
    }

    @Test
    void mysqlHasNoEscapeCharacterAtAll() throws IOException {
        assertEquals("NULL,\"NULL\",\"back\\\\slash \"\"q\"\"\",1,2.5\n",
                text(BulkText.Dialect.MYSQL_LOAD_DATA, new Object[] {null, "NULL",
                    "back\\\\slash \"q\"", true, 2.5}));
    }

    @Test
    void everyNumberIsWrittenAsItIs() throws IOException {
        Object[] numbers = {(byte) 1, (short) 2, 3, 4L, 5.5f, 6.5d,
            new java.math.BigInteger("7"), new java.math.BigDecimal("1E+2")};
        for (BulkText.Dialect dialect : BulkText.Dialect.values()) {
            assertEquals("1,2,3,4,5.5,6.5,7,100\n", text(dialect, numbers));
        }
        assertEquals("NaN,-Infinity\n", text(BulkText.Dialect.POSTGRESQL_CSV, new Object[] {
            Double.NaN, Float.NEGATIVE_INFINITY}));
    }

    /** Read a few bytes at a time, as a driver with a small buffer would; the rows are counted. */
    @Test
    void smallReadsGetEveryByteOnce() throws IOException {
        try (BulkText stream = new BulkText(List.of(new Object[] {"abcdefgh", 1},
                new Object[] {"i", 2}).iterator(), 2, BulkText.Dialect.POSTGRESQL_CSV)) {
            StringBuilder all = new StringBuilder();
            byte[] few = new byte[7];
            for (int n; (n = stream.read(few, 2, 5)) >= 0; ) {
                all.append(new String(few, 2, n, StandardCharsets.US_ASCII));
            }
            assertEquals("\"abcdefgh\",1\n\"i\",2\n", all.toString());
            assertEquals(2, stream.rows());
        }
    }

    /**
     * A read fills what it is given with as many rows as fit - not one row a read, which made
     * a flush of a few dozen bytes each - and breaks a row only at the end of the space:
     * exactly full, larger than the space, Unicode and nulls alike.
     */
    @Test
    void aReadTakesAsManyRowsAsFit() throws IOException {
        List<Object[]> rows = new java.util.ArrayList<>();
        for (int i = 0; i < 1000; i++) {
            rows.add(new Object[] {i, i % 7 == 0 ? null : "zeile-\u00e4\u20ac\ud83d\ude00-" + i});
        }
        String whole = text(BulkText.Dialect.POSTGRESQL_CSV, rows.toArray(new Object[0][]));
        byte[] expected = whole.getBytes(StandardCharsets.UTF_8);
        for (int size : new int[] {1, 7, 64, 65536, expected.length, expected.length + 1}) {
            try (BulkText stream = new BulkText(rows.iterator(), 2, BulkText.Dialect.POSTGRESQL_CSV)) {
                java.io.ByteArrayOutputStream got = new java.io.ByteArrayOutputStream();
                byte[] block = new byte[size];
                int reads = 0;
                for (int n; (n = stream.read(block, 0, size)) >= 0; ) {
                    assertTrue(n > 0, "an empty read");
                    got.write(block, 0, n);
                    reads++;
                }
                assertEquals(whole, got.toString(StandardCharsets.UTF_8), "size " + size);
                assertEquals(1000, stream.rows());
                assertEquals((expected.length + size - 1) / size, reads, "size " + size
                        + ": every read but the last full");
            }
        }
    }

    /**
     * A row refused after rows went out in the same read: the read gives the rows before it,
     * whole, and the next one ends the stream with the refusal - none after it is read.
     */
    @Test
    void aRefusalAfterSomeRowsEndsTheNextRead() throws IOException {
        java.util.concurrent.atomic.AtomicInteger taken = new java.util.concurrent.atomic.AtomicInteger();
        java.util.Iterator<Object[]> rows = new java.util.Iterator<>() {
            @Override
            public boolean hasNext() {
                return true;
            }

            @Override
            public Object[] next() {
                int i = taken.incrementAndGet();
                return new Object[] {i, i == 3 ? new Object() : "r" + i};
            }
        };
        BulkText stream = new BulkText(rows, 2, BulkText.Dialect.MYSQL_LOAD_DATA);
        byte[] block = new byte[4096];
        int n = stream.read(block, 0, block.length);
        String given = new String(block, 0, n, StandardCharsets.UTF_8);
        assertTrue(given.endsWith("\n") && given.split("\n").length == 2, given);
        assertThrows(IOException.class, () -> assertEquals(-1, stream.read(block, 0, block.length)));
        assertEquals(3, taken.get(), "rows read after the refusal");
        assertTrue(stream.explain(new SQLException("the load failed")).getMessage()
                .startsWith("column 2"));
    }

    /** The refusal says which column, and what the load takes instead. */
    @Test
    void aRefusalNamesTheColumnAndTheLoad() {
        for (BulkText.Dialect dialect : BulkText.Dialect.values()) {
            BulkText stream = new BulkText(List.<Object[]>of(new Object[] {1, new Object()})
                    .iterator(), 2, dialect);
            assertThrows(IOException.class, stream::readAllBytes);
            String told = stream.explain(new SQLException("the load failed")).getMessage();
            assertTrue(told.startsWith("column 2: a java.lang.Object is not loaded by "
                    + (dialect == BulkText.Dialect.MYSQL_LOAD_DATA ? "LOAD DATA" : "COPY")), told);
        }
    }

    @Test
    void whatADialectCannotCarryEndsTheStream() {
        for (Object refused : List.of(new Object(), new byte[] {1}, Double.NaN,
                Float.POSITIVE_INFINITY,
                java.time.Instant.EPOCH)) {
            BulkText stream = new BulkText(List.<Object[]>of(new Object[] {refused}).iterator(), 1,
                    BulkText.Dialect.MYSQL_LOAD_DATA);
            IOException ended = assertThrows(IOException.class, stream::readAllBytes);
            SQLException told = stream.explain(new SQLException("the load failed"));
            assertEquals("22005", told.getSQLState(), String.valueOf(refused));
            assertTrue(ended.getCause() instanceof SQLException);
        }
        BulkText csv = new BulkText(List.<Object[]>of(new Object[] {new Object()}).iterator(), 1,
                BulkText.Dialect.POSTGRESQL_CSV);
        assertThrows(IOException.class, csv::readAllBytes);
    }

    /**
     * The caller's rows break off: the stream fails as one that cannot be read - the driver
     * ends the load in the protocol - and the caller gets the exception it threw.
     */
    @Test
    void rowsThatBreakOffEndTheStreamAndComeBackAsTheyWere() {
        IllegalStateException broke = new IllegalStateException("the source is gone");
        for (BulkText.Dialect dialect : BulkText.Dialect.values()) {
            for (boolean inHasNext : new boolean[] {true, false}) {
                BulkText stream = new BulkText(new java.util.Iterator<>() {
                    @Override
                    public boolean hasNext() {
                        if (inHasNext) {
                            throw broke;
                        }
                        return true;
                    }

                    @Override
                    public Object[] next() {
                        throw broke;
                    }
                }, 1, dialect);
                assertThrows(IOException.class, stream::readAllBytes);
                SQLException load = new SQLException("the load failed");
                assertSame(broke, assertThrows(IllegalStateException.class,
                        () -> stream.explain(load)));
                assertTrue(List.of(broke.getSuppressed()).contains(load));
            }
        }
    }

    @Test
    void aLoneSurrogateIsRefusedNotReplaced() throws IOException {
        for (BulkText.Dialect dialect : BulkText.Dialect.values()) {
            for (Object lone : List.of("X\uD800Y", "X\uDC00", "\uD83D", (Object) '\uDFFF')) {
                // Two good rows first: the refusal comes where the text is, not
                // at the start of the load.
                BulkText stream = new BulkText(List.of(new Object[] {1, "a"},
                        new Object[] {2, "b"}, new Object[] {3, lone}).iterator(), 2, dialect);
                IOException broke = assertThrows(IOException.class, stream::readAllBytes);
                SQLException refused = assertInstanceOfSql(broke.getCause());
                assertEquals("22021", refused.getSQLState());
                assertTrue(refused.getMessage().startsWith("column 2:"), refused.getMessage());
                assertFalse(refused.getMessage().contains("X"), "the text itself is not named");
            }
            // A pair is a character, and arrives as its four bytes.
            assertEquals("\"\uD83D\uDE00\"\n", text(dialect, new Object[] {"\uD83D\uDE00"}));
        }
    }

    private static SQLException assertInstanceOfSql(Throwable cause) {
        assertTrue(cause instanceof SQLException, String.valueOf(cause));
        return (SQLException) cause;
    }

    @Test
    void aRowOfTheWrongWidthIsRefused() {
        BulkText stream = new BulkText(List.<Object[]>of(new Object[] {1, 2}).iterator(), 3,
                BulkText.Dialect.POSTGRESQL_CSV);
        assertThrows(IOException.class, stream::readAllBytes);
        assertEquals("22023", stream.explain(new SQLException()).getSQLState());
    }

    @Test
    void namesAreIdentifiersOrRefused() throws SQLException {
        Bulk.identifiers("s.t", new String[] {"a", "\"b c\"", "`d`", "[e]", "f$"});
        for (String table : new String[] {"t;", "t (a)", "t--", "\"t\"\"\"", "1t", "", "a.b.c.d"}) {
            assertEquals("42602", assertThrows(SQLException.class,
                    () -> Bulk.identifiers(table, new String[] {"a"})).getSQLState(), table);
        }
        assertEquals("42602", assertThrows(SQLException.class,
                () -> Bulk.identifiers("t", new String[] {"a) values (1"})).getSQLState());
        assertEquals("42602", assertThrows(SQLException.class,
                () -> Bulk.identifiers("t", new String[0])).getSQLState());
    }

    /** Each database its own spelling: PostgreSQL's of a year before the first one is no MySQL's. */
    @Test
    void aFarYearIsWrittenAsPostgresqlReadsIt() throws IOException {
        assertEquals("\"0044-03-15 10:00:00 BC\",\"12024-01-02 03:04:05\"\n",
                text(BulkText.Dialect.POSTGRESQL_CSV, new Object[] {
                    LocalDateTime.of(-43, 3, 15, 10, 0), LocalDateTime.of(12024, 1, 2, 3, 4, 5)}));
        assertEquals("\"2026-12-22 10:00:00\"\n", text(BulkText.Dialect.MYSQL_LOAD_DATA,
                new Object[] {LocalDateTime.of(2026, 12, 22, 10, 0)}));
    }
}
