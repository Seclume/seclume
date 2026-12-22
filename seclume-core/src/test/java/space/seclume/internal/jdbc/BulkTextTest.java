package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
    void whatADialectCannotCarryEndsTheStream() {
        for (Object refused : List.of(new Object(), new byte[] {1}, Double.NaN,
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
}
