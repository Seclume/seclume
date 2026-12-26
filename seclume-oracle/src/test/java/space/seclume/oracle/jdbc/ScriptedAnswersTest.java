package space.seclume.oracle.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static space.seclume.oracle.jdbc.ScriptedOracleServer.COMMIT;
import static space.seclume.oracle.jdbc.ScriptedOracleServer.EXECUTE;
import static space.seclume.oracle.jdbc.ScriptedOracleServer.FETCH;
import static space.seclume.oracle.jdbc.ScriptedOracleServer.column;
import static space.seclume.oracle.jdbc.ScriptedOracleServer.number;
import static space.seclume.oracle.jdbc.ScriptedOracleServer.text;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.LocalDate;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

import space.seclume.oracle.jdbc.ScriptedOracleServer.Answer;
import space.seclume.oracle.net.OracleColumn;

/** What the driver makes of an answer, and what it asks: the faults of review round 23. */
class ScriptedAnswersTest {

    private static final int NO_MORE = 1403;

    /** Tables of so many numbers, a hundred to a block, each cursor with a place of its own. */
    private static ScriptedOracleServer tables(int rows) {
        Map<Integer, Integer> places = new HashMap<>();
        return new ScriptedOracleServer(request -> {
            Answer answer = new Answer();
            int cursor;
            if (request.function() == EXECUTE) {
                cursor = 10 + places.size();
                places.put(cursor, 0);
                // The second table's numbers begin at 5000.
                answer.describe(column("ID", OracleColumn.TYPE_NUMBER, 22));
                if (request.text().contains("items")) {
                    places.put(cursor, 5000);
                }
            } else if (request.function() == FETCH) {
                cursor = request.body()[5];              // 3, 5, sequence, token, then it
            } else {
                return answer.end(0, 0, 0);
            }
            answer.header();
            int at = places.get(cursor);
            int last = at / 5000 * 5000 + rows;
            int sent = 0;
            for (; sent < 100 && at < last; sent++) {
                answer.row(number(Integer.toString(++at)));
            }
            places.put(cursor, at);
            return answer.end(at == last ? NO_MORE : 0, sent, cursor);
        });
    }

    @Test
    void everyResultReadsItsOwnCursor() throws Exception {
        ScriptedOracleServer server = tables(300);
        try (Connection connection = server.connect(false);
             PreparedStatement orders = connection.prepareStatement("select id from orders");
             PreparedStatement items = connection.prepareStatement("select id from items")) {
            orders.setFetchSize(100);
            items.setFetchSize(100);
            ResultSet order = orders.executeQuery();
            ResultSet item = items.executeQuery();
            for (int i = 1; i <= 300; i++) {
                assertTrue(order.next(), "the first result ended after " + (i - 1) + " rows");
                assertEquals(i, order.getInt(1));
                assertTrue(item.next(), "the second result ended after " + (i - 1) + " rows");
                assertEquals(5000 + i, item.getInt(1));
            }
            assertFalse(order.next());
            assertFalse(item.next());
        }
    }

    /** The cursor kept for a text is one result's while that is being read. */
    @Test
    void theSameTextTwiceIsTwoCursors() throws Exception {
        ScriptedOracleServer server = tables(300);
        try (Connection connection = server.connect(false);
             PreparedStatement one = connection.prepareStatement("select id from orders");
             PreparedStatement two = connection.prepareStatement("select id from orders")) {
            one.setFetchSize(100);
            two.setFetchSize(100);
            ResultSet first = one.executeQuery();
            assertTrue(first.next());
            ResultSet second = two.executeQuery();
            int rows = 0;
            while (second.next()) {
                assertEquals(++rows, second.getInt(1));
            }
            assertEquals(300, rows);
            for (int i = 2; i <= 300; i++) {
                assertTrue(first.next());
                assertEquals(i, first.getInt(1));
            }
        }
    }

    @Test
    void maxRowsCountsOverAllBlocks() throws Exception {
        ScriptedOracleServer server = tables(1000);
        try (Connection connection = server.connect(false);
             Statement statement = connection.createStatement()) {
            statement.setMaxRows(150);
            for (int fetchSize : new int[] {0, 100}) {
                statement.setFetchSize(fetchSize);
                int rows = 0;
                try (ResultSet result = statement.executeQuery("select id from orders where "
                        + fetchSize + " = " + fetchSize)) {
                    while (result.next()) {
                        rows++;
                    }
                }
                assertEquals(150, rows, "fetch size " + fetchSize);
            }
            assertEquals(2, server.calls(FETCH), "one block more each, not all of the table");
        }
    }

    @Test
    void whatHoldsLocksOrASnapshotIsCommitted() throws Exception {
        for (String sql : new String[] {"select id from orders for update",
            "select id from orders@far", "/* a hint */ select id from orders\nFOR  UPDATE"}) {
            ScriptedOracleServer server = tables(1);
            Connection connection = server.connect(false);
            try (Statement statement = connection.createStatement()) {
                statement.executeQuery(sql).close();
            }
            connection.commit();
            assertEquals(1, server.calls(COMMIT), sql);
        }
        ScriptedOracleServer serializable = tables(1);
        Connection connection = serializable.connect(false);
        connection.setTransactionIsolation(Connection.TRANSACTION_SERIALIZABLE);
        connection.commit();
        try (Statement statement = connection.createStatement()) {
            statement.executeQuery("select id from orders").close();
        }
        connection.rollback();
        assertEquals(1, serializable.calls(COMMIT));
        assertEquals(1, serializable.calls(ScriptedOracleServer.ROLLBACK));
    }

    /** And a plain query still costs no round trip. */
    @Test
    void aQueryAloneIsNotCommitted() throws Exception {
        ScriptedOracleServer server = tables(1);
        Connection connection = server.connect(false);
        try (Statement statement = connection.createStatement()) {
            statement.executeQuery("select id from orders").close();
        }
        connection.commit();
        assertEquals(0, server.calls(COMMIT));
    }

    @Test
    void anOutputLongerThanAPieceIsRead() throws Exception {
        String longOne = "abcdefghij".repeat(40);
        ScriptedOracleServer server = new ScriptedOracleServer(request -> new Answer()
                .outputs(text(longOne), number("42")).end(0, 1, 3));
        try (Connection connection = server.connect(false);
             CallableStatement call = connection.prepareCall("{call p(?, ?)}")) {
            call.registerOutParameter(1, Types.VARCHAR);
            call.registerOutParameter(2, Types.INTEGER);
            call.execute();
            assertEquals(longOne, call.getString(1));
            assertEquals(42, call.getInt(2));
        }
    }

    /** A chunk's length has a length too: up to four bytes of it, whatever they say. */
    @Test
    void aChunksLengthIsFourBytesAtMost() throws Exception {
        for (int digits : new int[] {4, 5}) {
            ScriptedOracleServer server = new ScriptedOracleServer(request -> {
                Answer answer = new Answer().put(7, 0xfe, digits);
                for (int i = 1; i < digits; i++) {
                    answer.put(0);
                }
                return answer.put(3, 'a', 'b', 'c').count(0).count(0).end(0, 1, 3);
            });
            Connection connection = server.connect(false);
            try (CallableStatement call = connection.prepareCall("{call p(?)}")) {
                call.registerOutParameter(1, Types.VARCHAR);
                if (digits == 4) {
                    call.execute();
                    assertEquals("abc", call.getString(1));
                } else {
                    assertThrows(SQLException.class, call::execute);
                }
            }
        }
    }

    @Test
    void anOutputCanBeAPointInTime() throws Exception {
        byte[] stamp = {120, 124, 1, 15, 2, 3, 4, 7, 84, (byte) 0xd4, (byte) 0xc0};
        ScriptedOracleServer server = new ScriptedOracleServer(request -> new Answer()
                .outputs(stamp).end(0, 1, 3));
        try (Connection connection = server.connect(false);
             CallableStatement call = connection.prepareCall("{call p(?)}")) {
            call.registerOutParameter(1, Types.TIMESTAMP);
            call.execute();
            assertEquals(Timestamp.valueOf("2024-01-15 01:02:03.123"), call.getTimestamp(1));
            // And what is no number is said to be none, as an SQLException.
            call.registerOutParameter(1, Types.NUMERIC);
            assertThrows(SQLException.class, call::execute);
        }
    }

    @Test
    void theKeysOfEveryRow() throws Exception {
        for (int rows : new int[] {0, 1, 3}) {
            ScriptedOracleServer server = new ScriptedOracleServer(request -> {
                Answer answer = new Answer();
                if (request.text().contains("where 1 = 0")) {
                    return answer.describe(column("ID", OracleColumn.TYPE_NUMBER, 22),
                            column("NAME", OracleColumn.TYPE_VARCHAR, 40)).end(NO_MORE, 0, 5);
                }
                answer.put(7);
                for (String prefix : new String[] {"", "n"}) {
                    answer.count(rows);
                    for (int row = 1; row <= rows; row++) {
                        answer.value(prefix.isEmpty() ? number(row + ".75") : text("n" + row))
                                .count(0);
                    }
                }
                return answer.end(0, rows, 6);
            });
            try (Connection connection = server.connect(false);
                 PreparedStatement update = connection.prepareStatement(
                         "update t set x = 1", new String[] {"ID", "NAME"})) {
                assertEquals(rows, update.executeUpdate());
                ResultSet keys = update.getGeneratedKeys();
                for (int row = 1; row <= rows; row++) {
                    assertTrue(keys.next());
                    assertEquals(new BigDecimal(row + ".75"), keys.getBigDecimal(1));
                    assertEquals("n" + row, keys.getString("NAME"));
                }
                assertFalse(keys.next());
            }
        }
    }

    @Test
    void aClobIsReadInTheFormItsLocatorNames() throws Exception {
        String value = "Gr\u00fc\u00dfe aus Wien";
        for (boolean varying : new boolean[] {true, false}) {
            byte[] locator = new byte[112];
            locator[1] = 2;
            locator[4] = (byte) (varying ? 0x82 : 0x02);
            byte[] sent = value.getBytes(varying ? StandardCharsets.UTF_16BE
                    : StandardCharsets.UTF_8);
            ScriptedOracleServer server = new ScriptedOracleServer(request -> {
                Answer answer = new Answer();
                if (request.function() == EXECUTE) {
                    answer.describe(column("C", OracleColumn.TYPE_CLOB, 4000)).header();
                    answer.put(7).count(114).put(114, 0, 112);
                    for (byte b : locator) {
                        answer.put(b);
                    }
                    return answer.end(NO_MORE, 1, 5);
                }
                answer.put(14).value(sent).put(8);         // the value, and what goes with it
                for (byte b : locator) {
                    answer.put(b);
                }
                return answer.count(value.length()).end(0, 0, 0);
            });
            try (Connection connection = server.connect(false);
                 Statement statement = connection.createStatement();
                 ResultSet rows = statement.executeQuery("select c from t")) {
                assertTrue(rows.next());
                assertEquals(value, rows.getString(1), "varying characters: " + varying);
                assertEquals(value, rows.getClob(1).getSubString(1, 100));
            }
        }
    }

    @Test
    void whatANumberOrADateCannotHoldIsRefused() throws Exception {
        ScriptedOracleServer server = new ScriptedOracleServer(request -> request.text()
                .contains("insert") ? new Answer().end(0, 1, 6)
                        : new Answer().describe(column("ID", OracleColumn.TYPE_NUMBER, 22))
                                .header().row(number("7")).end(NO_MORE, 1, 5));
        try (Connection connection = server.connect(false)) {
            for (Object value : new Object[] {1e126, -1e126, 1e-131, Double.NaN,
                Float.POSITIVE_INFINITY, new BigDecimal("1E+130"), LocalDate.of(10_000, 1, 1),
                LocalDate.of(-4712, 1, 1), java.time.OffsetDateTime.MAX}) {
                try (PreparedStatement insert = connection.prepareStatement(
                        "insert into t (x) values (?)")) {
                    insert.setObject(1, value);
                    SQLException refused = assertThrows(SQLException.class, insert::executeUpdate,
                            "stored as something else: " + value);
                    assertTrue(refused.getSQLState().startsWith("22"), refused.getSQLState());
                }
                // Nothing went out, and the next statement is read as its own.
                try (Statement statement = connection.createStatement();
                     ResultSet rows = statement.executeQuery("select id from t")) {
                    assertTrue(rows.next());
                    assertEquals(7, rows.getInt(1));
                }
            }
            assertNotEquals(0, server.requests().size());
        }
    }

    /** A value left out because it repeats is left out of that row alone. */
    @Test
    void aBitVectorIsOfOneRow() throws Exception {
        ScriptedOracleServer server = new ScriptedOracleServer(request -> new Answer()
                .describe(column("A", OracleColumn.TYPE_VARCHAR, 10),
                        column("B", OracleColumn.TYPE_NUMBER, 22)).header()
                .row(text("x"), number("1"))
                .put(21).count(1).put(0b10).put(7).value(number("2"))
                .row(text("y"), number("3")).end(NO_MORE, 3, 5));
        try (Connection connection = server.connect(false);
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("select a, b from t")) {
            String[] first = {"x", "x", "y"};
            for (int i = 0; i < 3; i++) {
                assertTrue(rows.next());
                assertEquals(first[i], rows.getString(1));
                assertEquals(i + 1, rows.getInt(2));
            }
        }
    }
}
