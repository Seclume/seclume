package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** Bytes bound to a parameter, in each way a statement can send them, against a real server. */
@Timeout(120)
class LocalByteaTest {

    private static final byte[] EVERY = new byte[256];

    private static String url;

    @BeforeAll
    static void findTheServer() {
        url = LocalServer.url();
        for (int i = 0; i < EVERY.length; i++) {
            EVERY[i] = (byte) i;
        }
    }

    private static Connection connect(String more) throws SQLException {
        Connection connection = DriverManager.getConnection(url + more);
        try (Statement statement = connection.createStatement()) {
            statement.execute("create temp table seclume_bytes (id int, b bytea, t text)");
        }
        return connection;
    }

    private static byte[] stored(Connection connection, int id) throws SQLException {
        try (PreparedStatement query = connection.prepareStatement(
                "select b from seclume_bytes where id = ?")) {
            query.setInt(1, id);
            try (ResultSet row = query.executeQuery()) {
                assertTrue(row.next(), "row " + id);
                return row.getBytes(1);
            }
        }
    }

    @Test
    void bytesArriveAsTheyAreHoweverTheyAreSent() throws Exception {
        for (String more : new String[] {"", "&parameterTypes=unspecified",
                "&rewriteBatchedInserts=true"}) {
            try (Connection connection = connect(more);
                 PreparedStatement insert = connection.prepareStatement(
                         "insert into seclume_bytes (id, b) values (?, ?)")) {
                for (int id = 1; id <= 3; id++) {               // parsed, then the plan again
                    insert.setInt(1, id);
                    insert.setBytes(2, EVERY);
                    assertEquals(1, insert.executeUpdate());
                }
                for (int id = 4; id <= 9; id++) {
                    insert.setInt(1, id);
                    insert.setBytes(2, id == 5 ? null : id == 6 ? new byte[0] : EVERY);
                    insert.addBatch();
                }
                insert.executeBatch();
                for (int id = 1; id <= 9; id++) {
                    if (id == 5) {
                        assertNull(stored(connection, id), more);
                    } else {
                        assertArrayEquals(id == 6 ? new byte[0] : EVERY, stored(connection, id),
                                more + " " + id);
                    }
                }
            }
        }
    }

    /** One parameter that is bytes in one row and their text in the next has no type to say. */
    @Test
    void aBatchOfBytesAndTheirTextIsStoredAlike() throws Exception {
        try (Connection connection = connect("");
             PreparedStatement insert = connection.prepareStatement(
                     "insert into seclume_bytes (id, b) values (?, ?)")) {
            insert.setInt(1, 1);
            insert.setBytes(2, new byte[] {1, 2, (byte) 0xfe});
            insert.addBatch();
            insert.setInt(1, 2);
            insert.setString(2, "\\x0102fe");
            insert.addBatch();
            insert.executeBatch();
            assertArrayEquals(stored(connection, 2), stored(connection, 1));
            // And the same statement with bytes alone again.
            insert.setInt(1, 3);
            insert.setBytes(2, EVERY);
            insert.executeUpdate();
            assertArrayEquals(EVERY, stored(connection, 3));
        }
    }

    /** Without a type said, what the column makes of the text: as before. */
    @Test
    void bytesForATextColumnAreTheirTextWhereNoTypeIsSaid() throws Exception {
        try (Connection connection = connect("&parameterTypes=unspecified");
             PreparedStatement insert = connection.prepareStatement(
                     "insert into seclume_bytes (id, t) values (1, ?)")) {
            insert.setBytes(1, new byte[] {'h', 'i', 0});
            insert.executeUpdate();
            try (Statement statement = connection.createStatement();
                 ResultSet row = statement.executeQuery("select t from seclume_bytes")) {
                assertTrue(row.next());
                assertEquals("\\x686900", row.getString(1));
            }
        }
    }
}
