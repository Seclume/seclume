package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * SQL Server 2025's {@code json} and {@code vector(n)} in their own types:
 * the login asks for both, json reads as text and says it is json, a vector
 * reads as its float[] (and as the JSON array to a text reader) and a float[]
 * parameter goes out as a vector, every bit kept.
 */
@Timeout(120)
class LocalJsonVectorTest {

    private static final String HOST = System.getProperty("seclume.mssql2025.host",
            System.getProperty("seclume.mssql.host", space.seclume.tck.TestHosts.database()));
    private static final int PORT = Integer.getInteger("seclume.mssql2025.port",
            Integer.getInteger("seclume.mssql.port", 1433));

    private String url;
    private boolean vectors;

    @BeforeEach
    void table() throws SQLException {
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-mssql-password"),
                Path.of("..", ".local-mssql-password"))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-mssql-password");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException e) {
            Assumptions.abort("no SQL Server on " + HOST + ":" + PORT);
        }
        url = "jdbc:seclume:sqlserver://" + HOST + ":" + PORT + "/master"
                + "?user=sa&trustServerCertificate=true&provider=file&path="
                + password.toString().replace('\\', '/');
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement();
             ResultSet version = statement.executeQuery(
                     "select cast(serverproperty('ProductMajorVersion') as int)")) {
            version.next();
            vectors = version.getInt(1) >= 17;
            if (!vectors) {
                return;
            }
            statement.execute("drop table if exists seclume_json_vector;"
                    + " create table seclume_json_vector (id int, j json, v vector(3))");
        }
    }

    /** A server that did not say it takes vectors is sent none. */
    @Test
    void anOlderServerIsSentNoVector() throws SQLException {
        Assumptions.assumeTrue(!vectors, "this server takes vectors");
        try (Connection connection = DriverManager.getConnection(url);
             PreparedStatement select = connection.prepareStatement("select ?")) {
            assertEquals("0A000", assertThrows(java.sql.SQLFeatureNotSupportedException.class,
                    () -> select.setObject(1, new float[] {1f})).getSQLState());
            select.setString(1, "still usable");
            try (ResultSet row = select.executeQuery()) {
                row.next();
                assertEquals("still usable", row.getString(1));
            }
        }
    }

    @AfterEach
    void dropTable() throws SQLException {
        if (url != null && vectors) {
            try (Connection connection = DriverManager.getConnection(url);
                 Statement statement = connection.createStatement()) {
                statement.execute("drop table if exists seclume_json_vector");
            }
        }
    }

    @Test
    void jsonAndVectorReadInTheirOwnTypes() throws SQLException {
        Assumptions.assumeTrue(vectors, "not SQL Server 2025");
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement()) {
            statement.execute("insert into seclume_json_vector values"
                    + " (1, '{\"a\":\"\u00e4\u20ac\"}', '[1.5,2,-3]'), (2, null, null)");
            try (ResultSet rows = statement.executeQuery(
                    "select j, v from seclume_json_vector order by id")) {
                ResultSetMetaData meta = rows.getMetaData();
                assertEquals("json", meta.getColumnTypeName(1));
                assertEquals(Types.LONGNVARCHAR, meta.getColumnType(1));
                assertEquals("vector", meta.getColumnTypeName(2));
                assertEquals(3, meta.getPrecision(2));
                assertEquals(float[].class.getName(), meta.getColumnClassName(2));
                rows.next();
                assertEquals("{\"a\":\"\u00e4\u20ac\"}", rows.getString(1));
                assertArrayEquals(new float[] {1.5f, 2f, -3f}, (float[]) rows.getObject(2));
                assertArrayEquals(new float[] {1.5f, 2f, -3f}, rows.getObject(2, float[].class));
                assertEquals("[1.5,2.0,-3.0]", rows.getString(2));
                rows.next();
                assertEquals(null, rows.getString(1));
                assertEquals(null, rows.getObject(2));
            }
        }
    }

    /** Every bit of a float32 kept - text would round it to the server's digits. */
    @Test
    void aFloatArrayGoesOutAsAVector() throws SQLException {
        Assumptions.assumeTrue(vectors, "not SQL Server 2025");
        float[] sent = {0.1f, Float.MIN_VALUE, -1.2345679e30f};
        try (Connection connection = DriverManager.getConnection(url)) {
            try (PreparedStatement insert = connection.prepareStatement(
                    "insert into seclume_json_vector (id, v) values (?, ?)")) {
                insert.setInt(1, 1);
                insert.setObject(2, sent);
                insert.executeUpdate();
            }
            try (PreparedStatement select = connection.prepareStatement(
                    "select v, vector_distance('euclidean', v, ?) from seclume_json_vector");
            ) {
                select.setObject(1, sent);
                try (ResultSet rows = select.executeQuery()) {
                    rows.next();
                    assertArrayEquals(sent, (float[]) rows.getObject(1));
                    assertEquals(0.0, rows.getDouble(2));
                }
            }
            try (PreparedStatement wrong = connection.prepareStatement(
                    "insert into seclume_json_vector (id, v) values (2, ?)")) {
                assertThrows(SQLException.class, () -> wrong.setObject(1, new float[0]));
                wrong.setObject(1, new float[] {1f, 2f});
                assertThrows(SQLException.class, wrong::executeUpdate);
            }
        }
    }
}
