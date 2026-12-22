package space.seclume.oracle.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.Types;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * {@code prepareCall} with an anonymous PL/SQL block - {@code begin ... end;}
 * or {@code declare ... begin ... end;} - and {@code ?} for its parameters, as
 * ojdbc takes it. Before, such a block went through as a plain query, and
 * registering an output was refused: "this callable statement is a plain
 * query, not a procedure call".
 */
class LocalAnonymousBlockTest {

    private static final String HOST =
            System.getProperty("seclume.oracle.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.oracle.port", 1521);
    private static final String SERVICE =
            System.getProperty("seclume.oracle.service", "FREEPDB1");

    private static String url;

    @BeforeAll
    static void findTheServer() {
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-oracle-password"),
                Path.of("..", ".local-oracle-password"))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-oracle-password");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException e) {
            Assumptions.abort("no Oracle listener on " + HOST + ":" + PORT);
        }
        url = "jdbc:seclume:oracle://" + HOST + ":" + PORT + "/" + SERVICE
                + "?tls=off&user=seclume_test&provider=file&path="
                + password.toString().replace('\\', '/');
    }

    @Test
    void aBeginBlockTakesInputsAndGivesOutputs() throws SQLException {
        try (Connection c = DriverManager.getConnection(url);
             CallableStatement call = c.prepareCall(
                     "begin ? := ? * 2; ? := upper(?) || '?'; end;")) {
            call.registerOutParameter(1, Types.INTEGER);
            call.setInt(2, 21);
            call.registerOutParameter(3, Types.VARCHAR);
            call.setString(4, "abc");
            call.execute();
            assertEquals(42, call.getInt(1));
            assertEquals("ABC?", call.getString(3), "a ? inside a literal is not a parameter");
        }
    }

    @Test
    void aDeclareBlockWithBooleansReadAsNumbers() throws SQLException {
        try (Connection c = DriverManager.getConnection(url);
             CallableStatement call = c.prepareCall("""
                     declare
                       flag boolean := ? > 10;  -- a comment with a ? in it
                     begin
                       ? := case when flag then 1 else 0 end;
                       /* and another ? here */
                       ? := ? + 0.5;
                     end;""")) {
            call.setInt(1, 11);
            call.registerOutParameter(2, Types.INTEGER);
            call.registerOutParameter(3, Types.NUMERIC);
            call.setBigDecimal(4, new BigDecimal("1.25"));
            call.execute();
            assertEquals(1, call.getInt(2));
            assertEquals(0, new BigDecimal("1.75").compareTo(call.getBigDecimal(3)));
        }
    }

    @Test
    void aBlockOpensACursorForTheCaller() throws SQLException {
        try (Connection c = DriverManager.getConnection(url);
             CallableStatement call = c.prepareCall(
                     "begin open ? for select level from dual connect by level <= ?; end;")) {
            call.registerOutParameter(1, Types.REF_CURSOR);
            call.setInt(2, 3);
            call.execute();
            try (ResultSet rows = (ResultSet) call.getObject(1)) {
                int n = 0;
                while (rows.next()) {
                    n++;
                }
                assertEquals(3, n);
            }
        }
    }

    @Test
    void aQQuotedLiteralIsRefusedRatherThanChanged() throws SQLException {
        try (Connection c = DriverManager.getConnection(url)) {
            SQLFeatureNotSupportedException refused = assertThrows(
                    SQLFeatureNotSupportedException.class,
                    () -> c.prepareCall("begin ? := q'[what?]'; end;"));
            assertTrue(refused.getMessage().contains("q-quoted"), refused.getMessage());
        }
    }

    @Test
    void namesAreNotGuessed() throws SQLException {
        try (Connection c = DriverManager.getConnection(url);
             CallableStatement call = c.prepareCall("begin ? := 1; end;")) {
            assertThrows(SQLFeatureNotSupportedException.class,
                    () -> call.registerOutParameter("x", Types.INTEGER));
        }
    }
}
