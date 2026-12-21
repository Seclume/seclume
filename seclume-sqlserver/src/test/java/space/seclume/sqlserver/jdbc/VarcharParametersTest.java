package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * ASCII text compared with a {@code varchar} column goes as {@code varchar},
 * so the column is not converted row by row - read off the plan the server
 * cached for the statement. The control, the same statement with
 * {@code varcharParameters=off}, shows the conversion that is gone.
 */
@Timeout(60)
class VarcharParametersTest {

    private static final String HOST =
            System.getProperty("seclume.mssql.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.mssql.port", 1433);

    private static String url;

    @BeforeAll
    static void findTheServer() {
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
    }

    @Test
    void asciiTextComparedWithVarcharIsNotConverted() throws Exception {
        String table = "seclume_vc_" + UUID.randomUUID().toString().substring(0, 8);
        try (Connection c = DriverManager.getConnection(url)) {
            execute(c, "create table " + table + " (code varchar(20) collate "
                    + "SQL_Latin1_General_CP1_CI_AS primary key, label nvarchar(20))");
            try {
                execute(c, "insert into " + table + " values ('abc', N'x'), ('Straße', N'ü')");
                VarcharParameters.forget();

                String asked = "select label from " + table + " where code = ? /* on */";
                assertEquals("x", label(c, asked, "abc"));
                assertEquals("x", label(c, asked, "ABC"), "the column's collation still decides");
                // Not ASCII: nvarchar as before, and still the right row.
                assertEquals("ü", label(c, asked, "Straße"));
                String plan = plans(c, table, "/* on */").stream()
                        .filter(one -> one.contains("@P0 varchar(8000)")).findFirst()
                        .orElseThrow(() -> new AssertionError("no plan with a varchar parameter"));
                assertFalse(plan.contains("CONVERT_IMPLICIT(nvarchar"),
                        "the column is still converted: " + plan);
                assertTrue(plan.contains("Index Seek"), "no seek: " + plan);
            } finally {
                execute(c, "drop table " + table);
            }
        }
    }

    @Test
    void offKeepsNvarcharAndTheConversionShowsIt() throws Exception {
        String table = "seclume_vc_" + UUID.randomUUID().toString().substring(0, 8);
        try (Connection c = DriverManager.getConnection(url + "&varcharParameters=off")) {
            execute(c, "create table " + table + " (code varchar(20) collate "
                    + "SQL_Latin1_General_CP1_CI_AS primary key, label nvarchar(20))");
            try {
                execute(c, "insert into " + table + " values ('abc', N'x')");
                String asked = "select label from " + table + " where code = ? /* off */";
                assertEquals("x", label(c, asked, "abc"));
                String plan = String.join("", plans(c, table, "/* off */"));
                assertTrue(plan.contains("CONVERT_IMPLICIT(nvarchar"),
                        "the control shows no conversion, so the test proves nothing: " + plan);
            } finally {
                execute(c, "drop table " + table);
            }
        }
    }

    @Test
    void nvarcharColumnsStayNvarcharAlsoInATransaction() throws Exception {
        String table = "seclume_vc_" + UUID.randomUUID().toString().substring(0, 8);
        try (Connection c = DriverManager.getConnection(url)) {
            execute(c, "create table " + table + " (code nvarchar(20) primary key)");
            try {
                execute(c, "insert into " + table + " values (N'abc')");
                VarcharParameters.forget();
                c.setAutoCommit(false);
                try (PreparedStatement s = c.prepareStatement(
                        "select count(*) from " + table + " where code = ? /* nv */")) {
                    s.setString(1, "abc");
                    try (ResultSet rows = s.executeQuery()) {
                        rows.next();
                        assertEquals(1, rows.getInt(1));
                    }
                }
                c.commit();
                c.setAutoCommit(true);
                assertTrue(plans(c, table, "/* nv */").stream()
                                .noneMatch(one -> one.contains("@P0 varchar(")),
                        "an nvarchar column was sent a varchar parameter");
            } finally {
                execute(c, "drop table " + table);
            }
        }
    }

    /**
     * The case that stopped Mobility on 20.12.2026: a statement that only ever
     * runs inside a transaction was never asked about, so its text stayed
     * nvarchar and every row of the varchar column was converted.
     */
    @Test
    void asciiTextComparedWithVarcharIsNotConvertedInsideATransaction() throws Exception {
        String table = "seclume_vc_" + UUID.randomUUID().toString().substring(0, 8);
        try (Connection c = DriverManager.getConnection(url)) {
            execute(c, "create table " + table + " (code varchar(20) collate "
                    + "SQL_Latin1_General_CP1_CI_AS primary key, label nvarchar(20))");
            try {
                execute(c, "insert into " + table + " values ('abc', N'x')");
                VarcharParameters.forget();
                c.setAutoCommit(false);
                assertEquals("x", label(c, "select label from " + table
                        + " where code = ? /* tx */", "abc"));
                c.commit();
                c.setAutoCommit(true);
                String plan = plans(c, table, "/* tx */").stream()
                        .filter(one -> one.contains("@P0 varchar(8000)")).findFirst()
                        .orElseThrow(() -> new AssertionError(
                                "inside a transaction the parameter still went as nvarchar"));
                assertFalse(plan.contains("CONVERT_IMPLICIT(nvarchar"),
                        "the column is still converted: " + plan);
                assertTrue(plan.contains("Index Seek"), "no seek: " + plan);
            } finally {
                execute(c, "drop table " + table);
            }
        }
    }

    /**
     * {@code select ? + ?} runs, but cannot be described (error 11503: two
     * untyped parameters in one expression). Inside a transaction that error
     * must cost the caller nothing: the transaction stays open and commits
     * what came before it.
     */
    @Test
    void anUndescribableStatementLeavesTheTransactionCommittable() throws Exception {
        String table = "seclume_vc_" + UUID.randomUUID().toString().substring(0, 8);
        try (Connection c = DriverManager.getConnection(url)) {
            execute(c, "create table " + table + " (code varchar(20) primary key)");
            try {
                VarcharParameters.forget();
                c.setAutoCommit(false);
                execute(c, "insert into " + table + " values ('before')");
                assertEquals("ab", concatenated(c, "select ? + ? /* undescribable */"));
                assertEquals(1, transactionState(c), "the transaction is no longer committable");
                execute(c, "insert into " + table + " values ('after')");
                c.commit();
                c.setAutoCommit(true);
                assertEquals(2, count(c, table), "the work around the question was lost");
            } finally {
                execute(c, "drop table " + table);
            }
        }
    }

    /**
     * With {@code XACT_ABORT ON} any error rolls the transaction back, so the
     * question is not asked there at all - and not remembered as unanswerable
     * either: outside the transaction the same text is asked, and gets varchar.
     */
    @Test
    void underXactAbortTheQuestionIsSkippedAndAskedLater() throws Exception {
        String table = "seclume_vc_" + UUID.randomUUID().toString().substring(0, 8);
        try (Connection c = DriverManager.getConnection(url)) {
            execute(c, "create table " + table + " (code varchar(20) collate "
                    + "SQL_Latin1_General_CP1_CI_AS primary key, label nvarchar(20))");
            try {
                execute(c, "insert into " + table + " values ('abc', N'x')");
                VarcharParameters.forget();
                c.setAutoCommit(false);
                execute(c, "set xact_abort on");
                execute(c, "insert into " + table + " values ('def', N'y')");
                // Asked unguarded, its error 11503 would roll back the insert.
                assertEquals("ab", concatenated(c, "select ? + ? /* xa */"));
                String asked = "select label from " + table + " where code = ? /* xa-later */";
                assertEquals("x", label(c, asked, "abc"));
                c.commit();
                execute(c, "set xact_abort off");
                c.setAutoCommit(true);
                assertEquals(2, count(c, table), "XACT_ABORT rolled the work back");
                assertTrue(plans(c, table, "/* xa-later */").stream()
                                .noneMatch(one -> one.contains("@P0 varchar(")),
                        "under XACT_ABORT the question was asked after all");
                assertEquals("x", label(c, asked, "abc"));
                assertTrue(plans(c, table, "/* xa-later */").stream()
                                .anyMatch(one -> one.contains("@P0 varchar(8000)")),
                        "the skipped question was remembered as unanswerable");
            } finally {
                execute(c, "drop table " + table);
            }
        }
    }

    private static String concatenated(Connection c, String sql) throws SQLException {
        try (PreparedStatement s = c.prepareStatement(sql)) {
            s.setString(1, "a");
            s.setString(2, "b");
            try (ResultSet rows = s.executeQuery()) {
                return rows.next() ? rows.getString(1) : null;
            }
        }
    }

    private static int transactionState(Connection c) throws SQLException {
        try (Statement s = c.createStatement();
             ResultSet rows = s.executeQuery("select xact_state()")) {
            rows.next();
            return rows.getInt(1);
        }
    }

    private static int count(Connection c, String table) throws SQLException {
        try (Statement s = c.createStatement();
             ResultSet rows = s.executeQuery("select count(*) from " + table)) {
            rows.next();
            return rows.getInt(1);
        }
    }

    private static String label(Connection c, String sql, String code) throws SQLException {
        try (PreparedStatement s = c.prepareStatement(sql)) {
            s.setString(1, code);
            try (ResultSet rows = s.executeQuery()) {
                return rows.next() ? rows.getString(1) : null;
            }
        }
    }

    /** The cached plan of the statement whose text carries {@code marker}. */
    private static List<String> plans(Connection c, String table, String marker) throws SQLException {
        try (Statement s = c.createStatement();
             ResultSet rows = s.executeQuery("select cast(qp.query_plan as nvarchar(max)) "
                     + "from sys.dm_exec_query_stats qs "
                     + "cross apply sys.dm_exec_sql_text(qs.sql_handle) st "
                     + "cross apply sys.dm_exec_query_plan(qs.plan_handle) qp "
                     + "where st.text like '%from " + table + " where code = @P0 " + marker.replace("'", "''")
                     + "%' and st.text not like '%dm_exec%'")) {
            List<String> all = new java.util.ArrayList<>();
            while (rows.next()) {
                all.add(rows.getString(1));
            }
            assertFalse(all.isEmpty(), "no cached plan for " + marker);
            return all;
        }
    }

    private static void execute(Connection c, String sql) throws SQLException {
        try (Statement s = c.createStatement()) {
            s.execute(sql);
        }
    }
}
