package space.seclume.diff;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Path;
import java.sql.BatchUpdateException;
import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.tck.TestHosts;

/**
 * Every result of a statement, in order, against mssql-jdbc.
 *
 * <p>A T-SQL batch or a procedure answers with result sets and update counts
 * mixed, and which of the server's DONE tokens a driver hands out as a count -
 * and where - is its own decision: an insert inside a trigger, a {@code set},
 * {@code select @x = ...}, DDL, {@code SET NOCOUNT ON}, an OUTPUT clause.
 * Code written against mssql-jdbc walks {@code execute}, {@code getUpdateCount},
 * {@code getResultSet} and {@code getMoreResults} expecting its answers, so each
 * shape here runs through both drivers on the same server and the whole walk
 * is compared: {@code execute}, {@code executeUpdate}, {@code executeQuery} and
 * {@code executeBatch} of plain, prepared and callable statements, with output
 * parameters, return status and generated keys.
 *
 * <p>A driver's own refusal (executeUpdate on rows, say) is compared as a
 * refusal - the words differ, both are the driver's. The differences that are
 * known and deliberate are in {@link #KNOWN}, with the reason; for those the
 * case asserts that the difference is still there, so that the entry - here and
 * in MIGRATING.md - goes the day it is not.
 */
@Timeout(600)
class SqlServerResultSequenceTest {

    /** Shapes where seclume answers otherwise than mssql-jdbc, on purpose. */
    static final Map<String, String> KNOWN = Map.of(
            "sqlserver.errorInTheMiddle",
            "seclume raises a server error from execute itself, once the answer is read; "
                    + "mssql-jdbc only when getMoreResults reaches it, and an application "
                    + "that stops reading early never sees it.",
            "sqlserver.executeUpdateWithoutACount",
            "executeUpdate on a statement that reports no count (set, declare): seclume "
                    + "returns 0, as JDBC says; mssql-jdbc -1.",
            "sqlserver.generatedKeysThenGetResultSet",
            "after execute with generated keys, mssql-jdbc's getResultSet returns the key "
                    + "result set, closed by getGeneratedKeys; seclume returns null and the "
                    + "update count, as execute returned false.",
            "sqlserver.batchOfCalls",
            "CallableStatement.addBatch is refused by seclume: the output parameters of a "
                    + "call belong to one execution.",
            "sqlserver.callEscapeInAStatement",
            "{call p} through a plain Statement is refused by the server as a syntax error; "
                    + "seclume translates it for prepareCall only, mssql-jdbc everywhere.");

    private static String seclumeUrl;

    @BeforeAll
    static void server() {
        int port = Integer.getInteger("seclume.mssql.port", 1433);
        Path secret = TypeCatalogTest.locate(".local-mssql-password");
        String host = System.getProperty("seclume.mssql.host", TestHosts.database());
        TypeCatalogTest.reachable(host, port, secret);
        seclumeUrl = "jdbc:seclume:sqlserver://" + host + ":" + port
                + "/master?user=sa&trustServerCertificate=true&provider=file&path="
                + TypeCatalogTest.slash(secret);
        // The vendor's URL and password come from the differential test.
        try {
            SqlServerDifferentialTest.findTheServer();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @FunctionalInterface
    interface Shape {
        void run(Connection connection, List<String> trace) throws SQLException;
    }

    static final String TABLE = "create table #mres (id int identity primary key, n int)";
    static final String MIXED = "insert into #mres (n) values (1), (2); "
            + "select n from #mres order by n; "
            + "update #mres set n = n + 10; "
            + "select sum(n) from #mres";

    static final String PROC = "mres_seq_proc";
    static final String PROC_BODY = "create or alter procedure " + PROC
            + " @in int, @out int output as begin "
            + "insert into #mres (n) values (@in), (@in + 1); "
            + "select n from #mres order by n; "
            + "update #mres set n = n + 1 where n > @in; "
            + "select @out = count(*) from #mres; "
            + "return 42; end";

    static final String TRIG_TABLE = "mres_seq_trig";

    static final String PROC2 = "mres_seq_proc2";
    static final String PROC2_BODY = "create or alter procedure " + PROC2 + " as begin "
            + "insert into #mres (n) values (1), (2); select n from #mres order by n; "
            + "update #mres set n = n + 1; end";
    static final String PROC3 = "mres_seq_proc3";
    static final String PROC3_BODY = "create or alter procedure " + PROC3 + " as begin "
            + "select 1 as one; insert into #mres (n) values (1), (2); end";
    static final String FN = "mres_seq_fn";

    private static List<Object[]> shapes() {
        List<Object[]> s = new ArrayList<>();
        s.add(shape("execute mixed", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                t.add("execute=" + st.execute(MIXED));
                walk(st, t);
            }
        }));
        s.add(shape("execute nocount on", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                t.add("execute=" + st.execute("set nocount on; " + MIXED + "; set nocount off"));
                walk(st, t);
            }
        }));
        s.add(shape("execute nocount switched mid-way", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                t.add("execute=" + st.execute("insert into #mres (n) values (1); set nocount on; "
                        + "insert into #mres (n) values (2); set nocount off; "
                        + "insert into #mres (n) values (3); select count(*) from #mres"));
                walk(st, t);
            }
        }));
        s.add(shape("execute ddl and set", (c, t) -> {
            try (Statement st = c.createStatement()) {
                t.add("execute=" + st.execute("create table #mres_ddl (n int)"));
                walk(st, t);
                t.add("execute=" + st.execute("set ansi_nulls on"));
                walk(st, t);
                t.add("execute=" + st.execute("declare @x int; set @x = 1; select @x = 2"));
                walk(st, t);
                t.add("execute=" + st.execute("create table #mres_ddl2 (n int); "
                        + "insert into #mres_ddl2 values (1); drop table #mres_ddl2"));
                walk(st, t);
            }
        }));
        s.add(shape("execute zero counts and empty select", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                t.add("execute=" + st.execute("update #mres set n = 1 where 1 = 0; "
                        + "select n from #mres; delete from #mres"));
                walk(st, t);
            }
        }));
        s.add(shape("execute exec procedure text", (c, t) -> {
            setup(c, TABLE, PROC_BODY);
            try (Statement st = c.createStatement()) {
                t.add("execute=" + st.execute("declare @o int; exec " + PROC + " 5, @o output; "
                        + "select @o"));
                walk(st, t);
            }
        }));
        s.add(shape("execute exec procedure under nocount", (c, t) -> {
            setup(c, TABLE, PROC_BODY);
            try (Statement st = c.createStatement()) {
                t.add("execute=" + st.execute("set nocount on; declare @o int; exec " + PROC
                        + " 5, @o output; select @o; set nocount off"));
                walk(st, t);
            }
        }));
        s.add(shape("call execute", (c, t) -> {
            setup(c, TABLE, PROC_BODY);
            try (CallableStatement call = c.prepareCall("{call " + PROC + "(?, ?)}")) {
                call.setInt(1, 5);
                call.registerOutParameter(2, Types.INTEGER);
                t.add("execute=" + call.execute());
                walk(call, t);
                t.add("out=" + call.getInt(2));
            }
        }));
        s.add(shape("call execute with return status", (c, t) -> {
            setup(c, TABLE, PROC_BODY);
            try (CallableStatement call = c.prepareCall("{? = call " + PROC + "(?, ?)}")) {
                call.registerOutParameter(1, Types.INTEGER);
                call.setInt(2, 5);
                call.registerOutParameter(3, Types.INTEGER);
                t.add("execute=" + call.execute());
                walk(call, t);
                t.add("status=" + call.getInt(1) + " out=" + call.getInt(3));
            }
        }));
        s.add(shape("call executeUpdate", (c, t) -> {
            setup(c, TABLE, PROC_BODY);
            try (CallableStatement call = c.prepareCall("{? = call " + PROC + "(?, ?)}")) {
                call.registerOutParameter(1, Types.INTEGER);
                call.setInt(2, 5);
                call.registerOutParameter(3, Types.INTEGER);
                attempt(t, "executeUpdate", () -> "" + call.executeUpdate());
                walkOn(call, t);
                t.add("status=" + call.getInt(1) + " out=" + call.getInt(3));
            }
        }));
        s.add(shape("call executeQuery", (c, t) -> {
            setup(c, TABLE, PROC_BODY);
            try (CallableStatement call = c.prepareCall("{? = call " + PROC + "(?, ?)}")) {
                call.registerOutParameter(1, Types.INTEGER);
                call.setInt(2, 5);
                call.registerOutParameter(3, Types.INTEGER);
                attempt(t, "executeQuery", () -> rows(call.executeQuery()));
                walkOn(call, t);
                t.add("status=" + call.getInt(1) + " out=" + call.getInt(3));
            }
        }));
        s.add(shape("call under nocount", (c, t) -> {
            setup(c, TABLE, PROC_BODY);
            try (Statement st = c.createStatement()) {
                st.execute("set nocount on");
            }
            try (CallableStatement call = c.prepareCall("{? = call " + PROC + "(?, ?)}")) {
                call.registerOutParameter(1, Types.INTEGER);
                call.setInt(2, 5);
                call.registerOutParameter(3, Types.INTEGER);
                t.add("execute=" + call.execute());
                walk(call, t);
                t.add("status=" + call.getInt(1) + " out=" + call.getInt(3));
            }
        }));
        s.add(shape("executeUpdate two counts", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                attempt(t, "executeUpdate", () -> "" + st.executeUpdate(
                        "insert into #mres (n) values (1); insert into #mres (n) values (2), (3)"));
                walkOn(st, t);
            }
        }));
        s.add(shape("executeUpdate count then select", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                attempt(t, "executeUpdate", () -> "" + st.executeUpdate(
                        "insert into #mres (n) values (1); select n from #mres"));
                walkOn(st, t);
            }
        }));
        s.add(shape("executeUpdate select then count", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                attempt(t, "executeUpdate", () -> "" + st.executeUpdate(
                        "select 1; insert into #mres (n) values (1)"));
                walkOn(st, t);
            }
        }));
        s.add(shape("executeUpdate ddl", (c, t) -> {
            try (Statement st = c.createStatement()) {
                attempt(t, "executeUpdate", () -> "" + st.executeUpdate("create table #mres_u (n int)"));
                walkOn(st, t);
                attempt(t, "executeUpdate", () -> "" + st.executeUpdate(
                        "create table #mres_u2 (n int); insert into #mres_u2 values (1), (2)"));
                walkOn(st, t);
            }
        }));
        s.add(shape("executeQuery count then select", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                attempt(t, "executeQuery", () -> rows(st.executeQuery(MIXED)));
                walkOn(st, t);
            }
        }));
        s.add(shape("executeQuery only counts", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                attempt(t, "executeQuery", () -> rows(st.executeQuery(
                        "insert into #mres (n) values (1)")));
                walkOn(st, t);
            }
        }));
        s.add(shape("prepared execute mixed", (c, t) -> {
            setup(c, TABLE);
            try (PreparedStatement ps = c.prepareStatement("insert into #mres (n) values (?), (?); "
                    + "select n from #mres order by n; update #mres set n = n + ?; "
                    + "select sum(n) from #mres")) {
                ps.setInt(1, 1);
                ps.setInt(2, 2);
                ps.setInt(3, 10);
                t.add("execute=" + ps.execute());
                walk(ps, t);
            }
        }));
        s.add(shape("prepared executeUpdate two counts", (c, t) -> {
            setup(c, TABLE);
            try (PreparedStatement ps = c.prepareStatement("insert into #mres (n) values (?); "
                    + "insert into #mres (n) values (?), (?)")) {
                ps.setInt(1, 1);
                ps.setInt(2, 2);
                ps.setInt(3, 3);
                attempt(t, "executeUpdate", () -> "" + ps.executeUpdate());
                walkOn(ps, t);
            }
        }));
        s.add(shape("prepared executeQuery count then select", (c, t) -> {
            setup(c, TABLE);
            try (PreparedStatement ps = c.prepareStatement("insert into #mres (n) values (?); "
                    + "select n from #mres")) {
                ps.setInt(1, 1);
                attempt(t, "executeQuery", () -> rows(ps.executeQuery()));
                walkOn(ps, t);
            }
        }));
        s.add(shape("statement batch", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                st.addBatch("insert into #mres (n) values (1), (2)");
                st.addBatch("update #mres set n = n + 1");
                st.addBatch("insert into #mres (n) values (3); insert into #mres (n) values (4), (5)");
                st.addBatch("delete from #mres where 1 = 0");
                st.addBatch("create table #mres_b (n int)");
                attempt(t, "executeBatch", () -> Arrays.toString(st.executeBatch()));
                walkOn(st, t);
            }
        }));
        s.add(shape("statement batch under nocount", (c, t) -> {
            setup(c, TABLE, "set nocount on");
            try (Statement st = c.createStatement()) {
                st.addBatch("insert into #mres (n) values (1), (2)");
                st.addBatch("update #mres set n = n + 1");
                attempt(t, "executeBatch", () -> Arrays.toString(st.executeBatch()));
            }
        }));
        s.add(shape("statement batch with an exec", (c, t) -> {
            setup(c, TABLE, PROC_BODY);
            try (Statement st = c.createStatement()) {
                st.addBatch("insert into #mres (n) values (1)");
                st.addBatch("declare @o int; exec " + PROC + " 5, @o output");
                st.addBatch("delete from #mres");
                attempt(t, "executeBatch", () -> Arrays.toString(st.executeBatch()));
            }
        }));
        s.add(shape("prepared batch", (c, t) -> {
            setup(c, TABLE);
            try (PreparedStatement ps = c.prepareStatement("update #mres set n = n + ? where n >= ?")) {
                try (Statement st = c.createStatement()) {
                    st.execute("insert into #mres (n) values (1), (2), (3)");
                }
                for (int i = 1; i <= 3; i++) {
                    ps.setInt(1, 0);
                    ps.setInt(2, i);
                    ps.addBatch();
                }
                attempt(t, "executeBatch", () -> Arrays.toString(ps.executeBatch()));
            }
        }));
        s.add(shape("sqlserver.batchOfCalls", (c, t) -> {
            setup(c, TABLE, PROC_BODY);
            try (CallableStatement call = c.prepareCall("{call " + PROC + "(?, ?)}")) {
                for (int i = 1; i <= 2; i++) {
                    call.setInt(1, i);
                    call.setNull(2, Types.INTEGER);
                    call.addBatch();
                }
                attempt(t, "executeBatch", () -> Arrays.toString(call.executeBatch()));
            }
        }));
        s.add(shape("sqlserver.generatedKeysThenGetResultSet", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                t.add("execute=" + st.execute("insert into #mres (n) values (1)",
                        Statement.RETURN_GENERATED_KEYS));
                t.add("keys=" + rows(st.getGeneratedKeys()));
                walk(st, t);
            }
        }));
        s.add(shape("generated keys executeUpdate", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                attempt(t, "executeUpdate", () -> "" + st.executeUpdate(
                        "insert into #mres (n) values (1), (2)", Statement.RETURN_GENERATED_KEYS));
                t.add("keys=" + rows(st.getGeneratedKeys()));
                walkOn(st, t);
            }
        }));
        s.add(shape("generated keys prepared", (c, t) -> {
            setup(c, TABLE);
            try (PreparedStatement ps = c.prepareStatement("insert into #mres (n) values (?)",
                    Statement.RETURN_GENERATED_KEYS)) {
                ps.setInt(1, 7);
                attempt(t, "executeUpdate", () -> "" + ps.executeUpdate());
                t.add("keys=" + rows(ps.getGeneratedKeys()));
                ps.setInt(1, 8);
                t.add("execute=" + ps.execute());
                t.add("keys=" + rows(ps.getGeneratedKeys()));
            }
        }));
        s.add(shape("trigger counts", (c, t) -> {
            setup(c, "if object_id('" + TRIG_TABLE + "') is not null drop table " + TRIG_TABLE,
                    "if object_id('" + TRIG_TABLE + "_log') is not null drop table "
                            + TRIG_TABLE + "_log",
                    "create table " + TRIG_TABLE + " (n int)",
                    "create table " + TRIG_TABLE + "_log (n int)",
                    "create trigger " + TRIG_TABLE + "_t on " + TRIG_TABLE + " after insert as "
                            + "insert into " + TRIG_TABLE + "_log select n from inserted "
                            + "union all select n from inserted");
            try (Statement st = c.createStatement()) {
                t.add("execute=" + st.execute("insert into " + TRIG_TABLE + " values (1)"));
                walk(st, t);
                attempt(t, "executeUpdate", () -> "" + st.executeUpdate(
                        "insert into " + TRIG_TABLE + " values (2), (3)"));
                t.add("execute=" + st.execute("insert into " + TRIG_TABLE + " values (4); "
                        + "select count(*) from " + TRIG_TABLE + "_log"));
                walk(st, t);
            } finally {
                setup(c, "drop table " + TRIG_TABLE, "drop table " + TRIG_TABLE + "_log");
            }
        }));
        s.add(shape("sqlserver.errorInTheMiddle", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                attempt(t, "execute", () -> "" + st.execute("insert into #mres (n) values (1); "
                        + "select 1/0; insert into #mres (n) values (2); select count(*) from #mres"));
                walk(st, t);
            }
        }));
        s.add(shape("getMoreResults past the end", (c, t) -> {
            try (Statement st = c.createStatement()) {
                t.add("execute=" + st.execute("select 1"));
                walk(st, t);
                t.add("more=" + st.getMoreResults() + " count=" + st.getUpdateCount());
            }
        }));
        s.add(shape("prepared executeUpdate insert then select", (c, t) -> {
            setup(c, TABLE);
            try (PreparedStatement ps = c.prepareStatement("insert into #mres (n) values (?); "
                    + "select n from #mres")) {
                ps.setInt(1, 1);
                attempt(t, "executeUpdate", () -> "" + ps.executeUpdate());
                walkOn(ps, t);
            }
        }));
        s.add(shape("prepared executeUpdate update then select", (c, t) -> {
            setup(c, TABLE, "insert into #mres (n) values (1), (2)");
            try (PreparedStatement ps = c.prepareStatement("update #mres set n = n + ?; "
                    + "select n from #mres order by n")) {
                ps.setInt(1, 1);
                attempt(t, "executeUpdate", () -> "" + ps.executeUpdate());
                walkOn(ps, t);
            }
        }));
        s.add(shape("sqlserver.executeUpdateWithoutACount", (c, t) -> {
            try (Statement st = c.createStatement()) {
                attempt(t, "executeUpdate", () -> "" + st.executeUpdate("declare @x int; set @x = 1"));
                walkOn(st, t);
                attempt(t, "executeUpdate", () -> "" + st.executeUpdate("set ansi_nulls on"));
            }
            try (PreparedStatement ps = c.prepareStatement("declare @x int; set @x = ?")) {
                ps.setInt(1, 1);
                attempt(t, "prepared executeUpdate", () -> "" + ps.executeUpdate());
            }
        }));
        s.add(shape("statement batch with set, print and assignment", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                st.addBatch("insert into #mres (n) values (1)");
                st.addBatch("set ansi_nulls on");
                st.addBatch("insert into #mres (n) values (2), (3)");
                st.addBatch("print 'x'");
                st.addBatch("insert into #mres (n) values (4)");
                attempt(t, "executeBatch", () -> Arrays.toString(st.executeBatch()));
                walkOn(st, t);
            }
        }));
        s.add(shape("statement batch with a select assignment", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                st.addBatch("insert into #mres (n) values (1)");
                st.addBatch("declare @x int; select @x = 1");
                st.addBatch("insert into #mres (n) values (2), (3)");
                attempt(t, "executeBatch", () -> Arrays.toString(st.executeBatch()));
            }
        }));
        s.add(shape("statement batch with a failing entry", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                st.addBatch("insert into #mres (n) values (1)");
                st.addBatch("insert into #mres (id, n) values (1, 1)");
                st.addBatch("insert into #mres (n) values (2), (3)");
                attempt(t, "executeBatch", () -> Arrays.toString(st.executeBatch()));
            }
        }));
        s.add(shape("output clause", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                t.add("execute=" + st.execute("insert into #mres (n) output inserted.id values (1), (2)"));
                walk(st, t);
                attempt(t, "executeQuery", () -> rows(st.executeQuery(
                        "insert into #mres (n) output inserted.id values (3)")));
                walkOn(st, t);
                attempt(t, "executeUpdate", () -> "" + st.executeUpdate(
                        "insert into #mres (n) output inserted.id values (4)"));
                walkOn(st, t);
            }
            try (PreparedStatement ps = c.prepareStatement(
                    "insert into #mres (n) output inserted.id values (?)")) {
                ps.setInt(1, 5);
                t.add("prepared execute=" + ps.execute());
                walk(ps, t);
            }
        }));
        s.add(shape("select into and merge", (c, t) -> {
            setup(c, TABLE, "insert into #mres (n) values (1), (2)");
            try (Statement st = c.createStatement()) {
                t.add("execute=" + st.execute("select n into #mres_into from #mres; "
                        + "merge #mres_into as t using (select 3 as n) as s on t.n = s.n "
                        + "when not matched then insert (n) values (s.n);"));
                walk(st, t);
            }
        }));
        s.add(shape("info message between", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                t.add("execute=" + st.execute("insert into #mres (n) values (1); "
                        + "raiserror('note', 1, 1); select n from #mres"));
                walk(st, t);
            }
        }));
        s.add(shape("prepared on a trigger table", (c, t) -> {
            setup(c, "if object_id('" + TRIG_TABLE + "2') is not null drop table " + TRIG_TABLE + "2",
                    "if object_id('" + TRIG_TABLE + "2_log') is not null drop table "
                            + TRIG_TABLE + "2_log",
                    "create table " + TRIG_TABLE + "2 (n int)",
                    "create table " + TRIG_TABLE + "2_log (n int)",
                    "create trigger " + TRIG_TABLE + "2_t on " + TRIG_TABLE + "2 after insert as "
                            + "begin insert into " + TRIG_TABLE + "2_log select n from inserted "
                            + "union all select n from inserted; update " + TRIG_TABLE
                            + "2_log set n = n; end");
            try (PreparedStatement ps = c.prepareStatement(
                    "insert into " + TRIG_TABLE + "2 values (?)")) {
                ps.setInt(1, 1);
                t.add("execute=" + ps.execute());
                walk(ps, t);
                ps.setInt(1, 2);
                attempt(t, "executeUpdate", () -> "" + ps.executeUpdate());
                walkOn(ps, t);
            } finally {
                setup(c, "drop table " + TRIG_TABLE + "2", "drop table " + TRIG_TABLE + "2_log");
            }
            try (Statement st = c.createStatement()) {
                setup(c, "if object_id('" + TRIG_TABLE + "3') is not null drop table "
                                + TRIG_TABLE + "3",
                        "if object_id('" + TRIG_TABLE + "3_log') is not null drop table "
                                + TRIG_TABLE + "3_log",
                        "create table " + TRIG_TABLE + "3 (n int)",
                        "create table " + TRIG_TABLE + "3_log (n int)",
                        "create trigger " + TRIG_TABLE + "3_t on " + TRIG_TABLE + "3 after insert as "
                                + "update " + TRIG_TABLE + "3_log set n = n");
                setup(c, "insert into " + TRIG_TABLE + "3_log values (1), (2)");
                t.add("statement execute=" + st.execute("insert into " + TRIG_TABLE + "3 values (1)"));
                walk(st, t);
                attempt(t, "statement executeUpdate", () -> "" + st.executeUpdate(
                        "insert into " + TRIG_TABLE + "3 values (1)"));
            } finally {
                setup(c, "drop table " + TRIG_TABLE + "3", "drop table " + TRIG_TABLE + "3_log");
            }
        }));
        s.add(shape("procedure without outputs", (c, t) -> {
            setup(c, TABLE, PROC2_BODY);
            try (Statement st = c.createStatement()) {
                t.add("exec execute=" + st.execute("exec " + PROC2));
                walk(st, t);
            }
            try (CallableStatement call = c.prepareCall("{call " + PROC2 + "}")) {
                t.add("call execute=" + call.execute());
                walk(call, t);
                attempt(t, "call executeUpdate", () -> "" + call.executeUpdate());
                walkOn(call, t);
            }
            try (PreparedStatement ps = c.prepareStatement("exec " + PROC2)) {
                t.add("prepared exec execute=" + ps.execute());
                walk(ps, t);
            }
        }));
        s.add(shape("sqlserver.callEscapeInAStatement", (c, t) -> {
            setup(c, TABLE, PROC2_BODY);
            try (Statement st = c.createStatement()) {
                t.add("escape execute=" + st.execute("{call " + PROC2 + "}"));
                walk(st, t);
            }
        }));
        s.add(shape("procedure that selects first", (c, t) -> {
            setup(c, TABLE, PROC3_BODY);
            try (CallableStatement call = c.prepareCall("{call " + PROC3 + "}")) {
                attempt(t, "call executeUpdate", () -> "" + call.executeUpdate());
                walkOn(call, t);
                t.add("call execute=" + call.execute());
                walk(call, t);
            }
        }));
        s.add(shape("scalar function", (c, t) -> {
            setup(c, "create or alter function dbo." + FN + "(@n int) returns int as begin "
                    + "return @n * 3 end");
            try (CallableStatement call = c.prepareCall("{? = call dbo." + FN + "(?)}")) {
                call.registerOutParameter(1, Types.INTEGER);
                call.setInt(2, 14);
                t.add("execute=" + call.execute());
                walk(call, t);
                t.add("value=" + call.getInt(1));
            }
        }));
        s.add(shape("generated keys count first", (c, t) -> {
            setup(c, TABLE);
            try (Statement st = c.createStatement()) {
                t.add("execute=" + st.execute("insert into #mres (n) values (1)",
                        Statement.RETURN_GENERATED_KEYS));
                t.add("count=" + st.getUpdateCount());
                t.add("keys=" + rows(st.getGeneratedKeys()));
            }
            try (PreparedStatement ps = c.prepareStatement("insert into #mres (n) values (?)",
                    Statement.RETURN_GENERATED_KEYS)) {
                ps.setInt(1, 8);
                t.add("execute=" + ps.execute());
                t.add("count=" + ps.getUpdateCount());
                t.add("keys=" + rows(ps.getGeneratedKeys()));
            }
        }));
        return s;
    }

    private static Object[] shape(String name, Shape shape) {
        return new Object[] {name, shape};
    }

    @Test
    void everyShapeWalksAsWithMssqlJdbc() throws Exception {
        StringBuilder report = new StringBuilder();
        List<String> wrong = new ArrayList<>();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Object[] s : shapes()) {
            String name = (String) s[0];
            Shape shape = (Shape) s[1];
            List<String> vendor = trace(SqlServerDifferentialTest.vendor(), shape);
            List<String> seclume = trace(DriverManager.getConnection(seclumeUrl), shape);
            boolean same = vendor.equals(seclume);
            report.append(same ? "SAME  " : "DIFF  ").append(name).append('\n')
                    .append("  mssql-jdbc: ").append(vendor).append('\n')
                    .append("  seclume:    ").append(seclume).append('\n');
            if (KNOWN.containsKey(name)) {
                seen.add(name);
                if (same) {
                    wrong.add(name + " agrees now - take it out of KNOWN and MIGRATING.md");
                }
            } else if (!same) {
                wrong.add(name + ": mssql-jdbc " + vendor + ", seclume " + seclume);
            }
        }
        java.nio.file.Files.createDirectories(Path.of("target"));
        java.nio.file.Files.writeString(Path.of("target", "result-sequence.txt"), report);
        assertEquals(KNOWN.keySet(), seen, "every known difference has its shape");
        assertEquals(List.of(), wrong, report.toString());
    }

    private static List<String> trace(Connection opened, Shape shape) {
        List<String> trace = new ArrayList<>();
        try (Connection connection = opened) {
            shape.run(connection, trace);
        } catch (SQLException e) {
            trace.add("failed " + describe(e));
        }
        return trace;
    }

    static void setup(Connection connection, String... statements) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            for (String sql : statements) {
                statement.execute(sql);
            }
        }
    }

    @FunctionalInterface
    interface Step {
        String run() throws SQLException;
    }

    static void attempt(List<String> trace, String what, Step step) {
        try {
            trace.add(what + "=" + step.run());
        } catch (BatchUpdateException e) {
            trace.add(what + " threw " + describe(e) + " counts " + Arrays.toString(e.getUpdateCounts()));
        } catch (SQLException e) {
            trace.add(what + " threw " + describe(e));
        }
    }

    /** From the current result on: rows or a count, to the end. */
    static void walk(Statement statement, List<String> trace) throws SQLException {
        for (int guard = 0; guard < 30; guard++) {
            ResultSet rows;
            try {
                rows = statement.getResultSet();
            } catch (SQLException e) {
                trace.add("getResultSet threw " + describe(e));
                return;
            }
            if (rows != null) {
                try {
                    trace.add("rows" + rows(rows));
                } catch (SQLException e) {
                    trace.add("rows threw " + describe(e));
                }
            } else {
                int count;
                try {
                    count = statement.getUpdateCount();
                } catch (SQLException e) {
                    trace.add("getUpdateCount threw " + describe(e));
                    return;
                }
                if (count == -1) {
                    trace.add("end");
                    return;
                }
                trace.add("count " + count);
            }
            try {
                statement.getMoreResults();
            } catch (SQLException e) {
                trace.add("getMoreResults threw " + describe(e));
            }
        }
        trace.add("...");
    }

    /** After executeUpdate or executeQuery: whatever comes after the result they took. */
    static void walkOn(Statement statement, List<String> trace) throws SQLException {
        try {
            statement.getMoreResults();
        } catch (SQLException e) {
            trace.add("getMoreResults threw " + describe(e));
        }
        trace.add("then:");
        walk(statement, trace);
    }

    static String rows(ResultSet rows) throws SQLException {
        if (rows == null) {
            return "null";
        }
        List<String> out = new ArrayList<>();
        try (rows) {
            int columns = rows.getMetaData().getColumnCount();
            while (rows.next()) {
                StringBuilder row = new StringBuilder();
                for (int i = 1; i <= columns; i++) {
                    row.append(i > 1 ? "," : "").append(rows.getString(i));
                }
                out.add(row.toString());
            }
        }
        return out.toString();
    }

    /**
     * A server error by its number and state; the driver's own refusal only as
     * one - its words and its SQLState are each driver's own.
     */
    static String describe(SQLException e) {
        return e.getErrorCode() == 0 ? "a refusal of the driver"
                : e.getSQLState() + "/" + e.getErrorCode();
    }
}
