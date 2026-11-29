package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.r2dbc.spi.Connection;
import io.r2dbc.spi.ConnectionFactories;
import io.r2dbc.spi.ConnectionFactory;
import io.r2dbc.spi.Result;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import space.seclume.tck.TestHosts;

/**
 * A PL/SQL block's {@code DBMS_SQL.RETURN_RESULT} cursors, through R2DBC.
 *
 * <p>JDBC hands them out one {@code getMoreResults} at a time; R2DBC has a
 * stream of {@link Result}s for that, and each returned cursor has to arrive
 * as one of them, in order, with its rows. Before this the block came back
 * as a single update count and the cursors were never asked for - which,
 * through a JDBC-to-R2DBC bridge, is the kind of loss nobody sees: no error,
 * just fewer results.
 */
class LocalR2dbcOracleImplicitResultsTest {

    private static final String HOST =
            System.getProperty("seclume.oracle.host", TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.oracle.port", 1521);

    private static ConnectionFactory factory;

    @BeforeAll
    static void server() throws Exception {
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-oracle-password"),
                Path.of("..", ".local-oracle-password"))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-oracle-password");
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException e) {
            Assumptions.abort("no Oracle on " + HOST + ":" + PORT);
        }
        factory = ConnectionFactories.get("r2dbc:seclume:oracle://seclume_test@" + HOST + ":"
                + PORT + "/FREEPDB1?tls=off&provider=file&path="
                + password.toString().replace('\\', '/'));
    }

    /** Every result as a line: its rows, or its count. */
    private static List<String> results(String sql, Object... values) {
        return Flux.usingWhen(factory.create(), connection -> {
            io.r2dbc.spi.Statement statement = connection.createStatement(sql);
            for (int i = 0; i < values.length; i++) {
                statement.bind(i, values[i]);
            }
            return Flux.from(statement.execute()).concatMap(result -> Flux.from(result.flatMap(
                    segment -> segment instanceof Result.RowSegment row
                            ? Mono.just("row " + row.row().get(0, String.class))
                            : segment instanceof Result.UpdateCount count
                                    ? Mono.just("count " + count.value())
                                    : Mono.empty()))
                    .collectList().map(lines -> String.join(", ", lines)));
        }, Connection::close).collectList().block(java.time.Duration.ofSeconds(60));
    }

    @Test
    void eachReturnedCursorIsAResultOfItsOwn() {
        List<String> results = results("""
                declare
                    a sys_refcursor;
                    b sys_refcursor;
                    c sys_refcursor;
                begin
                    open a for select 'one' from dual union all select 'two' from dual;
                    dbms_sql.return_result(a);
                    open b for select 'none' from dual where 1 = 0;
                    dbms_sql.return_result(b);
                    open c for select 'three' from dual;
                    dbms_sql.return_result(c);
                end;""");
        assertEquals(List.of("row one, row two", "", "row three"), results);
    }

    /** With a bind, which takes the prepared path rather than the plain one. */
    @Test
    void aBlockWithABindReturnsItsCursorToo() {
        List<String> results = results("""
                declare
                    c sys_refcursor;
                begin
                    open c for select to_char(:n * 2) from dual;
                    dbms_sql.return_result(c);
                end;""", 21);
        assertEquals(List.of("row 42"), results);
    }

    /** A block that returns nothing stays what it was: one update count. */
    @Test
    void aBlockWithoutResultsIsStillOneCount() {
        List<String> results = results("begin null; end;");
        assertEquals(1, results.size(), results::toString);
    }
}
