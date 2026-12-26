package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import io.r2dbc.spi.Connection;
import io.r2dbc.spi.ConnectionFactories;
import io.r2dbc.spi.ConnectionFactory;
import io.r2dbc.spi.R2dbcBadGrammarException;
import io.r2dbc.spi.Result;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import space.seclume.tck.TestHosts;

/**
 * The same R2DBC cases against all four databases, each in its own SQL: its
 * placeholders ({@code $1}, {@code ?}, {@code @name}, {@code :name}), its
 * identity column, its way of making a thousand rows. What R2DBC promises
 * does not depend on which database is underneath, and neither may the
 * answer.
 */
@Timeout(180)
class LocalR2dbcFourDatabasesTest {

    private static final Duration WAIT = Duration.ofSeconds(60);

    /** One database: where it is and how it spells things. */
    record Db(String name, String protocol, int port, String database, String user,
              String passwordFile, String extra, String p1, String p2, String identity,
              String drop, String thousand) {

        @Override
        public String toString() {
            return name;
        }

        Path password() {
            Path password = null;
            for (Path candidate : List.of(Path.of(passwordFile), Path.of("..", passwordFile))) {
                if (Files.exists(candidate)) {
                    password = candidate.toAbsolutePath().normalize();
                }
            }
            Assumptions.assumeTrue(password != null, "no " + passwordFile);
            return password;
        }

        ConnectionFactory factory() {
            Path password = password();
            String host = TestHosts.database();
            try (Socket probe = new Socket()) {
                probe.connect(new InetSocketAddress(host, port), 2000);
            } catch (IOException e) {
                Assumptions.abort("no " + name + " on " + host + ":" + port);
            }
            return ConnectionFactories.get("r2dbc:seclume:" + protocol + "://" + user + "@" + host
                    + ":" + port + "/" + database + "?provider=file&path="
                    + password.toString().replace('\\', '/') + extra);
        }

        String table() {
            return "zl_r2dbc_" + protocol;
        }
    }

    static List<Db> databases() {
        return List.of(
                new Db("PostgreSQL", "postgresql", 5433, "seclume_test", "seclume_test",
                        ".local-pgtls-password", "&trustServerCertificate=true&tls=prefer",
                        "$1", "$2", "id serial primary key, name varchar(40), n int",
                        "drop table if exists %s",
                        "select generate_series(1, 1000)::bigint"),
                new Db("MySQL", "mysql", 3307, "seclume_test", "seclume_test",
                        ".local-mysql-password", "&allowPublicKeyRetrieval=true&allowLegacyHashOverUnverifiedTls=true&tls=prefer",
                        "?", "?", "id int auto_increment primary key, name varchar(40), n int",
                        "drop table if exists %s",
                        "with recursive s(n) as (select 1 union all select n + 1 from s "
                                + "where n < 1000) select n from s"),
                new Db("SQL Server", "sqlserver", 1433, "master", "sa",
                        ".local-mssql-password", "&trustServerCertificate=true&allowCleartextOverUnverifiedTls=true",
                        "@a", "@b", "id int identity primary key, name nvarchar(40), n int",
                        "drop table if exists %s",
                        "select top 1000 row_number() over (order by (select null)) "
                                + "from sys.all_objects a cross join sys.all_objects b"),
                new Db("Oracle", "oracle", 1521, "FREEPDB1", "seclume_test",
                        ".local-oracle-password", "&tls=off",
                        ":a", ":b",
                        "id number generated always as identity primary key, "
                                + "name varchar2(40), n number(9)",
                        "begin execute immediate 'drop table %s purge'; "
                                + "exception when others then null; end;",
                        "select level from dual connect by level <= 1000"));
    }

    private static void run(ConnectionFactory factory, String sql) {
        Mono.usingWhen(factory.create(),
                c -> Flux.from(c.createStatement(sql).execute())
                        .concatMap(Result::getRowsUpdated).then(),
                Connection::close).block(WAIT);
    }

    private static ConnectionFactory withTable(Db db) {
        ConnectionFactory factory = db.factory();
        run(factory, String.format(db.drop(), db.table()));
        run(factory, "create table " + db.table() + " (" + db.identity() + ")");
        return factory;
    }

    private static Mono<Long> count(Connection c, String sql) {
        return Mono.from(c.createStatement(sql).execute())
                .flatMap(r -> Mono.from(r.map((row, meta) ->
                        row.get(0, Number.class).longValue())));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void rowsGoInByPlaceholderAndComeBack(Db db) {
        ConnectionFactory factory = withTable(db);
        String table = db.table();
        Long inserted = Mono.usingWhen(factory.create(),
                c -> Flux.from(c.createStatement("insert into " + table + " (name, n) values ("
                                + db.p1() + ", " + db.p2() + ")")
                                .bind(0, "a").bind(1, 1).add()
                                .bind(0, "b").bind(1, 2).add()
                                .bind(0, "c").bind(1, 3).execute())
                        .concatMap(Result::getRowsUpdated).reduce(0L, Long::sum),
                Connection::close).block(WAIT);
        assertEquals(3L, inserted);

        List<String> names = Flux.usingWhen(factory.create(),
                c -> Flux.from(c.createStatement("select name, n from " + table + " where n >= "
                                + db.p1() + " order by n").bind(0, 2).execute())
                        .concatMap(r -> r.map((row, meta) ->
                                row.get("name", String.class) + row.get("n", Number.class)
                                        .intValue())),
                Connection::close).collectList().block(WAIT);
        assertEquals(List.of("b2", "c3"), names);
        run(factory, String.format(db.drop(), table));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void theGeneratedKeyComesBack(Db db) {
        ConnectionFactory factory = withTable(db);
        Number id = Mono.usingWhen(factory.create(),
                c -> Mono.from(c.createStatement("insert into " + db.table()
                                + " (name, n) values (" + db.p1() + ", 7)")
                                .bind(0, "keyed").returnGeneratedValues("id").execute())
                        .flatMap(r -> Mono.from(r.map((row, meta) -> row.get(0, Number.class)))),
                Connection::close).block(WAIT);
        assertTrue(id != null && id.longValue() > 0, "no generated id: " + id);
        run(factory, String.format(db.drop(), db.table()));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aRollbackUndoesAndASavepointKeepsWhatCameBefore(Db db) {
        ConnectionFactory factory = withTable(db);
        String table = db.table();
        Long kept = Mono.usingWhen(factory.create(),
                c -> Mono.from(c.beginTransaction())
                        .then(Mono.from(c.createStatement("insert into " + table
                                + " (name, n) values ('kept', 10)").execute())
                                .flatMap(r -> Mono.from(r.getRowsUpdated())))
                        .then(Mono.from(c.createSavepoint("s1")))
                        .then(Mono.from(c.createStatement("insert into " + table
                                + " (name, n) values ('undone', 11)").execute())
                                .flatMap(r -> Mono.from(r.getRowsUpdated())))
                        .then(Mono.from(c.rollbackTransactionToSavepoint("s1")))
                        .then(Mono.from(c.commitTransaction()))
                        .then(count(c, "select count(*) from " + table + " where n in (10, 11)")),
                Connection::close).block(WAIT);
        assertEquals(1L, kept);

        Long gone = Mono.usingWhen(factory.create(),
                c -> Mono.from(c.beginTransaction())
                        .then(Mono.from(c.createStatement("insert into " + table
                                + " (name, n) values ('gone', 20)").execute())
                                .flatMap(r -> Mono.from(r.getRowsUpdated())))
                        .then(Mono.from(c.rollbackTransaction()))
                        .then(count(c, "select count(*) from " + table + " where n = 20")),
                Connection::close).block(WAIT);
        assertEquals(0L, gone);
        run(factory, String.format(db.drop(), table));
    }

    /**
     * A read-only, serializable transaction is that transaction's: once it
     * ended, the same connection writes again and is back at its isolation
     * level. It stayed read-only, and the next transaction's insert failed.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aReadOnlyTransactionEndsWithItsTransaction(Db db) {
        ConnectionFactory factory = withTable(db);
        String table = db.table();
        io.r2dbc.spi.TransactionDefinition readOnly = new io.r2dbc.spi.TransactionDefinition() {
            @Override
            @SuppressWarnings("unchecked")
            public <T> T getAttribute(io.r2dbc.spi.Option<T> option) {
                if (option.equals(io.r2dbc.spi.TransactionDefinition.READ_ONLY)) {
                    return (T) Boolean.TRUE;
                }
                if (option.equals(io.r2dbc.spi.TransactionDefinition.ISOLATION_LEVEL)) {
                    return (T) io.r2dbc.spi.IsolationLevel.SERIALIZABLE;
                }
                return null;
            }
        };
        String after = Mono.usingWhen(factory.create(),
                c -> {
                    io.r2dbc.spi.IsolationLevel before = c.getTransactionIsolationLevel();
                    // Nothing read inside: Oracle's serializable snapshot is older
                    // than the table made a moment ago, ORA-01466.
                    return Mono.from(c.beginTransaction(readOnly))
                            .then(Mono.from(c.commitTransaction()))
                            .then(Mono.from(c.beginTransaction()))
                            .then(Mono.from(c.createStatement("insert into " + table
                                    + " (name, n) values ('written', 30)").execute())
                                    .flatMap(r -> Mono.from(r.getRowsUpdated())))
                            .then(Mono.from(c.commitTransaction()))
                            .then(count(c, "select count(*) from " + table + " where n = 30"))
                            .map(rows -> rows + " " + before.equals(c.getTransactionIsolationLevel()));
                },
                Connection::close).block(WAIT);
        assertEquals("1 true", after);
        run(factory, String.format(db.drop(), table));
    }

    /**
     * Logged in, a statement run and its row read: the password is on the
     * heap neither while the connection is open nor once it is closed and
     * back in the pool.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void thePasswordIsNotOnTheHeap(Db db) throws Exception {
        ConnectionFactory factory = db.factory();
        Connection connection = Mono.from(factory.create()).block(WAIT);
        try {
            assertEquals(1L, count(connection, "select count(*) from "
                    + (db.protocol().equals("oracle") ? "dual" : "(select 1 as one) t"))
                    .block(WAIT));
            space.seclume.tck.NoSecretInHeap.assertAbsent(db.password());
        } finally {
            Mono.from(connection.close()).block(WAIT);
        }
        space.seclume.tck.NoSecretInHeap.assertAbsent(db.password());
    }

    /** Two of a thousand rows, the rest never read - and the connection goes on. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void rowsComeAsTheyAreAskedFor(Db db) {
        ConnectionFactory factory = db.factory();
        List<Long> answers = Flux.usingWhen(factory.create(),
                c -> Flux.from(c.createStatement(db.thousand()).execute())
                        .concatMap(r -> Flux.from(r.map((row, meta) ->
                                row.get(0, Number.class).longValue())).take(2))
                        .concatWith(count(c, db.thousand().contains("dual")
                                ? "select 42 from dual" : "select 42")),
                Connection::close).collectList().block(WAIT);
        assertEquals(List.of(1L, 2L, 42L), answers);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aNullIsBoundAndReadAsNull(Db db) {
        ConnectionFactory factory = withTable(db);
        String table = db.table();
        Optional<String> read = Mono.usingWhen(factory.create(),
                c -> Mono.from(c.createStatement("insert into " + table + " (name, n) values ("
                                + db.p1() + ", " + db.p2() + ")")
                                .bindNull(0, String.class).bind(1, 30).execute())
                        .flatMap(r -> Mono.from(r.getRowsUpdated()))
                        .then(Mono.from(c.createStatement("select name from " + table
                                + " where n = 30").execute()))
                        .flatMap(r -> Mono.from(r.map((row, meta) ->
                                Optional.ofNullable(row.get("name", String.class))))),
                Connection::close).block(WAIT);
        assertEquals(Optional.empty(), read);
        run(factory, String.format(db.drop(), table));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aMistakeArrivesAsR2dbcsException(Db db) {
        ConnectionFactory factory = db.factory();
        Exception failure = assertThrows(Exception.class, () -> Mono.usingWhen(factory.create(),
                c -> Flux.from(c.createStatement("selec 1").execute())
                        .concatMap(Result::getRowsUpdated).then(),
                Connection::close).block(WAIT));
        Throwable cause = failure instanceof R2dbcBadGrammarException ? failure : failure.getCause();
        assertInstanceOf(R2dbcBadGrammarException.class, cause, String.valueOf(failure));
    }

    private static Mono<Object> one(Connection c, String sql) {
        return Mono.from(c.createStatement(sql).execute())
                .flatMap(r -> Mono.from(r.map((row, meta) -> (Object) row.get(0, String.class))));
    }

    /** {@code @Transactional(timeout = 7)} comes as this attribute; it was not looked at. */
    @ParameterizedTest
    @MethodSource("databases")
    void aTransactionsLockWaitLimitHoldsForItAlone(Db db) {
        io.r2dbc.spi.TransactionDefinition limited = new io.r2dbc.spi.TransactionDefinition() {
            @Override
            @SuppressWarnings("unchecked")
            public <T> T getAttribute(io.r2dbc.spi.Option<T> option) {
                return option.equals(LOCK_WAIT_TIMEOUT) ? (T) Duration.ofSeconds(7) : null;
            }
        };
        Connection c = Mono.from(db.factory().create()).block(WAIT);
        try {
            if (db.protocol().equals("oracle")) {
                assertThrows(io.r2dbc.spi.R2dbcException.class,
                        () -> Mono.from(c.beginTransaction(limited)).block(WAIT));
                assertTrue(c.isAutoCommit());
                return;
            }
            String ask = switch (db.protocol()) {
                case "postgresql" -> "show lock_timeout";
                case "mysql" -> "select @@innodb_lock_wait_timeout";
                default -> "select @@lock_timeout";
            };
            Object before = one(c, ask).block(WAIT);
            for (boolean commit : new boolean[] {true, false}) {
                Mono.from(c.beginTransaction(limited)).block(WAIT);
                assertEquals(switch (db.protocol()) {
                    case "postgresql" -> "7s";
                    case "mysql" -> "7";
                    default -> "7000";
                }, one(c, ask).block(WAIT));
                Mono.from(commit ? c.commitTransaction() : c.rollbackTransaction()).block(WAIT);
                assertEquals(before, one(c, ask).block(WAIT));
            }
        } finally {
            Mono.from(c.close()).block(WAIT);
        }
    }

    /** The rows a write hands back do not take its count away. */
    @ParameterizedTest
    @MethodSource("databases")
    void aWriteWithRowsHasACount(Db db) {
        ConnectionFactory factory = withTable(db);
        String insert = "insert into " + db.table() + " (name, n) values ('a', 1)";
        java.util.List<String> all = new java.util.ArrayList<>(List.of(insert));
        if (db.protocol().equals("postgresql")) {
            all.add("insert into " + db.table() + " (name, n) values ('b', 1), ('c', 2) returning id");
            all.add("select 1");
        }
        Connection c = Mono.from(factory.create()).block(WAIT);
        try {
            List<Long> counts = new java.util.ArrayList<>();
            for (String sql : all) {
                io.r2dbc.spi.Statement statement = c.createStatement(sql);
                if (sql.equals(insert)) {
                    statement.returnGeneratedValues("id");
                }
                counts.add(Flux.from(statement.execute()).concatMap(Result::getRowsUpdated)
                        .defaultIfEmpty(-1L).blockLast(WAIT));
            }
            assertEquals(all.size() == 1 ? List.of(1L) : List.of(1L, 2L, -1L), counts);
        } finally {
            Mono.from(c.close()).block(WAIT);
            run(factory, String.format(db.drop(), db.table()));
        }
    }

    /** PostgreSQL answers with a rollback, and the application was told it is committed. */
    @Test
    void aCommitThatIsARollbackSaysSo() {
        Db db = databases().getFirst();
        ConnectionFactory factory = withTable(db);
        Connection c = Mono.from(factory.create()).block(WAIT);
        try {
            for (boolean byAutoCommit : new boolean[] {false, true}) {
                Mono.from(c.beginTransaction()).block(WAIT);
                Flux.from(c.createStatement("insert into " + db.table() + " (n) values (1)").execute())
                        .concatMap(Result::getRowsUpdated).blockLast(WAIT);
                assertThrows(io.r2dbc.spi.R2dbcException.class,
                        () -> one(c, "select 1 / 0").block(WAIT));
                assertThrows(io.r2dbc.spi.R2dbcRollbackException.class, () -> Mono.from(byAutoCommit
                        ? c.setAutoCommit(true) : c.commitTransaction()).block(WAIT));
                assertTrue(c.isAutoCommit());
                assertEquals("0", one(c, "select count(*) from " + db.table()).block(WAIT));
            }
            Mono.from(c.beginTransaction()).block(WAIT);
            assertEquals("1", one(c, "select 1").block(WAIT));
            Mono.from(c.commitTransaction()).block(WAIT);
        } finally {
            Mono.from(c.close()).block(WAIT);
            run(factory, String.format(db.drop(), db.table()));
        }
    }

    /** Cancelled while it runs, its result came to nobody - and its statement stayed open. */
    @Test
    void aResultNobodyWaitsForIsClosed() throws Exception {
        Connection c = Mono.from(databases().getFirst().factory().create()).block(WAIT);
        try {
            var opened = ((SeclumeConnection) c).unwrap()
                    .unwrap(space.seclume.OpenStatements.class);
            for (int i = 0; i < 3; i++) {
                assertThrows(RuntimeException.class, () -> Flux.from(c.createStatement(
                        "select pg_sleep(0.6)").execute()).timeout(Duration.ofMillis(150)).blockLast());
            }
            // Behind them on the connection's lane.
            assertEquals("1", one(c, "select 1").block(WAIT));
            Thread.sleep(100);
            assertEquals(List.of(), List.copyOf(opened.openStatements()));
        } finally {
            Mono.from(c.close()).block(WAIT);
        }
    }
}
