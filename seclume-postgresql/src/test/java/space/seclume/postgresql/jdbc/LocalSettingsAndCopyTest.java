package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Savepoint;
import java.sql.Statement;
import java.time.LocalDate;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.SessionContext;

/** What a rollback takes back, and a COPY that nobody feeds. */
@Timeout(120)
class LocalSettingsAndCopyTest {

    private static String url;

    @BeforeAll
    static void theServer() {
        url = LocalServer.url();
    }

    private static Connection connect() throws SQLException {
        return DriverManager.getConnection(url);
    }

    private static String one(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(sql)) {
            assertTrue(rows.next());
            return rows.getString(1);
        }
    }

    private static void tenant(Connection connection, String name) throws SQLException {
        connection.unwrap(SessionContext.class).setSessionContext("app.tenant", name);
    }

    private static final String TENANT = "select current_setting('app.tenant', true)";

    /**
     * The session context is what the application said last. PostgreSQL takes back with a
     * rollback what was set within the transaction, and the next queries saw the rows of the
     * tenant before.
     */
    @Test
    void theSessionContextOutlivesARollback() throws Exception {
        try (Connection c = connect()) {
            tenant(c, "one");
            c.setAutoCommit(false);
            assertEquals("one", one(c, TENANT));
            tenant(c, "two");
            assertEquals("two", one(c, TENANT));
            c.rollback();
            assertEquals("two", one(c, TENANT));
            Savepoint before = c.setSavepoint();
            tenant(c, "three");
            c.rollback(before);
            assertEquals("three", one(c, TENANT));
            c.commit();
            assertEquals("three", one(c, TENANT));

            // A commit that the server answers with a rollback.
            tenant(c, "four");
            assertThrows(SQLException.class, () -> one(c, "select 1 / 0"));
            c.commit();
            assertEquals("four", one(c, TENANT));
            c.rollback();
            assertEquals("four", one(c, TENANT));
        }
    }

    /** They would hold from the next transaction on, and a rollback took them back. */
    @Test
    void theIsolationLevelIsNotChangedWithinATransaction() throws Exception {
        try (Connection c = connect()) {
            c.setAutoCommit(false);
            c.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            assertEquals("repeatable read", one(c, "show transaction_isolation"));
            assertEquals("25001", assertThrows(SQLException.class, () -> c.setTransactionIsolation(
                    Connection.TRANSACTION_READ_COMMITTED)).getSQLState());
            assertEquals("25001", assertThrows(SQLException.class,
                    () -> c.setReadOnly(true)).getSQLState());
            c.setReadOnly(false);                                   // as it is
            assertEquals(Connection.TRANSACTION_REPEATABLE_READ, c.getTransactionIsolation());
            assertFalse(c.isReadOnly());
            c.rollback();
            c.setReadOnly(true);
            assertEquals("on", one(c, "show transaction_read_only"));
        }
    }

    /** The server waited for data and the client for an answer, for ever. */
    @Test
    void aCopyRunAsAnOrdinaryStatementIsRefused() throws Exception {
        try (Connection c = connect(); Statement s = c.createStatement()) {
            s.execute("create temp table loaded (v int)");
            for (String copy : new String[] {"copy loaded from stdin", "copy loaded to stdout",
                "copy (select generate_series(1, 5000)) to stdout"}) {
                assertEquals("0A000", assertThrows(SQLException.class,
                        () -> s.execute(copy)).getSQLState(), copy);
                assertEquals("0", one(c, "select count(*) from loaded"));
            }
        }
    }

    /** What the caller's stream throws is the caller's, and the connection goes on. */
    @Test
    void aStreamThatFailsLeavesTheConnectionInStep() throws Exception {
        try (Connection c = connect(); Statement s = c.createStatement()) {
            PgConnection pg = c.unwrap(PgConnection.class);
            s.execute("create temp table loaded (v int)");
            IllegalStateException mine = new IllegalStateException("mine");
            assertSame(mine, assertThrows(IllegalStateException.class,
                    () -> pg.copyIn("copy loaded from stdin", reading(mine))));
            assertEquals("0", one(c, "select count(*) from loaded"));
            StackOverflowError error = new StackOverflowError("mine");
            assertSame(error, assertThrows(StackOverflowError.class,
                    () -> pg.copyIn("copy loaded from stdin", reading(error))));
            assertEquals("58030", assertThrows(SQLException.class, () -> pg.copyIn(
                    "copy loaded from stdin", reading(new IOException("disk")))).getSQLState());
            assertSame(mine, assertThrows(IllegalStateException.class, () -> pg.copyOut(
                    "copy (select generate_series(1, 5000)) to stdout", writing(mine))));
            assertEquals("58030", assertThrows(SQLException.class, () -> pg.copyOut(
                    "copy (select generate_series(1, 5000)) to stdout",
                    writing(new IOException("disk full")))).getSQLState());
            assertEquals("0", one(c, "select count(*) from loaded"));
        }
    }

    private static <T extends Throwable> void raise(Throwable what) throws T {
        @SuppressWarnings("unchecked")
        T it = (T) what;
        throw it;
    }

    private static InputStream reading(Throwable end) {
        return new InputStream() {
            private boolean begun;

            @Override
            public int read() {
                throw new UnsupportedOperationException();
            }

            @Override
            public int read(byte[] into, int at, int length) {
                if (begun) {
                    LocalSettingsAndCopyTest.<RuntimeException>raise(end);
                }
                begun = true;
                into[at] = '1';
                into[at + 1] = '\n';
                return 2;
            }
        };
    }

    private static OutputStream writing(Throwable end) {
        return new OutputStream() {
            @Override
            public void write(int one) {
                LocalSettingsAndCopyTest.<RuntimeException>raise(end);
            }

            @Override
            public void write(byte[] some, int at, int length) {
                LocalSettingsAndCopyTest.<RuntimeException>raise(end);
            }
        };
    }

    @Test
    void anOpenEndComesBackAsOne() throws Exception {
        try (Connection c = connect();
             PreparedStatement p = c.prepareStatement("select ?::date, ?::timestamptz")) {
            p.setObject(1, LocalDate.MAX);
            p.setObject(2, java.time.OffsetDateTime.MIN);
            for (int i = 0; i < 4; i++) {                 // in text, and in binary where it is used
                try (ResultSet row = p.executeQuery()) {
                    assertTrue(row.next());
                    assertEquals("infinity", row.getString(1));
                    assertEquals(LocalDate.MAX, row.getObject(1, LocalDate.class));
                    assertEquals("-infinity", row.getString(2));
                    assertEquals(java.time.OffsetDateTime.MIN,
                            row.getObject(2, java.time.OffsetDateTime.class));
                }
            }
        }
    }

    /**
     * Rows read from the connection they are loaded on: the query went into the middle of the
     * COPY, and both waited for good. It is refused, the load is ended, the connection goes on.
     */
    @Test
    void aLoadCannotReadFromItsOwnConnection() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement()) {
            statement.execute("create temporary table own_source (n int)");
            java.io.InputStream source = new java.io.InputStream() {
                private int asked;

                @Override
                public int read() {
                    throw new IllegalStateException("not one by one");
                }

                @Override
                public int read(byte[] into, int at, int length) throws java.io.IOException {
                    if (asked++ == 0) {
                        into[at] = '1';
                        into[at + 1] = '\n';
                        return 2;
                    }
                    try (Statement next = connection.createStatement();
                         ResultSet rows = next.executeQuery("select 2")) {
                        return rows.next() ? -1 : -1;
                    } catch (SQLException e) {
                        throw new java.io.IOException(e);
                    }
                }
            };
            Exception refused = org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(
                    java.time.Duration.ofSeconds(20), () -> assertThrows(Exception.class,
                            () -> connection.unwrap(PgConnection.class).copyIn(
                                    "copy own_source from stdin", source)));
            Throwable cause = refused;
            while (cause.getCause() != null) {
                cause = cause.getCause();
            }
            assertEquals("55000", ((SQLException) cause).getSQLState(), cause.getMessage());
            try (ResultSet rows = statement.executeQuery("select count(*) from own_source")) {
                assertTrue(rows.next());
                assertEquals(0, rows.getInt(1), "nothing of a load that did not end is there");
            }
        }
    }

    /**
     * A transaction may begin and end as text. What was set within it was then kept until the
     * next rollback, which set it again: over what the next user of the connection had said.
     */
    @Test
    void theContextOfATransactionEndsWithIt() throws Exception {
        for (String[] texts : new String[][] {{"begin", "commit"}, {"begin; select 1", "commit"},
            {"begin", "rollback"}, {"begin", "commit; select 1"}, {"begin", "rollback; select 1"},
            {"begin", "select 1 / 0", "commit"}, {"begin", "savepoint a", "commit"}}) {
            String how = String.join("|", texts);
            try (Connection c = connect(); Statement s = c.createStatement()) {
                tenant(c, "before");
                s.execute(texts[0]);
                tenant(c, "one");
                for (int i = 1; i < texts.length; i++) {
                    if (texts[i].contains("/ 0")) {
                        assertEquals("one", one(c, TENANT));    // sent, and then it fails
                        assertThrows(SQLException.class, () -> s.execute("select 1 / 0"));
                    } else {
                        s.execute(texts[i]);
                    }
                }
                assertEquals("one", one(c, TENANT), how);
                assertTrue(c.unwrap(PgConnection.class).resetSessionState());
                tenant(c, "two");
                assertEquals("two", one(c, TENANT), how);
                c.setAutoCommit(false);
                assertEquals("two", one(c, TENANT), how);
                c.rollback();
                assertEquals("two", one(c, TENANT), how);
            }
            try (Connection c = connect(); Statement s = c.createStatement()) {
                s.execute("begin");
                tenant(c, "one");
                s.execute("commit");
                tenant(c, "two");
                c.setAutoCommit(false);
                assertEquals("two", one(c, TENANT));
                c.rollback();
                assertEquals("two", one(c, TENANT), "without a pool between");
            }
        }
    }

    /** As text, too, a rollback to a savepoint takes the context back, and it is set again. */
    @Test
    void theContextOutlivesARollbackToASavepointAsText() throws Exception {
        try (Connection c = connect(); Statement s = c.createStatement()) {
            tenant(c, "before");
            s.execute("begin");
            s.execute("savepoint a");
            tenant(c, "one");
            assertEquals("one", one(c, TENANT));
            s.execute("rollback to a");
            assertEquals("one", one(c, TENANT));
            s.execute("commit and chain");
            assertEquals("one", one(c, TENANT));
            s.execute("rollback");
            assertEquals("one", one(c, TENANT));
        }
    }

    /**
     * A pool asks whether the connection is good, and then sets what the application wants of
     * its transactions. The question sent the BEGIN that waited, and the settings were refused.
     */
    @Test
    void whatIsAskedAheadOfATransactionDoesNotBeginIt() throws Exception {
        try (Connection c = connect(); Connection watching = connect();
             PreparedStatement described = c.prepareStatement("select 1 as a")) {
            String pid = one(c, "select pg_backend_pid()");
            c.setAutoCommit(false);
            tenant(c, "one");
            assertTrue(c.isValid(5));
            assertEquals("a", described.getMetaData().getColumnName(1));
            c.unwrap(space.seclume.internal.jdbc.DeferredSessionContext.class).confirmSessionContext();
            c.unwrap(SessionContext.class).setSessionContext("application_name", "asked");
            assertEquals("idle", one(watching, "select state from pg_stat_activity where pid = "
                    + pid));
            c.setTransactionIsolation(Connection.TRANSACTION_SERIALIZABLE);
            c.setReadOnly(true);
            assertEquals("serializable", one(c, "show transaction_isolation"));
            assertEquals("on", one(c, "show transaction_read_only"));
            assertEquals("idle in transaction", one(watching,
                    "select state from pg_stat_activity where pid = " + pid));
            c.rollback();
            assertEquals("asked", one(c, "show application_name"));
            assertEquals("one", one(c, TENANT));
        }
    }

    /** The same COPY by the other protocol: refused, and the connection goes on. */
    @Test
    void aCopyRunAsAPreparedStatementIsRefused() throws Exception {
        try (Connection c = connect(); Statement s = c.createStatement()) {
            s.execute("create temp table loaded (v int)");
            for (String copy : new String[] {"copy loaded from stdin",
                "copy (select generate_series(1, 5000)) to stdout"}) {
                try (PreparedStatement prepared = c.prepareStatement(copy)) {
                    for (int i = 0; i < 2; i++) {
                        assertEquals("0A000", assertThrows(SQLException.class, prepared::execute)
                                .getSQLState(), copy);
                        assertEquals("0", one(c, "select count(*) from loaded"));
                    }
                }
                c.setAutoCommit(false);
                try (Statement blocks = c.createStatement()) {
                    blocks.setFetchSize(10);
                    assertEquals("0A000", assertThrows(SQLException.class,
                            () -> blocks.execute(copy)).getSQLState(), copy);
                }
                c.rollback();
                assertEquals("0", one(c, "select count(*) from loaded"));
                c.setAutoCommit(true);
            }
        }
    }
}
