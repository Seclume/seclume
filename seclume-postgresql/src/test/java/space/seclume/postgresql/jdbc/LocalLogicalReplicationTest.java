package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.postgresql.PgReplicationStream;
import space.seclume.tck.TestHosts;

/**
 * Logical replication against a server with {@code wal_level=logical}: the
 * changes of a slot arrive in order, an acknowledged position is where the
 * slot stands, and the connection takes statements again after the stream.
 */
@Timeout(120)
class LocalLogicalReplicationTest {

    private static final String SLOT = "seclume_test_slot";

    private String url;

    @BeforeEach
    void findTheServer() throws SQLException {
        Path password = null;
        for (Path candidate : List.of(Path.of(TestHosts.postgresPasswordFile()),
                Path.of("..", TestHosts.postgresPasswordFile()))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no " + TestHosts.postgresPasswordFile());
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(
                    TestHosts.postgres(), TestHosts.postgresPort()), 2000);
        } catch (IOException e) {
            Assumptions.abort("no PostgreSQL on " + TestHosts.postgres()
                    + ":" + TestHosts.postgresPort());
        }
        url = "jdbc:seclume:postgresql://" + TestHosts.postgres()
                + ":" + TestHosts.postgresPort() + "/seclume_test"
                + "?tls=prefer&user=seclume_test&provider=file&path="
                + password.toString().replace('\\', '/');
        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement()) {
            try (ResultSet level = s.executeQuery("show wal_level")) {
                level.next();
                Assumptions.assumeTrue("logical".equals(level.getString(1)),
                        "wal_level is not logical on this server");
            }
            dropSlot(s);
            s.execute("drop table if exists repl_t");
            s.execute("create table repl_t (id int primary key, note text)");
        }
    }

    @AfterEach
    void dropTheSlot() throws SQLException {
        if (url == null) {
            return;
        }
        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement()) {
            dropSlot(s);
            s.execute("drop table if exists repl_t");
        }
    }

    private static void dropSlot(Statement s) throws SQLException {
        s.execute("select pg_drop_replication_slot(slot_name) from pg_replication_slots "
                + "where slot_name = '" + SLOT + "'");
    }

    @Test
    void theChangesOfTheSlotArriveInOrderAndAnAcknowledgementMovesIt() throws Exception {
        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement()) {
            s.execute("select pg_create_logical_replication_slot('" + SLOT + "', 'test_decoding')");
            s.execute("insert into repl_t values (1, 'it''s one')");
            s.execute("update repl_t set note = 'two' where id = 1");
        }
        long acknowledged;
        try (Connection replication = DriverManager.getConnection(url + "&replication=database");
             PgReplicationStream changes = replication.unwrap(PgConnection.class)
                     .startLogicalReplication(SLOT, PgReplicationStream.lsn("0/0"),
                             Map.of("include-xids", "0"))) {
            List<String> seen = new ArrayList<>();
            PgReplicationStream.Change change = null;
            while (seen.size() < 6) {
                change = changes.read();
                assertNotNull(change, "the stream ended early");
                seen.add(new String(change.data(), StandardCharsets.UTF_8));
            }
            assertEquals("BEGIN", seen.get(0));
            assertEquals("table public.repl_t: INSERT: id[integer]:1 note[text]:'it''s one'",
                    seen.get(1));
            assertEquals("COMMIT", seen.get(2));
            assertTrue(seen.get(4).contains("UPDATE") && seen.get(4).contains("'two'"),
                    seen.get(4));
            acknowledged = change.lsn();
            changes.acknowledge(acknowledged);
            assertThrows(SQLException.class, () -> replication.createStatement()
                    .executeQuery("select 1"), "the connection is the stream's");
        }
        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement();
             ResultSet slot = s.executeQuery("select confirmed_flush_lsn::text from "
                     + "pg_replication_slots where slot_name = '" + SLOT + "'")) {
            assertTrue(slot.next());
            assertTrue(PgReplicationStream.lsn(slot.getString(1)) >= acknowledged,
                    "the slot did not move to " + PgReplicationStream.lsn(acknowledged)
                    + ": " + slot.getString(1));
        }
    }

    @Test
    void pgoutputMessagesComeAsTheyAre() throws Exception {
        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement()) {
            s.execute("drop publication if exists seclume_pub");
            s.execute("create publication seclume_pub for table repl_t");
            s.execute("select pg_create_logical_replication_slot('" + SLOT + "', 'pgoutput')");
            s.execute("insert into repl_t values (2, 'binary')");
        }
        try (Connection replication = DriverManager.getConnection(url + "&replication=database");
             PgReplicationStream changes = replication.unwrap(PgConnection.class)
                     .startLogicalReplication(SLOT, 0, Map.of("proto_version", "1",
                             "publication_names", "seclume_pub"))) {
            byte[] begin = changes.read().data();
            assertEquals('B', begin[0], "pgoutput's Begin");
            byte[] relation = changes.read().data();
            assertEquals('R', relation[0], "pgoutput's Relation");
            byte[] insert = changes.read().data();
            assertEquals('I', insert[0], "pgoutput's Insert");
            assertTrue(new String(insert, StandardCharsets.UTF_8).contains("binary"));
        } finally {
            try (Connection c = DriverManager.getConnection(url);
                 Statement s = c.createStatement()) {
                dropSlot(s);
                s.execute("drop publication if exists seclume_pub");
            }
        }
    }

    @Test
    void theConnectionTakesStatementsAgainAfterTheStream() throws Exception {
        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement()) {
            s.execute("select pg_create_logical_replication_slot('" + SLOT + "', 'test_decoding')");
        }
        try (Connection replication = DriverManager.getConnection(url + "&replication=database")) {
            PgReplicationStream changes = replication.unwrap(PgConnection.class)
                    .startLogicalReplication(SLOT, 0, Map.of());
            changes.close();
            try (Statement s = replication.createStatement();
                 ResultSet r = s.executeQuery("IDENTIFY_SYSTEM")) {
                assertTrue(r.next(), "a replication command after the stream");
            }
        }
    }

    @Test
    void withoutReplicationDatabaseItIsRefused() throws Exception {
        try (Connection c = DriverManager.getConnection(url)) {
            assertEquals("55000", assertThrows(SQLException.class, () -> c.unwrap(
                    PgConnection.class).startLogicalReplication(SLOT, 0, Map.of()))
                    .getSQLState());
        }
        assertEquals("08001", assertThrows(SQLException.class,
                () -> DriverManager.getConnection(url + "&replication=true")).getSQLState());
    }
}
