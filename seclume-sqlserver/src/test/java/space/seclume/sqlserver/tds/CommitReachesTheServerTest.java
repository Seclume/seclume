package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

import org.junit.jupiter.api.Test;

/**
 * A setting that waits for the next statement kept commit() from being one: an isolation
 * level or a session context set after the writes, and commit() returned without having
 * sent anything. The writes were lost with the connection.
 */
class CommitReachesTheServerTest {

    private static final int INSERT = 0xc3;

    private interface Setting {
        void on(Connection connection) throws SQLException;
    }

    private static ScriptedSqlServer server() {
        return new ScriptedSqlServer(request -> {
            ScriptedSqlServer.Answer answer = new ScriptedSqlServer.Answer();
            if (request.text().contains("insert")) {
                return answer.begun(77).done(0x10, INSERT, 1).bytes();
            }
            if (request.text().contains("commit tran")) {
                answer.ended(9, 77);
            }
            return answer.done(0, 0, 0).bytes();
        });
    }

    private static boolean committed(ScriptedSqlServer server) {
        return server.requests().stream().anyMatch(r -> r.text().contains("commit tran"));
    }

    @Test
    void aSettingAfterTheWritesDoesNotKeepThemFromBeingCommitted() throws Exception {
        for (Setting setting : new Setting[] {c -> { },
            c -> c.setTransactionIsolation(Connection.TRANSACTION_SERIALIZABLE),
            c -> c.unwrap(space.seclume.SessionContext.class).setSessionContext("tenant", "7")}) {
            ScriptedSqlServer server = server();
            Connection connection = server.connect();
            connection.setAutoCommit(false);
            try (Statement statement = connection.createStatement()) {
                statement.executeUpdate("insert into accounts values (1)");
            }
            setting.on(connection);
            connection.commit();
            assertTrue(committed(server), "commit() sent nothing");
        }
    }

    /** What it saves stays saved: nothing ran, nothing to commit. */
    @Test
    void aCommitOfNothingCostsNothing() throws Exception {
        ScriptedSqlServer server = server();
        Connection connection = server.connect();
        connection.setAutoCommit(false);
        connection.setTransactionIsolation(Connection.TRANSACTION_SERIALIZABLE);
        connection.commit();
        assertEquals(0, server.requests().size());
    }
}
