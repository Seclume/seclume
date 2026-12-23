package space.seclume.diff;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.BatchUpdateException;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import space.seclume.diff.RefusedValueTest.Database;
import space.seclume.diff.RefusedValueTest.Table;

/** What a batch says when it fails, and what is left of it, on all four. */
@Timeout(60)
class BatchContractTest {

    static List<Database> databases() {
        return RefusedValueTest.databases();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aFailedBatchOfTextsCountsWhatRanAndIsNotSentAgain(Database database) throws Exception {
        for (boolean autoCommit : new boolean[] {true, false}) {
            try (Table table = new Table(database, false);
                 Statement statement = table.connection.createStatement()) {
                table.connection.setAutoCommit(autoCommit);
                statement.addBatch("insert into " + table.name + " (n, v) values (1, 'a')");
                statement.addBatch("update " + table.name + " set n = 2");
                statement.addBatch("insert into " + table.name + " (n, v) values (3, 'a')");
                statement.addBatch("insert into " + table.name + " (n, v) values (4, 'd')");
                BatchUpdateException failed =
                        assertThrows(BatchUpdateException.class, statement::executeBatch);
                // SQL Server gets the texts in one message and goes on behind a refused one.
                assertArrayEquals("mssql".equals(database.key())
                                ? new int[] {1, 1, Statement.EXECUTE_FAILED, 1} : new int[] {1, 1},
                        failed.getUpdateCounts(), Arrays.toString(failed.getUpdateCounts()));
                assertEquals("23", failed.getSQLState().substring(0, 2));
                if (!autoCommit) {
                    table.connection.rollback();
                }
                int stand = table.works();
                assertEquals(0, statement.executeBatch().length);
                assertEquals(stand, table.works());
                if (!autoCommit) {
                    table.connection.rollback();
                    table.connection.setAutoCommit(true);
                }
            }
        }
    }

    /** The first statements of a transaction: a setting rides ahead of them on SQL Server. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void theCountsAreTheStatementsOwn(Database database) throws Exception {
        try (Table table = new Table(database, false);
             Statement statement = table.connection.createStatement()) {
            table.connection.setAutoCommit(false);
            statement.addBatch("insert into " + table.name + " (n, v) values (1, 'a')");
            statement.addBatch("insert into " + table.name + " (n, v) values (2, 'b')");
            statement.addBatch("update " + table.name + " set n = 7");
            assertArrayEquals(new int[] {1, 1, 2}, statement.executeBatch());
            table.connection.commit();
            table.connection.setAutoCommit(true);
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aRowWithTooFewValuesIsRefused(Database database) throws Exception {
        try (Table table = new Table(database, false);
             PreparedStatement insert = table.insert(true)) {
            insert.setInt(1, 1);
            insert.setString(2, "a");
            insert.addBatch();
            insert.clearParameters();
            insert.setInt(1, 2);
            assertThrows(SQLException.class, () -> {
                insert.addBatch();
                insert.executeBatch();
            });
            int stand = table.works();                    // the connection is still usable
            insert.clearBatch();
            insert.setInt(1, 3);
            insert.setString(2, "c");
            insert.addBatch();
            assertEquals(1, insert.executeBatch().length);
            assertEquals(stand + 1, table.works());
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void clearedParametersLeaveTheBatchAlone(Database database) throws Exception {
        try (Table table = new Table(database, false);
             PreparedStatement insert = table.insert(true)) {
            insert.setInt(1, 1);
            insert.setString(2, "a");
            insert.addBatch();
            insert.clearParameters();
            assertArrayEquals(new int[] {1}, insert.executeBatch());
            assertEquals(1, table.works());
            assertThrows(SQLException.class, insert::executeUpdate);
        }
    }
}
