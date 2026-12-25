package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.sql.BatchUpdateException;
import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.LocalDate;
import java.time.OffsetDateTime;

import org.junit.jupiter.api.Test;

import space.seclume.OpenStatements;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.sqlserver.tds.ScriptedSqlServer.Answer;
import space.seclume.sqlserver.tds.ScriptedSqlServer.Request;

/** What the driver makes of an answer, and what it asks: the faults of review round 23. */
class ScriptedAnswersTest {

    private static final int SELECT = 0xc1;
    private static final int INSERT = 0xc3;
    private static final int COUNT = 0x10;
    private static final int MORE = 0x01;
    private static final int ERROR = 0x02;
    private static final int CURSOR_OPEN = 2;
    private static final int CURSOR_FETCH = 7;
    private static final int PREPARE_AND_EXECUTE = 13;

    private static Answer numbers(int from, int to) {
        Answer answer = new Answer().integers("n");
        for (int i = from; i <= to; i++) {
            answer.integer(i);
        }
        return answer;
    }

    private static int rows(ResultSet result) throws SQLException {
        int rows = 0;
        while (result.next()) {
            assertEquals(++rows, result.getInt(1));
        }
        return rows;
    }

    /** Whole results for a query, blocks of five for a cursor over twelve rows. */
    private static ScriptedSqlServer tables() {
        int[] at = {0};
        return new ScriptedSqlServer(request -> switch (request.procedure()) {
            case CURSOR_OPEN -> new Answer().returned(77).integers("n").doneCall(0).bytes();
            case CURSOR_FETCH -> {
                int from = at[0] + 1;
                at[0] = Math.min(at[0] + 5, 12);
                yield numbers(from, at[0]).doneInCall(MORE | COUNT, SELECT, at[0] - from + 1)
                        .doneCall(0).bytes();
            }
            default -> request.text().contains("from") ? numbers(1, 2000)
                    .done(COUNT, SELECT, 2000).bytes() : new Answer().done(0, 0, 0).bytes();
        });
    }

    @Test
    void aCursorBehindAResultLeftHalfRead() throws Exception {
        try (Connection connection = tables().connect();
             PreparedStatement query = connection.prepareStatement("select n from t")) {
            assertTrue(query.executeQuery().next());
            query.setFetchSize(5);
            assertEquals(12, rows(query.executeQuery()));
        }
    }

    @Test
    void maxRowsCountsOverAllPacketsAndBlocks() throws Exception {
        try (Connection connection = tables().connect();
             PreparedStatement query = connection.prepareStatement("select n from t")) {
            query.setMaxRows(500);
            assertEquals(500, rows(query.executeQuery()));
            query.setMaxRows(7);
            query.setFetchSize(5);
            assertEquals(7, rows(query.executeQuery()));
        }
    }

    /** An error at the end of a result is that result's, whoever reads it off the wire. */
    @Test
    void theFailureOfAPausedResultIsNotTheNextStatements() throws Exception {
        ScriptedSqlServer server = new ScriptedSqlServer(request ->
                request.text().contains("select") ? numbers(1, 2000)
                        .error(8134, "Divide by zero error encountered.")
                        .done(ERROR, SELECT, 0).bytes()
                        : new Answer().done(COUNT, INSERT, 1).bytes());
        try (Connection connection = server.connect();
             Statement reading = connection.createStatement();
             Statement writing = connection.createStatement()) {
            ResultSet result = reading.executeQuery("select 1 / n from t");
            assertTrue(result.next());
            assertEquals(1, writing.executeUpdate("insert into u values (1)"));
            SQLException failure = assertThrows(SQLException.class, () -> {
                while (result.next()) {
                    result.getInt(1);
                }
            });
            assertEquals(8134, failure.getErrorCode());
        }
    }

    @Test
    void aFailedBatchSaysWhichRowsStand() throws Exception {
        ScriptedSqlServer server = new ScriptedSqlServer(request ->
                request.procedure() == PREPARE_AND_EXECUTE
                        ? new Answer().doneInCall(MORE | COUNT, INSERT, 1).returned(1).doneCall(0)
                                .bytes()
                        : new Answer().doneInCall(MORE | COUNT, INSERT, 1).doneCall(MORE)
                                .error(2627, "Violation of PRIMARY KEY constraint")
                                .doneInCall(MORE | ERROR, INSERT, 0).doneCall(MORE)
                                .doneInCall(MORE | COUNT, INSERT, 1).doneCall(0).bytes());
        try (Connection connection = server.connect();
             PreparedStatement insert = connection.prepareStatement("insert into t values (?)")) {
            for (int i = 0; i < 4; i++) {
                insert.setInt(1, i);
                insert.addBatch();
            }
            BatchUpdateException failure = assertThrows(BatchUpdateException.class,
                    insert::executeBatch);
            assertEquals(2627, failure.getErrorCode());
            assertArrayEquals(new long[] {1, 1, Statement.EXECUTE_FAILED, 1},
                    failure.getLargeUpdateCounts());
        }
    }

    /** A batch is one request: the handle and the values of each row, a byte between two. */
    @Test
    void aBatchIsACallForEachRow() throws Exception {
        ScriptedSqlServer server = new ScriptedSqlServer(request ->
                request.procedure() == PREPARE_AND_EXECUTE
                        ? new Answer().doneInCall(MORE | COUNT, INSERT, 1).returned(5).doneCall(0)
                                .bytes()
                        : new Answer().doneInCall(MORE | COUNT, INSERT, 1).doneCall(MORE)
                                .doneInCall(MORE | COUNT, INSERT, 1).doneCall(MORE)
                                .done(COUNT, INSERT, 9).bytes());
        try (Connection connection = server.connect();
             PreparedStatement insert = connection.prepareStatement("insert into t values (?)")) {
            for (int i = 1; i <= 3; i++) {
                insert.setInt(1, i);
                insert.addBatch();
            }
            assertArrayEquals(new int[] {1, 1, 1}, insert.executeBatch(),
                    "a DONE behind the last call is nobody's count");
            String sent = java.util.HexFormat.of().formatHex(server.requests().get(1).body());
            String call = "ffff" + "0c00" + "0000" + "00002604" + "0405000000";
            String separator = "ff";
            assertTrue(sent.endsWith(call + "0000260404" + "02000000" + separator
                    + call + "0000260404" + "03000000"), sent);
            assertEquals(sent.indexOf(call), 44, "nothing between the headers and the first call");
        }
    }

    /** Refused while its types were compared, the row left a message open for the next request. */
    @Test
    void aRowRefusedInABatchLeavesNoOpenMessage() throws Exception {
        ScriptedSqlServer server = new ScriptedSqlServer(request -> {
            Answer answer = new Answer();
            if (request.procedure() == PREPARE_AND_EXECUTE) {
                return answer.doneInCall(MORE | COUNT, INSERT, 1).returned(1).doneCall(0).bytes();
            }
            if (request.type() == 3) {               // the two rows that had left already
                return answer.doneInCall(MORE | COUNT, INSERT, 1).doneCall(MORE)
                        .doneInCall(MORE | COUNT, INSERT, 1).doneCall(0).bytes();
            }
            return answer.done(0, 0, 0).bytes();
        });
        try (Connection connection = server.connect();
             PreparedStatement insert = connection.prepareStatement(
                     "insert into t values (?, ?)")) {
            for (int i = 0; i < 4; i++) {
                insert.setString(1, "x".repeat(3000));
                insert.setBigDecimal(2, i < 3 ? BigDecimal.ONE : new BigDecimal("1E-39"));
                insert.addBatch();
            }
            BatchUpdateException refused = assertThrows(BatchUpdateException.class,
                    insert::executeBatch);
            assertArrayEquals(new long[] {1, 1, 1}, refused.getLargeUpdateCounts());
            try (Statement next = connection.createStatement()) {
                next.execute("select 1");
            }
            Request last = server.requests().get(server.requests().size() - 1);
            assertEquals(1, last.type(), "a batch of SQL and nothing in front of it");
            assertTrue(last.text().endsWith("select 1"));
            assertTrue(last.body().length < 200, "with " + last.body().length + " bytes");
        }
    }

    @Test
    void aTransactionBegunByAnAnswerThatWasTooLongIsKnown() throws Exception {
        ScriptedSqlServer server = new ScriptedSqlServer(request ->
                request.text().contains("select") ? new Answer().begun(99).integers("n")
                        .integer(1).integer(2).integer(3).done(COUNT, SELECT, 3).bytes()
                        : new Answer().done(0, 0, 0).bytes());
        TdsSession session = server.session();
        session.setResultLimit(ResultLimit.of(0, 2));
        try (Connection connection = ScriptedSqlServer.connect(session);
             Statement statement = connection.createStatement()) {
            connection.setAutoCommit(false);
            assertThrows(SQLException.class, () -> statement.executeQuery("select n from t"));
            assertEquals(99, session.transactionDescriptor());
        }
    }

    @Test
    void theStatementsOfTheMetadataGoWithTheirResults() throws Exception {
        ScriptedSqlServer server = new ScriptedSqlServer(request -> new Answer()
                .integers("TABLE_NAME").done(COUNT, SELECT, 0).bytes());
        try (Connection connection = server.connect()) {
            for (int i = 0; i < 5; i++) {
                try (ResultSet tables = connection.getMetaData().getTables(null, null, "t",
                        null)) {
                    assertFalse(tables.next());
                }
            }
            assertEquals(0, connection.unwrap(OpenStatements.class).openStatements().size());
        }
    }

    private static String declared(Object value) throws SQLException {
        TdsParameters parameters = new TdsParameters();
        parameters.set(1, value);
        return parameters.declaration();
    }

    @Test
    void aDecimalIsDeclaredWithRoomForAllOfIt() throws Exception {
        assertEquals("@P0 decimal(38,2)", declared(new BigDecimal("0.1")));
        assertEquals("@P0 decimal(38,30)", declared(new BigDecimal("0.12345678901234567")));
        // 8 places before the point and 30 behind it are 38, and a ninth is one too many.
        assertEquals("@P0 decimal(38,30)", declared(new BigDecimal("12345678.12345678901234567")));
        assertEquals("@P0 decimal(38,17)", declared(new BigDecimal("123456789.12345678901234567")));
        assertEquals("@P0 decimal(38,17)",
                declared(new BigDecimal("1234567890.12345678901234567")));
        assertEquals("@P0 decimal(38,35)",
                declared(new BigDecimal("0.12345678901234567890123456789012345")));
    }

    @Test
    void aDateTheServerHasNoneOfIsRefused() throws Exception {
        assertEquals("@P0 date", declared(LocalDate.of(9999, 12, 31)));
        assertEquals("@P0 date", declared(LocalDate.of(1, 1, 1)));
        for (Object value : new Object[] {LocalDate.of(50_000, 1, 1), LocalDate.of(0, 1, 1),
            LocalDate.MAX.atStartOfDay(), OffsetDateTime.MAX, OffsetDateTime.MIN}) {
            SQLException refused = assertThrows(SQLException.class, () -> declared(value));
            assertEquals("22008", refused.getSQLState());
        }
    }

    @Test
    void anUntypedNullIsNoBinaryOne() throws Exception {
        ScriptedSqlServer server = new ScriptedSqlServer(request -> new Answer()
                .doneInCall(MORE | COUNT, INSERT, 1).returned(1).doneCall(0).bytes());
        try (Connection connection = server.connect();
             PreparedStatement insert = connection.prepareStatement(
                     "insert into f (image) values (?)")) {
            insert.setBytes(1, null);
            insert.executeUpdate();
            assertTrue(server.requests().get(0).text().contains("@P0 varbinary(8000)"));
        }
    }

    /**
     * An error in the rest of a result that ends the transaction with it - the deadlock's
     * victim - was kept for a result nobody read any more. The next statement ran on its own,
     * commit() returned, and what had been written before was gone.
     */
    @Test
    void aTransactionTheServerEndedIsNotCommittedInSilence() throws Exception {
        for (String then : new String[] {"insert", "commit", "rollback"}) {
            for (boolean closed : new boolean[] {true, false}) {
                long[] open = {0};
                java.util.List<String> kept = new java.util.ArrayList<>();
                ScriptedSqlServer server = new ScriptedSqlServer(request -> {
                    String sql = request.text();
                    if (sql.contains("insert")) {
                        Answer answer = new Answer();
                        if (open[0] == 0) {
                            open[0] = 7;
                            answer.begun(open[0]);
                        }
                        kept.add(sql.substring(sql.indexOf("insert")));
                        return answer.done(COUNT, INSERT, 1).bytes();
                    }
                    if (sql.contains("select")) {
                        open[0] = 0;
                        kept.clear();
                        return numbers(1, 2000).error(1205, "chosen as the deadlock victim")
                                .ended(10, 7).done(ERROR, SELECT, 0).bytes();
                    }
                    return new Answer().done(0, 0, 0).bytes();
                });
                try (Connection connection = server.connect();
                     Statement writes = connection.createStatement();
                     Statement reads = connection.createStatement()) {
                    connection.setAutoCommit(false);
                    writes.executeUpdate("insert into t values (1)");
                    ResultSet rows = reads.executeQuery("select n from large");
                    assertTrue(rows.next());
                    if (closed) {
                        rows.close();
                    }
                    if (then.equals("rollback")) {
                        connection.rollback();             // is what the server has done
                    } else {
                        SQLException lost = assertThrows(SQLException.class, () -> {
                            if (then.equals("insert")) {
                                writes.executeUpdate("insert into t values (2)");
                            } else {
                                connection.commit();
                            }
                        }, then);
                        assertEquals(1205, lost.getErrorCode());
                        assertEquals(java.util.List.of(), kept, "it ran all the same");
                        connection.rollback();
                    }
                    writes.executeUpdate("insert into t values (3)");
                    assertEquals(java.util.List.of("insert into t values (3)"), kept,
                            "told once, and the connection goes on");
                }
            }
        }
    }

    /** SQL Server converts no nvarchar into a varbinary, a null one neither. */
    @Test
    void aBinaryNullIsDeclaredAsOneByEverySetterAndInCalls() throws Exception {
        record Setter(String name, Setting setting) {
        }
        for (Setter setter : java.util.List.of(
                new Setter("setBytes", s -> s.setBytes(1, null)),
                new Setter("setNull", s -> s.setNull(1, java.sql.Types.VARBINARY)),
                new Setter("setNull with a name", s -> s.setNull(1, java.sql.Types.BLOB, "x")),
                new Setter("setObject", s -> s.setObject(1, null, java.sql.Types.VARBINARY)),
                new Setter("setObject with a scale",
                        s -> s.setObject(1, null, java.sql.Types.VARBINARY, 0)),
                new Setter("setBinaryStream", s -> s.setBinaryStream(1, null, 0L)),
                new Setter("setBlob", s -> s.setBlob(1, (java.sql.Blob) null)))) {
            for (String sql : new String[] {"insert into t values (?)", "{call store(?)}"}) {
                ScriptedSqlServer server = new ScriptedSqlServer(request -> new Answer()
                        .doneInCall(0x11, INSERT, 1).returned(0).doneCall(0).bytes());
                try (Connection connection = server.connect();
                     PreparedStatement statement = sql.startsWith("{")
                             ? connection.prepareCall(sql) : connection.prepareStatement(sql)) {
                    setter.setting().on(statement);
                    statement.execute();
                    String sent = server.requests().get(0).text();
                    assertTrue(sent.contains("varbinary("), setter.name() + " " + sql + ": " + sent);
                }
            }
        }
    }

    /** What is done to a statement before it runs. */
    @FunctionalInterface
    private interface Setting {
        void on(PreparedStatement statement) throws SQLException;
    }

    @Test
    void aParameterNobodySetIsNotSent() throws Exception {
        ScriptedSqlServer server = new ScriptedSqlServer(request ->
                new Answer().done(0, 0, 0).bytes());
        try (Connection connection = server.connect(); PreparedStatement insert =
                connection.prepareStatement("insert into t values (?, ?, ?)")) {
            insert.setInt(1, 1);
            insert.setInt(3, 3);
            assertEquals("07001", assertThrows(SQLException.class, insert::executeUpdate)
                    .getSQLState());
            assertEquals("07001", assertThrows(SQLException.class, insert::addBatch)
                    .getSQLState());
            assertEquals(0, server.requests().size());
        }
    }

    @Test
    void outputsAreWhatTheyWere() throws Exception {
        ScriptedSqlServer server = new ScriptedSqlServer(request -> new Answer()
                .integers("n").integer(3).done(COUNT, SELECT, 1).bytes());
        try (Connection connection = server.connect();
             CallableStatement call = connection.prepareCall("{call price(?)}")) {
            call.registerOutParameter(1, Types.DECIMAL);
            call.execute();
            assertTrue(server.requests().get(0).text().contains("decimal(38, 4)"),
                    "without a scale every price came back as a whole number");
        }
    }

    /** ENVCHANGE of kind 1, as the server sends it behind {@code use}. */
    private static byte[] into(String database) {
        Tokens tokens = new Tokens().databaseChanged(database, "master");
        byte[] change = tokens.bytes();
        byte[] done = new Answer().done(0, 0, 0).bytes();
        byte[] all = java.util.Arrays.copyOf(change, change.length + done.length);
        System.arraycopy(done, 0, all, change.length, done.length);
        return all;
    }

    /** A handle is compiled in a database, and goes on writing to it from another. */
    @Test
    void aBatchIsCompiledAgainInAnotherDatabase() throws Exception {
        ScriptedSqlServer server = new ScriptedSqlServer(request -> {
            if (request.text().contains("use [")) {
                return into("tenant ]2");
            }
            if (request.procedure() == PREPARE_AND_EXECUTE) {
                return new Answer().doneInCall(0x11, INSERT, 1).returned(41).doneCall(0).bytes();
            }
            return new Answer().doneInCall(0x11, INSERT, 1).doneCall(0).bytes();
        });
        try (Connection connection = server.connect(); PreparedStatement insert =
                connection.prepareStatement("insert into t values (?)")) {
            for (String database : new String[] {null, null, "tenant ]2"}) {
                if (database != null) {
                    connection.setCatalog(database);
                    assertTrue(server.requests().getLast().text().contains("use [tenant ]]2]"));
                }
                for (int i = 0; i < 2; i++) {
                    insert.setInt(1, i);
                    insert.addBatch();
                }
                insert.executeBatch();
            }
            assertEquals(2, server.requests().stream()
                    .filter(r -> r.procedure() == PREPARE_AND_EXECUTE).count());
            assertThrows(SQLException.class, () -> connection.setCatalog(""));
            assertThrows(SQLException.class, () -> connection.setCatalog(null));
        }
    }

    /** Rows for a load read over the connection that loads them went in the middle of it. */
    @Test
    void nothingElseIsAskedWhileALoadReadsItsRows() throws Exception {
        ScriptedSqlServer server = new ScriptedSqlServer(request ->
                new Answer().done(COUNT, INSERT, 2).bytes());
        TdsSession session = server.session();
        try (Connection connection = ScriptedSqlServer.connect(session);
             Statement same = connection.createStatement()) {
            java.util.List<Object[]> rows = java.util.List.of(new Object[] {1}, new Object[] {2});
            java.util.List<String> refused = new java.util.ArrayList<>();
            java.util.Iterator<Object[]> source = new java.util.Iterator<>() {
                private int at;

                @Override
                public boolean hasNext() {
                    return at < rows.size();
                }

                @Override
                public Object[] next() {
                    try {
                        same.executeUpdate("select " + at);
                    } catch (SQLException e) {
                        refused.add(e.getSQLState());
                    }
                    return rows.get(at++);
                }
            };
            assertEquals(2, session.bulkLoad("insert bulk t (n int)",
                    TdsBulk.columns(new String[] {"n"}, rows, null), source));
            assertEquals(java.util.List.of("55000", "55000"), refused);
            assertEquals(2, server.requests().size(), "the statement and the rows");
            same.executeUpdate("update t set n = 3");
            StackOverflowError mine = new StackOverflowError();
            assertEquals(mine, assertThrows(StackOverflowError.class, () -> session.bulkLoad(
                    "insert bulk t (n int)", TdsBulk.columns(new String[] {"n"}, rows, null),
                    new java.util.Iterator<>() {
                        @Override
                        public boolean hasNext() {
                            throw mine;
                        }

                        @Override
                        public Object[] next() {
                            throw mine;
                        }
                    })));
            same.executeUpdate("update t set n = 3");
        }
    }

    @Test
    void longOutputsAreDeclaredWithoutALimit() throws Exception {
        ScriptedSqlServer server = new ScriptedSqlServer(request -> new Answer()
                .integers("n").integer(3).done(COUNT, SELECT, 1).bytes());
        Object[][] cases = {{Types.LONGVARCHAR, "nvarchar(max)"}, {Types.CLOB, "nvarchar(max)"},
            {Types.LONGVARBINARY, "varbinary(max)"}, {Types.BLOB, "varbinary(max)"},
            {Types.VARCHAR, "nvarchar(4000)"}, {Types.VARBINARY, "varbinary(8000)"},
            {Types.TIMESTAMP_WITH_TIMEZONE, "datetimeoffset"}, {Types.SQLXML, "xml"}};
        try (Connection connection = server.connect()) {
            for (Object[] one : cases) {
                try (CallableStatement call = connection.prepareCall("{call p(?)}")) {
                    call.registerOutParameter(1, (int) one[0]);
                    call.execute();
                    String sent = server.requests().getLast().text();
                    assertTrue(sent.contains("@zl_out1 " + one[1] + ";"), one[1] + ": " + sent);
                }
            }
        }
    }

    /** From another thread, and with no execution to ask it goes out in any case. */
    @Test
    void aCancellationReachesTheServer() throws Exception {
        ScriptedSqlServer server = new ScriptedSqlServer(request ->
                new Answer().done(0x20, 0, 0).bytes());
        TdsSession session = server.session();
        session.cancel();
        assertEquals(1, server.requests().size());
        assertEquals(6, server.requests().getFirst().type(), "an ATTENTION");
        var gate = new space.seclume.internal.jdbc.CancelGate();
        var run = gate.begin();
        session.cancel(run);
        assertEquals(2, server.requests().size());
        run.close();
        session.cancel(run);
        assertEquals(2, server.requests().size(), "too late for that one");
    }

    /** Done and committed as its time ran out: said to be cancelled, it is done again. */
    @Test
    void aWriteThatWasDoneInTimeIsNotSaidToBeCancelled() throws Exception {
        for (boolean prepared : new boolean[] {false, true}) {
            boolean[] slow = {true};
            ScriptedSqlServer server = new ScriptedSqlServer(request -> {
                if (request.type() == 6) {
                    return new Answer().done(0x20, 0, 0).bytes();
                }
                if (slow[0]) {
                    slow[0] = false;
                    java.util.concurrent.locks.LockSupport.parkNanos(1_300_000_000L);
                }
                return request.type() == 1 ? new Answer().done(COUNT, INSERT, 1).bytes()
                        : new Answer().doneInCall(MORE | COUNT, INSERT, 1).returned(5).doneCall(0)
                                .bytes();
            }).patient();
            try (Connection connection = server.connect()) {
                try (PreparedStatement insert = connection.prepareStatement(
                        "insert into t values (?)"); Statement plain = connection.createStatement()) {
                    Statement one = prepared ? insert : plain;
                    one.setQueryTimeout(1);
                    insert.setInt(1, 1);
                    assertEquals(1, prepared ? insert.executeUpdate()
                            : plain.executeUpdate("insert into t values (1)"));
                    assertEquals(1, server.requests().stream().filter(r -> r.type() == 6).count(),
                            "it was cancelled all the same");
                    assertEquals(1, plain.executeUpdate("insert into t values (2)"), "in step");
                }
            }
        }
    }

    /** What the server did not come to the end of is cancelled, rows changed or not. */
    @Test
    void whatWasStoppedIsSaidToBeCancelled() throws Exception {
        java.util.Map<String, Answer> stopped = new java.util.LinkedHashMap<>();
        stopped.put("a waitfor", new Answer().done(0, 0, 0));
        stopped.put("a write of no row", new Answer().done(COUNT, INSERT, 0));
        stopped.put("a number that is no count", new Answer().done(0, INSERT, 1));
        stopped.put("a write and what came behind it", new Answer().done(MORE | COUNT, INSERT, 1));
        stopped.put("a write, then a waitfor",
                new Answer().done(MORE | COUNT, INSERT, 1).done(0, 0, 0));
        stopped.put("a query", numbers(1, 3).done(COUNT, SELECT, 3));
        for (var each : stopped.entrySet()) {
            ScriptedSqlServer server = new ScriptedSqlServer(request -> request.type() == 6
                    ? new Answer().done(0x20, 0, 0).bytes() : each.getValue().bytes());
            TdsSession session = server.session();
            try (Connection connection = ScriptedSqlServer.connect(session);
                 Statement statement = connection.createStatement()) {
                server.beforeTheAnswer(() -> {
                    try {
                        session.cancel();
                    } catch (SQLException e) {
                        throw new IllegalStateException(e);
                    }
                });
                assertEquals("HY008", assertThrows(SQLException.class,
                        () -> statement.execute("a text")).getSQLState(), each.getKey());
            }
        }
    }

    /** The server's word for it alone does as well: the ATTENTION went out by another way. */
    @Test
    void anAnswerThatSaysItWasCancelledWas() throws Exception {
        ScriptedSqlServer server = new ScriptedSqlServer(
                request -> new Answer().done(0x20, 0, 0).bytes());
        try (Connection connection = server.connect();
             Statement statement = connection.createStatement()) {
            assertEquals("HY008", assertThrows(SQLException.class,
                    () -> statement.execute("a text")).getSQLState());
        }
    }
}
