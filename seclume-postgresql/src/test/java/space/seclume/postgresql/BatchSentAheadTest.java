package space.seclume.postgresql;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.sql.BatchUpdateException;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import space.seclume.internal.Transport;

/**
 * The rows of a batch group leave while the ones behind them are still being written. The
 * group is what it was: one Sync behind its last row, no more rows and bytes in it than
 * before, no answer waited for ahead of the Sync - and nobody reads its answers as the next
 * statement's, however it ends.
 */
class BatchSentAheadTest {

    /** A row of about a kilobyte: a group is full by its bytes. */
    private static final String WIDE = "v".repeat(1000);
    private static final int GROUP_BYTES = 64 * 1024;
    private static final int GROUP_ROWS = 256;

    @Test
    void aWideGroupLeavesInPartsAndEndsWithOneSync() throws Exception {
        Server server = new Server(-1);
        try (PgSession session = session(server)) {
            long[] counts = batch(session, 200, WIDE, -1);
            assertEquals(200, counts.length);
            for (long count : counts) {
                assertEquals(1, count);
            }
            assertEquals(200, server.rows);
            assertEquals(server.groups.size(), session.roundTrips(), "parts are no round trips");
            assertTrue(server.writes > 2 * server.groups.size(), server.writes + " writes");
            for (int[] group : server.groups) {
                assertTrue(group[1] < GROUP_BYTES + WIDE.length() + 200,
                        "a group of " + group[1] + " bytes: what went ahead was not counted");
            }
            assertEquals(4, server.groups.size());
            assertTrue(session.isIdle());
            assertFalse(session.channel().isAwaitingAnswer());
        }
    }

    @Test
    void narrowRowsAreStillBoundedByTheirNumber() throws Exception {
        Server server = new Server(-1);
        try (PgSession session = session(server)) {
            assertEquals(600, batch(session, 600, "v".repeat(60), -1).length);
            assertEquals(List.of(GROUP_ROWS, GROUP_ROWS, 600 - 2 * GROUP_ROWS),
                    server.groups.stream().map(group -> group[0]).toList());
        }
    }

    @Test
    void aSmallBatchIsOneWrite() throws Exception {
        Server server = new Server(-1);
        try (PgSession session = session(server)) {
            batch(session, 5, "v", -1);
            assertEquals(1, server.writes);
        }
    }

    /** What ends a group takes its Sync along: five bytes on their own were a write more. */
    @Test
    void theLastPartOfAFullGroupLeavesWithItsSync() throws Exception {
        for (int[] shape : new int[][] {{3, 70_000}, {200, 1_000}, {300, 200}}) {
            Server server = new Server(-1);
            try (PgSession session = session(server)) {
                assertEquals(shape[0], batch(session, shape[0], "v".repeat(shape[1]), -1).length);
                assertFalse(server.sizes.contains(5), shape[0] + " rows: " + server.sizes);
            }
            Server mixed = new Server(-1);
            try (PgSession session = session(mixed)) {
                String[] names = new String[shape[0]];
                java.util.Arrays.fill(names, "s1");
                PgParameters[] parameters = new PgParameters[shape[0]];
                java.util.Arrays.setAll(parameters, i -> new PgParameters(1));
                session.bindAndExecuteMixed(names, parameters,
                        block -> parameters[block].set(1, "v".repeat(shape[1])));
                assertFalse(mixed.sizes.contains(5), shape[0] + " blocks: " + mixed.sizes);
            }
        }
        Server three = new Server(-1);
        try (PgSession session = session(three)) {
            batch(session, 3, "v".repeat(70_000), -1);
            assertEquals(3, three.writes, "a group of one row is one write");
        }
    }

    @Test
    void aCancellationFindsTheGroupRunningOnceAPartIsOut() throws Exception {
        Server server = new Server(-1);
        try (PgSession session = session(server)) {
            PgParameters parameters = new PgParameters(1);
            List<Boolean> running = new ArrayList<>();
            session.bindAndExecuteBatch("s1", parameters, 20, row -> {
                running.add(session.channel().isAwaitingAnswer());
                parameters.set(1, WIDE);
            });
            assertFalse(running.getFirst());
            assertTrue(running.getLast());
        }
    }

    /** The rows ahead of a refused one have run and are answered; the session goes on. */
    @Test
    void aRowRefusedBehindAPartKeepsTheSessionInStep() throws Exception {
        Server server = new Server(-1);
        try (PgSession session = session(server)) {
            BatchUpdateException refused = assertThrows(BatchUpdateException.class,
                    () -> batch(session, 40, WIDE, 30));
            assertEquals(30, refused.getLargeUpdateCounts().length);
            assertEquals("22001", refused.getSQLState());
            assertEquals(30, server.rows);
            assertEquals(1, server.groups.size());
            assertEquals(3, batch(session, 3, "v", -1).length, "the next batch has its own answers");
            assertTrue(session.isIdle());
        }
    }

    /** The server refuses a row that left in the first part: the whole group is undone. */
    @Test
    void aFailureInTheFirstPartFailsTheGroup() throws Exception {
        Server server = new Server(2);
        try (PgSession session = session(server)) {
            BatchUpdateException failed = assertThrows(BatchUpdateException.class,
                    () -> batch(session, 40, WIDE, -1));
            assertEquals("23505", failed.getSQLState());
            long[] counts = new long[40];
            java.util.Arrays.fill(counts, Statement.EXECUTE_FAILED);
            assertArrayEquals(counts, failed.getLargeUpdateCounts());
            assertTrue(session.isOpen());
            assertEquals(3, batch(session, 3, "v", -1).length);
        }
    }

    /** Rows out and no Sync behind them: such a session is given to nobody. */
    @Test
    void aGroupThatBreaksOffHereEndsTheConnection() throws Exception {
        Server server = new Server(-1);
        PgSession session = session(server);
        PgParameters parameters = new PgParameters(1);
        assertThrows(IllegalStateException.class,
                () -> session.bindAndExecuteBatch("s1", parameters, 40, row -> {
                    if (row == 30) {
                        throw new IllegalStateException("the application's own");
                    }
                    parameters.set(1, WIDE);
                }));
        assertFalse(session.isOpen());
        assertTrue(server.closed);
    }

    @Test
    void theBlocksOfARewrittenBatchGoAheadAsWell() throws Exception {
        Server server = new Server(-1);
        try (PgSession session = session(server)) {
            int blocks = 20;
            String[] names = new String[blocks];
            PgParameters[] parameters = new PgParameters[blocks];
            for (int i = 0; i < blocks; i++) {
                names[i] = "s" + i % 2;
                parameters[i] = new PgParameters(1);
            }
            long[] counts = session.bindAndExecuteMixed(names, parameters,
                    block -> parameters[block].set(1, "w".repeat(10_000)));
            assertEquals(blocks, counts.length);
            assertEquals(blocks, server.rows);
            assertEquals(3, server.groups.size());
            assertTrue(server.writes > server.groups.size());

            int before = server.rows;
            assertThrows(IllegalStateException.class,
                    () -> session.bindAndExecuteMixed(names, parameters, block -> {
                        if (block == 3) {
                            throw new IllegalStateException("the application's own");
                        }
                        parameters[block].set(1, "w".repeat(10_000));
                    }));
            assertEquals(before + 3, server.rows);
            assertFalse(session.isOpen());
        }
    }

    private static long[] batch(PgSession session, int rows, String value, int refusedRow)
            throws SQLException {
        PgParameters parameters = new PgParameters(1);
        return session.bindAndExecuteBatch("s1", parameters, rows, row -> {
            if (row == refusedRow) {
                throw new SQLException("too long", "22001");
            }
            parameters.set(1, value);
        });
    }

    private static PgSession session(Transport wire) {
        return PgSession.resume(wire,
                Map.of("client_encoding", "UTF8", "DateStyle", "ISO, MDY",
                        "integer_datetimes", "on", "TimeZone", "UTC", "server_version", "18.0"),
                1, 2);
    }

    /** Answers each Execute and each Sync as PostgreSQL does, and says what a group held. */
    private static final class Server implements Transport {

        private final int failingRow;
        private final ByteArrayOutputStream received = new ByteArrayOutputStream();
        private final ByteArrayOutputStream answers = new ByteArrayOutputStream();
        /** The rows and the bytes of each group. */
        private final List<int[]> groups = new ArrayList<>();
        private int groupRows;
        private int groupBytes;
        private int rows;
        private int writes;
        private final List<Integer> sizes = new ArrayList<>();
        private int read;
        private boolean skipping;
        private boolean closed;

        Server(int failingRow) {
            this.failingRow = failingRow;
        }

        @Override
        public int write(ByteBuffer from) {
            writes++;
            int length = from.remaining();
            sizes.add(length);
            byte[] bytes = new byte[length];
            from.get(bytes);
            received.writeBytes(bytes);
            ByteBuffer all = ByteBuffer.wrap(received.toByteArray());
            while (all.remaining() >= 5) {
                all.mark();
                byte tag = all.get();
                int size = all.getInt();
                if (all.remaining() < size - 4) {
                    all.reset();
                    break;
                }
                all.position(all.position() + size - 4);
                groupBytes += size + 1;
                answer(tag);
            }
            received.reset();
            received.write(all.array(), all.position(), all.remaining());
            return length;
        }

        private void answer(byte tag) {
            switch (tag) {
                case 'B' -> {
                    if (!skipping) {
                        answers.writeBytes(new byte[] {'2', 0, 0, 0, 4});
                    }
                }
                case 'E' -> {
                    if (!skipping && rows == failingRow) {
                        skipping = true;
                        message('E', "SERROR\0C23505\0Mduplicate\0\0");
                    } else if (!skipping) {
                        message('C', "INSERT 0 1\0");
                    }
                    rows++;
                    groupRows++;
                }
                case 'S' -> {
                    skipping = false;
                    message('Z', "I");
                    groups.add(new int[] {groupRows, groupBytes});
                    groupRows = 0;
                    groupBytes = 0;
                }
                default -> {
                    // Nothing else is sent here but the Terminate at the end.
                }
            }
        }

        private void message(char tag, String body) {
            byte[] bytes = body.getBytes(StandardCharsets.US_ASCII);
            answers.writeBytes(ByteBuffer.allocate(5 + bytes.length).put((byte) tag)
                    .putInt(4 + bytes.length).put(bytes).array());
        }

        @Override
        public int read(ByteBuffer into) throws IOException {
            if (groupRows > 0) {
                throw new IOException("an answer was waited for with no Sync behind the rows");
            }
            byte[] all = answers.toByteArray();
            if (read == all.length) {
                return -1;
            }
            int take = Math.min(into.remaining(), all.length - read);
            into.put(all, read, take);
            read += take;
            return take;
        }

        @Override
        public boolean isOpen() {
            return !closed;
        }

        @Override
        public void close() {
            closed = true;
        }
    }
}
