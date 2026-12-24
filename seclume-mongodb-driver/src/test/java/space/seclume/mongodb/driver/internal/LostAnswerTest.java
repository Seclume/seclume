package space.seclume.mongodb.driver.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;

import org.bson.BsonBoolean;
import org.bson.BsonDocument;
import org.bson.BsonString;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.mongodb.MongoSocketException;
import com.mongodb.MongoTimeoutException;
import com.mongodb.ReadPreference;
import com.mongodb.TransactionOptions;

/** What a server that is not there, or does not answer, leaves behind. */
class LostAnswerTest {

    private static final BsonDocument INSERT = new BsonDocument("insert", new BsonString("t"));

    /**
     * The first statement of a transaction failed on the network - the server may have it, and
     * the transaction with it. It counted as never sent: the commit returned without asking
     * anybody, and nothing was committed.
     */
    @Test
    void aCommitAfterALostFirstStatementAsksTheServer(@TempDir Path dir) throws Exception {
        try (Topology topology = OfflinePrimary.topology(dir, new BsonDocument())) {
            LogicalSession session = topology.acquire(true, true);
            session.startTransaction(TransactionOptions.builder().build());
            assertThrows(MongoSocketException.class,
                    () -> topology.write(session, "db", INSERT, null, null, true));
            assertEquals(LogicalSession.Transaction.IN_PROGRESS, session.transaction());
            topology.heard(OfflinePrimary.ADDRESS, OfflinePrimary.hello(), 1_000_000);
            assertThrows(MongoSocketException.class, () -> topology.commit(session));
        }
    }

    /** No server in the time there is for finding one: looked for a second time, it took twice that. */
    @Test
    void aServerThatIsNotThereIsWaitedForOnce(@TempDir Path dir) throws Exception {
        try (Topology topology = OfflinePrimary.topology(dir, new BsonDocument("isWritablePrimary",
                BsonBoolean.FALSE).append("secondary", BsonBoolean.TRUE))) {
            for (int kind = 0; kind < 2; kind++) {
                boolean read = kind == 0;
                long start = System.nanoTime();
                assertThrows(MongoTimeoutException.class, () -> {
                    if (read) {
                        topology.read(null, ReadPreference.primary(), "db",
                                new BsonDocument("find", new BsonString("t")));
                    } else {
                        topology.write(null, "db", INSERT, null, null, true);
                    }
                });
                long millis = (System.nanoTime() - start) / 1_000_000;
                assertTrue(millis < 590, "300 ms, once: " + millis);
            }
        }
    }

    /**
     * A command to a secondary asked the primary first whether there are sessions - in a set
     * without one it waited for it, with the secondary at hand.
     */
    @Test
    void aCommandToASecondaryNeedsNoPrimary(@TempDir Path dir) throws Exception {
        try (Topology topology = OfflinePrimary.topology(dir, new BsonDocument("isWritablePrimary",
                BsonBoolean.FALSE).append("secondary", BsonBoolean.TRUE))) {
            assertThrows(MongoSocketException.class, () -> topology.command(null,
                    ReadPreference.secondary(), "db",
                    new BsonDocument("ping", new BsonString("1"))), "it was sent there");
        }
    }
}
