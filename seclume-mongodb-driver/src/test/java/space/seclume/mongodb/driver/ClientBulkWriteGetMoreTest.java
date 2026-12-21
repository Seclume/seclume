package space.seclume.mongodb.driver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.bson.BsonArray;
import org.bson.BsonDocument;
import org.bson.BsonInt32;
import org.bson.BsonInt64;
import org.bson.BsonString;
import org.bson.Document;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.mongodb.ClientBulkWriteException;
import com.mongodb.MongoClientSettings;
import com.mongodb.MongoException;
import com.mongodb.MongoNamespace;
import com.mongodb.MongoSocketException;
import com.mongodb.WriteConcern;
import com.mongodb.client.model.Filters;
import com.mongodb.client.model.bulk.ClientBulkWriteOptions;
import com.mongodb.client.model.bulk.ClientNamespacedWriteModel;

import space.seclume.mongodb.driver.internal.OfflinePrimary;
import space.seclume.mongodb.driver.internal.Topology;

/**
 * The results of a client bulk write come in a cursor. When reading them
 * needs a getMore that fails, what the batches before did is committed and
 * must not be lost with the error: it comes as a ClientBulkWriteException
 * with that partial result, as from the official driver. Each batch's
 * command here is a stand-in; the getMore really goes to a local port
 * nothing listens on, and fails.
 */
class ClientBulkWriteGetMoreTest {

    private static final MongoNamespace THINGS = new MongoNamespace("db", "things");

    private Topology topology;
    private final List<BsonDocument> sent = new ArrayList<>();

    @BeforeEach
    void onePerBatch(@TempDir Path dir) throws Exception {
        topology = OfflinePrimary.topology(dir, new BsonDocument("maxWriteBatchSize",
                new BsonInt32(1)));
    }

    @AfterEach
    void close() {
        topology.close();
    }

    /** A bulkWrite reply: one deletion, its results in a cursor - open on the server or not. */
    private Topology.Reply reply(long cursorId) {
        BsonDocument cursor = new BsonDocument("id", new BsonInt64(cursorId))
                .append("ns", new BsonString("admin.$cmd.bulkWrite"))
                .append("firstBatch", new BsonArray());
        return new Topology.Reply(topology.poolOf(OfflinePrimary.ADDRESS),
                new BsonDocument("ok", new BsonInt32(1)).append("nErrors", new BsonInt32(0))
                        .append("nDeleted", new BsonInt32(1)).append("cursor", cursor));
    }

    private Exception bulk(int deletes, long lastCursorId) {
        List<ClientNamespacedWriteModel> models = new ArrayList<>();
        for (int i = 0; i < deletes; i++) {
            models.add(ClientNamespacedWriteModel.deleteOne(THINGS, Filters.eq("_id", i)));
        }
        return assertThrows(MongoException.class, () -> ClientBulkWrites.run(topology, null,
                MongoClientSettings.getDefaultCodecRegistry(), WriteConcern.ACKNOWLEDGED, models,
                ClientBulkWriteOptions.clientBulkWriteOptions(),
                (session, command, statements, retryable) -> {
                    sent.add(command);
                    return reply(sent.size() == deletes ? lastCursorId : 0);
                }));
    }

    @Test
    void aGetMoreFailingInALaterBatchKeepsWhatTheEarlierBatchesDid() {
        Exception failed = bulk(3, 7);
        assertEquals(3, sent.size(), "one batch per delete");
        ClientBulkWriteException bulk = assertInstanceOf(ClientBulkWriteException.class, failed);
        assertInstanceOf(MongoSocketException.class, bulk.getCause(), "the getMore's error");
        assertNotNull(bulk.getPartialResult().orElse(null), "a partial result");
        // The two batches before, and the failing batch's own reply: three deletions confirmed.
        assertEquals(3, bulk.getPartialResult().orElseThrow().getDeletedCount());
        assertEquals(List.of(), List.copyOf(bulk.getWriteErrors().values()));
    }

    @Test
    void aGetMoreFailingInTheFirstBatchIsTheErrorItself() {
        Exception failed = bulk(1, 7);
        assertInstanceOf(MongoSocketException.class, failed);
        assertFalse(failed instanceof ClientBulkWriteException);
    }

    @Test
    void withoutAGetMoreTheBulkWriteSucceeds() {
        List<ClientNamespacedWriteModel> models = List.of(
                ClientNamespacedWriteModel.deleteOne(THINGS, Filters.eq("_id", 1)),
                ClientNamespacedWriteModel.deleteOne(THINGS, new Document("_id", 2)));
        assertEquals(2, ClientBulkWrites.run(topology, null,
                MongoClientSettings.getDefaultCodecRegistry(), WriteConcern.ACKNOWLEDGED, models,
                ClientBulkWriteOptions.clientBulkWriteOptions(),
                (session, command, statements, retryable) -> reply(0)).getDeletedCount());
    }
}
