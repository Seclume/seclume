package space.seclume.mongodb.driver;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.bson.BsonArray;
import org.bson.BsonDocument;
import org.bson.BsonInt64;
import org.bson.BsonString;
import org.bson.codecs.BsonDocumentCodec;
import org.junit.jupiter.api.Test;

import com.mongodb.MongoInternalException;

import space.seclume.mongodb.driver.internal.Topology;

/**
 * A cursor's {@code ns} is "database.collection". A server that answered
 * without the dot had the driver end in a StringIndexOutOfBoundsException -
 * outside every error a caller of a MongoDB driver handles.
 */
class CursorNamespaceTest {

    private static Topology.Reply reply(String namespace) {
        BsonDocument cursor = new BsonDocument("id", new BsonInt64(0))
                .append("ns", new BsonString(namespace))
                .append("firstBatch", new BsonArray());
        return new Topology.Reply(null, new BsonDocument("cursor", cursor));
    }

    @Test
    void aNamespaceWithoutADatabaseIsADriverError() {
        for (String namespace : new String[] {"nodot", ".collection", ""}) {
            MongoInternalException refused = assertThrows(MongoInternalException.class,
                    () -> new BatchCursor<>(null, reply(namespace), null,
                            new BsonDocumentCodec(), 0, 0, null), namespace);
            assertTrue(refused.getMessage().contains("database.collection"), refused.getMessage());
        }
        new BatchCursor<>(null, reply("db.coll.with.dots"), null, new BsonDocumentCodec(),
                0, 0, null);
    }
}
