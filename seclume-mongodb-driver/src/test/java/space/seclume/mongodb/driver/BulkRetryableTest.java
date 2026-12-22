package space.seclume.mongodb.driver;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.bson.Document;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.mongodb.MongoTimeoutException;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoCollection;
import com.mongodb.client.model.DeleteManyModel;
import com.mongodb.client.model.DeleteOneModel;
import com.mongodb.client.model.Filters;
import com.mongodb.client.model.InsertOneModel;
import com.mongodb.client.model.ReplaceOneModel;
import com.mongodb.client.model.Updates;
import com.mongodb.client.model.UpdateManyModel;
import com.mongodb.client.model.UpdateOneModel;

/**
 * Whether a bulk write may be retried follows from the kinds of its writes
 * - an update or delete of many documents may not - and never from what an
 * inserted document holds: one with fields of its own named {@code multi}
 * or {@code limit} is written like any other.
 */
class BulkRetryableTest {

    @Test
    void retryableFollowsTheKindOfWrite() {
        Document filter = new Document("_id", 1);
        assertTrue(SeclumeCollection.retryable(new InsertOneModel<>(
                new Document("multi", true).append("limit", 0))));
        assertTrue(SeclumeCollection.retryable(new InsertOneModel<>(
                new Document("multi", "x").append("limit", "x"))));
        assertTrue(SeclumeCollection.retryable(new UpdateOneModel<>(filter, Updates.set("a", 1))));
        assertTrue(SeclumeCollection.retryable(new ReplaceOneModel<>(filter, new Document())));
        assertTrue(SeclumeCollection.retryable(new DeleteOneModel<>(filter)));
        assertFalse(SeclumeCollection.retryable(new UpdateManyModel<>(filter,
                Updates.set("a", 1))));
        assertFalse(SeclumeCollection.retryable(new DeleteManyModel<>(filter)));
    }

    /**
     * Without a server the write ends in a server selection timeout - and not,
     * as before, in a BSON type error from reading the document's own fields.
     */
    @Test
    void anInsertedDocumentsOwnFieldsAreNotReadAsOptions(@TempDir Path dir) throws Exception {
        Path token = dir.resolve("token");
        Files.writeString(token, "a.test.token");
        try (MongoClient client = SeclumeMongoClients.create("mongodb://127.0.0.1:1/"
                + "?serverSelectionTimeoutMS=200&authMechanism=MONGODB-OIDC"
                + "&token-provider=file&token-path=" + token.toString().replace('\\', '/'))) {
            MongoCollection<Document> collection = client.getDatabase("db")
                    .getCollection("things");
            for (Document document : List.of(new Document("limit", "x"),
                    new Document("multi", "x"), new Document("limit", List.of(1)))) {
                assertThrows(MongoTimeoutException.class, () -> collection.bulkWrite(List.of(
                        new InsertOneModel<>(document))), document.toJson());
            }
            assertThrows(MongoTimeoutException.class, () -> collection.bulkWrite(List.of(
                    new DeleteManyModel<>(Filters.eq("a", 1)),
                    new InsertOneModel<>(new Document("multi", "x")))));
        }
    }
}
