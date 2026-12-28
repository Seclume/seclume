package space.seclume.mongodb.driver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import org.bson.BsonDocument;
import org.bson.BsonTimestamp;
import org.bson.Document;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import com.mongodb.client.ClientSession;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoCollection;
import com.mongodb.client.MongoIterable;
import com.mongodb.session.ServerSession;

/**
 * A session that was closed or handed off acts on nothing any more. Its
 * server session goes to the next borrower (or to whoever took the state
 * up), so a transaction call, its server session, or a query prepared with
 * it before must be refused - not reach the other caller's transaction.
 * No server is needed: every refusal comes before one is chosen.
 */
class ClosedSessionTest {

    private MongoClient client;
    private MongoCollection<Document> collection;

    @BeforeEach
    void aClientWithoutAServer(@TempDir Path dir) throws Exception {
        Path token = dir.resolve("token");
        Files.writeString(token, "a.test.token");
        client = SeclumeMongoClients.create("mongodb://127.0.0.1:1/?serverSelectionTimeoutMS=300"
                + "&authMechanism=MONGODB-OIDC&token-provider=file&token-path="
                + token.toString().replace('\\', '/'));
        collection = client.getDatabase("db").getCollection("things");
    }

    @AfterEach
    void close() {
        client.close();
    }

    private static void refused(String what, Executable call) {
        IllegalStateException e = assertTimeoutPreemptively(Duration.ofSeconds(5),
                () -> assertThrows(IllegalStateException.class, call, what), what);
        assertTrue(e.getMessage().contains("closed"), what + ": " + e.getMessage());
    }

    private static Map<String, Executable> transactionCalls(ClientSession stale) {
        return Map.of(
                "startTransaction", stale::startTransaction,
                "commitTransaction", stale::commitTransaction,
                "abortTransaction", stale::abortTransaction,
                "withTransaction", () -> stale.withTransaction(() -> 1),
                "getServerSession", stale::getServerSession,
                "advanceOperationTime", () -> stale.advanceOperationTime(new BsonTimestamp(1, 1)),
                "advanceClusterTime", () -> stale.advanceClusterTime(new BsonDocument()),
                "setSnapshotTimestamp", () -> stale.setSnapshotTimestamp(new BsonTimestamp(1, 1)));
    }

    /** What a session prepared, run later: every way an iterable is read. */
    private List<Map.Entry<String, Executable>> prepared(ClientSession session) {
        List<Map.Entry<String, Executable>> out = new ArrayList<>();
        Map<String, Supplier<MongoIterable<?>>> iterables = Map.of(
                "find", () -> collection.find(session),
                "aggregate", () -> collection.aggregate(session, List.of()),
                "distinct", () -> collection.distinct(session, "colour", String.class),
                "listIndexes", () -> collection.listIndexes(session),
                "find.map", () -> collection.find(session).map(document -> document.size()),
                "listCollections", () -> client.getDatabase("db").listCollections(session),
                "listDatabases", () -> client.listDatabases(session));
        for (var iterable : iterables.entrySet()) {
            MongoIterable<?> first = iterable.getValue().get();
            MongoIterable<?> iterator = iterable.getValue().get();
            MongoIterable<?> into = iterable.getValue().get();
            out.add(Map.entry(iterable.getKey() + ".first", first::first));
            out.add(Map.entry(iterable.getKey() + ".iterator", () -> iterator.iterator().close()));
            out.add(Map.entry(iterable.getKey() + ".into", () -> into.into(new ArrayList<>())));
        }
        return out;
    }

    @Test
    void aClosedClientRefusesNewSessions() {
        ClientSession last = client.startSession();
        client.close();
        last.close();
        refused("startSession", client::startSession);
    }

    @Test
    void aClosedSessionCannotTouchTheNextBorrowersTransaction() {
        ClientSession first = client.startSession();
        BsonDocument lsid = first.getServerSession().getIdentifier();
        ServerSession staleView = first.getServerSession();
        List<Map.Entry<String, Executable>> stalePrepared = prepared(first);
        first.close();

        ClientSession next = client.startSession();
        assertEquals(lsid, next.getServerSession().getIdentifier(), "the server session is reused");
        next.startTransaction();
        long number = next.getServerSession().getTransactionNumber();

        transactionCalls(first).forEach(ClosedSessionTest::refused);
        refused("advanceTransactionNumber", staleView::advanceTransactionNumber);
        refused("markDirty", staleView::markDirty);
        stalePrepared.forEach(call -> refused(call.getKey(), call.getValue()));
        assertFalse(first.hasActiveTransaction());

        assertTrue(next.hasActiveTransaction(), "the next borrower's transaction is untouched");
        assertEquals(number, next.getServerSession().getTransactionNumber());
        assertFalse(next.getServerSession().isMarkedDirty());
        next.abortTransaction();                    // nothing was sent: ends locally
        next.close();
    }

    @Test
    void aHandedOffSessionCannotTouchTheTransactionItHandedOff() {
        ClientSession from = client.startSession();
        from.startTransaction();
        List<Map.Entry<String, Executable>> stalePrepared = prepared(from);
        byte[] state = SeclumeSessions.handOff(from);
        ClientSession to = SeclumeSessions.takeUp(client, state);
        long number = to.getServerSession().getTransactionNumber();

        transactionCalls(from).forEach(ClosedSessionTest::refused);
        stalePrepared.forEach(call -> refused(call.getKey(), call.getValue()));

        assertTrue(to.hasActiveTransaction(), "the taker's transaction is untouched");
        assertEquals(number, to.getServerSession().getTransactionNumber());
        to.abortTransaction();
        to.close();
    }

    @Test
    void aSessionStillOpenIsNotRefused() {
        try (ClientSession session = client.startSession()) {
            session.startTransaction();
            session.advanceOperationTime(new BsonTimestamp(1, 1));
            session.getServerSession().advanceTransactionNumber();
            session.abortTransaction();
            assertFalse(session.hasActiveTransaction());
        }
    }
}
