package space.seclume.mongodb.reactive;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import org.bson.Document;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.reactivestreams.Publisher;
import org.reactivestreams.Subscriber;
import org.reactivestreams.Subscription;

import com.mongodb.reactivestreams.client.ClientSession;
import com.mongodb.reactivestreams.client.MongoClient;
import com.mongodb.reactivestreams.client.MongoCollection;

/**
 * A publisher made with a session and subscribed after the session was
 * closed - a late or repeated subscription, an abort deferred past the
 * close - fails; it does not run on the server session the next borrower
 * now has. No server is needed: the refusal comes before one is chosen.
 */
class ClosedSessionPublisherTest {

    private MongoClient client;
    private MongoCollection<Document> collection;

    @BeforeEach
    void aClientWithoutAServer(@TempDir Path dir) throws Exception {
        Path token = dir.resolve("token");
        Files.writeString(token, "a.test.token");
        client = SeclumeMongoReactiveClients.create("mongodb://127.0.0.1:1/"
                + "?serverSelectionTimeoutMS=300&authMechanism=MONGODB-OIDC"
                + "&token-provider=file&token-path=" + token.toString().replace('\\', '/'));
        collection = client.getDatabase("db").getCollection("things");
    }

    @AfterEach
    void close() {
        client.close();
    }

    /** The terminal signal: null for onComplete, else the error. */
    private static Throwable outcome(Publisher<?> publisher) throws Exception {
        CompletableFuture<Throwable> done = new CompletableFuture<>();
        publisher.subscribe(new Subscriber<Object>() {
            @Override
            public void onSubscribe(Subscription subscription) {
                subscription.request(Long.MAX_VALUE);
            }

            @Override
            public void onNext(Object value) {
                // values are not looked at
            }

            @Override
            public void onError(Throwable error) {
                done.complete(error);
            }

            @Override
            public void onComplete() {
                done.complete(null);
            }
        });
        return done.get(5, TimeUnit.SECONDS);
    }

    private static ClientSession session(MongoClient client) throws Exception {
        CompletableFuture<ClientSession> session = new CompletableFuture<>();
        client.startSession().subscribe(new Subscriber<ClientSession>() {
            @Override
            public void onSubscribe(Subscription subscription) {
                subscription.request(1);
            }

            @Override
            public void onNext(ClientSession value) {
                session.complete(value);
            }

            @Override
            public void onError(Throwable error) {
                session.completeExceptionally(error);
            }

            @Override
            public void onComplete() {
                // the session came with onNext
            }
        });
        try {
            return session.get(5, TimeUnit.SECONDS);
        } catch (ExecutionException e) {
            throw new AssertionError(e.getCause());
        }
    }

    @Test
    void aPublisherOfAClosedSessionDoesNotRunOnTheNextBorrowersSession() throws Exception {
        ClientSession first = session(client);
        Map<String, Publisher<?>> prepared = Map.of(
                "find", collection.find(first),
                "aggregate", collection.aggregate(first, List.of()),
                "distinct", collection.distinct(first, "colour", String.class),
                "listIndexes", collection.listIndexes(first),
                "abortTransaction", first.abortTransaction(),
                "commitTransaction", first.commitTransaction());
        first.close();

        ClientSession next = session(client);
        next.startTransaction();
        long number = next.getServerSession().getTransactionNumber();

        for (var publisher : prepared.entrySet()) {
            Throwable error = outcome(publisher.getValue());
            assertInstanceOf(IllegalStateException.class, error, publisher.getKey());
            assertTrue(error.getMessage().contains("closed"),
                    publisher.getKey() + ": " + error.getMessage());
        }
        assertTrue(next.hasActiveTransaction(), "the next borrower's transaction is untouched");
        assertEquals(number, next.getServerSession().getTransactionNumber());
        next.close();
    }
}
