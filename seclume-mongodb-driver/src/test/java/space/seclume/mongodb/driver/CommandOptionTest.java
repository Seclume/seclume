package space.seclume.mongodb.driver;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;

import org.bson.BsonBoolean;
import org.bson.BsonDocument;
import org.bson.BsonInt32;
import org.bson.BsonString;
import org.bson.Document;
import org.bson.codecs.configuration.CodecRegistry;
import org.junit.jupiter.api.Test;

import com.mongodb.MongoClientSettings;

/**
 * {@code commandOption} (driver 5.17): a field set by name reaches the aggregate command,
 * encoded through the registry as the driver encodes it - for an aggregation and a change stream.
 */
class CommandOptionTest {

    private static final CodecRegistry REGISTRY = MongoClientSettings.getDefaultCodecRegistry();

    @Test
    void anAggregationCarriesTheFieldsSetByName() {
        Iterables.Aggregate<Document> aggregate = new Iterables.Aggregate<>(null, null, null, null,
                "db", new BsonString("c"), List.of(), Document.class, REGISTRY, () -> null, () -> null);
        aggregate.commandOption("rawData", true).commandOption("hintLater", new Document("a", 1));

        BsonDocument command = aggregate.command();

        assertEquals(BsonBoolean.TRUE, command.get("rawData"));
        assertEquals(new BsonDocument("a", new BsonInt32(1)), command.get("hintLater"));
        assertEquals(new BsonString("c"), command.get("aggregate"));
    }

    @Test
    void aChangeStreamCarriesThemToo() {
        ChangeStreams.Stream<Document> stream = new ChangeStreams.Stream<>(null, null, null,
                REGISTRY, Document.class, ChangeStreams.Target.collection("db", "c"), List.of(),
                () -> null, null);
        stream.commandOption("rawData", true);

        BsonDocument command = stream.command(stream.initialStart());

        assertEquals(BsonBoolean.TRUE, command.get("rawData"));
        assertEquals("$changeStream",
                command.getArray("pipeline").get(0).asDocument().getFirstKey());
    }
}
