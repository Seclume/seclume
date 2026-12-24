package space.seclume.mongodb.driver.internal;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.bson.BsonArray;
import org.bson.BsonBoolean;
import org.bson.BsonDocument;
import org.bson.BsonInt32;
import org.bson.BsonString;

import com.mongodb.ServerAddress;

import space.seclume.mongodb.MongoUrl;

/**
 * For tests of the driver package: a topology nobody monitors whose one
 * member, on a local port nothing listens on, is told to be a primary. Its
 * commands are a test's own stand-ins; a command that does reach the
 * server fails as a connection refused, at once.
 */
public final class OfflinePrimary {

    public static final ServerAddress ADDRESS = new ServerAddress("127.0.0.1", 1);

    private OfflinePrimary() {
    }

    /** {@code hello} adds to (or overrides) the primary's answer, e.g. {@code maxWriteBatchSize}. */
    public static Topology topology(Path dir, BsonDocument hello) throws IOException {
        Path token = dir.resolve("token");
        Files.writeString(token, "a.test.token");
        Topology topology = Topology.unmonitored(MongoUrl.parse("mongodb://127.0.0.1:1/"
                + "?replicaSet=rs0&serverSelectionTimeoutMS=300&authMechanism=MONGODB-OIDC"
                + "&token-provider=file&token-path=" + token.toString().replace('\\', '/')));
        BsonDocument primary = hello();
        primary.putAll(hello);
        topology.heard(ADDRESS, primary, 1_000_000);
        return topology;
    }

    /** What the primary answers. */
    static BsonDocument hello() {
        return new BsonDocument("isWritablePrimary", BsonBoolean.TRUE)
                .append("setName", new BsonString("rs0"))
                .append("hosts", new BsonArray(List.of(new BsonString("127.0.0.1:1"))))
                .append("maxWireVersion", new BsonInt32(25))
                .append("logicalSessionTimeoutMinutes", new BsonInt32(30))
                .append("ok", new BsonInt32(1));
    }
}
