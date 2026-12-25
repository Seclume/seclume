package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import jdk.jfr.Recording;
import jdk.jfr.consumer.RecordedEvent;
import jdk.jfr.consumer.RecordingFile;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.QueryFingerprint;

/** Each lookup is recorded, with the fingerprint of its own statement. */
@Isolated("records what other tests' connections look up as well")
class PlanLookupsTest {

    /** More statements than are kept, each looked up twice in a row and once more at the end. */
    @Test
    void everyLookupIsRecordedByItsFingerprint(@TempDir Path dir) throws Exception {
        PlanLookups lookups = new PlanLookups(QueryFingerprint.Dialect.POSTGRESQL);
        List<String> expected = new ArrayList<>();
        Path file = dir.resolve("lookups.jfr");
        lookups.looked("select nobody_records", false);
        try (Recording recording = new Recording()) {
            recording.enable("space.seclume.StatementCache");
            recording.start();
            for (int round = 0; round < 2; round++) {
                for (int i = 0; i < 300; i++) {
                    String sql = "select c" + (char) ('a' + i % 26) + "_" + (char) ('a' + i / 26)
                            + " from t where v = 'secret" + i + "'";
                    for (boolean hit : new boolean[] {round > 0, true}) {
                        lookups.looked(sql, hit);
                        expected.add(QueryFingerprint.of(sql, QueryFingerprint.Dialect.POSTGRESQL)
                                + hit);
                    }
                }
            }
            assertEquals(600 - 2 * 256, lookups.kept(), "600 looked up, begun anew twice");
            recording.stop();
            recording.dump(file);
        }
        List<String> recorded = new ArrayList<>();
        for (RecordedEvent event : RecordingFile.readAllEvents(file)) {
            recorded.add(event.getString("fingerprint") + event.getBoolean("hit"));
        }
        expected.sort(null);                       // a file is in no order that is promised
        recorded.sort(null);
        assertEquals(expected, recorded);
    }
}
