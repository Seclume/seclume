package space.seclume.bench;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class RecordBenchmarkTest {
    @Test
    void theReceiverOpensSuccessiveRecordsFromASeparateSetupInstance() {
        RecordBenchmark sender = records();
        try {
            RecordBenchmark receiver = records();
            try {
                var incoming = new RecordBenchmark.Incoming();
                for (int i = 0; i < 3; i++) {
                    incoming.prepare(sender);
                    assertEquals(sender.payload, receiver.open(incoming));
                }
            } finally {
                receiver.close();
            }
        } finally {
            sender.close();
        }
    }

    private static RecordBenchmark records() {
        RecordBenchmark records = new RecordBenchmark();
        records.cipher = "java";
        records.payload = 64;
        records.keys();
        return records;
    }
}
