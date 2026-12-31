package space.seclume.bench;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

/** The pool benchmark measures full pools: it waits for one that fills by itself, and not for ever. */
class PoolBenchmarkFillTest {

    @Test
    void itWaitsUntilEveryConnectionIsOpen() {
        AtomicInteger open = new AtomicInteger(1);
        assertEquals(16, PoolBenchmark.awaitFull(open::getAndIncrement, 16, Duration.ofSeconds(30)));
        assertEquals(17, open.get());
    }

    @Test
    void aPoolThatStaysShortIsNotMeasured() {
        IllegalStateException refused = assertThrows(IllegalStateException.class,
                () -> PoolBenchmark.awaitFull(() -> 9, 16, Duration.ofMillis(50)));
        assertTrue(refused.getMessage().contains("9 of 16"), refused.getMessage());
    }
}
