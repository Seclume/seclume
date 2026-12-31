package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

/**
 * Housekeeping keeps to the intervals it serves: a keepalive or an idle
 * timeout shorter than the validation timeout is not sent or swept a whole
 * validation timeout late.
 */
class HousekeepingTickTest {

    private static long seconds(long n) {
        return TimeUnit.SECONDS.toNanos(n);
    }

    @Test
    void theTickIsAQuarterOfTheShortestIntervalAndNeverLongerThanTheValidationTimeout() {
        assertEquals(5_000, Housekeeping.housekeepingTick(5_000, 0, 0), "the default, as before");
        assertEquals(7_500, Housekeeping.housekeepingTick(60_000, seconds(30), 0),
                "a 30 s keepalive under a 60 s validation timeout");
        assertEquals(2_500, Housekeeping.housekeepingTick(60_000, seconds(30), seconds(10)),
                "the idle timeout is shorter");
        assertEquals(5_000, Housekeeping.housekeepingTick(5_000, seconds(600), seconds(600)),
                "long intervals change nothing");
        assertEquals(250, Housekeeping.housekeepingTick(60_000, 1_000_000L, 0), "never below 250 ms");
        assertEquals(250, Housekeeping.housekeepingTick(0, 0, 0));
    }
}
