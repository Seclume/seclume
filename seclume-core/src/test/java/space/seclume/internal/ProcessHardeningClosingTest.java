package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.System.Logger.Level;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

/**
 * What {@link ProcessHardening#apply()} does, with closings of the test's own: this JVM's is
 * done once and for good, and left open for the tests (the child JVMs of
 * {@code SecretMemoryTest} prove a real one).
 */
class ProcessHardeningClosingTest {

    private final List<String> said = new ArrayList<>();
    private final List<Level> levels = new ArrayList<>();
    private final AtomicInteger asked = new AtomicInteger();

    private void apply(ProcessHardening.Closing closing, ProcessHardening.Mode mode,
                       String refused) {
        closing.apply(mode, () -> {
            asked.incrementAndGet();
            return refused;
        }, (level, text) -> {
            levels.add(level);
            said.add(text);
        });
    }

    /** Closed once, said once, and asked no more. */
    @Test
    void closedOnceAndSaidSo() {
        ProcessHardening.Closing closing = new ProcessHardening.Closing();
        assertFalse(closing.closed(ProcessHardening.Mode.CLOSE), "closed before it was asked");
        apply(closing, ProcessHardening.Mode.CLOSE, null);
        apply(closing, ProcessHardening.Mode.CLOSE, null);
        assertEquals(1, asked.get(), "closed again");
        assertTrue(closing.closed(ProcessHardening.Mode.CLOSE));
        assertEquals(List.of(Level.INFO), levels);
        assertTrue(said.get(0).contains("this process is closed"), said.get(0));
        assertFalse(said.get(0).contains("()"), "said without how: " + said.get(0));
    }

    /** Left open where asked to: nothing done, nothing said. */
    @Test
    void openIsLeftOpen() {
        ProcessHardening.Closing closing = new ProcessHardening.Closing();
        apply(closing, ProcessHardening.Mode.OPEN, null);
        assertEquals(0, asked.get(), "closed although left open was asked for");
        assertTrue(said.isEmpty());
        assertFalse(closing.closed(ProcessHardening.Mode.OPEN));
    }

    /** Not closed where it could not be: warned once, the secrets go on. */
    @Test
    void notClosedIsWarnedOf() {
        ProcessHardening.Closing closing = new ProcessHardening.Closing();
        apply(closing, ProcessHardening.Mode.CLOSE, "prctl said no");
        apply(closing, ProcessHardening.Mode.CLOSE, "prctl said no");
        assertEquals(1, asked.get());
        assertEquals(List.of(Level.WARNING), levels);
        assertTrue(said.get(0).contains("could not close") && said.get(0).contains("prctl said no"),
                said.get(0));
        assertFalse(closing.closed(ProcessHardening.Mode.CLOSE));
    }

    /** Required and not to be had: refused every time, and not warned of - it throws. */
    @Test
    void requiredAndNotToBeHadIsRefused() {
        ProcessHardening.Closing closing = new ProcessHardening.Closing();
        for (int i = 0; i < 2; i++) {
            IllegalStateException refused = assertThrows(IllegalStateException.class,
                    () -> apply(closing, ProcessHardening.Mode.REQUIRED, "prctl said no"));
            assertTrue(refused.getMessage().contains("prctl said no"), refused.getMessage());
        }
        assertEquals(1, asked.get());
        assertTrue(said.isEmpty(), "warned as well as refused: " + said);
        ProcessHardening.Closing fine = new ProcessHardening.Closing();
        apply(fine, ProcessHardening.Mode.REQUIRED, null);
        assertTrue(fine.closed(ProcessHardening.Mode.REQUIRED));
    }

    /** Why it was not closed is kept for the diagnostics, and only where closing was tried and failed. */
    @Test
    void whyItWasNotClosedIsKept() {
        ProcessHardening.Closing closing = new ProcessHardening.Closing();
        assertNull(closing.refused(ProcessHardening.Mode.CLOSE), "a reason before it was tried");
        apply(closing, ProcessHardening.Mode.CLOSE, "prctl said no");
        assertEquals("prctl said no", closing.refused(ProcessHardening.Mode.CLOSE));
        assertNull(closing.refused(ProcessHardening.Mode.OPEN), "left open is not refused");
        ProcessHardening.Closing fine = new ProcessHardening.Closing();
        apply(fine, ProcessHardening.Mode.CLOSE, null);
        assertNull(fine.refused(ProcessHardening.Mode.CLOSE), "closed, and a reason why not");
        assertNull(ProcessHardening.closeRefused(), "this JVM's closing did not fail");
    }

    /** What is said, per mode. */
    @Test
    void whatIsSaid() {
        assertTrue(ProcessHardening.report(ProcessHardening.Mode.CLOSE, null, "how")
                .contains("(how)"));
        assertTrue(ProcessHardening.report(ProcessHardening.Mode.REQUIRED, null, "how")
                .contains("closed to other processes"));
        assertTrue(ProcessHardening.report(ProcessHardening.Mode.CLOSE, "why", "how")
                .contains("could not close this process to other processes of its user: why"));
        assertNull(ProcessHardening.report(ProcessHardening.Mode.REQUIRED, "why", "how"));
    }

    /** How a process is closed, on each kind of system. */
    @Test
    void howPerSystem() {
        String strict = ProcessHardening.how(true, false, false);
        String starts = ProcessHardening.how(true, false, true);
        assertTrue(strict.startsWith("a DACL") && strict.contains("cannot start processes"),
                strict);
        assertTrue(starts.startsWith("a DACL") && starts.contains("stay open")
                && !starts.contains("cannot start processes"), starts);
        assertTrue(ProcessHardening.how(false, true, false).startsWith("not dumpable"));
        assertTrue(ProcessHardening.how(false, false, false).startsWith("PT_DENY_ATTACH"));
    }
}
