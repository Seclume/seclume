package space.seclume.heapcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import space.seclume.tck.HeapDumpScanner;

class HtmlReportTest {

    private static final Instant WHEN = Instant.parse("2026-12-30T10:00:00Z");

    private static AuditReport report(AuditReport.Target target, List<AuditReport.SecretResult> secrets,
                                      Map<Long, String> heldBy) {
        return new AuditReport(WHEN, "host", target, new AuditReport.Dump(100, "abc", false), secrets,
                null, heldBy);
    }

    @Test
    void aFindingIsShownWithItsHolderAndTheLimits() {
        String html = HtmlReport.of(report(new AuditReport.Target(null, null, "app.hprof"),
                List.of(new AuditReport.SecretResult("/run/secrets/db", false,
                                List.of(new HeapDumpScanner.Finding("raw file", "UTF-8", 42, 16))),
                        new AuditReport.SecretResult("/run/secrets/api", false, List.of())),
                Map.of(42L, "com.example.Pool.password")));
        assertTrue(html.contains("Heap check: secret found"), html);
        assertTrue(html.contains("1 of 2 in the heap"), html);
        assertTrue(html.contains("com.example.Pool.password"), html);
        assertTrue(html.contains("not found</span>"), html);
        assertTrue(html.contains("It shows the heap at the moment of the dump"), html);
    }

    @Test
    void aCleanReportSaysSo() {
        String html = HtmlReport.of(report(new AuditReport.Target(null, null, "app.hprof"),
                List.of(new AuditReport.SecretResult("s", false, List.of())), Map.of()));
        assertTrue(html.contains("no secret found"), html);
        assertFalse(html.contains("class=\"bad\""), html);
    }

    /** The main class and the holders are the examined program's own text. */
    @Test
    void whatTheExaminedProgramCallsItselfCannotBecomeMarkup() {
        String evil = "<script>alert(1)</script>\"'&\u202E\u0000";
        String html = HtmlReport.of(report(new AuditReport.Target("7",
                        new ProcessHeap.Jvm(evil, evil, evil), null),
                List.of(new AuditReport.SecretResult(evil, false,
                        List.of(new HeapDumpScanner.Finding("raw file", evil, 1, 8)))),
                Map.of(1L, evil)));
        assertFalse(html.contains("<script"), html);
        assertFalse(html.contains("\u202E"), "a direction mark is left in the page");
        assertEquals("&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;&amp;\uFFFD\uFFFD", HtmlReport.text(evil));
        assertTrue(html.contains("default-src 'none'"), "the page may load or run nothing");
        assertFalse(html.contains("http://") || html.contains("https://"), "a link leaves the page");
    }
}
