package space.seclume.heapcheck;

import java.util.List;

import space.seclume.heapdump.Discovery;
import space.seclume.tck.HeapDumpScanner;

/**
 * The report as one HTML file to open in a browser: no script, nothing loaded
 * from anywhere, readable without a network.
 *
 * <p>Everything in it that came out of the heap or from the examined JVM -
 * class names, a main class - is text somebody else chose, so every value
 * goes through {@link #text}, and the page forbids itself scripts and
 * requests on top of that. Like the other forms it holds no secret and no
 * hash of one.
 */
final class HtmlReport {

    private static final String STYLE = """
            :root{color-scheme:light dark;--bg:#fff;--ink:#16201d;--muted:#5b6864;--line:#d9e1de;--panel:#f5f8f7;--bad:#b3341c;--good:#0b6b52}
            @media(prefers-color-scheme:dark){:root{--bg:#0e1513;--ink:#e6edea;--muted:#9aaaa4;--line:#2a3733;--panel:#151e1b;--bad:#ff8f7a;--good:#6bdcb8}}
            body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,sans-serif}
            main{max-width:980px;margin:0 auto;padding:32px 20px 60px}
            h1{font-size:1.7rem;margin:0 0 4px}h2{font-size:1.2rem;margin:36px 0 8px}h3{font-size:1rem;margin:22px 0 6px}
            .bad{color:var(--bad)}.good{color:var(--good)}.muted{color:var(--muted)}
            .wide{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.92rem}
            th,td{text-align:left;vertical-align:top;padding:7px 12px 7px 0;border-bottom:1px solid var(--line)}
            th{color:var(--muted);font-weight:600}td.n{font-variant-numeric:tabular-nums}
            code{font:0.92em ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
            """;

    private final AuditReport report;
    private final StringBuilder out = new StringBuilder(8192);

    private HtmlReport(AuditReport report) {
        this.report = report;
    }

    static String of(AuditReport report) {
        return new HtmlReport(report).render();
    }

    private String render() {
        boolean clean = report.clean();
        out.append("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
                .append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; ")
                .append("style-src 'unsafe-inline'\">\n")
                .append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
                .append("<title>Heap check: ").append(clean ? "no secret found" : "secret found")
                .append("</title>\n<style>\n").append(STYLE).append("</style>\n</head>\n<body>\n<main>\n");
        out.append("<h1 class=\"").append(clean ? "good\">Heap check: no secret found"
                : "bad\">Heap check: secret found").append("</h1>\n");
        out.append("<p class=\"muted\">").append(text(report.target().describe())).append(", checked at ")
                .append(text(report.checkedAt().toString())).append("</p>\n");
        summary();
        if (!report.secrets().isEmpty()) {
            secrets();
        }
        if (report.discovery() != null) {
            discovery(report.discovery());
        }
        out.append("""
                <h2>What this result means</h2>
                <ul>
                <li>It shows the heap at the moment of the dump. A secret can reach the heap later. Check after the login, under load and after a rotation.</li>
                <li>Named secrets were looked for as UTF-8, UTF-16 in both byte orders and Base64, and as Latin-1 where that differs. One that is encrypted, compressed, encoded twice or split across objects is not found.</li>
                <li>A credential nobody named is found only if it has a known shape. A plain password has none.</li>
                <li>A match of a known shape can be a test key, an expired token or an example a library carries.</li>
                <li>Customer data and query results are not looked for. The dump stays a sensitive file.</li>
                </ul>
                """);
        out.append("<p class=\"muted\">This report holds neither a secret nor a hash of one. Dump: ")
                .append(report.dump().bytes()).append(" bytes, SHA-256 <code>")
                .append(text(report.dump().sha256())).append("</code>, ")
                .append(report.dump().kept() ? "kept" : "deleted after the check")
                .append(". Host ").append(text(report.host())).append(". seclume-heapcheck ")
                .append(text(AuditReport.toolVersion())).append(".</p>\n</main>\n</body>\n</html>\n");
        return out.toString();
    }

    private void summary() {
        out.append("<div class=\"wide\"><table>\n");
        if (!report.secrets().isEmpty()) {
            long found = report.secrets().stream().filter(AuditReport.SecretResult::found).count();
            row("Named secrets", found + " of " + report.secrets().size() + " in the heap", found > 0);
        }
        if (report.discovery() != null) {
            int found = report.discovery().found().size();
            row("Found by shape", found + " credential" + (found == 1 ? "" : "s"), found > 0);
        }
        if (!report.notLookedFor().isEmpty()) {
            row("Not looked for", String.join(", ", report.notLookedFor()) + AuditReport.TOO_SHORT, true);
        }
        if (report.target().pid() != null) {
            row("Java", report.target().jvm().version() + " (" + report.target().jvm().vendor() + ")", false);
            row("Main class", report.target().jvm().main(), false);
        }
        out.append("</table></div>\n");
    }

    private void row(String name, String value, boolean bad) {
        out.append("<tr><th scope=\"row\">").append(name).append("</th><td")
                .append(bad ? " class=\"bad\">" : ">").append(text(value)).append("</td></tr>\n");
    }

    private void secrets() {
        out.append("<h2>Named secrets</h2>\n");
        for (AuditReport.SecretResult secret : report.secrets()) {
            out.append("<h3><code>").append(text(secret.source())).append("</code>: ")
                    .append(secret.found() ? "<span class=\"bad\">found, " + secret.findings().size() + "×</span>"
                            : "<span class=\"good\">not found</span>").append("</h3>\n");
            if (!secret.found()) {
                continue;
            }
            out.append("<div class=\"wide\"><table>\n<tr><th>Where</th><th>Encoding</th><th>Position</th>"
                    + "<th>Length</th><th>Held by</th></tr>\n");
            for (HeapDumpScanner.Finding finding : secret.findings()) {
                String holder = "raw file".equals(finding.source())
                        ? report.holderAt(finding.position()) : null;
                out.append("<tr><td>").append(text(finding.source())).append("</td><td>")
                        .append(text(finding.encoding())).append("</td><td class=\"n\">")
                        .append(finding.position()).append("</td><td class=\"n\">").append(finding.length())
                        .append("</td><td>").append(holder == null ? "" : "<code>" + text(holder) + "</code>")
                        .append("</td></tr>\n");
            }
            out.append("</table></div>\n");
        }
    }

    private void discovery(Discovery.Result discovery) {
        out.append("<h2>Found without being named</h2>\n");
        if (discovery.clean()) {
            out.append("<p class=\"good\">Nothing of a known credential shape.</p>\n");
        } else {
            out.append("<div class=\"wide\"><table>\n<tr><th>Kind</th><th>Value</th><th>Occurrences</th>"
                    + "<th>Held by</th><th>What to do</th></tr>\n");
            for (Discovery.Found found : discovery.found()) {
                List<String> holders = report.holders(found);
                out.append("<tr><td>").append(text(found.detector().name())).append("</td><td class=\"n\">#")
                        .append(found.value()).append("</td><td class=\"n\">").append(found.count())
                        .append("</td><td><code>").append(text(String.join("; ", holders)))
                        .append("</code></td><td>").append(text(found.detector().advice()))
                        .append("</td></tr>\n");
            }
            out.append("</table></div>\n<p class=\"muted\">The numbers tell values of one kind apart, "
                    + "in this report only.</p>\n");
        }
        if (!discovery.uncounted().isEmpty()) {
            out.append("<p class=\"bad\">More values than are kept: ")
                    .append(text(String.join(", ", discovery.uncounted().keySet().stream().sorted().toList())))
                    .append("</p>\n");
        }
        if (!discovery.ignored().isEmpty()) {
            out.append("<p class=\"muted\">Left out with --ignore: ")
                    .append(text(String.join(", ", discovery.ignored().stream().sorted().toList())))
                    .append("</p>\n");
        }
    }

    /** Text for HTML, in an element or an attribute; control characters become a visible mark. */
    static String text(String value) {
        StringBuilder safe = new StringBuilder(value.length() + 16);
        value.codePoints().forEach(c -> {
            switch (c) {
                case '&' -> safe.append("&amp;");
                case '<' -> safe.append("&lt;");
                case '>' -> safe.append("&gt;");
                case '"' -> safe.append("&quot;");
                case '\'' -> safe.append("&#39;");
                default -> {
                    int type = Character.getType(c);
                    // Direction marks and lone surrogates too: a name must not reorder the page.
                    if (Character.isISOControl(c) || type == Character.FORMAT || type == Character.SURROGATE) {
                        safe.append('\uFFFD');
                    } else {
                        safe.appendCodePoint(c);
                    }
                }
            }
        });
        return safe.toString();
    }
}
