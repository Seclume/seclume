package space.seclume.build.pit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class HistoryFileTest {

    private static final String KEY = "ab".repeat(32);

    @Test
    void whatIsWrittenIsReadBack() throws IOException {
        Map<String, HistoryFile.Result> results = Map.of(
                KEY, new HistoryFile.Result(HistoryFile.Status.KILLED, 3, List.of("a.B.[method:c()]"), List.of()),
                "cd".repeat(32), new HistoryFile.Result(HistoryFile.Status.SURVIVED, 2, List.of(),
                        List.of("x()", "y()")));
        StringWriter out = new StringWriter();
        HistoryFile.write(new PrintWriter(out), results);
        StringBuilder problem = new StringBuilder();
        assertEquals(results, HistoryFile.read(new StringReader(out.toString()), problem));
        assertEquals("", problem.toString());
    }

    @Test
    void anotherFormatIsNotReadAtAll() throws IOException {
        StringBuilder problem = new StringBuilder();
        assertEquals(Map.of(), HistoryFile.read(new StringReader("seclume-pit-history 0\n"), problem));
        assertTrue(problem.toString().contains("another format"));
    }

    @Test
    void oneBadLineAndNothingIsTakenOver() throws IOException {
        String text = HistoryFile.HEADER + "\n" + KEY + "\tKILLED\t1\tt()\t\n" + KEY.substring(1) + "\tKILLED\t1\t\t\n";
        StringBuilder problem = new StringBuilder();
        assertEquals(Map.of(), HistoryFile.read(new StringReader(text), problem));
        assertTrue(problem.toString().contains("line 3"), problem.toString());
    }

    @Test
    void onlyKilledAndSurvivedAreOutcomesItHolds() throws IOException {
        String text = HistoryFile.HEADER + "\n" + KEY + "\tTIMED_OUT\t1\t\t\n";
        assertEquals(Map.of(), HistoryFile.read(new StringReader(text), new StringBuilder()));
    }

    @Test
    void aKeyTwiceIsNotTrusted() throws IOException {
        String line = KEY + "\tKILLED\t1\t\t\n";
        assertEquals(Map.of(), HistoryFile.read(new StringReader(HistoryFile.HEADER + "\n" + line + line),
                new StringBuilder()));
    }

    @Test
    void aTestNameWithATabIsRefusedWhenWriting() {
        assertThrows(IllegalArgumentException.class, () -> HistoryFile.write(new PrintWriter(new StringWriter()),
                Map.of(KEY, new HistoryFile.Result(HistoryFile.Status.KILLED, 1, List.of("a\tb"), List.of()))));
    }
}
