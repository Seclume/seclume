package space.seclume;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * A block does not nest, and a closed block does not flush.
 *
 * <p>A second block on the same connection reset the first one's
 * bookkeeping: the first block's statement went out, and its counts came back
 * empty - read as "not run" by a caller who then runs it again.
 */
class PipelineNestingTest {

    private final List<String> calls = new ArrayList<>();
    private boolean pipelining;

    private Connection connection() {
        return (Connection) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {Connection.class, Pipelined.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "beginPipeline" -> {
                            calls.add("begin");
                            pipelining = true;
                            return null;
                        }
                        case "endPipeline" -> {
                            calls.add("end");
                            pipelining = false;
                            return new long[] {1};
                        }
                        case "flushPipeline" -> {
                            calls.add("flush");
                            return null;
                        }
                        case "isPipelining" -> {
                            return pipelining;
                        }
                        default -> throw new UnsupportedOperationException(method.getName());
                    }
                });
    }

    @Test
    void aSecondBlockOnTheSameConnectionIsRefused() throws SQLException {
        Connection c = connection();
        Pipeline outer = Pipeline.open(c);
        SQLException refused = assertThrows(SQLException.class, () -> Pipeline.open(c));
        assertEquals("HY010", refused.getSQLState());
        outer.close();
        assertArrayEquals(new long[] {1}, outer.counts(), "the first block keeps its counts");
        assertEquals(List.of("begin", "end"), calls, "the second block touched nothing");
    }

    @Test
    @SuppressWarnings("try")
    void aClosedBlockDoesNotFlushItsSuccessor() throws SQLException {
        Connection c = connection();
        Pipeline first = Pipeline.open(c);
        first.close();
        try (Pipeline second = Pipeline.open(c)) {
            assertThrows(SQLException.class, first::flush);
            assertEquals(List.of("begin", "end", "begin"), calls);
        }
    }
}
