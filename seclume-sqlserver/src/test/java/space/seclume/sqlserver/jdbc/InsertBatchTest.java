package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;

class InsertBatchTest {

    @Test
    void aPlainInsertBecomesSeveralTuples() {
        InsertBatch shape = InsertBatch.parse("insert into t (a, b) values (?, ?)");
        assertNotNull(shape);
        assertEquals(2, shape.parameters());
        assertEquals("insert into t (a, b) values (?, ?), (?, ?), (?, ?)", shape.sql(3));
    }

    @Test
    void literalsFunctionsAndTrailingSpaceStay() {
        InsertBatch shape = InsertBatch.parse(
                "INSERT dbo.t (a, b, c) VALUES (?, upper(?), N'it''s ?')  \n");
        assertNotNull(shape);
        assertEquals(2, shape.parameters());
        assertEquals("INSERT dbo.t (a, b, c) VALUES (?, upper(?), N'it''s ?'), "
                + "(?, upper(?), N'it''s ?')", shape.sql(2));
    }

    @Test
    void bracketedAndQuotedIdentifiersAreNotCode() {
        InsertBatch shape = InsertBatch.parse(
                "insert into [we]]ird values) ?] ([a], \"values\") values (?, ?)");
        assertNotNull(shape);
        assertEquals(2, shape.parameters());
        assertNotNull(InsertBatch.parse("insert into t -- values (?)\n values (?)"));
        assertNotNull(InsertBatch.parse("insert into t /* select */ values (?)"));
    }

    @Test
    void anythingNotBeyondDoubtIsDeclined() {
        assertNull(InsertBatch.parse("insert into t select ? from u"));
        assertNull(InsertBatch.parse("insert into t output inserted.id values (?)"));
        assertNull(InsertBatch.parse("insert into t exec p ?"));
        assertNull(InsertBatch.parse("insert into t default values"));
        assertNull(InsertBatch.parse("insert into t values (?), (?)"));
        assertNull(InsertBatch.parse("insert into t values (?);"));
        assertNull(InsertBatch.parse("insert into t values (?); delete from t"));
        assertNull(InsertBatch.parse("with x as (select 1 a) insert into t values (?)"));
        assertNull(InsertBatch.parse("update t set a = ?"));
        assertNull(InsertBatch.parse("insert into t values (1)"));
        assertNull(InsertBatch.parse("insert into t (a) values (?) /* /* nested */ */"));
        assertNull(InsertBatch.parse("insert into t values ('open ?)"));
        assertNull(InsertBatch.parse("insert into [open values (?)"));
        assertNull(InsertBatch.parse("insert into t values (?"));
        assertNull(InsertBatch.parse(null));
    }
}
