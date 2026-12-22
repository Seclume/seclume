package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * Which statements open their batch: read past blanks, semicolons and
 * comments, to the very end of the text - a statement cut short, or a
 * comment that never ends, is no such statement and no error.
 */
class OpensItsBatchTest {

    @Test
    void theWordsAreReadPastBlanksAndComments() {
        assertTrue(TdsSession.opensItsBatch("create view v as select 1"));
        assertTrue(TdsSession.opensItsBatch(" ;-- a comment\ncreate /* one /* nested */ */ procedure p as select 1"));
        assertTrue(TdsSession.opensItsBatch("create or alter trigger t on x after insert as select 1"));
        assertFalse(TdsSession.opensItsBatch("create table t (a int)"));
        assertFalse(TdsSession.opensItsBatch("create or replace view v as select 1"));
    }

    @Test
    void aTextThatEndsEarlyIsNoSuchStatement() {
        for (String text : new String[] {"", "   ", ";", "create", "create ", "create -",
            "create -- to the end", "create /", "create /* never ended", "create /* x *",
            "-", "/", "-- only", "/* only"}) {
            assertFalse(TdsSession.opensItsBatch(text), text);
        }
    }
}
