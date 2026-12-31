package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** Which statement's rows count as written: by its own verb, wherever it stands. */
class WritesTest {

    @Test
    void theVerbIsFoundBehindWhatStandsBeforeIt() {
        for (String sql : new String[] {
            "insert into t values (1) returning id",
            "  /* trace */ -- and more\n UPDATE t set x = 1 returning x",
            "/* a /* nested */ comment */ delete from t returning id",
            "with v as (select 1 id) insert into t select id from v returning id",
            "with recursive v(id) as (select 1), w as materialized (select 2) merge into t using v on true",
            "with \"insert\" as (select ')' x, $q$ ( $q$ y) update t set x = 1 returning x",
            "with insert as (select 1), delete (a) as (select 2) delete from t returning id",
            "with v as (select 'it''s (' s) insert into t select s from v returning s",
            "# mysql's\ninsert into t values (1)",
        }) {
            assertTrue(Writes.rowsAreWritten(sql), sql);
        }
    }

    @Test
    void aQueryIsOneWhateverItsTextHolds() {
        for (String sql : new String[] {
            "select 1", "(select 1) union (select 2)", "", "/* insert into t */ select 1",
            "-- insert\nselect 1", "with v as (select 1 id) select id from v",
            "with gone as (delete from t returning id) select id from gone",
            "with insert as (select 1) select * from insert",
            "select 'insert into t'", "values (1)", "table t", "show insert", "explain insert into t values (1)",
            "call insert_all()", "/* never closed insert", "'insert", "$q$ insert",
        }) {
            assertFalse(Writes.rowsAreWritten(sql), sql);
        }
    }
}
