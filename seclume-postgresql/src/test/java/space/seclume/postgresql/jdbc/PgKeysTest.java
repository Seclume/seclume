package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;

import org.junit.jupiter.api.Test;

/** Where {@code returning} goes, and which statement gets none. */
class PgKeysTest {

    private static String all(String sql) throws SQLException {
        return PgKeys.returning(sql, null);
    }

    @Test
    void itGoesBehindTheStatementAndAheadOfWhatFollows() throws SQLException {
        assertEquals("insert into t values (1) returning *", all("insert into t values (1)"));
        assertEquals("insert into t values (1) returning *  ", all("insert into t values (1) ; "));
        assertEquals("INSERT into t values (1) returning * -- trace 7",
                all("INSERT into t values (1) -- trace 7"));
        assertEquals("/* a */ update t set a = 'x;' returning * /* b; */",
                all("/* a */ update t set a = 'x;' /* b; */"));
        assertEquals("delete from t where a = \"b\" returning *",
                all("delete from t where a = \"b\";"));
        assertEquals("insert into t select $$a$$ returning *", all("insert into t select $$a$$"));
    }

    @Test
    void namedColumnsAreQuoted() throws SQLException {
        assertEquals("insert into t values (1) returning \"id\", \"a \"\"b\"\"\"",
                PgKeys.returning("insert into t values (1)", new String[] {"id", "a \"b\""}));
        assertEquals("insert into t values (1) returning *",
                PgKeys.returning("insert into t values (1)", new String[0]));
    }

    @Test
    void aStatementThatSaysSoItselfIsLeft() throws SQLException {
        String own = "insert into t values (1)\nReturning id";
        assertEquals(own, all(own));
        assertEquals("insert into t values ('returning id') returning *",
                all("insert into t values ('returning id')"));
        assertEquals("insert into returning_t values (1) returning *",
                all("insert into returning_t values (1)"));
        String within = "with x as (insert into a values (1) returning id) insert into b select id from x";
        assertEquals(within + " returning *", all(within));
    }

    @Test
    void oneThatWritesNoRowsHasNoKeys() throws SQLException {
        for (String none : new String[] {"select 1", "create table t (id int)", "",
            "with x as (delete from t returning 1) select * from x",
            "with x as (select 1) select * from x", "call p(1)", "select a as update from t",
            "merge into t using s on true when matched then delete", "-- insert\nselect 1"}) {
            assertNull(all(none), none);
        }
        assertNull(all("with x as (select 1 as id) select * from t join x using (id) for update"));
        assertNull(all("with recursive x(n) as (select 1), y as (select 2) table x"));
        for (String write : new String[] {"with x as (select 1) update t set a = 1",
            "with insert as (select 1) update t set a = 1",
            "with a as (select 1), update as (select 2) delete from t",
            "with recursive \"x\" as (select 1) insert into t select * from \"x\" for update"}) {
            assertEquals(write + " returning *", all(write));
        }
    }

    @Test
    void severalStatementsAreToldFromOne() throws SQLException {
        for (String one : new String[] {"select 1", "select 1;", "select 1 ; -- done",
            "select ';' ", "select 1; /* ; */ ", "select \";\" from t;\n", "select $$;$$"}) {
            assertFalse(PgKeys.several(one), one);
        }
        for (String more : new String[] {"select 1; select 2", ";;x", "a; 'b'", "a; \"b\"",
            "a; $$b$$", "a;-- c\nb"}) {
            assertTrue(PgKeys.several(more), more);
        }
    }
}
