package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** Over which statements SQL Server opens a cursor: a fetch size made the others fail. */
class CursorStatementsTest {

    @Test
    void aQueryIsOne() {
        for (String query : new String[] {"select 1", "  SELECT a from t", "(select 1) union (select 2)",
            "/* insert */ select 1", "-- update\nselect 1", "with x as (select 1 a) select a from x",
            "with x (a) as (select 1), y as (select a from x) select * from y",
            "select 'into', [into], \"for xml\" from t -- for json", "select a from (select b into_x from t) s",
            "select @into, #for from t", "select (select 1 for json path) j from t",
            "select a from t for system_time as of '2024-01-01'", "select 'it''s into' from t"}) {
            assertTrue(TdsPreparedStatement.returnsRows(query), query);
        }
    }

    @Test
    void aStatementThatWritesOrMakesOneTextIsNot() {
        for (String other : new String[] {"insert into t select 1", "update t set a = 1", "", "exec p",
            "with x as (select 1 a) insert into t select a from x", "declare @a int select @a",
            "with x as (select a from t) update x set a = 2", "with x as (select 1 a) delete from t",
            "with x as (select 1 a) merge into t using x on 1 = 1 when matched then delete;",
            "select a into #copy from t", "select a from t for json path", "select a from t FOR XML auto",
            "select a from t for browse", "selects", "select_x", "-- select", "/* select"}) {
            assertFalse(TdsPreparedStatement.returnsRows(other), other);
        }
    }
}
