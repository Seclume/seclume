package space.seclume.mysql;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;

import org.junit.jupiter.api.Test;

/** Which texts put a session into another database, and how many rows an insert wrote. */
class ChangesDatabaseTest {

    @Test
    void onlyGeneratedKeysNeedAValidIncrement() throws SQLException {
        assertEquals(2, MySession.keyStep(-1, "18446744073709551615", "2"));
        assertEquals(0, MySession.keyStep(5, "6", null));
        for (String invalid : new String[] {null, "unknown", "9223372036854775808"}) {
            SQLException failure = assertThrows(SQLException.class,
                    () -> MySession.keyStep(5, "5", invalid));
            assertEquals("22018", failure.getSQLState());
            assertEquals("invalid auto_increment_increment from the server", failure.getMessage());
        }
    }

    @Test
    void useAndDropDatabaseDo() {
        for (String moves : new String[] {"use other", "USE `other`", "  use\nother", "use`x`",
            "-- why\nuse x", "# why\nuse x", "/* why */ use x", "/* a */ /* b */use x",
            "/*!50000 use x */", "/*M!100100 use x */", "(use x", "use", "drop database x",
            "DROP  \n SCHEMA if exists x"}) {
            assertTrue(MyStatementText.changesDatabase(moves), moves);
        }
    }

    @Test
    void otherStatementsDoNot() {
        for (String stays : new String[] {"select 1", "/* use x */ select 1", "users", "use_it()",
            "drop table database_x", "drop databases", "droppeddatabase x", "drop", "", "-- use x",
            "/* open", "select 'use x'", "-- a\n-- b\nupdate t set a = 1", "u", "drop index i"}) {
            assertFalse(MyStatementText.changesDatabase(stays), stays);
        }
    }

    /** What can run another statement, and with it one that chooses a database. */
    @Test
    void whatRunsOtherStatementsIsKnownByWhatDoesNot() {
        for (String runs : new String[] {"call p()", "/* x */ CALL p()", "execute immediate 'use x'",
            "execute s", "begin not atomic use x; end", "if 1 then call p(); end if", "",
            "set statement max_statement_time=1 for call p()", "/*!50000 select 1 */",
            "while 1 do call p(); end while", "selected"}) {
            assertTrue(MyStatementText.runsOthers(runs), runs);
        }
        for (String itself : new String[] {"select 1", "(select 1) union (select 2)",
            "INSERT into t values (1)", "-- call\nupdate t set a = 1", "delete from t",
            "replace into t values (1)", "with x as (select 1) select * from x", "commit",
            "create table t (a int)", "load data local infile 'x' into table t"}) {
            assertFalse(MyStatementText.runsOthers(itself), itself);
        }
    }

    @Test
    void theRowsOfAnInsertAreReadByTheirNumbers() {
        assertEquals(3, MySession.insertedRows("Records: 3  Duplicates: 0  Warnings: 0"));
        assertEquals(12, MySession.insertedRows("Datens\u00e4tze: 12 Duplikate: 0 Warnungen: 4"));
        assertEquals(1, MySession.insertedRows("Records: 3  Duplicates: 1  Warnings: 0"));
        assertEquals(1, MySession.insertedRows(""));
        assertEquals(1, MySession.insertedRows("Rows matched: 3  Changed: 0"));
        assertEquals(1, MySession.insertedRows("Records: 99999999999  Duplicates: 0  Warnings: 0"));
    }

    /** MariaDB has MySQL's names for the two from 11.1 on. */
    @Test
    void anOlderMariaDbHasOtherNames() {
        for (String old : new String[] {"10.6.21-MariaDB", "10.11.14-MariaDB-0ubuntu0.24.04.1",
            "5.5.5-10.4.8-MariaDB-log", "11.0.6-MariaDB", "5.5.68-MariaDB",
            "10.6.15-10-MariaDB-enterprise-log", "5.5.5-10.6.15-10-MariaDB-enterprise-log"}) {
            assertTrue(MySession.saysTx(old), old);
        }
        for (String other : new String[] {"11.1.1-MariaDB", "11.4.2-MariaDB", "12.3.1-MariaDB",
            "5.5.5-11.4.2-MariaDB", "11.4.4-2-MariaDB-enterprise", "8.4.0", "8.0.45-0ubuntu0.24.04.1", "26.10.0", "MariaDB"}) {
            assertFalse(MySession.saysTx(other), other);
        }
    }
}
