package space.seclume.mysql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;

import org.junit.jupiter.api.Test;

class SessionVariablesTest {

    @Test
    void pairsBecomeOneSetStatement() throws SQLException {
        assertNull(SessionVariables.statement(null));
        assertNull(SessionVariables.statement("  "));
        assertEquals("SET @@SESSION.sql_mode = 'STRICT_TRANS_TABLES,NO_ZERO_DATE', "
                        + "@@SESSION.wait_timeout = 600, @@SESSION.transaction_isolation = "
                        + "READ-COMMITTED",
                SessionVariables.statement("sql_mode='STRICT_TRANS_TABLES,NO_ZERO_DATE',"
                        + " wait_timeout=600; transaction_isolation = READ-COMMITTED"));
        assertEquals("SET @tenant = 'it''s'", SessionVariables.statement("@tenant=\"it's\""));
        assertEquals("SET @@SESSION.time_zone = '+00:00'",
                SessionVariables.statement("@@session.time_zone='+00:00'"));
        assertEquals("SET @@SESSION.a = 'x''y'", SessionVariables.statement("a='x''y'"));
        assertEquals("SET @@SESSION.autocommit = ON", SessionVariables.statement("autocommit=ON,"));
    }

    /** The statement read as the setting is itself again - what a handed-over connection checks. */
    @Test
    void theStatementReadBackIsTheSame() throws SQLException {
        for (String pairs : new String[] {"sql_mode='A,B',wait_timeout=600", "@tenant=\"it's\"",
            "a='x''y'; b=READ-COMMITTED"}) {
            String set = SessionVariables.statement(pairs);
            assertEquals(set, SessionVariables.statement(set.substring("SET ".length())));
        }
    }

    /** What would put SQL of its own into the statement is refused, not passed on. */
    @Test
    void whatReadsAsSqlIsRefused() {
        for (String bad : new String[] {
                "sql_mode=ANSI; DROP TABLE t", "a=1 OR 1", "a=(select 1)", "x y=1", "a",
                "a='open", "a='x\\'", "a='x' b", "a=1/*", "`a`=1", "a=@b"}) {
            SQLException refused = assertThrows(SQLException.class,
                    () -> SessionVariables.statement(bad), bad);
            assertEquals("08001", refused.getSQLState());
            assertTrue(refused.getMessage().startsWith("sessionVariables:"), refused.getMessage());
        }
    }
}
