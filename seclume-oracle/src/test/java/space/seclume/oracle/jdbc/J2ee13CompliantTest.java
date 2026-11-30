package space.seclume.oracle.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.sql.Types;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.oracle.net.OracleColumn;

/**
 * ojdbc's {@code oracle.jdbc.J2EE13Compliant}: from the connection, else
 * from the system property, as ojdbc reads it per connection; a value that
 * is neither true nor false is refused. Isolated: it sets the system property.
 */
@Isolated
class J2ee13CompliantTest {

    private static final String BASE =
            "jdbc:seclume:oracle://db:1521/FREEPDB1?user=u&provider=file&path=/x";

    @Test
    void theConnectionsValueWinsThenTheSystemProperty() throws Exception {
        assertNull(OraUrl.j2ee13Compliant(BASE, null));
        assertEquals("true", OraUrl.j2ee13Compliant(BASE + "&oracle.jdbc.J2EE13Compliant=true",
                null));
        assertFalse(OraUrl.j2ee13Compliant((String) null));
        assertTrue(OraUrl.j2ee13Compliant("TRUE"));
        System.setProperty(OraUrl.J2EE13_COMPLIANT, "true");
        try {
            assertTrue(OraUrl.j2ee13Compliant((String) null));
            assertFalse(OraUrl.j2ee13Compliant("false"));
        } finally {
            System.clearProperty(OraUrl.J2EE13_COMPLIANT);
        }
    }

    @Test
    void neitherTrueNorFalseIsRefused() {
        SQLException refused = assertThrows(SQLException.class,
                () -> OraUrl.j2ee13Compliant("yes"));
        assertEquals("08001", refused.getSQLState());
        assertThrows(SQLException.class, () -> new OraDataSource().setJ2EE13Compliant("1"));
        System.setProperty(OraUrl.J2EE13_COMPLIANT, "on");
        try {
            assertThrows(SQLException.class, () -> OraUrl.j2ee13Compliant((String) null));
        } finally {
            System.clearProperty(OraUrl.J2EE13_COMPLIANT);
        }
    }

    @Test
    void aFloatIsADoubleToTheMetadataOnlyWhenAsked() throws Exception {
        OracleColumn floating = new OracleColumn("F", OracleColumn.TYPE_NUMBER, 126,
                OracleColumn.SCALE_UNDECLARED, 22, 22, 0, true);
        OracleColumn number = new OracleColumn("N", OracleColumn.TYPE_NUMBER, 0,
                OracleColumn.SCALE_UNDECLARED, 22, 22, 0, true);
        OracleColumn decimal = new OracleColumn("D", OracleColumn.TYPE_NUMBER, 5, 2, 22, 22, 0,
                true);
        assertTrue(floating.isFloat());
        assertFalse(number.isFloat());
        assertFalse(decimal.isFloat());

        OraResultSetMetaData on = new OraResultSetMetaData(List.of(floating, number), true);
        assertEquals(Types.FLOAT, on.getColumnType(1));
        assertEquals("java.lang.Double", on.getColumnClassName(1));
        assertEquals(Types.NUMERIC, on.getColumnType(2));
        assertEquals("java.math.BigDecimal", on.getColumnClassName(2));

        OraResultSetMetaData off = new OraResultSetMetaData(List.of(floating), false);
        assertEquals(Types.NUMERIC, off.getColumnType(1));
        assertEquals("java.math.BigDecimal", off.getColumnClassName(1));
    }

    @Test
    void theDriverNamesTheOption() {
        boolean named = false;
        for (java.sql.DriverPropertyInfo info : new OraDriver().getPropertyInfo(BASE, null)) {
            named |= info.name.equals(OraUrl.J2EE13_COMPLIANT);
        }
        assertTrue(named);
    }
}
