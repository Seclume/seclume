package space.seclume.mysql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.sql.Types;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.mysql.MySession;
import space.seclume.mysql.MyTypes;

/**
 * What the differential run against MySQL 9.7 and MariaDB 11.4 found in the
 * result metadata, held without a server: the column descriptions as those
 * servers send them, and the answers Connector/J gives for them.
 */
class ServerVersionMetaDataTest {

    /** MariaDB 11.4's default collation, utf8mb4_uca1400_ai_ci. */
    private static final int UCA1400 = 2304;

    private static MySession.Field field(int charset, long length, int type, int flags) {
        return new MySession.Field("seclume_test", "t", "c", "c", charset, length, type, flags, 0);
    }

    private static MyResultSetMetaData of(MySession.Field field) {
        return new MyResultSetMetaData(List.of(field), true);
    }

    @Test
    void anUnknownCollationCountsAsUtf8mb4() throws Exception {
        // varchar(64): 256 bytes on the wire, 64 characters.
        assertEquals(64, of(field(UCA1400, 256, MyTypes.VAR_STRING, 0)).getPrecision(1));
        // char(8)
        assertEquals(8, of(field(UCA1400, 32, MyTypes.STRING, 0)).getPrecision(1));
        // tinytext, text, mediumtext: the byte capacity times four.
        MyResultSetMetaData tiny = of(field(UCA1400, 255L * 4, MyTypes.BLOB, 0));
        assertEquals("TINYTEXT", tiny.getColumnTypeName(1));
        assertEquals(Types.VARCHAR, tiny.getColumnType(1));
        assertEquals(63, tiny.getPrecision(1));
        MyResultSetMetaData text = of(field(UCA1400, 65535L * 4, MyTypes.BLOB, 0));
        assertEquals("TEXT", text.getColumnTypeName(1));
        assertEquals(16383, text.getPrecision(1));
        MyResultSetMetaData medium = of(field(UCA1400, 16777215L * 4, MyTypes.BLOB, 0));
        assertEquals("MEDIUMTEXT", medium.getColumnTypeName(1));
        assertEquals(4194303, medium.getPrecision(1));
    }

    @Test
    void binaryAndUtf8mb3KeepTheirWidths() throws Exception {
        // varbinary(64) in the binary set: bytes are the characters.
        assertEquals(64, of(field(63, 64, MyTypes.VAR_STRING, MyTypes.FLAG_BINARY))
                .getPrecision(1));
        assertEquals("BLOB", of(field(63, 65535, MyTypes.BLOB, MyTypes.FLAG_BINARY))
                .getColumnTypeName(1));
        // information_schema's names arrive in utf8mb3.
        assertEquals(64, of(field(33, 192, MyTypes.VAR_STRING, 0)).getPrecision(1));
    }

    @Test
    void onlyANumberIsUnsigned() throws Exception {
        // MariaDB flags a timestamp unsigned; Connector/J names it TIMESTAMP.
        assertEquals("TIMESTAMP", of(field(63, 23, MyTypes.TIMESTAMP,
                MyTypes.FLAG_UNSIGNED | MyTypes.FLAG_BINARY)).getColumnTypeName(1));
        assertEquals("INT UNSIGNED", of(field(63, 10, MyTypes.LONG, MyTypes.FLAG_UNSIGNED))
                .getColumnTypeName(1));
        assertEquals("DECIMAL UNSIGNED", of(field(63, 11, MyTypes.NEWDECIMAL,
                MyTypes.FLAG_UNSIGNED)).getColumnTypeName(1));
    }

    @Test
    void aVectorIsBinary() throws Exception {
        MyResultSetMetaData vector = of(field(63, 16, MyTypes.VECTOR, MyTypes.FLAG_BINARY));
        assertEquals(Types.LONGVARBINARY, vector.getColumnType(1));
        assertEquals("VECTOR", vector.getColumnTypeName(1));
        assertEquals("[B", vector.getColumnClassName(1));
    }
}
