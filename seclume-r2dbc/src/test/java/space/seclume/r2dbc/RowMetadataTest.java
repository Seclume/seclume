package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.ResultSetMetaData;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;

import org.junit.jupiter.api.Test;

import io.r2dbc.spi.ColumnMetadata;
import io.r2dbc.spi.Nullability;
import io.r2dbc.spi.R2dbcType;

/**
 * The columns of a result as R2DBC describes them: JDBC's types as R2DBC's,
 * a type R2DBC has no name for by its database name, precision and scale
 * only where there are any, and names found whatever their case.
 */
class RowMetadataTest {

    @Test
    void jdbcTypesAreR2dbcTypes() throws Exception {
        int[][] mapping = {
            {Types.BOOLEAN}, {Types.BIT}, {Types.TINYINT}, {Types.SMALLINT}, {Types.INTEGER},
            {Types.BIGINT}, {Types.REAL}, {Types.FLOAT}, {Types.DOUBLE}, {Types.NUMERIC},
            {Types.DECIMAL}, {Types.CHAR}, {Types.NCHAR}, {Types.NVARCHAR}, {Types.LONGNVARCHAR},
            {Types.CLOB}, {Types.NCLOB}, {Types.BINARY}, {Types.VARBINARY}, {Types.LONGVARBINARY},
            {Types.BLOB}, {Types.DATE}, {Types.TIME}, {Types.TIME_WITH_TIMEZONE},
            {Types.TIMESTAMP}, {Types.TIMESTAMP_WITH_TIMEZONE}, {Types.VARCHAR},
            {Types.LONGVARCHAR}};
        R2dbcType[] expected = {
            R2dbcType.BOOLEAN, R2dbcType.BOOLEAN, R2dbcType.TINYINT, R2dbcType.SMALLINT,
            R2dbcType.INTEGER, R2dbcType.BIGINT, R2dbcType.REAL, R2dbcType.DOUBLE,
            R2dbcType.DOUBLE, R2dbcType.NUMERIC, R2dbcType.DECIMAL, R2dbcType.CHAR,
            R2dbcType.NCHAR, R2dbcType.NVARCHAR, R2dbcType.NVARCHAR, R2dbcType.CLOB,
            R2dbcType.NCLOB, R2dbcType.BINARY, R2dbcType.VARBINARY, R2dbcType.VARBINARY,
            R2dbcType.BLOB, R2dbcType.DATE, R2dbcType.TIME, R2dbcType.TIME_WITH_TIME_ZONE,
            R2dbcType.TIMESTAMP, R2dbcType.TIMESTAMP_WITH_TIME_ZONE, R2dbcType.VARCHAR,
            R2dbcType.VARCHAR};
        List<FakeJdbc.Column> columns = new ArrayList<>();
        for (int i = 0; i < mapping.length; i++) {
            columns.add(new FakeJdbc.Column("c" + i, mapping[i][0], "native" + i));
        }
        SeclumeRowMetadata metadata = SeclumeRowMetadata.of(FakeJdbc.metadata(columns));
        assertEquals(mapping.length, metadata.size());
        for (int i = 0; i < mapping.length; i++) {
            ColumnMetadata column = metadata.getColumnMetadata(i);
            assertSame(expected[i], column.getType(), "column of java.sql.Types " + mapping[i][0]);
            assertEquals(expected[i].getJavaType(), column.getJavaType());
            assertEquals("native" + i, column.getNativeTypeMetadata());
        }
    }

    @Test
    void aTypeR2dbcHasNoNameForIsItsDatabaseNameReadAsObject() throws Exception {
        SeclumeRowMetadata metadata = SeclumeRowMetadata.of(FakeJdbc.metadata(List.of(
                new FakeJdbc.Column("doc", Types.OTHER, "jsonb"),
                new FakeJdbc.Column("tags", Types.ARRAY, "_text"))));
        assertEquals("jsonb", metadata.getColumnMetadata(0).getType().getName());
        assertEquals(Object.class, metadata.getColumnMetadata(0).getType().getJavaType());
        assertEquals(Object.class, metadata.getColumnMetadata(0).getJavaType());
        assertEquals("_text", metadata.getColumnMetadata("TAGS").getType().getName());
    }

    @Test
    void precisionScaleAndNullabilityAreTheDriversWhereItHasThem() throws Exception {
        SeclumeRowMetadata metadata = SeclumeRowMetadata.of(FakeJdbc.metadata(List.of(
                new FakeJdbc.Column("amount", Types.NUMERIC, "numeric", 12, 2,
                        ResultSetMetaData.columnNoNulls),
                new FakeJdbc.Column("note", Types.VARCHAR, "text", 0, 0,
                        ResultSetMetaData.columnNullable),
                new FakeJdbc.Column("total", Types.NUMERIC, "numeric", -1, -1,
                        ResultSetMetaData.columnNullableUnknown))));
        ColumnMetadata amount = metadata.getColumnMetadata("amount");
        assertEquals("amount", amount.getName());
        assertEquals(12, amount.getPrecision());
        assertEquals(2, amount.getScale());
        assertEquals(Nullability.NON_NULL, amount.getNullability());
        ColumnMetadata note = metadata.getColumnMetadata(1);
        assertNull(note.getPrecision(), "a precision of 0 is none");
        assertNull(note.getScale());
        assertEquals(Nullability.NULLABLE, note.getNullability());
        ColumnMetadata total = metadata.getColumnMetadata(2);
        assertNull(total.getPrecision());
        assertEquals(Nullability.UNKNOWN, total.getNullability());
    }

    @Test
    void columnsAreFoundByNameWhateverTheirCase() throws Exception {
        SeclumeRowMetadata metadata = SeclumeRowMetadata.of(FakeJdbc.metadata(List.of(
                new FakeJdbc.Column("Id", Types.INTEGER, "int4"),
                new FakeJdbc.Column("NAME", Types.VARCHAR, "text"))));
        assertEquals(0, metadata.indexOf("id"));
        assertEquals(1, metadata.indexOf("name"));
        assertTrue(metadata.contains("ID"));
        assertTrue(metadata.contains("Name"));
        assertFalse(metadata.contains("email"));
        assertEquals(List.of("Id", "NAME"),
                metadata.getColumnMetadatas().stream().map(ColumnMetadata::getName).toList());
        assertThrows(UnsupportedOperationException.class,
                () -> metadata.getColumnMetadatas().clear(),
                "the columns are the result's, not the caller's to change");
    }

    @Test
    void anUnknownNameOrIndexIsRefusedAsR2dbcSays() throws Exception {
        SeclumeRowMetadata metadata = SeclumeRowMetadata.of(FakeJdbc.metadata(List.of(
                new FakeJdbc.Column("id", Types.INTEGER, "int4"))));
        NoSuchElementException missing = assertThrows(NoSuchElementException.class,
                () -> metadata.getColumnMetadata("email"));
        assertTrue(missing.getMessage().contains("'email'") && missing.getMessage().contains("[id]"),
                missing.getMessage());
        assertThrows(IndexOutOfBoundsException.class, () -> metadata.getColumnMetadata(1));
        assertThrows(IndexOutOfBoundsException.class, () -> metadata.getColumnMetadata(-1));
    }

    /**
     * One rule for finding a name: contains, getColumnMetadata and the row's
     * get agree, the first of two equal names wins, and a wide result looks
     * up as a narrow one does.
     */
    @Test
    void namesAreFoundByOneRuleNarrowOrWide() throws Exception {
        for (int width : new int[] {3, 40}) {
            List<FakeJdbc.Column> columns = new ArrayList<>();
            columns.add(new FakeJdbc.Column("\u0130D", Types.INTEGER, "int4"));       // capital I with dot
            columns.add(new FakeJdbc.Column("Name", Types.VARCHAR, "text"));
            columns.add(new FakeJdbc.Column("NAME", Types.INTEGER, "int4"));
            for (int i = columns.size(); i < width; i++) {
                columns.add(new FakeJdbc.Column("INVOICE_ITEM_" + i, Types.VARCHAR, "text"));
            }
            SeclumeRowMetadata metadata = SeclumeRowMetadata.of(FakeJdbc.metadata(columns));
            for (String name : new String[] {"id", "\u0130d", "ID", "name", "nAmE"}) {
                assertTrue(metadata.contains(name), width + " columns: " + name);
                assertSame(metadata.getColumnMetadata(metadata.indexOf(name)),
                        metadata.getColumnMetadata(name));
            }
            assertEquals(0, metadata.indexOf("id"));
            assertEquals(1, metadata.indexOf("NAME"), "the first of two equal names");
            assertFalse(metadata.contains("nope"));
            assertThrows(NoSuchElementException.class, () -> metadata.getColumnMetadata("nope"));
            assertThrows(IllegalArgumentException.class, () -> metadata.contains(null));
            if (width > 3) {
                assertEquals(width - 1, metadata.indexOf("invoice_item_" + (width - 1)));
            }
        }
    }
}
