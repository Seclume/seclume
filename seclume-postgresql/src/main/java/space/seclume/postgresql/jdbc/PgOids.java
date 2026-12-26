package space.seclume.postgresql.jdbc;

import java.sql.Types;

/**
 * The type numbers PostgreSQL sends in the {@code RowDescription}.
 *
 * <p>The values live in the server's {@code pg_type} and have been hard-wired
 * for decades; keeping them here as constants is not a cache but the
 * translation of the protocol. Anything not listed is treated as text - which
 * is always right with PostgreSQL, because every type has a text
 * representation, and it is more honest than guessing at a binary form.
 */
public final class PgOids {

    public static final int BOOL = 16;
    public static final int BYTEA = 17;
    public static final int CHAR = 18;
    public static final int NAME = 19;
    public static final int INT8 = 20;
    public static final int INT2 = 21;
    public static final int INT4 = 23;
    public static final int TEXT = 25;
    public static final int OID = 26;
    public static final int JSON = 114;
    public static final int XML = 142;
    public static final int FLOAT4 = 700;
    public static final int FLOAT8 = 701;
    public static final int BPCHAR = 1042;
    public static final int VARCHAR = 1043;
    public static final int DATE = 1082;
    public static final int TIME = 1083;
    public static final int TIMESTAMP = 1114;
    public static final int TIMESTAMPTZ = 1184;
    public static final int INTERVAL = 1186;
    public static final int TIMETZ = 1266;
    /** {@code bit(n)} - a single bit reads as a Boolean, as in pgjdbc. */
    public static final int BIT = 1560;
    public static final int NUMERIC = 1700;
    public static final int UUID = 2950;
    public static final int JSONB = 3802;

    /** The row address of a heap tuple - PostgreSQL's {@code ctid}. */
    public static final int TID = 27;
    public static final int MONEY = 790;
    public static final int REFCURSOR = 1790;

    /**
     * The array types.
     *
     * <p>Every type in {@code pg_type} has an array companion with its own oid,
     * and they are as fixed as the element oids. The pairing is the only thing
     * that lets a row description say "this column is an array of int4" - the
     * server sends the array oid and nothing else.
     *
     * <p>Only the elements worth decoding are listed. An array of anything
     * else is still served, with its elements left as text, which is what the
     * server sent and what the element's own type would have been read as.
     */
    public static final int BOOL_ARRAY = 1000;
    public static final int BYTEA_ARRAY = 1001;
    public static final int CHAR_ARRAY = 1002;
    public static final int NAME_ARRAY = 1003;
    public static final int INT2_ARRAY = 1005;
    public static final int INT4_ARRAY = 1007;
    public static final int TEXT_ARRAY = 1009;
    public static final int BPCHAR_ARRAY = 1014;
    public static final int VARCHAR_ARRAY = 1015;
    public static final int INT8_ARRAY = 1016;
    public static final int FLOAT4_ARRAY = 1021;
    public static final int FLOAT8_ARRAY = 1022;
    public static final int OID_ARRAY = 1028;
    public static final int DATE_ARRAY = 1182;
    public static final int TIME_ARRAY = 1183;
    public static final int TIMESTAMP_ARRAY = 1115;
    public static final int TIMESTAMPTZ_ARRAY = 1185;
    public static final int NUMERIC_ARRAY = 1231;
    public static final int UUID_ARRAY = 2951;
    public static final int JSON_ARRAY = 199;
    public static final int JSONB_ARRAY = 3807;
    public static final int XML_ARRAY = 143;

    private PgOids() {
    }

    /**
     * The element type of an array type, or 0 if the oid is not an array.
     *
     * <p>The real answer lives in {@code pg_type.typelem} and could be looked
     * up, but that would be a query per unknown column on a mapping that has
     * not moved in twenty years. Anything not listed is not treated as an
     * array at all, which is the safe direction: a column read as text is
     * right, a non-array read as an array is not.
     */
    public static int elementOf(int arrayOid) {
        return switch (arrayOid) {
            case BOOL_ARRAY -> BOOL;
            case BYTEA_ARRAY -> BYTEA;
            case CHAR_ARRAY -> CHAR;
            case NAME_ARRAY -> NAME;
            case INT2_ARRAY -> INT2;
            case INT4_ARRAY -> INT4;
            case TEXT_ARRAY -> TEXT;
            case BPCHAR_ARRAY -> BPCHAR;
            case VARCHAR_ARRAY -> VARCHAR;
            case INT8_ARRAY -> INT8;
            case FLOAT4_ARRAY -> FLOAT4;
            case FLOAT8_ARRAY -> FLOAT8;
            case OID_ARRAY -> OID;
            case DATE_ARRAY -> DATE;
            case TIME_ARRAY -> TIME;
            case TIMESTAMP_ARRAY -> TIMESTAMP;
            case TIMESTAMPTZ_ARRAY -> TIMESTAMPTZ;
            case NUMERIC_ARRAY -> NUMERIC;
            case UUID_ARRAY -> UUID;
            case JSON_ARRAY -> JSON;
            case JSONB_ARRAY -> JSONB;
            case XML_ARRAY -> XML;
            case INTERVAL_ARRAY -> INTERVAL;
            case TIMETZ_ARRAY -> TIMETZ;
            case MONEY_ARRAY -> MONEY;
            case BIT_ARRAY -> BIT;
            case OIDVECTOR -> OID;
            case INT2VECTOR -> INT2;
            default -> OTHER_ELEMENTS.getOrDefault(arrayOid, 0);
        };
    }

    /** Whether this oid names an array type. */
    public static boolean isArray(int oid) {
        // The two vectors are types of their own, with their own names and no braces: getArray
        // reads them, and what the metadata says of them is not that they are arrays.
        return elementOf(oid) != 0 && oid != OIDVECTOR && oid != INT2VECTOR;
    }

    public static final int INTERVAL_ARRAY = 1187;
    public static final int TIMETZ_ARRAY = 1270;
    public static final int MONEY_ARRAY = 791;
    public static final int BIT_ARRAY = 1561;
    /** Written without braces: {@code 1 2 3}. */
    public static final int OIDVECTOR = 30;
    public static final int INT2VECTOR = 22;
    private static final int BOX = 603;

    /** The other built-in arrays, whose elements are handed out as the server's text. */
    private static final java.util.Map<Integer, Integer> OTHER_ELEMENTS = java.util.Map.ofEntries(
            java.util.Map.entry(651, 650),              // cidr
            java.util.Map.entry(1041, 869),             // inet
            java.util.Map.entry(1040, 829),             // macaddr
            java.util.Map.entry(775, 774),              // macaddr8
            java.util.Map.entry(1563, 1562),            // varbit
            java.util.Map.entry(1017, 600),             // point
            java.util.Map.entry(1018, 601),             // lseg
            java.util.Map.entry(1019, 602),             // path
            java.util.Map.entry(1020, BOX),
            java.util.Map.entry(1027, 604),             // polygon
            java.util.Map.entry(629, 628),              // line
            java.util.Map.entry(719, 718),              // circle
            java.util.Map.entry(2287, 2249),            // record
            java.util.Map.entry(3643, 3614),            // tsvector
            java.util.Map.entry(3645, 3615),            // tsquery
            java.util.Map.entry(3905, 3904),            // int4range
            java.util.Map.entry(3907, 3906),            // numrange
            java.util.Map.entry(3909, 3908),            // tsrange
            java.util.Map.entry(3911, 3910),            // tstzrange
            java.util.Map.entry(3913, 3912),            // daterange
            java.util.Map.entry(3927, 3926));           // int8range

    /** The character that separates the elements of an array: a semicolon for {@code box}. */
    public static char arrayDelimiter(int elementOid) {
        return elementOid == BOX ? ';' : ',';
    }

    /** The matching {@link Types} value JDBC callers expect. */
    public static int sqlType(int oid) {
        if (isArray(oid)) {
            return Types.ARRAY;
        }
        return switch (oid) {
            // BIT, as pgjdbc has always reported it; code written against
            // pgjdbc switches on that.
            case BOOL -> Types.BIT;
            case BYTEA -> Types.BINARY;
            case CHAR, BPCHAR -> Types.CHAR;
            case INT2 -> Types.SMALLINT;
            case INT4 -> Types.INTEGER;
            // Unsigned 32 bits: an oid past 2^31 does not fit an int.
            case OID -> Types.BIGINT;
            case BIT -> Types.BIT;
            case INT8 -> Types.BIGINT;
            case FLOAT4 -> Types.REAL;
            case FLOAT8 -> Types.DOUBLE;
            case NUMERIC -> Types.NUMERIC;
            case DATE -> Types.DATE;
            case TIME, TIMETZ -> Types.TIME;
            case TIMESTAMP -> Types.TIMESTAMP;
            // TIMESTAMP, as in pgjdbc: getObject hands out a Timestamp, and
            // TIMESTAMP_WITH_TIMEZONE would promise an OffsetDateTime.
            case TIMESTAMPTZ -> Types.TIMESTAMP;
            case MONEY -> Types.DOUBLE;
            case REFCURSOR -> Types.REF_CURSOR;
            case VARCHAR, NAME, TEXT -> Types.VARCHAR;
            case XML -> Types.SQLXML;
            case TID -> Types.ROWID;
            case JSON, JSONB -> Types.OTHER;
            case UUID -> Types.OTHER;
            default -> Types.OTHER;
        };
    }

    /** The name of the type, the way the server itself writes it. */
    public static String typeName(int oid) {
        // The server's own name for an array type is the element's with an
        // underscore in front: an int4[] column is of type _int4.
        if (isArray(oid)) {
            return "_" + typeName(elementOf(oid));
        }
        return switch (oid) {
            case BOOL -> "bool";
            case BYTEA -> "bytea";
            case CHAR -> "char";
            case NAME -> "name";
            case INT8 -> "int8";
            case INT2 -> "int2";
            case INT4 -> "int4";
            case TEXT -> "text";
            case OID -> "oid";
            case JSON -> "json";
            case XML -> "xml";
            case FLOAT4 -> "float4";
            case FLOAT8 -> "float8";
            case BPCHAR -> "bpchar";
            case VARCHAR -> "varchar";
            case DATE -> "date";
            case TIME -> "time";
            case TIMESTAMP -> "timestamp";
            case TIMESTAMPTZ -> "timestamptz";
            case INTERVAL -> "interval";
            case TIMETZ -> "timetz";
            case NUMERIC -> "numeric";
            case UUID -> "uuid";
            case JSONB -> "jsonb";
            case TID -> "tid";
            default -> PgBuiltinTypes.NAMES.getOrDefault(oid, "oid" + oid);
        };
    }

    /**
     * The class {@code getObject} returns for this type.
     *
     * <p>Has to match {@code PgResultSet.getObject} - the two together are the
     * contract an ORM asks for and then believes.
     */
    public static String javaClass(int oid) {
        if (isArray(oid)) {
            return "java.sql.Array";
        }
        return switch (oid) {
            case BOOL -> "java.lang.Boolean";
            case BYTEA -> "[B";
            // Integer, not Short. JDBC 4.3 appendix B, table B-3 maps both
            // SMALLINT and TINYINT to Integer, and every other driver does
            // the same - a row mapper that casts getObject to Integer works
            // everywhere else and threw a ClassCastException here. Found by
            // the differential run against pgjdbc, not by a test of ours.
            //
            // Arrays are the exception and stay Short[]: pgjdbc puts Short in
            // an int2[] too, and matching the specification there while every
            // other driver does something else would trade one incompatibility
            // for another. Checked with ArrayElementProbe rather than assumed.
            case INT2, INT4 -> "java.lang.Integer";
            case INT8, OID -> "java.lang.Long";
            case BIT -> "java.lang.Boolean";
            case FLOAT4 -> "java.lang.Float";
            case FLOAT8, MONEY -> "java.lang.Double";
            case NUMERIC -> "java.math.BigDecimal";
            case DATE -> "java.sql.Date";
            case TIME, TIMETZ -> "java.sql.Time";
            case TIMESTAMP, TIMESTAMPTZ -> "java.sql.Timestamp";
            case UUID -> "java.util.UUID";
            case XML -> "java.sql.SQLXML";
            case TID -> "java.sql.RowId";
            default -> "java.lang.String";
        };
    }

    /** Display width and precision, as far as the type fixes them. */
    public static int precision(int oid, int typeModifier) {
        return switch (oid) {
            case BOOL -> 1;
            case INT2 -> 5;
            case INT4, OID -> 10;
            case INT8 -> 19;
            case FLOAT4 -> 8;
            case FLOAT8 -> 17;
            // With numeric(p,s), p sits in the upper 16 bits of atttypmod - 4.
            case NUMERIC -> typeModifier < 0 ? 0 : ((typeModifier - 4) >> 16) & 0xffff;
            // With varchar(n)/bpchar(n), atttypmod is the length plus 4.
            case VARCHAR, BPCHAR -> typeModifier < 0 ? 0 : typeModifier - 4;
            case DATE -> 13;
            case TIME, TIMETZ -> 15;
            case TIMESTAMP, TIMESTAMPTZ -> 29;
            case UUID -> 36;
            default -> 0;
        };
    }

    /**
     * The same precision, as a SQL {@code CASE} for the catalogue queries.
     *
     * <p>Generated from {@link #precision} rather than written out beside it.
     * The two used to be separate - a Java switch for
     * {@code ResultSetMetaData} and a different expression in
     * {@code getColumns} - and they disagreed: the result set said a
     * {@code timestamp} was 29 wide and the catalogue said 0. One driver
     * answering the same question two ways is worse than either answer, and
     * the differential run against pgjdbc is what found it.
     *
     * <p>The three types whose size depends on the type modifier keep their
     * arithmetic here, because it has to run on the server; the comment in
     * {@link #precision} is the reference for all three.
     */
    public static String precisionCase(String oidColumn, String modColumn) {
        StringBuilder sql = new StringBuilder("case ").append(oidColumn);
        for (int oid : FIXED_SIZE) {
            sql.append(" when ").append(oid).append(" then ").append(precision(oid, -1));
        }
        sql.append(" when ").append(NUMERIC).append(" then case when ").append(modColumn)
                .append(" < 0 then 0 else ((").append(modColumn)
                .append(" - 4) >> 16) & 65535 end");
        sql.append(" when ").append(VARCHAR).append(" then case when ").append(modColumn)
                .append(" < 0 then 0 else ").append(modColumn).append(" - 4 end");
        sql.append(" when ").append(BPCHAR).append(" then case when ").append(modColumn)
                .append(" < 0 then 0 else ").append(modColumn).append(" - 4 end");
        return sql.append(" else 0 end").toString();
    }

    /** {@link #scale}, as SQL, for the same reason. */
    public static String scaleCase(String oidColumn, String modColumn) {
        return "case " + oidColumn
                + " when " + NUMERIC + " then case when " + modColumn
                + " < 0 then 0 else (" + modColumn + " - 4) & 65535 end"
                + " when " + TIME + " then case when " + modColumn
                + " < 0 then 6 else " + modColumn + " end"
                + " when " + TIMETZ + " then case when " + modColumn
                + " < 0 then 6 else " + modColumn + " end"
                + " when " + TIMESTAMP + " then case when " + modColumn
                + " < 0 then 6 else " + modColumn + " end"
                + " when " + TIMESTAMPTZ + " then case when " + modColumn
                + " < 0 then 6 else " + modColumn + " end"
                + " else 0 end";
    }

    /**
     * The types whose size the type itself fixes.
     *
     * <p>Listed once so {@link #precisionCase} can ask {@link #precision} for
     * each of them instead of repeating the numbers.
     */
    private static final int[] FIXED_SIZE = {
        BOOL, INT2, INT4, OID, INT8, FLOAT4, FLOAT8, DATE, TIME, TIMETZ,
        TIMESTAMP, TIMESTAMPTZ, UUID,
    };

    /** Decimal places; only {@code numeric} and the time types have any. */
    public static int scale(int oid, int typeModifier) {
        return switch (oid) {
            case NUMERIC -> typeModifier < 0 ? 0 : (typeModifier - 4) & 0xffff;
            case TIME, TIMETZ, TIMESTAMP, TIMESTAMPTZ -> typeModifier < 0 ? 6 : typeModifier;
            default -> 0;
        };
    }

    /** Whether comparison and ordering treat this type as signed. */
    public static boolean isSigned(int oid) {
        return switch (oid) {
            case INT2, INT4, INT8, FLOAT4, FLOAT8, NUMERIC -> true;
            default -> false;
        };
    }

    /**
     * The types this driver reads in the binary format.
     *
     * <p>Deliberately short, and the shortness is the design. Asking for a
     * type in binary and decoding it as text is not an error anywhere - it is
     * a wrong value, silently - so the list holds only the fixed-width types
     * whose layout is a number in network order and nothing else. A saving
     * that costs a guess is not a saving.
     *
     * <p>And {@code bytea}, whose binary form is its bytes: as text each is two hex
     * digits, twice the traffic and a decoder on both ends.
     *
     * <p>Not here, and each for its own reason: {@code numeric} is a sequence
     * of base-10000 digits with a sign and a weight, {@code timestamp} is
     * microseconds since an epoch PostgreSQL picked for itself, and
     * {@code text} in binary is the same bytes as in text. The first two are
     * small specifications of their own and belong in their own step; the
     * third would save nothing.
     */
    public static boolean readsBinary(int typeOid) {
        return switch (typeOid) {
            case BOOL, INT2, INT4, INT8, FLOAT4, FLOAT8, BYTEA -> true;
            default -> false;
        };
    }
}
