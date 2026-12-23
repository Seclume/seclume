package space.seclume.diff;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.FileInputStream;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.GregorianCalendar;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.TimeZone;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.microsoft.sqlserver.jdbc.SQLServerColumnEncryptionJavaKeyStoreProvider;

import space.seclume.tck.ChildJvm;
import space.seclume.tck.HeapDumpScanner;
import space.seclume.tck.TestHosts;

/**
 * Always Encrypted, both ways: mssql-jdbc encrypts and writes, seclume decrypts
 * and reads - every type Always Encrypted has, deterministic and randomized -
 * and the two drivers read the same values; then seclume encrypts and writes
 * the same rows from plain Java values, and mssql-jdbc reads them as its own.
 * The master key is an RSA key in a PKCS#12 file for mssql-jdbc and the same
 * key as PEM for seclume.
 */
class AlwaysEncryptedTest {

    private static final String ALIAS = "seclume-cmk";
    private static final String DATABASE = "seclume_ae";
    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

    @TempDir
    static Path dir;

    private static String host;
    private static int port;
    private static Path secret;
    private static Path keyStore;
    private static Path pem;
    private static Path otherPem;
    /** The column key in the clear - only this process ever holds it, never a probe. */
    private static byte[] columnKey;
    private static final char[] STORE_PASSWORD = "seclume-test-store".toCharArray();

    @BeforeAll
    static void createKeysAndRows() throws Exception {
        port = Integer.getInteger("seclume.mssql.port", 1433);
        secret = TypeCatalogTest.locate(".local-mssql-password");
        host = System.getProperty("seclume.mssql.host", TestHosts.database());
        TypeCatalogTest.reachable(host, port, secret);

        keyStore = dir.resolve("cmk.p12");
        pem = dir.resolve("cmk.pem");
        otherPem = dir.resolve("other.pem");
        keytool(keyStore, ALIAS);
        Path other = dir.resolve("other.p12");
        keytool(other, "other");
        writePem(keyStore, ALIAS, pem);
        writePem(other, "other", otherPem);

        try (Connection c = DriverManager.getConnection(vendorUrl("master"), vendorProps());
             Statement s = c.createStatement()) {
            s.execute("if db_id('" + DATABASE + "') is null create database " + DATABASE);
        }
        try (Connection c = DriverManager.getConnection(vendorUrl(DATABASE), vendorProps());
             Statement s = c.createStatement()) {
            s.execute("drop table if exists ae_t");
            s.execute("drop table if exists ae_w");
            s.execute("if exists (select 1 from sys.column_encryption_keys where name = 'CEK_SECLUME') "
                    + "drop column encryption key CEK_SECLUME");
            s.execute("if exists (select 1 from sys.column_master_keys where name = 'CMK_SECLUME') "
                    + "drop column master key CMK_SECLUME");
            s.execute("create column master key CMK_SECLUME with (KEY_STORE_PROVIDER_NAME = "
                    + "'MSSQL_JAVA_KEYSTORE', KEY_PATH = '" + ALIAS + "')");
            byte[] cek = new byte[32];
            RANDOM.nextBytes(cek);
            columnKey = cek;
            byte[] wrapped = new SQLServerColumnEncryptionJavaKeyStoreProvider(
                    keyStore.toString(), STORE_PASSWORD).encryptColumnEncryptionKey(ALIAS,
                    "RSA_OAEP", cek);
            s.execute("create column encryption key CEK_SECLUME with values (COLUMN_MASTER_KEY = "
                    + "CMK_SECLUME, ALGORITHM = 'RSA_OAEP', ENCRYPTED_VALUE = 0x"
                    + HexFormat.of().formatHex(wrapped) + ")");
            String det = " encrypted with (column_encryption_key = CEK_SECLUME, encryption_type = "
                    + "Deterministic, algorithm = 'AEAD_AES_256_CBC_HMAC_SHA_256')";
            String rnd = det.replace("Deterministic", "Randomized");
            String columns = "(id int primary key, "
                    + "i int" + det + ", bi bigint" + rnd + ", si smallint" + rnd
                    + ", ti tinyint" + rnd + ", b bit" + rnd + ", f float" + rnd
                    + ", r real" + rnd + ", d decimal(18,4)" + rnd + ", n numeric(38,10)" + rnd
                    + ", m money" + rnd + ", sm smallmoney" + rnd
                    + ", nv nvarchar(50) collate Latin1_General_BIN2" + det
                    + ", v varchar(50) collate Latin1_General_BIN2" + rnd
                    + ", c char(10) collate Latin1_General_BIN2" + rnd
                    + ", nm nvarchar(max) collate Latin1_General_BIN2" + rnd
                    + ", vb varbinary(100)" + rnd + ", bn binary(4)" + rnd
                    + ", dt date" + rnd + ", tm time(7)" + rnd + ", t3 time(3)" + rnd
                    + ", d2 datetime2(3)" + rnd + ", d7 datetime2(7)" + rnd
                    + ", dto datetimeoffset(7)" + rnd
                    + ", dtm datetime" + rnd + ", sdt smalldatetime" + rnd
                    + ", g uniqueidentifier" + rnd
                    + ", plain nvarchar(20))";
            s.execute("create table ae_t " + columns);
            s.execute("create table ae_w " + columns);
            // A run before this one left its key's description in the plan cache.
            s.execute("alter database scoped configuration clear procedure_cache");
        }
        try (Connection c = DriverManager.getConnection(vendorUrl(DATABASE) + aeVendor(),
                vendorProps());
             PreparedStatement p = c.prepareStatement("insert into ae_t values (?,?,?,?,?,?,?,?,"
                     + "?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")) {
            Object[][] rows = {
                {1, 42, 9_000_000_000L, (short) -7, (short) 200, true, 3.25d, 1.5f,
                    new BigDecimal("12345.6789"), new BigDecimal("-1234567890.0123456789"),
                    new BigDecimal("922337203685.4775"), new BigDecimal("-214748.3648"),
                    "Grüße 😀", "plain text", "padded", "x".repeat(3000),
                    new byte[] {1, 2, 3}, new byte[] {9, 8, 7, 6},
                    java.sql.Date.valueOf("2026-12-22"), java.sql.Time.valueOf("13:14:15"),
                    java.sql.Time.valueOf("01:02:03"),
                    java.sql.Timestamp.valueOf("2026-12-22 13:14:15.123"),
                    java.sql.Timestamp.valueOf("1999-01-02 03:04:05.1234567"),
                    "2026-12-22 13:14:15.1234567 +05:30",
                    java.sql.Timestamp.valueOf("2026-12-22 13:14:15.997"),
                    java.sql.Timestamp.valueOf("2026-12-22 13:14:00"),
                    "6F9619FF-8B86-D011-B42D-00C04FC964FF", "in the clear"},
                {2, -1, Long.MIN_VALUE, Short.MAX_VALUE, (short) 0, false, -0.5d, 0f,
                    BigDecimal.ZERO, BigDecimal.ONE, BigDecimal.ZERO, BigDecimal.ONE,
                    "", "", "", "", new byte[0], new byte[4],
                    java.sql.Date.valueOf("0001-01-01"), java.sql.Time.valueOf("00:00:00"),
                    java.sql.Time.valueOf("23:59:59"),
                    java.sql.Timestamp.valueOf("9999-12-31 23:59:59.997"),
                    java.sql.Timestamp.valueOf("0001-01-01 00:00:00"),
                    "0001-01-01 00:00:00.0000000 -14:00",
                    java.sql.Timestamp.valueOf("1753-01-01 00:00:00"),
                    java.sql.Timestamp.valueOf("1900-01-01 00:00:00"),
                    "00000000-0000-0000-0000-000000000000", null},
                {3, null, null, null, null, null, null, null, null, null, null, null, null, null,
                    null, null, null, null, null, null, null, null, null, null, null, null, null,
                    null},
            };
            int[] types = {java.sql.Types.INTEGER, java.sql.Types.INTEGER, java.sql.Types.BIGINT,
                java.sql.Types.SMALLINT, java.sql.Types.TINYINT, java.sql.Types.BIT,
                java.sql.Types.DOUBLE, java.sql.Types.REAL, java.sql.Types.DECIMAL,
                java.sql.Types.NUMERIC, java.sql.Types.DECIMAL, java.sql.Types.DECIMAL,
                java.sql.Types.NVARCHAR, java.sql.Types.VARCHAR, java.sql.Types.CHAR,
                java.sql.Types.NVARCHAR, java.sql.Types.VARBINARY, java.sql.Types.BINARY,
                java.sql.Types.DATE, java.sql.Types.TIME, java.sql.Types.TIME,
                java.sql.Types.TIMESTAMP, java.sql.Types.TIMESTAMP,
                microsoft.sql.Types.DATETIMEOFFSET, microsoft.sql.Types.DATETIME,
                microsoft.sql.Types.SMALLDATETIME, microsoft.sql.Types.GUID,
                java.sql.Types.NVARCHAR};
            for (Object[] row : rows) {
                for (int i = 0; i < row.length; i++) {
                    Object value = row[i];
                    if (value == null && (types[i] == java.sql.Types.INTEGER
                            || types[i] == java.sql.Types.BIGINT || types[i] == java.sql.Types.SMALLINT
                            || types[i] == java.sql.Types.TINYINT || types[i] == java.sql.Types.BIT
                            || types[i] == java.sql.Types.DOUBLE || types[i] == java.sql.Types.REAL)) {
                        p.setNull(i + 1, types[i]);
                    } else if (types[i] == microsoft.sql.Types.DATETIMEOFFSET) {
                        ((com.microsoft.sqlserver.jdbc.SQLServerPreparedStatement) p)
                                .setDateTimeOffset(i + 1, value == null ? null
                                        : dateTimeOffset((String) value));
                    } else if (types[i] == microsoft.sql.Types.DATETIME) {
                        ((com.microsoft.sqlserver.jdbc.SQLServerPreparedStatement) p)
                                .setDateTime(i + 1, (java.sql.Timestamp) value);
                    } else if (types[i] == microsoft.sql.Types.SMALLDATETIME) {
                        ((com.microsoft.sqlserver.jdbc.SQLServerPreparedStatement) p)
                                .setSmallDateTime(i + 1, (java.sql.Timestamp) value);
                    } else if (types[i] == microsoft.sql.Types.GUID) {
                        ((com.microsoft.sqlserver.jdbc.SQLServerPreparedStatement) p)
                                .setUniqueIdentifier(i + 1, (String) value);
                    } else if (types[i] == java.sql.Types.DECIMAL && i == 10) {
                        ((com.microsoft.sqlserver.jdbc.SQLServerPreparedStatement) p)
                                .setMoney(i + 1, (BigDecimal) value);
                    } else if (types[i] == java.sql.Types.DECIMAL && i == 11) {
                        ((com.microsoft.sqlserver.jdbc.SQLServerPreparedStatement) p)
                                .setSmallMoney(i + 1, (BigDecimal) value);
                    } else if (i == 8 || i == 9) {
                        ((com.microsoft.sqlserver.jdbc.SQLServerPreparedStatement) p)
                                .setBigDecimal(i + 1, (BigDecimal) value, i == 8 ? 18 : 38,
                                        i == 8 ? 4 : 10);
                    } else if (types[i] == java.sql.Types.TIME) {
                        ((com.microsoft.sqlserver.jdbc.SQLServerPreparedStatement) p)
                                .setTime(i + 1, (java.sql.Time) value, i == 19 ? 7 : 3);
                    } else if (types[i] == java.sql.Types.TIMESTAMP) {
                        ((com.microsoft.sqlserver.jdbc.SQLServerPreparedStatement) p)
                                .setTimestamp(i + 1, (java.sql.Timestamp) value, i == 21 ? 3 : 7);
                    } else if (types[i] == java.sql.Types.NVARCHAR) {
                        p.setNString(i + 1, (String) value);
                    } else if (types[i] == java.sql.Types.VARCHAR || types[i] == java.sql.Types.CHAR) {
                        p.setString(i + 1, (String) value);
                    } else if (types[i] == java.sql.Types.VARBINARY || types[i] == java.sql.Types.BINARY) {
                        p.setBytes(i + 1, (byte[]) value);
                    } else if (types[i] == java.sql.Types.DATE) {
                        p.setDate(i + 1, (java.sql.Date) value);
                    } else {
                        p.setObject(i + 1, value, types[i]);
                    }
                }
                p.executeUpdate();
            }
        }
    }

    /**
     * The instant and offset {@code text} names, whatever the time zone of this JVM: the driver
     * reads the instant in UTC, on the Julian calendar before 1582. Taken as local time
     * instead, year 1 at -14:00 became a value from the year before it, which datetimeoffset
     * does not have - and which the two drivers write differently.
     */
    private static microsoft.sql.DateTimeOffset dateTimeOffset(String text) {
        OffsetDateTime value = OffsetDateTime.parse(text, DATE_TIME_OFFSET);
        int minutes = value.getOffset().getTotalSeconds() / 60;
        GregorianCalendar utc = new GregorianCalendar(TimeZone.getTimeZone("UTC"), Locale.ROOT);
        utc.clear();
        utc.set(value.getYear(), value.getMonthValue() - 1, value.getDayOfMonth(),
                value.getHour(), value.getMinute(), value.getSecond());
        utc.add(java.util.Calendar.MINUTE, -minutes);
        java.sql.Timestamp instant = new java.sql.Timestamp(utc.getTimeInMillis());
        instant.setNanos(value.getNano());
        return microsoft.sql.DateTimeOffset.valueOf(instant, minutes);
    }

    private static final DateTimeFormatter DATE_TIME_OFFSET =
            DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss.SSSSSSS xxx");

    @AfterAll
    static void dropTable() throws Exception {
        if (host == null) {
            return;
        }
        try (Connection c = DriverManager.getConnection(vendorUrl(DATABASE), vendorProps());
             Statement s = c.createStatement()) {
            s.execute("drop table if exists ae_t");
            s.execute("drop table if exists ae_w");
        }
    }

    private static void keytool(Path store, String alias) throws Exception {
        Path tool = Path.of(System.getProperty("java.home"), "bin", "keytool");
        Process process = new ProcessBuilder(tool.toString(), "-genkeypair", "-alias", alias,
                "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                "-dname", "CN=" + alias, "-validity", "2", "-storetype", "PKCS12",
                "-keystore", store.toString(), "-storepass", new String(STORE_PASSWORD))
                .redirectErrorStream(true).start();
        String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, process.waitFor(), out);
    }

    private static void writePem(Path store, String alias, Path target) throws Exception {
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(store.toFile())) {
            keys.load(in, STORE_PASSWORD);
        }
        PrivateKey key = (PrivateKey) keys.getKey(alias, STORE_PASSWORD);
        Files.writeString(target, "-----BEGIN PRIVATE KEY-----\n" // gitleaks:allow - the header only, the key is made above
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(key.getEncoded())
                + "\n-----END PRIVATE KEY-----\n");
    }

    private static String vendorUrl(String database) {
        return "jdbc:sqlserver://" + host + ":" + port + ";databaseName=" + database
                + ";encrypt=true;trustServerCertificate=true";
    }

    private static String aeVendor() {
        return ";columnEncryptionSetting=Enabled;sendTimeAsDatetime=false;keyStoreAuthentication=JavaKeyStorePassword"
                + ";keyStoreLocation=" + keyStore + ";keyStoreSecret=" + new String(STORE_PASSWORD);
    }

    private static Properties vendorProps() throws Exception {
        Properties p = new Properties();
        p.setProperty("user", "sa");
        p.setProperty("password", Files.readString(secret).trim());
        return p;
    }

    private static String ourUrl(Path masterKey) {
        String url = "jdbc:seclume:sqlserver://" + host + ":" + port + "/" + DATABASE
                + "?user=sa&trustServerCertificate=true&allowCleartextOverUnverifiedTls=true"
                + "&provider=file&path=" + TypeCatalogTest.slash(secret);
        return masterKey == null ? url : url + "&columnEncryptionSetting=Enabled"
                + "&columnMasterKey-provider=file&columnMasterKey-path="
                + TypeCatalogTest.slash(masterKey);
    }

    @Test
    void seclumeReadsWhatMssqlJdbcEncryptedAsMssqlJdbcReadsIt() throws Exception {
        List<List<String>> theirs = rows(DriverManager.getConnection(
                vendorUrl(DATABASE) + aeVendor(), vendorProps()));
        List<List<String>> ours = rows(DriverManager.getConnection(ourUrl(pem)));
        assertEquals(3, ours.size());
        List<String> differences = new ArrayList<>();
        for (int r = 0; r < theirs.size(); r++) {
            for (int i = 0; i < theirs.get(r).size(); i++) {
                String a = theirs.get(r).get(i);
                String b = ours.get(r).get(i);
                if (!a.equals(b)) {
                    differences.add("row " + (r + 1) + ": " + abbreviate(a) + " | ours "
                            + abbreviate(b));
                }
            }
        }
        assertEquals(List.of(), differences);
    }

    /** Through a DataSource - the way a pool and Spring open connections - it is on as well. */
    @Test
    void aDataSourceDecryptsAsTheDriverDoes() throws Exception {
        space.seclume.sqlserver.jdbc.TdsDataSource source =
                new space.seclume.sqlserver.jdbc.TdsDataSource();
        source.setUrl(ourUrl(pem));
        assertEquals(rows(DriverManager.getConnection(ourUrl(pem))), rows(source.getConnection()));
        try (Connection c = source.getConnection();
             Statement s = c.createStatement();
             ResultSet r = s.executeQuery("select i from ae_t where id = 1")) {
            assertTrue(r.next());
            assertEquals(42, r.getInt(1));
        }
    }

    @Test
    void theMetadataIsTheRealTypes() throws Exception {
        try (Connection ours = DriverManager.getConnection(ourUrl(pem));
             Connection theirs = DriverManager.getConnection(vendorUrl(DATABASE) + aeVendor(),
                     vendorProps());
             Statement ourStatement = ours.createStatement();
             Statement theirStatement = theirs.createStatement();
             ResultSet a = ourStatement.executeQuery("select * from ae_t");
             ResultSet b = theirStatement.executeQuery("select * from ae_t")) {
            ResultSetMetaData x = a.getMetaData();
            ResultSetMetaData y = b.getMetaData();
            for (int i = 1; i <= y.getColumnCount(); i++) {
                assertEquals(y.getColumnTypeName(i), x.getColumnTypeName(i), y.getColumnName(i));
                // datetimeoffset: the standard TIMESTAMP_WITH_TIMEZONE here, mssql-jdbc's
                // own -155 there - as for a column in the clear
                int expected = y.getColumnType(i) == microsoft.sql.Types.DATETIMEOFFSET
                        ? java.sql.Types.TIMESTAMP_WITH_TIMEZONE : y.getColumnType(i);
                assertEquals(expected, x.getColumnType(i), y.getColumnName(i));
                // a MAX column: no length here, as for a column in the clear
                int precision = y.getPrecision(i) >= 1_073_741_823 ? 0 : y.getPrecision(i);
                assertEquals(precision, x.getPrecision(i), y.getColumnName(i));
                assertEquals(y.getScale(i), x.getScale(i), y.getColumnName(i));
            }
        }
    }

    @Test
    void withoutTheSettingTheColumnsAreCiphertext() throws Exception {
        try (Connection c = DriverManager.getConnection(ourUrl(null));
             Statement s = c.createStatement();
             ResultSet r = s.executeQuery("select nv, i from ae_t where id = 1")) {
            assertTrue(r.next());
            byte[] cipher = r.getBytes(1);
            assertEquals(1, cipher[0], "version byte of AEAD_AES_256_CBC_HMAC_SHA256");
            assertFalse(new String(cipher, StandardCharsets.UTF_16LE).contains("Grüße"));
            assertInstanceOf(byte[].class, r.getObject(2));
        }
    }

    @Test
    void anotherMasterKeyIsRefused() throws Exception {
        try (Connection c = DriverManager.getConnection(ourUrl(otherPem))) {
            SQLException refused = assertThrows(SQLException.class, () -> {
                try (Statement s = c.createStatement();
                     ResultSet r = s.executeQuery("select i from ae_t")) {
                    while (r.next()) {
                        r.getInt(1);
                    }
                }
            });
            assertEquals("28000", refused.getSQLState(), refused.getMessage());
            assertTrue(refused.getMessage().contains("not signed")
                    || refused.getMessage().contains("signed by the configured"),
                    refused.getMessage());
            try (Statement s = c.createStatement();
                 ResultSet r = s.executeQuery("select plain from ae_t where id = 1")) {
                assertTrue(r.next(), "the session reads on after the refusal");
                assertEquals("in the clear", r.getString(1));
            }
        }
    }

    @Test
    void enabledWithoutAKeyIsRefusedBeforeTheLogin() {
        SQLException refused = assertThrows(SQLException.class, () -> DriverManager
                .getConnection(ourUrl(null) + "&columnEncryptionSetting=Enabled"));
        assertEquals("08001", refused.getSQLState());
    }

    @Test
    void aDeterministicColumnIsTheSameCiphertextForTheSameValue() throws Exception {
        try (Connection c = DriverManager.getConnection(ourUrl(pem));
             PreparedStatement p = c.prepareStatement("select count(*) from ae_t a join ae_t b "
                     + "on a.nv = b.nv where a.id = 1")) {
            try (ResultSet r = p.executeQuery()) {
                assertTrue(r.next());
                assertEquals(1, r.getInt(1), "equality on the ciphertext, in the server");
            }
        }
    }

    // ---- writing ----------------------------------------------------------------

    /** The rows of ae_t as an application binds them: plain Java values, no vendor type. */
    private static Object[][] javaRows() {
        Object[] empty = new Object[28];
        empty[0] = 3;
        return new Object[][] {
            {1, 42, 9_000_000_000L, (short) -7, (short) 200, true, 3.25d, 1.5f,
                new BigDecimal("12345.6789"), new BigDecimal("-1234567890.0123456789"),
                new BigDecimal("922337203685.4775"), new BigDecimal("-214748.3648"),
                "Grüße 😀", "plain text", "padded", "x".repeat(3000),
                new byte[] {1, 2, 3}, new byte[] {9, 8, 7, 6},
                java.sql.Date.valueOf("2026-12-22"), java.sql.Time.valueOf("13:14:15"),
                java.sql.Time.valueOf("01:02:03"),
                java.sql.Timestamp.valueOf("2026-12-22 13:14:15.123"),
                java.sql.Timestamp.valueOf("1999-01-02 03:04:05.1234567"),
                OffsetDateTime.parse("2026-12-22T13:14:15.1234567+05:30"),
                java.sql.Timestamp.valueOf("2026-12-22 13:14:15.997"),
                java.sql.Timestamp.valueOf("2026-12-22 13:14:00"),
                java.util.UUID.fromString("6F9619FF-8B86-D011-B42D-00C04FC964FF"), "in the clear"},
            {2, -1, Long.MIN_VALUE, Short.MAX_VALUE, (short) 0, false, -0.5d, 0f,
                BigDecimal.ZERO, BigDecimal.ONE, BigDecimal.ZERO, BigDecimal.ONE,
                "", "", "", "", new byte[0], new byte[4],
                java.sql.Date.valueOf("0001-01-01"), java.sql.Time.valueOf("00:00:00"),
                java.sql.Time.valueOf("23:59:59"),
                java.sql.Timestamp.valueOf("9999-12-31 23:59:59.997"),
                java.sql.Timestamp.valueOf("0001-01-01 00:00:00"),
                OffsetDateTime.parse("0001-01-01T00:00:00-14:00"),
                java.sql.Timestamp.valueOf("1753-01-01 00:00:00"),
                java.sql.Timestamp.valueOf("1900-01-01 00:00:00"),
                java.util.UUID.fromString("00000000-0000-0000-0000-000000000000"), null},
            empty,
        };
    }

    private static final String INSERT_ALL = "insert into ae_w values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,"
            + "?,?,?,?,?,?,?,?,?,?,?,?,?,?)";

    /**
     * The other way round: seclume encrypts and writes, from plain Java values,
     * and mssql-jdbc reads every row back as the rows it wrote itself - every
     * type, deterministic and randomized, and the nulls.
     */
    @Test
    void seclumeWritesWhatMssqlJdbcReadsAsItsOwn() throws Exception {
        try (Connection c = DriverManager.getConnection(ourUrl(pem));
             PreparedStatement p = c.prepareStatement(INSERT_ALL)) {
            for (Object[] row : javaRows()) {
                for (int i = 0; i < row.length; i++) {
                    p.setObject(i + 1, row[i]);
                }
                assertEquals(1, p.executeUpdate());
            }
        }
        List<List<String>> theirs = rows(DriverManager.getConnection(
                vendorUrl(DATABASE) + aeVendor(), vendorProps()), "ae_t", " where id <= 3");
        List<List<String>> written = rows(DriverManager.getConnection(
                vendorUrl(DATABASE) + aeVendor(), vendorProps()), "ae_w", " where id <= 3");
        List<String> differences = new ArrayList<>();
        for (int r = 0; r < theirs.size(); r++) {
            for (int i = 0; i < theirs.get(r).size(); i++) {
                String a = theirs.get(r).get(i);
                String b = r < written.size() ? written.get(r).get(i) : "(missing)";
                if (!a.equals(b)) {
                    differences.add("row " + (r + 1) + ": " + abbreviate(a) + " | written "
                            + abbreviate(b));
                }
            }
        }
        assertEquals(List.of(), differences);
        assertEquals(theirs.size(), written.size());
        assertEquals(rows(DriverManager.getConnection(ourUrl(pem))),
                rows(DriverManager.getConnection(ourUrl(pem)), "ae_w", " where id <= 3"));
        try (Connection c = DriverManager.getConnection(ourUrl(pem))) {
            // Deterministic: the same value is the same ciphertext as mssql-jdbc's, so the
            // server finds and joins it without ever seeing it.
            try (Statement s = c.createStatement();
                 ResultSet r = s.executeQuery("select count(*) from ae_t a join ae_w b "
                         + "on a.nv = b.nv and a.i = b.i where a.id = 1")) {
                assertTrue(r.next());
                assertEquals(1, r.getInt(1), "mssql-jdbc's ciphertext and seclume's differ");
            }
            try (PreparedStatement p = c.prepareStatement(
                    "select id from ae_w where nv = ? and i = ?")) {
                p.setString(1, "Grüße 😀");
                p.setInt(2, 42);
                try (ResultSet r = p.executeQuery()) {
                    assertTrue(r.next());
                    assertEquals(1, r.getInt(1));
                    assertFalse(r.next());
                }
            }
        }
    }

    /**
     * A statement that has to learn its columns' types does so inside the
     * caller's transaction under XACT_ABORT ON - and the refused declarations
     * on the way cost the transaction nothing.
     */
    @Test
    void learningTheColumnTypesKeepsTheTransaction() throws Exception {
        try (Connection c = DriverManager.getConnection(ourUrl(pem))) {
            try (Statement s = c.createStatement()) {
                s.execute("set xact_abort on");
            }
            c.setAutoCommit(false);
            try (Statement s = c.createStatement()) {
                s.executeUpdate("insert into ae_w (id, plain) values (19, 'before')");
            }
            try (PreparedStatement p = c.prepareStatement(
                    "insert into ae_w (id, d, c, sm, dtm, plain) values (?, ?, ?, ?, ?, 'tx')")) {
                p.setInt(1, 20);
                p.setBigDecimal(2, new BigDecimal("1.5"));
                p.setString(3, "abc");
                p.setBigDecimal(4, new BigDecimal("2"));
                p.setTimestamp(5, java.sql.Timestamp.valueOf("2026-12-23 10:11:12.123"));
                assertEquals(1, p.executeUpdate());
            }
            c.commit();
            try (Statement s = c.createStatement();
                 ResultSet r = s.executeQuery("select id, d, c, sm, dtm from ae_w "
                         + "where id in (19, 20) order by id")) {
                assertTrue(r.next());
                assertEquals(19, r.getInt(1));
                assertTrue(r.next());
                assertEquals(new BigDecimal("1.5000"), r.getBigDecimal(2));
                assertEquals("abc       ", r.getString(3));
                assertEquals(new BigDecimal("2.0000"), r.getBigDecimal(4));
                // datetime keeps 1/300 of a second: .123 is .123 as SQL Server rounds it
                assertEquals(java.sql.Timestamp.valueOf("2026-12-23 10:11:12.123"),
                        r.getTimestamp(5));
                assertFalse(r.next());
            }
            c.commit();
        }
    }

    /** A batch goes row by row - each one encrypted - and arrives whole. */
    @Test
    void aBatchIsWrittenEncrypted() throws Exception {
        try (Connection c = DriverManager.getConnection(ourUrl(pem) + "&rewriteBatchedInserts=true");
             PreparedStatement p = c.prepareStatement(
                     "insert into ae_w (id, nv, d, vb) values (?, ?, ?, ?)")) {
            for (int i = 0; i < 10; i++) {
                p.setInt(1, 30 + i);
                p.setString(2, "row " + "é".repeat(i));
                p.setBigDecimal(3, i % 3 == 0 ? null : new BigDecimal(i + ".25"));
                p.setBytes(4, new byte[i]);
                p.addBatch();
            }
            int[] counts = p.executeBatch();
            assertEquals(10, counts.length);
        }
        try (Connection c = DriverManager.getConnection(vendorUrl(DATABASE) + aeVendor(),
                vendorProps());
             Statement s = c.createStatement();
             ResultSet r = s.executeQuery("select id, nv, d, vb from ae_w "
                     + "where id between 30 and 39 order by id")) {
            for (int i = 0; i < 10; i++) {
                assertTrue(r.next());
                assertEquals(30 + i, r.getInt(1));
                assertEquals("row " + "é".repeat(i), r.getString(2));
                assertEquals(i % 3 == 0 ? null : new BigDecimal(i + ".2500"), r.getBigDecimal(3));
                assertEquals(i, r.getBytes(4).length);
            }
            assertFalse(r.next());
        }
    }

    /** What the server stores is ciphertext: read without the key, the value is not in it. */
    @Test
    void theServerHoldsOnlyCiphertext() throws Exception {
        try (Connection c = DriverManager.getConnection(ourUrl(pem));
             PreparedStatement p = c.prepareStatement("insert into ae_w (id, nv, v) values (?, ?, ?)")) {
            p.setInt(1, 40);
            p.setString(2, "a secret national id");
            p.setString(3, "another secret");
            p.executeUpdate();
        }
        try (Connection c = DriverManager.getConnection(ourUrl(null));
             Statement s = c.createStatement();
             ResultSet r = s.executeQuery("select nv, v from ae_w where id = 40")) {
            assertTrue(r.next());
            for (int i = 1; i <= 2; i++) {
                byte[] stored = r.getBytes(i);
                assertEquals(1, stored[0], "not AEAD_AES_256_CBC_HMAC_SHA256 version 1");
                String asText = new String(stored, StandardCharsets.ISO_8859_1)
                        + new String(stored, StandardCharsets.UTF_16LE);
                assertFalse(asText.contains("secret"), "the value is in the clear");
            }
        }
    }

    /**
     * One statement text, two users, two tables: the first user's table is not encrypted, the
     * second one's is. The answer for the first is not used for the second.
     */
    @Test
    void anotherUsersTableOfTheSameNameIsAskedAbout() throws Exception {
        String password = "Aa1-" + HexFormat.of().formatHex(RANDOM.generateSeed(12));
        Path file = dir.resolve("other-user");
        Files.writeString(file, password);
        String clean = "drop table if exists dbo.ae_two; drop table if exists ae_s.ae_two; "
                + "drop schema if exists ae_s; drop user if exists ae_other; "
                + "if exists (select 1 from sys.server_principals where name = 'ae_other') "
                + "drop login ae_other";
        try (Connection c = DriverManager.getConnection(vendorUrl(DATABASE), vendorProps());
             Statement s = c.createStatement()) {
            s.execute(clean);
            try (PreparedStatement login = c.prepareStatement("declare @s nvarchar(400) = "
                    + "N'create login ae_other with password = ' + quotename(?, ''''); "
                    + "exec (@s)")) {
                login.setString(1, password);
                login.execute();
            }
            s.execute("create schema ae_s");
            s.execute("create user ae_other for login ae_other with default_schema = ae_s");
            s.execute("alter role db_owner add member ae_other");
            s.execute("create table dbo.ae_two (id int, v nvarchar(20))");
            s.execute("create table ae_s.ae_two (id int, v nvarchar(20) collate "
                    + "Latin1_General_BIN2 encrypted with (column_encryption_key = CEK_SECLUME, "
                    + "encryption_type = Deterministic, "
                    + "algorithm = 'AEAD_AES_256_CBC_HMAC_SHA_256'))");
        }
        try {
            String first = ourUrl(pem);
            String second = first.replaceFirst("user=[^&]*", "user=ae_other").replaceFirst(
                    "&path=[^&]*", "&path=" + java.util.regex.Matcher.quoteReplacement(
                            file.toString().replace('\\', '/')));
            for (String url : List.of(first, second)) {
                try (Connection c = DriverManager.getConnection(url);
                     PreparedStatement p = c.prepareStatement("insert into ae_two values (?, ?)")) {
                    p.setInt(1, 1);
                    p.setString(2, "for whom");
                    p.executeUpdate();
                }
            }
            try (Connection c = DriverManager.getConnection(second);
                 Statement s = c.createStatement();
                 ResultSet r = s.executeQuery("select v from ae_two")) {
                assertTrue(r.next());
                assertEquals("for whom", r.getString(1));
            }
        } finally {
            try (Connection c = DriverManager.getConnection(vendorUrl(DATABASE), vendorProps());
                 Statement s = c.createStatement()) {
                s.execute(clean);
            }
        }
    }

    /** A value the column cannot hold exactly is refused before anything is sent. */
    @Test
    void aValueTheColumnCannotHoldIsRefused() throws Exception {
        try (Connection c = DriverManager.getConnection(ourUrl(pem))) {
            try (PreparedStatement p = c.prepareStatement(
                    "insert into ae_w (id, d) values (?, ?)")) {
                p.setInt(1, 50);
                p.setBigDecimal(2, new BigDecimal("1.5"));
                p.executeUpdate();
                p.setInt(1, 51);
                p.setBigDecimal(2, new BigDecimal("1.23456"));
                SQLException rounded = assertThrows(SQLException.class, p::executeUpdate);
                assertEquals("22003", rounded.getSQLState(), rounded.getMessage());
            }
            try (PreparedStatement p = c.prepareStatement(
                    "insert into ae_w (id, v) values (?, ?)")) {
                p.setInt(1, 52);
                p.setString(2, "plain");
                p.executeUpdate();
                p.setInt(1, 53);
                p.setString(2, "Grüße");
                SQLException notAscii = assertThrows(SQLException.class, p::executeUpdate);
                assertEquals("22018", notAscii.getSQLState(), notAscii.getMessage());
            }
            try (Statement s = c.createStatement();
                 ResultSet r = s.executeQuery("select count(*) from ae_w where id in (51, 53)")) {
                assertTrue(r.next());
                assertEquals(0, r.getInt(1));
            }
        }
    }

    private static String abbreviate(String text) {
        return text.length() > 80 ? text.substring(0, 80) + "...(" + text.length() + ")" : text;
    }

    private static List<List<String>> rows(Connection connection) throws SQLException {
        return rows(connection, "ae_t", "");
    }

    private static List<List<String>> rows(Connection connection, String table, String where)
            throws SQLException {
        try (Connection c = connection;
             Statement s = c.createStatement();
             ResultSet r = s.executeQuery("select * from " + table + where + " order by id")) {
            List<List<String>> rows = new ArrayList<>();
            int count = r.getMetaData().getColumnCount();
            while (r.next()) {
                List<String> row = new ArrayList<>();
                for (int i = 1; i <= count; i++) {
                    Object value = r.getObject(i);
                    // datetime as text: Timestamp.toString there, three digits here
                    // as for a column in the clear - so the value, not the text
                    String text = value instanceof byte[] bytes
                            ? "0x" + HexFormat.of().formatHex(bytes)
                            : value instanceof java.sql.Timestamp time ? time.toString()
                            : r.getString(i);
                    row.add(r.getMetaData().getColumnName(i) + "=" + text);
                }
                rows.add(row);
            }
            return rows;
        }
    }

    /**
     * The promise itself: a process that unwrapped the column key, derived its
     * cell keys and decrypted every cell holds none of them on its heap, nor any
     * part of the column master key - in a dump taken with the connection open.
     */
    @Test
    void aProcessThatDecryptedHoldsNoKeyOnItsHeap() throws Exception {
        Path dump = dir.resolve("seclume.hprof");
        probe(ourUrl(pem), dump, false);
        Map<String, List<HeapDumpScanner.Finding>> found = scan(dump);
        assertTrue(found.isEmpty(), "on the heap: " + found);
        // The dump is one a search can find things in: the decrypted values are there.
        assertFalse(HeapDumpScanner.scan(dump, "plain text").isEmpty(),
                "a decrypted value is not in the dump - the dump proves nothing");
        Files.delete(dump);
    }

    /**
     * The same search in the same kind of dump finds the keys when a driver
     * keeps them on its heap: mssql-jdbc, reading the same rows.
     */
    @Test
    void theSameSearchFindsTheKeysOnMssqlJdbcsHeap() throws Exception {
        Path dump = dir.resolve("mssql-jdbc.hprof");
        probe(vendorUrl(DATABASE) + aeVendor(), dump, true);
        Map<String, List<HeapDumpScanner.Finding>> found = scan(dump);
        assertTrue(found.containsKey("column key"), "the search missed mssql-jdbc's column key: "
                + found.keySet());
        assertTrue(found.containsKey("master key: private exponent"),
                "the search missed mssql-jdbc's master key: " + found.keySet());
        Files.delete(dump);
    }

    private static void probe(String url, Path dump, boolean vendor) throws Exception {
        List<String> arguments = new ArrayList<>(List.of(url, dump.toString()));
        if (vendor) {
            arguments.add(secret.toString());
        }
        ChildJvm.Result result = ChildJvm.run(AlwaysEncryptedHeapProbe.class, arguments, 180);
        assertEquals(0, result.exitCode(), result.output());
        assertTrue(result.output().contains("dumped"), result.output());
    }

    /** Every key there is, by name: the ones found in the dump, and where. */
    private static Map<String, List<HeapDumpScanner.Finding>> scan(Path dump) throws Exception {
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(keyStore.toFile())) {
            keys.load(in, STORE_PASSWORD);
        }
        RSAPrivateCrtKey master = (RSAPrivateCrtKey) keys.getKey(ALIAS, STORE_PASSWORD);
        Map<String, byte[]> secrets = new LinkedHashMap<>();
        secrets.put("column key", columnKey);
        secrets.put("cell encryption key", derive("Microsoft SQL Server cell encryption key "));
        secrets.put("cell MAC key", derive("Microsoft SQL Server cell MAC key "));
        secrets.put("cell IV key", derive("Microsoft SQL Server cell IV key "));
        secrets.put("master key: PKCS#8", master.getEncoded());
        secrets.put("master key: private exponent", unsigned(master.getPrivateExponent()));
        secrets.put("master key: prime p", unsigned(master.getPrimeP()));
        secrets.put("master key: prime q", unsigned(master.getPrimeQ()));
        Map<String, List<HeapDumpScanner.Finding>> found = new LinkedHashMap<>();
        for (Map.Entry<String, byte[]> key : secrets.entrySet()) {
            List<HeapDumpScanner.Finding> where = HeapDumpScanner.scanRawBytes(dump, key.getValue());
            if (!where.isEmpty()) {
                found.put(key.getKey(), where);
            }
        }
        return found;
    }

    private static byte[] derive(String label) throws Exception {
        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(new SecretKeySpec(columnKey, "HmacSHA256"));
        return hmac.doFinal((label + "with encryption algorithm:AEAD_AES_256_CBC_HMAC_SHA256 "
                + "and key length:256").getBytes(StandardCharsets.UTF_16LE));
    }

    private static byte[] unsigned(java.math.BigInteger value) {
        byte[] bytes = value.toByteArray();
        return bytes[0] == 0 ? java.util.Arrays.copyOfRange(bytes, 1, bytes.length) : bytes;
    }
}
