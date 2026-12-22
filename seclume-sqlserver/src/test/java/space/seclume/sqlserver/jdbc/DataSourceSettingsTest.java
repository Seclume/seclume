package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.lang.reflect.RecordComponent;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.util.Base64;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.sqlserver.tds.TdsSession;

/**
 * The {@code DataSource} opens the connection the URL describes, as the driver does: every
 * component of the settings, whatever is added to them next. Dropped once was Always Encrypted -
 * the connection opened without it, and the encrypted columns came back as their ciphertext.
 */
class DataSourceSettingsTest {

    @TempDir
    Path dir;

    @Test
    void everySettingOfTheUrlReachesTheConnection() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        Path key = Files.writeString(dir.resolve("cmk.pem"),
                "-----BEGIN PRIVATE KEY-----\n" // gitleaks:allow - the header only, the key is made above
                + Base64.getMimeEncoder().encodeToString(rsa.generateKeyPair().getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----\n");
        String url = "jdbc:seclume:sqlserver://db.example:1444/app?user=u&provider=file&path=/x"
                + "&applicationName=test&trustServerCertificate=true"
                + "&allowCleartextOverUnverifiedTls=true&applicationIntent=ReadOnly"
                + "&multiSubnetFailover=true&maxResultRows=5&columnEncryptionSetting=Enabled"
                + "&columnMasterKey-provider=file&columnMasterKey-path="
                + key.toString().replace('\\', '/');
        TdsSession.Settings driver = TdsUrl.settings(url, null);
        assertNotNull(driver.columnEncryption(), "Always Encrypted is on");
        TdsDataSource source = new TdsDataSource();
        source.setUrl(url);
        TdsSession.Settings opened = source.settings();
        for (RecordComponent component : TdsSession.Settings.class.getRecordComponents()) {
            if (component.getName().equals("secret")) {
                assertNotNull(opened.secret());          // a provider each, no equality
                continue;
            }
            Object described = component.getAccessor().invoke(driver);
            Object used = component.getAccessor().invoke(opened);
            boolean asText = described instanceof HostList || described instanceof ResultLimit;
            assertEquals(asText ? described.toString() : described,
                    asText ? used.toString() : used, component.getName() + " was dropped");
        }
        // And a URL without it turns it off again.
        source.setUrl("jdbc:seclume:sqlserver://db.example/app?user=u&provider=file&path=/x");
        assertNull(source.settings().columnEncryption());
    }
}
