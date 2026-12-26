package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.DriverPropertyInfo;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import org.junit.jupiter.api.Test;

import space.seclume.internal.JdbcUrl;

/** A misspelt option is said; a provider's setting, or a key that is an option, is not. */
class DriverOptionsTest {

    @Test
    void aNameCloseToAnOptionIsRecognised() {
        assertEquals("tlsPin", DriverOptions.meant("tlsPinn"));
        assertEquals("tlsRootCert", DriverOptions.meant("tlsRootCrt"));
        assertEquals("requireAuth", DriverOptions.meant("requrieAuth"));
        assertEquals("hostSelection", DriverOptions.meant("host-selecton"));
    }

    @Test
    void anOptionInAnySpellingIsNotMisspelt() {
        for (String name : DriverOptions.names()) {
            assertNull(DriverOptions.meant(name), name);
            assertNull(DriverOptions.meant(name.toUpperCase(java.util.Locale.ROOT)), name);
        }
        assertNull(DriverOptions.meant("tls-pin"));
    }

    @Test
    void theSecretManagersTrustIsAnOption() {
        assertEquals("secret-tlsRootCert", DriverOptions.meant("secret-tlsRootCrt"));
        assertEquals("secret-tlsPin", DriverOptions.meant("secret-tlsPinn"));
    }

    @Test
    void whatTheSecretProvidersAndClientCertificatesReadIsNotMisspelt() {
        for (String name : List.of("aad", "account", "address", "audience", "auth-method",
                "auth-mount", "auth-role", "azure-client-id", "azure-resource", "cipher-provider",
                "client-id", "command", "db-user", "entropy", "field", "gcp-account", "host",
                "iam-server-id", "jwt-path", "jwt-provider", "key-path", "key-provider", "kms",
                "max-length", "maxLength", "namespace", "password", "path", "port", "provider",
                "region", "request", "scopes", "secret-id-path", "service", "session-token-path",
                "socket", "spiffe-id", "sts-endpoint", "sts-region", "target", "timeout-millis",
                "token-path", "token-provider", "transport", "verify", "version", "clientCert",
                "clientKey", "database", "username", "databaseName")) {
            assertNull(DriverOptions.meant(name), name);
        }
    }

    @Test
    void theWarningNamesTheOptionOnceAndNeverWhatWasWritten() {
        List<String> said = new ArrayList<>();
        Logger log = Logger.getLogger(DriverOptions.class.getName());
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord entry) {
                said.add(entry.getMessage());
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        log.addHandler(handler);
        try {
            String url = "jdbc:x://h/db?auroraInstanceHostt=sesame";
            JdbcUrl.parse(url, null, "jdbc:x:", 1);
            JdbcUrl.parse(url, null, "jdbc:x:", 1);
        } finally {
            log.removeHandler(handler);
        }
        assertEquals(1, said.size(), said.toString());
        assertTrue(said.getFirst().contains("auroraInstanceHost "), said.getFirst());
        assertFalse(said.getFirst().contains("Hostt") || said.getFirst().contains("sesame"),
                said.getFirst());
    }

    @Test
    void aKeyThatIsFineIsLookedAtOnceAndAMisspeltOneEveryTime() {
        String fine = "a-key-of-this-test";
        assertFalse(DriverOptions.remembered(fine));
        DriverOptions.warnOfMisspelt(List.of(fine, "tlsPinn"));
        assertTrue(DriverOptions.remembered(fine));
        assertFalse(DriverOptions.remembered("tlsPinn"));
    }

    @Test
    void onlySoManyKeysAreRememberedAndNoLongOne() {
        java.util.Set<String> keys = new java.util.HashSet<>();
        DriverOptions.remember(keys, "x".repeat(65));
        assertEquals(0, keys.size());
        DriverOptions.remember(keys, "x".repeat(64));
        assertEquals(1, keys.size());
        for (int i = 0; i < 300; i++) {
            DriverOptions.remember(keys, "key" + i);
        }
        assertEquals(256, keys.size());
    }

    /** Without choices it is null: a tool shows an empty array as a list with nothing in it. */
    @Test
    void theChoicesAreThereOrNull() {
        int withChoices = 0;
        int without = 0;
        for (DriverOptions.Db database : DriverOptions.Db.values()) {
            for (DriverPropertyInfo info : DriverOptions.complete(database)) {
                if (info.choices == null) {
                    without++;
                } else {
                    assertTrue(info.choices.length > 0, info.name);
                    withChoices++;
                }
            }
        }
        assertTrue(withChoices > 0 && without > 0, withChoices + " with, " + without + " without");
    }

    @Test
    void theTopologyOptionsAreReadInAnySpelling() {
        assertEquals(TargetServer.PRIMARY, JdbcUrl.parse("jdbc:x://h/db?target-server-type=primary",
                null, "jdbc:x:", 1).hosts().target());
    }

    @Test
    void aDriversOwnEntryStaysAndTheRestIsAdded() {
        DriverPropertyInfo own = new DriverPropertyInfo("tls", "mine");
        DriverPropertyInfo[] all = DriverOptions.complete(DriverOptions.Db.POSTGRESQL, own);
        List<String> names = Arrays.stream(all).map(info -> info.name).toList();
        assertEquals("mine", all[0].value);
        assertEquals(1, names.stream().filter("tls"::equals).count());
        assertTrue(names.containsAll(List.of("tlsPin", "tlsRootCert", "requireAuth")), names::toString);
        assertFalse(names.contains("tds") || names.contains("password"), names::toString);
    }
}
