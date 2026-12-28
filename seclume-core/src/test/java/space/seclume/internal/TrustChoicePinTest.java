package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.util.Base64;
import java.util.Properties;

import org.junit.jupiter.api.Test;

/**
 * {@code tlsPin} with every first character a base64 pin can have, written
 * both ways: {@code sha256/<base64>} and curl's {@code sha256//<base64>}.
 *
 * <p>One key in 64 has a base64 that starts with '/'. The parser took that
 * '/' for curl's extra slash and refused the pin, which made
 * {@code TrustChoiceTest.thePinnedKeyIsTrusted} fail on one run in 64 -
 * and made those servers' keys impossible to pin.
 */
class TrustChoicePinTest {

    @Test
    void everyFirstCharacterIsReadBothWays() throws Exception {
        for (int first = 0; first < 64; first++) {
            byte[] key = new byte[32];
            for (int i = 1; i < key.length; i++) {
                key[i] = (byte) (i * 37);
            }
            key[0] = (byte) (first << 2);
            String base64 = Base64.getEncoder().encodeToString(key);
            assertArrayEquals(key, TrustChoice.parsePin("sha256/" + base64), base64);
            assertArrayEquals(key, TrustChoice.parsePin("sha256//" + base64), base64);
            assertArrayEquals(key, TrustChoice.parsePin("sha256/" + base64.replace('+', ' ')),
                    base64);
            assertArrayEquals(key, TrustChoice.parsePin("sha256/" + base64.replace("=", "")),
                    base64);
            assertArrayEquals(key, TrustChoice.parsePin("sha256//" + base64.replace("=", "")),
                    base64);
        }
    }

    private static final String SOME = "sha256/" + "A".repeat(43) + "=";

    private static TrustChoice.Choice of(String url, String... properties) throws SQLException {
        Properties given = new Properties();
        for (int i = 1; i < properties.length; i += 2) {
            given.setProperty(properties[i - 1], properties[i]);
        }
        return TrustChoice.of(url, given);
    }

    private static final String URL = "jdbc:seclume:postgresql://db/app?tls=require";

    /**
     * A pin however its name is written, as every other option of a URL is read: spelt with a
     * hyphen, or with a letter escaped, it was dropped, and the connection was one to anybody.
     */
    @Test
    void aPinIsFoundHoweverItIsSpelt() throws Exception {
        for (String name : new String[] {"tlsPin", "tls-pin", "TLSPIN", "tls%50in", "tlsPin ",
            "%74ls-pin"}) {
            assertNotNull(of(URL + "&" + name + "=" + SOME).pin(), name);
            assertNotNull(of(URL + ";" + name + "=" + SOME + "&x=1").pin(), name);
        }
        for (String name : new String[] {"tlsPin", "tls-pin", "tlspin", " tlsPin "}) {
            assertNotNull(of(URL, name, SOME).pin(), name);
            assertNotNull(TrustChoice.of(java.util.Map.of(name.trim(), SOME)).pin(), name);
        }
        assertEquals("/etc/ca 1.pem", of(URL + "&tls-root-cert=/etc/ca%201.pem").rootCert());
        assertEquals("/of/it", of(URL + "&tlsRootCert=/of/url", "tls-root-cert", "/of/it").rootCert());
        assertNull(of(URL));
        assertNull(of(null));
        assertNull(of("jdbc:seclume:postgresql://db/app"));
        assertNull(of(URL + "#tlsPin=" + SOME), "a fragment is the pool's");
    }

    /** The drivers take a # for a part of its value, and so what is behind it counts. */
    @Test
    void aPinBehindAHashIsNotDropped() throws Exception {
        for (String url : new String[] {URL + "&user=app#1", URL + "&provider=file&path=/run/a#b"}) {
            assertEquals(SOME, JdbcUrl.parse(url + "&tlsPin=" + SOME, null,
                    "jdbc:seclume:postgresql:", 5432).options().get("tlsPin"), url);
            assertNotNull(of(url + "&tlsPin=" + SOME).pin(), url);
            assertEquals("/etc/ca.pem", of(url + "&tlsRootCert=/etc/ca.pem").rootCert(), url);
        }
    }

    /** There and empty is not the same as not there: a placeholder came to nothing. */
    @Test
    void anEmptyOneIsRefusedAndNotTakenForNone() {
        for (String name : new String[] {"tlsPin", "tls-pin", "tlsRootCert"}) {
            for (String value : new String[] {"", " "}) {
                SQLException refused = assertThrows(SQLException.class,
                        () -> of(URL + "&" + name + "=" + value));
                assertEquals("08001", refused.getSQLState());
                assertTrue(refused.getMessage().contains("is empty"), refused.getMessage());
                assertThrows(SQLException.class, () -> of(URL + "&tlsPin=" + SOME, name, value));
                assertThrows(IllegalArgumentException.class,
                        () -> TrustChoice.of(java.util.Map.of(name, value)));
            }
        }
        for (String name : new String[] {"secret-tlsPin", "secret-tlsRootCert", "tlsRootCert"}) {
            assertThrows(IllegalArgumentException.class,
                    () -> TrustChoice.ofSecrets(java.util.Map.of(name, "")), name);
            assertThrows(IllegalArgumentException.class, () -> TrustChoice.handDown(
                    URL + "&" + name + "=", new java.util.HashMap<>(java.util.Map.of("path", "x"))),
                    name);
        }
    }

    /** Neither is one whose value is missing altogether, or is no text. */
    @Test
    void oneWithoutAValueIsRefusedToo() throws Exception {
        for (String name : new String[] {"tlsPin", "tls-pin", "tls%50in", "tlsRootCert"}) {
            for (String url : new String[] {URL + "&" + name, URL + "&" + name + "&user=a",
                URL + ";" + name + "#x"}) {
                assertTrue(assertThrows(SQLException.class, () -> of(url)).getMessage()
                        .contains("is empty"), url);
            }
        }
        assertNull(of(URL + "&tlsPins&path"));
        for (String name : new String[] {"tlsPin", "tls-root-cert"}) {
            java.util.Properties properties = new java.util.Properties();
            properties.put(name, new StringBuilder(SOME));
            assertTrue(assertThrows(SQLException.class, () -> TrustChoice.of(URL, properties))
                    .getMessage().contains("is no String"));
        }
        java.util.Properties others = new java.util.Properties();
        others.put("pool", 7);
        others.put(8, "tlsPin");
        assertNull(TrustChoice.of(URL, others));
    }

    /** What names the connection's CA is known beside the secret manager's own, and counts not. */
    @Test
    void theConnectionsCaIsKnownBesideTheSecretManagers() {
        UrlOptions options = UrlOptions.of("tlsRootCert=/db.pem&secret-tlsRootCert=/vault.pem");
        assertEquals("/vault.pem", TrustChoice.ofSecrets(options).rootCert());
        UrlOptions.refuseUnknown(options);
        UrlOptions alone = UrlOptions.of("tlsRootCert=/db.pem");
        assertEquals("/db.pem", TrustChoice.ofSecrets(alone).rootCert());
    }

    /** Out of the options of a URL whose others are a secret provider's. */
    @Test
    void theOptionsAreTakenOutAndWhatOnlyLooksLikeOneIsRefused() {
        java.util.Map<String, String> options = new java.util.LinkedHashMap<>();
        options.put("tls-pin", SOME);
        options.put("TLSROOTCERT", " /ca.pem ");
        options.put("provider", "file");
        options.put("token-tlsPin", "of the token's");
        TrustChoice.Choice taken = TrustChoice.take(options, "");
        assertNotNull(taken.pin());
        assertEquals("/ca.pem", taken.rootCert());
        assertEquals(java.util.Set.of("provider", "token-tlsPin"), options.keySet());
        assertNull(TrustChoice.take(options, ""), "nothing left of them");

        options.put("token-tlsPin", SOME);
        assertNotNull(TrustChoice.take(options, "token-").pin());
        assertEquals(java.util.Set.of("provider"), options.keySet());

        for (String[] wrong : new String[][] {{"tlsPins", SOME, "there is no option 'tlsPins'"},
            {"tls", "require", "there is no option 'tls'"}, {"tlsPin", "", "tlsPin is empty"},
            {"tlsRootCert", " ", "tlsRootCert is empty"},
            {"tlsPin", "sha1/x", "sha256/"}}) {
            java.util.Map<String, String> one = new java.util.HashMap<>();
            one.put(wrong[0], wrong[1]);
            String why = assertThrows(IllegalArgumentException.class,
                    () -> TrustChoice.take(one, "")).getMessage();
            assertTrue(why.contains(wrong[2]), why);
        }
        java.util.Map<String, String> without = new java.util.HashMap<>();
        without.put("tlsPin", null);
        assertThrows(IllegalArgumentException.class, () -> TrustChoice.take(without, ""));
        java.util.Map<String, String> twice = new java.util.LinkedHashMap<>();
        twice.put("tlsPin", SOME);
        twice.put("tls-pin", SOME);
        assertTrue(assertThrows(IllegalArgumentException.class, () -> TrustChoice.take(twice, ""))
                .getMessage().contains("given twice"));
        java.util.Map<String, String> both = new java.util.LinkedHashMap<>();
        both.put("tlsRootCert", "/a");
        both.put("tls-root-cert", "/b");
        assertThrows(IllegalArgumentException.class, () -> TrustChoice.take(both, ""));
    }
}
