package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.SQLException;

import org.junit.jupiter.api.Test;

/**
 * A URL that says nothing about TLS gets verify-full: the server's
 * certificate and name are checked. Every weaker mode is a word in the URL.
 */
class TlsModeDefaultTest {

    @Test
    void notGivenIsVerifyFull() throws SQLException {
        assertEquals(TlsMode.VERIFY_FULL, TlsMode.of(null));
        assertEquals(TlsMode.VERIFY_FULL, TlsMode.of(""));
    }

    @Test
    void everySpellingStillMeansWhatItSays() throws SQLException {
        assertEquals(TlsMode.OFF, TlsMode.of("off"));
        assertEquals(TlsMode.OFF, TlsMode.of("disable"));
        assertEquals(TlsMode.PREFER, TlsMode.of("prefer"));
        assertEquals(TlsMode.REQUIRE, TlsMode.of("require"));
        assertEquals(TlsMode.VERIFY_FULL, TlsMode.of("verify-full"));
        assertEquals(TlsMode.VERIFY_FULL, TlsMode.of("VERIFY_FULL"));
        assertThrows(SQLException.class, () -> TlsMode.of("maybe"));
    }

    /**
     * tls=true asks for TLS. As prefer it fell back to the clear whenever
     * the server - or whoever stands in front of it - offered none.
     */
    @Test
    void trueIsTheDefaultAndNeverFallsBackToTheClear() throws SQLException {
        assertEquals(TlsMode.VERIFY_FULL, TlsMode.of("true"));
        assertEquals(TlsMode.VERIFY_FULL, TlsMode.of("TRUE"));
        assertEquals(TlsMode.OFF, TlsMode.of("false"));
        assertEquals(TlsMode.PREFER, TlsMode.of("allow"));
    }

    /**
     * verify-ca is said to be verify-full once, when it is given - and none
     * of the other spellings of verify-full says it.
     */
    @Test
    void verifyCaIsSaidOnceAndOnlyForItself() throws SQLException {
        java.util.logging.Logger jul = java.util.logging.Logger.getLogger("space.seclume");
        java.util.List<String> said =
                java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                if (record.getMessage().contains("verify-ca")) {
                    said.add(record.getLevel() + " " + record.getMessage());
                }
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        java.util.logging.Level before = jul.getLevel();
        jul.setLevel(java.util.logging.Level.ALL);
        jul.addHandler(handler);
        TlsMode.VERIFY_CA_SAID.set(false);
        try {
            TlsMode.of("verify-full");
            TlsMode.of("full");
            TlsMode.of("true");
            assertEquals(java.util.List.of(), said, "said for another spelling");
            TlsMode.of("verify-ca");
            assertEquals(1, said.size(), "not said when verify-ca was given: " + said);
            TlsMode.of("VERIFY_CA");
            assertEquals(1, said.size(), "said more than once: " + said);
            assertEquals("INFO seclume: tls=verify-ca is taken as verify-full - the host name "
                    + "is checked as well as the certificate chain", said.get(0));
        } finally {
            jul.removeHandler(handler);
            jul.setLevel(before);
        }
    }

    /** pgjdbc's verify-ca, taken as the stricter verify-full. */
    @Test
    void verifyCaChecksTheHostNameToo() throws SQLException {
        assertEquals(TlsMode.VERIFY_FULL, TlsMode.of("verify-ca"));
        assertEquals(TlsMode.VERIFY_FULL, TlsMode.of("VERIFY_CA"));
    }
}
