package space.seclume.mail;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** What a mail URL means, and the ones refused before anything connects. */
class MailSettingsTest {

    private static final String SECRET = "&provider=file&path=/run/secrets/smtp";

    @Test
    void defaults() {
        MailSettings submission = MailSettings.of("smtp://mail.example.com?user=r" + SECRET);
        assertEquals(587, submission.port);
        assertTrue(submission.startTls);
        assertFalse(submission.implicitTls);
        assertEquals(MailSettings.Auth.BEST, submission.auth);

        MailSettings implicit = MailSettings.of("smtps://mail.example.com?user=r" + SECRET);
        assertEquals(465, implicit.port);
        assertTrue(implicit.implicitTls);
        assertFalse(implicit.startTls);

        MailSettings relay = MailSettings.of("smtp://relay:25?tls=none");
        assertEquals(MailSettings.Auth.NONE, relay.auth);
        assertFalse(relay.startTls);
        assertEquals(null, relay.secret, "no login, no provider");
    }

    /** A pin on a connection without TLS checks nobody, and was taken without a word. */
    @Test
    void aPinWithoutTlsIsRefused() {
        for (String trust : new String[] {"tlsPin=sha256/" + "A".repeat(43) + "=",
            "tlsRootCert=/ca.pem"}) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> MailSettings.of("smtp://relay:25?tls=none&" + trust));
            assertTrue(refused.getMessage().contains("nobody to check"), refused.getMessage());
            assertTrue(MailSettings.of("smtp://relay:25?" + trust).startTls);
        }
    }

    @Test
    void whatNobodyReadsIsRefused() {
        for (String wrong : new String[] {"smtp://relay:25?tls=none&timout=5",
            "smtp://relay:25?tls=none&provider=file&path=/p", "smtps://mail?user=r&tlsPin" + SECRET,
            "smtps://mail?user=r&ehlo=a&ehlo=b" + SECRET, "imaps://mail?user=r&tmeout=5" + SECRET}) {
            assertThrows(IllegalArgumentException.class, () -> MailSettings.of(wrong), wrong);
        }
        assertEquals("inbox+orders@example.com", MailSettings.of(
                "imaps://mail?user=inbox+orders@example.com" + SECRET).user);
    }

    @Test
    void aPasswordInTheUrlIsRefused() {
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> MailSettings.of("smtp://reports:hunter2@mail.example.com"));
        assertFalse(refused.getMessage().contains("hunter2"), refused.getMessage());
    }

    @Test
    void aLoginIsNeverSentInTheClear() {
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> MailSettings.of("smtp://mail.example.com?tls=none&user=r" + SECRET));
        assertTrue(refused.getMessage().contains("never sent"), refused.getMessage());
    }

    @Test
    void nonsenseIsRefused() {
        assertThrows(IllegalArgumentException.class,
                () -> MailSettings.of("http://mail.example.com"));
        assertThrows(IllegalArgumentException.class,
                () -> MailSettings.of("smtps://mail.example.com?tls=none"));
        assertThrows(IllegalArgumentException.class,
                () -> MailSettings.of("smtp://mail.example.com?user=r&auth=cram-md5" + SECRET));
        assertThrows(IllegalArgumentException.class,
                () -> MailSettings.of("smtp://mail.example.com?auth=plain" + SECRET));
        assertThrows(IllegalArgumentException.class,
                () -> MailSettings.of("smtp://mail.example.com?user=r"),
                "a login without a secret provider");
    }

    @Test
    void imapAndPop3TakeTheirPortsAndNeedALogin() {
        MailSettings imap = MailSettings.of("imap://mail.example.com?user=r" + SECRET);
        assertEquals(MailSettings.Protocol.IMAP, imap.protocol);
        assertEquals(143, imap.port);
        assertTrue(imap.startTls);
        assertEquals(993, MailSettings.of("imaps://mail.example.com?user=r" + SECRET).port);
        assertEquals(110, MailSettings.of("pop3://mail.example.com?user=r" + SECRET).port);
        MailSettings pop3s = MailSettings.of("pop3s://mail.example.com?user=r" + SECRET);
        assertEquals(995, pop3s.port);
        assertEquals("pop3s", pop3s.scheme());

        IllegalArgumentException noLogin = assertThrows(IllegalArgumentException.class,
                () -> MailSettings.of("imaps://mail.example.com"));
        assertTrue(noLogin.getMessage().contains("read with a login"), noLogin.getMessage());
        assertThrows(IllegalArgumentException.class,
                () -> MailSettings.of("pop3://mail.example.com?tls=none&user=r" + SECRET));
    }

    @Test
    void aUserNameCannotCarryACommand() {
        assertThrows(IllegalArgumentException.class, () -> MailSettings.of(
                "pop3s://mail.example.com?user=r%0D%0ADELE%201" + SECRET));
    }

    /**
     * The session carries this host's name for Jakarta Mail's default sender
     * and Message-IDs, so that it does not look it up again for each - unless
     * the caller set a host or a sender, which stay theirs.
     */
    @Test
    void theSessionCarriesTheHostNameUnlessTheCallerChoseOne() {
        String url = "smtp://smtp.example.com?auth=none";
        String canonical = MailSettings.canonicalHostName();
        org.junit.jupiter.api.Assumptions.assumeTrue(canonical != null, "no local host name");
        assertEquals(canonical, SeclumeMail.session(url).getProperty("mail.host"));

        java.util.Properties chosen = new java.util.Properties();
        chosen.setProperty("mail.host", "relay.example.com");
        assertEquals("relay.example.com",
                SeclumeMail.session(chosen, url).getProperty("mail.host"));

        java.util.Properties sender = new java.util.Properties();
        sender.setProperty("mail.from", "reports@example.com");
        assertEquals(null, SeclumeMail.session(sender, url).getProperty("mail.host"));
    }

    @Test
    void xoauth2IsOnlyChosenByName() {
        assertEquals(MailSettings.Auth.XOAUTH2, MailSettings.of(
                "smtps://smtp.office365.com?user=r@example.com&auth=xoauth2" + SECRET).auth);
    }

    @Test
    void anEhloNameIsOneWordOfPrintableAscii() {
        String base = "smtp://mail.example.com?user=a&provider=file&path=/x&ehlo=";
        assertEquals("client.example.com", MailSettings.of(base + "client.example.com").ehloName);
        assertEquals("[192.0.2.1]", MailSettings.of(base + "%5B192.0.2.1%5D").ehloName);
        for (String bad : new String[] {"a%0D%0AMAIL%20FROM:x", "a%20b", "", "h%C3%A9", "a%00"}) {
            assertThrows(IllegalArgumentException.class, () -> MailSettings.of(base + bad), bad);
        }
    }
}
