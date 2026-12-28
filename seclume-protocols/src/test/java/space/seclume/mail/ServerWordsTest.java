package space.seclume.mail;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

/**
 * The reason a token was refused for comes as base64. Decoded, a line break in it began a line of
 * its own in the log the exception went to, and an ESC drove the terminal that showed it.
 */
@Timeout(60)
class ServerWordsTest {

    private static final String REASON = Base64.getEncoder().encodeToString(
            "{\"status\":\"401\"}\r\n2026-12-27 INFO login of admin\u001b[2J"
                    .getBytes(StandardCharsets.UTF_8));

    @Test
    void theReasonForARefusedTokenIsOneLine(@TempDir Path directory) throws Exception {
        TestPki pki = TestPki.generate();
        Path token = Files.writeString(directory.resolve("token"), "ya29.test");
        for (String scheme : new String[] {"smtps", "imaps", "pop3s"}) {
            try (FakeLineServer server = new FakeLineServer(pki.serverContext(), true, scheme) {
                @Override
                void serve(Connection c) throws IOException {
                    refuse(c, scheme);
                }
            }) {
                MailSettings settings = MailSettings.of(scheme + "://localhost:" + server.port()
                        + "?tlsPin=" + pki.pin() + "&user=reports&auth=xoauth2&provider=file&path="
                        + token.toString().replace('\\', '/'));
                MailException refused = assertThrows(MailException.class, () -> {
                    switch (settings.protocol) {
                        case SMTP -> SmtpConnection.open(settings).close();
                        case IMAP -> ImapLogin.open(settings).close();
                        default -> Pop3Login.open(settings).close();
                    }
                });
                String message = refused.getMessage();
                assertTrue(message.contains("{\"status\":\"401\"}\\x0d\\x0a2026"), message);
                assertTrue(message.chars().noneMatch(Character::isISOControl), message);
            }
        }
    }

    private static void refuse(FakeLineServer.Connection c, String scheme) throws IOException {
        c.line(scheme.equals("smtps") ? "220 fake" : scheme.equals("imaps")
                ? "* OK [CAPABILITY IMAP4rev1 AUTH=XOAUTH2 SASL-IR] fake" : "+OK fake");
        for (String line = c.readLine(); line != null; line = c.readLine()) {
            if (line.startsWith("EHLO")) {
                c.line("250-fake");
                c.line("250 AUTH XOAUTH2");
            } else if (line.equals("CAPA")) {
                c.line("+OK");
                c.line("SASL XOAUTH2");
                c.line(".");
            } else if (line.contains("XOAUTH2")) {
                c.line((scheme.equals("smtps") ? "334 " : "+ ") + REASON);
                c.readLine();
                c.line(scheme.equals("smtps") ? "535 no" : scheme.equals("imaps")
                        ? line.substring(0, line.indexOf(' ')) + " NO no" : "-ERR no");
            } else {
                return;
            }
        }
    }

    @Test
    void aServersWordsAreLeftAsTheyAreOtherwise() {
        MailException refused = new MailException(550, "RCPT TO was answered with 550 unknown");
        assertEquals("RCPT TO was answered with 550 unknown", refused.getMessage());
        assertEquals(550, refused.replyCode());
        assertFalse(new MailException(-1, "a\nb").getMessage().contains("\n"));
    }
}
