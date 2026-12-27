package space.seclume.mail;

import java.io.IOException;

import space.seclume.internal.ServerText;

/**
 * The mail server answered with something other than what the step needed -
 * over SMTP, IMAP or POP3.
 *
 * <p>The message carries the server's reply, the one line that says why a login or a recipient
 * was refused. A credential that a server repeats was taken out of it before (see
 * {@code MailWire}), and its control characters are written as {@code \xNN}: the reason for a
 * refused token comes as base64, and a line break in it began a line of its own in the log.
 */
public class MailException extends IOException {

    private static final long serialVersionUID = 1L;

    private final int replyCode;

    public MailException(int replyCode, String message) {
        super(ServerText.printable(message));
        this.replyCode = replyCode;
    }

    /** SMTP's three-digit reply code; -1 for IMAP and POP3, and when it was not a reply. */
    public int replyCode() {
        return replyCode;
    }
}
