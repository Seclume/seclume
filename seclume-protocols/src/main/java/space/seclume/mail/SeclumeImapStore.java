package space.seclume.mail;

import java.io.IOException;

import jakarta.mail.MessagingException;
import jakarta.mail.Session;
import jakarta.mail.URLName;

import org.eclipse.angus.mail.iap.ProtocolException;
import org.eclipse.angus.mail.imap.IMAPStore;
import org.eclipse.angus.mail.imap.protocol.IMAPProtocol;

/**
 * Reading over IMAP, as Jakarta Mail sees it: Angus Mail's {@link IMAPStore},
 * behind {@code imap} and {@code imaps} in a session made by
 * {@link SeclumeMail#session} - with the login taken out of its hands.
 *
 * <p>Its socket factory is {@link MailSocket}'s, which connects, encrypts and
 * logs in before Angus reads a byte, and greets it with {@code PREAUTH}; Angus
 * then skips its own login. Folders, search, fetching and flags are
 * Angus's own, unchanged - and so are its pooled connections, each of which is
 * logged in the same way when it is opened.
 *
 * <p>Angus insists on a password before it connects at all. It gets a
 * placeholder, which is not a secret and never leaves this JVM: Angus does not
 * send it after PREAUTH. A real password handed to it is refused.
 */
public final class SeclumeImapStore extends IMAPStore {

    public SeclumeImapStore(Session session, URLName url) {
        // Never SSL as far as Angus is concerned: the TLS is seclume's own, inside
        // the socket. Angus doing TLS as well would be TLS over TLS - and JSSE.
        super(session, url, url == null || url.getProtocol() == null ? "imap"
                : url.getProtocol(), false);
    }

    @Override
    protected synchronized boolean protocolConnect(String host, int port, String user,
            String password) throws MessagingException {
        SeclumeMail.refusePassword(password);
        MailSettings settings = SeclumeMail.settings(session, name);
        SeclumeMail.refuseOther(settings, host, port, user);
        SeclumeMail.refuseAuthorization(session, name);
        return super.protocolConnect(settings.host, settings.port, settings.user,
                SeclumeMail.PLACEHOLDER);
    }

    /**
     * A connection for the store or one of its folders, logged in - and with what Angus does at
     * the end of its own login, which it leaves out after PREAUTH: act for another user
     * ({@code proxyauth.user} - without it the caller read the login's own mailbox and was told
     * nothing), compress, and take mailbox names in UTF-8 where the server does.
     */
    @Override
    protected IMAPProtocol newIMAPProtocol(String host, int port)
            throws IOException, ProtocolException {
        IMAPProtocol connection = super.newIMAPProtocol(host, port);
        try {
            if (getProxyAuthUser() != null) {
                connection.proxyauth(getProxyAuthUser());
            }
            if (Boolean.parseBoolean(String.valueOf(session.getProperties().get(
                    "mail." + name + ".compress.enable")))
                    && connection.hasCapability("COMPRESS=DEFLATE")) {
                connection.compress();
            }
            if (connection.hasCapability("ENABLE") && (connection.hasCapability("UTF8=ACCEPT")
                    || connection.hasCapability("UTF8=ONLY"))) {
                connection.enable("UTF8=ACCEPT");
            }
            return connection;
        } catch (ProtocolException | RuntimeException refused) {
            connection.disconnect();
            throw refused;
        }
    }
}
