package space.seclume.internal;

import java.net.URI;
import java.net.URISyntaxException;

/**
 * The URL of a client - {@code amqps://}, {@code tls://}, {@code ldaps://}, {@code smtps://},
 * {@code https://} - read as a {@link URI}, and never quoted.
 *
 * <p>A password in such a URL is refused, by a message that does not repeat it. But the JDK came
 * first: a {@code %}, a {@code ^} or a blank, as passwords have them, and its exception was the
 * whole URL, in the log of an application that did not start. Here it is said what is wrong and
 * in which part of it.
 */
public final class ClientUrl {

    private ClientUrl() {
    }

    /**
     * {@code url} as a URI. One with a {@code #} is refused: what is behind it belongs to no
     * option, and a pin or a CA that stood there was not looked at.
     *
     * @param kind what it is the URL of, for the message: {@code RabbitMQ}
     */
    public static URI of(String url, String kind) {
        if (url == null) {
            throw new IllegalArgumentException("the " + kind + " URL is missing: it is null, and names no server");
        }
        URI uri;
        try {
            uri = new URI(url);
        } catch (URISyntaxException e) {
            // Without the cause: its message is the URL.
            throw new IllegalArgumentException("the " + kind + " URL cannot be read: "
                    + e.getReason() + " - in a value, write such a character as %XX");
        }
        if (uri.getRawFragment() != null) {
            throw new IllegalArgumentException("the " + kind + " URL has a #, and nothing behind it "
                    + "is read - in a value, write %23");
        }
        return uri;
    }

    /** The number an option has, 0 or more, or {@code otherwise} where it is not given. */
    public static int number(String text, int otherwise, String name) {
        if (text == null) {
            return otherwise;
        }
        int value;
        try {
            value = Integer.parseInt(text.trim());
        } catch (NumberFormatException e) {
            value = -1;
        }
        if (value < 0) {
            throw new IllegalArgumentException(name + " is a number of 0 or more, not "
                    + shown(text));
        }
        return value;
    }

    /**
     * What was written for an option that takes one of a few words: quoted if it is a word or a
     * number, and otherwise not. A URL as another vendor writes them has more in that place:
     * {@code provider=file;password=...}.
     */
    public static String shown(String value) {
        return value != null && value.matches("-?[A-Za-z0-9_]{1,20}(-[A-Za-z0-9_]{1,20}){0,3}")
                ? "'" + value + "'" : "what is written there";
    }
}
