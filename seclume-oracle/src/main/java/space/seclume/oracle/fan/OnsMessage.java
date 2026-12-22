package space.seclume.oracle.fan;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * One message of Oracle's Notification Service (ONS): a request line
 * ({@code POST /event HTTP/1.1}), header lines {@code Name: value} ending in
 * an empty line, and as many bytes of body as {@code Content-Length} says.
 *
 * <p>Read from the network, so read within limits: a line, the number of
 * headers and the body are bounded, and anything malformed ends the
 * connection rather than being guessed at. The header names are kept as sent.
 */
public record OnsMessage(String path, Map<String, String> headers, byte[] body) {

    /** The longest line taken - ONS lines are a few hundred bytes. */
    static final int MAX_LINE = 8 * 1024;
    /** The most header lines taken in one message. */
    static final int MAX_HEADERS = 128;
    /** The largest body taken - an event's body is well under a kilobyte. */
    static final int MAX_BODY = 64 * 1024;

    public OnsMessage {
        headers = Collections.unmodifiableMap(new LinkedHashMap<>(headers));
        body = body.clone();
    }

    @Override
    public byte[] body() {
        return body.clone();
    }

    /**
     * A header's value: by its name as written, else the first in another
     * case; null if absent.
     */
    public String header(String name) {
        String exact = headers.get(name);
        if (exact != null) {
            return exact;
        }
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (entry.getKey().equalsIgnoreCase(name)) {
                return entry.getValue();
            }
        }
        return null;
    }

    /**
     * The next message, or null at the end of the stream between messages.
     *
     * @throws IOException for a message that is malformed or too large, or a
     *                     stream that ends inside one
     */
    public static OnsMessage read(InputStream in) throws IOException {
        String request = line(in, true);
        if (request == null) {
            return null;
        }
        String[] parts = request.split(" ", -1);
        if (parts.length != 3 || !parts[0].equals("POST") || !parts[1].startsWith("/")
                || !parts[2].startsWith("HTTP/")) {
            throw new IOException("not an ONS message: the request line is not POST /... HTTP/");
        }
        Map<String, String> headers = new LinkedHashMap<>();
        while (true) {
            String line = line(in, false);
            if (line.isEmpty()) {
                break;
            }
            if (headers.size() == MAX_HEADERS) {
                throw new IOException("an ONS message with more than " + MAX_HEADERS
                        + " headers");
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                throw new IOException("an ONS header line without a name");
            }
            String name = line.substring(0, colon).trim();
            String value = line.substring(colon + 1).trim();
            // Two of the same name: which one counts would be a guess, and a
            // guess about Content-Length frames the stream - so that one in
            // any spelling. Names that differ in case are different headers
            // to the ONS: an event has Version (the protocol's) and VERSION
            // (the event's).
            boolean length = name.equalsIgnoreCase("Content-Length");
            for (String known : headers.keySet()) {
                if (known.equals(name) || (length && known.equalsIgnoreCase(name))) {
                    throw new IOException("an ONS message names a header twice");
                }
            }
            headers.put(name, value);
        }
        int length = 0;
        String declared = null;
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (entry.getKey().toLowerCase(Locale.ROOT).equals("content-length")) {
                declared = entry.getValue();
            }
        }
        if (declared != null) {
            if (declared.isEmpty() || declared.length() > 6 || !declared.chars().allMatch(
                    c -> c >= '0' && c <= '9')) {
                throw new IOException("an ONS message whose Content-Length is not a number");
            }
            length = Integer.parseInt(declared);
            if (length > MAX_BODY) {
                throw new IOException("an ONS message with a body of " + length
                        + " bytes, more than " + MAX_BODY);
            }
        }
        byte[] body = in.readNBytes(length);
        if (body.length != length) {
            throw new IOException("the ONS connection ended inside a message");
        }
        return new OnsMessage(parts[1], headers, body);
    }

    /** A line ending in CRLF (or LF), without it; null at the end before any byte if allowed. */
    private static String line(InputStream in, boolean endAllowed) throws IOException {
        byte[] line = new byte[256];
        int length = 0;
        while (true) {
            int b = in.read();
            if (b < 0) {
                if (length == 0 && endAllowed) {
                    return null;
                }
                throw new IOException("the ONS connection ended inside a message");
            }
            if (b == '\n') {
                if (length > 0 && line[length - 1] == '\r') {
                    length--;
                }
                return new String(line, 0, length, StandardCharsets.UTF_8); // seclume-allow: ONS messages carry public cluster state, never a secret
            }
            if (length == MAX_LINE) {
                throw new IOException("an ONS line longer than " + MAX_LINE + " bytes");
            }
            if (length == line.length) {
                line = java.util.Arrays.copyOf(line, Math.min(MAX_LINE, line.length * 2));
            }
            line[length++] = (byte) b;
        }
    }

    /** The message as it goes on the wire. */
    public byte[] encode() {
        StringBuilder text = new StringBuilder("POST ").append(path).append(" HTTP/1.1\r\n");
        boolean length = false;
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            String name = entry.getKey();
            String value = entry.getValue();
            if (!name.chars().allMatch(c -> c > ' ' && c < 127 && c != ':')
                    || value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0) {
                throw new IllegalArgumentException("an ONS header that would break the message");
            }
            length |= name.equalsIgnoreCase("Content-Length");
            text.append(name).append(": ").append(value).append("\r\n");
        }
        if (!length) {
            text.append("Content-Length: ").append(body.length).append("\r\n");
        }
        text.append("\r\n");
        byte[] head = text.toString().getBytes(StandardCharsets.UTF_8); // seclume-allow: ONS messages carry public cluster state, never a secret
        byte[] out = java.util.Arrays.copyOf(head, head.length + body.length);
        System.arraycopy(body, 0, out, head.length, body.length);
        return out;
    }
}
