package space.seclume.jwt;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * The header or the claims of a token, read as strictly as a verifier has to: the whole of it is
 * one JSON object, and no object in it has a name twice.
 *
 * <p>What a verifier reads otherwise than the application behind it does is a hole between the
 * two. A name was looked for as it is mostly written, so {@code "cr\\u0069t"} was not the critical
 * header it is, and {@code "\\u0065xp"} no expiry; of two {@code exp} the first counted here and
 * the last in most JSON parsers; and what followed the object was handed on unread.
 *
 * <p>Only the outermost names are kept: the claims this library looks at are there.
 */
final class TokenJson {

    private static final int DEEPEST = 200;
    /** For a value that is neither text nor a whole number. */
    private static final Object OTHER = new Object();

    private final String text;
    private int at;
    private final Map<String, Object> top = new HashMap<>();

    private TokenJson(String text) {
        this.text = text;
    }

    /**
     * Reads one part of a token.
     *
     * @throws InvalidTokenException when it is anything but one JSON object
     */
    static TokenJson read(byte[] part) { // seclume-allow: a token's header or claims - public
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(part)).toString();
        } catch (CharacterCodingException e) {
            throw new InvalidTokenException("a part of the token is not UTF-8", e);
        }
        TokenJson json = new TokenJson(text);
        json.blank();
        if (json.peek() != '{') {
            throw json.wrong("it is no object");
        }
        json.object(1, json.top);
        json.blank();
        if (json.at < text.length()) {
            throw json.wrong("something follows the object");
        }
        return json;
    }

    boolean has(String name) {
        return top.containsKey(name);
    }

    /** The text under {@code name}, or null when there is no such name. */
    String text(String name) {
        Object value = top.get(name);
        if (value != null && !(value instanceof String)) {
            throw new InvalidTokenException(name + " is not a string");
        }
        return (String) value;
    }

    /** The whole number under {@code name}, or null when there is no such name. */
    Long number(String name) {
        Object value = top.get(name);
        if (value != null && !(value instanceof Long)) {
            throw new InvalidTokenException(name + " is not a whole number");
        }
        return (Long) value;
    }

    private InvalidTokenException wrong(String why) {
        return new InvalidTokenException("a part of the token is not a JSON object that can be "
                + "read through: " + why + " (character " + at + ")");
    }

    /** The next character, or 0 at the end; a 0 in the text is no JSON anywhere either. */
    private char peek() {
        return at < text.length() ? text.charAt(at) : 0;
    }

    private void blank() {
        while (peek() == ' ' || peek() == '\t' || peek() == '\n' || peek() == '\r') {
            at++;
        }
    }

    private Object value(int depth) {
        if (depth > DEEPEST) {
            throw wrong("it is nested too deep");
        }
        char c = peek();
        switch (c) {
            case '"' -> {
                return string();
            }
            case '{' -> object(depth + 1, null);
            case '[' -> array(depth + 1);
            case 't' -> word("true");
            case 'f' -> word("false");
            case 'n' -> word("null");
            default -> {
                return number();
            }
        }
        return OTHER;
    }

    /** From its brace to behind the closing one; {@code kept} takes the members, or is null. */
    private void object(int depth, Map<String, Object> kept) {
        Set<String> names = new HashSet<>();
        at++;
        blank();
        if (peek() == '}') {
            at++;
            return;
        }
        while (true) {
            blank();
            if (peek() != '"') {
                throw wrong("a name is missing");
            }
            String name = string();
            if (!names.add(name)) {
                throw wrong("a name is there twice");
            }
            blank();
            if (peek() != ':') {
                throw wrong("a colon is missing");
            }
            at++;
            blank();
            Object value = value(depth);
            if (kept != null) {
                kept.put(name, value);
            }
            blank();
            char next = peek();
            if (next != ',' && next != '}') {
                throw wrong("a comma or the end of an object is missing");
            }
            at++;
            if (next == '}') {
                return;
            }
        }
    }

    private void array(int depth) {
        at++;
        blank();
        if (peek() == ']') {
            at++;
            return;
        }
        while (true) {
            blank();
            value(depth);
            blank();
            char next = peek();
            if (next != ',' && next != ']') {
                throw wrong("a comma or the end of a list is missing");
            }
            at++;
            if (next == ']') {
                return;
            }
        }
    }

    private void word(String word) {
        if (!text.startsWith(word, at)) {
            throw wrong("an unknown word");
        }
        at += word.length();
    }

    private Object number() {
        int from = at;
        if (peek() == '-') {
            at++;
        }
        int first = at;
        digits();
        if (text.charAt(first) == '0' && at > first + 1) {
            throw wrong("a number with a leading zero");
        }
        boolean whole = true;
        if (peek() == '.') {
            whole = false;
            at++;
            digits();
        }
        if (peek() == 'e' || peek() == 'E') {
            whole = false;
            at++;
            if (peek() == '+' || peek() == '-') {
                at++;
            }
            digits();
        }
        if (!whole) {
            return OTHER;
        }
        try {
            return Long.parseLong(text, from, at, 10);
        } catch (NumberFormatException tooLong) {
            return OTHER;
        }
    }

    private void digits() {
        int from = at;
        while (peek() >= '0' && peek() <= '9') {
            at++;
        }
        if (at == from) {
            throw wrong("a value is missing");
        }
    }

    /** From its quote to behind the closing one, with its escapes resolved. */
    private String string() {
        int from = ++at;
        StringBuilder resolved = null; // seclume-allow: a name or a claim of a token - public
        while (true) {
            char c = peek();
            if (c < 0x20) {
                throw wrong("a string without an end, or a control character in one");
            }
            at++;
            if (c == '"') {
                return resolved == null ? text.substring(from, at - 1) : resolved.toString();
            }
            if (c == '\\') {
                if (resolved == null) {
                    resolved = new StringBuilder(text.substring(from, at - 1)); // seclume-allow: the same
                }
                resolved.append(escaped());
            } else if (resolved != null) {
                resolved.append(c);
            }
        }
    }

    private char escaped() {
        char c = peek();
        at++;
        return switch (c) {
            case '"', '\\', '/' -> c;
            case 'b' -> '\b';
            case 'f' -> '\f';
            case 'n' -> '\n';
            case 'r' -> '\r';
            case 't' -> '\t';
            case 'u' -> {
                int code = 0;
                for (int i = 0; i < 4; i++) {
                    int digit = peek() < 128 ? Character.digit(peek(), 16) : -1;
                    if (digit < 0) {
                        throw wrong("an escape that is none");
                    }
                    code = code << 4 | digit;
                    at++;
                }
                yield (char) code;
            }
            default -> throw wrong("an escape that is none");
        };
    }
}
