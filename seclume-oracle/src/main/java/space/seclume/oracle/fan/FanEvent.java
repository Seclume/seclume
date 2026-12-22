package space.seclume.oracle.fan;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * A Fast Application Notification event: the body of an ONS message of type
 * {@code database/event/...}, {@code VERSION=1.0 event_type=SERVICEMEMBER
 * service=... instance=... database=... host=... status=down reason=...
 * timestamp=2026-12-22 13:00:00 ...} - names and values separated by spaces,
 * where a word without {@code =} belongs to the value before it (the time of
 * the timestamp).
 *
 * @param eventType the ONS message's type, {@code database/event/service} and so on
 * @param fields    the body's names, lower case, and their values as sent
 */
public record FanEvent(String eventType, Map<String, String> fields) {

    /** The most fields taken from one body. */
    static final int MAX_FIELDS = 64;

    public FanEvent {
        fields = Collections.unmodifiableMap(new LinkedHashMap<>(fields));
    }

    /** {@code event_type}: SERVICE, SERVICEMEMBER, DATABASE, INSTANCE, NODE, ... */
    public String kind() {
        return field("event_type");
    }

    public String service() {
        return field("service");
    }

    public String database() {
        return field("database");
    }

    public String instance() {
        return field("instance");
    }

    public String host() {
        return field("host");
    }

    /** {@code status}: up, down, nodedown, not_restarting, ... */
    public String status() {
        return field("status");
    }

    public String reason() {
        return field("reason");
    }

    /** A field by its name, any case; null if absent or empty. */
    public String field(String name) {
        String value = fields.get(name.toLowerCase(Locale.ROOT));
        return value == null || value.isEmpty() ? null : value;
    }

    /**
     * Whether what this event says is that something stopped serving: a
     * service member, an instance, a database or a node is down.
     */
    public boolean isDown() {
        String status = status();
        return status != null && (status.equalsIgnoreCase("down")
                || status.equalsIgnoreCase("nodedown"));
    }

    /** The event in a message's body, or null for a body that is no FAN event. */
    public static FanEvent parse(String eventType, byte[] body) {
        if (eventType == null || !eventType.startsWith("database/event/")) {
            return null;
        }
        String text = new String(body, StandardCharsets.UTF_8).trim(); // seclume-allow: ONS messages carry public cluster state, never a secret
        Map<String, String> fields = new LinkedHashMap<>();
        String last = null;
        for (String word : text.split("[ \\t\\r\\n]+")) {
            if (word.isEmpty()) {
                continue;
            }
            int equals = word.indexOf('=');
            if (equals <= 0) {
                if (last != null) {
                    fields.put(last, fields.get(last) + " " + word);
                }
                continue;
            }
            String name = word.substring(0, equals).toLowerCase(Locale.ROOT);
            if (!name.chars().allMatch(c -> (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '_' || c == '-' || c == '.')) {
                return null;
            }
            if (fields.containsKey(name)) {
                // A field twice: the event says two things, and which one to
                // act on would be a guess.
                return null;
            }
            if (fields.size() == MAX_FIELDS) {
                return null;
            }
            fields.put(name, word.substring(equals + 1));
            last = name;
        }
        if (!fields.containsKey("version")) {
            return null;
        }
        return new FanEvent(eventType, fields);
    }
}
