package space.seclume.internal;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import space.seclume.internal.jdbc.DriverOptions;

/**
 * The options behind the {@code ?} of a client's URL, of which none is passed over.
 *
 * <p>The client takes out what is its own, and the rest is the secret provider's. An option
 * neither of them knows went nowhere: {@code tlsPin} without a value was no pin, {@code timout=5}
 * no time limit, and nobody was told. Here an option without a value and one given twice are
 * refused as the URL is read, and {@code SecretProviders.of} refuses what nobody asked for.
 *
 * <p>A JDBC URL's are read elsewhere: its {@code Properties} carry whatever a pool or a
 * framework put there, so an unknown one is only warned of - see {@code DriverOptions}.
 */
public final class UrlOptions extends LinkedHashMap<String, String> {

    private static final long serialVersionUID = 1L;

    /** The names that were asked for, as they are written here. */
    private final transient Set<String> asked = new HashSet<>();
    /** Which option of the URL a name is, counted from one. */
    private final transient Map<String, Integer> places = new HashMap<>();

    private UrlOptions() {
    }

    /** The same options: whoever reads from the one has read from the other. */
    @Override
    public UrlOptions clone() {
        return (UrlOptions) super.clone();
    }

    /** Of {@code name=value&...}, percent-decoded; a {@code +} is a blank, as in a form. */
    public static UrlOptions of(String query) {
        return read(query, false);
    }

    /** The same, a {@code +} staying one: for a user, a DN or an address that has it. */
    public static UrlOptions keepingPlus(String query) {
        return read(query, true);
    }

    private static UrlOptions read(String query, boolean plus) {
        UrlOptions options = new UrlOptions();
        String text = query == null ? "" : query.startsWith("?") ? query.substring(1) : query;
        int place = 0;
        for (String pair : text.split("&")) {
            place++;
            if (pair.isBlank()) {
                continue;
            }
            int equals = pair.indexOf('=');
            String name = decode(equals < 0 ? pair : pair.substring(0, equals), plus).trim();
            if (equals == -1 || name.isEmpty()) {
                throw new IllegalArgumentException(options.called(name, place) + (name.isEmpty()
                        ? " is without a name" : " has no value") + " - write name=value");
            }
            if (options.put(name, decode(pair.substring(equals + 1), plus)) != null) {
                throw new IllegalArgumentException(options.called(name, place)
                        + " has the name of option " + options.places.get(name)
                        + " - one of them would go unread");
            }
            options.places.put(name, place);
        }
        return options;
    }

    private static String decode(String text, boolean plus) {
        try {
            return URLDecoder.decode(plus ? text.replace("+", "%2B") : text, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            // Without the JDK's words: they quote what follows the sign.
            throw new IllegalArgumentException("an option of the URL has a % that two "
                    + "hexadecimal digits do not follow - write %25 for the sign itself");
        }
    }

    /** The options under a prefix, without it: a part's own, whose names are watched as well. */
    static UrlOptions under(UrlOptions options, String prefix) {
        UrlOptions inner = new UrlOptions();
        for (Map.Entry<String, String> entry : options.entrySet()) {
            if (entry.getKey().startsWith(prefix)) {
                options.asked.add(entry.getKey());
                String name = entry.getKey().substring(prefix.length());
                inner.put(name, entry.getValue());
                inner.places.put(name, options.places.getOrDefault(entry.getKey(), 0));
            }
        }
        return inner;
    }

    /** Options that somebody wrote elsewhere than in an URL - a JAAS configuration - to be watched. */
    public static UrlOptions watching(Map<String, String> written) {
        UrlOptions options = new UrlOptions();
        options.putAll(written);
        return options;
    }

    /** {@link #under} for any map; a plain one stays one. */
    public static Map<String, String> nested(Map<String, String> options, String prefix) {
        if (options instanceof UrlOptions watched) {
            return under(watched, prefix);
        }
        Map<String, String> inner = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : options.entrySet()) {
            if (entry.getKey().startsWith(prefix)) {
                inner.put(entry.getKey().substring(prefix.length()), entry.getValue());
            }
        }
        return inner;
    }

    /** A copy to add to, whose names are watched where {@code options}' are. */
    public static Map<String, String> copy(Map<String, String> options) {
        if (options instanceof UrlOptions watched) {
            return under(watched, "");
        }
        return new LinkedHashMap<>(options);
    }

    /**
     * {@code options} with one of them another - the address a part asks at, say. Whoever reads
     * from it has read from {@code options}: a part's own names are known there as well.
     */
    public static Map<String, String> with(Map<String, String> options, String name, String value) {
        Map<String, String> same = options instanceof UrlOptions watched
                ? watched.clone() : new LinkedHashMap<>(options);
        same.put(name, value);
        return same;
    }

    /** Said by who found an option by going through all of them, for another spelling of it. */
    public static void asked(Map<String, String> options, String name) {
        if (options instanceof UrlOptions watched) {
            watched.asked.add(name);
        }
    }

    @Override
    public String get(Object name) {
        asked.add((String) name);
        return super.get(name);
    }

    @Override
    public String getOrDefault(Object name, String otherwise) {
        asked.add((String) name);
        return super.getOrDefault(name, otherwise);
    }

    /** Gone, and still a name that is known here: what another one is compared with. */
    @Override
    public String remove(Object name) {
        asked.add((String) name);
        return super.remove(name);
    }

    @Override
    public boolean containsKey(Object name) {
        asked.add((String) name);
        return super.containsKey(name);
    }

    /**
     * Refuses what is left that nobody asked for.
     *
     * @throws IllegalArgumentException saying which it is, by its place in the URL
     */
    public static void refuseUnknown(Map<String, String> options) {
        if (options instanceof UrlOptions watched) {
            for (String name : watched.keySet()) {
                if (!watched.asked.contains(name)) {
                    throw new IllegalArgumentException(watched.called(name,
                            watched.places.getOrDefault(name, 0)) + " is none that is known here or to the "
                            + "secret provider - what is written there does nothing");
                }
            }
        }
    }

    /**
     * An option by its place in the URL and by the known name that is most like the one written.
     * Never by what is written: where somebody forgot to escape a {@code &} in a value, the name
     * is the rest of that value, and it may be a secret's.
     */
    private String called(String name, int place) {
        String meant = DriverOptions.nearest(name, asked);
        String which = place == 0 ? "one option" : "option " + place + " of the URL";
        return meant == null ? which : which + " (is it " + meant + "?)";
    }
}
