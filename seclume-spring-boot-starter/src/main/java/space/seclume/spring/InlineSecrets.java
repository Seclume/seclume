package space.seclume.spring;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

/**
 * Spring Boot's own settings that carry a password, refused while seclume
 * configures the same client: the password would be a {@code String} in the
 * {@code Environment} for as long as the application runs - in every heap
 * dump, and in the Actuator's {@code /env} - and it would not even be used.
 */
final class InlineSecrets {

    /**
     * {@code scheme://user:password@...} - a password in a connection URI; and without the scheme,
     * as {@code spring.rabbitmq.addresses} takes it, for each of several.
     */
    private static final Pattern PASSWORD_IN_URI =
            Pattern.compile("(?:^|,\\s*|://)[^/@?#,:]*:[^/@?#]*@");

    private InlineSecrets() {
    }

    /**
     * @param setting   seclume's setting that is on, for the message
     * @param passwords Spring's password settings
     * @param uris      Spring's URI settings, refused only with a password in them
     */
    static void refuse(Environment environment, String setting, String[] passwords,
                       String... uris) {
        for (String key : passwords) {
            if (environment.containsProperty(key)) {
                throw new IllegalStateException(key + " is set, and " + setting + " as well. "
                        + "The password would be a String in the Environment for as long as "
                        + "the application runs, and it is not used: seclume logs in with the "
                        + "secret the URL names (provider=...). Remove " + key);
            }
        }
        for (String key : uris) {
            // A list in YAML has no property of the name itself; and one that is a single text
            // is looked at whole too, since a password may have a comma in it.
            List<String> given = new ArrayList<>(Binder.get(environment)
                    .bind(key, Bindable.listOf(String.class)).orElse(List.of()));
            String whole = environment.getProperty(key);
            if (whole != null) {
                given.add(whole);
            }
            if (given.stream().anyMatch(InlineSecrets::withPassword)) {
                throw new IllegalStateException(key + " carries a password, and " + setting
                        + " is set as well. That password is a String in the Environment, and "
                        + "it is not used. Remove " + key);
            }
        }
    }

    /** Whether a password stands in {@code uri}, ahead of its options: one of those may have an @ too. */
    static boolean withPassword(String uri) {
        int question = uri.indexOf('?');
        return PASSWORD_IN_URI.matcher(question < 0 ? uri : uri.substring(0, question)).find();
    }
}
