package space.seclume.secret;

import java.util.regex.Pattern;

/**
 * An AWS region as it may stand in a host name - {@code eu-central-1},
 * {@code us-gov-west-1}, {@code eusc-de-east-1} - and nothing else.
 *
 * <p>The region comes from settings, which may come from a URL, and it is
 * spliced into a regional service host. Unchecked, a "region"
 * with a dot in it chose another host under amazonaws.com: {@code s3} made it
 * {@code secretsmanager.s3.amazonaws.com}, a bucket's virtual host that the
 * certificate {@code *.s3.amazonaws.com} matches, and the signed request with
 * its session token went there.
 */
public final class AwsRegions {

    /** Letters, then hyphenated words, then the number: no dot, no slash, no port. */
    private static final Pattern REGION = Pattern.compile("[a-z]{2,8}(-[a-z]+){1,3}-[0-9]{1,2}");

    private AwsRegions() {
    }

    /** {@code region}, trimmed, if it is shaped like one; otherwise refused. */
    public static String checked(String region) {
        String trimmed = region == null ? "" : region.trim();
        if (!REGION.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("not an AWS region: '" + region
                    + "' - expected something like eu-central-1; for another endpoint name "
                    + "it explicitly");
        }
        return trimmed;
    }

    /** Regional service host, including the China and European Sovereign Cloud partitions. */
    public static String host(String service, String region) {
        String name = checked(region);
        String suffix = name.startsWith("cn-") ? "amazonaws.com.cn"
                : name.startsWith("eusc-") ? "amazonaws.eu" : "amazonaws.com";
        return service + "." + name + "." + suffix;
    }
}
