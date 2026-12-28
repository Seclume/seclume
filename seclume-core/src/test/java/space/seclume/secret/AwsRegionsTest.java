package space.seclume.secret;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * A region from settings is spliced into a host name, so only something
 * shaped like a region gets there: {@code s3} made the KMS host
 * {@code kms.s3.amazonaws.com}, an S3 bucket's virtual host that the
 * certificate {@code *.s3.amazonaws.com} matches.
 */
class AwsRegionsTest {

    @Test
    void regionalServicesUseThePartitionsDnsSuffix() {
        assertEquals("kms.cn-north-1.amazonaws.com.cn", AwsRegions.host("kms", " cn-north-1 "));
        assertEquals("sts.cn-northwest-1.amazonaws.com.cn", AwsRegions.host("sts", "cn-northwest-1"));
        assertEquals("secretsmanager.eusc-de-east-1.amazonaws.eu",
                AwsRegions.host("secretsmanager", "eusc-de-east-1"));
        assertEquals("sts.us-gov-west-1.amazonaws.com", AwsRegions.host("sts", "us-gov-west-1"));
    }

    @Test
    void regionsOfEveryPartitionPass() {
        for (String region : new String[] {"us-east-1", "eu-central-1", "ap-southeast-3",
                "us-gov-west-1", "cn-north-1", "il-central-1", "us-isob-east-1", "eusc-de-east-1",
                " eu-west-2 "}) {
            assertEquals(region.trim() + "", AwsRegions.checked(region));
        }
        assertEquals("kms.eu-central-1.amazonaws.com", AwsRegions.host("kms", "eu-central-1"));
    }

    @Test
    void anythingThatChoosesAnotherHostIsRefused() {
        for (String region : new String[] {"s3", "s3-website", "x.s3", "eu-central-1.evil.example#",
                "eu-central-1/", "eu-central-1:444", "EU-CENTRAL-1", "", " ", "us-east", "1-us-east"}) {
            assertThrows(IllegalArgumentException.class, () -> AwsRegions.checked(region), region);
        }
        assertThrows(IllegalArgumentException.class, () -> AwsRegions.checked(null));
    }

    @Test
    void theProvidersCheckTheRegionFromSettings() {
        IllegalArgumentException secretsManager = assertThrows(IllegalArgumentException.class,
                () -> new AwsSecretsManagerSecretProvider((SecretProvider) null, "AKIDEXAMPLE",
                        "s3", "db", null, 256));
        assertEquals(true, secretsManager.getMessage().contains("not an AWS region"),
                secretsManager.getMessage());
        IllegalArgumentException kms = assertThrows(IllegalArgumentException.class,
                () -> SecretProviders.of(new java.util.HashMap<>(Map.of(
                        "provider", "kms-decrypt", "kms", "aws-kms", "region", "s3",
                        "key", "alias/k", "ciphertext", "AAAA"))));
        assertEquals(true, kms.getMessage().contains("not an AWS region")
                || kms.getMessage().contains("region is a name like"), kms.getMessage());
        IllegalArgumentException sts = assertThrows(IllegalArgumentException.class,
                () -> AwsInstanceRole.of(Map.of("credentials", "web-identity",
                        "role-arn", "arn:aws:iam::123456789012:role/app",
                        "web-identity-token-file", "/var/run/token", "region", "s3")));
        assertEquals(true, sts.getMessage().contains("not an AWS region"), sts.getMessage());
    }
}
