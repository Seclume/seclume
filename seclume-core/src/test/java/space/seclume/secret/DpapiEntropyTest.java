package space.seclume.secret;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;

/** What a blob was made with is needed to open it, whatever form it is asked for in. */
class DpapiEntropyTest {

    private static byte[] entropy(DpapiSecretProvider provider) throws Exception {
        Field entropy = DpapiSecretProvider.class.getDeclaredField("entropy");
        entropy.setAccessible(true);
        return (byte[]) entropy.get(provider);
    }

    @Test
    void theRawFormAsksWithTheEntropyToo() throws Exception {
        DpapiSecretProvider salted = new DpapiSecretProvider(Path.of("db.dpapi"), "salt", 64);
        assertArrayEquals("salt".getBytes(StandardCharsets.UTF_16LE), entropy(salted));
        assertArrayEquals(entropy(salted), entropy(salted.raw()));
        assertNull(entropy(new DpapiSecretProvider(Path.of("db.dpapi"), 64).raw()));
    }
}
