import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.LocateResponse;
import io.github.kmipkit.Structures;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.SecretDataType;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * A setting of a program that comes from the KMS: the configuration has the
 * name of the secret ({@code name=database-password}) and the program reads its
 * value once, when it starts. If it cannot be read, the program does not start.
 *
 * <p>Copy {@code secret}. The rest registers a secret to read, and destroys it at
 * the end. docs/config-secrets.md says what to look after.
 */
public final class ConfigSecret {
    private ConfigSecret() {}

    /**
     * The text of the secret that {@code reference} names: {@code name=NAME}, or a
     * Unique Identifier. It fails if there is not exactly one, if it was revoked, if
     * its state cannot be read, if it is empty or if it is not text; no error has the
     * value.
     */
    static String secret(Client client, String reference) {
        byte[] value;
        try {
            Id id = Id.of(reference);
            if (reference.startsWith("name=")) {
                LocateResponse located = client.locate().name(reference.substring("name=".length())).send();
                List<Id> found = located.uniqueIdentifiers();
                int count = found == null ? 0 : found.size();
                // A server may give the first alone, and say how many there are.
                if (count == 1 && located.locatedItems() != null) {
                    count = Math.max(count, located.locatedItems());
                }
                if (count != 1) {
                    throw new IllegalStateException(reference + ": the KMS has " + count + " objects with that name");
                }
                id = found.get(0);
            }
            var read = client.getAttributes(id).attribute(Tag.STATE).send();
            // Set apart, and not an error, with UnreadableAttributes.KEEP or a profile that has it.
            if (read.unreadAttributes().stream().anyMatch(item -> item.tag() == Tag.STATE)) {
                throw new IllegalStateException(reference + ": its state cannot be read");
            }
            Attributes attributes = read.attributes();
            Item said = attributes == null ? null : attributes.first(Tag.STATE);
            Integer state = said == null ? null : said.enumerationValue();
            if (state != null && state != State.PRE_ACTIVE && state != State.ACTIVE) {
                throw new IllegalStateException(reference + ": it was revoked or destroyed");
            }
            Item object = client.get(id).send().object();
            if (object.tag() != Tag.SECRET_DATA) {
                throw new IllegalStateException(reference + ": it is not a Secret Data");
            }
            value = client.keyBytes(object);
        } catch (KmipException failure) {
            throw new IllegalStateException(reference + ": " + failure.getMessage(), failure);
        }
        if (value.length == 0) {
            throw new IllegalStateException(reference + ": it is empty");
        }
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(value)).toString();
        } catch (CharacterCodingException failure) {
            throw new IllegalStateException(reference + ": it is not text in UTF-8", failure);
        } finally {
            Arrays.fill(value, (byte) 0);
        }
    }

    private static void example(Client client) {
        String name = Common.uniqueName("database-password");
        byte[] password = "correct horse".getBytes(StandardCharsets.UTF_8);
        String registered = client.register(Structures.secretData(SecretDataType.PASSWORD,
            Structures.keyBlock(KeyFormatType.OPAQUE, password))).name(name).send().uniqueIdentifier().text();
        try {
            System.out.println("a password of " + secret(client, "name=" + name).length() + " characters");
            String missing = "name=" + name + "-of-another-program";
            try {
                secret(client, missing);
            } catch (IllegalStateException failure) {
                System.out.println("without the secret, the program would not start");
                return;
            }
            throw new AssertionError("a secret that is not there was read");
        } finally {
            Common.retire(client, registered);
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(ConfigSecret::example));
    }
}
