import io.github.kmipkit.Client;
import io.github.kmipkit.CryptographicParameters;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.EncodingOption;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.WrappingMethod;
import io.github.kmipkit.types.KeyBlock;
import io.github.kmipkit.types.KeyInformation;
import io.github.kmipkit.types.KeyWrappingData;
import io.github.kmipkit.types.KeyWrappingSpecification;
import io.github.kmipkit.types.SymmetricKey;
import java.util.Arrays;

/**
 * Take a key out of the server safely: wrapped (encrypted) with another key,
 * so that it never travels or rests in the clear.
 *
 * <p>The usual reason is moving a key to another system that holds the same
 * wrapping key, or keeping a backup that is useless without the server.
 */
public final class WrapExport {
    private WrapExport() {}

    /**
     * AES Key Wrap (RFC 3394), the algorithm made for wrapping keys. A server
     * wraps only as the <em>Cryptographic Parameters</em> of the wrapping key
     * say (KMIP 2.1, <em>Key Wrapping Specification</em>), so the key is made
     * with them.
     */
    static CryptographicParameters keyWrap() {
        return new CryptographicParameters()
            .blockCipherMode(BlockCipherMode.NISTKEYWRAP)
            .cryptographicAlgorithm(CryptographicAlgorithm.AES);
    }

    /** How to wrap: encrypt the key bytes with the wrapping key. */
    static Item specification(Id wrappingKey) {
        return new KeyWrappingSpecification()
            .wrappingMethod(WrappingMethod.ENCRYPT)
            .encryptionKeyInformation(new KeyInformation()
                .uniqueIdentifier(wrappingKey)
                .cryptographicParameters(keyWrap()))
            // Wrap the key bytes alone, not a TTLV structure around them: what
            // any other implementation of RFC 3394 unwraps.
            .encodingOption(EncodingOption.NO_ENCODING)
            .item();
    }

    static void example(Client client, Id wrappingKey, Id dataKey) {
        client.activate(wrappingKey).send();
        client.activate(dataKey).send();

        Item wrapped = client.get(dataKey).wrappedWith(specification(wrappingKey)).send().object();
        KeyBlock block = SymmetricKey.of(wrapped).keyBlock();
        byte[] value = block.wrappedKeyValue();
        // The key block says how it was wrapped, for whoever unwraps it.
        KeyWrappingData how = block.keyWrappingData();
        if (value == null || how == null) {
            throw new IllegalStateException("the server returned the key unwrapped");
        }
        // 32 bytes of key become 40: RFC 3394 adds 8 of integrity check.
        System.out.println("the key, wrapped: " + value.length + " bytes");
        System.out.println("wrapping method: " + Common.nameOf(Tag.WRAPPING_METHOD, how.wrappingMethod()));

        // For comparison, the same key in the clear. A server lets a key out
        // like this only if it is extractable and not sensitive; many keys
        // should be neither.
        Item plain = client.get(dataKey).send().object();
        // The bytes of the key, whatever the format the server sent it in.
        byte[] key = client.keyBytes(plain);
        System.out.println("the key, in the clear: " + key.length + " bytes");
        Arrays.fill(key, (byte) 0);
    }

    static void withKeys(Client client) {
        Id wrappingKey = null;
        Id dataKey = null;
        try {
            // The wrapping key: it may wrap and unwrap other keys, nothing else.
            wrappingKey = client.createAesKey(256)
                .name(Common.uniqueName("wrapping"))
                .usage(CryptographicUsageMask.WRAP_KEY | CryptographicUsageMask.UNWRAP_KEY)
                .attribute(keyWrap().item())
                .send().uniqueIdentifier();
            // The key to take out.
            dataKey = Common.createAesKey(client, Common.uniqueName("data"),
                CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT);
            example(client, wrappingKey, dataKey);
        } finally {
            Common.retire(client, dataKey);
            Common.retire(client, wrappingKey);
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(WrapExport::withKeys));
    }
}
