package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.util.Objects;

/**
 * Takes a key of the KMS to a cloud (<em>bring your own key</em>, {@code
 * kmip_byok_wrap} in C): the KMS wraps it with the public key the cloud gave, in
 * the file that the command line of the cloud imports. The key is never in clear
 * here.
 *
 * <pre>{@code
 * byte[] wrappingKey = Files.readAllBytes(Path.of("WrappingPublicKey.bin"));
 * byte[] wrapped = Byok.wrap(client, "the-key-id", Cloud.AWS, wrappingKey);
 * Files.write(Path.of("EncryptedKeyMaterial.bin"), wrapped);
 * }</pre>
 *
 * <p>docs/byok.md has the commands of each cloud before and after, what a KMS
 * has to support, and what does not work. Since kmipkit_c 1.3.0.
 */
@SuppressWarnings("restricted")
public final class Byok {
    private Byok() {}

    /**
     * For AWS or Google: {@link #wrap(Client, String, Cloud, byte[], String)}
     * without the identifier that only Azure has.
     *
     * @param client the client, its own or one of a pool
     * @param key the <em>Unique Identifier</em> of the key in the KMS
     * @param cloud the cloud
     * @param wrappingKey the public key the cloud gave, in PEM or DER
     * @return the bytes of the file the cloud imports
     * @throws KmipException as the other
     */
    public static byte[] wrap(Client client, String key, Cloud cloud, byte[] wrappingKey) {
        return wrap(client, key, cloud, wrappingKey, null);
    }

    /**
     * {@link #wrap(Client, Id, Cloud, byte[], String)} with the text of the
     * identifier.
     *
     * @param client the client, its own or one of a pool
     * @param key the <em>Unique Identifier</em> of the key in the KMS
     * @param cloud the cloud
     * @param wrappingKey the public key the cloud gave, in PEM or DER
     * @param kekId the identifier of that key in Azure, or {@code null}
     * @return the bytes of the file the cloud imports
     * @throws KmipException as the other
     */
    public static byte[] wrap(Client client, String key, Cloud cloud, byte[] wrappingKey, String kekId) {
        return wrap(client, Id.of(key), cloud, wrappingKey, kekId);
    }

    /**
     * Has the KMS wrap the key for the cloud. What it makes in the KMS for that
     * it destroys at the end, also after an error; the key is not changed.
     *
     * @param client the client, its own or one of a pool
     * @param key the <em>Unique Identifier</em> of the key in the KMS
     * @param cloud the cloud
     * @param wrappingKey the public key the cloud gave, in PEM or DER
     * @param kekId the identifier of that key in Azure ({@code kid}), with its
     *     version; {@code null} for the others
     * @return the bytes of the file the cloud imports
     * @throws KmipException {@link ErrorKind#CONFIGURATION} if the cloud does not
     *     import that key or the wrapping key is not one of it, and nothing was
     *     made; {@link ErrorKind#SERVER} if the KMS refused, and its hint says
     *     what it lacks; {@link ErrorKind#INVALID_RESPONSE} if it did not wrap the
     *     key as it was asked
     */
    public static byte[] wrap(Client client, Id key, Cloud cloud, byte[] wrappingKey, String kekId) {
        Objects.requireNonNull(client, "client");
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(cloud, "cloud");
        Objects.requireNonNull(wrappingKey, "wrappingKey");
        return client.with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment buffer = marshal.sized(Structs.KMIP_BUFFER);
                MemorySegment error = marshal.pointer();
                try {
                    KmipException.check(Native.kmip_byok_wrap(client.pointer(), marshal.cId(key, "key"),
                        cloud.number(), marshal.cBytes(wrappingKey), wrappingKey.length,
                        marshal.cText(kekId, "kekId"), buffer, error), error);
                    return Read.buffer(buffer);
                } finally {
                    Native.kmip_buffer_free(buffer);
                }
            }
        });
    }
}
