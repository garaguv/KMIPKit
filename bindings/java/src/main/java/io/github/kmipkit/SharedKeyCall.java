package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.util.Objects;

/**
 * An AES key that two sides have from a KEM: what
 * {@link Client#encapsulateAesKey(Id, int, byte[])},
 * {@link Client#decapsulateAesKey(Id, byte[], int, byte[])} and those of
 * {@link AsyncPool} return. KMIP 3.0. A convenience of this library over
 * <em>Encapsulate</em>, <em>Decapsulate</em> and <em>Derive Key</em> with HKDF, not an
 * operation of KMIP.
 *
 * <p>One side makes a secret for the holder of an ML-KEM private key, and derives from it
 * an AES key that stays in the server. The other makes the same key from
 * {@link SharedKey#encapsulated()} and the same information: bytes that say what the key is
 * for, not empty, and no secret.
 *
 * <p><b>Nothing says who the other side is.</b> Anyone with the public key can do this, and
 * bytes that were changed on the way give another key and no error (FIPS 203): it is seen
 * when the first message does not open. The pair needs the usage <em>Key Agreement</em>.
 * <b>It was only tried on test servers.</b>
 *
 * <pre>{@code
 * SharedKey sent = client.encapsulateAesKey(theirPublicKey, 256, information).send();
 * // Send them sent.encapsulated(), and what sent.key() encrypts.
 * }</pre>
 *
 * <p>The secret and the key are made <em>Sensitive</em> and not <em>Extractable</em>, and if
 * the server does not say so of either it is an error, and both are destroyed. The secret is
 * destroyed at the end. A failure after the first request says in
 * {@link KmipException#values()} that it was interrupted, and in {@link ErrorValues#left()}
 * what could not be destroyed. If the key is good and the secret could not be destroyed, it
 * is no error: it is in {@link SharedKey#left()}.
 *
 * <p>It does nothing until it is sent. Rust: {@code kmipkit::client::AesKeyFromKem}. From
 * 2.0.0 on.
 *
 * @param <T> what {@link #send()} returns: {@link SharedKey}, or a
 *     {@link java.util.concurrent.CompletableFuture} of it from an {@link AsyncPool}
 */
public final class SharedKeyCall<T> {
    /** What sends it: the client or the pool that started it. */
    @FunctionalInterface
    interface Sender<T> {
        T send(SharedKeyCall<T> call);
    }

    private final Sender<T> sender;
    private final Id kemKey;
    /** Null for who sends. */
    private final byte[] encapsulated;
    private final int bits;
    private final byte[] information;
    private int usage;
    private Call call;

    SharedKeyCall(Sender<T> sender, Id kemKey, byte[] encapsulated, int bits, byte[] information) {
        this.sender = sender;
        this.kemKey = Objects.requireNonNull(kemKey, "the key of the KEM");
        this.encapsulated = encapsulated;
        this.bits = bits;
        this.information = Objects.requireNonNull(information, "information").clone();
    }

    /**
     * What the key may be used for, if not <em>Encrypt</em> and <em>Decrypt</em>.
     *
     * @param usage bits of {@link io.github.kmipkit.spec.CryptographicUsageMask}
     * @return this call
     */
    public SharedKeyCall<T> usage(int usage) {
        if (usage == 0) {
            throw new IllegalArgumentException("usage says what the key may be used for");
        }
        this.usage = usage;
        return this;
    }

    /**
     * What each request is sent with: settings, a time limit and fields of the header. What
     * is of one request alone is refused.
     *
     * @param call the call, or null for nothing more
     * @return this call
     */
    public SharedKeyCall<T> call(Call call) {
        this.call = call;
        return this;
    }

    /**
     * Makes the key: from a {@link Client}, once it is made; from an {@link AsyncPool}, at
     * once, as a future that completes with it. Rust: {@code .send()}.
     *
     * @return the key, or its future
     * @throws KmipException if it was not made, as is said above. From an
     *     {@link AsyncPool}, the future fails with it instead.
     */
    public T send() {
        return sender.send(this);
    }

    int blocking(MemorySegment client, Marshal marshal, MemorySegment shared, MemorySegment error) {
        MemorySegment key = marshal.cId(kemKey, "id");
        MemorySegment info = marshal.cBytes(information);
        MemorySegment with = Call.write(marshal, call);
        return encapsulated == null
            ? Native.kmip_encapsulate_aes_key(client, key, bits, info, information.length, usage, with, shared, error)
            : Native.kmip_decapsulate_aes_key(client, key, marshal.cBytes(encapsulated), encapsulated.length, bits,
                info, information.length, usage, with, shared, error);
    }

    int later(MemorySegment pool, Marshal marshal, MemorySegment user, MemorySegment error) {
        MemorySegment key = marshal.cId(kemKey, "id");
        MemorySegment info = marshal.cBytes(information);
        MemorySegment with = Call.write(marshal, call);
        MemorySegment function = Upcalls.Completions.FUNCTION;
        return encapsulated == null
            ? Native.kmip_async_encapsulate_aes_key(pool, key, bits, info, information.length, usage, with,
                function, user, error)
            : Native.kmip_async_decapsulate_aes_key(pool, key, marshal.cBytes(encapsulated), encapsulated.length,
                bits, info, information.length, usage, with, function, user, error);
    }
}
