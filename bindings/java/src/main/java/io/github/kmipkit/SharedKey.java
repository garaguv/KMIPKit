package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.util.List;

/**
 * An AES key that the other side can make too: what {@link SharedKeyCall} gives.
 * Rust: {@code kmipkit::client::SharedKey}. From 2.0.0 on.
 *
 * @param key the AES key, <em>Active</em> and in the server. It is not
 *     <em>Extractable</em>. Its name is random: give it another with <em>Modify
 *     Attribute</em>
 * @param encapsulated what the other side needs to make the same key: it is no
 *     secret. Empty for who received it
 * @param kemKey the key of the KEM that was used, by its identifier
 * @param left the shared secret, if it could not be destroyed. Whoever may use it can
 *     derive this key again: destroy it. Empty: nothing was left
 */
public record SharedKey(Id key, byte[] encapsulated, Id kemKey, List<Left> left) {
    private static final long KEY = Layouts.offset(Structs.KMIP_SHARED_KEY, "key");
    private static final long ENCAPSULATED = Layouts.offset(Structs.KMIP_SHARED_KEY, "encapsulated");
    private static final long KEM_KEY = Layouts.offset(Structs.KMIP_SHARED_KEY, "kem_key");
    private static final long LEFT = Layouts.offset(Structs.KMIP_SHARED_KEY, "left");

    static SharedKey read(MemorySegment shared) {
        return new SharedKey(Read.id(shared, KEY), Unwrapped.bytes(Read.bytes(shared, ENCAPSULATED)),
            Read.id(shared, KEM_KEY), Read.list(shared, LEFT, Structs.KMIP_LEFT, Left::read));
    }
}
