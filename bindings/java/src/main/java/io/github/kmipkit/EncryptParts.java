package io.github.kmipkit;

/**
 * An <em>Encrypt</em> in parts. The ciphertext is what each {@link #add} gave, one after
 * another, and then the data of {@link #finish()}, which has the IV and the tag too. For a
 * file, {@link Envelope} keeps them together. The rest is as in {@link Parts}. From 2.0.0
 * on.
 */
public final class EncryptParts extends BegunParts<EncryptResponse> {
    EncryptParts(Client client, EncryptRequest request, Call call) {
        super(client, request, call);
    }

    /**
     * Adds data, of any length. The part before leaves.
     *
     * @param data the data
     * @return what the server gave for the part before: often nothing, which is no sign
     *     of a failure
     * @throws KmipException if the part before did not go well: the parts are closed
     */
    public byte[] add(byte[] data) {
        return add(data, false);
    }
}
