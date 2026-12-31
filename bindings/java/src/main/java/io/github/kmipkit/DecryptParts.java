package io.github.kmipkit;

/**
 * A <em>Decrypt</em> in parts, whose plaintext is not verified until {@link #finish()}
 * ends well. The rest is as in {@link Parts}. From 2.0.0 on.
 */
public final class DecryptParts extends BegunParts<DecryptResponse> {
    DecryptParts(Client client, DecryptRequest request, Call call) {
        super(client, request, call);
    }

    /**
     * Adds ciphertext, of any length. The part before leaves.
     *
     * @param data the ciphertext
     * @return the plaintext the server gave for the part before
     * @throws KmipException if the part before did not go well: the parts are closed
     */
    public Unverified add(byte[] data) {
        return new Unverified(add(data, true));
    }
}
