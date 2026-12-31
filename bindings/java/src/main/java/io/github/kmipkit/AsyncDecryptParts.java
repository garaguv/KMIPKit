package io.github.kmipkit;

import java.util.concurrent.CompletableFuture;

/** {@link DecryptParts} without blocking, as {@link AsyncParts}. From 2.0.0 on. */
public final class AsyncDecryptParts extends BegunAsyncParts<DecryptResponse> {
    AsyncDecryptParts(AsyncClient client, DecryptRequest request, Call call) {
        super(client, request, call);
    }

    /**
     * Adds data, of any length. The part before leaves.
     *
     * @param data the data
     * @return the future of the plaintext the server gave for the part before
     */
    public CompletableFuture<Unverified> add(byte[] data) {
        return add(data, true, Unverified::new);
    }
}
