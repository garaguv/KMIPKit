package io.github.kmipkit;

import java.util.concurrent.CompletableFuture;

/** {@link EncryptParts} without blocking, as {@link AsyncParts}. From 2.0.0 on. */
public final class AsyncEncryptParts extends BegunAsyncParts<EncryptResponse> {
    AsyncEncryptParts(AsyncClient client, EncryptRequest request, Call call) {
        super(client, request, call);
    }

    /**
     * Adds data, of any length. The part before leaves.
     *
     * @param data the data
     * @return the future of what the server gave for the part before: often nothing
     */
    public CompletableFuture<byte[]> add(byte[] data) {
        return add(data, false, piece -> piece);
    }
}
