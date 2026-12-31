package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.nio.file.Path;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;
import java.util.function.Supplier;

/** The parts of an {@link AsyncClient}: what its three classes share. */
abstract sealed class BegunAsyncParts<R extends Response> implements AutoCloseable
        permits AsyncParts, AsyncEncryptParts, AsyncDecryptParts {
    private final AsyncClient client;
    private final Request<R> request;
    private final Handle handle;

    BegunAsyncParts(AsyncClient client, Request<R> request, Call call) {
        this.client = client;
        this.request = Objects.requireNonNull(request, "request");
        this.handle = new Handle(this, client.parts(request, call), Native::kmip_async_parts_free, null);
    }

    /**
     * The future of what {@code part} starts. Unless it ends well for the program the parts
     * are closed, also if the library had the part and the future was cancelled after: with
     * what comes after, the result would be of other data. It is the future of the request,
     * so that to cancel it cancels that. With the lock of this, so that it is not freed
     * while the library takes a part.
     */
    private synchronized <T> CompletableFuture<T> adding(Function<byte[], T> read, Supplier<AsyncPool.Part> part) {
        try {
            CompletableFuture<T> added = client.part(read, part.get(), this::shut);
            added.whenComplete((given, failure) -> {
                if (failure != null) {
                    shut();
                }
            });
            return added;
        } catch (Throwable failure) {
            shut();
            throw failure;
        }
    }

    /** The parts take nothing more. */
    final void shut() {
        handle.ifOpen(Native::kmip_async_parts_close);
    }

    <T> CompletableFuture<T> add(byte[] data, boolean unverified, Function<byte[], T> read) {
        return adding(read, () -> {
            Objects.requireNonNull(data, "data");
            MemorySegment parts = handle.get("data in parts");
            return (user, marshal, error) -> {
                MemorySegment given = marshal.cBytes(data);
                MemorySegment function = Upcalls.Completions.FUNCTION;
                return unverified
                    ? Native.kmip_async_decrypt_parts_add(parts, given, data.length, function, user, error)
                    : Native.kmip_async_parts_add(parts, given, data.length, function, user, error);
            };
        });
    }

    CompletableFuture<Void> addFile(Path source, int partSize) {
        return adding(piece -> null, () -> {
            String path = source.toString();
            long size = Unwrapped.size(partSize);
            MemorySegment parts = handle.get("data in parts");
            return (user, marshal, error) -> Native.kmip_async_parts_add_file(
                parts, marshal.cText(path, "path"), size, Upcalls.Completions.FUNCTION, user, error);
        });
    }

    /**
     * Sends the last part, and gives the answer of the operation, as
     * {@link Parts#finish()}.
     *
     * @return the future of the answer
     */
    public synchronized CompletableFuture<R> finish() {
        MemorySegment parts = handle.get("data in parts");
        return client.answered(request.responseLayout(), request::read, user -> (pool, marshal, error) ->
            Native.kmip_async_parts_finish(parts, Upcalls.Completions.FUNCTION, user, error)).tellsWhatWasDone();
    }

    /**
     * Ends the parts, finished or not. It does not wait: a part under way ends as it
     * would. Closing twice does nothing.
     */
    @Override
    public synchronized void close() {
        handle.close();
    }
}
