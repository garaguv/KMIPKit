package io.github.kmipkit;

import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

/**
 * {@link Parts} without blocking, of a client that {@link AsyncPool#get} gave: every part
 * goes over its connection. The next part is added when the future of the one before has
 * completed; before it, it is refused with {@link ErrorKind#INVALID_ARGUMENT}. What was not
 * added closes the parts: one that is refused or fails, and one whose future is cancelled
 * at any moment. From 2.0.0 on.
 *
 * @param <R> the response of the operation
 */
public final class AsyncParts<R extends Response> extends BegunAsyncParts<R> {
    AsyncParts(AsyncClient client, Request<R> request, Call call) {
        super(client, request, call);
    }

    /**
     * Adds data, of any length. The part before leaves.
     *
     * @param data the data
     * @return a future that completes when the next part may be added
     */
    public CompletableFuture<Void> add(byte[] data) {
        return add(data, false, piece -> null);
    }

    /**
     * Adds a file, from its beginning to its end, in parts of 64 KiB, and finishes. It is
     * read on another thread.
     *
     * @param source the file
     * @return the future of the answer
     */
    public CompletableFuture<R> file(Path source) {
        return file(source, 0);
    }

    /**
     * {@link #file(Path)} in parts of {@code partSize} bytes.
     *
     * @param source the file
     * @param partSize from 16 bytes to 16 MiB, or 0 for 64 KiB
     * @return the future of the answer
     */
    public CompletableFuture<R> file(Path source, int partSize) {
        CompletableFuture<Void> added = addFile(source, partSize);
        Whole<R> whole = new Whole<>(added, this::shut);
        added.whenComplete((nothing, failure) -> {
            if (failure != null) {
                whole.completeExceptionally(failure);
            } else {
                whole.goesOn(this::finish);
            }
        });
        return whole;
    }

    /** The file and then the end: to cancel it cancels the one that is under way. */
    private static final class Whole<R> extends CompletableFuture<R> {
        private final Runnable shut;
        private CompletableFuture<?> underWay;

        Whole(CompletableFuture<?> first, Runnable shut) {
            this.underWay = first;
            this.shut = shut;
        }

        synchronized void goesOn(Supplier<CompletableFuture<R>> next) {
            if (isDone()) {
                return;
            }
            try {
                CompletableFuture<R> end = next.get();
                underWay = end;
                end.whenComplete((answer, failure) -> {
                    if (failure != null) {
                        completeExceptionally(failure);
                    } else {
                        complete(answer);
                    }
                });
            } catch (RuntimeException failure) {
                completeExceptionally(failure);
            }
        }

        @Override
        public synchronized boolean cancel(boolean mayInterruptIfRunning) {
            // Before anyone sees it: also between the file and the end nothing is under way.
            if (!isDone()) {
                shut.run();
            }
            boolean cancelled = super.cancel(mayInterruptIfRunning);
            underWay.cancel(mayInterruptIfRunning);
            return cancelled;
        }
    }
}
