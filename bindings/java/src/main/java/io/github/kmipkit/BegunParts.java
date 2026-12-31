package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.nio.file.Path;
import java.util.Objects;
import java.util.function.Supplier;

/** The parts of a client: what {@link Parts}, {@link EncryptParts} and {@link DecryptParts} share. */
abstract sealed class BegunParts<R extends Response> implements AutoCloseable
        permits Parts, EncryptParts, DecryptParts {
    private final Client client;
    private final Request<R> request;
    private final Handle handle;

    BegunParts(Client client, Request<R> request, Call call) {
        this.client = client;
        this.request = Objects.requireNonNull(request, "request");
        MemorySegment made = client.with(() -> Sending.checked((marshal, error, out) -> Native.kmip_parts_new(
            client.pointer(), request.operation(), request.write(marshal), Call.write(marshal, call), out, error)));
        this.handle = new Handle(this, made, Native::kmip_parts_free, null);
    }

    /**
     * Runs what adds. Unless it ends well the parts are closed: with what comes after,
     * the result would be of other data.
     */
    private <T> T adding(Supplier<T> body) {
        try {
            return body.get();
        } catch (Throwable failure) {
            handle.ifOpen(Native::kmip_parts_close);
            throw failure;
        }
    }

    byte[] add(byte[] data, boolean unverified) {
        return adding(() -> addOne(data, unverified));
    }

    void addFile(Path source, int partSize) {
        adding(() -> {
            addOneFile(source.toString(), Unwrapped.size(partSize));
            return null;
        });
    }

    private byte[] addOne(byte[] data, boolean unverified) {
        Objects.requireNonNull(data, "data");
        return client.with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment parts = handle.get("data in parts");
                MemorySegment given = marshal.cBytes(data);
                MemorySegment piece = marshal.sized(Structs.KMIP_BUFFER);
                MemorySegment error = marshal.pointer();
                try {
                    KmipException.check(unverified
                        ? Native.kmip_decrypt_parts_add(parts, given, data.length, piece, error)
                        : Native.kmip_parts_add(parts, given, data.length, piece, error), error);
                    return Unwrapped.bytes(Read.buffer(piece));
                } finally {
                    Native.kmip_buffer_free(piece);
                }
            } finally {
                Reference.reachabilityFence(this);
            }
        });
    }

    private void addOneFile(String path, long partSize) {
        client.with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_parts_add_file(handle.get("data in parts"),
                    marshal.cText(path, "path"), partSize, error), error);
                return null;
            } finally {
                Reference.reachabilityFence(this);
            }
        });
    }

    /**
     * Sends the last part, and gives the answer of the operation: what was left of the
     * output, and the tag and the IV, the signature, the MAC, the digest or whether it is
     * valid. Those are never missing: if the server gives none, it is an error.
     *
     * @return the answer
     * @throws KmipException if it did not end well: what was given before is not whole
     */
    public R finish() {
        return client.with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment response = marshal.sized(request.responseLayout());
                MemorySegment error = marshal.pointer();
                try {
                    KmipException.check(
                        Native.kmip_parts_finish(handle.get("data in parts"), response, error), error);
                    return request.read(response);
                } finally {
                    // Accepts a structure the call did not fill.
                    Native.kmip_response_free(response);
                }
            } finally {
                Reference.reachabilityFence(this);
            }
        });
    }

    /** Ends the parts, finished or not. Closing twice does nothing. */
    @Override
    public void close() {
        client.alone(handle::close);
    }
}
