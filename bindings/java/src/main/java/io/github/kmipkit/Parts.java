package io.github.kmipkit;

import java.nio.file.Path;

/**
 * Data that goes to the server in several requests, of an operation that gives its result
 * at the end: <em>Sign</em>, <em>Signature Verify</em>, <em>MAC</em>, <em>MAC Verify</em>
 * and <em>Hash</em>. What {@link Client#hashParts(HashRequest)} and the like give.
 *
 * <pre>{@code
 * try (Parts<HashResponse> parts = client.hashParts(new HashRequest().cryptographicParameters(sha256))) {
 *     while ((block = source.readNBytes(65536)).length > 0) {
 *         parts.add(block);
 *     }
 *     byte[] digest = parts.finish().data();
 * }
 * }</pre>
 *
 * <p>One part is always held back here. Meanwhile the client sends nothing else. What
 * comes back is checked, and no part is ever sent twice, whatever {@link Retry} says. What
 * could not be added, for any reason, closes the parts: the data has to begin again. From
 * 2.0.0 on.
 *
 * @param <R> the response of the operation
 */
public final class Parts<R extends Response> extends BegunParts<R> {
    Parts(Client client, Request<R> request, Call call) {
        super(client, request, call);
    }

    /**
     * Adds data, of any length. The part before leaves.
     *
     * @param data the data
     * @throws KmipException if the part before did not go well: the parts are closed
     */
    public void add(byte[] data) {
        add(data, false);
    }

    /**
     * Adds a file, from its beginning to its end, in parts of 64 KiB, and finishes.
     *
     * @param source the file
     * @return the answer
     * @throws KmipException if it cannot be read, or it did not go well
     */
    public R file(Path source) {
        return file(source, 0);
    }

    /**
     * {@link #file(Path)} in parts of {@code partSize} bytes.
     *
     * @param source the file
     * @param partSize from 16 bytes to 16 MiB, or 0 for 64 KiB
     * @return the answer
     * @throws KmipException if it cannot be read, or it did not go well
     */
    public R file(Path source, int partSize) {
        addFile(source, partSize);
        return finish();
    }
}
