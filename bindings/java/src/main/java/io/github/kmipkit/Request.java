package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.util.Objects;

/**
 * The request of an operation: what {@link Client#send(Request)} sends.
 * There is one class for each operation of KMIP, generated from the C ABI
 * ({@link GetRequest}, {@link CreateRequest}...), and only those: the
 * constructor is not visible outside the package.
 *
 * @param <R> the response of the operation
 */
public abstract class Request<R extends Response> {

    /** Only the generated requests extend it. */
    Request() {}

    /**
     * The operation ({@link io.github.kmipkit.spec.Operation}).
     *
     * @return the number of the operation
     */
    public abstract int operation();

    /**
     * The payload of this request as an item (<em>Request Payload</em>), as
     * {@code version} writes it: what goes in the <em>Batch Item</em> of a
     * message the program writes itself ({@link Client#exchange(byte[])}).
     * Nothing is sent. The {@code of} of each request reads one. From 1.6.0 on.
     *
     * @param version the version of KMIP
     * @return the item
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) if that version
     *     cannot say the request
     */
    public final Item item(KmipVersion version) {
        Objects.requireNonNull(version, "version");
        try (Marshal marshal = new Marshal()) {
            MemorySegment item = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(
                Native.kmip_request_to_item(operation(), write(marshal), version.number(), item, error), error);
            return Item.owned(item.get(ADDRESS, 0), "the request");
        }
    }

    /** The C structure of the request, in memory of {@code marshal}. */
    abstract MemorySegment write(Marshal marshal);

    /** The layout of the C structure of the response. */
    abstract StructLayout responseLayout();

    /** The response, read from its C structure. */
    abstract R read(MemorySegment structure);
}
