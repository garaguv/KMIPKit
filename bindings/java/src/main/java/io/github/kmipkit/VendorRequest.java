package io.github.kmipkit;

import io.github.kmipkit.spec.Tag;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.util.List;
import java.util.Objects;

/**
 * A request of an operation of a vendor in a batch: it has no structure in C,
 * and is written and read as items.
 */
final class VendorRequest extends Request<Response> {
    private final int operation;

    VendorRequest(int operation) {
        this.operation = operation;
    }

    /** The <em>Request Payload</em> with these fields. */
    static MemorySegment payload(Marshal marshal, List<Item> fields) {
        return marshal.cItem(Item.structure(Tag.REQUEST_PAYLOAD, Objects.requireNonNull(fields, "payload")));
    }

    @Override
    public int operation() {
        return operation;
    }

    @Override
    MemorySegment write(Marshal marshal) {
        throw new UnsupportedOperationException();
    }

    @Override
    StructLayout responseLayout() {
        throw new UnsupportedOperationException();
    }

    @Override
    Response read(MemorySegment structure) {
        throw new UnsupportedOperationException();
    }
}
