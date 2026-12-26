package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The results of a batch that was sent: for each request, its response or why
 * there is none. Read in Java as soon as they arrive: they hold no memory of
 * the library.
 */
public final class BatchResults {
    private final Map<Receipt<?>, Object> outcomes;
    private final long count;
    private final byte[] rawTtlv;
    private final byte[] rawJson;
    private final byte[] rawXml;

    private BatchResults(Map<Receipt<?>, Object> outcomes, long count, byte[] ttlv, byte[] json, byte[] xml) {
        this.outcomes = outcomes;
        this.count = count;
        this.rawTtlv = ttlv;
        this.rawJson = json;
        this.rawXml = xml;
    }

    /** Reads the C results, which the caller frees, for the receipts sent. */
    static BatchResults read(MemorySegment results, List<Receipt<?>> receipts) {
        Map<Receipt<?>, Object> outcomes = new HashMap<>();
        for (Receipt<?> receipt : receipts) {
            outcomes.put(receipt, outcome(results, receipt));
        }
        try (Arena arena = Arena.ofConfined()) {
            return new BatchResults(outcomes,
                Native.kmip_batch_results_count(results),
                Read.bytes(Native.kmip_batch_results_raw(arena, results, Encoding.TTLV.number()), 0),
                Read.bytes(Native.kmip_batch_results_raw(arena, results, Encoding.JSON.number()), 0),
                Read.bytes(Native.kmip_batch_results_raw(arena, results, Encoding.XML.number()), 0));
        }
    }

    private static <R extends Response> Object outcome(MemorySegment results, Receipt<R> receipt) {
        Request<R> request = receipt.request();
        try (Marshal marshal = new Marshal()) {
            if (request instanceof VendorRequest) {
                MemorySegment payload = marshal.pointer();
                MemorySegment error = marshal.pointer();
                KmipException.check(
                    Native.kmip_batch_get_payload(results, receipt.number(), payload, error), error);
                return Item.owned(payload.get(ADDRESS, 0), "the payload");
            }
            MemorySegment response = marshal.sized(request.responseLayout());
            MemorySegment error = marshal.pointer();
            int status = Native.kmip_batch_get(results, receipt.number(), request.operation(), response, error);
            try {
                KmipException.check(status, error);
                return request.read(response);
            } finally {
                Native.kmip_response_free(response);
            }
        } catch (KmipException failure) {
            return failure;
        }
    }

    /**
     * The result of one request.
     *
     * @param <R> the response of its operation
     * @param receipt what adding it gave
     * @return its response
     * @throws KmipException as the operation alone would have failed, or
     *     {@link ErrorKind#NOT_PERFORMED} if the server did not do it because
     *     an earlier one failed
     * @throws IllegalArgumentException if the receipt is not of this batch
     */
    @SuppressWarnings("unchecked")
    public <R extends Response> R get(Receipt<R> receipt) {
        Object outcome = answered(receipt);
        if (outcome instanceof Item) {
            throw new IllegalArgumentException(receipt + " is of an operation of a vendor: read it with payload");
        }
        return (R) outcome;
    }

    /**
     * The payload of the response to an operation of a vendor, as the server
     * sent it: a <em>Response Payload</em> item with its fields.
     *
     * @param receipt what {@link Batch#addOperation} gave
     * @return the payload
     * @throws KmipException if that request failed, as {@link #get} does
     * @throws IllegalArgumentException if the receipt is of another batch, or
     *     of an operation of KMIP
     */
    public Item payload(Receipt<?> receipt) {
        if (answered(receipt) instanceof Item payload) {
            return payload;
        }
        throw new IllegalArgumentException(receipt + " is of an operation of KMIP: read it with get");
    }

    private Object answered(Receipt<?> receipt) {
        Object outcome = outcomes.get(receipt);
        if (outcome == null) {
            throw new IllegalArgumentException(receipt + " is not of these results");
        }
        if (outcome instanceof KmipException failure) {
            throw failure;
        }
        return outcome;
    }

    /**
     * Whether the request of this receipt succeeded.
     *
     * @param receipt what adding it gave
     * @return whether it has a response
     */
    public boolean succeeded(Receipt<?> receipt) {
        Object outcome = outcomes.get(receipt);
        return outcome != null && !(outcome instanceof KmipException);
    }

    /**
     * How many requests the batch had.
     *
     * @return how many
     */
    public int size() {
        return (int) count;
    }

    /**
     * Whether the batch had no request.
     *
     * @return whether it was empty
     */
    public boolean isEmpty() {
        return count == 0;
    }

    /**
     * The whole response message in TTLV, if it arrived so.
     *
     * @return a copy of the bytes, or null
     */
    public byte[] rawTtlv() {
        return raw(Encoding.TTLV);
    }

    /**
     * The whole response message in JSON, if it arrived so.
     *
     * @return a copy of the bytes, or null
     */
    public byte[] rawJson() {
        return raw(Encoding.JSON);
    }

    /**
     * The whole response message in XML, if it arrived so.
     *
     * @return a copy of the bytes, or null
     */
    public byte[] rawXml() {
        return raw(Encoding.XML);
    }

    /**
     * The whole response message as it arrived, if it was in that encoding.
     *
     * @param encoding the encoding
     * @return a copy of the bytes, or null
     */
    public byte[] raw(Encoding encoding) {
        byte[] raw = switch (encoding) {
            case TTLV -> rawTtlv;
            case JSON -> rawJson;
            case XML -> rawXml;
        };
        return raw == null ? null : raw.clone();
    }

    @Override
    public String toString() {
        return "BatchResults[" + count + " requests]";
    }
}
