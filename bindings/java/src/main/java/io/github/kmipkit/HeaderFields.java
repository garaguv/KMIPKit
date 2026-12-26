package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemorySegment;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Fields of the <em>Request Header</em> that only the program can say, for
 * every request of a connection ({@link ClientOptions#headerFields}), for a
 * call ({@link Call#headerFields}) or for a batch
 * ({@link Batch#headerFields}). The nearest that says a field is heard,
 * field by field.
 *
 * <p>The library writes none by itself, but the <em>Time Stamp</em> of a
 * <em>Put</em> or a <em>Notify</em>. The rest of the header is not the
 * program's: the version, the credentials and the number of requests are the
 * library's to write. From 1.4.0 on: an older native library refuses the
 * call.
 *
 * <pre>{@code
 * client.send(request, new Call().headerFields(new HeaderFields().maximumResponseSize(4096)));
 * }</pre>
 */
public final class HeaderFields {
    private static final long MAXIMUM_RESPONSE_SIZE =
        Layouts.offset(Structs.KMIP_HEADER_FIELDS, "maximum_response_size");
    private static final long ATTESTATION_CAPABLE =
        Layouts.offset(Structs.KMIP_HEADER_FIELDS, "attestation_capable");
    private static final long ATTESTATION_TYPES =
        Layouts.offset(Structs.KMIP_HEADER_FIELDS, "attestation_types");
    private static final long SERVER_CORRELATION_VALUE =
        Layouts.offset(Structs.KMIP_HEADER_FIELDS, "server_correlation_value");
    private static final long TIME_STAMP = Layouts.offset(Structs.KMIP_HEADER_FIELDS, "time_stamp");
    private static final long TIME_STAMP_AT = Layouts.offset(Structs.KMIP_HEADER_FIELDS, "time_stamp_at");

    private int maximumResponseSize;
    private Boolean attestationCapable;
    private final List<Integer> attestationTypes = new ArrayList<>();
    private String serverCorrelationValue;
    private TimeStamp timeStamp;
    private long timeStampAt;

    /** Nothing said. */
    public HeaderFields() {}

    /**
     * <em>Maximum Response Size</em>: the most bytes of TTLV the program is
     * able to receive in the response. A server that would answer with more
     * refuses instead, with <em>Response Too Large</em>. It is never said
     * from {@link ClientOptions#maxMessageSize}, which is what the library
     * reads and not what the server writes.
     *
     * @param bytes how many
     * @return these fields
     * @throws IllegalArgumentException if it is not above 0
     */
    public HeaderFields maximumResponseSize(int bytes) {
        if (bytes <= 0) {
            throw new IllegalArgumentException("maximumResponseSize must be above 0: " + bytes);
        }
        this.maximumResponseSize = bytes;
        return this;
    }

    /**
     * <em>Attestation Capable Indicator</em>: whether the client is able to
     * produce an attestation, should the server ask for one.
     *
     * @param capable whether it is
     * @return these fields
     */
    public HeaderFields attestationCapable(boolean capable) {
        this.attestationCapable = capable;
        return this;
    }

    /**
     * Adds one <em>Attestation Type</em>: a kind of attestation the client
     * supports.
     *
     * @param type the type ({@link io.github.kmipkit.spec.AttestationType})
     * @return these fields
     */
    public HeaderFields attestationType(int type) {
        attestationTypes.add(type);
        return this;
    }

    /**
     * <em>Server Correlation Value</em>: the text a server gave for its
     * logs, in a request that goes with an earlier answer of it.
     *
     * @param value the text
     * @return these fields
     */
    public HeaderFields serverCorrelationValue(String value) {
        this.serverCorrelationValue = Objects.requireNonNull(value, "value");
        return this;
    }

    /**
     * Whether the header has a <em>Time Stamp</em>. With
     * {@link TimeStamp#AT}, the time is that of {@link #timeStampAt}.
     *
     * @param timeStamp whether, and which
     * @return these fields
     */
    public HeaderFields timeStamp(TimeStamp timeStamp) {
        this.timeStamp = Objects.requireNonNull(timeStamp, "timeStamp");
        return this;
    }

    /**
     * The <em>Time Stamp</em> of the header is this time, to the second.
     *
     * @param time the time
     * @return these fields
     */
    public HeaderFields timeStampAt(Instant time) {
        this.timeStampAt = time.getEpochSecond();
        this.timeStamp = TimeStamp.AT;
        return this;
    }

    MemorySegment write(Marshal marshal) {
        MemorySegment structure = marshal.sized(Structs.KMIP_HEADER_FIELDS);
        structure.set(JAVA_INT, MAXIMUM_RESPONSE_SIZE, maximumResponseSize);
        marshal.optionalBool(structure, ATTESTATION_CAPABLE, attestationCapable);
        marshal.integers(structure, ATTESTATION_TYPES, attestationTypes.isEmpty() ? null : attestationTypes);
        marshal.text(structure, SERVER_CORRELATION_VALUE, serverCorrelationValue,
            "HeaderFields.serverCorrelationValue");
        structure.set(JAVA_INT, TIME_STAMP, timeStamp == null ? 0 : timeStamp.number());
        structure.set(JAVA_LONG, TIME_STAMP_AT, timeStampAt);
        return structure;
    }

    /** {@code fields} as C, NULL for null. */
    static MemorySegment write(Marshal marshal, HeaderFields fields) {
        return fields == null ? MemorySegment.NULL : fields.write(marshal);
    }

    @Override
    public String toString() {
        return Show.structure("HeaderFields",
            "maximumResponseSize", maximumResponseSize == 0 ? null : maximumResponseSize,
            "attestationCapable", attestationCapable,
            "attestationTypes", attestationTypes.isEmpty() ? null : attestationTypes,
            "serverCorrelationValue", serverCorrelationValue,
            "timeStamp", timeStamp == TimeStamp.AT ? Instant.ofEpochSecond(timeStampAt) : timeStamp);
    }
}
