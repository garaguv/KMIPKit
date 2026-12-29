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
 * library's to write. From 1.4.0 on.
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

    /**
     * What {@link #maximumResponseSize(int)} said. From 1.6.0 on, as what follows.
     *
     * @return the bytes, or null if nothing was said
     */
    public Integer maximumResponseSize() {
        return maximumResponseSize == 0 ? null : maximumResponseSize;
    }

    /**
     * What {@link #attestationCapable(boolean)} said.
     *
     * @return whether it is, or null if nothing was said
     */
    public Boolean attestationCapable() {
        return attestationCapable;
    }

    /**
     * What {@link #attestationType} added.
     *
     * @return the types, none if nothing was said
     */
    public List<Integer> attestationTypes() {
        return List.copyOf(attestationTypes);
    }

    /**
     * What {@link #serverCorrelationValue(String)} said.
     *
     * @return the text, or null if nothing was said
     */
    public String serverCorrelationValue() {
        return serverCorrelationValue;
    }

    /**
     * What {@link #timeStamp(TimeStamp)} said.
     *
     * @return whether, and which, or null if nothing was said
     */
    public TimeStamp timeStamp() {
        return timeStamp;
    }

    /**
     * The time of {@link TimeStamp#AT}, that of {@link #timeStampAt(Instant)}.
     *
     * @return the time, or null with another {@link #timeStamp()}
     */
    public Instant timeStampAt() {
        return timeStamp == TimeStamp.AT ? Instant.ofEpochSecond(timeStampAt) : null;
    }

    /**
     * These fields, and those of {@code fallback} for what these do not say, as the
     * fields of a call over those of its connection.
     *
     * @param fallback what applies where these say nothing
     * @return new fields
     */
    public HeaderFields or(HeaderFields fallback) {
        Objects.requireNonNull(fallback, "fallback");
        HeaderFields both = new HeaderFields();
        both.maximumResponseSize = maximumResponseSize != 0 ? maximumResponseSize : fallback.maximumResponseSize;
        both.attestationCapable = attestationCapable != null ? attestationCapable : fallback.attestationCapable;
        both.attestationTypes.addAll(attestationTypes.isEmpty() ? fallback.attestationTypes : attestationTypes);
        both.serverCorrelationValue =
            serverCorrelationValue != null ? serverCorrelationValue : fallback.serverCorrelationValue;
        HeaderFields time = timeStamp != null ? this : fallback;
        both.timeStamp = time.timeStamp;
        both.timeStampAt = time.timeStampAt;
        return both;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof HeaderFields that
            && maximumResponseSize == that.maximumResponseSize
            && Objects.equals(attestationCapable, that.attestationCapable)
            && attestationTypes.equals(that.attestationTypes)
            && Objects.equals(serverCorrelationValue, that.serverCorrelationValue)
            && timeStamp == that.timeStamp
            && Objects.equals(timeStampAt(), that.timeStampAt());
    }

    @Override
    public int hashCode() {
        return Objects.hash(maximumResponseSize, attestationCapable, attestationTypes, serverCorrelationValue,
            timeStamp, timeStampAt());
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
