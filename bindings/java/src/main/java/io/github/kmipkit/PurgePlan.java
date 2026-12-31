package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemorySegment;
import java.util.List;

/**
 * What {@link Client#purge(PurgePlan)} would do to an object, and all that it
 * compares before: what {@link Client#planPurge(String)} read. Of one moment: it is
 * not for later, nor for a second time. From 2.0.0 on.
 */
public final class PurgePlan {
    private static final long KMIP_VERSION = Layouts.offset(Structs.KMIP_PURGE_PLAN, "kmip_version");
    private static final long VENDOR_IDENTIFICATION = Layouts.offset(Structs.KMIP_PURGE_PLAN, "vendor_identification");
    private static final long SERVER_NAME = Layouts.offset(Structs.KMIP_PURGE_PLAN, "server_name");
    private static final long SERVER_SERIAL_NUMBER = Layouts.offset(Structs.KMIP_PURGE_PLAN, "server_serial_number");
    private static final long UNIQUE_IDENTIFIER = Layouts.offset(Structs.KMIP_PURGE_PLAN, "unique_identifier");
    private static final long OBJECT_TYPE = Layouts.offset(Structs.KMIP_PURGE_PLAN, "object_type");
    private static final long INITIAL_DATE = Layouts.offset(Structs.KMIP_PURGE_PLAN, "initial_date");
    private static final long STATE = Layouts.offset(Structs.KMIP_PURGE_PLAN, "state");
    private static final long NAMES = Layouts.offset(Structs.KMIP_PURGE_PLAN, "names");
    private static final long CRYPTOGRAPHIC_ALGORITHM = Layouts.offset(Structs.KMIP_PURGE_PLAN, "cryptographic_algorithm");
    private static final long CRYPTOGRAPHIC_LENGTH = Layouts.offset(Structs.KMIP_PURGE_PLAN, "cryptographic_length");
    private static final long LINKS = Layouts.offset(Structs.KMIP_PURGE_PLAN, "links");
    private static final long REASON_CODE = Layouts.offset(Structs.KMIP_PURGE_PLAN, "reason_code");
    private static final long REASON_MESSAGE = Layouts.offset(Structs.KMIP_PURGE_PLAN, "reason_message");
    private static final long STEPS = Layouts.offset(Structs.KMIP_PURGE_PLAN, "steps");
    private static final long TEXT = Layouts.offset(Structs.KMIP_PURGE_PLAN, "text");
    private static final long PLAN = Layouts.offset(Structs.KMIP_PURGE_PLAN, "plan");

    private final String kmipVersion;
    private final String vendorIdentification;
    private final String serverName;
    private final String serverSerialNumber;
    private final Id uniqueIdentifier;
    private final int objectType;
    private final long initialDate;
    private final int state;
    private final List<String> names;
    private final Integer cryptographicAlgorithm;
    private final Integer cryptographicLength;
    private final List<PurgeLink> links;
    private final Integer reasonCode;
    private final String reasonMessage;
    private final List<Integer> steps;
    private final String text;
    private final byte[] plan;

    private PurgePlan(MemorySegment plan) {
        kmipVersion = Read.cText(plan.get(ADDRESS, KMIP_VERSION));
        vendorIdentification = Read.cText(plan.get(ADDRESS, VENDOR_IDENTIFICATION));
        serverName = Read.cText(plan.get(ADDRESS, SERVER_NAME));
        serverSerialNumber = Read.cText(plan.get(ADDRESS, SERVER_SERIAL_NUMBER));
        uniqueIdentifier = Read.id(plan, UNIQUE_IDENTIFIER);
        objectType = plan.get(JAVA_INT, OBJECT_TYPE);
        initialDate = plan.get(JAVA_LONG, INITIAL_DATE);
        state = plan.get(JAVA_INT, STATE);
        names = Read.texts(plan, NAMES);
        cryptographicAlgorithm = said(plan.get(JAVA_INT, CRYPTOGRAPHIC_ALGORITHM));
        cryptographicLength = said(plan.get(JAVA_INT, CRYPTOGRAPHIC_LENGTH));
        links = Read.list(plan, LINKS, Structs.KMIP_PURGE_LINK, PurgeLink::read);
        reasonCode = said(plan.get(JAVA_INT, REASON_CODE));
        reasonMessage = Read.cText(plan.get(ADDRESS, REASON_MESSAGE));
        steps = Read.integers(plan, STEPS);
        text = Read.cText(plan.get(ADDRESS, TEXT));
        this.plan = Read.bytes(plan, PLAN);
    }

    static PurgePlan read(MemorySegment plan) {
        return new PurgePlan(plan);
    }

    private static Integer said(int value) {
        return value == 0 ? null : value;
    }

    /** The {@code kmip_purge_plan} of a purge: of it the library reads the plan alone. */
    MemorySegment write(Marshal marshal) {
        MemorySegment given = marshal.sized(Structs.KMIP_PURGE_PLAN);
        marshal.bytes(given, PLAN, plan);
        return given;
    }

    /**
     * The version of KMIP of the connection, as {@code "3.0"}.
     *
     * @return what is said above
     */
    public String kmipVersion() {
        return kmipVersion;
    }

    /**
     * Who the server says it is, or null; with the two after it, what tells
     * one server from another.
     *
     * @return what is said above
     */
    public String vendorIdentification() {
        return vendorIdentification;
    }

    /**
     * Its <em>Server Name</em>, or null.
     *
     * @return what is said above
     */
    public String serverName() {
        return serverName;
    }

    /**
     * Its <em>Server Serial Number</em>, or null.
     *
     * @return what is said above
     */
    public String serverSerialNumber() {
        return serverSerialNumber;
    }

    /**
     * The object, as the server identifies it.
     *
     * @return what is said above
     */
    public Id uniqueIdentifier() {
        return uniqueIdentifier;
    }

    /**
     * Its <em>Object Type</em> ({@link io.github.kmipkit.spec.ObjectType}).
     *
     * @return what is said above
     */
    public int objectType() {
        return objectType;
    }

    /**
     * When it was made: its <em>Initial Date</em>, in seconds since 1970.
     *
     * @return what is said above
     */
    public long initialDate() {
        return initialDate;
    }

    /**
     * Its <em>State</em> ({@link io.github.kmipkit.spec.State}).
     *
     * @return what is said above
     */
    public int state() {
        return state;
    }

    /**
     * Its names.
     *
     * @return what is said above
     */
    public List<String> names() {
        return names;
    }

    /**
     * Its <em>Cryptographic Algorithm</em>
     * ({@link io.github.kmipkit.spec.CryptographicAlgorithm}), or null.
     *
     * @return what is said above
     */
    public Integer cryptographicAlgorithm() {
        return cryptographicAlgorithm;
    }

    /**
     * Its <em>Cryptographic Length</em>, or null.
     *
     * @return what is said above
     */
    public Integer cryptographicLength() {
        return cryptographicLength;
    }

    /**
     * What it is linked to, which stays as it is.
     *
     * @return what is said above
     */
    public List<PurgeLink> links() {
        return links;
    }

    /**
     * Why, as the program said it
     * ({@link io.github.kmipkit.spec.RevocationReasonCode}), or null.
     *
     * @return what is said above
     */
    public Integer reasonCode() {
        return reasonCode;
    }

    /**
     * The message of that reason, or null.
     *
     * @return what is said above
     */
    public String reasonMessage() {
        return reasonMessage;
    }

    /**
     * What would be asked for, in order ({@link io.github.kmipkit.spec.Operation}).
     *
     * @return what is said above
     */
    public List<Integer> steps() {
        return steps;
    }

    /**
     * All of it as text of several lines, for a person to read before saying yes.
     *
     * @return what is said above
     */
    public String text() {
        return text;
    }

    /** The text of the plan: {@link #text()}. */
    @Override
    public String toString() {
        return text;
    }
}
