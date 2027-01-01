package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_INT;

import io.github.kmipkit.spec.Tag;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * A <em>Protocol Version</em>: a version of KMIP as a server lists it in its
 * answer to <em>Discover Versions</em>, any version, those this library does
 * not speak (1.4) too. {@link #toString()} writes it as people do.
 *
 * <pre>{@code
 * DiscoverVersionsResponse answer = client.send(new DiscoverVersionsRequest());
 * List<ProtocolVersion> versions = ProtocolVersion.all(answer.protocolVersions());
 * System.out.println("the server speaks KMIP " + versions); // [2.1, 2.0, 1.4]
 * }</pre>
 *
 * @param major the major version: 2 for KMIP 2.1
 * @param minor the minor version: 1 for KMIP 2.1
 */
public record ProtocolVersion(int major, int minor) implements Comparable<ProtocolVersion> {

    /**
     * A version.
     *
     * @param major the major version
     * @param minor the minor version
     * @throws IllegalArgumentException if either is negative or above 255
     */
    public ProtocolVersion {
        if (major < 0 || major > 0xFF || minor < 0 || minor > 0xFF) {
            throw new IllegalArgumentException("no protocol version is " + major + "." + minor);
        }
    }

    /**
     * The version of a version this library speaks.
     *
     * @param version the version
     * @return the protocol version
     */
    public static ProtocolVersion of(KmipVersion version) {
        return new ProtocolVersion(version.major(), version.minor());
    }

    /**
     * The version a <em>Protocol Version</em> item says (one of the
     * {@code protocolVersions} of a Discover Versions response).
     *
     * @param item the item
     * @return the version
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the item is not a
     *     Protocol Version
     */
    public static ProtocolVersion of(Item item) {
        Objects.requireNonNull(item, "item");
        MemorySegment pointer = item.toNative();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment number = arena.allocate(JAVA_INT);
            if (!Native.kmip_item_get_protocol_version(pointer, number)) {
                throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT, "the item is not a Protocol Version");
            }
            int packed = number.get(JAVA_INT, 0);
            return new ProtocolVersion(packed >> 8, packed & 0xFF);
        } finally {
            Native.kmip_item_free(pointer);
        }
    }

    /**
     * The versions of a list of <em>Protocol Version</em> items, in its order:
     * the {@code protocolVersions} of a Discover Versions response.
     *
     * @param items the items
     * @return the versions
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if an item is not a
     *     Protocol Version
     */
    public static List<ProtocolVersion> all(List<Item> items) {
        List<ProtocolVersion> versions = new ArrayList<>(items.size());
        for (Item item : items) {
            versions.add(of(item));
        }
        return List.copyOf(versions);
    }

    /**
     * The item, for the {@code protocolVersions} of a Discover Versions
     * request.
     *
     * @return the item
     */
    public Item item() {
        return Item.structure(Tag.PROTOCOL_VERSION,
            Item.integer(Tag.PROTOCOL_VERSION_MAJOR, major),
            Item.integer(Tag.PROTOCOL_VERSION_MINOR, minor));
    }

    /**
     * The version this library speaks that it is, if it is one.
     *
     * @return the version, or empty for one this library does not speak
     */
    public Optional<KmipVersion> kmipVersion() {
        int number = major << 8 | minor;
        for (KmipVersion version : KmipVersion.values()) {
            if (version.number() == number) {
                return Optional.of(version);
            }
        }
        return Optional.empty();
    }

    /** Older first: 1.4, then 2.0, then 2.1. */
    @Override
    public int compareTo(ProtocolVersion other) {
        return Integer.compare(major << 8 | minor, other.major << 8 | other.minor);
    }

    /**
     * As it is written: {@code "2.1"}.
     *
     * @return the text
     */
    @Override
    public String toString() {
        return major + "." + minor;
    }
}
