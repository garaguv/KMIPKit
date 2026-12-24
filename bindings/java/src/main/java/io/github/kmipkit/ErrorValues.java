package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.io.Serializable;
import java.lang.foreign.MemorySegment;
import java.time.Duration;
import java.util.List;
import java.util.Objects;

/**
 * What an error knows as values, apart from its text
 * ({@link KmipException#values()}). What is not of the failure is null,
 * empty or 0.
 *
 * @param requestedIdentifier the answer is about another object: the
 *     identifier the request named
 * @param answeredIdentifier the identifier that answer carries
 * @param unreadableAttributes the tags of the attributes of the answer that
 *     are not as KMIP defines them
 * @param serverVersions no version of KMIP in common: those the server
 *     offered, as {@code "1.4"}
 * @param waited every connection of the pool was in use: how long the call
 *     waited
 * @param vendorItem the version of the vendor's product lacks something of
 *     the request: the name of the tag or value
 * @param product that product
 * @param productVersion its version: {@code "5.30.0"}
 * @param profileFile a profile was refused: its file, if it was read from one
 * @param profileLine the line, from 1; 0 when it is about the whole profile
 * @param profileColumn the column, from 1; 0 with no line
 * @param profileKey the key the problem is in: {@code "settings[2].value"}
 */
public record ErrorValues(
        String requestedIdentifier,
        String answeredIdentifier,
        List<Integer> unreadableAttributes,
        List<String> serverVersions,
        Duration waited,
        String vendorItem,
        String product,
        String productVersion,
        String profileFile,
        int profileLine,
        int profileColumn,
        String profileKey) implements Serializable {
    private static final long REQUESTED_IDENTIFIER = Layouts.offset(Structs.KMIP_ERROR_VALUES, "requested_identifier");
    private static final long ANSWERED_IDENTIFIER = Layouts.offset(Structs.KMIP_ERROR_VALUES, "answered_identifier");
    private static final long UNREADABLE_ATTRIBUTES = Layouts.offset(Structs.KMIP_ERROR_VALUES, "unreadable_attributes");
    private static final long SERVER_VERSIONS = Layouts.offset(Structs.KMIP_ERROR_VALUES, "server_versions");
    private static final long WAITED_MS = Layouts.offset(Structs.KMIP_ERROR_VALUES, "waited_ms");
    private static final long VENDOR_ITEM = Layouts.offset(Structs.KMIP_ERROR_VALUES, "vendor_item");
    private static final long PRODUCT = Layouts.offset(Structs.KMIP_ERROR_VALUES, "product");
    private static final long PRODUCT_VERSION = Layouts.offset(Structs.KMIP_ERROR_VALUES, "product_version");
    private static final long PROFILE_FILE = Layouts.offset(Structs.KMIP_ERROR_VALUES, "profile_file");
    private static final long PROFILE_LINE = Layouts.offset(Structs.KMIP_ERROR_VALUES, "profile_line");
    private static final long PROFILE_COLUMN = Layouts.offset(Structs.KMIP_ERROR_VALUES, "profile_column");
    private static final long PROFILE_KEY = Layouts.offset(Structs.KMIP_ERROR_VALUES, "profile_key");

    /** A copy of the values the error has, or null if it has none or the library is older than 1.4.0. */
    @SuppressWarnings("restricted") // a structure of the error, read while it is there
    static ErrorValues of(MemorySegment error) {
        if (!Library.has("kmip_error_get_values")) {
            return null;
        }
        MemorySegment pointer = Native.kmip_error_get_values(error);
        if (pointer.equals(MemorySegment.NULL)) {
            return null;
        }
        MemorySegment values = pointer.reinterpret(Structs.KMIP_ERROR_VALUES.byteSize());
        long waited = values.get(JAVA_LONG, WAITED_MS);
        return new ErrorValues(Read.text(values, REQUESTED_IDENTIFIER), Read.text(values, ANSWERED_IDENTIFIER),
            Objects.requireNonNullElse(Read.integers(values, UNREADABLE_ATTRIBUTES), List.of()),
            Objects.requireNonNullElse(Read.texts(values, SERVER_VERSIONS), List.of()),
            waited < 0 ? null : Duration.ofMillis(waited), Read.text(values, VENDOR_ITEM),
            Read.text(values, PRODUCT), Read.text(values, PRODUCT_VERSION), Read.text(values, PROFILE_FILE),
            (int) values.get(JAVA_LONG, PROFILE_LINE), (int) values.get(JAVA_LONG, PROFILE_COLUMN),
            Read.text(values, PROFILE_KEY));
    }
}
