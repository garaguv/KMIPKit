package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;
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
 * @param itemName the version of KMIP ({@code kmipVersion}), or that of the
 *     vendor's product ({@code productVersion}), lacks something of the
 *     request: the name of the field, tag or value
 * @param kmipVersion the version of KMIP that lacks it, or the one of a
 *     message the library does not support: {@code "2.1"}
 * @param product the vendor's product, or the one a profile was asked for
 * @param productVersion its version: {@code "5.30.0"}
 * @param productVersions the profile is not prepared for that version:
 *     those it knows
 * @param tag the tag of the item that is wrong, missing or not expected in
 *     a message; null for any other failure
 * @param parentTag the tag of the structure that lacks it, or that it does
 *     not belong in; null if the failure does not say
 * @param expectedTag the tag that was expected instead of {@code tag}; null
 *     if the failure is not that
 * @param expectedType the type KMIP gives the item, which has another
 *     ({@link io.github.kmipkit.spec.ItemType}); null if the failure is
 *     not that
 * @param foundType the type the item has, or the number that is none; null
 *     if the failure does not say
 * @param ttlvProblem what is wrong with the TTLV
 * @param ttlvValue the number {@code ttlvProblem} is about: the length, the
 *     boolean, or the levels a message to send can have; 0 for the others
 * @param ttlvOffset the byte of the message where the TTLV is wrong, from
 *     0; -1 for any other failure
 * @param itemPath where the JSON or XML is wrong: {@code
 *     "ResponseMessage/BatchItem/Operation"}
 * @param problem what is wrong, alone: with a value of an item, a JSON or
 *     XML document or a profile
 * @param step what a call of several requests was doing when it stopped, and
 *     how to go on ({@code interrupted}). The other values are those of that failure
 * @param profileFile a profile was refused: its file, if it was read from one
 * @param profileLine the line, from 1; 0 when it is about the whole profile
 * @param profileColumn the column, from 1; 0 with no line
 * @param profileKey the key the problem is in: {@code "settings[2].value"}
 * @param missing whether the item {@code tag} is missing in the structure
 *     {@code parentTag}
 * @param unexpected whether the item {@code tag} does not belong in the
 *     structure {@code parentTag}, or is in it more times than KMIP allows
 * @param setting a setting of TLS cannot be used: which, by the name of its
 *     field in C ({@code "key_passphrase"}), the same word in every language. From 1.5.0 on
 * @param interrupted a call of several requests stopped after one of them did
 *     something, or may have: the next four say what. From 2.0.0 on
 * @param during the request that did not go well
 *     ({@link io.github.kmipkit.spec.Operation}); null for any other failure. From 2.0.0 on
 * @param mayRepeat whether making the same call again can do nothing twice. From 2.0.0 on
 * @param done what was done to objects of the program, in order. From 2.0.0 on
 * @param left what the call made and is in the server, or may be. From 2.0.0 on
 */
public record ErrorValues(
        String requestedIdentifier,
        String answeredIdentifier,
        List<Integer> unreadableAttributes,
        List<String> serverVersions,
        Duration waited,
        String itemName,
        String kmipVersion,
        String product,
        String productVersion,
        List<String> productVersions,
        Integer tag,
        Integer parentTag,
        Integer expectedTag,
        Integer expectedType,
        Integer foundType,
        TtlvProblem ttlvProblem,
        long ttlvValue,
        long ttlvOffset,
        String itemPath,
        String problem,
        String step,
        String profileFile,
        int profileLine,
        int profileColumn,
        String profileKey,
        boolean missing,
        boolean unexpected,
        String setting,
        boolean interrupted,
        Integer during,
        boolean mayRepeat,
        List<Done> done,
        List<Left> left) implements Serializable {
    private static final long REQUESTED_IDENTIFIER = Layouts.offset(Structs.KMIP_ERROR_VALUES, "requested_identifier");
    private static final long ANSWERED_IDENTIFIER = Layouts.offset(Structs.KMIP_ERROR_VALUES, "answered_identifier");
    private static final long UNREADABLE_ATTRIBUTES = Layouts.offset(Structs.KMIP_ERROR_VALUES, "unreadable_attributes");
    private static final long SERVER_VERSIONS = Layouts.offset(Structs.KMIP_ERROR_VALUES, "server_versions");
    private static final long WAITED_MS = Layouts.offset(Structs.KMIP_ERROR_VALUES, "waited_ms");
    private static final long ITEM_NAME = Layouts.offset(Structs.KMIP_ERROR_VALUES, "item_name");
    private static final long KMIP_VERSION = Layouts.offset(Structs.KMIP_ERROR_VALUES, "kmip_version");
    private static final long PRODUCT = Layouts.offset(Structs.KMIP_ERROR_VALUES, "product");
    private static final long PRODUCT_VERSION = Layouts.offset(Structs.KMIP_ERROR_VALUES, "product_version");
    private static final long PRODUCT_VERSIONS = Layouts.offset(Structs.KMIP_ERROR_VALUES, "product_versions");
    private static final long TAG = Layouts.offset(Structs.KMIP_ERROR_VALUES, "tag");
    private static final long PARENT_TAG = Layouts.offset(Structs.KMIP_ERROR_VALUES, "parent_tag");
    private static final long EXPECTED_TAG = Layouts.offset(Structs.KMIP_ERROR_VALUES, "expected_tag");
    private static final long EXPECTED_TYPE = Layouts.offset(Structs.KMIP_ERROR_VALUES, "expected_type");
    private static final long FOUND_TYPE = Layouts.offset(Structs.KMIP_ERROR_VALUES, "found_type");
    private static final long TTLV_PROBLEM = Layouts.offset(Structs.KMIP_ERROR_VALUES, "ttlv_problem");
    private static final long TTLV_VALUE = Layouts.offset(Structs.KMIP_ERROR_VALUES, "ttlv_value");
    private static final long TTLV_OFFSET = Layouts.offset(Structs.KMIP_ERROR_VALUES, "ttlv_offset");
    private static final long ITEM_PATH = Layouts.offset(Structs.KMIP_ERROR_VALUES, "item_path");
    private static final long PROBLEM = Layouts.offset(Structs.KMIP_ERROR_VALUES, "problem");
    private static final long STEP = Layouts.offset(Structs.KMIP_ERROR_VALUES, "step");
    private static final long PROFILE_FILE = Layouts.offset(Structs.KMIP_ERROR_VALUES, "profile_file");
    private static final long PROFILE_LINE = Layouts.offset(Structs.KMIP_ERROR_VALUES, "profile_line");
    private static final long PROFILE_COLUMN = Layouts.offset(Structs.KMIP_ERROR_VALUES, "profile_column");
    private static final long PROFILE_KEY = Layouts.offset(Structs.KMIP_ERROR_VALUES, "profile_key");
    private static final long MISSING = Layouts.offset(Structs.KMIP_ERROR_VALUES, "missing");
    private static final long UNEXPECTED = Layouts.offset(Structs.KMIP_ERROR_VALUES, "unexpected");
    private static final long SETTING = Layouts.offset(Structs.KMIP_ERROR_VALUES, "setting");
    private static final long INTERRUPTED = Layouts.offset(Structs.KMIP_ERROR_VALUES, "interrupted");
    private static final long DURING = Layouts.offset(Structs.KMIP_ERROR_VALUES, "during");
    private static final long MAY_REPEAT = Layouts.offset(Structs.KMIP_ERROR_VALUES, "may_repeat");
    private static final long DONE = Layouts.offset(Structs.KMIP_ERROR_VALUES, "done");
    private static final long LEFT = Layouts.offset(Structs.KMIP_ERROR_VALUES, "left");

    /** A copy of the values the error has, or null if it has none. */
    @SuppressWarnings("restricted") // a structure of the error, read while it is there
    static ErrorValues of(MemorySegment error) {
        MemorySegment pointer = Native.kmip_error_get_values(error);
        if (pointer.equals(MemorySegment.NULL)) {
            return null;
        }
        MemorySegment values = pointer.reinterpret(Structs.KMIP_ERROR_VALUES.byteSize());
        long waited = values.get(JAVA_LONG, WAITED_MS);
        TtlvProblem problem = TtlvProblem.of(values.get(JAVA_INT, TTLV_PROBLEM));
        return new ErrorValues(Read.text(values, REQUESTED_IDENTIFIER), Read.text(values, ANSWERED_IDENTIFIER),
            Objects.requireNonNullElse(Read.integers(values, UNREADABLE_ATTRIBUTES), List.of()),
            Objects.requireNonNullElse(Read.texts(values, SERVER_VERSIONS), List.of()),
            waited < 0 ? null : Duration.ofMillis(waited),
            Read.text(values, ITEM_NAME),
            Read.text(values, KMIP_VERSION),
            Read.text(values, PRODUCT),
            Read.text(values, PRODUCT_VERSION),
            Objects.requireNonNullElse(Read.texts(values, PRODUCT_VERSIONS), List.of()),
            said(values.get(JAVA_INT, TAG), problem == TtlvProblem.INVALID_TAG),
            said(values.get(JAVA_INT, PARENT_TAG), false),
            said(values.get(JAVA_INT, EXPECTED_TAG), false),
            said(values.get(JAVA_INT, EXPECTED_TYPE), false),
            said(values.get(JAVA_INT, FOUND_TYPE), problem == TtlvProblem.UNKNOWN_ITEM_TYPE),
            problem,
            values.get(JAVA_LONG, TTLV_VALUE),
            values.get(JAVA_LONG, TTLV_OFFSET),
            Read.text(values, ITEM_PATH),
            Read.text(values, PROBLEM),
            Read.text(values, STEP),
            Read.text(values, PROFILE_FILE),
            (int) values.get(JAVA_LONG, PROFILE_LINE), (int) values.get(JAVA_LONG, PROFILE_COLUMN),
            Read.text(values, PROFILE_KEY),
            values.get(JAVA_BOOLEAN, MISSING), values.get(JAVA_BOOLEAN, UNEXPECTED),
            Read.text(values, SETTING),
            values.get(JAVA_BOOLEAN, INTERRUPTED),
            said(values.get(JAVA_INT, DURING), false),
            values.get(JAVA_BOOLEAN, MAY_REPEAT),
            Read.list(values, DONE, Structs.KMIP_DONE, Done::read),
            Read.list(values, LEFT, Structs.KMIP_LEFT, Left::read));
    }

    /** A zero is a value when it is what is wrong, and no value otherwise. */
    private static Integer said(int value, boolean wrong) {
        return value != 0 || wrong ? Integer.valueOf(value) : null;
    }
}
