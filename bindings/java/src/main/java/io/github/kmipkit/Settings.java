package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemorySegment;
import java.util.Objects;

/**
 * The settings of a connection, a call or a profile as one value
 * ({@code kmip_settings} in C): how a message is written in JSON and XML and
 * how strictly its response is read, where servers differ (docs/profiles.md).
 * Each is null when it says nothing about it: the next level decides (a
 * call, then the connection, then its profile, then the standard).
 *
 * <pre>{@code
 * Settings numbers = new Settings().maskNames(MaskNames.NUMBER);
 * ClientOptions options = new ClientOptions().host("kms.example.com").settings(numbers);
 * client.setSettings(new Settings().enumerationNames(EnumerationNames.HEXADECIMAL));
 * Settings used = client.settings();             // both, and the profile's
 * }</pre>
 *
 * <p>It is immutable: each wither returns a new value. Given to
 * {@link ClientOptions#settings}, {@link Call#settings}, {@link Batch#settings}
 * or {@link Client#setSettings}, what it says is set over what was set
 * before, and what it does not say stays. The agreement on the version
 * ({@link Negotiation}) is not here: the connection makes it once, when it
 * opens ({@link ClientOptions#negotiation}). {@link #keepUnreadAnswer} is
 * here, but no profile sets it: it is for diagnosing, not a property of a
 * server. Nor does any profile set {@link #identifierCheck}.
 */
public final class Settings {
    private static final long SIZE = Layouts.offset(Structs.KMIP_SETTINGS, "size");
    private static final long TAG_NAMES = Layouts.offset(Structs.KMIP_SETTINGS, "tag_names");
    private static final long ENUMERATION_NAMES = Layouts.offset(Structs.KMIP_SETTINGS, "enumeration_names");
    private static final long MASK_NAMES = Layouts.offset(Structs.KMIP_SETTINGS, "mask_names");
    private static final long EXTENSION_NAMES = Layouts.offset(Structs.KMIP_SETTINGS, "extension_names");
    private static final long JSON_NUMBERS = Layouts.offset(Structs.KMIP_SETTINGS, "json_numbers");
    private static final long JSON_DATE_TIMES = Layouts.offset(Structs.KMIP_SETTINGS, "json_date_times");
    private static final long STRUCTURE_TYPES = Layouts.offset(Structs.KMIP_SETTINGS, "structure_types");
    private static final long XML_NAMESPACE = Layouts.offset(Structs.KMIP_SETTINGS, "xml_namespace");
    private static final long TEXT_READING = Layouts.offset(Structs.KMIP_SETTINGS, "text_reading");
    private static final long UNREADABLE_ATTRIBUTES =
        Layouts.offset(Structs.KMIP_SETTINGS, "unreadable_attributes");
    private static final long KEEP_UNREAD_ANSWER = Layouts.offset(Structs.KMIP_SETTINGS, "keep_unread_answer");
    private static final long IDENTIFIER_CHECK = Layouts.offset(Structs.KMIP_SETTINGS, "identifier_check");

    private final TagNames tagNames;
    private final EnumerationNames enumerationNames;
    private final MaskNames maskNames;
    private final ExtensionNames extensionNames;
    private final JsonNumbers jsonNumbers;
    private final JsonDateTimes jsonDateTimes;
    private final StructureTypes structureTypes;
    private final XmlNamespace xmlNamespace;
    private final TextReading textReading;
    private final UnreadableAttributes unreadableAttributes;
    private final Integer keepUnreadAnswer;
    private final IdentifierCheck identifierCheck;

    /** Settings that say nothing: every choice is left to the next level. */
    public Settings() {
        this(null, null, null, null, null, null, null, null, null, null, null, null);
    }

    private Settings(TagNames tagNames, EnumerationNames enumerationNames, MaskNames maskNames,
            ExtensionNames extensionNames, JsonNumbers jsonNumbers, JsonDateTimes jsonDateTimes,
            StructureTypes structureTypes, XmlNamespace xmlNamespace, TextReading textReading,
            UnreadableAttributes unreadableAttributes, Integer keepUnreadAnswer, IdentifierCheck identifierCheck) {
        this.tagNames = tagNames;
        this.enumerationNames = enumerationNames;
        this.maskNames = maskNames;
        this.extensionNames = extensionNames;
        this.jsonNumbers = jsonNumbers;
        this.jsonDateTimes = jsonDateTimes;
        this.structureTypes = structureTypes;
        this.xmlNamespace = xmlNamespace;
        this.textReading = textReading;
        this.unreadableAttributes = unreadableAttributes;
        this.keepUnreadAnswer = keepUnreadAnswer;
        this.identifierCheck = identifierCheck;
    }

    /**
     * How the tags of KMIP are written in JSON and XML.
     *
     * @return how, or null if these settings say nothing about it
     */
    public TagNames tagNames() {
        return tagNames;
    }

    /**
     * These settings, saying how the tags of KMIP are written.
     *
     * @param names how, or null to say nothing
     * @return new settings
     */
    public Settings tagNames(TagNames names) {
        return new Settings(names, enumerationNames, maskNames, extensionNames, jsonNumbers, jsonDateTimes,
            structureTypes, xmlNamespace, textReading, unreadableAttributes, keepUnreadAnswer, identifierCheck);
    }

    /**
     * How the values of enumerations are written in JSON and XML.
     *
     * @return how, or null if these settings say nothing about it
     */
    public EnumerationNames enumerationNames() {
        return enumerationNames;
    }

    /**
     * These settings, saying how the values of enumerations are written.
     *
     * @param names how, or null to say nothing
     * @return new settings
     */
    public Settings enumerationNames(EnumerationNames names) {
        return new Settings(tagNames, names, maskNames, extensionNames, jsonNumbers, jsonDateTimes,
            structureTypes, xmlNamespace, textReading, unreadableAttributes, keepUnreadAnswer, identifierCheck);
    }

    /**
     * How masks are written in JSON and XML.
     *
     * @return how, or null if these settings say nothing about it
     */
    public MaskNames maskNames() {
        return maskNames;
    }

    /**
     * These settings, saying how masks are written.
     *
     * @param names how, or null to say nothing
     * @return new settings
     */
    public Settings maskNames(MaskNames names) {
        return new Settings(tagNames, enumerationNames, names, extensionNames, jsonNumbers, jsonDateTimes,
            structureTypes, xmlNamespace, textReading, unreadableAttributes, keepUnreadAnswer, identifierCheck);
    }

    /**
     * How the items of a vendor are written in JSON and XML.
     *
     * @return how, or null if these settings say nothing about it
     */
    public ExtensionNames extensionNames() {
        return extensionNames;
    }

    /**
     * These settings, saying how the items of a vendor are written.
     *
     * @param names how, or null to say nothing
     * @return new settings
     */
    public Settings extensionNames(ExtensionNames names) {
        return new Settings(tagNames, enumerationNames, maskNames, names, jsonNumbers, jsonDateTimes,
            structureTypes, xmlNamespace, textReading, unreadableAttributes, keepUnreadAnswer, identifierCheck);
    }

    /**
     * How numbers are written in JSON.
     *
     * @return how, or null if these settings say nothing about it
     */
    public JsonNumbers jsonNumbers() {
        return jsonNumbers;
    }

    /**
     * These settings, saying how numbers are written in JSON.
     *
     * @param numbers how, or null to say nothing
     * @return new settings
     */
    public Settings jsonNumbers(JsonNumbers numbers) {
        return new Settings(tagNames, enumerationNames, maskNames, extensionNames, numbers, jsonDateTimes,
            structureTypes, xmlNamespace, textReading, unreadableAttributes, keepUnreadAnswer, identifierCheck);
    }

    /**
     * How Date-Time values are written in JSON.
     *
     * @return how, or null if these settings say nothing about it
     */
    public JsonDateTimes jsonDateTimes() {
        return jsonDateTimes;
    }

    /**
     * These settings, saying how Date-Time values are written in JSON.
     *
     * @param dateTimes how, or null to say nothing
     * @return new settings
     */
    public Settings jsonDateTimes(JsonDateTimes dateTimes) {
        return new Settings(tagNames, enumerationNames, maskNames, extensionNames, jsonNumbers, dateTimes,
            structureTypes, xmlNamespace, textReading, unreadableAttributes, keepUnreadAnswer, identifierCheck);
    }

    /**
     * Whether structures are written with their type in JSON and XML.
     *
     * @return whether, or null if these settings say nothing about it
     */
    public StructureTypes structureTypes() {
        return structureTypes;
    }

    /**
     * These settings, saying whether structures are written with their type.
     *
     * @param types whether, or null to say nothing
     * @return new settings
     */
    public Settings structureTypes(StructureTypes types) {
        return new Settings(tagNames, enumerationNames, maskNames, extensionNames, jsonNumbers, jsonDateTimes,
            types, xmlNamespace, textReading, unreadableAttributes, keepUnreadAnswer, identifierCheck);
    }

    /**
     * Whether an XML message is in KMIP's namespace.
     *
     * @return whether, or null if these settings say nothing about it
     */
    public XmlNamespace xmlNamespace() {
        return xmlNamespace;
    }

    /**
     * These settings, saying whether an XML message is in KMIP's namespace.
     *
     * @param namespace whether, or null to say nothing
     * @return new settings
     */
    public Settings xmlNamespace(XmlNamespace namespace) {
        return new Settings(tagNames, enumerationNames, maskNames, extensionNames, jsonNumbers, jsonDateTimes,
            structureTypes, namespace, textReading, unreadableAttributes, keepUnreadAnswer, identifierCheck);
    }

    /**
     * How strictly a response in JSON or XML is read.
     *
     * @return how, or null if these settings say nothing about it
     */
    public TextReading textReading() {
        return textReading;
    }

    /**
     * These settings, saying how strictly a response in JSON or XML is read.
     *
     * @param reading how, or null to say nothing
     * @return new settings
     */
    public Settings textReading(TextReading reading) {
        return new Settings(tagNames, enumerationNames, maskNames, extensionNames, jsonNumbers, jsonDateTimes,
            structureTypes, xmlNamespace, reading, unreadableAttributes, keepUnreadAnswer, identifierCheck);
    }

    /**
     * What to do with an attribute of a response that cannot be read.
     *
     * @return what, or null if these settings say nothing about it
     */
    public UnreadableAttributes unreadableAttributes() {
        return unreadableAttributes;
    }

    /**
     * These settings, saying what to do with an attribute that cannot be read.
     *
     * @param what what, or null to say nothing
     * @return new settings
     */
    public Settings unreadableAttributes(UnreadableAttributes what) {
        return new Settings(tagNames, enumerationNames, maskNames, extensionNames, jsonNumbers, jsonDateTimes,
            structureTypes, xmlNamespace, textReading, what, keepUnreadAnswer, identifierCheck);
    }

    /**
     * How many bytes of an answer that cannot be read are kept in the
     * exception ({@link KmipException#unreadAnswer()}): 0 keeps nothing.
     *
     * @return the most bytes, or null if these settings say nothing about it
     */
    public Integer keepUnreadAnswer() {
        return keepUnreadAnswer;
    }

    /**
     * These settings, saying how many bytes of an answer that arrived whole
     * and cannot be read (TTLV that is not valid, JSON or XML that is not
     * KMIP) are kept in the exception, for {@link KmipException#unreadAnswer()}.
     * 0 keeps nothing, which turns it off over a level that turned it on;
     * more than {@link UnreadAnswer#MAX} (1 MiB) keeps that many. Off unless
     * a level says otherwise, and no profile does. The answer can hold
     * secrets (keys, passwords): for diagnosing a server only.
     *
     * @param bytes the most bytes, 0 for none, or null to say nothing
     * @return new settings
     * @throws IllegalArgumentException if it is negative
     */
    public Settings keepUnreadAnswer(Integer bytes) {
        return new Settings(tagNames, enumerationNames, maskNames, extensionNames, jsonNumbers, jsonDateTimes,
            structureTypes, xmlNamespace, textReading, unreadableAttributes, bytes(bytes), identifierCheck);
    }

    /**
     * Whether a response must be about the object its request named.
     *
     * @return whether, or null if these settings say nothing about it
     */
    public IdentifierCheck identifierCheck() {
        return identifierCheck;
    }

    /**
     * These settings, saying whether a response to an operation on one
     * object must carry the <em>Unique Identifier</em> its request named
     * ({@link IdentifierCheck#MATCH}, the default) or is not compared
     * ({@link IdentifierCheck#OFF}). No profile sets it.
     *
     * @param check whether, or null to say nothing
     * @return new settings
     */
    public Settings identifierCheck(IdentifierCheck check) {
        return new Settings(tagNames, enumerationNames, maskNames, extensionNames, jsonNumbers, jsonDateTimes,
            structureTypes, xmlNamespace, textReading, unreadableAttributes, keepUnreadAnswer, check);
    }

    /** A number of bytes to keep, refused if negative. */
    static Integer bytes(Integer bytes) {
        if (bytes != null && bytes < 0) {
            throw new IllegalArgumentException("keepUnreadAnswer: a number of bytes, 0 or more, not " + bytes);
        }
        return bytes;
    }

    /** {@code keep_unread_answer} of the C ABI: 0 says nothing, -1 keeps nothing. */
    static long keepNumber(Integer bytes) {
        if (bytes == null) {
            return 0;
        }
        return bytes == 0 ? -1 : bytes;
    }

    /**
     * These settings, and those of {@code fallback} for what these do not
     * say: a call's over its connection's, for instance.
     *
     * <pre>{@code
     * Settings call = new Settings().maskNames(MaskNames.NUMBER);
     * Settings connection = new Settings().maskNames(MaskNames.BY_NAME).tagNames(TagNames.HEXADECIMAL);
     * Settings used = call.or(connection);   // maskNames NUMBER, tagNames HEXADECIMAL
     * }</pre>
     *
     * @param fallback what applies where these say nothing
     * @return new settings
     */
    public Settings or(Settings fallback) {
        Objects.requireNonNull(fallback, "fallback");
        return new Settings(
            tagNames != null ? tagNames : fallback.tagNames,
            enumerationNames != null ? enumerationNames : fallback.enumerationNames,
            maskNames != null ? maskNames : fallback.maskNames,
            extensionNames != null ? extensionNames : fallback.extensionNames,
            jsonNumbers != null ? jsonNumbers : fallback.jsonNumbers,
            jsonDateTimes != null ? jsonDateTimes : fallback.jsonDateTimes,
            structureTypes != null ? structureTypes : fallback.structureTypes,
            xmlNamespace != null ? xmlNamespace : fallback.xmlNamespace,
            textReading != null ? textReading : fallback.textReading,
            unreadableAttributes != null ? unreadableAttributes : fallback.unreadableAttributes,
            keepUnreadAnswer != null ? keepUnreadAnswer : fallback.keepUnreadAnswer,
            identifierCheck != null ? identifierCheck : fallback.identifierCheck);
    }

    /** A {@code kmip_settings} that says what these do. */
    MemorySegment write(Marshal marshal) {
        MemorySegment c = marshal.allocate(Structs.KMIP_SETTINGS);
        c.set(JAVA_LONG, SIZE, Structs.KMIP_SETTINGS.byteSize());
        c.set(JAVA_INT, TAG_NAMES, tagNames == null ? 0 : tagNames.number());
        c.set(JAVA_INT, ENUMERATION_NAMES, enumerationNames == null ? 0 : enumerationNames.number());
        c.set(JAVA_INT, MASK_NAMES, maskNames == null ? 0 : maskNames.number());
        c.set(JAVA_INT, EXTENSION_NAMES, extensionNames == null ? 0 : extensionNames.number());
        c.set(JAVA_INT, JSON_NUMBERS, jsonNumbers == null ? 0 : jsonNumbers.number());
        c.set(JAVA_INT, JSON_DATE_TIMES, jsonDateTimes == null ? 0 : jsonDateTimes.number());
        c.set(JAVA_INT, STRUCTURE_TYPES, structureTypes == null ? 0 : structureTypes.number());
        c.set(JAVA_INT, XML_NAMESPACE, xmlNamespace == null ? 0 : xmlNamespace.number());
        c.set(JAVA_INT, TEXT_READING, textReading == null ? 0 : textReading.number());
        c.set(JAVA_INT, UNREADABLE_ATTRIBUTES, unreadableAttributes == null ? 0 : unreadableAttributes.number());
        c.set(JAVA_LONG, KEEP_UNREAD_ANSWER, keepNumber(keepUnreadAnswer));
        c.set(JAVA_INT, IDENTIFIER_CHECK, identifierCheck == null ? 0 : identifierCheck.number());
        return c;
    }

    /** An empty {@code kmip_settings} for the library to fill, its size set. */
    static MemorySegment empty(Marshal marshal) {
        MemorySegment c = marshal.allocate(Structs.KMIP_SETTINGS);
        c.set(JAVA_LONG, SIZE, Structs.KMIP_SETTINGS.byteSize());
        return c;
    }

    /** What a {@code kmip_settings} the library filled says. */
    static Settings read(MemorySegment c) {
        int tag = c.get(JAVA_INT, TAG_NAMES);
        int enumeration = c.get(JAVA_INT, ENUMERATION_NAMES);
        int mask = c.get(JAVA_INT, MASK_NAMES);
        int extension = c.get(JAVA_INT, EXTENSION_NAMES);
        int numbers = c.get(JAVA_INT, JSON_NUMBERS);
        int dateTimes = c.get(JAVA_INT, JSON_DATE_TIMES);
        int types = c.get(JAVA_INT, STRUCTURE_TYPES);
        int namespace = c.get(JAVA_INT, XML_NAMESPACE);
        int reading = c.get(JAVA_INT, TEXT_READING);
        int unreadable = c.get(JAVA_INT, UNREADABLE_ATTRIBUTES);
        long keep = c.get(JAVA_LONG, KEEP_UNREAD_ANSWER);
        int identifiers = c.get(JAVA_INT, IDENTIFIER_CHECK);
        return new Settings(
            tag == 0 ? null : TagNames.of(tag),
            enumeration == 0 ? null : EnumerationNames.of(enumeration),
            mask == 0 ? null : MaskNames.of(mask),
            extension == 0 ? null : ExtensionNames.of(extension),
            numbers == 0 ? null : JsonNumbers.of(numbers),
            dateTimes == 0 ? null : JsonDateTimes.of(dateTimes),
            types == 0 ? null : StructureTypes.of(types),
            namespace == 0 ? null : XmlNamespace.of(namespace),
            reading == 0 ? null : TextReading.of(reading),
            unreadable == 0 ? null : UnreadableAttributes.of(unreadable),
            keep == 0 ? null : (int) Math.max(0, Math.min(keep, Integer.MAX_VALUE)),
            identifiers == 0 ? null : IdentifierCheck.of(identifiers));
    }

    /**
     * How a client with these settings writes and reads JSON and XML, the
     * standard for what they do not say: for an item ({@link
     * Item#encode(Encoding, Naming)}) or a listener ({@link
     * ListenerOptions#naming(Naming)}) that should do as the client does. From
     * 1.6.0 on.
     *
     * <pre>{@code
     * Naming names = client.settings().naming("Cosmian KMS");
     * }</pre>
     *
     * @param products the products whose names are understood, which are not
     *     in the settings ({@link Naming#vendor})
     * @return a new naming
     */
    public Naming naming(String... products) {
        Naming naming = new Naming()
            .vendorNames(extensionNames == ExtensionNames.BY_NAME)
            .hexadecimalEnumerations(enumerationNames == EnumerationNames.HEXADECIMAL)
            .hexadecimalTags(tagNames == TagNames.HEXADECIMAL)
            .maskNumbers(maskNames == MaskNames.NUMBER)
            .hexadecimalNumbers(jsonNumbers == JsonNumbers.HEXADECIMAL)
            .hexadecimalDateTimes(jsonDateTimes == JsonDateTimes.HEXADECIMAL)
            .structureTypes(structureTypes == StructureTypes.WRITTEN)
            .xmlNamespace(xmlNamespace == XmlNamespace.WRITTEN)
            .strictReading(textReading == TextReading.STRICT);
        for (String product : products) {
            naming.vendor(product);
        }
        return naming;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Settings that
            && tagNames == that.tagNames
            && enumerationNames == that.enumerationNames
            && maskNames == that.maskNames
            && extensionNames == that.extensionNames
            && jsonNumbers == that.jsonNumbers
            && jsonDateTimes == that.jsonDateTimes
            && structureTypes == that.structureTypes
            && xmlNamespace == that.xmlNamespace
            && textReading == that.textReading
            && unreadableAttributes == that.unreadableAttributes
            && Objects.equals(keepUnreadAnswer, that.keepUnreadAnswer)
            && identifierCheck == that.identifierCheck;
    }

    @Override
    public int hashCode() {
        return Objects.hash(tagNames, enumerationNames, maskNames, extensionNames, jsonNumbers, jsonDateTimes,
            structureTypes, xmlNamespace, textReading, unreadableAttributes, keepUnreadAnswer, identifierCheck);
    }

    /** What these settings say, leaving out what they do not: {@code Settings[maskNames=NUMBER]}. */
    @Override
    public String toString() {
        return Show.structure("Settings",
            "tagNames", tagNames,
            "enumerationNames", enumerationNames,
            "maskNames", maskNames,
            "extensionNames", extensionNames,
            "jsonNumbers", jsonNumbers,
            "jsonDateTimes", jsonDateTimes,
            "structureTypes", structureTypes,
            "xmlNamespace", xmlNamespace,
            "textReading", textReading,
            "unreadableAttributes", unreadableAttributes,
            "keepUnreadAnswer", keepUnreadAnswer,
            "identifierCheck", identifierCheck);
    }
}
