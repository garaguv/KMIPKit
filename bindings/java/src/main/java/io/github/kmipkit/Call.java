package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import io.github.kmipkit.types.MessageExtension;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * What a request is sent with besides its own fields ({@code kmip_call} in C):
 * whether the server may perform it asynchronously, fields of a vendor after
 * those of KMIP, whether the values of enumerations are checked, and the
 * settings of this call where servers differ (and whether its response must
 * name the object the request named, {@link #identifierCheck}).
 *
 * <pre>{@code
 * Call call = new Call().asynchronous(AsynchronousIndicator.OPTIONAL);
 * try {
 *     client.send(request, call);
 * } catch (KmipException e) {
 *     if (e.kind() == ErrorKind.PENDING) {
 *         byte[] correlation = e.correlationValue(); // to give to Poll
 *     }
 * }
 * }</pre>
 *
 * <p>A setting of the call ({@link #maskNames}, {@link #enumerationNames}...)
 * comes before the same setting of the connection ({@link ClientOptions}),
 * which comes before the server's profile ({@link Profile}); what none says
 * is the standard's (docs/profiles.md). Not given (null, the default): the
 * connection decides.
 *
 * <pre>{@code
 * // This request only: its mask as a number, whatever the connection says.
 * client.send(request, new Call().maskNames(MaskNames.NUMBER));
 * }</pre>
 */
public final class Call implements Cloneable {
    private static final long SIZE = Layouts.offset(Structs.KMIP_CALL, "size");
    private static final long ASYNCHRONOUS = Layouts.offset(Structs.KMIP_CALL, "asynchronous");
    private static final long EXTENSIONS = Layouts.offset(Structs.KMIP_CALL, "extensions");
    private static final long VALUES_AS_GIVEN = Layouts.offset(Structs.KMIP_CALL, "values_as_given");
    private static final long TAG_NAMES = Layouts.offset(Structs.KMIP_CALL, "tag_names");
    private static final long ENUMERATION_NAMES = Layouts.offset(Structs.KMIP_CALL, "enumeration_names");
    private static final long MASK_NAMES = Layouts.offset(Structs.KMIP_CALL, "mask_names");
    private static final long EXTENSION_NAMES = Layouts.offset(Structs.KMIP_CALL, "extension_names");
    private static final long JSON_NUMBERS = Layouts.offset(Structs.KMIP_CALL, "json_numbers");
    private static final long JSON_DATE_TIMES = Layouts.offset(Structs.KMIP_CALL, "json_date_times");
    private static final long STRUCTURE_TYPES = Layouts.offset(Structs.KMIP_CALL, "structure_types");
    private static final long XML_NAMESPACE = Layouts.offset(Structs.KMIP_CALL, "xml_namespace");
    private static final long TEXT_READING = Layouts.offset(Structs.KMIP_CALL, "text_reading");
    private static final long UNREADABLE_ATTRIBUTES = Layouts.offset(Structs.KMIP_CALL, "unreadable_attributes");
    private static final long KEEP_UNREAD_ANSWER = Layouts.offset(Structs.KMIP_CALL, "keep_unread_answer");
    private static final long IDENTIFIER_CHECK = Layouts.offset(Structs.KMIP_CALL, "identifier_check");
    private static final long EXCHANGE_TIMEOUT = Layouts.offset(Structs.KMIP_CALL, "exchange_timeout_ms");
    private static final long CLIENT_CORRELATION_VALUE =
        Layouts.offset(Structs.KMIP_CALL, "client_correlation_value");
    private static final long HEADER_FIELDS = Layouts.offset(Structs.KMIP_CALL, "header_fields");
    private static final long SEND_ONCE = Layouts.offset(Structs.KMIP_CALL, "send_once");
    private static final long MESSAGE_EXTENSIONS = Layouts.offset(Structs.KMIP_CALL, "message_extensions");

    private int asynchronous;
    private final List<Item> extensions = new ArrayList<>();
    private final List<MessageExtension> messageExtensions = new ArrayList<>();
    private boolean valuesAsGiven;
    private TagNames tagNames;
    private EnumerationNames enumerationNames;
    private MaskNames maskNames;
    private ExtensionNames extensionNames;
    private JsonNumbers jsonNumbers;
    private JsonDateTimes jsonDateTimes;
    private StructureTypes structureTypes;
    private XmlNamespace xmlNamespace;
    private TextReading textReading;
    private UnreadableAttributes unreadableAttributes;
    private Integer keepUnreadAnswer;
    private IdentifierCheck identifierCheck;
    private java.time.Duration exchangeTimeout;
    private String clientCorrelationValue;
    private HeaderFields headerFields;
    private boolean sendOnce;

    /** Nothing more than the request. */
    public Call() {}

    /**
     * Whether the server may perform the request asynchronously
     * ({@link io.github.kmipkit.spec.AsynchronousIndicator}): Optional lets it,
     * Mandatory requires it, Prohibited forbids it. 0 (the default): nothing
     * is said, which a server takes as Prohibited. A server that takes the
     * request without performing it yet answers {@link ErrorKind#PENDING}.
     *
     * @param indicator the value
     * @return this call
     */
    public Call asynchronous(int indicator) {
        this.asynchronous = indicator;
        return this;
    }

    /**
     * A field of a vendor to send after those of the request: an item built
     * from a tag of the vendor. For a vendor's <em>attribute</em>,
     * {@link Attributes#addItem(Item)} instead.
     *
     * @param extension the field
     * @return this call
     */
    public Call extension(Item extension) {
        extensions.add(Objects.requireNonNull(extension, "extension"));
        return this;
    }

    /**
     * A <em>Message Extension</em> of the request: what a vendor lets a client
     * say beside the payload. A server that does not know a critical one
     * refuses the request, and ignores one that is not critical. From 1.5.0
     * on.
     *
     * @param extension the extension
     * @return this call
     */
    public Call messageExtension(MessageExtension extension) {
        messageExtensions.add(Objects.requireNonNull(extension, "extension"));
        return this;
    }

    /**
     * Sends the values of enumerations as the numbers given, without
     * checking that the version of KMIP in use defines them: a value of KMIP
     * 3.0 in a message of 2.1, wherever it is in the request. Everything else
     * is checked as always. For what a server accepts and KMIP does not say,
     * and for testing servers.
     *
     * @param asGiven true to send them unchecked
     * @return this call
     */
    public Call valuesAsGiven(boolean asGiven) {
        this.valuesAsGiven = asGiven;
        return this;
    }

    /**
     * How the tags of KMIP are written in JSON and XML for this call.
     *
     * @param names how, or null to leave it to the connection
     * @return this call
     */
    public Call tagNames(TagNames names) {
        this.tagNames = names;
        return this;
    }

    /**
     * How the values of enumerations are written in JSON and XML for this
     * call.
     *
     * @param names how, or null to leave it to the connection
     * @return this call
     */
    public Call enumerationNames(EnumerationNames names) {
        this.enumerationNames = names;
        return this;
    }

    /**
     * How masks are written in JSON and XML for this call.
     *
     * @param names how, or null to leave it to the connection
     * @return this call
     */
    public Call maskNames(MaskNames names) {
        this.maskNames = names;
        return this;
    }

    /**
     * How the items of a vendor are written in JSON and XML for this call.
     *
     * @param names how, or null to leave it to the connection
     * @return this call
     */
    public Call extensionNames(ExtensionNames names) {
        this.extensionNames = names;
        return this;
    }

    /**
     * How numbers are written in JSON for this call.
     *
     * @param numbers how, or null to leave it to the connection
     * @return this call
     */
    public Call jsonNumbers(JsonNumbers numbers) {
        this.jsonNumbers = numbers;
        return this;
    }

    /**
     * How Date-Time values are written in JSON for this call.
     *
     * @param dateTimes how, or null to leave it to the connection
     * @return this call
     */
    public Call jsonDateTimes(JsonDateTimes dateTimes) {
        this.jsonDateTimes = dateTimes;
        return this;
    }

    /**
     * Whether structures are written with their type in JSON and XML for
     * this call.
     *
     * @param types whether, or null to leave it to the connection
     * @return this call
     */
    public Call structureTypes(StructureTypes types) {
        this.structureTypes = types;
        return this;
    }

    /**
     * Whether the XML message of this call is in KMIP's namespace.
     *
     * @param namespace whether, or null to leave it to the connection
     * @return this call
     */
    public Call xmlNamespace(XmlNamespace namespace) {
        this.xmlNamespace = namespace;
        return this;
    }

    /**
     * How strictly the response to this call is read in JSON or XML.
     *
     * @param reading how, or null to leave it to the connection
     * @return this call
     */
    public Call textReading(TextReading reading) {
        this.textReading = reading;
        return this;
    }

    /**
     * What to do with an attribute of the response to this call that cannot
     * be read.
     *
     * @param what what to do, or null to leave it to the connection
     * @return this call
     */
    public Call unreadableAttributes(UnreadableAttributes what) {
        this.unreadableAttributes = what;
        return this;
    }

    /**
     * Keeps the start of an answer to this call that arrived whole and
     * cannot be read in the exception, where
     * {@link KmipException#unreadAnswer()} gives it: up to this many bytes,
     * as {@link ClientOptions#keepUnreadAnswer} says. 0 keeps nothing, even
     * if the connection keeps it.
     *
     * <p>The answer can hold secrets (keys, passwords): for diagnosing a
     * server only.
     *
     * @param bytes the most bytes, 0 for none, or null to leave it to the connection
     * @return this call
     * @throws IllegalArgumentException if it is negative
     */
    public Call keepUnreadAnswer(Integer bytes) {
        this.keepUnreadAnswer = Settings.bytes(bytes);
        return this;
    }

    /**
     * Whether the response to this call must be about the object the request
     * named: {@link IdentifierCheck#MATCH} fails a response that carries
     * another <em>Unique Identifier</em> with {@link ErrorKind#INVALID_RESPONSE},
     * {@link IdentifierCheck#OFF} does not compare it, whatever the
     * connection says.
     *
     * @param check whether, or null to leave it to the connection
     * @return this call
     */
    public Call identifierCheck(IdentifierCheck check) {
        this.identifierCheck = check;
        return this;
    }

    /**
     * The longest the exchange of this call may take, writing the request
     * and reading its whole response, instead of
     * {@link ClientOptions#exchangeTimeout}. When it passes the call fails
     * with {@link ErrorKind#TIMEOUT} and the connection is closed; the server
     * may still do what was asked. A negative duration is no limit; null:
     * what the connection says. Zero is refused; less than a millisecond is
     * a millisecond. Rust: {@code Call::timeout}.
     *
     * @param timeout the time, or null to leave it to the connection
     * @return this call
     * @throws IllegalArgumentException if it is zero
     */
    public Call exchangeTimeout(java.time.Duration timeout) {
        this.exchangeTimeout = ClientOptions.notZero(timeout, "exchangeTimeout");
        return this;
    }

    /**
     * The <em>Client Correlation Value</em> of the request header: a text of
     * the program's own, which a server may write in its logs, to find there
     * what this call did. Not the correlation value of an asynchronous
     * operation. Null, the default: none is sent. From 1.2.0 on.
     *
     * @param value the text, or null
     * @return this call
     */
    public Call clientCorrelationValue(String value) {
        this.clientCorrelationValue = value;
        return this;
    }

    /**
     * Other fields of the header of the request, before those of
     * {@link ClientOptions#headerFields}, field by field. Null, the default:
     * those of the connection. From 1.4.0 on.
     *
     * @param fields the fields, or null
     * @return this call
     */
    public Call headerFields(HeaderFields fields) {
        this.headerFields = fields;
        return this;
    }

    /**
     * Sets what {@code settings} says over what this call said before; what
     * it does not say stays as it was. The same as calling {@link #maskNames},
     * {@link #enumerationNames}... for each setting it says.
     *
     * @param settings the settings
     * @return this call
     */
    public Call settings(Settings settings) {
        Objects.requireNonNull(settings, "settings");
        Settings merged = settings.or(new Settings()
            .tagNames(tagNames).enumerationNames(enumerationNames).maskNames(maskNames)
            .extensionNames(extensionNames).jsonNumbers(jsonNumbers).jsonDateTimes(jsonDateTimes)
            .structureTypes(structureTypes).xmlNamespace(xmlNamespace).textReading(textReading)
            .unreadableAttributes(unreadableAttributes).keepUnreadAnswer(keepUnreadAnswer)
            .identifierCheck(identifierCheck));
        tagNames = merged.tagNames();
        enumerationNames = merged.enumerationNames();
        maskNames = merged.maskNames();
        extensionNames = merged.extensionNames();
        jsonNumbers = merged.jsonNumbers();
        jsonDateTimes = merged.jsonDateTimes();
        structureTypes = merged.structureTypes();
        xmlNamespace = merged.xmlNamespace();
        textReading = merged.textReading();
        unreadableAttributes = merged.unreadableAttributes();
        keepUnreadAnswer = merged.keepUnreadAnswer();
        identifierCheck = merged.identifierCheck();
        return this;
    }

    /** This call, for which an attribute that cannot be read is no error, if it does not say. */
    Call keeping() {
        if (unreadableAttributes != null) {
            return this;
        }
        try {
            return ((Call) super.clone()).unreadableAttributes(UnreadableAttributes.KEEP);
        } catch (CloneNotSupportedException impossible) {
            throw new AssertionError(impossible);
        }
    }

    /**
     * Says that the request is not sent again once it may have reached the
     * server, whatever {@link Retry} says of its operation. For
     * kmipkit-agility: it is not an API for programs and may change in any
     * release.
     *
     * @return this call
     */
    public Call sendOnce() {
        sendOnce = true;
        return this;
    }

    MemorySegment write(Marshal marshal) {
        MemorySegment structure = marshal.allocate(Structs.KMIP_CALL);
        structure.set(JAVA_LONG, SIZE, Structs.KMIP_CALL.byteSize());
        structure.set(JAVA_INT, ASYNCHRONOUS, asynchronous);
        marshal.items(structure, EXTENSIONS, extensions.isEmpty() ? null : extensions);
        structure.set(JAVA_BOOLEAN, VALUES_AS_GIVEN, valuesAsGiven);
        structure.set(JAVA_BOOLEAN, SEND_ONCE, sendOnce);
        structure.set(JAVA_INT, TAG_NAMES, tagNames == null ? 0 : tagNames.number());
        structure.set(JAVA_INT, ENUMERATION_NAMES, enumerationNames == null ? 0 : enumerationNames.number());
        structure.set(JAVA_INT, MASK_NAMES, maskNames == null ? 0 : maskNames.number());
        structure.set(JAVA_INT, EXTENSION_NAMES, extensionNames == null ? 0 : extensionNames.number());
        structure.set(JAVA_INT, JSON_NUMBERS, jsonNumbers == null ? 0 : jsonNumbers.number());
        structure.set(JAVA_INT, JSON_DATE_TIMES, jsonDateTimes == null ? 0 : jsonDateTimes.number());
        structure.set(JAVA_INT, STRUCTURE_TYPES, structureTypes == null ? 0 : structureTypes.number());
        structure.set(JAVA_INT, XML_NAMESPACE, xmlNamespace == null ? 0 : xmlNamespace.number());
        structure.set(JAVA_INT, TEXT_READING, textReading == null ? 0 : textReading.number());
        structure.set(JAVA_INT, UNREADABLE_ATTRIBUTES,
            unreadableAttributes == null ? 0 : unreadableAttributes.number());
        structure.set(JAVA_LONG, KEEP_UNREAD_ANSWER, Settings.keepNumber(keepUnreadAnswer));
        structure.set(JAVA_INT, IDENTIFIER_CHECK, identifierCheck == null ? 0 : identifierCheck.number());
        structure.set(JAVA_LONG, EXCHANGE_TIMEOUT, ClientOptions.millis(exchangeTimeout));
        structure.set(ADDRESS, CLIENT_CORRELATION_VALUE,
            marshal.cText(clientCorrelationValue, "Call.clientCorrelationValue"));
        structure.set(ADDRESS, HEADER_FIELDS, HeaderFields.write(marshal, headerFields));
        if (!messageExtensions.isEmpty()) {
            marshal.items(structure, MESSAGE_EXTENSIONS, Sending.items(messageExtensions));
        }
        return structure;
    }

    /** {@code call} as C, NULL for null. */
    static MemorySegment write(Marshal marshal, Call call) {
        return call == null ? MemorySegment.NULL : call.write(marshal);
    }

    @Override
    public String toString() {
        return Show.structure("Call",
            "asynchronous", asynchronous == 0 ? null : asynchronous,
            "extensions", extensions.isEmpty() ? null : extensions,
            "messageExtensions", messageExtensions.isEmpty() ? null : messageExtensions,
            "valuesAsGiven", valuesAsGiven ? true : null,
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
            "identifierCheck", identifierCheck,
            "exchangeTimeout", exchangeTimeout,
            "clientCorrelationValue", clientCorrelationValue,
            "headerFields", headerFields);
    }
}
