package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.MemorySegment;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.OptionalInt;
import java.util.stream.IntStream;

/**
 * What the library knows without a connection: the names the specification
 * gives to tags and values, the vendors it has the extensions of, and the
 * answer to a server's message for whoever carries the messages.
 */
@SuppressWarnings("restricted")
public final class Kmip {
    private Kmip() {}

    /**
     * The version of the native library ({@code "1.6.1"}), for information:
     * which release of {@code kmipkit_c} was loaded. Whether this jar can use
     * it is decided by {@link #abiVersion()}.
     *
     * @return the version
     */
    public static String libraryVersion() {
        return Read.cText(Native.kmip_library_version());
    }

    /**
     * The file the native library was loaded from, to know which of several
     * it was: the one the program names, or the copy of the jar's own (on
     * Linux and macOS it is removed as soon as it is loaded). Only its name
     * ({@code "libkmipkit_c.so"}) when Java or the system found it, since they do
     * not say where. From 1.3.0 on.
     *
     * @return the file, or its name
     * @throws UnsatisfiedLinkError if no library could be loaded, as every other
     *     method that uses it
     */
    public static String libraryPath() {
        return Library.path();
    }

    /**
     * The OpenSSL the native library runs with, as OpenSSL names itself
     * ({@code "OpenSSL 3.5.4 30 Sep 2025"}): the system's or the one built
     * into the library, read at run time. Whether a vulnerability of OpenSSL
     * reaches the program is a question of this version.
     *
     * @return the version
     */
    public static String openSslVersion() {
        return Read.cText(Native.kmip_openssl_version());
    }

    /**
     * Whether OpenSSL's FIPS module is in use by the native library, and
     * which: to write it in a log when a program starts, to refuse to start
     * without it, or to show it to an auditor. It is about the OpenSSL of the
     * library, not about the cryptography of Java, and it is read each time.
     * From 1.5.0 on.
     *
     * @return what OpenSSL says
     */
    public static FipsState fipsState() {
        return FipsState.read();
    }

    /**
     * The version of the binary interface of the native library that was
     * loaded. It is the one this jar was generated
     * for: a library of another ABI is refused when it is loaded
     * (docs/releases.md).
     *
     * @return the number
     */
    public static int abiVersion() {
        return Native.kmip_abi_version();
    }

    /**
     * Turns the library's logs on: each line, from {@code level} up, to the
     * {@link System.Logger} of its part of the library
     * ({@code io.github.kmipkit.client}, {@code .transport}, {@code .pool},
     * {@code .profiles}, {@code .listener}, {@code .ffi}), all under
     * {@code io.github.kmipkit}. Whatever the program's logging is
     * (java.util.logging by default, or SLF4J, Log4j... through their
     * bridge), it receives them; it may filter them further.
     *
     * <p>The logs are off by default. Without changing the program,
     * {@code KMIPKIT_LOG=debug} or {@code -Dkmipkit.log=debug} turns them on
     * to the standard error, and {@code KMIPKIT_LOG_FILE} to a file; what
     * this method sets wins over both. A line never carries a secret (keys,
     * passwords, the data of cryptographic operations); it does carry host
     * names and the identifiers and names of objects (docs/diagnostics.md).
     *
     * <p>When it returns, no line is being written any more for what was set
     * before. A logger may call it, or {@link #disableLogging()}, while it
     * is given a line: then it does not wait for the lines of other threads.
     * Do not call it holding a lock that a logger needs. When the JVM is
     * ending the logs are off, and this does nothing.
     *
     * @param level the most detailed level to log: {@code ERROR},
     *     {@code WARNING}, {@code INFO}, {@code DEBUG}, {@code TRACE}
     *     ({@code ALL} is {@code TRACE}; {@code OFF} turns them off)
     */
    public static void enableLogging(System.Logger.Level level) {
        Logs.enable(Objects.requireNonNull(level, "level"));
    }

    /**
     * Turns the library's logs off, whoever turned them on. When it returns,
     * no line is being given to a logger any more (unless a logger calls it
     * while it is given a line).
     */
    public static void disableLogging() {
        Logs.disable();
    }

    /**
     * The level the library's logs are at now, as {@code System.Logger}
     * names it: {@code OFF} unless the program or the environment turned
     * them on.
     *
     * @return the level
     */
    public static System.Logger.Level loggingLevel() {
        return Logs.level(Native.kmip_log_level());
    }

    /**
     * The name of a status of the library ({@code "SERVER"}).
     *
     * @param status the number ({@link ErrorKind#number()})
     * @return the name
     */
    public static String statusName(int status) {
        return Read.cText(Native.kmip_status_name(status));
    }

    /**
     * The name of a tag in the specification ({@code "Unique Identifier"}).
     *
     * @param tag the tag ({@link io.github.kmipkit.spec.Tag})
     * @return the name, or null if the standard does not define it
     */
    public static String tagName(int tag) {
        return Read.cText(Native.kmip_tag_name(tag));
    }

    /**
     * The name the specification gives to a value of the enumeration the tag
     * holds ({@code "Symmetric Key"} for {@code Tag.OBJECT_TYPE} and
     * {@code ObjectType.SYMMETRIC_KEY}), or to one bit of the mask it holds.
     *
     * @param tag the tag that says which enumeration: that of an operation is
     *     {@code Tag.OPERATION}
     * @param value the value
     * @return the name, or null if the tag holds neither or the standard does
     *     not define the value
     */
    public static String valueName(int tag, int value) {
        return Read.cText(Native.kmip_value_name(tag, value));
    }

    /**
     * The name of a tag in JSON and XML ({@code "UniqueIdentifier"}). From
     * 1.6.0 on.
     *
     * @param tag the tag ({@link io.github.kmipkit.spec.Tag})
     * @return the name, or null if the standard does not define it
     */
    public static String tagWireName(int tag) {
        return Read.cText(Native.kmip_tag_wire_name(tag));
    }

    /**
     * The name in JSON and XML of a value of the enumeration the tag holds
     * ({@code "SymmetricKey"}), or of one bit of the mask it holds. Those of a
     * <em>PKCS#11 Function</em> and a <em>PKCS#11 Return Code</em> are read in a
     * message, and the library writes their number. From 1.6.0 on.
     *
     * @param tag the tag that says which enumeration or mask
     * @param value the value
     * @return the name, or null as {@link #valueName}
     */
    public static String valueWireName(int tag, int value) {
        return Read.cText(Native.kmip_value_wire_name(tag, value));
    }

    /**
     * All the tags of KMIP 2.0, 2.1 and 3.0. From 1.6.0 on.
     *
     * @return the tags, in the order of their numbers; {@link #tagInVersion}
     *     says which versions have each
     */
    public static List<Integer> allTags() {
        return IntStream.range(0, (int) Native.kmip_tag_count()).mapToObj(at -> Native.kmip_tag_at(at)).toList();
    }

    /**
     * All the values of the enumeration the tag holds, or all the bits of the
     * mask it holds, in KMIP 2.0, 2.1 and 3.0 together. From 1.6.0 on.
     *
     * @param tag the tag that says which enumeration or mask
     * @return the values, in the order of their numbers ({@link
     *     #valueInVersion} says which versions have each); none if the tag holds
     *     neither
     */
    public static List<Integer> valuesOf(int tag) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment value = marshal.allocate(JAVA_INT);
            List<Integer> values = new ArrayList<>();
            for (long at = 0; Native.kmip_value_at(tag, at, value); at++) {
                values.add(value.get(JAVA_INT, 0));
            }
            return Collections.unmodifiableList(values);
        }
    }

    /**
     * The number of a tag from its name, as a program reads it from a
     * configuration: the one of the specification ({@code "Unique
     * Identifier"}) or the one of JSON and XML ({@code "UniqueIdentifier"}),
     * written as they are. From 1.6.0 on.
     *
     * @param name the name
     * @return the tag, or 0 if the standard has none called so; for those of a
     *     vendor, {@link #vendorTag}
     */
    public static int tagFromName(String name) {
        try (Marshal marshal = new Marshal()) {
            return Native.kmip_tag_from_name(marshal.cText(Objects.requireNonNull(name, "name"), "the name"));
        }
    }

    /**
     * The number of a value of the enumeration the tag holds, or of one bit of
     * the mask it holds, from its name: the one of the specification ({@code
     * "SHA-256"}, for {@code Tag.HASHING_ALGORITHM}) or the one of JSON and XML
     * ({@code "SHA_256"}), written as they are. From 1.6.0 on.
     *
     * @param tag the tag that says which enumeration or mask
     * @param name the name
     * @return the value; empty if the tag holds neither or the standard has no
     *     value called so; for those of a vendor, {@link #vendorValue}
     */
    public static OptionalInt valueFromName(int tag, String name) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment value = marshal.allocate(JAVA_INT);
            boolean found = Native.kmip_value_from_name(
                tag, marshal.cText(Objects.requireNonNull(name, "name"), "the name"), value);
            return found ? OptionalInt.of(value.get(JAVA_INT, 0)) : OptionalInt.empty();
        }
    }

    /**
     * Whether the specification of {@code version} defines that value of the
     * enumeration the tag holds, or that bit of the mask it holds. From 1.6.0
     * on.
     *
     * @param tag the tag that says which enumeration or mask
     * @param value the value
     * @param version the version
     * @return whether it does; false for a value that the standard does not
     *     define, which says nothing of one of a vendor
     */
    public static boolean valueInVersion(int tag, int value, KmipVersion version) {
        return Native.kmip_value_in_version(tag, value, version.number());
    }

    /**
     * The bits of a mask by the names the specification gives them, joined
     * with {@code " | "} ({@code "Encrypt | Decrypt"}); a bit the standard
     * does not define is written as its number, and no bit at all as
     * {@code "0"}.
     *
     * @param tag which mask ({@code Tag.CRYPTOGRAPHIC_USAGE_MASK}...)
     * @param bits the mask
     * @return the text, or null if the tag does not hold a mask
     */
    public static String maskDescribe(int tag, int bits) {
        return Read.ownedText(Native.kmip_mask_describe(tag, bits));
    }

    /**
     * Whether the specification of {@code version} defines the tag.
     *
     * @param tag the tag
     * @param version the version
     * @return whether it does
     */
    public static boolean tagInVersion(int tag, KmipVersion version) {
        return Native.kmip_tag_in_version(tag, version.number());
    }

    /**
     * The full name of a product the library has the extensions of
     * ({@code "Cosmian KMS"} for {@code "cosmian"}).
     *
     * @param name a name of the product
     * @return the full name, or null if it knows none called so
     */
    public static String vendorProduct(String name) {
        try (Marshal marshal = new Marshal()) {
            return Read.cText(Native.kmip_vendor_product(marshal.cText(Objects.requireNonNull(name, "name"), "the product")));
        }
    }

    /**
     * Loads what a vendor's product adds to KMIP from the file {@code path},
     * a {@code vendor.yaml} (vendors/README.md in the repository), for the
     * rest of the program: for a product the library does not have. From then
     * on the name it gives goes wherever the library takes one
     * ({@link Vendor}, {@link Naming#vendor}, {@link #vendorTag}).
     *
     * <p>The same table loaded again is the one loaded first. Its
     * {@code attributes} are checked and not kept: a vendor attribute is asked
     * for with its two texts. Safe from any thread. From 1.5.0 on.
     *
     * @param path the file
     * @return the name of the product
     * @throws KmipException of kind {@link ErrorKind#INVALID_ARGUMENT}, whose
     *     message says all that is wrong, each with its line and key, if the
     *     file is not in the format,
     *     if it uses a number or a name KMIP does not leave to vendors, if it
     *     says something else than the table the library has of that product,
     *     or once the program has loaded 256
     */
    public static String loadVendor(Path path) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment product = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_vendor_load_file(
                marshal.cText(Objects.requireNonNull(path, "path").toString(), "path"), product, error), error);
            return Read.cText(product.get(ADDRESS, 0));
        }
    }

    /**
     * Loads what a vendor's product adds to KMIP from the text of a
     * {@code vendor.yaml}, as {@link #loadVendor} does from a file. From 1.5.0
     * on.
     *
     * @param text the text
     * @return the name of the product
     * @throws KmipException of kind {@link ErrorKind#INVALID_ARGUMENT} if the
     *     text is refused
     */
    public static String loadVendorText(String text) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment product = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_vendor_load_text(
                marshal.cText(Objects.requireNonNull(text, "text"), "text"), product, error), error);
            return Read.cText(product.get(ADDRESS, 0));
        }
    }

    /**
     * Checks the text of a {@code vendor.yaml} without loading it, as the
     * command {@code kmipkit vendor check} does. It is stricter than
     * {@link #loadVendorText} in one thing: the file has to be in the format of
     * now, and one of KMIPKit 1.5.0, without {@code format}, is refused. It is
     * not compared with the table the library has of that product. From 1.6.0
     * on.
     *
     * @param text the text
     * @throws KmipException of kind {@link ErrorKind#INVALID_ARGUMENT}, whose
     *     {@link KmipException#problems()} are all that is wrong
     */
    public static void validateVendor(String text) {
        Objects.requireNonNull(text, "text");
        Sending.validate((marshal, error) -> Native.kmip_vendor_validate(marshal.cText(text, "text"), error));
    }

    /**
     * The full names of the products the library has the extensions of.
     *
     * @return the names
     */
    public static List<String> vendorProducts() {
        long count = Native.kmip_vendor_product_count();
        List<String> names = new ArrayList<>();
        for (long index = 0; index < count; index++) {
            names.add(Read.cText(Native.kmip_vendor_product_at(index)));
        }
        return List.copyOf(names);
    }

    /**
     * Every tag a vendor's product adds to KMIP. From 1.4.0 on.
     *
     * @param product the product, or its first word
     * @return the tags; empty if the product is not known
     */
    public static List<VendorEntry> vendorTags(String product) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment name = marshal.cText(Objects.requireNonNull(product, "product"), "the product");
            return VendorEntry.list(Native.kmip_vendor_tag_count(name),
                index -> Native.kmip_vendor_tag_at(name, index));
        }
    }

    /**
     * Every value a vendor's product adds to the enumerations of KMIP. From
     * 1.4.0 on.
     *
     * @param product the product, or its first word
     * @return the values; empty if the product is not known
     */
    public static List<VendorEntry> vendorValues(String product) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment name = marshal.cText(Objects.requireNonNull(product, "product"), "the product");
            return VendorEntry.list(Native.kmip_vendor_value_count(name),
                index -> Native.kmip_vendor_value_at(name, index));
        }
    }

    /**
     * The number of a tag of a vendor from the name the vendor writes it
     * with in JSON and XML ({@code vendorTag("Cosmian KMS",
     * "CertificateAttributes")}). The generated classes of
     * {@code io.github.kmipkit.vendors} have the same numbers as constants.
     *
     * @param product the product
     * @param name the name of the tag
     * @return the tag, or 0 if the product or the name is not known
     */
    public static int vendorTag(String product, String name) {
        try (Marshal marshal = new Marshal()) {
            return Native.kmip_vendor_tag(marshal.cText(product, "the product"), marshal.cText(name, "the name"));
        }
    }

    /**
     * The number of a value a vendor adds to the enumeration of the tag
     * {@code tag}, of KMIP or of the vendor, from its name.
     *
     * @param product the product
     * @param tag the tag of the enumeration
     * @param name the name of the value
     * @return the value, or 0 if it is not known
     */
    public static int vendorValue(String product, int tag, String name) {
        try (Marshal marshal = new Marshal()) {
            return Native.kmip_vendor_value(marshal.cText(product, "the product"), tag, marshal.cText(name, "the name"));
        }
    }

    /**
     * The key (or secret) of an object as bytes: what is inside the
     * <em>Key Material</em> of a Symmetric Key, a Secret Data, a key in
     * PKCS #8... as long as it is not wrapped.
     *
     * @param object the object of a response ({@link GetResponse#object()})
     * @param version the version of the client that got it
     * @return a copy of the bytes
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the object
     *     has no key in bytes; its message says why and its hint what to read
     *     instead: a wrapped key, a key in a transparent format (a structure of
     *     fields), a credential; a Certificate, a Certificate Request or an
     *     Opaque Object, whose bytes are their <em>Certificate Value</em>,
     *     <em>Certificate Request Value</em> or <em>Opaque Data Value</em>
     *     ({@code object.child(Tag.CERTIFICATE_VALUE)})
     */
    public static byte[] objectKeyBytes(Item object, KmipVersion version) {
        return written(object, (pointer, buffer, error) ->
            Native.kmip_object_key_bytes(pointer, version.number(), buffer, error));
    }

    /** A function of C that writes what it reads in an item. */
    interface Writes {
        int write(MemorySegment item, MemorySegment buffer, MemorySegment error);
    }

    static byte[] written(Item object, Writes writes) {
        Objects.requireNonNull(object, "object");
        MemorySegment pointer = object.toNative();
        try (Marshal marshal = new Marshal()) {
            MemorySegment buffer = marshal.sized(Structs.KMIP_BUFFER);
            MemorySegment error = marshal.pointer();
            int status = writes.write(pointer, buffer, error);
            try {
                KmipException.check(status, error);
                byte[] bytes = Read.buffer(buffer);
                return bytes == null ? new byte[0] : bytes;
            } finally {
                // The key's bytes do not stay in memory the library gave.
                Read.wipeBuffer(buffer);
                Native.kmip_buffer_free(buffer);
            }
        } finally {
            Native.kmip_item_free(pointer);
        }
    }

    /**
     * The answer of a client to one message of a server: the response and
     * the role the client has after it.
     *
     * @param reply the response message, in TTLV
     * @param role the role ({@link io.github.kmipkit.spec.EndpointRole})
     */
    public record Reply(byte[] reply, int role) {
        /**
         * A reply.
         *
         * @param reply the response message, in TTLV
         * @param role the role
         */
        public Reply {
            reply = Show.copy(reply);
        }

        /**
         * The response message.
         *
         * @return a copy of it
         */
        @Override
        public byte[] reply() {
            return reply.clone();
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Reply that && java.util.Arrays.equals(reply, that.reply) && role == that.role;
        }

        @Override
        public int hashCode() {
            return 31 * java.util.Arrays.hashCode(reply) + role;
        }

        @Override
        public String toString() {
            return "Reply[reply=" + Show.value(reply) + ", role=" + role + "]";
        }
    }

    /**
     * The answer to one request message of a server with {@code handler},
     * for whoever carries the messages on its own.
     *
     * @param handler what to answer
     * @param request the message, in TTLV
     * @return the response and the role after it
     * @throws KmipException if it cannot answer
     */
    public static Reply respond(Handler handler, byte[] request) {
        return respond(handler, request, (message, structure, reply, role, error) ->
            Native.kmip_respond(structure, message, MemorySegment.NULL, reply, role, error));
    }

    /**
     * The same, with a time and limits of the caller's own. A request over the
     * limits is answered with an <em>Invalid Message</em> failure. From 1.5.0
     * on.
     *
     * @param handler what to answer
     * @param request the message, in TTLV
     * @param timeStamp the <em>Time Stamp</em> of the response, to the second;
     *     null is now
     * @param maxMessageSize the largest request read, in bytes; 0: 16 MiB
     * @param maxDepth the deepest nesting read; 0: 64 levels
     * @return the response and the role after it
     * @throws KmipException if it cannot answer
     * @throws IllegalArgumentException if a limit is negative
     */
    public static Reply respond(Handler handler, byte[] request, java.time.Instant timeStamp,
                                long maxMessageSize, long maxDepth) {
        return respond(handler, request, timeStamp, maxMessageSize, maxDepth, 0);
    }

    /**
     * The same, with the most items of the request too. From 1.6.0 on.
     *
     * @param handler what to answer
     * @param request the message, in TTLV
     * @param timeStamp the <em>Time Stamp</em> of the response, to the second;
     *     null is now
     * @param maxMessageSize the largest request read, in bytes; 0: 16 MiB
     * @param maxDepth the deepest nesting read; 0: 64 levels
     * @param maxMessageItems the most items read, counting each structure and
     *     each field; 0: 262,144, or one for each 64 bytes of
     *     {@code maxMessageSize} if that is more
     * @return the response and the role after it
     * @throws KmipException if it cannot answer
     * @throws IllegalArgumentException if a limit is negative
     */
    public static Reply respond(Handler handler, byte[] request, java.time.Instant timeStamp,
                                long maxMessageSize, long maxDepth, long maxMessageItems) {
        long size = Marshal.size(maxMessageSize, "maxMessageSize");
        long depth = Marshal.size(maxDepth, "maxDepth");
        long items = Marshal.size(maxMessageItems, "maxMessageItems");
        return respond(handler, request, (message, structure, reply, role, error) -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment time = MemorySegment.NULL;
                if (timeStamp != null) {
                    time = marshal.allocate(JAVA_LONG);
                    time.set(JAVA_LONG, 0, timeStamp.getEpochSecond());
                }
                MemorySegment how = marshal.sized(Structs.KMIP_RESPONDING);
                how.set(ADDRESS, Layouts.offset(Structs.KMIP_RESPONDING, "time_stamp"), time);
                how.set(JAVA_LONG, Layouts.offset(Structs.KMIP_RESPONDING, "max_message_size"), size);
                how.set(JAVA_LONG, Layouts.offset(Structs.KMIP_RESPONDING, "max_depth"), depth);
                how.set(JAVA_LONG, Layouts.offset(Structs.KMIP_RESPONDING, "max_message_items"), items);
                return Native.kmip_respond(structure, message, how, reply, role, error);
            }
        });
    }

    /** One of the two functions that answer a message. */
    private interface Responding {
        int call(MemorySegment message, MemorySegment handler, MemorySegment reply, MemorySegment role,
                 MemorySegment error);
    }

    private static Reply respond(Handler handler, byte[] request, Responding responding) {
        Objects.requireNonNull(request, "request");
        return handler.with((marshal, structure) -> {
            MemorySegment message = marshal.allocate(Structs.KMIP_BYTES);
            marshal.bytes(message, 0, request);
            MemorySegment reply = marshal.sized(Structs.KMIP_BUFFER);
            MemorySegment role = marshal.allocate(JAVA_INT);
            MemorySegment error = marshal.pointer();
            int status = responding.call(message, structure, reply, role, error);
            try {
                KmipException.check(status, error);
                return new Reply(Read.buffer(reply), role.get(JAVA_INT, 0));
            } finally {
                Native.kmip_buffer_free(reply);
            }
        });
    }

    /**
     * {@link #messageLength(byte[], long)} with the limit of a connection of
     * the library, 16 MiB.
     *
     * @param header the first bytes of the message, 8 or more
     * @return the size in bytes, header included
     * @throws KmipException if they do not start a KMIP message, or it is larger
     */
    public static long messageLength(byte[] header) {
        return messageLength(header, 0);
    }

    /**
     * The size of the TTLV message that starts with {@code header}, for a
     * {@link Transport} that reads its messages from a stream. From 1.4.0 on.
     *
     * @param header the first bytes of the message, 8 or more
     * @param maxMessageSize the largest message accepted, in bytes; 0: 16 MiB
     * @return the size in bytes, header included
     * @throws KmipException if they do not start a KMIP message, or it is larger
     */
    public static long messageLength(byte[] header, long maxMessageSize) {
        Objects.requireNonNull(header, "header");
        if (maxMessageSize < 0) {
            throw new IllegalArgumentException("maxMessageSize is negative");
        }
        try (Marshal marshal = new Marshal()) {
            MemorySegment start = marshal.allocate(Structs.KMIP_BYTES);
            marshal.bytes(start, 0, header);
            MemorySegment length = marshal.allocate(JAVA_LONG);
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_message_length(start.get(ADDRESS, 0), header.length, maxMessageSize,
                length, error), error);
            return length.get(JAVA_LONG, 0);
        }
    }
}
