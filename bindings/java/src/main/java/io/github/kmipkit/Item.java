package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import io.github.kmipkit.spec.ItemType;
import io.github.kmipkit.spec.Tag;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;

/**
 * An item of a KMIP message: a value with its tag, or a structure of items.
 * Any structure of KMIP that a request or a response does not spell out as a
 * field (<em>Cryptographic Parameters</em>, a managed object, an attribute) is
 * one, built with its tag and the items inside it:
 *
 * <pre>{@code
 * Item parameters = Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS,
 *     Item.enumeration(Tag.BLOCK_CIPHER_MODE, BlockCipherMode.GCM),
 *     Item.integer(Tag.TAG_LENGTH, 16));
 * }</pre>
 *
 * <p>An item is a value of Java and cannot change: it holds no memory of the
 * library. The library checks it against the specification when the request
 * that carries it is read, before anything is sent. The items inside a
 * structure can be in any order: the library writes them in the order of the
 * specification.
 *
 * <p>{@link #toString()} does not show the bytes of an item, which may be a key,
 * nor a password: only how many there are. {@link #describe()} is what the library writes for
 * a person.
 */
public final class Item implements ItemSource {
    private final int tag;
    private final int type;
    /** Integer, Long, Boolean, String, byte[] or List of Item, by type. */
    private final Object value;

    /**
     * This item: with it, an item is an {@link ItemSource}. From 1.7.0 on.
     *
     * @return this item
     */
    @Override
    public Item item() {
        return this;
    }

    /** Erases its bytes, for one that the program never sees. */
    void erase() {
        if (value instanceof byte[] bytes) {
            java.util.Arrays.fill(bytes, (byte) 0);
        } else if (value instanceof List<?> inside) {
            inside.forEach(item -> ((Item) item).erase());
        }
    }

    private Item(int tag, int type, Object value) {
        this.tag = tag;
        this.type = type;
        this.value = value;
    }

    // ---- Building

    /**
     * A structure with these items inside.
     *
     * @param tag its tag ({@link io.github.kmipkit.spec.Tag})
     * @param items what is inside, in any order
     * @return the structure
     */
    public static Item structure(int tag, Item... items) {
        return structure(tag, Arrays.asList(items));
    }

    /**
     * A structure with these items inside.
     *
     * @param tag its tag
     * @param items what is inside, in any order
     * @return the structure
     */
    public static Item structure(int tag, List<Item> items) {
        for (Item item : items) {
            Objects.requireNonNull(item, "an item of a structure");
        }
        return new Item(tag, ItemType.STRUCTURE, List.copyOf(items));
    }

    /**
     * The same structure with one item more at its end.
     *
     * @param item the item to add
     * @return a new structure
     * @throws IllegalStateException if this item is not a structure
     */
    public Item with(Item item) {
        List<Item> items = new ArrayList<>(children());
        if (type != ItemType.STRUCTURE) {
            throw new IllegalStateException("only a structure has items inside");
        }
        items.add(Objects.requireNonNull(item, "item"));
        return new Item(tag, type, List.copyOf(items));
    }

    /**
     * An Integer.
     *
     * @param tag its tag
     * @param value the value
     * @return the item
     */
    public static Item integer(int tag, int value) {
        return new Item(tag, ItemType.INTEGER, value);
    }

    /**
     * An Integer that is a bit mask ({@link io.github.kmipkit.spec.CryptographicUsageMask}...).
     *
     * @param tag its tag
     * @param bits the bits
     * @return the item
     */
    public static Item mask(int tag, int bits) {
        return new Item(tag, ItemType.INTEGER, bits);
    }

    /**
     * A Long Integer.
     *
     * @param tag its tag
     * @param value the value
     * @return the item
     */
    public static Item longInteger(int tag, long value) {
        return new Item(tag, ItemType.LONG_INTEGER, value);
    }

    /**
     * A Big Integer: two's complement, big endian.
     *
     * @param tag its tag
     * @param bytes the value
     * @return the item
     */
    public static Item bigInteger(int tag, byte[] bytes) {
        return new Item(tag, ItemType.BIG_INTEGER, bytes.clone());
    }

    /**
     * An Enumeration.
     *
     * @param tag its tag
     * @param value a value of the enumeration the tag holds
     * @return the item
     */
    public static Item enumeration(int tag, int value) {
        return new Item(tag, ItemType.ENUMERATION, value);
    }

    /**
     * A Boolean.
     *
     * @param tag its tag
     * @param value the value
     * @return the item
     */
    public static Item bool(int tag, boolean value) {
        return new Item(tag, ItemType.BOOLEAN, value);
    }

    /**
     * A Text String.
     *
     * @param tag its tag
     * @param text the text
     * @return the item
     */
    public static Item text(int tag, String text) {
        return new Item(tag, ItemType.TEXT_STRING, Objects.requireNonNull(text, "text"));
    }

    /**
     * A Byte String. The bytes are copied.
     *
     * @param tag its tag
     * @param bytes the bytes
     * @return the item
     */
    public static Item bytes(int tag, byte[] bytes) {
        return new Item(tag, ItemType.BYTE_STRING, bytes.clone());
    }

    /**
     * A Date Time.
     *
     * @param tag its tag
     * @param seconds seconds since 1970-01-01 UTC
     * @return the item
     */
    public static Item dateTime(int tag, long seconds) {
        return new Item(tag, ItemType.DATE_TIME, seconds);
    }

    /**
     * A Date Time.
     *
     * @param tag its tag
     * @param instant the moment, to the second
     * @return the item
     */
    public static Item dateTime(int tag, Instant instant) {
        return dateTime(tag, instant.getEpochSecond());
    }

    /**
     * An Interval.
     *
     * @param tag its tag
     * @param seconds the seconds, unsigned
     * @return the item
     */
    public static Item interval(int tag, int seconds) {
        return new Item(tag, ItemType.INTERVAL, seconds);
    }

    /**
     * A Date Time Extended.
     *
     * @param tag its tag
     * @param microseconds microseconds since 1970-01-01 UTC
     * @return the item
     */
    public static Item dateTimeExtended(int tag, long microseconds) {
        return new Item(tag, ItemType.DATE_TIME_EXTENDED, microseconds);
    }

    /**
     * An Identifier (KMIP 3.0).
     *
     * @param tag its tag
     * @param text the identifier
     * @return the item
     */
    public static Item identifier(int tag, String text) {
        return new Item(tag, ItemType.IDENTIFIER, Objects.requireNonNull(text, "text"));
    }

    /**
     * A Reference (KMIP 3.0).
     *
     * @param tag its tag
     * @param text the reference
     * @return the item
     */
    public static Item reference(int tag, String text) {
        return new Item(tag, ItemType.REFERENCE, Objects.requireNonNull(text, "text"));
    }

    /**
     * A Name Reference (KMIP 3.0).
     *
     * @param tag its tag
     * @param text the name
     * @return the item
     */
    public static Item nameReference(int tag, String text) {
        return new Item(tag, ItemType.NAME_REFERENCE, Objects.requireNonNull(text, "text"));
    }

    /**
     * The identifier of an object inside a structure built by hand (the
     * <em>Unique Identifier</em> of an <em>Encryption Key Information</em>), in
     * the type the version gives it: a Text String in KMIP 2.x, an Identifier
     * from 3.0. The library decides which.
     *
     * @param tag its tag
     * @param text the identifier
     * @param version the version of the connection ({@link Client#version()})
     * @return the item
     */
    public static Item uniqueIdentifier(int tag, String text, KmipVersion version) {
        Objects.requireNonNull(text, "text");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment c = Marshal.cText(arena, text, "the identifier");
            try {
                return owned(Native.kmip_item_unique_identifier(tag, c, version.number()), "the identifier " + text);
            } finally {
                c.fill((byte) 0);
            }
        }
    }

    /**
     * A link read from an attribute ({@link #asLink}).
     *
     * @param linkType the <em>Link Type</em> ({@code LinkType})
     * @param linkedObject the identifier of the object it points to
     */
    public record Link(int linkType, String linkedObject) {}

    /**
     * The tag of the attribute a link of {@code linkType} is in {@code version}:
     * {@code Tag.LINK} in 2.0 and 2.1, and in 3.0, which has an attribute for
     * each kind of link, that of its kind ({@code Tag.REPLACEMENT_OBJECT_LINK}...).
     * What {@link Attributes#first} and {@link Attributes#all} look for, and what Get Attributes takes to
     * ask for the links (in 2.x every <em>Link</em>: keep those of the type
     * with {@link #asLink}). Rust: {@code Link::tag}.
     *
     * @param linkType the <em>Link Type</em> ({@code LinkType})
     * @param version the version of KMIP
     * @return the tag, or 0 for a type 3.0 does not have
     */
    public static int linkTag(int linkType, KmipVersion version) {
        return Native.kmip_link_tag(linkType, java.util.Objects.requireNonNull(version, "version").number());
    }

    /**
     * A vendor attribute, by its name and its value: the item that <em>Add
     * Attribute</em>, <em>Set Attribute</em> and <em>Modify Attribute</em>
     * take, and {@link CreateKeyPairCall#privateKeyAttribute(Item)}. Rust:
     * {@code VendorAttribute::new(name, value)}.
     *
     * <pre>{@code
     * Item.vendorAttribute(VendorAttributeName.of("example", "tier"), "gold")
     * }</pre>
     *
     * @param name the name
     * @param value the value: a {@code String}, an {@code Integer}, a {@code Long}
     *     (a Long Integer), a {@code Boolean}, an {@code Instant} (a Date Time, to the
     *     second), a {@code byte[]}, or, for any other type, an {@code Item} with the
     *     tag {@code Tag.ATTRIBUTE_VALUE}
     * @return the attribute
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) for a value that is none of those
     */
    public static Item vendorAttribute(VendorAttributeName name, Object value) {
        int tag = Tag.ATTRIBUTE_VALUE;
        Item made = switch (Objects.requireNonNull(value, "value")) {
            case String text -> text(tag, text);
            case Integer number -> integer(tag, number);
            case Long number -> longInteger(tag, number);
            case Boolean flag -> bool(tag, flag);
            case Instant instant -> dateTime(tag, instant);
            case byte[] bytes -> bytes(tag, bytes);
            case Item item when item.tag() == tag -> item;
            case Item item -> throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT,
                "an item that is the value of a vendor attribute has the tag Tag.ATTRIBUTE_VALUE");
            default -> throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT,
                "the value of a vendor attribute is a String, an Integer, a Long, a Boolean, an Instant, "
                    + "a byte[] or an Item, not " + value.getClass().getName());
        };
        return name.item(Tag.ATTRIBUTE, made);
    }

    /**
     * A link to the object {@code linkedObject} as an attribute of
     * {@code version}: a <em>Link</em> of type {@code linkType} in 2.0 and
     * 2.1, and in 3.0 the attribute of that kind of link. Rust:
     * {@code Link::new(link_type, id).to_attribute(version)}.
     *
     * @param linkType the <em>Link Type</em> ({@code LinkType})
     * @param linkedObject the identifier of the object it points to
     * @param version the version of KMIP
     * @return the attribute
     * @throws KmipException for a type 3.0 does not have, or an identifier with a NUL
     */
    public static Item link(int linkType, String linkedObject, KmipVersion version) {
        return link(linkType, Id.of(java.util.Objects.requireNonNull(linkedObject, "linkedObject")), version);
    }

    /**
     * {@link #link(int, String, KmipVersion)} with an identifier of any kind: in
     * 3.0, an {@link Id#reference} or, with {@link Id#name}, the <em>Name</em> of the
     * object. From 1.6.0 on.
     *
     * @param linkType the <em>Link Type</em> ({@code LinkType})
     * @param linkedObject the identifier of the object it points to
     * @param version the version of KMIP
     * @return the attribute
     * @throws KmipException for a type 3.0 does not have, or a kind of identifier that
     *     {@code version} does not have
     */
    public static Item link(int linkType, Id linkedObject, KmipVersion version) {
        java.util.Objects.requireNonNull(linkedObject, "linkedObject");
        java.util.Objects.requireNonNull(version, "version");
        try (Marshal marshal = new Marshal()) {
            MemorySegment made = Native.kmip_item_link_to(linkType, marshal.cId(linkedObject, "linkedObject"),
                version.number());
            if (made.equals(MemorySegment.NULL)) {
                throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT, String.format(
                    "no attribute is a link of type 0x%08X to %s in %s", linkType, linkedObject, version));
            }
            return owned(made, "the link");
        }
    }

    /**
     * This attribute as a link, whichever version it came in: a
     * <em>Link</em> of 2.0 and 2.1, or a link attribute of 3.0
     * (<em>Replacement Object Link</em>...). Empty for any other attribute,
     * and for the links only 3.0 has (<em>Group Link</em>, <em>Credential
     * Link</em>...). Rust: {@code Attribute::as_link}.
     *
     * @return the link, or empty
     */
    public java.util.Optional<Link> asLink() {
        MemorySegment item = toNative();
        try {
            int linkType = Native.kmip_item_link_type(item);
            if (linkType == 0) {
                return java.util.Optional.empty();
            }
            MemorySegment linked = Native.kmip_item_copy_linked_object(item);
            if (linked.equals(MemorySegment.NULL)) {
                return java.util.Optional.empty();
            }
            return java.util.Optional.of(new Link(linkType, Read.ownedText(linked)));
        } finally {
            Native.kmip_item_free(item);
        }
    }

    /**
     * The identifier of the object that this attribute, a link, points to, with its
     * kind, which tells the <em>Name</em> of the object (3.0) from its identifier.
     * Empty for what {@link #asLink} is not a link. From 1.6.0 on.
     *
     * @return the identifier, or empty
     */
    public java.util.Optional<Id> linkedId() {
        MemorySegment item = toNative();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment id = arena.allocate(Structs.KMIP_ID);
            if (!Native.kmip_item_copy_linked_id(item, id)) {
                return java.util.Optional.empty();
            }
            try {
                return java.util.Optional.of(Read.id(id, 0));
            } finally {
                Native.kmip_string_free(id.get(ADDRESS, Read.ID_TEXT));
            }
        } finally {
            Native.kmip_item_free(item);
        }
    }

    /**
     * The <em>Object Type</em> ({@code ObjectType}) of this item as a managed object (a
     * <em>Symmetric Key</em>, a <em>Certificate</em>...), read from its tag. Empty if it
     * is not one. Rust: {@code ManagedObject::object_type_of}. From 1.6.0 on.
     *
     * @return the type, or empty
     */
    public java.util.OptionalInt objectType() {
        MemorySegment item = toNative();
        try {
            int type = Native.kmip_item_object_type(item);
            return type == 0 ? java.util.OptionalInt.empty() : java.util.OptionalInt.of(type);
        } finally {
            Native.kmip_item_free(item);
        }
    }

    /** An item the library made for the caller: read, then freed. */
    static Item owned(MemorySegment pointer, String what) {
        if (pointer.equals(MemorySegment.NULL)) {
            throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT, what + " is not a valid item");
        }
        try {
            return read(pointer);
        } finally {
            Native.kmip_item_free(pointer);
        }
    }

    // ---- Reading

    /**
     * Its tag ({@link io.github.kmipkit.spec.Tag}, or a vendor's).
     *
     * @return the tag
     */
    public int tag() {
        return tag;
    }

    /**
     * Its type ({@link io.github.kmipkit.spec.ItemType}).
     *
     * @return the type
     */
    public int type() {
        return type;
    }

    /**
     * Whether it is a structure.
     *
     * @return whether it is a structure
     */
    public boolean isStructure() {
        return type == ItemType.STRUCTURE;
    }

    /**
     * The items inside a structure; empty if it is not one.
     *
     * @return the items, which cannot be changed
     */
    @SuppressWarnings("unchecked")
    public List<Item> children() {
        return type == ItemType.STRUCTURE ? (List<Item>) value : List.of();
    }

    /**
     * How many items a structure has; 0 if it is not one.
     *
     * @return how many
     */
    public int count() {
        return children().size();
    }

    /**
     * The item at {@code index} of a structure, or null.
     *
     * @param index from 0
     * @return the item, or null
     */
    public Item at(int index) {
        List<Item> children = children();
        return index >= 0 && index < children.size() ? children.get(index) : null;
    }

    /**
     * The first item with this tag directly inside a structure, or null.
     *
     * @param tag the tag
     * @return the item, or null
     */
    public Item child(int tag) {
        for (Item item : children()) {
            if (item.tag == tag) {
                return item;
            }
        }
        return null;
    }

    /**
     * Every item with this tag directly inside a structure.
     *
     * @param tag the tag
     * @return the items, maybe none
     */
    public List<Item> childrenWith(int tag) {
        List<Item> found = new ArrayList<>();
        for (Item item : children()) {
            if (item.tag == tag) {
                found.add(item);
            }
        }
        return Collections.unmodifiableList(found);
    }

    /**
     * The first item with this tag anywhere inside (or this item itself),
     * looking in depth and in order; null if there is none.
     *
     * @param tag the tag
     * @return the item, or null
     */
    public Item find(int tag) {
        if (this.tag == tag) {
            return this;
        }
        for (Item item : children()) {
            Item found = item.find(tag);
            if (found != null) {
                return found;
            }
        }
        return null;
    }

    /**
     * The value of an Integer, or null if it is not one.
     *
     * @return the value, or null
     */
    public Integer integerValue() {
        return type == ItemType.INTEGER ? (Integer) value : null;
    }

    /**
     * The value of a Long Integer, or null if it is not one.
     *
     * @return the value, or null
     */
    public Long longValue() {
        return type == ItemType.LONG_INTEGER ? (Long) value : null;
    }

    /**
     * The value of an Enumeration, or null if it is not one.
     *
     * @return the value, or null
     */
    public Integer enumerationValue() {
        return type == ItemType.ENUMERATION ? (Integer) value : null;
    }

    /**
     * The value of a Boolean, or null if it is not one.
     *
     * @return the value, or null
     */
    public Boolean booleanValue() {
        return type == ItemType.BOOLEAN ? (Boolean) value : null;
    }

    /**
     * The value of a Date Time (seconds) or a Date Time Extended
     * (microseconds), or null if it is neither.
     *
     * @return the value, or null
     */
    public Long dateTimeValue() {
        return type == ItemType.DATE_TIME || type == ItemType.DATE_TIME_EXTENDED ? (Long) value : null;
    }

    /**
     * The value of an Interval in seconds (unsigned), or null if it is not one.
     *
     * @return the value, or null
     */
    public Integer intervalValue() {
        return type == ItemType.INTERVAL ? (Integer) value : null;
    }

    /**
     * The text of a Text String, Identifier, Reference or Name Reference, or
     * null if it has none.
     *
     * @return the text, or null
     */
    public String textValue() {
        return value instanceof String text ? text : null;
    }

    /**
     * A copy of the bytes of a Byte String or Big Integer, or null if it is
     * neither.
     *
     * @return the bytes, or null
     */
    public byte[] bytesValue() {
        return value instanceof byte[] bytes ? bytes.clone() : null;
    }

    // ---- What the library does with items

    /**
     * The item as text for a person, as the library writes it: names instead
     * of numbers, one item per line (a line break in a text is written
     * {@code \n}). Like {@link #toString()}, it shows the size of a Byte
     * String or a Big Integer in place of its bytes, and hides a password and,
     * from 1.6.0 on, a text or a number that KMIP does not say what it is: the
     * value of a vendor's attribute, and what is under a tag that is not KMIP's.
     * It is cut at 1 MiB, and its last line then says how many items are not
     * shown whole.
     *
     * @return the text
     */
    public String describe() {
        MemorySegment pointer = toNative();
        try {
            return Read.ownedText(Native.kmip_item_describe(pointer, MemorySegment.NULL));
        } finally {
            Native.kmip_item_free(pointer);
        }
    }

    /**
     * {@link #describe()} with the items and values of the products in the
     * vendors of {@code naming} by their names instead of their numbers;
     * nothing else of it is looked at, and null is {@link #describe()}. From
     * 1.4.0 on.
     *
     * @param naming whose names, or null
     * @return the text
     * @throws IllegalArgumentException if the library knows no product called
     *     as one of the vendors
     */
    public String describe(Naming naming) {
        if (naming == null) {
            return describe();
        }
        MemorySegment pointer = toNative();
        try (Marshal marshal = new Marshal()) {
            String described = Read.ownedText(Native.kmip_item_describe(pointer, naming.write(marshal)));
            if (described == null) {
                throw new IllegalArgumentException("Naming.vendors: the library knows no product called so");
            }
            return described;
        } finally {
            Native.kmip_item_free(pointer);
        }
    }

    /**
     * The item in an encoding: the bytes of TTLV, or the UTF-8 text of JSON or
     * XML, with the names of the specification only.
     *
     * @param encoding the encoding
     * @return the bytes
     * @throws KmipException if the item cannot be written
     */
    public byte[] encode(Encoding encoding) {
        return encode(encoding, null);
    }

    /**
     * The item in an encoding, with the names {@code naming} says (null: those
     * of the specification only), which TTLV does not use.
     *
     * @param encoding the encoding
     * @param naming the names, or null
     * @return the bytes
     * @throws KmipException if the item cannot be written
     */
    public byte[] encode(Encoding encoding, Naming naming) {
        MemorySegment pointer = toNative();
        try (Marshal marshal = new Marshal()) {
            MemorySegment buffer = marshal.sized(Structs.KMIP_BUFFER);
            MemorySegment error = marshal.pointer();
            MemorySegment names = naming == null ? MemorySegment.NULL : naming.write(marshal);
            int status = Native.kmip_item_encode(pointer, encoding.number(), names, buffer, error);
            KmipException.check(status, error);
            try {
                byte[] bytes = Read.buffer(buffer);
                return bytes == null ? new byte[0] : bytes;
            } finally {
                Native.kmip_buffer_free(buffer);
            }
        } finally {
            Native.kmip_item_free(pointer);
        }
    }

    /**
     * The DER of a managed object, the object of a {@link GetResponse} for
     * example: that of an X.509 certificate, of a PKCS#10 request, of a public
     * key (SubjectPublicKeyInfo) or of a private one (PKCS#8, not encrypted), which
     * is read in PKCS#8, PKCS#1, <em>ECPrivateKey</em> or <em>Transparent EC
     * Private Key</em>.
     *
     * @return the DER
     * @throws KmipException ({@link ErrorKind#CONFIGURATION}) if it is another object, is
     *     wrapped, or came in a format that is not read here: a <em>Get</em> with
     *     the Key Format Type PKCS#8 or X.509 may give it
     */
    public byte[] toDer() {
        return Kmip.written(this, Native::kmip_item_to_der);
    }

    /**
     * The same as {@link #toDer()} in PEM: the text of a {@code .pem} file.
     *
     * @return the PEM
     * @throws KmipException as {@link #toDer()}
     */
    public String toPem() {
        return new String(Kmip.written(this, Native::kmip_item_to_pem), java.nio.charset.StandardCharsets.US_ASCII);
    }

    /**
     * Reads an item from an encoding.
     *
     * @param encoding the encoding
     * @param bytes the bytes of TTLV, or the UTF-8 text of JSON or XML
     * @return the item
     * @throws KmipException if it is not an item in that encoding
     */
    public static Item decode(Encoding encoding, byte[] bytes) {
        return decode(encoding, bytes, null);
    }

    /**
     * Reads an item from an encoding with the names {@code naming} says.
     *
     * @param encoding the encoding
     * @param bytes the bytes of TTLV, or the UTF-8 text of JSON or XML
     * @param naming the names, or null for those of the specification only
     * @return the item
     * @throws KmipException if it is not an item in that encoding
     */
    public static Item decode(Encoding encoding, byte[] bytes, Naming naming) {
        // The names are for text: none for TTLV, which is then of any size.
        if (naming == null || encoding == Encoding.TTLV) {
            return read(encoding, bytes, marshal -> MemorySegment.NULL);
        }
        return read(encoding, bytes, marshal -> reading(marshal, naming, 0, 0, 0));
    }

    /**
     * Reads an item from an encoding within limits, for bytes the program
     * does not trust. {@link #decode(Encoding, byte[])} reads TTLV of any
     * size, and JSON and XML up to 16 MiB, nested up to 64 levels. The items
     * have their default limit: {@link #decode(Encoding, byte[], Naming, long,
     * long, long)}. From 1.4.0 on.
     *
     * @param encoding the encoding
     * @param bytes the bytes of TTLV, or the UTF-8 text of JSON or XML
     * @param naming the names, or null for those of the specification only
     * @param maxMessageSize the most bytes read, in the three encodings; 0:
     *     the default, 16 MiB
     * @param maxDepth the deepest nesting; 0: the default, 64 levels. At most
     *     128: more is taken as 128
     * @return the item
     * @throws KmipException if it is not an item in that encoding, or is
     *     beyond a limit
     * @throws IllegalArgumentException if a limit is negative
     */
    public static Item decode(Encoding encoding, byte[] bytes, Naming naming, long maxMessageSize, long maxDepth) {
        return decode(encoding, bytes, naming, maxMessageSize, maxDepth, 0);
    }

    /**
     * Reads an item from an encoding within limits, the items it may have
     * among them. From 1.6.0 on.
     *
     * @param encoding the encoding
     * @param bytes the bytes of TTLV, or the UTF-8 text of JSON or XML
     * @param naming the names, or null for those of the specification only
     * @param maxMessageSize the most bytes read, in the three encodings; 0:
     *     the default, 16 MiB
     * @param maxDepth the deepest nesting; 0: the default, 64 levels. At most
     *     128: more is taken as 128
     * @param maxMessageItems the most items, counting each structure and each
     *     field; 0: the default, 262,144, or one for each 64 bytes of
     *     {@code maxMessageSize} if that is more
     * @return the item
     * @throws KmipException if it is not an item in that encoding, or is
     *     beyond a limit
     * @throws IllegalArgumentException if a limit is negative
     */
    public static Item decode(Encoding encoding, byte[] bytes, Naming naming, long maxMessageSize, long maxDepth,
                              long maxMessageItems) {
        if (maxMessageSize < 0 || maxDepth < 0 || maxMessageItems < 0) {
            throw new IllegalArgumentException("a limit is not negative: 0 is its default");
        }
        return read(encoding, bytes, marshal -> reading(marshal, naming, maxMessageSize, maxDepth, maxMessageItems));
    }

    private static MemorySegment reading(Marshal marshal, Naming naming, long size, long depth, long items) {
        MemorySegment how = marshal.sized(Structs.KMIP_READING);
        how.set(ADDRESS, Layouts.offset(Structs.KMIP_READING, "names"),
            naming == null ? MemorySegment.NULL : naming.write(marshal));
        how.set(JAVA_LONG, Layouts.offset(Structs.KMIP_READING, "max_message_size"), size);
        how.set(JAVA_LONG, Layouts.offset(Structs.KMIP_READING, "max_depth"), depth);
        how.set(JAVA_LONG, Layouts.offset(Structs.KMIP_READING, "max_message_items"), items);
        return how;
    }

    private static Item read(Encoding encoding, byte[] bytes, Function<Marshal, MemorySegment> reading) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            int status = Native.kmip_item_decode(
                encoding.number(), marshal.cBytes(bytes), bytes.length, reading.apply(marshal), out, error);
            KmipException.check(status, error);
            return owned(out.get(ADDRESS, 0), "the decoded item");
        }
    }

    /**
     * The C item, for the caller to free with {@code kmip_item_free} (or to give
     * to a function that takes it).
     *
     * @throws KmipException if the library does not accept it (a tag that is
     *     not one)
     */
    MemorySegment toNative() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment pointer = build(arena);
            if (pointer.equals(MemorySegment.NULL)) {
                throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT,
                    "the item " + label() + " cannot be made: its tag is not one");
            }
            if (type == ItemType.STRUCTURE) {
                for (Item child : children()) {
                    // kmip_item_add takes the child whatever happens.
                    MemorySegment made;
                    try {
                        made = child.toNative();
                    } catch (Throwable failure) {
                        Native.kmip_item_free(pointer);
                        throw failure;
                    }
                    if (!Native.kmip_item_add(pointer, made)) {
                        Native.kmip_item_free(pointer);
                        throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT,
                            "the item " + child.label() + " cannot be put in " + label());
                    }
                }
            }
            return pointer;
        }
    }

    private MemorySegment build(Arena arena) {
        return switch (type) {
            case ItemType.STRUCTURE -> Native.kmip_item_structure(tag);
            case ItemType.INTEGER -> Native.kmip_item_integer(tag, (Integer) value);
            case ItemType.LONG_INTEGER -> Native.kmip_item_long_integer(tag, (Long) value);
            case ItemType.BIG_INTEGER -> withBytes(arena, bytes -> Native.kmip_item_big_integer(tag, bytes, ((byte[]) value).length));
            case ItemType.ENUMERATION -> Native.kmip_item_enumeration(tag, (Integer) value);
            case ItemType.BOOLEAN -> Native.kmip_item_boolean(tag, (Boolean) value);
            case ItemType.TEXT_STRING -> withText(arena, text -> Native.kmip_item_text(tag, text));
            case ItemType.BYTE_STRING -> withBytes(arena, bytes -> Native.kmip_item_bytes(tag, bytes, ((byte[]) value).length));
            case ItemType.DATE_TIME -> Native.kmip_item_date_time(tag, (Long) value);
            case ItemType.INTERVAL -> Native.kmip_item_interval(tag, (Integer) value);
            case ItemType.DATE_TIME_EXTENDED -> Native.kmip_item_date_time_extended(tag, (Long) value);
            case ItemType.IDENTIFIER -> withText(arena, text -> Native.kmip_item_identifier(tag, text));
            case ItemType.REFERENCE -> withText(arena, text -> Native.kmip_item_reference(tag, text));
            case ItemType.NAME_REFERENCE -> withText(arena, text -> Native.kmip_item_name_reference(tag, text));
            default -> throw new IllegalStateException("an item of type " + type);
        };
    }

    /** Calls {@code make} with the text as C text, erased afterwards; one with a NUL is given with its length. */
    private MemorySegment withText(Arena arena, java.util.function.Function<MemorySegment, MemorySegment> make) {
        MemorySegment text = Marshal.utf8(arena, (String) value, "the text of " + label());
        try {
            return ((String) value).indexOf('\0') < 0 ? make.apply(text)
                : Native.kmip_item_text_of(tag, type, text, text.byteSize() - 1);
        } finally {
            text.fill((byte) 0);
        }
    }

    /** Calls {@code make} with a copy of the bytes, erased afterwards. */
    private MemorySegment withBytes(Arena arena, java.util.function.Function<MemorySegment, MemorySegment> make) {
        byte[] bytes = (byte[]) value;
        MemorySegment copy = arena.allocate(Math.max(bytes.length, 1));
        MemorySegment.copy(bytes, 0, copy, JAVA_BYTE, 0, bytes.length);
        try {
            return make.apply(copy);
        } finally {
            copy.fill((byte) 0);
        }
    }

    /** The Java copy of a C item; null for NULL. */
    static Item read(MemorySegment pointer) {
        if (pointer == null || pointer.equals(MemorySegment.NULL)) {
            return null;
        }
        try (Arena arena = Arena.ofConfined()) {
            return read(pointer, arena);
        }
    }

    private static Item read(MemorySegment pointer, Arena arena) {
        int tag = Native.kmip_item_tag(pointer);
        int type = Native.kmip_item_type(pointer);
        Object value = switch (type) {
            case ItemType.STRUCTURE -> {
                long count = Native.kmip_item_count(pointer);
                List<Item> items = new ArrayList<>();
                for (long index = 0; index < count; index++) {
                    items.add(read(Native.kmip_item_at(pointer, index), arena));
                }
                yield Collections.unmodifiableList(items);
            }
            case ItemType.INTEGER -> {
                MemorySegment out = arena.allocate(JAVA_INT);
                Native.kmip_item_get_integer(pointer, out);
                yield out.get(JAVA_INT, 0);
            }
            case ItemType.ENUMERATION -> {
                MemorySegment out = arena.allocate(JAVA_INT);
                Native.kmip_item_get_enumeration(pointer, out);
                yield out.get(JAVA_INT, 0);
            }
            case ItemType.INTERVAL -> {
                MemorySegment out = arena.allocate(JAVA_INT);
                Native.kmip_item_get_interval(pointer, out);
                yield out.get(JAVA_INT, 0);
            }
            case ItemType.LONG_INTEGER -> {
                MemorySegment out = arena.allocate(JAVA_LONG);
                Native.kmip_item_get_long_integer(pointer, out);
                yield out.get(JAVA_LONG, 0);
            }
            case ItemType.DATE_TIME, ItemType.DATE_TIME_EXTENDED -> {
                MemorySegment out = arena.allocate(JAVA_LONG);
                Native.kmip_item_get_date_time(pointer, out);
                yield out.get(JAVA_LONG, 0);
            }
            case ItemType.BOOLEAN -> {
                MemorySegment out = arena.allocate(JAVA_BOOLEAN);
                Native.kmip_item_get_boolean(pointer, out);
                yield out.get(JAVA_BOOLEAN, 0);
            }
            case ItemType.TEXT_STRING, ItemType.IDENTIFIER, ItemType.REFERENCE, ItemType.NAME_REFERENCE -> {
                byte[] utf8 = Read.bytes(Native.kmip_item_get_text(arena, pointer), 0);
                if (utf8 == null) {
                    yield "";
                }
                try {
                    yield new String(utf8, StandardCharsets.UTF_8);
                } finally {
                    // It may be a password.
                    Arrays.fill(utf8, (byte) 0);
                }
            }
            case ItemType.BYTE_STRING, ItemType.BIG_INTEGER -> {
                byte[] bytes = Read.bytes(Native.kmip_item_get_bytes(arena, pointer), 0);
                yield bytes == null ? new byte[0] : bytes;
            }
            default -> throw new IllegalStateException("the library gave an item of type " + type);
        };
        return new Item(tag, type, value);
    }

    // ---- Object

    /** Same tag, same type and same value, all the way down. */
    @Override
    public boolean equals(Object other) {
        return other instanceof Item that
            && tag == that.tag
            && type == that.type
            && (value instanceof byte[] bytes
                ? that.value instanceof byte[] those && Arrays.equals(bytes, those)
                : value.equals(that.value));
    }

    @Override
    public int hashCode() {
        int hash = 31 * tag + type;
        return 31 * hash + (value instanceof byte[] bytes ? Arrays.hashCode(bytes) : value.hashCode());
    }

    private String label() {
        String name = Kmip.tagName(tag);
        return name != null ? name : String.format("0x%06X", tag);
    }

    /**
     * {@code text} with every character that could break or hide a line (a
     * control character, a line or paragraph separator) escaped as the
     * library's {@link #describe()} escapes it, and so every backslash:
     * {@code \n} and {@code \t}, another control character as a backslash,
     * {@code u} and its number in hexadecimal in braces, and {@code \\}.
     */
    static String onOneLine(String text) {
        StringBuilder out = null;
        for (int index = 0; index < text.length(); ) {
            int c = text.codePointAt(index);
            boolean escaped = c == '\\' || Character.isISOControl(c) || c == 0x2028 || c == 0x2029;
            if (escaped && out == null) {
                out = new StringBuilder(text.length() + 8).append(text, 0, index);
            }
            if (out != null) {
                switch (c) {
                    case '\\' -> out.append("\\\\");
                    case '\n' -> out.append("\\n");
                    case '\r' -> out.append("\\r");
                    case '\t' -> out.append("\\t");
                    default -> {
                        if (escaped) {
                            out.append("\\u{").append(Integer.toHexString(c)).append('}');
                        } else {
                            out.appendCodePoint(c);
                        }
                    }
                }
            }
            index += Character.charCount(c);
        }
        return out == null ? text : out.toString();
    }

    /**
     * The tag by its name and the value, without the bytes, which may be
     * secret: {@code Cryptographic Length=256},
     * {@code Key Material=<32 bytes>},
     * {@code Name{Name Value=k, Name Type=Uninterpreted Text String}}. An
     * enumeration is written by the name the specification gives its value
     * ({@code State=Pre-Active}), or in hexadecimal if the standard does not
     * define it ({@code 0x80000001}, a vendor's); a mask by the names of its
     * bits ({@code Cryptographic Usage Mask=Encrypt | Decrypt}). A text is
     * on one line, as {@link #describe()} writes it: {@code Name Value=a\nb}
     * for a line break.
     */
    @Override
    public String toString() {
        String described;
        try {
            described = describe();
        } catch (KmipException notAnItem) {
            // The library cannot make it, nor say what it would hide.
            return label();
        }
        StringBuilder out = new StringBuilder();
        show(out, described.lines().iterator());
        return out.toString();
    }

    /**
     * Writes the item. {@code described} are the lines of {@link #describe()}
     * from this item on, one for each: what the library hides there, which
     * may depend on the structure an item is in, is hidden here. False where
     * they were cut: nothing says what to hide of this item and the next ones.
     */
    private boolean show(StringBuilder out, Iterator<String> described) {
        String line = described.next();
        if (line.startsWith("...")) {
            out.append(line);
            return false;
        }
        boolean hidden = line.endsWith(": (hidden)");
        boolean whole = true;
        out.append(label());
        switch (value) {
            case List<?> items -> {
                out.append('{');
                for (int index = 0; whole && index < items.size(); index++) {
                    out.append(index == 0 ? "" : ", ");
                    whole = ((Item) items.get(index)).show(out, described);
                }
                out.append('}');
            }
            case byte[] bytes -> out.append("=<").append(bytes.length).append(" bytes>");
            case String text when hidden -> out.append("=<").append(text.length()).append(" characters>");
            case String text -> out.append('=').append(onOneLine(text));
            case Object secret when hidden -> out.append("=<hidden>");
            case Integer number when type == ItemType.ENUMERATION -> {
                String name = Kmip.valueName(tag, number);
                out.append('=').append(name != null ? name : String.format("0x%08X", number));
            }
            case Integer number when type == ItemType.INTEGER && Kmip.maskDescribe(tag, number) != null ->
                out.append('=').append(Kmip.maskDescribe(tag, number));
            default -> out.append('=').append(value);
        }
        return whole;
    }
}
