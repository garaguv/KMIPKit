package io.github.kmipkit;

import io.github.kmipkit.spec.NameType;
import io.github.kmipkit.spec.Tag;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * A list of attributes ({@code kmip_attributes} in C). An attribute is a value
 * with the tag that says which attribute it is:
 *
 * <pre>{@code
 * Attributes attributes = new Attributes()
 *     .addName("payments-2026")
 *     .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
 *     .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
 *     .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
 *         CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT);
 * }</pre>
 *
 * <p>The library checks each attribute against the specification (its type,
 * and whether the version of KMIP in use has it) when the request that
 * carries the list is read, before anything is sent. One given with
 * {@link #addRaw(Item)} is the exception: it is sent as it is.
 *
 * <p>A list read from a response holds the attributes as items; it is read
 * with {@link #at(int)}, {@link #first(int)} and {@link #all(int)}. A list
 * built here is read the same way, as the library has it.
 */
public final class Attributes extends StandardAttributes implements Iterable<Item> {
    /** How an attribute was added: the function of the C ABI that adds it. */
    private enum How { INTEGER, MASK, LONG, ENUMERATION, BOOLEAN, TEXT, BYTES, DATE_TIME, INTERVAL, NAME, ITEM, RAW }

    private record Added(How how, int tag, Object value, int extra) {}

    private final List<Added> added = new ArrayList<>();
    /** What the library read, for a list of a response. */
    private final List<Item> read;
    private final String readName;

    /** An empty list. */
    public Attributes() {
        this.read = null;
        this.readName = null;
    }

    private Attributes(List<Item> read, String name) {
        this.read = read;
        this.readName = name;
        for (Item item : read) {
            added.add(new Added(How.ITEM, item.tag(), item, 0));
        }
    }

    private Attributes add(How how, int tag, Object value, int extra) {
        added.add(new Added(how, tag, value, extra));
        return this;
    }

    /**
     * Adds an attribute whose value is an Integer (<em>Cryptographic
     * Length</em>...; for a bit mask, {@link #addMask}).
     *
     * @param tag the attribute ({@link io.github.kmipkit.spec.Tag})
     * @param value the value
     * @return this list
     */
    public Attributes addInteger(int tag, int value) {
        return add(How.INTEGER, tag, value, 0);
    }

    /**
     * Adds an attribute whose value is a bit mask (<em>Cryptographic Usage
     * Mask</em> with {@link io.github.kmipkit.spec.CryptographicUsageMask}...).
     *
     * @param tag the attribute
     * @param bits the bits
     * @return this list
     */
    public Attributes addMask(int tag, int bits) {
        return add(How.MASK, tag, bits, 0);
    }

    /**
     * Adds a <em>Cryptographic Usage Mask</em>: what a key may be used for.
     * From 1.3.0 on.
     *
     * @param bits the bits of
     *     {@link io.github.kmipkit.spec.CryptographicUsageMask}
     * @return this list
     */
    public Attributes addUsage(int bits) {
        return addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, bits);
    }

    /**
     * Adds an <em>Activation Date</em> that has passed (one hour ago), which makes
     * the new object <em>Active</em>, ready to use, in the one request that makes
     * it, without an <em>Activate</em>. Of a pair, in the common attributes. The
     * answer does not have the state: {@link CreateCall#active()} says how to look.
     *
     * @return this list
     */
    public Attributes addActive() {
        return added(Native::kmip_attributes_add_active);
    }

    /**
     * Says for how many years, 1 to 136, what the object protects has to be safe, and
     * how well, also against a quantum computer: the attributes <em>Protection
     * Period</em>, <em>Protection Level</em> and <em>Quantum Safe</em>, in the place of
     * those that are in the list. Of a pair, in the common attributes. KMIP does not say
     * what the server does with them:
     * {@link Client#getProtection(String)} says what it kept.
     *
     * <p>The <em>NIST Security Category</em> of KMIP 3.0 is not among them: it is a fact
     * of the algorithm, which the server may set. A program that has to say it writes
     * {@code .addInteger(Tag.NIST_SECURITY_CATEGORY, 5)}. From 2.0.0 on.
     *
     * @param years the years, of 365.25 days
     * @param level a value of {@link io.github.kmipkit.spec.ProtectionLevel}
     * @return this list
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) for another number of years
     */
    public Attributes addProtection(int years, int level) {
        Attributes made = new Attributes().added(list -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_attributes_add_protection(list, years, level, error), error);
            }
        });
        for (Item item : made) {
            added.removeIf(own -> own.tag() == item.tag());
            addItem(item);
        }
        return this;
    }

    /** Adds what a function of C puts in a list. */
    private Attributes added(Consumer<MemorySegment> put) {
        MemorySegment list = Native.kmip_attributes_new();
        try {
            put.accept(list);
            for (Item item : copied(list)) {
                addItem(item);
            }
            return this;
        } finally {
            Native.kmip_attributes_free(list);
        }
    }

    /**
     * An object has one <em>Cryptographic Usage Mask</em> and one
     * <em>Activation Date</em>: if the last attribute is one of them, it takes the
     * place of the one that was there.
     */
    Attributes settled() {
        int tag = added.getLast().tag();
        if (tag == Tag.CRYPTOGRAPHIC_USAGE_MASK || tag == Tag.ACTIVATION_DATE) {
            for (int at = 0; at < added.size() - 1; at++) {
                if (added.get(at).tag() == tag) {
                    added.set(at, added.removeLast());
                }
            }
        }
        return this;
    }

    /** Takes the usage out: whether nothing is left. */
    boolean emptyWithoutUsage() {
        added.removeIf(each -> each.tag() == Tag.CRYPTOGRAPHIC_USAGE_MASK);
        return added.isEmpty();
    }

    /** What a list of the library has, as a list built here. */
    static Attributes copied(MemorySegment list) {
        Attributes made = new Attributes();
        for (Item item : read(list)) {
            made.addItem(item);
        }
        return made;
    }

    /**
     * Adds an attribute whose value is a Long Integer.
     *
     * @param tag the attribute
     * @param value the value
     * @return this list
     */
    public Attributes addLongInteger(int tag, long value) {
        return add(How.LONG, tag, value, 0);
    }

    /**
     * Adds an attribute whose value is an Enumeration (<em>Cryptographic
     * Algorithm</em>, <em>Object Type</em>, <em>State</em>...).
     *
     * @param tag the attribute
     * @param value a value of the enumeration the tag holds
     * @return this list
     */
    public Attributes addEnumeration(int tag, int value) {
        return add(How.ENUMERATION, tag, value, 0);
    }

    /**
     * Adds an attribute whose value is a Boolean (<em>Sensitive</em>,
     * <em>Extractable</em>...).
     *
     * @param tag the attribute
     * @param value the value
     * @return this list
     */
    public Attributes addBoolean(int tag, boolean value) {
        return add(How.BOOLEAN, tag, value, 0);
    }

    /**
     * Adds an attribute whose value is a Text String (<em>Object Group</em>,
     * <em>Contact Information</em>...).
     *
     * @param tag the attribute
     * @param text the text
     * @return this list
     */
    public Attributes addText(int tag, String text) {
        return add(How.TEXT, tag, Objects.requireNonNull(text, "text"), 0);
    }

    /**
     * Adds an attribute whose value is a Byte String. The bytes are copied.
     *
     * @param tag the attribute
     * @param bytes the bytes
     * @return this list
     */
    public Attributes addBytes(int tag, byte[] bytes) {
        return add(How.BYTES, tag, bytes.clone(), 0);
    }

    /**
     * Adds an attribute whose value is a Date Time (<em>Activation Date</em>...).
     *
     * @param tag the attribute
     * @param seconds seconds since 1970-01-01 UTC
     * @return this list
     */
    public Attributes addDateTime(int tag, long seconds) {
        return add(How.DATE_TIME, tag, seconds, 0);
    }

    /**
     * Adds an attribute whose value is a Date Time.
     *
     * @param tag the attribute
     * @param instant the moment, to the second
     * @return this list
     */
    public Attributes addDateTime(int tag, Instant instant) {
        return addDateTime(tag, instant.getEpochSecond());
    }

    /**
     * Adds an attribute whose value is an Interval.
     *
     * @param tag the attribute
     * @param seconds the seconds, unsigned
     * @return this list
     */
    public Attributes addInterval(int tag, int seconds) {
        return add(How.INTERVAL, tag, seconds, 0);
    }

    /**
     * Adds the attribute <em>Name</em> of type <em>Uninterpreted Text String</em>.
     *
     * @param name the name
     * @return this list
     */
    public Attributes addName(String name) {
        return addName(name, NameType.UNINTERPRETED_TEXT_STRING);
    }

    /**
     * Adds the attribute <em>Name</em>.
     *
     * @param name the name
     * @param nameType a value of {@link NameType}; 0 is
     *     <em>Uninterpreted Text String</em>
     * @return this list
     */
    public Attributes addName(String name, int nameType) {
        return add(How.NAME, 0, Objects.requireNonNull(name, "name"), nameType);
    }

    /**
     * Adds an attribute that is any item: a structure (<em>Cryptographic
     * Parameters</em>, <em>Link</em>, a vendor's attribute...) or a value.
     *
     * @param item the attribute
     * @return this list
     */
    public Attributes addItem(Item item) {
        return add(How.ITEM, item.tag(), item, 0);
    }

    /**
     * {@link #addItem(Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param item the item, or the structure
     * @return this list
     */
    public Attributes addItem(ItemSource item) {
        return addItem(Starts.item(item));
    }

    /**
     * Adds a vendor attribute, by its name and its value:
     *
     * <pre>{@code
     * new Attributes().addVendorAttribute(VendorAttributeName.of("example", "tier"), "gold");
     * new Attributes().addVendorAttribute(Cosmian.Attribute.REQUESTED_VALIDITY_DAYS, 365);
     * }</pre>
     *
     * @param name the name
     * @param value the value ({@link Item#vendorAttribute(VendorAttributeName, Object)} says what it can be)
     * @return this list
     */
    public Attributes addVendorAttribute(VendorAttributeName name, Object value) {
        return addItem(Item.vendorAttribute(name, value));
    }

    /**
     * Adds an attribute that is sent as it is: the library does not check it
     * against the specification, as it does every other. For what a server
     * accepts and KMIP does not say, and for testing servers; the standard
     * way is {@link #addItem(Item)}.
     *
     * @param item the attribute
     * @return this list
     */
    public Attributes addRaw(Item item) {
        return add(How.RAW, item.tag(), item, 0);
    }

    // ---- Reading

    /** The attributes as the library has them, and the first name. */
    private record Snapshot(List<Item> items, String name) {}

    private Snapshot snapshot() {
        if (read != null && added.size() == read.size()) {
            return new Snapshot(read, readName);
        }
        MemorySegment list = toNative();
        try {
            Attributes copy = read(list);
            return new Snapshot(copy.read, copy.readName);
        } finally {
            Native.kmip_attributes_free(list);
        }
    }

    /**
     * Every attribute, as items.
     *
     * @return the attributes, which cannot be changed
     */
    public List<Item> items() {
        return snapshot().items();
    }

    /**
     * How many attributes the list has.
     *
     * @return how many
     */
    public int size() {
        return added.size();
    }

    /**
     * Whether the list has none.
     *
     * @return whether it is empty
     */
    public boolean isEmpty() {
        return added.isEmpty();
    }

    /**
     * The attribute at {@code index}, or null.
     *
     * @param index from 0
     * @return the attribute, or null
     */
    public Item at(int index) {
        List<Item> items = items();
        return index >= 0 && index < items.size() ? items.get(index) : null;
    }

    /**
     * The first attribute with this tag, or null.
     *
     * @param tag the attribute ({@link io.github.kmipkit.spec.Tag})
     * @return the attribute, or null
     */
    public Item first(int tag) {
        for (Item item : items()) {
            if (item.tag() == tag) {
                return item;
            }
        }
        return null;
    }

    /**
     * The value of the first vendor attribute with this name that has one, or
     * null if none has: {@code attributes.vendorAttribute(name).textValue()}. Both
     * parts of the name are compared exactly. Rust: {@code VendorAttribute::find}.
     *
     * @param name the name
     * @return the value, or null
     */
    public Item vendorAttribute(VendorAttributeName name) {
        for (Item item : all(Tag.ATTRIBUTE)) {
            Item vendor = item.child(Tag.VENDOR_IDENTIFICATION);
            Item attribute = item.child(Tag.ATTRIBUTE_NAME);
            Item value = item.child(Tag.ATTRIBUTE_VALUE);
            if (vendor != null && attribute != null && value != null
                    && name.vendorIdentification().equals(vendor.textValue())
                    && name.attributeName().equals(attribute.textValue())) {
                return value;
            }
        }
        return null;
    }

    /**
     * Every attribute with this tag (an object may have several <em>Name</em>s,
     * <em>Link</em>s...).
     *
     * @param tag the attribute
     * @return the attributes, maybe none
     */
    public List<Item> all(int tag) {
        List<Item> found = new ArrayList<>();
        for (Item item : items()) {
            if (item.tag() == tag) {
                found.add(item);
            }
        }
        return Collections.unmodifiableList(found);
    }

    /**
     * The text of the first <em>Name</em>, or null if the list has none.
     *
     * @return the name, or null
     */
    public String name() {
        return snapshot().name();
    }

    @Override
    public Iterator<Item> iterator() {
        return items().iterator();
    }

    // ---- The C list

    /** The C list, for the caller to free with {@code kmip_attributes_free}. */
    MemorySegment toNative() {
        MemorySegment list = Native.kmip_attributes_new();
        List<MemorySegment> secrets = new ArrayList<>();
        try (Arena arena = Arena.ofConfined()) {
            try {
                add(list, arena, secrets);
            } finally {
                // Erased whether or not the list could be made: some are secrets.
                for (MemorySegment secret : secrets) {
                    secret.fill((byte) 0);
                }
            }
            return list;
        } catch (Throwable failure) {
            Native.kmip_attributes_free(list);
            throw failure;
        }
    }

    private void add(MemorySegment list, Arena arena, List<MemorySegment> secrets) {
        for (Added each : added) {
            boolean done = switch (each.how) {
                case INTEGER -> Native.kmip_attributes_add_integer(list, each.tag, (Integer) each.value);
                case MASK -> Native.kmip_attributes_add_mask(list, each.tag, (Integer) each.value);
                case LONG -> Native.kmip_attributes_add_long_integer(list, each.tag, (Long) each.value);
                case ENUMERATION -> Native.kmip_attributes_add_enumeration(list, each.tag, (Integer) each.value);
                case BOOLEAN -> Native.kmip_attributes_add_boolean(list, each.tag, (Boolean) each.value);
                case TEXT -> Native.kmip_attributes_add_text(list, each.tag, text(arena, secrets, (String) each.value, each.tag));
                case BYTES -> {
                    byte[] bytes = (byte[]) each.value;
                    MemorySegment copy = arena.allocate(Math.max(bytes.length, 1));
                    MemorySegment.copy(bytes, 0, copy, java.lang.foreign.ValueLayout.JAVA_BYTE, 0, bytes.length);
                    secrets.add(copy);
                    yield Native.kmip_attributes_add_bytes(list, each.tag, copy, bytes.length);
                }
                case DATE_TIME -> Native.kmip_attributes_add_date_time(list, each.tag, (Long) each.value);
                case INTERVAL -> Native.kmip_attributes_add_interval(list, each.tag, (Integer) each.value);
                case NAME -> Native.kmip_attributes_add_name(list, text(arena, secrets, (String) each.value, Tag.NAME), each.extra);
                // Both take the item they are given, whatever happens.
                case ITEM -> Native.kmip_attributes_add_item(list, ((Item) each.value).toNative());
                case RAW -> Native.kmip_attributes_add_raw(list, ((Item) each.value).toNative());
            };
            if (!done) {
                throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT, String.format(
                    "the attribute with tag 0x%06X cannot be added: the tag is not one, or the item is nested too deep",
                    each.tag));
            }
        }
    }

    private static MemorySegment text(Arena arena, List<MemorySegment> secrets, String text, int tag) {
        String name = Kmip.tagName(tag);
        MemorySegment segment = Marshal.cText(arena, text,
            "the attribute " + (name != null ? name : String.format("0x%06X", tag)));
        secrets.add(segment);
        return segment;
    }

    /** The Java copy of a C list. */
    static Attributes read(MemorySegment list) {
        long count = Native.kmip_attributes_count(list);
        List<Item> items = new ArrayList<>();
        for (long index = 0; index < count; index++) {
            items.add(Item.read(Native.kmip_attributes_at(list, index)));
        }
        String name = Read.ownedText(Native.kmip_attributes_copy_name(list));
        return new Attributes(Collections.unmodifiableList(items), name);
    }

    /** Same attributes, in the same order. */
    @Override
    public boolean equals(Object other) {
        return other instanceof Attributes that && items().equals(that.items());
    }

    @Override
    public int hashCode() {
        return items().hashCode();
    }

    /** The attributes, without the bytes they hold (see {@link Item#toString()}). */
    @Override
    public String toString() {
        return items().toString();
    }
}
