package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * What the classes of {@link io.github.kmipkit.types} do, and {@link
 * CryptographicParameters}: a structure of KMIP by its fields, which becomes the
 * {@link Item} of a request and is read from the one of a response.
 *
 * <p>The library writes and reads the items, as it does in Rust, with these
 * rules:
 *
 * <ul>
 * <li>Messages and headers use the version in the header. A request sends other structures as the
 * version of its connection writes it, and fails, before anything leaves, if
 * that version does not have something it says.
 * <li>A value of an enumeration the library does not know is its number, read
 * and written.
 * <li>A field the class has no place for, or a required one that is absent, is
 * a {@link KmipException} that names it: nothing an item says is lost without a
 * word, and the item can still be read by tag.
 * </ul>
 *
 * <p>Bytes are copied when they are set and when they are read, and a list too.
 * {@link #toString()} says how many bytes there are and not which, and that there
 * is a password and not what it is. A Java string or array cannot be erased with
 * certainty: a secret stays in memory until it is collected. Not safe to change
 * from several threads at once. It is not to be extended by a program.
 */
public abstract non-sealed class KmipStructure implements ItemSource {
    /** How a field is written and read. */
    protected enum Kind {
        /** An Integer or an Interval that is always there. */
        INT(JAVA_INT, 0),
        /** The version that a header says. */
        VERSION(JAVA_INT, null),
        /** An Enumeration; 0 is none. */
        ENUMERATION(JAVA_INT, 0),
        /** A Long Integer or a Date Time that is always there. */
        LONG(JAVA_LONG, 0L),
        /** An Enumeration whose 0 says something: one that is not given is refused. */
        SAID_INT(JAVA_INT, null),
        /** A Date Time, the same. */
        SAID_LONG(JAVA_LONG, null),
        /** A Boolean that is always there. */
        BOOL(JAVA_BOOLEAN, false),
        /** An Integer or an Interval. */
        OPTIONAL_INT(ADDRESS, null),
        /** A Long Integer. */
        OPTIONAL_LONG(ADDRESS, null),
        /** A Boolean. */
        OPTIONAL_BOOL(ADDRESS, null),
        /** Several enumerations. */
        INTS(Structs.KMIP_U32_LIST, List.of()),
        /** An identifier. */
        ID(Structs.KMIP_ID, null),
        /** Several identifiers. */
        IDS(Structs.KMIP_ID_LIST, List.of()),
        /** A Byte String or a Big Integer. */
        BYTES(Structs.KMIP_BYTES, null),
        /** Several Byte Strings. */
        BYTES_LIST(Structs.KMIP_BYTES_LIST, List.of()),
        /** A Text String. */
        TEXT(ADDRESS, null),
        /** A Text String that is never shown. */
        SECRET_TEXT(ADDRESS, null),
        /** Several Text Strings. */
        TEXTS(Structs.KMIP_TEXT_LIST, List.of()),
        /** Attributes. */
        ATTRIBUTES(ADDRESS, null),
        /** Any item. */
        ITEM(ADDRESS, null),
        /** Several items. */
        ITEMS(Structs.KMIP_ITEM_LIST, List.of()),
        /** Several items that are never shown. */
        SECRET_ITEMS(Structs.KMIP_ITEM_LIST, List.of()),
        /** Another of these classes. */
        NESTED(ADDRESS, null),
        /** Several of another of these classes. */
        NESTED_LIST(Structs.KMIP_ITEM_LIST, List.of());

        private final MemoryLayout layout;
        private final Object unset;

        Kind(MemoryLayout layout, Object unset) {
            this.layout = layout;
            this.unset = unset;
        }
    }

    /**
     * A field.
     *
     * @param name its name in Java
     * @param kind how it is written and read
     * @param nested what makes one of the class of a nested field; null in the others
     */
    protected record Field(String name, Kind kind, Supplier<? extends KmipStructure> nested) {
        /** A field. */
        public Field {}

        /**
         * A field that is not another structure.
         *
         * @param name its name in Java
         * @param kind how it is written and read
         */
        public Field(String name, Kind kind) {
            this(name, kind, null);
        }
    }

    /** The fields of a class, and where C has them. */
    protected static final class Shape {
        private final int number;
        private final Field[] fields;
        private final long[] offsets;
        private final StructLayout layout;

        /**
         * The shape of a structure.
         *
         * @param number its number ({@code KMIP_TYPE_*})
         * @param name its name in C
         * @param fields its fields, in the order of C
         */
        public Shape(int number, String name, Field... fields) {
            this.number = number;
            this.fields = fields;
            // C has the owner first but in the one released before the others.
            boolean ownerLast = name.equals("kmip_cryptographic_parameters");
            int before = ownerLast ? 1 : 2;
            MemoryLayout[] members = new MemoryLayout[fields.length + 2];
            members[0] = JAVA_LONG.withName("size");
            members[ownerLast ? members.length - 1 : 1] = ADDRESS.withName("owner");
            for (int index = 0; index < fields.length; index++) {
                members[before + index] = fields[index].kind.layout.withName(fields[index].name);
            }
            layout = Layouts.struct(name, members);
            offsets = new long[fields.length];
            for (int index = 0; index < fields.length; index++) {
                offsets[index] = Layouts.offset(layout, fields[index].name);
            }
        }

        StructLayout layout() {
            return layout;
        }
    }

    final Shape shape;
    private final Object[] values;

    /**
     * One with every field unset.
     *
     * @param shape its fields
     */
    protected KmipStructure(Shape shape) {
        this.shape = shape;
        values = new Object[shape.fields.length];
        for (int index = 0; index < values.length; index++) {
            values[index] = shape.fields[index].kind.unset;
        }
    }

    /**
     * The value of a field.
     *
     * @param <T> its type in Java
     * @param index its place
     * @return the value, a copy if it is bytes
     */
    @SuppressWarnings("unchecked")
    protected final <T> T get(int index) {
        return (T) copy(values[index]);
    }

    /**
     * Sets a field.
     *
     * @param index its place
     * @param value the value
     */
    protected final void set(int index, Object value) {
        values[index] = value == null ? shape.fields[index].kind.unset : copy(value);
    }

    private static Object copy(Object value) {
        if (value instanceof byte[] bytes) {
            return bytes.clone();
        }
        if (value instanceof List<?> list) {
            return list.stream().map(KmipStructure::copy).toList();
        }
        return value;
    }

    /**
     * Fills a new object with what an item says.
     *
     * @param <T> its class
     * @param empty the new object
     * @param item the item
     * @return the object
     * @throws KmipException if the item is not one of that structure
     */
    protected static <T extends KmipStructure> T read(T empty, Item item) {
        Objects.requireNonNull(item, "item");
        Shape shape = ((KmipStructure) empty).shape;
        MemorySegment pointer = item.toNative();
        try (Marshal marshal = new Marshal()) {
            MemorySegment structure = marshal.sized(shape.layout);
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_type_from_item(shape.number, pointer, structure, error), error);
            try {
                ((KmipStructure) empty).fill(structure);
            } finally {
                Native.kmip_type_free(shape.number, structure);
            }
            return empty;
        } finally {
            Native.kmip_item_free(pointer);
        }
    }

    /**
     * The structure as an item: what the field of a request or of another item
     * takes, or {@link Attributes#addItem(Item)}.
     *
     * @return the item
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if a required field is unset,
     *     or a text has what the library cannot be given (a NUL); ({@link
     *     ErrorKind#INVALID_REQUEST}) if its fields cannot go together
     */
    @Override
    public Item item() {
        try (Marshal marshal = new Marshal()) {
            MemorySegment made = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(
                Native.kmip_type_to_item(shape.number, write(marshal), made, error), error);
            return Item.owned(made.get(ADDRESS, 0), "the structure");
        }
    }

    /** The structure of C, with memory of {@code marshal}. */
    @SuppressWarnings("unchecked")
    final MemorySegment write(Marshal marshal) {
        MemorySegment structure = marshal.sized(shape.layout);
        for (int index = 0; index < values.length; index++) {
            Field field = shape.fields[index];
            Object value = values[index];
            long at = shape.offsets[index];
            String name = field.name;
            switch (field.kind) {
                case INT, ENUMERATION -> marshal.integer(structure, at, (int) value);
                case VERSION -> marshal.integer(structure, at, value == null ? 0 : ((KmipVersion) value).number());
                case LONG -> marshal.longInteger(structure, at, (long) value);
                case SAID_INT -> marshal.integer(structure, at, (int) said(value, name));
                case SAID_LONG -> marshal.longInteger(structure, at, (long) said(value, name));
                case BOOL -> marshal.bool(structure, at, (boolean) value);
                case OPTIONAL_INT -> marshal.optionalInteger(structure, at, (Integer) value);
                case OPTIONAL_LONG -> marshal.optionalLong(structure, at, (Long) value);
                case OPTIONAL_BOOL -> marshal.optionalBool(structure, at, (Boolean) value);
                case INTS -> marshal.integers(structure, at, (List<Integer>) value);
                case ID -> marshal.id(structure, at, (Id) value, name(name));
                case IDS -> marshal.ids(structure, at, (List<Id>) value, name(name));
                case BYTES -> marshal.bytes(structure, at, (byte[]) value);
                case BYTES_LIST -> marshal.bytesList(structure, at, (List<byte[]>) value);
                case TEXT, SECRET_TEXT -> marshal.text(structure, at, (String) value, name(name));
                case TEXTS -> marshal.texts(structure, at, (List<String>) value, name(name));
                case ATTRIBUTES -> marshal.attributes(structure, at, (Attributes) value);
                case ITEM -> marshal.item(structure, at, (Item) value);
                case ITEMS, SECRET_ITEMS -> marshal.items(structure, at, (List<Item>) value);
                case NESTED -> structure.set(ADDRESS, at, value == null
                    ? MemorySegment.NULL : ((KmipStructure) value).write(marshal));
                case NESTED_LIST -> marshal.structures(structure, at, (List<KmipStructure>) value);
            }
        }
        return structure;
    }

    private Object said(Object value, String field) {
        if (value == null) {
            throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT, name(field) + ": is required");
        }
        return value;
    }

    private String name(String field) {
        return getClass().getSimpleName() + "." + field;
    }

    /** Reads the structure of C the library filled. */
    private void fill(MemorySegment structure) {
        for (int index = 0; index < values.length; index++) {
            Field field = shape.fields[index];
            long at = shape.offsets[index];
            Object value = switch (field.kind) {
                case INT, ENUMERATION, SAID_INT -> Read.integer(structure, at);
                case VERSION -> KmipVersion.of(Read.integer(structure, at));
                case LONG, SAID_LONG -> Read.longInteger(structure, at);
                case BOOL -> Read.bool(structure, at);
                case OPTIONAL_INT -> Read.optionalInteger(structure, at);
                case OPTIONAL_LONG -> Read.optionalLong(structure, at);
                case OPTIONAL_BOOL -> Read.optionalBool(structure, at);
                case INTS -> Read.integers(structure, at);
                case ID -> Read.id(structure, at);
                case IDS -> Read.ids(structure, at);
                case BYTES -> Read.bytes(structure, at);
                case BYTES_LIST -> Read.bytesList(structure, at);
                case TEXT, SECRET_TEXT -> Read.text(structure, at);
                case TEXTS -> Read.texts(structure, at);
                case ATTRIBUTES -> Read.attributes(structure, at);
                case ITEM -> Read.item(structure, at);
                case ITEMS, SECRET_ITEMS -> Read.items(structure, at);
                case NESTED -> nested(field, structure.get(ADDRESS, at));
                case NESTED_LIST -> Read.pointers(structure, at).stream()
                    .map(pointer -> nested(field, pointer)).toList();
            };
            values[index] = value == null ? field.kind.unset : value;
        }
    }

    @SuppressWarnings("restricted")
    private static KmipStructure nested(Field field, MemorySegment pointer) {
        if (pointer.equals(MemorySegment.NULL)) {
            return null;
        }
        KmipStructure nested = field.nested.get();
        nested.fill(pointer.reinterpret(nested.shape.layout.byteSize()));
        return nested;
    }

    /** Whether the other is of the same class and has the same fields. */
    @Override
    public final boolean equals(Object other) {
        return other != null && other.getClass() == getClass()
            && Show.same(Arrays.asList(values), Arrays.asList(((KmipStructure) other).values));
    }

    /** One that agrees with {@link #equals}; it changes with the fields. */
    @Override
    public final int hashCode() {
        return Show.hash(values);
    }

    /** The fields that are set: of bytes, how many; of a password, that there is one. */
    @Override
    public final String toString() {
        Object[] shown = new Object[2 * values.length];
        for (int index = 0; index < values.length; index++) {
            Field field = shape.fields[index];
            Object value = values[index];
            boolean none = value == null
                || value.equals(field.kind.unset) && (field.kind == Kind.ENUMERATION || value instanceof List);
            shown[2 * index] = field.name;
            shown[2 * index + 1] = none ? null
                : field.kind == Kind.SECRET_TEXT || field.kind == Kind.SECRET_ITEMS ? "<redacted>" : value;
        }
        return Show.structure(getClass().getSimpleName(), shown);
    }
}
