package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * What one call to the library is given: the C structures and everything
 * they point to, made from Java values, and freed when the call is over.
 *
 * <p>The ABI only reads what it is given during the call (docs/c-abi.md), so
 * everything here lives exactly as long as the call. The texts and bytes are
 * erased before they are freed, because some are secrets (a password, a key,
 * a plaintext); the items and attribute lists made for the call are freed
 * with the library's own functions, which erase theirs.
 *
 * <p>A field given as null is written as "nothing" (NULL, a count of 0),
 * also over a structure the library filled first (the answer a handler
 * changes), so that null clears what was there.
 *
 * <p>The length of a list of the program's is read once: another thread, or
 * the list itself, may change it meanwhile.
 *
 * <p>Used by one thread, inside a try-with-resources.
 */
final class Marshal implements AutoCloseable {
    private static final long ID_TEXT = Layouts.offset(Structs.KMIP_ID, "text");
    private static final long ID_KIND = Layouts.offset(Structs.KMIP_ID, "kind");
    private static final long ID_NUMBER = Layouts.offset(Structs.KMIP_ID, "number");
    private static final long BYTES_DATA = Layouts.offset(Structs.KMIP_BYTES, "data");
    private static final long BYTES_LEN = Layouts.offset(Structs.KMIP_BYTES, "len");
    private static final long DATA_DATA = Layouts.offset(Structs.KMIP_DATA, "data");
    private static final long DATA_LEN = Layouts.offset(Structs.KMIP_DATA, "len");
    private static final long DATA_KIND = Layouts.offset(Structs.KMIP_DATA, "kind");
    private static final long DATA_NUMBER = Layouts.offset(Structs.KMIP_DATA, "number");
    /** Every list of the ABI is {@code items} then {@code count}. */
    static final long LIST_ITEMS = Layouts.offset(Structs.KMIP_U32_LIST, "items");
    static final long LIST_COUNT = Layouts.offset(Structs.KMIP_U32_LIST, "count");

    private final Arena arena = Arena.ofConfined();
    private final List<MemorySegment> secrets = new ArrayList<>();
    private final List<MemorySegment> items = new ArrayList<>();
    private final List<MemorySegment> attributeLists = new ArrayList<>();

    /** Zeroed memory for a structure, which is "nothing given" in the ABI. */
    MemorySegment allocate(MemoryLayout layout) {
        return arena.allocate(layout);
    }

    /**
     * Zeroed memory for a structure the library fills (a response, a
     * {@code kmip_buffer}) with its first field, {@code size}, set to the size of
     * the layout, as the {@code _INIT} macro of C does: the library writes only
     * the fields that fit in it.
     */
    MemorySegment sized(StructLayout layout) {
        MemorySegment segment = arena.allocate(layout);
        segment.set(JAVA_LONG, 0, layout.byteSize());
        return segment;
    }

    /** A number the library takes as a size_t: a negative one would be a huge one there. */
    static long size(long number, String what) {
        if (number < 0) {
            throw new IllegalArgumentException(what + " is negative: " + number);
        }
        return number;
    }

    /** A place for one pointer the library writes: an output of a call. */
    MemorySegment pointer() {
        return arena.allocate(ADDRESS);
    }

    /** The arena of the call, for what the library returns by value. */
    Arena arena() {
        return arena;
    }

    /**
     * C text: UTF-8 ending with a zero byte, erased when the call ends.
     * For a message the binding passes on (an exception's, to the library):
     * what C or UTF-8 cannot hold is replaced, rather than an error nobody
     * would see.
     */
    MemorySegment cText(String text) {
        return cText(text == null ? null : new String(
            text.replace('\0', '\uFFFD').getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8), "the message");
    }

    /**
     * The same for a value of the caller's, {@code field} being its name in
     * the error if it has what a C text cannot hold.
     */
    MemorySegment cText(String text, String field) {
        if (text == null) {
            return MemorySegment.NULL;
        }
        MemorySegment segment = cText(arena, text, field);
        secrets.add(segment);
        return segment;
    }

    /**
     * {@code text} as C text in {@code arena}, for the caller to erase. The
     * UTF-8 copy on the Java heap is erased at once: it may be a password.
     *
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the text has
     *     a NUL: C would read it only up to there, and send something else; or
     *     half of a surrogate pair: UTF-8 would have another character there,
     *     and the text could name another object
     */
    static MemorySegment cText(Arena arena, String text, String field) {
        if (text.indexOf('\0') >= 0) {
            throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT,
                field + " has a NUL character (U+0000), which a C text cannot hold");
        }
        return utf8(arena, text, field);
    }

    /** The same for a function that takes the length too, all but the last byte: a NUL is a character more. */
    static MemorySegment utf8(Arena arena, String text, String field) {
        checkSurrogates(text, field);
        byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
        try {
            MemorySegment segment = arena.allocate(utf8.length + 1L);
            MemorySegment.copy(utf8, 0, segment, JAVA_BYTE, 0, utf8.length);
            return segment;
        } finally {
            Arrays.fill(utf8, (byte) 0);
        }
    }

    /** Fails if the text has half of a surrogate pair: its UTF-8 would be that of another text. */
    static void checkSurrogates(String text, String field) {
        // Only the halves without the other are code points.
        if (text.codePoints().anyMatch(each -> each >= Character.MIN_SURROGATE && each <= Character.MAX_SURROGATE)) {
            throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT,
                field + " has half of a surrogate pair, which is no character");
        }
    }

    /** A copy of the bytes, erased when the call ends. Empty is not null. */
    MemorySegment cBytes(byte[] bytes) {
        if (bytes == null) {
            return MemorySegment.NULL;
        }
        // One byte at least, so that empty has an address and is not "none".
        MemorySegment segment = arena.allocate(Math.max(bytes.length, 1));
        MemorySegment.copy(bytes, 0, segment, JAVA_BYTE, 0, bytes.length);
        secrets.add(segment);
        return segment;
    }

    /** The C item of {@code item}, freed when the call ends; NULL for null. */
    MemorySegment cItem(Item item) {
        if (item == null) {
            return MemorySegment.NULL;
        }
        MemorySegment pointer = item.toNative();
        items.add(pointer);
        return pointer;
    }

    /** The C list of {@code attributes}, freed when the call ends. */
    MemorySegment cAttributes(Attributes attributes) {
        if (attributes == null) {
            return MemorySegment.NULL;
        }
        MemorySegment pointer = attributes.toNative();
        attributeLists.add(pointer);
        return pointer;
    }

    /** The C identifier of {@code id}, for the functions that are not requests. */
    MemorySegment cId(Id id, String field) {
        MemorySegment segment = arena.allocate(Structs.KMIP_ID);
        id(segment, 0, id, field);
        return segment;
    }

    // ---- The fields of the generated structures, by kind.

    void id(MemorySegment structure, long offset, Id id, String field) {
        structure.set(ADDRESS, offset + ID_TEXT, id == null ? MemorySegment.NULL : cText(id.text(), field));
        structure.set(JAVA_INT, offset + ID_KIND, id == null ? 0 : id.kind().number());
        structure.set(JAVA_INT, offset + ID_NUMBER, id == null ? 0 : id.number());
    }

    void ids(MemorySegment structure, long offset, List<Id> ids, String field) {
        if (ids == null) {
            list(structure, offset, MemorySegment.NULL, 0);
            return;
        }
        int count = ids.size();
        MemorySegment array = arena.allocate(Structs.KMIP_ID, Math.max(count, 1));
        for (int index = 0; index < count; index++) {
            id(array, index * Structs.KMIP_ID.byteSize(), ids.get(index), field);
        }
        list(structure, offset, array, count);
    }

    void bytes(MemorySegment structure, long offset, byte[] bytes) {
        structure.set(ADDRESS, offset + BYTES_DATA, cBytes(bytes));
        structure.set(JAVA_LONG, offset + BYTES_LEN, bytes == null ? 0 : bytes.length);
    }

    void bytesList(MemorySegment structure, long offset, List<byte[]> list) {
        if (list == null) {
            list(structure, offset, MemorySegment.NULL, 0);
            return;
        }
        int count = list.size();
        MemorySegment array = arena.allocate(Structs.KMIP_BYTES, Math.max(count, 1));
        for (int index = 0; index < count; index++) {
            bytes(array, index * Structs.KMIP_BYTES.byteSize(), list.get(index));
        }
        list(structure, offset, array, count);
    }

    void text(MemorySegment structure, long offset, String text, String field) {
        structure.set(ADDRESS, offset, cText(text, field));
    }

    void texts(MemorySegment structure, long offset, List<String> texts, String field) {
        if (texts == null) {
            list(structure, offset, MemorySegment.NULL, 0);
            return;
        }
        int count = texts.size();
        MemorySegment array = arena.allocate(ADDRESS, Math.max(count, 1));
        for (int index = 0; index < count; index++) {
            array.setAtIndex(ADDRESS, index, cText(texts.get(index), field));
        }
        list(structure, offset, array, count);
    }

    void attributes(MemorySegment structure, long offset, Attributes attributes) {
        structure.set(ADDRESS, offset, cAttributes(attributes));
    }

    void item(MemorySegment structure, long offset, Item item) {
        structure.set(ADDRESS, offset, cItem(item));
    }

    void items(MemorySegment structure, long offset, List<Item> list) {
        if (list == null) {
            list(structure, offset, MemorySegment.NULL, 0);
            return;
        }
        int count = list.size();
        list(structure, offset, items(list, count), count);
    }

    /** The first {@code count} items, as an array of their pointers. */
    MemorySegment items(List<Item> list, int count) {
        MemorySegment array = arena.allocate(ADDRESS, Math.max(count, 1));
        for (int index = 0; index < count; index++) {
            array.setAtIndex(ADDRESS, index, cItem(list.get(index)));
        }
        return array;
    }

    /** Several structures, each by its address. */
    void structures(MemorySegment structure, long offset, List<KmipStructure> list) {
        if (list == null) {
            list(structure, offset, MemorySegment.NULL, 0);
            return;
        }
        MemorySegment array = arena.allocate(ADDRESS, Math.max(list.size(), 1));
        for (int index = 0; index < list.size(); index++) {
            array.setAtIndex(ADDRESS, index, list.get(index).write(this));
        }
        list(structure, offset, array, list.size());
    }

    void data(MemorySegment structure, long offset, OperationData data) {
        byte[] bytes = data == null ? null : data.bytes();
        structure.set(ADDRESS, offset + DATA_DATA, cBytes(bytes));
        structure.set(JAVA_LONG, offset + DATA_LEN, bytes == null ? 0 : bytes.length);
        structure.set(JAVA_INT, offset + DATA_KIND, data == null ? 0 : data.kind().number());
        structure.set(JAVA_INT, offset + DATA_NUMBER, data == null ? 0 : data.number());
    }

    void integer(MemorySegment structure, long offset, int value) {
        structure.set(JAVA_INT, offset, value);
    }

    void longInteger(MemorySegment structure, long offset, long value) {
        structure.set(JAVA_LONG, offset, value);
    }

    void bool(MemorySegment structure, long offset, boolean value) {
        structure.set(JAVA_BOOLEAN, offset, value);
    }

    void optionalInteger(MemorySegment structure, long offset, Integer value) {
        structure.set(ADDRESS, offset, value == null ? MemorySegment.NULL : arena.allocateFrom(JAVA_INT, value));
    }

    void optionalLong(MemorySegment structure, long offset, Long value) {
        structure.set(ADDRESS, offset, value == null ? MemorySegment.NULL : arena.allocateFrom(JAVA_LONG, value));
    }

    void optionalBool(MemorySegment structure, long offset, Boolean value) {
        MemorySegment cell = MemorySegment.NULL;
        if (value != null) {
            cell = arena.allocate(JAVA_BOOLEAN);
            cell.set(JAVA_BOOLEAN, 0, value);
        }
        structure.set(ADDRESS, offset, cell);
    }

    void integers(MemorySegment structure, long offset, List<Integer> values) {
        if (values == null) {
            list(structure, offset, MemorySegment.NULL, 0);
            return;
        }
        int count = values.size();
        MemorySegment array = arena.allocate(JAVA_INT, Math.max(count, 1));
        for (int index = 0; index < count; index++) {
            array.setAtIndex(JAVA_INT, index, values.get(index));
        }
        list(structure, offset, array, count);
    }

    private static void list(MemorySegment structure, long offset, MemorySegment array, int count) {
        structure.set(ADDRESS, offset + LIST_ITEMS, array);
        structure.set(JAVA_LONG, offset + LIST_COUNT, count);
    }

    @Override
    public void close() {
        for (MemorySegment item : items) {
            Native.kmip_item_free(item);
        }
        for (MemorySegment list : attributeLists) {
            Native.kmip_attributes_free(list);
        }
        for (MemorySegment secret : secrets) {
            secret.fill((byte) 0);
        }
        arena.close();
    }
}
