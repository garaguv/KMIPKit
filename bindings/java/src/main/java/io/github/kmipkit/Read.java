package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import io.github.kmipkit.types.MessageExtension;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.function.Function;

/**
 * Reads what the library wrote into a C structure as Java values: copies, so
 * that nothing read keeps pointing into memory the library frees.
 */
@SuppressWarnings("restricted")
final class Read {
    static final long ID_TEXT = Layouts.offset(Structs.KMIP_ID, "text");
    private static final long ID_KIND = Layouts.offset(Structs.KMIP_ID, "kind");
    private static final long ID_NUMBER = Layouts.offset(Structs.KMIP_ID, "number");
    private static final long BYTES_DATA = Layouts.offset(Structs.KMIP_BYTES, "data");
    private static final long BYTES_LEN = Layouts.offset(Structs.KMIP_BYTES, "len");
    private static final long DATA_DATA = Layouts.offset(Structs.KMIP_DATA, "data");
    private static final long DATA_LEN = Layouts.offset(Structs.KMIP_DATA, "len");
    private static final long DATA_KIND = Layouts.offset(Structs.KMIP_DATA, "kind");
    private static final long DATA_NUMBER = Layouts.offset(Structs.KMIP_DATA, "number");

    private Read() {}

    /** C text at {@code pointer}; null for NULL. */
    static String cText(MemorySegment pointer) {
        if (pointer == null || pointer.equals(MemorySegment.NULL)) {
            return null;
        }
        return pointer.reinterpret(Long.MAX_VALUE).getString(0, StandardCharsets.UTF_8);
    }

    /**
     * C text at {@code pointer} as its UTF-8 bytes, without its NUL; null for
     * NULL. For a secret: an array can be filled with zeros, a String cannot.
     */
    static byte[] cTextBytes(MemorySegment pointer) {
        if (pointer == null || pointer.equals(MemorySegment.NULL)) {
            return null;
        }
        MemorySegment text = pointer.reinterpret(Long.MAX_VALUE);
        long length = 0;
        while (text.get(JAVA_BYTE, length) != 0) {
            length++;
        }
        return text.asSlice(0, length).toArray(JAVA_BYTE);
    }

    /** C text the library returned for the caller to free: read and freed. */
    static String ownedText(MemorySegment pointer) {
        try {
            return cText(pointer);
        } finally {
            Native.kmip_string_free(pointer);
        }
    }

    /** {@code length} bytes at {@code pointer}; null for NULL. */
    static byte[] cBytes(MemorySegment pointer, long length) {
        if (pointer.equals(MemorySegment.NULL)) {
            return null;
        }
        return pointer.reinterpret(length).toArray(JAVA_BYTE);
    }

    /** Where the {@code data} and {@code len} of a {@code kmip_buffer} are: after its {@code size}. */
    static final long BUFFER_DATA = Layouts.offset(Structs.KMIP_BUFFER, "data");
    private static final long BUFFER_LEN = Layouts.offset(Structs.KMIP_BUFFER, "len");

    /** The bytes of a {@code kmip_buffer}; null if it has none. */
    static byte[] buffer(MemorySegment buffer) {
        return cBytes(buffer.get(ADDRESS, BUFFER_DATA), buffer.get(JAVA_LONG, BUFFER_LEN));
    }

    /** Overwrites with zeros the bytes of a {@code kmip_buffer}, before it is freed. */
    static void wipeBuffer(MemorySegment buffer) {
        MemorySegment data = buffer.get(ADDRESS, BUFFER_DATA);
        long length = buffer.get(JAVA_LONG, BUFFER_LEN);
        if (!data.equals(MemorySegment.NULL)) {
            data.reinterpret(length).fill((byte) 0);
        }
    }

    /** A {@code kmip_bytes} at {@code offset}. */
    static byte[] bytes(MemorySegment structure, long offset) {
        return cBytes(structure.get(ADDRESS, offset + BYTES_DATA), structure.get(JAVA_LONG, offset + BYTES_LEN));
    }

    static Id id(MemorySegment structure, long offset) {
        String text = cText(structure.get(ADDRESS, offset + ID_TEXT));
        IdKind kind = IdKind.of(structure.get(JAVA_INT, offset + ID_KIND));
        if (kind == IdKind.TEXT && text == null) {
            return null;
        }
        return new Id(text, kind, structure.get(JAVA_INT, offset + ID_NUMBER));
    }

    /** The structures of a list, each read by {@code read}; empty if it has none. */
    static <T> List<T> list(MemorySegment structure, long offset, StructLayout layout, Function<MemorySegment, T> read) {
        MemorySegment array = array(structure, offset, layout.byteSize());
        return array == null ? List.of() : array.elements(layout).map(read).toList();
    }

    /** The array and the count of a list; null if it has no array. */
    private static MemorySegment array(MemorySegment structure, long offset, long elementSize) {
        MemorySegment items = structure.get(ADDRESS, offset + Marshal.LIST_ITEMS);
        if (items.equals(MemorySegment.NULL)) {
            return null;
        }
        long count = structure.get(JAVA_LONG, offset + Marshal.LIST_COUNT);
        return items.reinterpret(count * elementSize);
    }

    private static long count(MemorySegment structure, long offset) {
        return structure.get(JAVA_LONG, offset + Marshal.LIST_COUNT);
    }

    static List<Id> ids(MemorySegment structure, long offset) {
        long size = Structs.KMIP_ID.byteSize();
        MemorySegment array = array(structure, offset, size);
        if (array == null) {
            return null;
        }
        List<Id> ids = new ArrayList<>();
        for (long index = 0; index < count(structure, offset); index++) {
            ids.add(id(array, index * size));
        }
        return Collections.unmodifiableList(ids);
    }

    static List<byte[]> bytesList(MemorySegment structure, long offset) {
        long size = Structs.KMIP_BYTES.byteSize();
        MemorySegment array = array(structure, offset, size);
        if (array == null) {
            return null;
        }
        List<byte[]> list = new ArrayList<>();
        for (long index = 0; index < count(structure, offset); index++) {
            list.add(bytes(array, index * size));
        }
        return Collections.unmodifiableList(list);
    }

    static String text(MemorySegment structure, long offset) {
        return cText(structure.get(ADDRESS, offset));
    }

    static List<String> texts(MemorySegment structure, long offset) {
        MemorySegment array = array(structure, offset, ADDRESS.byteSize());
        if (array == null) {
            return null;
        }
        List<String> texts = new ArrayList<>();
        for (long index = 0; index < count(structure, offset); index++) {
            texts.add(cText(array.getAtIndex(ADDRESS, index)));
        }
        return Collections.unmodifiableList(texts);
    }

    static Attributes attributes(MemorySegment structure, long offset) {
        MemorySegment pointer = structure.get(ADDRESS, offset);
        return pointer.equals(MemorySegment.NULL) ? null : Attributes.read(pointer);
    }

    static Item item(MemorySegment structure, long offset) {
        return Item.read(structure.get(ADDRESS, offset));
    }

    static List<Item> items(MemorySegment structure, long offset) {
        MemorySegment array = array(structure, offset, ADDRESS.byteSize());
        if (array == null) {
            return null;
        }
        List<Item> items = new ArrayList<>();
        for (long index = 0; index < count(structure, offset); index++) {
            items.add(Item.read(array.getAtIndex(ADDRESS, index)));
        }
        return Collections.unmodifiableList(items);
    }

    static List<MessageExtension> messageExtensions(MemorySegment structure, long offset) {
        List<Item> items = items(structure, offset);
        return items == null ? null : items.stream().map(MessageExtension::of).toList();
    }

    /** The addresses of a list of structures; none if it has no array. */
    static List<MemorySegment> pointers(MemorySegment structure, long offset) {
        MemorySegment array = array(structure, offset, ADDRESS.byteSize());
        List<MemorySegment> pointers = new ArrayList<>();
        for (long index = 0; array != null && index < count(structure, offset); index++) {
            pointers.add(array.getAtIndex(ADDRESS, index));
        }
        return pointers;
    }

    static OperationData data(MemorySegment structure, long offset) {
        byte[] bytes = cBytes(structure.get(ADDRESS, offset + DATA_DATA), structure.get(JAVA_LONG, offset + DATA_LEN));
        DataKind kind = DataKind.of(structure.get(JAVA_INT, offset + DATA_KIND));
        if (kind == DataKind.BYTES && bytes == null) {
            return null;
        }
        return new OperationData(bytes, kind, structure.get(JAVA_INT, offset + DATA_NUMBER));
    }

    static int integer(MemorySegment structure, long offset) {
        return structure.get(JAVA_INT, offset);
    }

    static long longInteger(MemorySegment structure, long offset) {
        return structure.get(JAVA_LONG, offset);
    }

    static boolean bool(MemorySegment structure, long offset) {
        return structure.get(JAVA_BOOLEAN, offset);
    }

    static Integer optionalInteger(MemorySegment structure, long offset) {
        MemorySegment pointer = structure.get(ADDRESS, offset);
        return pointer.equals(MemorySegment.NULL) ? null : pointer.reinterpret(4).get(JAVA_INT, 0);
    }

    static Long optionalLong(MemorySegment structure, long offset) {
        MemorySegment pointer = structure.get(ADDRESS, offset);
        return pointer.equals(MemorySegment.NULL) ? null : pointer.reinterpret(8).get(JAVA_LONG, 0);
    }

    static Boolean optionalBool(MemorySegment structure, long offset) {
        MemorySegment pointer = structure.get(ADDRESS, offset);
        return pointer.equals(MemorySegment.NULL) ? null : pointer.reinterpret(1).get(JAVA_BOOLEAN, 0);
    }

    static List<Integer> integers(MemorySegment structure, long offset) {
        MemorySegment array = array(structure, offset, JAVA_INT.byteSize());
        if (array == null) {
            return null;
        }
        List<Integer> values = new ArrayList<>();
        for (long index = 0; index < count(structure, offset); index++) {
            values.add(array.getAtIndex(JAVA_INT, index));
        }
        return Collections.unmodifiableList(values);
    }
}
