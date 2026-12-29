package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.function.LongFunction;

/**
 * One tag, or one enumeration value, that a vendor's product adds to KMIP
 * ({@link Kmip#vendorTags(String)}, {@link Kmip#vendorValues(String)}).
 *
 * @param value the number of the tag, or of the value
 * @param name a name for people: {@code "Certificate Attributes"}
 * @param wireName the name the product uses in JSON and XML, which
 *     {@link Kmip#vendorTag} and {@link Kmip#vendorValue} take; null if it is
 *     always written in hexadecimal, because the product's name is one KMIP
 *     gives to something else
 * @param itemType the type of a tag's value
 *     ({@link io.github.kmipkit.spec.ItemType}); 0 for an enumeration value
 * @param enumeration the name of the enumeration in the specification; null
 *     for a tag
 * @param tags the standard tags whose values are of that enumeration; empty
 *     for a tag, and for an enumeration of the vendor's own, which has the name
 *     of its tag
 * @param since the first version of the product known to have it;
 *     {@code "0.0.0"} if its file says none
 * @param introduced whether the product introduced it in {@code since}; if
 *     not, that is the oldest version checked
 * @param until the last version that has it, or null while it is still there
 */
public record VendorEntry(
        int value,
        String name,
        String wireName,
        int itemType,
        String enumeration,
        List<Integer> tags,
        String since,
        boolean introduced,
        String until) {
    private static final long VALUE = Layouts.offset(Structs.KMIP_VENDOR_ENTRY, "value");
    private static final long ITEM_TYPE = Layouts.offset(Structs.KMIP_VENDOR_ENTRY, "item_type");
    private static final long NAME = Layouts.offset(Structs.KMIP_VENDOR_ENTRY, "name");
    private static final long WIRE_NAME = Layouts.offset(Structs.KMIP_VENDOR_ENTRY, "wire_name");
    private static final long ENUMERATION = Layouts.offset(Structs.KMIP_VENDOR_ENTRY, "enumeration");
    private static final long TAGS = Layouts.offset(Structs.KMIP_VENDOR_ENTRY, "tags");
    private static final long SINCE = Layouts.offset(Structs.KMIP_VENDOR_ENTRY, "since");
    private static final long INTRODUCED = Layouts.offset(Structs.KMIP_VENDOR_ENTRY, "introduced");
    private static final long UNTIL = Layouts.offset(Structs.KMIP_VENDOR_ENTRY, "until");

    @SuppressWarnings("restricted") // an entry of the library, which lives for ever
    static List<VendorEntry> list(long count, LongFunction<MemorySegment> at) {
        List<VendorEntry> entries = new ArrayList<>();
        for (long index = 0; index < count; index++) {
            MemorySegment entry = at.apply(index).reinterpret(Structs.KMIP_VENDOR_ENTRY.byteSize());
            entries.add(new VendorEntry(entry.get(JAVA_INT, VALUE), Read.text(entry, NAME),
                Read.text(entry, WIRE_NAME), entry.get(JAVA_INT, ITEM_TYPE), Read.text(entry, ENUMERATION),
                Objects.requireNonNullElse(Read.integers(entry, TAGS), List.of()), Read.text(entry, SINCE),
                entry.get(JAVA_BOOLEAN, INTRODUCED), Read.text(entry, UNTIL)));
        }
        return Collections.unmodifiableList(entries);
    }
}
