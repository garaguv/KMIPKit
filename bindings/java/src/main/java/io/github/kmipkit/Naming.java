package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;

/**
 * How JSON and XML are written and read besides the names of the
 * specification: which products' names are understood, whether they are
 * written, which of the two forms the KMIP Profiles allow each item is
 * written in, and how strictly what is read is read ({@code kmip_naming} in
 * C). For {@link Item#encode(Encoding, Naming)} and
 * {@link Item#decode(Encoding, byte[], Naming)}, and for a listener
 * ({@link ListenerOptions#naming(Naming)}). What is not set is the standard's
 * form; the settings of a client say the same with enumerations
 * (docs/profiles.md).
 */
public final class Naming {
    private static final long SIZE = Layouts.offset(Structs.KMIP_NAMING, "size");
    private static final long VENDORS = Layouts.offset(Structs.KMIP_NAMING, "vendors");
    private static final long VENDOR_NAMES = Layouts.offset(Structs.KMIP_NAMING, "vendor_names");
    private static final long HEXADECIMAL = Layouts.offset(Structs.KMIP_NAMING, "hexadecimal_enumerations");
    private static final long HEXADECIMAL_TAGS = Layouts.offset(Structs.KMIP_NAMING, "hexadecimal_tags");
    private static final long MASK_NUMBERS = Layouts.offset(Structs.KMIP_NAMING, "mask_numbers");
    private static final long HEXADECIMAL_NUMBERS = Layouts.offset(Structs.KMIP_NAMING, "hexadecimal_numbers");
    private static final long HEXADECIMAL_DATE_TIMES =
        Layouts.offset(Structs.KMIP_NAMING, "hexadecimal_date_times");
    private static final long STRUCTURE_TYPES = Layouts.offset(Structs.KMIP_NAMING, "structure_types");
    private static final long XML_NAMESPACE = Layouts.offset(Structs.KMIP_NAMING, "xml_namespace");
    private static final long STRICT_READING = Layouts.offset(Structs.KMIP_NAMING, "strict_reading");

    private final List<String> vendors = new ArrayList<>();
    private boolean vendorNames;
    private boolean hexadecimalEnumerations;
    private boolean hexadecimalTags;
    private boolean maskNumbers;
    private boolean hexadecimalNumbers;
    private boolean hexadecimalDateTimes;
    private boolean structureTypes;
    private boolean xmlNamespace;
    private boolean strictReading;

    /** The names of the specification only. */
    public Naming() {}

    /**
     * Understands the names of a product when reading.
     *
     * @param product its name ({@link Kmip#vendorProduct(String)})
     * @return this naming
     */
    public Naming vendor(String product) {
        vendors.add(product);
        return this;
    }

    /**
     * Whether the items of those products are written by name instead of in
     * hexadecimal.
     *
     * @param byName true to write them by name
     * @return this naming
     */
    public Naming vendorNames(boolean byName) {
        this.vendorNames = byName;
        return this;
    }

    /**
     * Whether the values of KMIP's enumerations are written in hexadecimal
     * instead of by name.
     *
     * @param hexadecimal true to write them as numbers
     * @return this naming
     */
    public Naming hexadecimalEnumerations(boolean hexadecimal) {
        this.hexadecimalEnumerations = hexadecimal;
        return this;
    }

    /**
     * Whether the tags of KMIP are written in hexadecimal instead of by name
     * ({@link TagNames#HEXADECIMAL}).
     *
     * @param hexadecimal true to write them as numbers
     * @return this naming
     */
    public Naming hexadecimalTags(boolean hexadecimal) {
        this.hexadecimalTags = hexadecimal;
        return this;
    }

    /**
     * Whether masks are written as their numbers instead of the names of
     * their bits ({@link MaskNames#NUMBER}).
     *
     * @param numbers true to write them as numbers
     * @return this naming
     */
    public Naming maskNumbers(boolean numbers) {
        this.maskNumbers = numbers;
        return this;
    }

    /**
     * JSON only: whether Integer, Long Integer, Interval, Date-Time Extended
     * and Boolean values are written as hexadecimal strings instead of JSON
     * numbers and booleans ({@link JsonNumbers#HEXADECIMAL}).
     *
     * @param hexadecimal true to write them as strings
     * @return this naming
     */
    public Naming hexadecimalNumbers(boolean hexadecimal) {
        this.hexadecimalNumbers = hexadecimal;
        return this;
    }

    /**
     * JSON only: whether Date-Time values are written in hexadecimal instead
     * of ISO 8601 text ({@link JsonDateTimes#HEXADECIMAL}).
     *
     * @param hexadecimal true to write them as numbers
     * @return this naming
     */
    public Naming hexadecimalDateTimes(boolean hexadecimal) {
        this.hexadecimalDateTimes = hexadecimal;
        return this;
    }

    /**
     * Whether structures are written with their type
     * ({@link StructureTypes#WRITTEN}).
     *
     * @param written true to write it
     * @return this naming
     */
    public Naming structureTypes(boolean written) {
        this.structureTypes = written;
        return this;
    }

    /**
     * XML only: whether the root element is in KMIP's namespace
     * ({@link XmlNamespace#WRITTEN}).
     *
     * @param written true to write it
     * @return this naming
     */
    public Naming xmlNamespace(boolean written) {
        this.xmlNamespace = written;
        return this;
    }

    /**
     * Whether reading accepts only the forms the KMIP Profiles define, instead
     * of also a name that differs from KMIP's only in underscores or in upper
     * and lower case and a hexadecimal number with fewer digits than its width
     * ({@link TextReading#STRICT}).
     *
     * @param strict true to read only the forms of the Profiles
     * @return this naming
     */
    public Naming strictReading(boolean strict) {
        this.strictReading = strict;
        return this;
    }

    MemorySegment write(Marshal marshal) {
        MemorySegment structure = marshal.allocate(Structs.KMIP_NAMING);
        structure.set(JAVA_LONG, SIZE, Structs.KMIP_NAMING.byteSize());
        marshal.texts(structure, VENDORS, vendors, "Naming.vendors");
        structure.set(JAVA_BOOLEAN, VENDOR_NAMES, vendorNames);
        structure.set(JAVA_BOOLEAN, HEXADECIMAL, hexadecimalEnumerations);
        structure.set(JAVA_BOOLEAN, HEXADECIMAL_TAGS, hexadecimalTags);
        structure.set(JAVA_BOOLEAN, MASK_NUMBERS, maskNumbers);
        structure.set(JAVA_BOOLEAN, HEXADECIMAL_NUMBERS, hexadecimalNumbers);
        structure.set(JAVA_BOOLEAN, HEXADECIMAL_DATE_TIMES, hexadecimalDateTimes);
        structure.set(JAVA_BOOLEAN, STRUCTURE_TYPES, structureTypes);
        structure.set(JAVA_BOOLEAN, XML_NAMESPACE, xmlNamespace);
        structure.set(JAVA_BOOLEAN, STRICT_READING, strictReading);
        return structure;
    }

    @Override
    public String toString() {
        return Show.structure("Naming",
            "vendors", vendors,
            "vendorNames", vendorNames,
            "hexadecimalEnumerations", hexadecimalEnumerations,
            "hexadecimalTags", hexadecimalTags ? true : null,
            "maskNumbers", maskNumbers ? true : null,
            "hexadecimalNumbers", hexadecimalNumbers ? true : null,
            "hexadecimalDateTimes", hexadecimalDateTimes ? true : null,
            "structureTypes", structureTypes ? true : null,
            "xmlNamespace", xmlNamespace ? true : null,
            "strictReading", strictReading ? true : null);
    }
}
