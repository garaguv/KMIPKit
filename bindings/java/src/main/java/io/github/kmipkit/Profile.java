package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.MemorySegment;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * A server profile: one product at one version, whose settings the library
 * keeps (docs/profiles.md). Given to {@link ClientOptions#profile(Profile)},
 * its settings apply to the connection wherever the options, a call or a
 * batch say nothing.
 *
 * <pre>{@code
 * Profile cosmian = Profile.find("Cosmian KMS", "5.30.0");
 * Client client = Client.connect(options.profile(cosmian));
 * }</pre>
 *
 * <p>A profile knows only the versions it was prepared for: any other is an
 * error that names the known ones, for the program to choose one explicitly.
 * A newer server may have fixed what a profile works around, or broken
 * something else, and the library does not guess.
 *
 * <p>What a profile sets, and why, is in {@link #entries()}; every profile
 * the library has is in {@link #all()}. The library keeps them for as long
 * as the program runs: a profile can be used from any thread.
 *
 * <p>A server that may need one can be asked which product it is
 * ({@link Client#detectProfile()}, or {@link #identify} with an answer to
 * <em>Query</em> the program has): only a suggestion, which the program
 * decides to use. A profile the library does not have is loaded from its
 * file ({@link #fromFile}, docs/profiles/format.md), and from then on is
 * one of the library's, as the built-in ones are.
 */
public final class Profile {
    private static final long SETTING = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "setting");
    private static final long VALUE = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "value");
    private static final long SINCE = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "since");
    private static final long UNTIL = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "until");
    private static final long DATE = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "date");
    private static final long CHANGE = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "change");
    private static final long REASON = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "reason");
    private static final long STANDARD = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "standard");
    private static final long TESTED = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "tested");
    private static final long IDENTITY_VENDOR =
        Layouts.offset(Structs.KMIP_PROFILE_IDENTITY, "vendor_identification");
    private static final long IDENTITY_SERVER = Layouts.offset(Structs.KMIP_PROFILE_IDENTITY, "server_name");
    private static final long ANSWER_VENDOR = Layouts.offset(QueryResponse.LAYOUT, "vendor_identification");
    private static final long ANSWER_SERVER = Layouts.offset(QueryResponse.LAYOUT, "server_information");
    private static final long IDENTITY_PRODUCT = Layouts.offset(Structs.KMIP_PROFILE_IDENTITY, "product_name");
    private static final long IDENTITY_VERSION_FROM = Layouts.offset(Structs.KMIP_PROFILE_IDENTITY, "version_from");

    /** The library's profile: never freed. */
    private final MemorySegment pointer;
    private final String product;
    private final String version;

    Profile(MemorySegment pointer) {
        this.pointer = pointer;
        this.product = Read.cText(Native.kmip_profile_product(pointer));
        this.version = Read.cText(Native.kmip_profile_version(pointer));
    }

    /**
     * One setting of a profile, with why the profile sets it.
     *
     * @param setting the setting, as docs/profiles.md and the C ABI name it:
     *     {@code "mask_names"}, {@code "negotiation"}...
     * @param value the value the profile gives it: the constant of that
     *     setting's enumeration ({@link MaskNames#NUMBER},
     *     {@link Negotiation#UNREADABLE_IS_REFUSAL}...)
     * @param since the first version of the product that needs it:
     *     {@code "5.30.0"}
     * @param until the last version that needs it, or null if the later ones
     *     the profile knows need it too
     * @param note why
     */
    public record Entry(String setting, Enum<?> value, String since, String until, Note note) {}

    /**
     * Why a profile makes a choice: the fields of the {@code INTEROP} note the
     * library keeps with it (docs/interop.md).
     *
     * @param date when the behaviour of the server was observed, {@code YYYY-MM-DD}
     * @param change what the client does with the setting that it would not do without
     * @param reason what the server does, as observed
     * @param standard what the specification or the KMIP Profiles say, with the section
     * @param tested what shows it: the test that shows what the setting does
     *     without the server, or the request that measured it
     */
    public record Note(String date, String change, String reason, String standard, String tested) {}

    /**
     * How a server says it is the product of a profile, in its answer to
     * <em>Query</em>: what {@link Client#detectProfile()} compares, each text
     * whole and without regard to ASCII case.
     *
     * @param vendorIdentification the <em>Vendor Identification</em> the
     *     server gives: {@code "cosmian"}
     * @param serverName the <em>Server Name</em> of its <em>Server
     *     Information</em> ({@code "Cosmian KMS"}), or null if the profile does
     *     not compare it
     * @param productName the <em>Product Name</em> of its <em>Server
     *     Information</em>, or null if the profile does not compare it
     * @param versionFrom where the version of the product is read; null for
     *     a place this binding does not know
     */
    public record Identifies(String vendorIdentification, String serverName, String productName,
                             VersionFrom versionFrom) {}

    /** Where the version of the product is read in the server's answer to <em>Query</em>. */
    public enum VersionFrom {
        /** The <em>Server Version</em> of <em>Server Information</em>, {@code major.minor.patch}. */
        SERVER_VERSION(Abi.VERSION_FROM_SERVER_VERSION);

        private final int number;

        VersionFrom(int number) {
            this.number = number;
        }

        /**
         * The number of the C ABI ({@code KMIP_VERSION_FROM_*}).
         *
         * @return the number
         */
        public int number() {
            return number;
        }

        /**
         * The constant with that number.
         *
         * @param number the number of the C ABI
         * @return the constant, or null for one this binding does not know
         */
        public static VersionFrom of(int number) {
            for (VersionFrom value : values()) {
                if (value.number == number) {
                    return value;
                }
            }
            return null;
        }
    }

    /**
     * Which profile a server needs, as it says what it is in its answer to
     * <em>Query</em> ({@link Client#detectProfile()}, {@link #identify}). Only
     * a suggestion: nothing is applied to any connection, and the program
     * decides whether to connect again with {@link #profile()}.
     *
     * <pre>{@code
     * Profile.Detected detected = client.detectProfile();
     * System.out.println(detected);
     * Profile profile = detected.profile();
     * if (profile != null) {
     *     client.close();
     *     client = Client.connect(options.profile(profile));
     * }
     * }</pre>
     *
     * <p>A copy: it holds nothing of the library but its profiles, which live
     * as long as the program.
     */
    public static final class Detected {
        private final String vendorIdentification;
        private final String serverName;
        private final String productName;
        private final String serverVersion;
        private final String version;
        private final String product;
        private final List<Profile> profiles;
        private final Profile nearest;
        private final String text;

        /** Copies everything out of {@code detected}, which the caller frees. */
        private Detected(MemorySegment detected) {
            this.vendorIdentification = Read.cText(Native.kmip_detected_vendor_identification(detected));
            this.serverName = Read.cText(Native.kmip_detected_server_name(detected));
            this.productName = Read.cText(Native.kmip_detected_product_name(detected));
            this.serverVersion = Read.cText(Native.kmip_detected_server_version(detected));
            this.version = Read.cText(Native.kmip_detected_version(detected));
            this.product = Read.cText(Native.kmip_detected_product(detected));
            List<Profile> found = new ArrayList<>();
            long count = Native.kmip_detected_profile_count(detected);
            for (long index = 0; index < count; index++) {
                found.add(new Profile(Native.kmip_detected_profile_at(detected, index)));
            }
            this.profiles = Collections.unmodifiableList(found);
            MemorySegment near = Native.kmip_detected_nearest(detected);
            this.nearest = near.equals(MemorySegment.NULL) ? null : new Profile(near);
            this.text = Read.cText(Native.kmip_detected_text(detected));
        }

        /**
         * Reads the {@code kmip_detected} a call put where {@code slot}
         * points, and frees it.
         */
        static Detected take(MemorySegment slot) {
            MemorySegment detected = slot.get(ADDRESS, 0);
            try {
                return new Detected(detected);
            } finally {
                Native.kmip_detected_free(detected);
            }
        }

        /**
         * Copies the {@code kmip_detected} the library lends a completion,
         * which it frees itself.
         */
        static Detected lent(MemorySegment detected) {
            return new Detected(detected);
        }

        /**
         * The <em>Vendor Identification</em> the server gave, without spaces
         * around it.
         *
         * @return the text, or null if it gave none
         */
        public String vendorIdentification() {
            return vendorIdentification;
        }

        /**
         * The <em>Server Name</em> of the server's <em>Server Information</em>.
         *
         * @return the text, or null if it gave none
         */
        public String serverName() {
            return serverName;
        }

        /**
         * The <em>Product Name</em> of the server's <em>Server Information</em>.
         *
         * @return the text, or null if it gave none
         */
        public String productName() {
            return productName;
        }

        /**
         * The <em>Server Version</em> of the server's <em>Server
         * Information</em>, as it wrote it but for the spaces around it.
         *
         * @return the text, or null if it gave none
         */
        public String serverVersion() {
            return serverVersion;
        }

        /**
         * The version of the product ({@code "5.30.0"}), when its <em>Server
         * Version</em> is {@code major.minor.patch}.
         *
         * @return the version, or null
         */
        public String version() {
            return version;
        }

        /**
         * The product a profile recognises in the answer, as the profile
         * names it ({@code "Cosmian KMS"}).
         *
         * @return the product, or null if no profile recognises the server
         */
        public String product() {
            return product;
        }

        /**
         * The profiles prepared for that product at that version: those
         * loaded first, then the built-in one. Mostly one, or none.
         *
         * @return the profiles
         */
        public List<Profile> profiles() {
            return profiles;
        }

        /**
         * The profile for the server: the first of {@link #profiles()}.
         *
         * @return the profile, or null if there is none
         */
        public Profile profile() {
            return profiles.isEmpty() ? null : profiles.get(0);
        }

        /**
         * When no profile was prepared for this version: the profile of the
         * nearest <em>older</em> version the library knows. Never a profile
         * for this server: it may have fixed what that one works around, or
         * broken something else. Only the program can decide to try it.
         *
         * @return the profile, or null
         */
        public Profile nearest() {
            return nearest;
        }

        /**
         * The detection in one sentence, for people: {@code "the server is
         * Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0"}.
         */
        @Override
        public String toString() {
            return text;
        }
    }

    /**
     * Every profile the library has, one per product and version it was
     * prepared for ({@code kmip_profile_count} and {@code kmip_profile_at} in C):
     * the built-in ones, then those loaded, at the moment it is called.
     *
     * @return the profiles
     */
    public static List<Profile> all() {
        List<Profile> all = new ArrayList<>();
        long count = Native.kmip_profile_count();
        for (long index = 0; index < count; index++) {
            all.add(new Profile(Native.kmip_profile_at(index)));
        }
        return Collections.unmodifiableList(all);
    }

    /**
     * The profile of {@code product} at {@code version}, if the library has
     * one ({@code kmip_profile_find} in C).
     *
     * @param product the product, as people name it ({@code "Cosmian KMS"}), in
     *     any case, or its name, in lower case with {@code _} between its
     *     words ({@code "cosmian_kms"})
     * @param version its version ({@code "5.30.0"})
     * @return the profile
     * @throws KmipException of kind {@link ErrorKind#INVALID_ARGUMENT} if the
     *     library has no profile of that product, or none of that version, or
     *     if the version is not written {@code major.minor.patch}: the message
     *     names the products or the versions it knows
     */
    public static Profile find(String product, String version) {
        Objects.requireNonNull(product, "product");
        Objects.requireNonNull(version, "version");
        try (Marshal marshal = new Marshal()) {
            MemorySegment found = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_profile_find(
                marshal.cText(product, "product"), marshal.cText(version, "version"), found, error), error);
            return new Profile(found.get(ADDRESS, 0));
        }
    }

    /**
     * Which profile the server that gave {@code answer} needs, as
     * {@link Client#detectProfile()} says it, for an answer to <em>Query</em>
     * the program already has (from an {@link AsyncPool}, a {@link Pool}, or a
     * <em>Query</em> of its own). Only <em>Vendor Identification</em> and
     * <em>Server Information</em> are read.
     *
     * @param answer the answer to <em>Query</em>
     * @return what the answer says, and the profiles for it
     * @throws KmipException if the answer cannot be given to the library
     */
    public static Detected identify(QueryResponse answer) {
        Objects.requireNonNull(answer, "answer");
        try (Marshal marshal = new Marshal()) {
            // Only the two fields read: a value elsewhere that no C structure
            // could hold is no error of this.
            MemorySegment structure = marshal.sized(QueryResponse.LAYOUT);
            marshal.text(structure, ANSWER_VENDOR, answer.vendorIdentification(),
                "QueryResponse.vendorIdentification");
            marshal.item(structure, ANSWER_SERVER, answer.serverInformation());
            MemorySegment detected = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_profile_identify(structure, detected, error), error);
            return Detected.take(detected);
        }
    }

    /**
     * Loads the server profile in the file {@code path}
     * (docs/profiles/format.md) for the rest of the program, and gives its
     * profile at {@code version}. From then on {@link #find}, {@link #all()},
     * the detection and the hints know it, as they know the built-in ones.
     *
     * <pre>{@code
     * Profile acme = Profile.fromFile(Path.of("acme-kms.yaml"), "2.4.1");
     * Client acmeClient = Client.connect(options.profile(acme));
     * }</pre>
     *
     * <p>The file is checked as strictly as a built-in profile: a file may
     * come from anyone. The same profile loaded again is the one loaded
     * first; a profile of a product and version the library already has is
     * refused unless it says exactly the same, or that one is built in and
     * sets nothing: then the one loaded wins. A loaded profile is never
     * freed nor changed, and at most 256 files are loaded in one program. A
     * version the file does not have fails, and leaves the profile loaded at
     * the versions it has.
     *
     * @param path the file
     * @param version the version of the product ({@code "2.4.1"}), one the
     *     file names
     * @return the profile
     * @throws KmipException of kind {@link ErrorKind#INVALID_ARGUMENT} if the
     *     file cannot be read or is refused, its message naming the file and,
     *     for what is wrong in its text, the line, the column and the key; or
     *     if the file has no such version
     */
    public static Profile fromFile(Path path, String version) {
        Objects.requireNonNull(path, "path");
        Objects.requireNonNull(version, "version");
        return loadFrom(path, version);
    }

    /**
     * Loads a server profile from its text, as {@link #fromFile} does from
     * a file: for a program that keeps its profiles elsewhere.
     *
     * @param text the profile, in the format of its files
     * @param version the version of the product, one the text names
     * @return the profile
     * @throws KmipException of kind {@link ErrorKind#INVALID_ARGUMENT} if the
     *     text is refused (the message says the line, the column and the key),
     *     or has no such version
     */
    public static Profile fromString(String text, String version) {
        Objects.requireNonNull(text, "text");
        Objects.requireNonNull(version, "version");
        return loadFrom(text, version);
    }

    /**
     * Loads the server profile in the file {@code path}, as
     * {@link #fromFile} does, every version of it, without giving one.
     *
     * @param path the file
     * @throws KmipException of kind {@link ErrorKind#INVALID_ARGUMENT} if the
     *     file cannot be read or is refused
     */
    public static void load(Path path) {
        Objects.requireNonNull(path, "path");
        loadFrom(path, null);
    }

    /**
     * Loads a server profile from its text, as {@link #fromString} does,
     * without giving one of its versions.
     *
     * @param text the profile, in the format of its files
     * @throws KmipException of kind {@link ErrorKind#INVALID_ARGUMENT} if the
     *     text is refused
     */
    public static void loadText(String text) {
        Objects.requireNonNull(text, "text");
        loadFrom(text, null);
    }

    /**
     * Checks the text of a profile as {@link #loadText} would, without
     * loading it. It does not compare it with the profiles the library has.
     *
     * @param text the profile, in the format of its files
     * @throws KmipException of kind {@link ErrorKind#INVALID_ARGUMENT} if it
     *     is refused: the message says the line, the column and the key, and
     *     why
     */
    public static void validate(String text) {
        Objects.requireNonNull(text, "text");
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_profile_validate(marshal.cText(text, "text"), error), error);
        }
    }

    private static Profile loadFrom(Path path, String version) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment loaded = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_profile_load_file(marshal.cText(path.toString(), "path"),
                marshal.cText(version, "version"), loaded, error), error);
            return version == null ? null : new Profile(loaded.get(ADDRESS, 0));
        }
    }

    private static Profile loadFrom(String text, String version) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment loaded = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_profile_load_text(marshal.cText(text, "text"),
                marshal.cText(version, "version"), loaded, error), error);
            return version == null ? null : new Profile(loaded.get(ADDRESS, 0));
        }
    }

    /**
     * The product, as people call it: {@code "Cosmian KMS"}, whatever name
     * {@link #find} was given.
     *
     * @return the product
     */
    public String product() {
        return product;
    }

    /**
     * The version of the product: {@code "5.30.0"}.
     *
     * @return the version
     */
    public String version() {
        return version;
    }

    /**
     * The name of the profile in code: the product in lower case with
     * {@code _} between its words ({@code "cosmian_kms"}), the name of its
     * function in Rust for a built-in one. {@link #find} also accepts it.
     *
     * @return the name
     */
    public String name() {
        return Read.cText(Native.kmip_profile_name(pointer));
    }

    /**
     * Where what the profile sets was measured: the {@code source} of its
     * file, as its author wrote it (for Cosmian KMS, the reports of its
     * verification).
     *
     * @return the text
     */
    public String source() {
        return Read.cText(Native.kmip_profile_source(pointer));
    }

    /**
     * Whether the profile is built into the library (true) or was loaded
     * from a file or a text ({@link #fromFile}, {@link #loadText}...).
     *
     * @return whether it is built in
     */
    public boolean builtIn() {
        return Native.kmip_profile_built_in(pointer);
    }

    /**
     * How a server says it is the product of this profile, in its answer to
     * <em>Query</em>: what {@link Client#detectProfile()} compares.
     *
     * @return how, or null if the profile does not say (it cannot be detected)
     */
    public Identifies identifies() {
        try (Marshal marshal = new Marshal()) {
            MemorySegment identity = marshal.sized(Structs.KMIP_PROFILE_IDENTITY);
            if (!Native.kmip_profile_identifies(pointer, identity)) {
                return null;
            }
            return new Identifies(Read.text(identity, IDENTITY_VENDOR), Read.text(identity, IDENTITY_SERVER),
                Read.text(identity, IDENTITY_PRODUCT), VersionFrom.of(identity.get(JAVA_INT, IDENTITY_VERSION_FROM)));
        }
    }

    /**
     * The product a connection with this profile is told, as
     * {@link ClientOptions#vendor} would, at the profile's version; null if the
     * library has no extensions of the product.
     *
     * @return the product, or null
     */
    public Vendor vendor() {
        String vendor = Read.cText(Native.kmip_profile_vendor(pointer));
        if (vendor == null) {
            return null;
        }
        String[] parts = version.split("\\.");
        return Vendor.of(vendor, Integer.parseInt(parts[0]), Integer.parseInt(parts[1]),
            Integer.parseInt(parts[2]));
    }

    /**
     * What the profile sets, one entry per setting, each with why.
     *
     * @return the entries
     */
    @SuppressWarnings("restricted") // an entry of the library, which lives for ever
    public List<Entry> entries() {
        List<Entry> entries = new ArrayList<>();
        long count = Native.kmip_profile_entry_count(pointer);
        for (long index = 0; index < count; index++) {
            MemorySegment entry = Native.kmip_profile_entry_at(pointer, index)
                .reinterpret(Structs.KMIP_PROFILE_ENTRY.byteSize());
            String setting = Read.text(entry, SETTING);
            entries.add(new Entry(setting, value(setting, entry.get(JAVA_INT, VALUE)),
                Read.text(entry, SINCE), Read.text(entry, UNTIL),
                new Note(Read.text(entry, DATE), Read.text(entry, CHANGE), Read.text(entry, REASON),
                    Read.text(entry, STANDARD), Read.text(entry, TESTED))));
        }
        return Collections.unmodifiableList(entries);
    }

    /** The constant of the enumeration of {@code setting} with that number; null for one this binding does not know. */
    private static Enum<?> value(String setting, int number) {
        return switch (setting) {
            case "tag_names" -> TagNames.of(number);
            case "enumeration_names" -> EnumerationNames.of(number);
            case "mask_names" -> MaskNames.of(number);
            case "extension_names" -> ExtensionNames.of(number);
            case "json_numbers" -> JsonNumbers.of(number);
            case "json_date_times" -> JsonDateTimes.of(number);
            case "structure_types" -> StructureTypes.of(number);
            case "xml_namespace" -> XmlNamespace.of(number);
            case "text_reading" -> TextReading.of(number);
            case "unreadable_attributes" -> UnreadableAttributes.of(number);
            case "identifier_check" -> IdentifierCheck.of(number);
            case "negotiation" -> Negotiation.of(number);
            default -> null;
        };
    }

    /**
     * What the profile sets, as one value: null where it says nothing. The
     * agreement on the version is apart, in {@link #negotiation()}.
     *
     * @return the settings
     */
    public Settings settings() {
        try (Marshal marshal = new Marshal()) {
            MemorySegment settings = Settings.empty(marshal);
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_profile_settings(pointer, settings, error), error);
            return Settings.read(settings);
        }
    }

    /**
     * What the profile says of the agreement on the KMIP version.
     *
     * @return what, or null if it says nothing
     */
    public Negotiation negotiation() {
        int number = Native.kmip_profile_negotiation(pointer);
        return number == 0 ? null : Negotiation.of(number);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Profile that && product.equals(that.product) && version.equals(that.version);
    }

    @Override
    public int hashCode() {
        return Objects.hash(product, version);
    }

    /** The product and its version: {@code "Cosmian KMS 5.30.0"}. */
    @Override
    public String toString() {
        return product + " " + version;
    }
}
