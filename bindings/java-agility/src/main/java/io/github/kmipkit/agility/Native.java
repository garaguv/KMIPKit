package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import io.github.kmipkit.Id;
import io.github.kmipkit.IdKind;
import io.github.kmipkit.NativeLibraries;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * The C library of kmipkit-agility ({@code kmipkit_agility_c}, header
 * {@code kmipkit_agility.h}) and its functions.
 *
 * <p>Where it is looked for, in order: the file the system property
 * {@value #PROPERTY} names; the file the environment variable
 * {@value #VARIABLE} names; by its name ({@code libkmipkit_agility_c.so},
 * {@code libkmipkit_agility_c.dylib}, {@code kmipkit_agility_c.dll}) where the
 * system's loader looks for libraries; in the directories of
 * {@code java.library.path}; last, from 1.1.0 on, the one the jar carries,
 * with the OpenSSL the core's took ({@code io.github.kmipkit.NativeLibraries}),
 * also when the system's is of another ABI. One that cannot be loaded, or of another
 * binary interface ({@link #ABI}), does not fail
 * the loading of the classes: every call throws an
 * {@link UnsatisfiedLinkError} that says why.
 */
@SuppressWarnings("restricted")
final class Native {
    private Native() {}

    /** The system property that names the file of the library. */
    static final String PROPERTY = "kmipkit.agility.library.path";

    /** The environment variable that names the file of the library. */
    static final String VARIABLE = "KMIPKIT_AGILITY_LIBRARY";

    /** The name of the library, without what each system adds to it. */
    static final String NAME = "kmipkit_agility_c";

    /** The binary interface this jar is written for: {@code KMIP_AGILITY_ABI_VERSION}. */
    static final int ABI = 1;

    private static final Linker LINKER = Linker.nativeLinker();

    private static final SymbolLookup LOOKUP;

    private static final String FAILURE;

    static {
        SymbolLookup lookup = null;
        String failure = null;
        try {
            lookup = lookup();
            failure = abiProblem(lookup);
            if (failure != null) {
                lookup = null;
            }
        } catch (UnsatisfiedLinkError | IllegalArgumentException refused) {
            failure = refused.getMessage();
        } catch (IllegalCallerException denied) {
            failure = "native access is denied to kmipkit-agility: start Java with "
                + "--enable-native-access=ALL-UNNAMED (docs/java/agility.md)";
        }
        LOOKUP = lookup;
        FAILURE = failure;
    }

    /** Why the library is not of the ABI of the jar, or null. */
    private static String abiProblem(SymbolLookup lookup) {
        MemorySegment function = lookup.find("kmip_agility_abi_version").orElse(null);
        if (function == null) {
            return "the library kmipkit_agility_c has no function kmip_agility_abi_version: it is "
                + "not the kmipkit-agility library, or one older than this jar can use (it needs "
                + "ABI " + ABI + ")";
        }
        try {
            return abiProblem((int) LINKER
                .downcallHandle(function, FunctionDescriptor.of(JAVA_INT)).invokeExact());
        } catch (Throwable failure) {
            throw new AssertionError(failure);
        }
    }

    /** Why a library of ABI {@code found} cannot be used, or null if it can. */
    static String abiProblem(int found) {
        return found == ABI ? null : "the library kmipkit_agility_c has ABI " + found
            + ", and this jar needs ABI " + ABI + ": use a release of kmipkit_agility_c with ABI "
            + ABI + " (docs/releases.md)";
    }

    private static SymbolLookup lookup() {
        // The layouts below are those of a 64-bit system: a size_t is a
        // long, as on every system the JDK's foreign function support runs on.
        MemoryLayout size = LINKER.canonicalLayouts().get("size_t");
        if (size == null || size.byteSize() != 8) {
            throw new UnsatisfiedLinkError("kmipkit-agility for Java needs a 64-bit system");
        }
        String named = System.getProperty(PROPERTY);
        String from = "the system property " + PROPERTY;
        if (named == null || named.isBlank()) {
            named = System.getenv(VARIABLE);
            from = "the environment variable " + VARIABLE;
        }
        if (named != null && !named.isBlank()) {
            Path path = Path.of(named);
            if (!Files.isRegularFile(path)) {
                throw new UnsatisfiedLinkError(from + " names " + path + ", which is not a file");
            }
            return SymbolLookup.libraryLookup(path, Arena.global());
        }
        // The jar's own comes last: a library installed on the system wins,
        // unless it is of another ABI.
        String otherAbi = null;
        try {
            SymbolLookup system = SymbolLookup.libraryLookup(System.mapLibraryName(NAME), Arena.global());
            otherAbi = abiProblem(system);
            if (otherAbi == null) {
                return system;
            }
        } catch (IllegalArgumentException notFound) {
            try {
                System.loadLibrary(NAME);
                otherAbi = abiProblem(SymbolLookup.loaderLookup());
                if (otherAbi == null) {
                    return SymbolLookup.loaderLookup();
                }
            } catch (UnsatisfiedLinkError alsoNotFound) {
                // The jar's, below.
            }
        }
        try {
            return NativeLibraries.load(Native.class, NAME, new String[1]);
        } catch (UnsatisfiedLinkError inside) {
            throw new UnsatisfiedLinkError((otherAbi != null ? otherAbi
                : "cannot find the kmipkit-agility library (" + System.mapLibraryName(NAME)
                    + "): name its file with -D" + PROPERTY + "=<path> or the environment variable "
                    + VARIABLE + ", or put it where the system finds libraries (docs/java/agility.md)")
                + "; the jar's own cannot be used either: " + inside.getMessage());
        }
    }

    /**
     * Fails if the library is from before 1.1.0: a central server would
     * accept the TLS its settings forbid, without a word.
     */
    static void requireCentralSettings() {
        requireCentralSettings(LOOKUP);
    }

    static void requireCentralSettings(SymbolLookup lookup) {
        // It came with those settings.
        if (lookup != null && lookup.find("kmip_agility_inventory_export").isEmpty()) {
            throw new UnsupportedOperationException("the kmipkit-agility library is older than 1.1.0 and "
                + "would ignore messageTimeout, minimumTlsVersion, cipherList and cipherSuites of a "
                + "central server: use kmipkit_agility_c 1.1.0 or later");
        }
    }

    /**
     * Fails if the library is from before 1.1.0, which passes over what it does
     * not know: a central server would start without the authorities, or the
     * passphrase, it was given. A later one refuses them itself.
     */
    static void requireCentralInMemory() {
        requireCentralInMemory(LOOKUP);
    }

    static void requireCentralInMemory(SymbolLookup lookup) {
        if (lookup != null && lookup.find("kmip_agility_inventory_export").isEmpty()) {
            throw new UnsupportedOperationException("the kmipkit-agility library is older than 1.1.0 and "
                + "would ignore certificatePem, keyPem, pkcs12, pkcs12Password, keyPassphrase and caPem of a "
                + "central server: use kmipkit_agility_c 1.3.0 or later");
        }
    }

    /** Fails if the library is from before 1.2.0: it has no certificates. */
    static void requireCertificates() {
        requireCertificates(LOOKUP);
    }

    static void requireCertificates(SymbolLookup lookup) {
        if (lookup != null && lookup.find("kmip_agility_certificates_start").isEmpty()) {
            throw new UnsupportedOperationException("the certificates need kmipkit_agility_c 1.2.0 or later, and the "
                + "library loaded is older");
        }
    }

    /**
     * The identifier {@code text}, of the kind {@code function} says ({@code KMIP_ID_*}), a text if the library is
     * from before it has that function; null for null.
     */
    static Id id(String text, MethodHandle function, String name, Object... arguments) {
        boolean says = text != null && LOOKUP != null && LOOKUP.find(name).isPresent();
        return id(text, says ? (int) get(function, arguments) : 0);
    }

    static Id id(String text, int kind) {
        return text == null ? null : new Id(text, IdKind.of(kind), 0);
    }

    /** That of {@code step}, or null. */
    static Id id(MemorySegment step) {
        return id(text(step.get(ADDRESS, offset(STEP, "unique_identifier"))), STEP_IDENTIFIER_KIND,
            "kmip_agility_step_identifier_kind", step);
    }

    /**
     * Fails if the library is from before 1.3.0, which would pass over {@code what}, or take it for
     * something else, without a word.
     */
    static void require130(String what) {
        require130(LOOKUP, what);
    }

    static void require130(SymbolLookup lookup, String what) {
        // It came with those.
        if (lookup != null && lookup.find("kmip_agility_status_has_trouble").isEmpty()) {
            throw new UnsupportedOperationException(what + ": kmipkit_agility_c 1.3.0 or later is needed, and the "
                + "library loaded is older");
        }
    }

    /** Whether {@code id} is a reference; one that is neither it nor what a server returned is refused. */
    static boolean isReference(Id id, String what) {
        return switch (Objects.requireNonNull(id, what).kind()) {
            case REFERENCE -> true;
            case TEXT -> false;
            default -> throw new IllegalArgumentException(what + " is an identifier or a reference, not " + id);
        };
    }

    /** The kind of an identifier in {@code structure}: KMIP_ID_REFERENCE, if it is one. */
    static void kind(MemorySegment structure, StructLayout layout, String name, boolean reference) {
        if (reference) {
            require130("a reference as a key");
            structure.set(JAVA_INT, offset(layout, name), 1);
        }
    }

    /** Whether the library says that an identifier in {@code structure} is a reference. */
    static boolean reference(MemorySegment structure, StructLayout layout, String name) {
        return fits(structure, layout, name) && structure.get(JAVA_INT, offset(layout, name)) == 1;
    }

    /** Fails if the library is from before 1.3.0: it does not say what a recipe says. */
    static void requireRecipe() {
        requireRecipe(LOOKUP);
    }

    static void requireRecipe(SymbolLookup lookup) {
        if (lookup != null && lookup.find("kmip_agility_policy_recipe").isEmpty()) {
            throw new UnsupportedOperationException(
                "what a recipe says needs kmipkit_agility_c 1.3.0 or later, and the library loaded is older");
        }
    }

    /** Fails if the library is from before 1.3.0: it has no inventory without policies, nor a CBOM with certificates. */
    static void requireInventory() {
        requireInventory(LOOKUP);
    }

    static void requireInventory(SymbolLookup lookup) {
        if (lookup != null && lookup.find("kmip_agility_inventory_start").isEmpty()) {
            throw new UnsupportedOperationException("an inventory without policies, and a CBOM with certificates, "
                + "need kmipkit_agility_c 1.3.0 or later, and the library loaded is older");
        }
    }

    /** Fails if the library is from before 1.5.0: it does not ask for a connection. */
    static void requireConnecting() {
        requireConnecting(LOOKUP);
    }

    static void requireConnecting(SymbolLookup lookup) {
        if (lookup != null && lookup.find("kmip_agility_connecting_use").isEmpty()) {
            throw new UnsupportedOperationException("a function that gives the connection needs "
                + "kmipkit_agility_c 1.5.0 or later, and the library loaded is older");
        }
    }

    private static MethodHandle function(String name, FunctionDescriptor descriptor) {
        if (LOOKUP == null) {
            return failing(descriptor, FAILURE);
        }
        // A library that is there and older: no error of the JVM, as in kmipkit.
        return LOOKUP.find(name)
            .map(address -> LINKER.downcallHandle(address, descriptor))
            .orElseGet(() -> failing(descriptor, UnsupportedOperationException.class,
                "the kmipkit-agility library has no function " + name + ": it is older than this function"));
    }

    static MethodHandle failing(FunctionDescriptor descriptor, String why) {
        return failing(descriptor, UnsatisfiedLinkError.class, why);
    }

    /** A function that throws a new {@code kind} that says {@code why}, whatever it is called with. */
    static MethodHandle failing(FunctionDescriptor descriptor, Class<? extends Throwable> kind, String why) {
        MethodType type = descriptor.toMethodType();
        MethodHandle thrower;
        try {
            // A new one for each call, with the caller's stack trace.
            thrower = MethodHandles.collectArguments(
                MethodHandles.throwException(type.returnType(), kind), 0,
                MethodHandles.lookup().findConstructor(kind,
                    MethodType.methodType(void.class, String.class)));
        } catch (ReflectiveOperationException impossible) {
            throw new AssertionError(impossible);
        }
        thrower = MethodHandles.insertArguments(thrower, 0, why);
        return MethodHandles.dropArguments(thrower, 0, type.parameterList());
    }

    /** An upcall stub that lives as long as the program; NULL when the library cannot be used. */
    static MemorySegment upcall(MethodHandle target, FunctionDescriptor descriptor) {
        if (LOOKUP == null) {
            return MemorySegment.NULL;
        }
        return LINKER.upcallStub(target, descriptor, Arena.global());
    }

    // ---- the layouts of the structures (a 64-bit system: size_t is a long)

    static final StructLayout FINDING = MemoryLayout.structLayout(
        JAVA_LONG.withName("size"), ADDRESS.withName("policy"), ADDRESS.withName("rule"),
        JAVA_INT.withName("kind"), JAVA_INT.withName("operation"), ADDRESS.withName("message"),
        JAVA_BOOLEAN.withName("enforced"), MemoryLayout.paddingLayout(7));

    static final StructLayout DECISION = MemoryLayout.structLayout(
        JAVA_LONG.withName("size"), JAVA_INT.withName("verdict"), MemoryLayout.paddingLayout(4),
        ADDRESS.withName("reason"), ADDRESS.withName("message"), JAVA_LONG.withName("message_len"));

    static final StructLayout KEY_REQUEST = MemoryLayout.structLayout(
        JAVA_LONG.withName("size"), JAVA_INT.withName("kind"), JAVA_INT.withName("object_type"),
        ADDRESS.withName("attributes"), JAVA_LONG.withName("attributes_len"),
        ADDRESS.withName("private_key_attributes"), JAVA_LONG.withName("private_key_attributes_len"),
        ADDRESS.withName("public_key_attributes"), JAVA_LONG.withName("public_key_attributes_len"));

    /** The core's {@code kmip_bytes}. */
    static final StructLayout BYTES = MemoryLayout.structLayout(ADDRESS.withName("data"), JAVA_LONG.withName("len"));

    static final StructLayout ENCRYPTED = MemoryLayout.structLayout(
        JAVA_LONG.withName("size"), ADDRESS.withName("unique_identifier"), BYTES.withName("data"),
        BYTES.withName("iv_counter_nonce"), BYTES.withName("authenticated_encryption_tag"),
        BYTES.withName("authenticated_encryption_additional_data"), BYTES.withName("cryptographic_parameters"),
        JAVA_INT.withName("identifier_kind"), MemoryLayout.paddingLayout(4));

    static final StructLayout SIGN_WITH = MemoryLayout.structLayout(
        JAVA_LONG.withName("size"), ADDRESS.withName("recipe"), ADDRESS.withName("name"),
        BYTES.withName("cryptographic_parameters"));

    static final StructLayout SIGNATURE = MemoryLayout.structLayout(
        JAVA_LONG.withName("size"), ADDRESS.withName("public_key"), BYTES.withName("signature"),
        BYTES.withName("cryptographic_parameters"), JAVA_INT.withName("public_key_kind"),
        MemoryLayout.paddingLayout(4));

    static final StructLayout TASK = MemoryLayout.structLayout(
        JAVA_LONG.withName("size"), JAVA_INT.withName("kind"), JAVA_INT.withName("page_size"),
        ADDRESS.withName("recipe"), ADDRESS.withName("name"), ADDRESS.withName("offset"),
        JAVA_INT.withName("options"), MemoryLayout.paddingLayout(4), ADDRESS.withName("encrypted"),
        BYTES.withName("cryptographic_parameters"), BYTES.withName("data"),
        MemoryLayout.sequenceLayout(2, ADDRESS).withName("keys"),
        MemoryLayout.sequenceLayout(2, ADDRESS).withName("signatures"));

    static final StructLayout RENEWAL = MemoryLayout.structLayout(
        JAVA_LONG.withName("size"), ADDRESS.withName("certificate"), ADDRESS.withName("offset"),
        ADDRESS.withName("public_key"), BYTES.withName("certificate_request"), BYTES.withName("attributes"),
        JAVA_INT.withName("certificate_kind"), JAVA_INT.withName("public_key_kind"));

    static final StructLayout STEP = MemoryLayout.structLayout(
        JAVA_LONG.withName("size"), JAVA_INT.withName("operation"), JAVA_INT.withName("maximum_items"),
        JAVA_INT.withName("offset_items"), JAVA_INT.withName("offset"), JAVA_BOOLEAN.withName("has_offset"),
        MemoryLayout.paddingLayout(3), JAVA_INT.withName("problems"), ADDRESS.withName("unique_identifier"),
        ADDRESS.withName("public_key"), ADDRESS.withName("items"), JAVA_LONG.withName("items_len"),
        ADDRESS.withName("json"), ADDRESS.withName("fields"), JAVA_LONG.withName("fields_len"),
        JAVA_BOOLEAN.withName("ephemeral"), MemoryLayout.paddingLayout(7), ADDRESS.withName("next"),
        ADDRESS.withName("encrypted"), MemoryLayout.sequenceLayout(2, ADDRESS).withName("signatures"),
        MemoryLayout.sequenceLayout(2, JAVA_INT).withName("checks"),
        MemoryLayout.sequenceLayout(2, ADDRESS).withName("check_whys"), ADDRESS.withName("owner"));

    static final StructLayout CONNECTION = MemoryLayout.structLayout(
        JAVA_LONG.withName("size"), ADDRESS.withName("host"), JAVA_SHORT.withName("port"),
        MemoryLayout.paddingLayout(6), ADDRESS.withName("ca_file"),
        ADDRESS.withName("certificate_file"), ADDRESS.withName("key_file"),
        JAVA_INT.withName("version"), MemoryLayout.paddingLayout(4),
        ADDRESS.withName("profile_product"), ADDRESS.withName("profile_version"),
        JAVA_LONG.withName("timeout_ms"), ADDRESS.withName("options"),
        MemoryLayout.structLayout(ADDRESS.withName("data"), JAVA_LONG.withName("len")).withName("credentials"),
        ADDRESS.withName("connect"), ADDRESS.withName("connect_user"));

    static final StructLayout STORE_OPTIONS = MemoryLayout.structLayout(
        JAVA_LONG.withName("size"), JAVA_LONG.withName("every_ms"), ADDRESS.withName("floor"),
        ADDRESS.withName("signed_by"), JAVA_LONG.withName("signed_by_count"),
        JAVA_LONG.withName("reconnect_shortest_ms"), JAVA_LONG.withName("reconnect_longest_ms"),
        ADDRESS.withName("remember_serials"), JAVA_INT.withName("when_unavailable"),
        MemoryLayout.paddingLayout(4));

    static final StructLayout CHANGE = MemoryLayout.structLayout(
        JAVA_LONG.withName("size"), ADDRESS.withName("policy"), JAVA_INT.withName("kind"),
        MemoryLayout.paddingLayout(4), ADDRESS.withName("message"));

    static final StructLayout CENTRAL_OPTIONS = MemoryLayout.structLayout(
        JAVA_LONG.withName("size"), ADDRESS.withName("folder"), ADDRESS.withName("certificate_file"),
        ADDRESS.withName("key_file"), ADDRESS.withName("ca_file"), ADDRESS.withName("address"),
        JAVA_LONG.withName("every_ms"), JAVA_LONG.withName("ping_ms"),
        ADDRESS.withName("signed_by"), JAVA_LONG.withName("signed_by_count"),
        ADDRESS.withName("clients_file"), ADDRESS.withName("state_folder"),
        JAVA_LONG.withName("handshakes"), JAVA_LONG.withName("handshakes_per_address"),
        JAVA_LONG.withName("handshake_timeout_ms"), JAVA_LONG.withName("max_connections"),
        ADDRESS.withName("cipher_list"), ADDRESS.withName("cipher_suites"),
        JAVA_INT.withName("minimum_tls_version"), MemoryLayout.paddingLayout(4),
        JAVA_LONG.withName("message_timeout_ms"), BYTES.withName("certificate_pem"),
        BYTES.withName("key_pem"), BYTES.withName("pkcs12"), ADDRESS.withName("pkcs12_password"),
        ADDRESS.withName("key_passphrase"), BYTES.withName("ca_pem"), JAVA_LONG.withName("timeout_ms"),
        JAVA_LONG.withName("accept_timeout_ms"), JAVA_LONG.withName("max_message_size"),
        JAVA_LONG.withName("max_depth"));

    /** The offset of the field {@code name} of {@code layout}. */
    static long offset(StructLayout layout, String name) {
        return layout.byteOffset(MemoryLayout.PathElement.groupElement(name));
    }

    /**
     * Whether the field {@code name} of {@code layout} is in the structure
     * the library lent, whose {@code size} says how much of it there is:
     * an older library's is smaller.
     */
    static boolean fits(MemorySegment structure, StructLayout layout, String name) {
        MemoryLayout field = layout.select(MemoryLayout.PathElement.groupElement(name));
        return offset(layout, name) + field.byteSize() <= structure.get(JAVA_LONG, 0);
    }

    /**
     * Milliseconds of {@code duration} for the library: null and zero are 0,
     * its default; less than a millisecond is one, not the default; a
     * negative one is refused.
     */
    static long millis(Duration duration, String what) {
        if (duration == null || duration.isZero()) {
            return 0;
        }
        if (duration.isNegative()) {
            throw new IllegalArgumentException(what + " is negative: " + duration);
        }
        try {
            return Math.max(1, duration.toMillis());
        } catch (ArithmeticException tooLong) {
            return Long.MAX_VALUE;
        }
    }

    /** The same of one that may have no limit: any negative one is that. */
    static long limit(Duration duration) {
        return duration != null && duration.isNegative() ? -1 : millis(duration, "");
    }

    /** A number the library takes as a size_t: a negative one is refused, not a huge one. */
    static long count(long number, String what) {
        if (number < 0) {
            throw new IllegalArgumentException(what + " is negative: " + number);
        }
        return number;
    }

    // ---- helpers

    /** {@code arena} for one thread, whose memory is wiped when it is closed: it may hold a key or a plaintext. */
    static Arena wiped(Arena arena) {
        List<MemorySegment> given = new ArrayList<>();
        return new Arena() {
            @Override
            public MemorySegment allocate(long size, long alignment) {
                MemorySegment segment = arena.allocate(size, alignment);
                given.add(segment);
                return segment;
            }

            @Override
            public MemorySegment.Scope scope() {
                return arena.scope();
            }

            @Override
            public void close() {
                given.forEach(segment -> segment.fill((byte) 0));
                arena.close();
            }
        };
    }

    /** The text at {@code pointer} (UTF-8, ended by a zero), or null for NULL. */
    static String text(MemorySegment pointer) {
        if (pointer.equals(MemorySegment.NULL)) {
            return null;
        }
        return pointer.reinterpret(Long.MAX_VALUE).getString(0, StandardCharsets.UTF_8);
    }

    /** The text this library gave at {@code pointer}, which is then freed. */
    static String owned(MemorySegment pointer) {
        try {
            return text(pointer);
        } finally {
            string_free(pointer);
        }
    }

    /** The {@code length} bytes at a {@code pointer} of the library, without a copy. */
    static MemorySegment at(MemorySegment pointer, long length) {
        return pointer.reinterpret(length);
    }

    /** {@code length} bytes at {@code pointer}; empty for NULL. */
    static byte[] bytes(MemorySegment pointer, long length) {
        if (pointer.equals(MemorySegment.NULL) || length == 0) {
            return new byte[0];
        }
        return pointer.reinterpret(length).toArray(java.lang.foreign.ValueLayout.JAVA_BYTE);
    }

    /**
     * A C text of {@code text} in {@code arena}; NULL for null. A text with
     * a zero byte, which C would cut short there, or with half of a surrogate
     * pair, which would become another character, is refused.
     */
    static MemorySegment c(Arena arena, String text) {
        if (text == null) {
            return MemorySegment.NULL;
        }
        if (text.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("a text holds a zero byte, which C cannot carry");
        }
        if (text.codePoints().anyMatch(each -> each >= Character.MIN_SURROGATE && each <= Character.MAX_SURROGATE)) {
            throw new IllegalArgumentException("a text holds half of a surrogate pair, which is no character");
        }
        return arena.allocateFrom(text, StandardCharsets.UTF_8);
    }

    /** A C text of a path; NULL for null. */
    static MemorySegment c(Arena arena, Path path) {
        return path == null ? MemorySegment.NULL : c(arena, path.toString());
    }

    /**
     * An array of the native pointers of {@code keys}, in {@code arena}: a copy
     * of the caller's list, which the call holds too.
     */
    static MemorySegment pointers(Arena arena, List<? extends Owned> keys) {
        if (keys.isEmpty()) {
            return MemorySegment.NULL;
        }
        MemorySegment array = arena.allocate(ADDRESS, keys.size());
        for (int index = 0; index < keys.size(); index++) {
            array.setAtIndex(ADDRESS, index, keys.get(index).pointer());
        }
        return array;
    }

    /** The texts of a kmip_agility_strings, which is then freed. */
    static List<String> strings(MemorySegment strings) {
        try {
            long count = strings_count(strings);
            List<String> texts = new ArrayList<>();
            for (long index = 0; index < count; index++) {
                texts.add(text(strings_at(strings, index)));
            }
            return List.copyOf(texts);
        } finally {
            strings_free(strings);
        }
    }

    /**
     * Calls {@code call} with an out-parameter for the error, and throws an
     * {@link AgilityException} if the status it returns is not 0. The objects
     * {@code used} whose pointers it is given, each or null, are not freed
     * before it returns; if one is closed, nothing is called.
     */
    static void check(Arena arena, Call call, Owned... used) {
        MemorySegment error = arena.allocate(ADDRESS);
        error.set(ADDRESS, 0, MemorySegment.NULL);
        int status;
        int held = 0;
        try {
            for (; held < used.length; held++) {
                if (used[held] != null) {
                    used[held].hold();
                }
            }
            status = call.invoke(error);
        } catch (RuntimeException | Error passed) {
            throw passed;
        } catch (Throwable failure) {
            throw new IllegalStateException(failure);
        } finally {
            while (held > 0) {
                held--;
                if (used[held] != null) {
                    used[held].release();
                }
            }
        }
        if (status != 0) {
            throw AgilityException.from(status, error.get(ADDRESS, 0));
        }
    }

    /** A call of the library that takes an error out-parameter. */
    @FunctionalInterface
    interface Call {
        int invoke(MemorySegment error) throws Throwable;
    }

    /** Calls a handle that returns nothing, as an unchecked call. */
    static void run(MethodHandle handle, Object... arguments) {
        try {
            handle.invokeWithArguments(arguments);
        } catch (RuntimeException | Error passed) {
            throw passed;
        } catch (Throwable failure) {
            throw new IllegalStateException(failure);
        }
    }

    static Object get(MethodHandle handle, Object... arguments) {
        try {
            return handle.invokeWithArguments(arguments);
        } catch (RuntimeException | Error passed) {
            throw passed;
        } catch (Throwable failure) {
            throw new IllegalStateException(failure);
        }
    }

    // ---- the functions

    private static FunctionDescriptor of(java.lang.foreign.MemoryLayout result, java.lang.foreign.MemoryLayout... arguments) {
        return FunctionDescriptor.of(result, arguments);
    }

    private static FunctionDescriptor ofVoid(java.lang.foreign.MemoryLayout... arguments) {
        return FunctionDescriptor.ofVoid(arguments);
    }

    static final MethodHandle ERROR_STATUS = function("kmip_agility_error_status", of(JAVA_INT, ADDRESS));
    static final MethodHandle ERROR_MESSAGE = function("kmip_agility_error_message", of(ADDRESS, ADDRESS));
    static final MethodHandle ERROR_LINE = function("kmip_agility_error_line", of(JAVA_LONG, ADDRESS));
    static final MethodHandle ERROR_COLUMN = function("kmip_agility_error_column", of(JAVA_LONG, ADDRESS));
    static final MethodHandle ERROR_KEY = function("kmip_agility_error_key", of(ADDRESS, ADDRESS));
    static final MethodHandle ERROR_NAMED = function("kmip_agility_error_named", of(ADDRESS, ADDRESS));
    static final MethodHandle ERROR_REPLACED =
        function("kmip_agility_error_replaced", of(ADDRESS, ADDRESS, JAVA_LONG));
    static final MethodHandle ERROR_WAITING =
        function("kmip_agility_error_waiting", of(ADDRESS, ADDRESS, JAVA_LONG));
    static final MethodHandle ERROR_NAMED_KIND = function("kmip_agility_error_named_kind", of(JAVA_INT, ADDRESS));
    static final MethodHandle ERROR_REPLACED_KIND =
        function("kmip_agility_error_replaced_kind", of(JAVA_INT, ADDRESS, JAVA_LONG));
    static final MethodHandle ERROR_WAITING_KIND =
        function("kmip_agility_error_waiting_kind", of(JAVA_INT, ADDRESS, JAVA_LONG));
    static final MethodHandle ERROR_CHECK = function("kmip_agility_error_check", of(JAVA_INT, ADDRESS, JAVA_LONG));
    static final MethodHandle ERROR_CHECK_WHY =
        function("kmip_agility_error_check_why", of(ADDRESS, ADDRESS, JAVA_LONG));
    static final MethodHandle ERROR_FREE = function("kmip_agility_error_free", ofVoid(ADDRESS));
    private static final MethodHandle STRING_FREE = function("kmip_agility_string_free", ofVoid(ADDRESS));

    static void string_free(MemorySegment text) {
        run(STRING_FREE, text);
    }

    static final MethodHandle POLICY_FROM_YAML =
        function("kmip_agility_policy_from_yaml", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle POLICY_FROM_FILE =
        function("kmip_agility_policy_from_file", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle POLICY_FROM_SIGNED_YAML = function(
        "kmip_agility_policy_from_signed_yaml", of(JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS));
    static final MethodHandle POLICY_CLONE = function("kmip_agility_policy_clone", of(ADDRESS, ADDRESS));
    static final MethodHandle POLICY_NAME = function("kmip_agility_policy_name", of(ADDRESS, ADDRESS));
    static final MethodHandle POLICY_VERSION = function("kmip_agility_policy_version", of(ADDRESS, ADDRESS));
    static final MethodHandle POLICY_SERIAL = function("kmip_agility_policy_serial", of(JAVA_LONG, ADDRESS));
    static final MethodHandle POLICY_DEPRECATED =
        function("kmip_agility_policy_deprecated", of(JAVA_BOOLEAN, ADDRESS));
    static final MethodHandle POLICY_RECIPE_COUNT =
        function("kmip_agility_policy_recipe_count", of(JAVA_LONG, ADDRESS));
    static final MethodHandle POLICY_RECIPE_NAME =
        function("kmip_agility_policy_recipe_name", of(ADDRESS, ADDRESS, JAVA_LONG));
    static final MethodHandle POLICY_RECIPE = function(
        "kmip_agility_policy_recipe", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle POLICY_UNDER =
        function("kmip_agility_policy_under", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle STEP_IDENTIFIER_KIND =
        function("kmip_agility_step_identifier_kind", of(JAVA_INT, ADDRESS));
    static final MethodHandle POLICY_FREE = function("kmip_agility_policy_free", ofVoid(ADDRESS));

    static final MethodHandle SIGNING_KEY_FROM_PEM =
        function("kmip_agility_signing_key_from_pem", of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS));
    static final MethodHandle SIGNING_KEY_SIGN =
        function("kmip_agility_signing_key_sign", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle SIGNING_KEY_SIGN_WITH = function(
        "kmip_agility_signing_key_sign_with", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle INVENTORY_EXPORT =
        function("kmip_agility_inventory_export", of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS));
    static final MethodHandle INVENTORY_CBOM =
        function("kmip_agility_inventory_cbom", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle SIGNING_KEY_FREE = function("kmip_agility_signing_key_free", ofVoid(ADDRESS));
    static final MethodHandle TRUSTED_KEY_FROM_PEM =
        function("kmip_agility_trusted_key_from_pem", of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS));
    static final MethodHandle TRUSTED_KEY_FREE = function("kmip_agility_trusted_key_free", ofVoid(ADDRESS));

    static final MethodHandle GUARD_NEW =
        function("kmip_agility_guard_new", of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS));
    static final MethodHandle GUARD_FREE = function("kmip_agility_guard_free", ofVoid(ADDRESS));
    static final MethodHandle GUARD_SET_POLICY =
        function("kmip_agility_guard_set_policy", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle GUARD_SET_MODE =
        function("kmip_agility_guard_set_mode", of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
    static final MethodHandle GUARD_MODE = function("kmip_agility_guard_mode", of(JAVA_INT, ADDRESS));
    static final MethodHandle GUARD_SET_TAG =
        function("kmip_agility_guard_set_tag", of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
    static final MethodHandle GUARD_TAG = function("kmip_agility_guard_tag", of(JAVA_INT, ADDRESS));
    static final MethodHandle GUARD_POLICIES =
        function("kmip_agility_guard_policies", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle GUARD_ON_FINDING =
        function("kmip_agility_guard_on_finding", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle GUARD_DECIDE =
        function("kmip_agility_guard_decide", of(JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS));
    static final MethodHandle DECISION_FREE = function("kmip_agility_decision_free", ofVoid(ADDRESS));
    static final MethodHandle GUARD_KEY_REQUEST = function(
        "kmip_agility_guard_key_request", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS));
    static final MethodHandle KEY_REQUEST_FREE = function("kmip_agility_key_request_free", ofVoid(ADDRESS));

    static final MethodHandle GUARD_START = function(
        "kmip_agility_guard_start", of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS));
    static final MethodHandle CERTIFICATES_START = function(
        "kmip_agility_certificates_start", of(JAVA_INT, JAVA_LONG, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS));
    static final MethodHandle INVENTORY_START = function(
        "kmip_agility_inventory_start", of(JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS));
    static final MethodHandle RENEWAL_START = function(
        "kmip_agility_renewal_start", of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS));
    static final MethodHandle STEPS_NEXT = function("kmip_agility_steps_next",
        of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle STEPS_ANSWER = function("kmip_agility_steps_answer",
        ofVoid(ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, JAVA_BOOLEAN));
    static final MethodHandle STEP_FREE = function("kmip_agility_step_free", ofVoid(ADDRESS));
    static final MethodHandle STEPS_FREE = function("kmip_agility_steps_free", ofVoid(ADDRESS));

    static final MethodHandle PROFILE_LOAD_FILE =
        function("kmip_agility_profile_load_file", of(JAVA_INT, ADDRESS, ADDRESS));
    static final MethodHandle PROFILE_LOAD_TEXT =
        function("kmip_agility_profile_load_text", of(JAVA_INT, ADDRESS, ADDRESS));
    static final MethodHandle SOURCE_FOLDER =
        function("kmip_agility_source_folder", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle SOURCE_KMIP =
        function("kmip_agility_source_kmip", of(JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS));
    static final MethodHandle SOURCE_CENTRAL =
        function("kmip_agility_source_central", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle CONNECTING_USE =
        function("kmip_agility_connecting_use", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle CONNECTING_FAIL =
        function("kmip_agility_connecting_fail", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle SOURCE_FREE = function("kmip_agility_source_free", ofVoid(ADDRESS));
    static final MethodHandle STORE_NEW =
        function("kmip_agility_store_new", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle STORE_FREE = function("kmip_agility_store_free", ofVoid(ADDRESS));
    static final MethodHandle STORE_GUARD =
        function("kmip_agility_store_guard", of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS));
    static final MethodHandle STORE_POLICIES =
        function("kmip_agility_store_policies", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle STORED_COUNT = function("kmip_agility_stored_count", of(JAVA_LONG, ADDRESS));
    static final MethodHandle STORED_POLICY =
        function("kmip_agility_stored_policy", of(ADDRESS, ADDRESS, JAVA_LONG));
    static final MethodHandle STORED_FINGERPRINT =
        function("kmip_agility_stored_fingerprint", of(ADDRESS, ADDRESS, JAVA_LONG));
    static final MethodHandle STORED_FREE = function("kmip_agility_stored_free", ofVoid(ADDRESS));
    static final MethodHandle POLICY_REPORT = function("kmip_agility_policy_report",
        of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS));
    static final MethodHandle STORE_CHECK_WITH =
        function("kmip_agility_store_check_with", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle STORE_REFRESH =
        function("kmip_agility_store_refresh", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle CHANGES_COUNT = function("kmip_agility_changes_count", of(JAVA_LONG, ADDRESS));
    static final MethodHandle CHANGES_AT = function("kmip_agility_changes_at", of(ADDRESS, ADDRESS, JAVA_LONG));
    static final MethodHandle CHANGES_FREE = function("kmip_agility_changes_free", ofVoid(ADDRESS));
    static final MethodHandle STORE_ON_CHANGE =
        function("kmip_agility_store_on_change", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS));

    private static final MethodHandle STRINGS_COUNT =
        function("kmip_agility_strings_count", of(JAVA_LONG, ADDRESS));
    private static final MethodHandle STRINGS_AT =
        function("kmip_agility_strings_at", of(ADDRESS, ADDRESS, JAVA_LONG));
    private static final MethodHandle STRINGS_FREE = function("kmip_agility_strings_free", ofVoid(ADDRESS));

    private static long strings_count(MemorySegment strings) {
        return (long) get(STRINGS_COUNT, strings);
    }

    private static MemorySegment strings_at(MemorySegment strings, long index) {
        return (MemorySegment) get(STRINGS_AT, strings, index);
    }

    private static void strings_free(MemorySegment strings) {
        run(STRINGS_FREE, strings);
    }

    static final MethodHandle VALIDATE = function(
        "kmip_agility_validate", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle DEPRECATE =
        function("kmip_agility_deprecate", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle RESTORE =
        function("kmip_agility_restore", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle CENTRAL_START =
        function("kmip_agility_central_start", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle CENTRAL_ADDRESS = function("kmip_agility_central_address", of(ADDRESS, ADDRESS));
    static final MethodHandle CENTRAL_PORT = function("kmip_agility_central_port", of(JAVA_SHORT, ADDRESS));
    static final MethodHandle CENTRAL_REFRESH =
        function("kmip_agility_central_refresh", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle CENTRAL_STATUS =
        function("kmip_agility_central_status", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle STATUS_HAS_TROUBLE =
        function("kmip_agility_status_has_trouble", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle CENTRAL_CLIENTS =
        function("kmip_agility_central_clients", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle CENTRAL_POLICIES =
        function("kmip_agility_central_policies", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
    static final MethodHandle CENTRAL_CHECK = function(
        "kmip_agility_central_check", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS));
    static final MethodHandle CHECK_WITH_SERVER = function(
        "kmip_agility_check_with_server", of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS));
    static final MethodHandle CENTRAL_FREE = function("kmip_agility_central_free", ofVoid(ADDRESS));
}
