package io.github.kmipkit;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.GroupLayout;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Finds the C library ({@code kmipkit_c}) and its functions.
 *
 * <p>Where it is looked for, in order:
 *
 * <ol>
 *   <li>the file the system property {@value #PROPERTY} names;
 *   <li>the file the environment variable {@value #VARIABLE} names;
 *   <li>by its name ({@code libkmipkit_c.so}, {@code libkmipkit_c.dylib},
 *       {@code kmipkit_c.dll}), where the system's loader looks for libraries
 *       ({@code LD_LIBRARY_PATH}, {@code DYLD_LIBRARY_PATH}, {@code PATH}, the
 *       system's directories);
 *   <li>in the directories of {@code java.library.path};
 *   <li>last, from 1.1.0 on, the one the jar carries ({@link NativeLibraries}),
 *       also when the system's is of another ABI.
 * </ol>
 *
 * <p>The library found must have the binary interface this jar was generated
 * for ({@link Abi#ABI_VERSION}, compared with {@code kmip_abi_version()}),
 * unless the system property {@value #CHECK_ABI} is {@code false}. Its
 * version ({@link Kmip#libraryVersion()}) is only information: the jar and
 * the library are released apart (docs/releases.md).
 *
 * <p>A library that cannot be used (not found, not a library, of another
 * ABI, native access denied) does not fail the loading of the classes:
 * every call of a function of it throws an {@link UnsatisfiedLinkError} that
 * says which file and why, the first call and every later one alike.
 */
@SuppressWarnings("restricted")
final class Library {
    /** The system property that names the file of the library. */
    static final String PROPERTY = "kmipkit.library.path";

    /** The environment variable that names the file of the library. */
    static final String VARIABLE = "KMIPKIT_LIBRARY";

    /**
     * The system property that, {@code false}, lets a library of another ABI
     * than the jar's be used.
     */
    static final String CHECK_ABI = "kmipkit.library.checkAbi";

    /** The name of the library, without what each system adds to it. */
    static final String NAME = "kmipkit_c";

    private static final Linker LINKER = Linker.nativeLinker();

    /** {@link #failure()}, for the handles of a library that cannot be used. */
    private static final MethodHandle FAILURE_OF;

    /** {@link #absent(String)}, for the handles of a function the library lacks. */
    private static final MethodHandle ABSENT_OF;

    static {
        try {
            FAILURE_OF = MethodHandles.lookup().findStatic(
                Library.class, "failure", MethodType.methodType(UnsatisfiedLinkError.class));
            ABSENT_OF = MethodHandles.lookup().findStatic(
                Library.class, "absent",
                MethodType.methodType(UnsupportedOperationException.class, String.class));
        } catch (ReflectiveOperationException impossible) {
            throw new AssertionError(impossible);
        }
    }

    /** The library's functions, or null when it cannot be used. */
    private static final SymbolLookup LOOKUP;

    /** Why the library cannot be used, or null. */
    private static final UnsatisfiedLinkError FAILURE;

    /** The file it was loaded from, or its name if the system's loader found it. */
    private static final String PATH;

    static {
        SymbolLookup lookup = null;
        UnsatisfiedLinkError failure = null;
        String[] file = new String[2];
        try {
            lookup = lookup(file);
            String problem = Boolean.parseBoolean(System.getProperty(CHECK_ABI, "true"))
                ? abiProblem(lookup, file[0]) : null;
            if (problem != null) {
                lookup = null;
                failure = new UnsatisfiedLinkError(problem);
            }
        } catch (UnsatisfiedLinkError refused) {
            failure = refused;
        } catch (IllegalCallerException denied) {
            failure = new UnsatisfiedLinkError(
                "native access is denied to KMIPKit: start Java with "
                    + "--enable-native-access=ALL-UNNAMED, or =io.github.kmipkit for a jar on the "
                    + "module path (docs/java/install.md#native-access)");
            failure.initCause(denied);
        } catch (RuntimeException unexpected) {
            failure = new UnsatisfiedLinkError("the KMIPKit library cannot be loaded: " + unexpected);
            failure.initCause(unexpected);
        }
        LOOKUP = lookup;
        FAILURE = failure;
        PATH = file[1];
    }

    private Library() {}

    /** What {@link Kmip#libraryPath()} gives. */
    static String path() {
        if (!usable()) {
            throw failure();
        }
        return PATH;
    }

    /** The library, in {@code file[0]} what to call it in a message, and in {@code file[1]} its file. */
    private static SymbolLookup lookup(String[] file) {
        // The layouts of the ABI are those of a 64-bit system: a size_t is a
        // long, as on every system the JDK's foreign function support runs on.
        MemoryLayout size = LINKER.canonicalLayouts().get("size_t");
        if (size == null || size.byteSize() != 8) {
            throw new UnsatisfiedLinkError("KMIPKit for Java needs a 64-bit system");
        }
        // A wrong KMIPKIT_OPENSSL is an error wherever the library comes from.
        NativeLibraries.forced();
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
            file[0] = path.toString();
            file[1] = file[0];
            return open(path, from);
        }
        // The jar's own comes last: a library installed on the system wins,
        // unless it is of another ABI.
        String otherAbi = null;
        UnsatisfiedLinkError notFound = null;
        boolean checking = Boolean.parseBoolean(System.getProperty(CHECK_ABI, "true"));
        try {
            file[1] = System.mapLibraryName(NAME);
            file[0] = file[1] + " (found by the system's loader)";
            SymbolLookup system = SymbolLookup.libraryLookup(System.mapLibraryName(NAME), Arena.global());
            otherAbi = checking ? abiProblem(system, file[0]) : null;
            if (otherAbi == null) {
                return system;
            }
        } catch (IllegalArgumentException notThere) {
            try {
                System.loadLibrary(NAME);
                file[0] = System.mapLibraryName(NAME) + " (found in java.library.path)";
                SymbolLookup loaded = SymbolLookup.loaderLookup();
                otherAbi = checking ? abiProblem(loaded, file[0]) : null;
                if (otherAbi == null) {
                    return loaded;
                }
            } catch (UnsatisfiedLinkError alsoNotFound) {
                notFound = alsoNotFound;
            }
        }
        try {
            return NativeLibraries.load(Library.class, NAME, file);
        } catch (UnsatisfiedLinkError inside) {
            UnsatisfiedLinkError error = new UnsatisfiedLinkError((otherAbi != null ? otherAbi
                : "cannot find the KMIPKit library (" + System.mapLibraryName(NAME)
                    + "): name its file with -D" + PROPERTY + "=<path> or the environment "
                    + "variable " + VARIABLE + ", or put it where the system finds libraries "
                    + "(docs/java/install.md)")
                + "; the jar's own cannot be used either: " + inside.getMessage());
            if (notFound != null) {
                error.addSuppressed(notFound);
            }
            throw error;
        }
    }

    /** The library in the file {@code path}, which {@code from} named. */
    static SymbolLookup open(Path path, String from) {
        try {
            return SymbolLookup.libraryLookup(path, Arena.global());
        } catch (IllegalArgumentException refused) {
            // Java says only that it cannot; System.load says what the
            // system's loader answered (a missing OpenSSL, not an ELF file).
            String absolute = path.toAbsolutePath().toString();
            String why;
            try {
                System.load(absolute);
                return SymbolLookup.loaderLookup();
            } catch (UnsatisfiedLinkError | IllegalCallerException reason) {
                why = reason.getMessage();
            }
            // The loader's text begins with the path, once or twice.
            while (why != null && why.startsWith(absolute + ": ")) {
                why = why.substring(absolute.length() + 2);
            }
            UnsatisfiedLinkError error = new UnsatisfiedLinkError(
                from + " names " + path + ", which cannot be loaded as a library"
                    + (why == null || why.isBlank() ? "" : ": " + why)
                    + " (docs/java/troubleshooting.md#the-library-is-found-but-cannot-be-loaded)");
            error.initCause(refused);
            throw error;
        }
    }

    /** Why the library, in {@code file}, is not of the ABI of the jar, or null. */
    private static String abiProblem(SymbolLookup lookup, String file) {
        MemorySegment function = lookup.find("kmip_abi_version").orElse(null);
        if (function == null) {
            return "the library " + file + " has no function kmip_abi_version: it is not the "
                + "KMIPKit library, or one older than this jar can use (it needs ABI "
                + Abi.ABI_VERSION + ")";
        }
        int found;
        try {
            found = (int) LINKER
                .downcallHandle(function, FunctionDescriptor.of(ValueLayout.JAVA_INT))
                .invokeExact();
        } catch (Throwable failure) {
            throw rethrow(failure);
        }
        return abiProblem(file, found, Abi.ABI_VERSION);
    }

    /**
     * Why the library in {@code file}, of ABI {@code found}, cannot be used by
     * a jar generated for ABI {@code expected}, or null if it can.
     */
    static String abiProblem(String file, int found, int expected) {
        if (found == expected) {
            return null;
        }
        return "the KMIPKit library " + file + " has ABI " + found + ", and this jar needs ABI "
            + expected + ": use a release of kmipkit_c with ABI " + expected
            + " (docs/releases.md), or -D" + CHECK_ABI + "=false to use it anyway "
            + "(docs/java/troubleshooting.md#the-library-has-another-abi)";
    }

    /** Whether the library can be used; the first call loads it. */
    static boolean usable() {
        return LOOKUP != null;
    }

    /** Whether the library has the function: an older one may lack it. */
    static boolean has(String name) {
        return LOOKUP != null && LOOKUP.find(name).isPresent();
    }

    /** What every use of a library that cannot be used throws: a new one each time. */
    static UnsatisfiedLinkError failure() {
        UnsatisfiedLinkError error = new UnsatisfiedLinkError(FAILURE.getMessage());
        if (FAILURE.getCause() != null) {
            error.initCause(FAILURE.getCause());
        }
        for (Throwable suppressed : FAILURE.getSuppressed()) {
            error.addSuppressed(suppressed);
        }
        return error;
    }

    /**
     * Fails if the library is from before the request hook and the groups of
     * TLS: it would pass over those options without a word, and a request the
     * program forbids would be sent.
     */
    static void requireRequestHook() {
        if (LOOKUP != null && LOOKUP.find("kmip_client_set_request_hook").isEmpty()) {
            throw new UnsupportedOperationException("the KMIPKit library is older than the options "
                + "requestHook and groups, and would ignore them: use a newer release of kmipkit_c");
        }
    }

    /**
     * Fails if the library is from before 1.2.0, which passes over what it does
     * not know: every request would leave without the credentials, and no
     * word of it. A later one that does not know them refuses them itself.
     */
    static void requireCredentials() {
        requireCredentials(LOOKUP);
    }

    static void requireCredentials(SymbolLookup lookup) {
        if (lookup != null && lookup.find("kmip_client_set_request_hook").isEmpty()) {
            throw new UnsupportedOperationException("the KMIPKit library is older than the option "
                + "credential, and would send every request without it: use kmipkit_c 1.4.0 or later");
        }
    }

    /**
     * Fails if the library is from before 1.2.0, which passes over what it does
     * not know: it would accept the signatures and the revoked certificates
     * the options forbid. A later one that does not know them refuses them itself.
     */
    static void requireTlsChecks() {
        requireTlsChecks(LOOKUP);
    }

    static void requireTlsChecks(SymbolLookup lookup) {
        if (lookup != null && lookup.find("kmip_client_set_request_hook").isEmpty()) {
            throw new UnsupportedOperationException("the KMIPKit library is older than the options "
                + "signatureAlgorithms, crlFile, crlPem and caFiles, and would ignore them: use kmipkit_c 1.5.0 or later");
        }
    }

    /**
     * Fails if the library is from before 1.2.0: a listener would accept the
     * TLS its options forbid, without a word.
     */
    static void requireListenerSettings() {
        requireListenerSettings(LOOKUP);
    }

    static void requireListenerSettings(SymbolLookup lookup) {
        // It came with those options.
        if (lookup != null && lookup.find("kmip_connection_close").isEmpty()) {
            throw new UnsupportedOperationException("the KMIPKit library is older than 1.2.0 and would "
                + "ignore the listener options messageTimeout, minimumTlsVersion, cipherList and "
                + "cipherSuites: use kmipkit_c 1.2.0 or later");
        }
    }

    /**
     * The number of the encoding of a transport of the program. Fails if the
     * library is from before 1.4.0 and it is not TTLV: it would give the
     * transport TTLV, without a word.
     */
    static int encodingOfTransport(Encoding encoding) {
        if (encoding != Encoding.TTLV) {
            needs140("give the transport TTLV, not its encoding()");
        }
        return encoding.number();
    }

    /** Fails if the library is from before 1.5.0, which {@code would} do something else without a word. */
    static void needs150(String would) {
        // It came with that release.
        if (!has("kmip_connection_receive")) {
            throw new UnsupportedOperationException("the KMIPKit library is older than 1.5.0 and would " + would
                + ": use kmipkit_c 1.5.0 or later");
        }
    }

    /** Fails if the library is from before 1.4.0, which {@code would} do something else without a word. */
    static void needs140(String would) {
        // It came with that release.
        if (!has("kmip_error_get_values")) {
            throw new UnsupportedOperationException("the KMIPKit library is older than 1.4.0 and would " + would
                + ": use kmipkit_c 1.4.0 or later");
        }
    }

    /**
     * The function {@code name} of the library, to call as {@code descriptor}
     * says. A function the library does not export gives a handle that fails
     * with {@link UnsupportedOperationException} when it is called; every
     * function of a library that cannot be used, one that fails with an
     * {@link UnsatisfiedLinkError}.
     */
    static MethodHandle function(String name, FunctionDescriptor descriptor) {
        if (LOOKUP == null) {
            return unusable(descriptor);
        }
        return LOOKUP.find(name)
            .map(address -> LINKER.downcallHandle(address, descriptor))
            .orElseGet(() -> missing(name, descriptor));
    }

    /**
     * The type a handle to a function of {@code descriptor} has: that of its
     * layouts, and first a {@code SegmentAllocator} when it returns a
     * structure, as {@link Linker#downcallHandle} makes it.
     */
    private static MethodType type(FunctionDescriptor descriptor) {
        MethodType type = descriptor.toMethodType();
        if (descriptor.returnLayout().filter(GroupLayout.class::isInstance).isPresent()) {
            type = type.insertParameterTypes(0, SegmentAllocator.class);
        }
        return type;
    }

    /**
     * What a call of a function the library lacks throws: a new one each
     * time, so that its stack trace is that of the call.
     */
    static UnsupportedOperationException absent(String name) {
        return new UnsupportedOperationException("the KMIPKit library has no function " + name
            + " (built without the feature it belongs to?)");
    }

    static MethodHandle missing(String name, FunctionDescriptor descriptor) {
        MethodType type = type(descriptor);
        MethodHandle thrower = MethodHandles.throwException(
            type.returnType(), UnsupportedOperationException.class);
        thrower = MethodHandles.foldArguments(thrower, MethodHandles.insertArguments(ABSENT_OF, 0, name));
        return MethodHandles.dropArguments(thrower, 0, type.parameterList());
    }

    private static MethodHandle unusable(FunctionDescriptor descriptor) {
        MethodType type = type(descriptor);
        MethodHandle thrower = MethodHandles.throwException(
            type.returnType(), UnsatisfiedLinkError.class);
        thrower = MethodHandles.foldArguments(thrower, FAILURE_OF);
        return MethodHandles.dropArguments(thrower, 0, type.parameterList());
    }

    /**
     * An upcall stub for {@code target}, which lives as long as the program;
     * {@code NULL} when the library cannot be used, which then fails the
     * call it would have been given to.
     */
    static MemorySegment upcall(MethodHandle target, FunctionDescriptor descriptor) {
        if (LOOKUP == null) {
            return MemorySegment.NULL;
        }
        return LINKER.upcallStub(target, descriptor, Arena.global());
    }

    /** What a call through a method handle threw, as an unchecked exception. */
    static RuntimeException rethrow(Throwable failure) {
        if (failure instanceof RuntimeException runtime) {
            return runtime;
        }
        if (failure instanceof Error error) {
            throw error;
        }
        return new IllegalStateException(failure);
    }

    // Last, once everything above is set: -Dkmipkit.log turns the library's
    // logs on as soon as it is loaded, as KMIPKIT_LOG does.
    static {
        if (LOOKUP != null) {
            Logs.fromProperty();
        }
    }
}
