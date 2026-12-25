package io.github.kmipkit;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.BiConsumer;

/**
 * The C libraries the jars carry, from 1.1.0 on: the one that suits this
 * system, copied to a directory of this process and loaded. It serves the
 * jars of KMIPKit (this one and kmipkit-agility's); it is not an API for
 * programs and may change in any release.
 *
 * <p>Each library is in the jar as
 * {@code native/<platform>/<library>-<flavour>.<suffix>}: the platform as a
 * release names it ({@code linux-x86_64}), the flavour the OpenSSL it uses:
 * {@code system} (the system's {@code libssl.so.3}, Linux only) or
 * {@code bundled} (built into the library). On Linux the system's is tried
 * first, so that the distribution's updates of OpenSSL apply.
 * {@value #OPENSSL_PROPERTY} or {@value #OPENSSL_VARIABLE} forces one.
 *
 * <p>The copy goes to a new directory, with a random name and, where the
 * system has POSIX permissions, readable by its owner only, under
 * {@value #DIRECTORY_PROPERTY} or else {@code java.io.tmpdir}. On Linux and
 * macOS the file is removed as soon as it is loaded, and the directory when
 * the program ends. Windows keeps a loaded DLL from being removed: each start
 * removes what earlier ones left, when no program uses it any more.
 */
public final class NativeLibraries {
    /** The system property that forces one flavour: {@code system} or {@code bundled}. */
    public static final String OPENSSL_PROPERTY = "kmipkit.openssl";

    /** The environment variable that forces one flavour, after the property. */
    public static final String OPENSSL_VARIABLE = "KMIPKIT_OPENSSL";

    /** The system property that names the directory the libraries are copied to. */
    public static final String DIRECTORY_PROPERTY = "kmipkit.library.extractDir";

    /** The beginning of the name of the directory each process makes. */
    static final String PREFIX = "kmipkit-native-";

    /** The flavour the first library taken from a jar has: the next ones take it too. */
    private static String flavour;

    /** The directory of this process, made at the first copy. */
    private static Path directory;

    private NativeLibraries() {}

    /**
     * Calls {@code use} with the {@code kmip_options} of {@code options},
     * which are erased and freed when it returns: another library of KMIPKit
     * makes its own connection of them. It cannot read the items of this one:
     * their credentials come apart, in a {@code kmip_bytes}.
     *
     * @param options the options, with neither a trace nor a request hook
     * @param use what takes the pointer to them, and the {@code kmip_bytes}: an
     *     <em>Authentication</em> structure in TTLV, or no bytes
     * @throws KmipException {@code INVALID_ARGUMENT} if they cannot be used
     */
    public static void withOptions(ClientOptions options, BiConsumer<MemorySegment, MemorySegment> use) {
        if (options.trace() != null || options.requestHook() != null) {
            throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT,
                "a trace or a request hook is of a client: nobody would call it here");
        }
        try (Marshal marshal = new Marshal()) {
            MemorySegment given = options.write(marshal, MemorySegment.NULL);
            use.accept(given, options.credentialsApart(marshal, given));
        }
    }

    /** The platform as a release names it, or null where the jars carry no library. */
    static String platform(String os, String arch) {
        os = os.toLowerCase(Locale.ROOT);
        arch = arch.toLowerCase(Locale.ROOT);
        boolean x64 = arch.equals("amd64") || arch.equals("x86_64");
        boolean arm = arch.equals("aarch64") || arch.equals("arm64");
        if (os.startsWith("linux")) {
            return x64 ? "linux-x86_64" : arm ? "linux-aarch64" : null;
        }
        if (os.startsWith("mac")) {
            return x64 ? "macos-x86_64" : arm ? "macos-arm64" : null;
        }
        if (os.startsWith("windows")) {
            return x64 ? "windows-x86_64" : null;
        }
        return null;
    }

    /**
     * The flavour the property or the variable forces, or null.
     *
     * @throws UnsatisfiedLinkError when it is neither {@code system} nor {@code bundled}
     */
    static String forced(String property, String variable) {
        String value = property;
        String from = "the system property " + OPENSSL_PROPERTY;
        if (value == null || value.isBlank()) {
            value = variable;
            from = "the environment variable " + OPENSSL_VARIABLE;
        }
        if (value == null || value.isBlank()) {
            return null;
        }
        if (value.equals("system") || value.equals("bundled")) {
            return value;
        }
        throw new UnsatisfiedLinkError(from + " is \"" + value + "\": it must be system or bundled "
            + "(docs/configuration.md)");
    }

    /**
     * The flavour this process forces, or null.
     *
     * @return {@code system}, {@code bundled} or null
     * @throws UnsatisfiedLinkError when it is neither
     */
    public static String forced() {
        return forced(System.getProperty(OPENSSL_PROPERTY), System.getenv(OPENSSL_VARIABLE));
    }

    /** The flavours to try on {@code platform}, in order, when {@code forced} (or null) is forced. */
    static List<String> flavours(String platform, String forced) {
        boolean linux = platform.startsWith("linux-");
        if (forced == null) {
            return linux ? List.of("system", "bundled") : List.of("bundled");
        }
        if (forced.equals("system") && !linux) {
            throw new UnsatisfiedLinkError(OPENSSL_VARIABLE + "=system: on " + platform
                + " the jar carries the library with OpenSSL built in only; unset it, or name a "
                + "library built with the OpenSSL you want with " + Library.VARIABLE
                + " (docs/configuration.md)");
        }
        return List.of(forced);
    }

    /**
     * Loads the library {@code name} ({@code kmipkit_c}) the jar of {@code owner}
     * carries, and in {@code file[0]} says which.
     *
     * @param owner a class of the jar that carries it
     * @param name the library's name, without what each system adds to it
     * @param file where to say which file was loaded
     * @return its functions
     * @throws UnsatisfiedLinkError with the reason of each flavour tried
     */
    public static SymbolLookup load(Class<?> owner, String name, String[] file) {
        if (!name.equals(Library.NAME)) {
            // The core's first: both take the same OpenSSL. Before the lock:
            // the core's initialiser takes it too, in another thread perhaps.
            Library.usable();
        }
        return loadLocked(owner, name, file);
    }

    private static synchronized SymbolLookup loadLocked(Class<?> owner, String name, String[] file) {
        String forced = forced();
        String platform = platform(System.getProperty("os.name", ""), System.getProperty("os.arch", ""));
        if (platform == null) {
            throw new UnsatisfiedLinkError("the jar carries no " + name + " for "
                + System.getProperty("os.name") + " on " + System.getProperty("os.arch"));
        }
        List<String> tried = new ArrayList<>();
        for (String each : flavour != null ? List.of(flavour) : flavours(platform, forced)) {
            String fileName = System.mapLibraryName(name + "-" + each);
            String resource = "/native/" + platform + "/" + fileName;
            Path path;
            try (InputStream in = owner.getResourceAsStream(resource)) {
                if (in == null) {
                    tried.add(resource + " is not in the jar (one built without the libraries)");
                    continue;
                }
                path = copy(in, fileName);
            } catch (IOException failure) {
                tried.add("cannot copy " + resource + " out of the jar: " + failure.getMessage()
                    + " (" + DIRECTORY_PROPERTY + " names another directory)");
                continue;
            }
            try {
                SymbolLookup lookup = Library.open(path, "the jar (OpenSSL " + each + ")");
                flavour = each;
                file[0] = path + " (from the jar, OpenSSL " + each + ")";
                if (file.length > 1) {
                    file[1] = path.toString();
                }
                return lookup;
            } catch (UnsatisfiedLinkError refused) {
                tried.add(refused.getMessage());
            } finally {
                remove(path);
            }
        }
        throw new UnsatisfiedLinkError(String.join("; ", tried));
    }

    /** {@code in} copied to the directory of this process, as {@code fileName}. */
    private static Path copy(InputStream in, String fileName) throws IOException {
        if (directory == null) {
            String named = System.getProperty(DIRECTORY_PROPERTY);
            Path parent = Path.of(named == null || named.isBlank()
                ? System.getProperty("java.io.tmpdir") : named);
            boolean posix = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
            if (!posix) {
                removeLeftovers(parent);
            }
            // A new directory of a random name: no other user can have made
            // it before, nor put a file in it.
            directory = posix
                ? Files.createTempDirectory(parent, PREFIX,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
                : Files.createTempDirectory(parent, PREFIX);
            directory.toFile().deleteOnExit();
        }
        Path target = directory.resolve(fileName);
        try (OutputStream out = Files.newOutputStream(target, StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE)) {
            in.transferTo(out);
        }
        return target;
    }

    /**
     * Removes the copy once it is loaded: the system keeps what it loaded.
     * Windows refuses while the DLL is loaded: then at the end, or at a later start.
     */
    private static void remove(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException | SecurityException refused) {
            path.toFile().deleteOnExit();
        }
    }

    /**
     * What earlier programs left in {@code parent} (Windows): our own files
     * in our own directories, older than an hour, that no program has loaded.
     */
    static void removeLeftovers(Path parent) {
        Instant before = Instant.now().minus(Duration.ofHours(1));
        try (DirectoryStream<Path> directories = Files.newDirectoryStream(parent, PREFIX + "*")) {
            for (Path each : directories) {
                if (!Files.isDirectory(each) || Files.getLastModifiedTime(each).toInstant().isAfter(before)) {
                    continue;
                }
                try (DirectoryStream<Path> files = Files.newDirectoryStream(each, "*kmipkit*_c-*")) {
                    for (Path file : files) {
                        try {
                            Files.deleteIfExists(file);
                        } catch (IOException inUse) {
                            // A program still runs with it.
                        }
                    }
                }
                try {
                    Files.deleteIfExists(each);
                } catch (IOException notEmpty) {
                    // Something else is in it, or a file in use: left alone.
                }
            }
        } catch (IOException | RuntimeException ignored) {
            // Leftovers are only space: never a reason not to load.
        }
    }
}
