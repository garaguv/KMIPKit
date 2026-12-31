package io.github.kmipkit;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.ObjIntConsumer;
import java.util.stream.Stream;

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
 * <p>The copy goes to a new directory, with a random name and open to its
 * owner only, under
 * {@value #DIRECTORY_PROPERTY} or else {@code java.io.tmpdir}. On Linux and
 * macOS the file is removed as soon as it is loaded, and the directory when
 * the program ends. Windows keeps a loaded DLL from being removed: each start
 * removes what earlier ones left, when no program uses it any more.
 *
 * @hidden
 */
@SuppressWarnings("restricted")
public final class InternalNativeLibraries {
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

    private InternalNativeLibraries() {}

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

    /**
     * Whether only a client of this library can do what {@code options} say: it
     * calls a trace or a request hook.
     *
     * @param options the options
     * @return whether they have one
     * @since 1.6.0
     */
    public static boolean needAClient(ClientOptions options) {
        return options.trace() != null || options.requestHook() != null;
    }

    /**
     * Gives {@code client} to another library of KMIPKit, which closes it when it is
     * done with it: to the program it is closed from here on.
     *
     * @param client the client, which nothing is using
     * @param take what takes the pointer to its {@code kmip_relay}
     * @throws IllegalStateException if it is closed, or in a call on this thread
     * @since 1.6.0
     */
    public static void relay(Client client, Consumer<MemorySegment> take) {
        client.relay(take);
    }

    /** What the other libraries are given what is loaded with, until the library of this jar is in use; then null. */
    private static List<MemorySegment> loadedToo = new ArrayList<>();

    /**
     * Gives another library of KMIPKit the server profiles and the vendors that the
     * program has loaded into this one, and from now on each that it loads.
     *
     * @param function its {@code kmip_loaded_function}
     * @since 1.6.0
     */
    public static void loadedToo(MemorySegment function) {
        synchronized (InternalNativeLibraries.class) {
            if (loadedToo != null) {
                loadedToo.add(function);
                return;
            }
        }
        give(List.of(function));
    }

    /**
     * The library of this jar is in use from here on. Called while {@link Library} is
     * being initialized.
     */
    static void inUse() {
        List<MemorySegment> others;
        synchronized (InternalNativeLibraries.class) {
            others = loadedToo;
            loadedToo = null;
        }
        if (!others.isEmpty()) {
            give(others);
        }
    }

    private static void give(List<MemorySegment> others) {
        // Not that of Native, whose initialization may be what loads the library.
        MethodHandle also = Library.function("kmip_loaded_also",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        try {
            for (MemorySegment function : others) {
                // It refuses only a null.
                int status = (int) also.invokeExact(function);
            }
        } catch (UnsupportedOperationException older) {
            // A library before 1.6.0, which the program named, gives nothing.
        } catch (Throwable failure) {
            throw Library.rethrow(failure);
        }
    }

    /**
     * The logs of another library of KMIPKit go where those of this one do, now and
     * whenever {@link Kmip#enableLogging} or {@link Kmip#disableLogging} is called.
     *
     * @param set its {@code kmip_log_set}: the level and the function
     * @since 1.6.0
     */
    public static void logsToo(ObjIntConsumer<MemorySegment> set) {
        Logs.also(set);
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
        return forced(System.getProperty(OPENSSL_PROPERTY), variable(OPENSSL_VARIABLE));
    }

    /**
     * The environment variable {@code name}, which chooses a library: null in a
     * program with more rights than who started it, who wrote its environment.
     *
     * @param name the variable
     * @return its value, or null
     */
    public static String variable(String name) {
        return variable(name, privileged());
    }

    static String variable(String name, boolean privileged) {
        return privileged ? null : System.getenv(name);
    }

    /** Whether this program is setuid or setgid, or has capabilities of its own. */
    private static boolean privileged() {
        Linker linker = Linker.nativeLinker();
        try {
            MemorySegment linux = linker.defaultLookup().find("getauxval").orElse(null);
            if (linux != null) {
                long secure = 23; // AT_SECURE of linux/auxvec.h
                return (long) linker.downcallHandle(linux,
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG)).invokeExact(secure) != 0;
            }
            // Of macOS and the BSDs: Windows has neither, nor such programs.
            MemorySegment other = linker.defaultLookup().find("issetugid").orElse(null);
            return other != null && (int) linker.downcallHandle(other,
                FunctionDescriptor.of(ValueLayout.JAVA_INT)).invokeExact() != 0;
        } catch (Throwable failure) {
            throw Library.rethrow(failure);
        }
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

    /**
     * The library {@code name} installed on the system: where the loader of
     * Linux looks, and in the {@link #directories}. Each file there is opened by
     * its whole path, and a directory that is not absolute is left out: the
     * loaders of Windows and macOS look for a name alone in the working
     * directory too, and Java in the {@code .} that both have in that property.
     *
     * @param name the library's name, without what each system adds to it
     * @param abi its binary interface: the file named for it is looked for first
     * @param file where to say which file was loaded, as {@link #load} does
     * @param problem says why a library cannot be used, or null
     * @param problems where to say why each one found was not used
     * @return its functions, or null if there is none
     */
    public static SymbolLookup installed(String name, int abi, String[] file, Function<SymbolLookup, String> problem,
            List<String> problems) {
        List<String> directories = directories(System.getProperty("os.name", "").toLowerCase(Locale.ROOT),
            List.of(System.getProperty("java.library.path", "").split(File.pathSeparator)),
            System.getenv("PATH"), privileged());
        for (String directory : directories) {
            for (String fileName : fileNames(System.mapLibraryName(name), abi)) {
                try {
                    SymbolLookup found;
                    if (directory == null) {
                        file[0] = fileName + " (found by the system's loader)";
                        found = SymbolLookup.libraryLookup(fileName, Arena.global());
                    } else {
                        Path path = Path.of(directory, fileName);
                        if (!path.isAbsolute() || !Files.isRegularFile(path)) {
                            continue;
                        }
                        file[0] = path + " (found in java.library.path)";
                        found = Library.open(path, "java.library.path");
                    }
                    String why = problem.apply(found);
                    if (why == null) {
                        if (file.length > 1) {
                            file[1] = directory == null ? fileName : Path.of(directory, fileName).toString();
                        }
                        return found;
                    }
                    problems.add(why);
                } catch (IllegalArgumentException notThere) {
                    // The loader's has none, or a directory is not a path.
                } catch (UnsatisfiedLinkError refused) {
                    problems.add(refused.getMessage());
                }
            }
        }
        return null;
    }

    /**
     * The names that the file of an installed library may have: the one for its
     * binary interface first, as the link of development may be of another.
     *
     * @param plain its name on this system, as {@link System#mapLibraryName} gives it
     */
    static List<String> fileNames(String plain, int abi) {
        if (plain.endsWith(".dll")) {
            return List.of(plain);
        }
        return List.of(plain.endsWith(".dylib") ? plain.replaceFirst("dylib$", abi + ".dylib") : plain + "." + abi, plain);
    }

    /**
     * Where an installed library is looked for; a null is where the loader looks.
     * On Windows, {@code PATH} is not searched: when {@code java.library.path} is
     * not given, the JVM puts in it the directories of the program and of the
     * system, and then those of {@code PATH}, which are left out. On macOS, a
     * program with more rights than who started it takes only those that are
     * {@link #trusted}.
     *
     * @param os the system, in lower case
     * @param given the directories of {@code java.library.path}
     * @param path the variable {@code PATH}, or null
     * @param privileged whether the program has more rights than who started it
     */
    static List<String> directories(String os, List<String> given, String path, boolean privileged) {
        if (os.startsWith("windows")) {
            return withoutPath(path, given);
        }
        List<String> directories = new ArrayList<>(given);
        if (os.startsWith("mac")) {
            directories.add("/usr/local/lib");
            if (privileged) {
                directories.removeIf(each -> !trusted(Path.of(each)));
            }
        } else if (os.startsWith("linux")) {
            directories.add(0, null); // its loader's
        }
        return directories;
    }

    /** Whether {@code directory} is root's, and nobody else may write in it. */
    static boolean trusted(Path directory) {
        try {
            Map<String, Object> its = Files.readAttributes(directory, "unix:isDirectory,uid,mode");
            return (boolean) its.get("isDirectory") && (int) its.get("uid") == 0 && ((int) its.get("mode") & 0022) == 0;
        } catch (IOException notThere) {
            return false;
        }
    }

    /** What the JVM of Windows puts before {@code PATH}: java.exe's, Sun\\Java\\bin, System32 and Windows. */
    private static final int BEFORE_PATH = 4;

    /**
     * {@code directories} without those of {@code path} (the variable
     * {@code PATH} of Windows), compared without case and without a separator at
     * the end. The first four stay, also if {@code PATH} has them: they are
     * those of the program and of the system, or the program gave the property.
     *
     * @param path the variable {@code PATH}, or null
     * @param directories the directories of {@code java.library.path}
     * @return those to search
     */
    static List<String> withoutPath(String path, List<String> directories) {
        List<String> searched = Stream.of((path == null ? "" : path).split(";"))
            .map(InternalNativeLibraries::windowsDirectory).toList();
        List<String> kept = new ArrayList<>(directories);
        kept.subList(Math.min(BEFORE_PATH, kept.size()), kept.size())
            .removeIf(each -> searched.contains(windowsDirectory(each)));
        return kept;
    }

    private static String windowsDirectory(String directory) {
        String trimmed = directory.strip();
        if (trimmed.length() > 1 && trimmed.startsWith("\"") && trimmed.endsWith("\"")) {
            trimmed = trimmed.substring(1, trimmed.length() - 1);
        }
        trimmed = trimmed.replace('/', '\\');
        while (trimmed.length() > 3 && trimmed.endsWith("\\")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed.toLowerCase(Locale.ROOT);
    }

    /** {@code in} copied to the directory of this process, as {@code fileName}. */
    private static Path copy(InputStream in, String fileName) throws IOException {
        if (directory == null) {
            String named = System.getProperty(DIRECTORY_PROPERTY);
            directory = privateDirectory(Path.of(named == null || named.isBlank()
                ? System.getProperty("java.io.tmpdir") : named));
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
     * A new directory of a random name in {@code parent}, for the user of this
     * process only: no other can have made it before, nor put a file in it.
     */
    static Path privateDirectory(Path parent) throws IOException {
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            return Files.createTempDirectory(parent, PREFIX,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        }
        removeLeftovers(parent);
        // Windows. The owner of a file made now, and not the name of the user:
        // the accounts of services are not found by it.
        Path made = Files.createTempFile(parent, PREFIX, null);
        UserPrincipal user;
        try {
            user = Files.getOwner(made);
        } finally {
            Files.delete(made);
        }
        List<AclEntry> onlyUser = List.of(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(user)
            .setPermissions(AclEntryPermission.values())
            .setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT).build());
        Path own = Files.createTempDirectory(parent, PREFIX, new FileAttribute<List<AclEntry>>() {
            @Override
            public String name() {
                return "acl:acl";
            }

            @Override
            public List<AclEntry> value() {
                return onlyUser;
            }
        });
        // A file system without access lists takes one and does nothing with it.
        List<AclEntry> set = Files.getFileAttributeView(own, AclFileAttributeView.class).getAcl();
        if (set.isEmpty() || !set.stream().allMatch(entry -> entry.principal().equals(user))) {
            Files.delete(own);
            throw new IOException("a directory of " + parent + " cannot be made private to its user");
        }
        return own;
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
                } catch (IOException ofAnotherUser) {
                    continue;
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
