#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;

namespace KmipKit;

/// <summary>
/// Locates and loads the native library (<c>kmipkit_c</c>) once for the process,
/// verifies its ABI version, and checks optional features (<c>async</c>, <c>probe</c>).
/// </summary>
internal static class Library
{
    internal const string EnvironmentVariable = "KMIPKIT_LIBRARY";

    private static readonly object Sync = new();
    private static bool _resolverRegistered;
    private static nint _handle;
    private static bool _hasAsync;
    private static bool _hasProbe;
    private static string? _explicitPath;
    private static string? _path;
    private static bool _checkAbi = true;

    // What is given to kmip_loaded_also once this library is loaded.
    private static readonly List<nint> LoadedInto = new();

    static Library()
    {
        EnsureResolver();
    }

    internal static void EnsureResolver()
    {
        lock (Sync)
        {
            if (_resolverRegistered)
            {
                return;
            }
            NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, Resolve);
            _resolverRegistered = true;
        }
    }

    internal static void Load(string? path = null, bool checkAbi = true)
    {
        EnsureResolver();
        lock (Sync)
        {
            if (_handle != 0)
            {
                if (path is null)
                {
                    return;
                }
                throw new InvalidOperationException("the KMIPKit library is already loaded");
            }
            string? pathBefore = _explicitPath;
            bool checkBefore = _checkAbi;
            _explicitPath = path;
            _checkAbi = checkAbi;
            try
            {
                _ = LoadLocked();
            }
            catch
            {
                // A path that failed is not what every later load tries.
                _explicitPath = pathBefore;
                _checkAbi = checkBefore;
                throw;
            }
        }
    }

    /// <summary>The file it was loaded from, or its name if the system's loader found it.</summary>
    internal static string LoadedFrom
    {
        get
        {
            EnsureLoaded();
            return _path!;
        }
    }

    internal static bool HasAsync
    {
        get
        {
            EnsureLoaded();
            return _hasAsync;
        }
    }

    internal static bool HasProbe
    {
        get
        {
            EnsureLoaded();
            return _hasProbe;
        }
    }

    internal static void RequireAsync()
    {
        if (!HasAsync)
        {
            throw new NotSupportedException(
                "the KMIPKit library was built without its asynchronous pool (feature async)");
        }
    }

    internal static void RequireProbe()
    {
        if (!HasProbe)
        {
            throw new NotSupportedException(
                "the KMIPKit library was built without the profile probe (feature probe)");
        }
    }

    /// <summary>
    /// Gives another library of KMIPKit, by its <c>kmip_loaded_function</c>, the server profiles and the vendors that the
    /// program has loaded into this one, and from now on each that it loads.
    /// </summary>
    internal static void LoadedToo(nint function)
    {
        lock (Sync)
        {
            if (_handle == 0)
            {
                // There are none until this one is in use.
                LoadedInto.Add(function);
                return;
            }
        }
        Give(_handle, new[] { function });
    }

    private static unsafe void Give(nint core, IEnumerable<nint> others)
    {
        // A library before 1.6.0, which the program named, has no such function, and gives nothing.
        if (NativeLibrary.TryGetExport(core, "kmip_loaded_also", out nint also))
        {
            foreach (nint function in others)
            {
                // It refuses only a null.
                _ = ((delegate* unmanaged[Cdecl]<nint, uint>)also)(function);
            }
        }
    }

    internal static void EnsureLoaded()
    {
        if (Volatile.Read(ref _handle) != 0)
        {
            return;
        }
        EnsureResolver();
        lock (Sync)
        {
            if (_handle == 0)
            {
                _ = LoadLocked();
            }
        }
    }

    private static nint Resolve(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (libraryName != Native.LibraryName)
        {
            return 0;
        }
        lock (Sync)
        {
            if (_handle != 0)
            {
                return _handle;
            }
            return LoadLocked();
        }
    }

    private static nint LoadLocked()
    {
        // A wrong KMIPKIT_OPENSSL is an error wherever the library comes from.
        string? forced = ForcedOpenSsl();
        var problems = new List<string>();
        bool named = IsNamed(_explicitPath);
        foreach (var candidate in Candidates(_explicitPath))
        {
            if (TryOpen(candidate, out var loaded))
            {
                // One the program names must be right; one found may give way to the package's own.
                if (Accept(loaded, candidate, candidate, strict: named, problems))
                {
                    return loaded;
                }
                continue;
            }
            problems.Add(candidate);
        }
        if (!named)
        {
            nint inside = LoadInside(Native.LibraryName, forced, problems, out string path);
            if (inside != 0 && Accept(inside, path, Native.LibraryName + " of the package", strict: true, problems))
            {
                return inside;
            }
            foreach (string file in Installed(Native.LibraryName, Abi.AbiVersion))
            {
                if (TryOpen(file, out nint installed)
                    && Accept(installed, Native.LibraryName, file, strict: false, problems))
                {
                    return installed;
                }
            }
        }
        throw new DllNotFoundException(
            "the KMIPKit C library (kmipkit_c) cannot be loaded; build it with "
            + "`cargo build -p kmipkit-ffi` and set " + EnvironmentVariable
            + " or call Kmip.LoadLibrary(path). Tried: " + string.Join("; ", problems));
    }

    /// <summary>
    /// Opens the library in <paramref name="file"/>. A name without a folder is looked for beside this assembly and
    /// where the system has its libraries, and never in the working folder.
    /// </summary>
    internal static bool TryOpen(string file, out nint loaded)
    {
        if (Path.GetFileName(file) != file)
        {
            return NativeLibrary.TryLoad(file, out loaded);
        }
        // The loader of macOS looks for a name alone in the working folder too; that of Windows, unless told where.
        return OperatingSystem.IsMacOS()
            ? NativeLibrary.TryLoad(Path.Combine(AppContext.BaseDirectory, file), out loaded)
                || NativeLibrary.TryLoad("/usr/local/lib/" + file, out loaded)
            : NativeLibrary.TryLoad(
                file,
                typeof(Library).Assembly,
                DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories,
                out loaded);
    }

    /// <summary>
    /// The files that a library installed on the system may be, as <see cref="TryOpen"/> takes them: the one named for
    /// its binary interface first, as the link of development may be of another.
    /// </summary>
    internal static IReadOnlyList<string> Installed(string name, uint abi, bool? privileged = null)
    {
        string plain = NativeFileName(name);
        if (OperatingSystem.IsWindows())
        {
            return new[] { plain };
        }
        if (!OperatingSystem.IsMacOS())
        {
            return new[] { $"{plain}.{abi}", plain };
        }
        const string Folder = "/usr/local/lib";
        return (privileged ?? Privileged()) && !Trusted(Folder)
            ? Array.Empty<string>()
            : new[] { $"{Folder}/lib{name}.{abi}.dylib", $"{Folder}/{plain}" };
    }

    /// <summary>Whether <paramref name="folder"/>, of macOS, is root's, and nobody else may write in it.</summary>
    internal static unsafe bool Trusted(string folder)
    {
        // .NET does not say who owns a file. On x64, "stat" alone is that of an older structure.
        nint program = NativeLibrary.GetMainProgramHandle();
        if (!NativeLibrary.TryGetExport(program, "stat$INODE64", out nint function)
            && !NativeLibrary.TryGetExport(program, "stat", out function))
        {
            return false;
        }
        byte[] its = new byte[256]; // More than the 144 of its struct stat: the mode is at 4, and the owner at 16.
        fixed (byte* path = System.Text.Encoding.UTF8.GetBytes(folder + "\0"), into = its)
        {
            return ((delegate* unmanaged[Cdecl]<byte*, byte*, int>)function)(path, into) == 0
                && OfRootAlone(BitConverter.ToUInt16(its, 4), BitConverter.ToUInt32(its, 16));
        }
    }

    /// <summary>Whether <paramref name="mode"/> is of a folder that only its owner, root, may write in.</summary>
    internal static bool OfRootAlone(uint mode, uint owner)
    {
        const uint Kind = 0xF000, Folder = 0x4000, GroupOrOthersWrite = 0x12;
        return owner == 0 && (mode & (Kind | GroupOrOthersWrite)) == Folder;
    }

    /// <summary>
    /// The environment variable <paramref name="name"/>, which chooses a library: null in a program with more rights
    /// than who started it, who wrote its environment.
    /// </summary>
    internal static string? Variable(string name, bool? privileged = null) =>
        privileged ?? Privileged() ? null : Environment.GetEnvironmentVariable(name);

    /// <summary>Whether this program is setuid or setgid, or has capabilities of its own.</summary>
    private static unsafe bool Privileged()
    {
        if (OperatingSystem.IsWindows())
        {
            return false;
        }
        nint program = NativeLibrary.GetMainProgramHandle();
        const nuint AtSecure = 23; // Of linux/auxvec.h.
        return NativeLibrary.TryGetExport(program, "getauxval", out nint function)
            ? ((delegate* unmanaged[Cdecl]<nuint, nuint>)function)(AtSecure) != 0
            : NativeLibrary.TryGetExport(program, "issetugid", out function)
                && ((delegate* unmanaged[Cdecl]<int>)function)() != 0;
    }

    /// <summary>The environment variable that forces one flavour of the libraries the packages carry.</summary>
    internal const string OpenSslVariable = "KMIPKIT_OPENSSL";

    /// <summary>The flavour the libraries the packages carry took: the next ones take it too.</summary>
    internal static string? Flavour { get; private set; }

    /// <summary>The flavour <see cref="OpenSslVariable"/> forces (<c>system</c>, <c>bundled</c>), or null.</summary>
    internal static string? ForcedOpenSsl(string? value = null)
    {
        value ??= Variable(OpenSslVariable);
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }
        if (value is "system" or "bundled")
        {
            return value;
        }
        throw new InvalidOperationException(
            $"the environment variable {OpenSslVariable} is \"{value}\": it must be system or bundled "
            + "(docs/configuration.md)");
    }

    /// <summary>The flavours to try, in order: on Linux the system's OpenSSL first.</summary>
    internal static IReadOnlyList<string> Flavours(string? forced, bool linux)
    {
        if (forced is null)
        {
            return linux ? new[] { "system", "bundled" } : new[] { "bundled" };
        }
        if (forced == "system" && !linux)
        {
            throw new InvalidOperationException(
                $"{OpenSslVariable}=system: on this system the package carries the library with OpenSSL built in "
                + $"only; unset it, or name a library built with the OpenSSL you want with {EnvironmentVariable} "
                + "(docs/configuration.md)");
        }
        return new[] { forced };
    }

    /// <summary>
    /// The library <paramref name="name"/> the package carries, from 1.1.0 on: in <c>runtimes/&lt;rid&gt;/native/</c>
    /// as <c>&lt;name&gt;-system</c> (Linux, the system's OpenSSL) and <c>&lt;name&gt;-bundled</c> (OpenSSL built in),
    /// where the build of the program puts it. 0 if none loads; <paramref name="problems"/> says why.
    /// </summary>
    internal static nint LoadInside(string name, string? forced, List<string> problems) =>
        LoadInside(name, forced, problems, out _); // KmipKit.Agility 1.2.0 calls this one

    /// <summary>The same, and in <paramref name="from"/> its file.</summary>
    private static nint LoadInside(string name, string? forced, List<string> problems, out string from)
    {
        from = string.Empty;
        IReadOnlyList<string> flavours = Flavour is { } taken
            ? new[] { taken }
            : Flavours(forced, OperatingSystem.IsLinux());
        foreach (string flavour in flavours)
        {
            string file = NativeFileName(name + "-" + flavour);
            string? path = InProgram(file).FirstOrDefault(File.Exists);
            if (path is null)
            {
                problems.Add($"{file}: not in the program's directory (a package built without the libraries?)");
                continue;
            }
            try
            {
                nint loaded = NativeLibrary.Load(path);
                Flavour = flavour;
                from = path;
                return loaded;
            }
            catch (DllNotFoundException refused)
            {
                problems.Add(refused.Message);
            }
        }
        return 0;
    }

    /// <summary>Why the library of <paramref name="source"/>, of ABI <paramref name="found"/>, cannot be used; null if it can.</summary>
    internal static string? AbiProblem(string source, uint found) => found == Abi.AbiVersion
        ? null
        : $"{source}: KMIPKit C library has ABI version {found}, but this C# binding was generated for ABI version "
            + $"{Abi.AbiVersion}: use a release of kmipkit_c with ABI {Abi.AbiVersion} (docs/releases.md)";

    /// <summary>
    /// Takes <paramref name="loaded"/> if it is of the ABI of the binding; else frees it and, when
    /// <paramref name="strict"/>, throws, or else notes why in <paramref name="problems"/>.
    /// </summary>
    private static unsafe bool Accept(nint loaded, string path, string source, bool strict, List<string> problems)
    {
        if (_checkAbi)
        {
            string? problem = null;
            if (!NativeLibrary.TryGetExport(loaded, "kmip_abi_version", out var abiSym))
            {
                // Not kmipkit_c, or one from before it had an ABI number: none of its functions is called.
                problem = $"{source}: not a KMIPKit C library this C# binding can use: it has no kmip_abi_version";
            }
            else
            {
                uint found = ((delegate* unmanaged[Cdecl]<uint>)abiSym)();
                problem = AbiProblem(source, found);
            }
            if (problem is not null)
            {
                NativeLibrary.Free(loaded);
                if (strict)
                {
                    throw new InvalidOperationException(problem);
                }
                problems.Add(problem);
                return false;
            }
        }
        _hasAsync = NativeLibrary.TryGetExport(loaded, "kmip_async_pool_new", out _);
        _hasProbe = NativeLibrary.TryGetExport(loaded, "kmip_probe_run", out _);
        _path = path;
        Volatile.Write(ref _handle, loaded);
        Logs.ApplyEnvironmentDefault(loaded);
        Give(loaded, LoadedInto);
        return true;
    }

    /// <summary>
    /// Whether the program or the environment says which file it is: then no other is tried, nor the system's.
    /// </summary>
    internal static bool IsNamed(string? explicitPath, string variable = EnvironmentVariable) =>
        !string.IsNullOrEmpty(explicitPath) || !string.IsNullOrEmpty(Variable(variable));

    /// <summary>Where the library <paramref name="name"/> may be, whose file <paramref name="variable"/> may name.</summary>
    internal static IEnumerable<string> Candidates(
        string? explicitPath,
        string variable = EnvironmentVariable,
        string name = Native.LibraryName)
    {
        if (!string.IsNullOrEmpty(explicitPath))
        {
            yield return explicitPath;
            yield break;
        }
        var fromEnv = Variable(variable);
        if (!string.IsNullOrEmpty(fromEnv))
        {
            yield return fromEnv;
            yield break;
        }
        foreach (string path in InProgram(NativeFileName(name)))
        {
            yield return path;
        }
    }

    /// <summary><paramref name="file"/> in each folder where the build of the program puts native libraries.</summary>
    private static IEnumerable<string> InProgram(string file)
    {
        var directories = new List<string>
        {
            AppContext.BaseDirectory,
            Path.Combine(AppContext.BaseDirectory, "runtimes", RuntimeRid(), "native"),
        };
        if (AppContext.GetData("NATIVE_DLL_SEARCH_DIRECTORIES") is string searched)
        {
            directories.AddRange(searched.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries));
        }
        return directories.Select(directory => Path.Combine(directory, file)).Distinct();
    }

    internal static string NativeFileName(string name = Native.LibraryName)
    {
        if (OperatingSystem.IsWindows())
        {
            return $"{name}.dll";
        }
        if (OperatingSystem.IsMacOS())
        {
            return $"lib{name}.dylib";
        }
        return $"lib{name}.so";
    }

    internal static string RuntimeRid()
    {
        string os = OperatingSystem.IsWindows() ? "win"
            : OperatingSystem.IsMacOS() ? "osx"
            : "linux";
        string arch = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.Arm64 => "arm64",
            Architecture.X64 => "x64",
            _ => RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant(),
        };
        return $"{os}-{arch}";
    }
}

internal static unsafe partial class Native
{
    // The first call of the library may be any function, not one that goes through Library:
    // the resolver (KMIPKIT_LIBRARY, the ABI check) is there before every one of them.
    static Native()
    {
        Library.EnsureResolver();
    }
}
