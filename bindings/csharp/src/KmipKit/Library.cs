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

    /// <summary>
    /// Fails if the library is from before 1.2.0, which passes over what it does not know: every request would
    /// leave without the credentials, and no word of it. A later one that does not know them refuses them itself.
    /// </summary>
    internal static void RequireCredentials()
    {
        EnsureLoaded();
        if (!NativeLibrary.TryGetExport(_handle, "kmip_client_set_request_hook", out _))
        {
            throw new NotSupportedException(
                "the KMIPKit library is older than the credentials of ClientOptions, and would send every request "
                + "without them: use kmipkit_c 1.4.0 or later");
        }
    }

    /// <summary>
    /// Fails if the library is from before 1.2.0, which passes over what it does not know: it would accept the
    /// signatures and the revoked certificates the options forbid. A later one that does not know them refuses them
    /// itself.
    /// </summary>
    internal static void RequireTlsChecks()
    {
        EnsureLoaded();
        if (!NativeLibrary.TryGetExport(_handle, "kmip_client_set_request_hook", out _))
        {
            throw new NotSupportedException(
                "the KMIPKit library is older than the options SignatureAlgorithms, CrlFile, CrlPem and CaFiles, and "
                + "would ignore them: use kmipkit_c 1.5.0 or later");
        }
    }

    /// <summary>
    /// Fails if the library is from before the request hook and the groups of TLS: it would pass over those
    /// options without a word, and a request the program forbids would be sent.
    /// </summary>
    internal static void RequireRequestHook()
    {
        EnsureLoaded();
        if (!NativeLibrary.TryGetExport(_handle, "kmip_client_set_request_hook", out _))
        {
            throw new NotSupportedException(
                "the KMIPKit library is older than the options RequestHook and Groups, and would ignore them: "
                + "use a newer release of kmipkit_c");
        }
    }

    /// <summary>Fails if the library is from before 1.2.0, which passes over what it does not know.</summary>
    internal static void RequireClientCorrelationValue()
    {
        if (!Has("kmip_connection_close"))
        {
            throw new NotSupportedException(
                "the KMIPKit library is older than ClientCorrelationValue, and would not send it: "
                + "use kmipkit_c 1.2.0 or later");
        }
    }

    /// <summary>
    /// Fails if the library is from before 1.2.0: a listener would accept the TLS its options forbid, without a word.
    /// </summary>
    internal static void RequireListenerSettings()
    {
        EnsureLoaded();
        // It came with those options.
        if (!NativeLibrary.TryGetExport(_handle, "kmip_connection_close", out _))
        {
            throw new NotSupportedException(
                "the KMIPKit library is older than the options MessageTimeout, MinimumTlsVersion, CipherList and "
                + "CipherSuites of a listener, and would ignore them: use kmipkit_c 1.2.0 or later");
        }
    }

    /// <summary>
    /// The number of the encoding of a transport of the program. Fails if the library is from before 1.4.0 and it is
    /// not TTLV: it would give the transport TTLV, without a word.
    /// </summary>
    internal static uint EncodingOfTransport(Encoding encoding)
    {
        if (encoding != Encoding.Ttlv)
        {
            Needs140("give the transport TTLV, not its Encoding");
        }
        return (uint)encoding;
    }

    /// <summary>
    /// Fails if the library is from before 1.5.0, which <paramref name="would"/> do something else without a word.
    /// </summary>
    internal static void Needs150(string would)
    {
        // It came with that release.
        if (!Has("kmip_connection_receive"))
        {
            throw new NotSupportedException(
                $"the KMIPKit library is older than 1.5.0 and would {would}: use kmipkit_c 1.5.0 or later");
        }
    }

    /// <summary>
    /// Fails if the library is from before 1.4.0, which <paramref name="would"/> do something else without a word.
    /// </summary>
    internal static void Needs140(string would)
    {
        // It came with that release.
        if (!Has("kmip_error_get_values"))
        {
            throw new NotSupportedException(
                $"the KMIPKit library is older than 1.4.0 and would {would}: use kmipkit_c 1.4.0 or later");
        }
    }

    /// <summary>Whether the library has <paramref name="function"/>: an older one may lack it.</summary>
    internal static bool Has(string function)
    {
        EnsureLoaded();
        return NativeLibrary.TryGetExport(_handle, function, out _);
    }

    /// <summary>Fails if the library lacks <paramref name="function"/>, added in <paramref name="since"/>.</summary>
    internal static void Require(string function, string since)
    {
        EnsureLoaded();
        if (!NativeLibrary.TryGetExport(_handle, function, out _))
        {
            throw new NotSupportedException(
                $"the KMIPKit library is older than {since} and has no function {function}: use a newer release");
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
            if (NativeLibrary.TryLoad(candidate, out var loaded))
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
            if (NativeLibrary.TryLoad(Native.LibraryName, typeof(Native).Assembly, null, out var sys)
                && Accept(sys, Native.LibraryName, Native.LibraryName, strict: false, problems))
            {
                return sys;
            }
            nint inside = LoadInside(Native.LibraryName, forced, problems, out string path);
            if (inside != 0 && Accept(inside, path, Native.LibraryName + " of the package", strict: true, problems))
            {
                return inside;
            }
        }
        throw new DllNotFoundException(
            "the KMIPKit C library (kmipkit_c) cannot be loaded; build it with "
            + "`cargo build -p kmipkit-ffi` and set " + EnvironmentVariable
            + " or call Kmip.LoadLibrary(path). Tried: " + string.Join("; ", problems));
    }

    /// <summary>The environment variable that forces one flavour of the libraries the packages carry.</summary>
    internal const string OpenSslVariable = "KMIPKIT_OPENSSL";

    /// <summary>The flavour the libraries the packages carry took: the next ones take it too.</summary>
    internal static string? Flavour { get; private set; }

    /// <summary>The flavour <see cref="OpenSslVariable"/> forces (<c>system</c>, <c>bundled</c>), or null.</summary>
    internal static string? ForcedOpenSsl(string? value = null)
    {
        value ??= Environment.GetEnvironmentVariable(OpenSslVariable);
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
        var directories = new List<string>
        {
            AppContext.BaseDirectory,
            Path.Combine(AppContext.BaseDirectory, "runtimes", RuntimeRid(), "native"),
        };
        if (AppContext.GetData("NATIVE_DLL_SEARCH_DIRECTORIES") is string searched)
        {
            directories.AddRange(searched.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries));
        }
        foreach (string flavour in flavours)
        {
            string file = NativeFileName(name + "-" + flavour);
            string? path = directories.Select(directory => Path.Combine(directory, file)).FirstOrDefault(File.Exists);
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
                if (found != Abi.AbiVersion)
                {
                    problem = $"{source}: KMIPKit C library has ABI version {found}, "
                        + $"but this C# binding was generated for ABI version {Abi.AbiVersion}";
                }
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
        return true;
    }

    /// <summary>
    /// Whether the program or the environment says which file it is: then no other is tried, nor the system's.
    /// </summary>
    internal static bool IsNamed(string? explicitPath, string variable = EnvironmentVariable) =>
        !string.IsNullOrEmpty(explicitPath) || !string.IsNullOrEmpty(Environment.GetEnvironmentVariable(variable));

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
        var fromEnv = Environment.GetEnvironmentVariable(variable);
        if (!string.IsNullOrEmpty(fromEnv))
        {
            yield return fromEnv;
            yield break;
        }
        string file = NativeFileName(name);
        string baseDir = AppContext.BaseDirectory;
        yield return Path.Combine(baseDir, file);
        string rid = RuntimeRid();
        yield return Path.Combine(baseDir, "runtimes", rid, "native", file);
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
