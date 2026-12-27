#nullable enable

using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;

namespace KmipKit.Agility;

/// <summary>
/// The C library of kmipkit-agility (<c>kmipkit_agility_c</c>, header <c>kmipkit_agility.h</c>) and its functions.
/// It is looked for as the core's, with a variable of its own.
/// </summary>
internal static unsafe partial class AgilityNative
{
    internal const string LibraryName = "kmipkit_agility_c";

    /// <summary>The environment variable that names the file of the library.</summary>
    internal const string EnvironmentVariable = "KMIPKIT_AGILITY_LIBRARY";

    /// <summary>The binary interface this package is written for: <c>KMIP_AGILITY_ABI_VERSION</c>.</summary>
    internal const uint Abi = 1;

    // PublicationOnly: a failure is not kept, and the next call looks again.
    private static readonly Lazy<nint> Loaded = new(Load, LazyThreadSafetyMode.PublicationOnly);

    static AgilityNative()
    {
        NativeLibrary.SetDllImportResolver(
            typeof(AgilityNative).Assembly,
            (name, _, _) => name == LibraryName ? Loaded.Value : 0);
    }

    /// <summary>
    /// Fails if the library is from before 1.1.0: a central server would accept the TLS its options forbid, without a
    /// word.
    /// </summary>
    internal static void RequireCentralSettings()
    {
        // It came with those options.
        if (!NativeLibrary.TryGetExport(Loaded.Value, "kmip_agility_inventory_export", out _))
        {
            throw new NotSupportedException(
                "the kmipkit_agility_c library is older than the options MessageTimeout, MinimumTlsVersion, CipherList "
                + "and CipherSuites of a central server, and would ignore them: use kmipkit_agility_c 1.1.0 or later");
        }
    }

    /// <summary>
    /// Fails if the library is from before 1.1.0, which passes over what it does not know: a central server would
    /// start without the authorities, or the passphrase, it was given. A later one refuses them itself.
    /// </summary>
    internal static void RequireCentralInMemory()
    {
        if (!NativeLibrary.TryGetExport(Loaded.Value, "kmip_agility_inventory_export", out _))
        {
            throw new NotSupportedException(
                "the kmipkit_agility_c library is older than the options CertificatePem, KeyPem, Pkcs12, "
                + "Pkcs12Password, KeyPassphrase and CaPem of a central server, and would ignore them: use "
                + "kmipkit_agility_c 1.3.0 or later");
        }
    }

    /// <summary>Fails if the library is from before 1.2.0: it has no certificates.</summary>
    internal static void RequireCertificates() => RequireCertificates(Loaded.Value);

    internal static void RequireCertificates(nint library)
    {
        if (!NativeLibrary.TryGetExport(library, "kmip_agility_certificates_start", out _))
        {
            throw new NotSupportedException(
                "the certificates need kmipkit_agility_c 1.2.0 or later, and the library loaded is older");
        }
    }

    /// <summary>Fails if the library does not have <paramref name="function"/>, which came with 1.3.0.</summary>
    internal static void RequireFrom130(string function) => RequireFrom130(Loaded.Value, function);

    internal static void RequireFrom130(nint library, string function)
    {
        if (!NativeLibrary.TryGetExport(library, function, out _))
        {
            throw new NotSupportedException(
                $"the kmipkit_agility_c library is older than 1.3.0 and has no function {function}: use 1.3.0 or later");
        }
    }

    /// <summary>
    /// The kind of an identifier for the library: 1, KMIP_ID_REFERENCE, if it is a <paramref name="reference"/>, which a
    /// library from before 1.3.0 would take for an identifier.
    /// </summary>
    internal static uint Kind(bool reference)
    {
        if (reference)
        {
            // It came with them.
            RequireFrom130("kmip_agility_status_has_trouble");
        }
        return reference ? 1u : 0;
    }

    /// <summary>
    /// Whether <paramref name="id"/> is a reference; one that is neither it nor what a server returned is refused.
    /// </summary>
    internal static bool IsReference(Id id, [CallerArgumentExpression(nameof(id))] string name = "")
    {
        ArgumentNullException.ThrowIfNull(id, name);
        return id.Kind switch
        {
            IdKind.Reference => true,
            IdKind.Text => false,
            _ => throw new ArgumentException($"it is an identifier or a reference, not {id}", name),
        };
    }

    /// <summary>Fails if the library is from before 1.3.0: it has no inventory without policies, nor a CBOM with
    /// certificates.</summary>
    internal static void RequireInventory() => RequireInventory(Loaded.Value);

    internal static void RequireInventory(nint library)
    {
        if (!NativeLibrary.TryGetExport(library, "kmip_agility_inventory_start", out _))
        {
            throw new NotSupportedException(
                "an inventory without policies, and a CBOM with certificates, need kmipkit_agility_c 1.3.0 or later, and "
                + "the library loaded is older");
        }
    }

    /// <summary>Fails if the library is from before 1.5.0: it does not ask for a connection.</summary>
    internal static void RequireConnecting() => RequireConnecting(Loaded.Value);

    internal static void RequireConnecting(nint library)
    {
        if (!NativeLibrary.TryGetExport(library, "kmip_agility_connecting_use", out _))
        {
            throw new NotSupportedException(
                "a function that gives the connection needs kmipkit_agility_c 1.5.0 or later, and the library loaded is "
                + "older");
        }
    }

    private static nint Load()
    {
        string? forced = Library.ForcedOpenSsl();
        bool named = Library.IsNamed(null, EnvironmentVariable);
        var tried = new List<string>();
        foreach (string candidate in Library.Candidates(null, EnvironmentVariable, LibraryName))
        {
            if (NativeLibrary.TryLoad(candidate, out nint found))
            {
                // One the environment names must be right; one found may give way to the package's own.
                if (Accepted(found, candidate, strict: named, tried))
                {
                    return found;
                }
                continue;
            }
            tried.Add(candidate);
        }
        if (!named)
        {
            if (NativeLibrary.TryLoad(LibraryName, typeof(AgilityNative).Assembly, null, out nint system)
                && Accepted(system, LibraryName, strict: false, tried))
            {
                return system;
            }
            try
            {
                // The core's first: the libraries the packages carry take the same OpenSSL.
                Library.EnsureLoaded();
            }
            catch (Exception)
            {
                // Its failure is told when it is used.
            }
            nint inside = Library.LoadInside(LibraryName, forced, tried);
            if (inside != 0 && Accepted(inside, LibraryName + " of the package", strict: true, tried))
            {
                return inside;
            }
        }
        throw new DllNotFoundException(
            "the C library of kmipkit-agility (kmipkit_agility_c) cannot be loaded; build it with "
            + "`cargo build -p kmipkit-agility-ffi` and set " + EnvironmentVariable
            + " (docs/csharp/agility.md). Tried: " + string.Join("; ", tried));
    }

    /// <summary>
    /// Whether <paramref name="loaded"/> is of the binary interface of the package; if not, frees it and,
    /// when <paramref name="strict"/>, throws, or else notes why in <paramref name="tried"/>.
    /// </summary>
    private static bool Accepted(nint loaded, string source, bool strict, List<string> tried)
    {
        string? problem = NativeLibrary.TryGetExport(loaded, "kmip_agility_abi_version", out nint function)
            ? AbiProblem(((delegate* unmanaged[Cdecl]<uint>)function)())
            : "is not a kmipkit-agility library this package can use: it has no kmip_agility_abi_version";
        if (problem is null)
        {
            return true;
        }
        NativeLibrary.Free(loaded);
        if (strict)
        {
            throw new InvalidOperationException($"{source} {problem}");
        }
        tried.Add($"{source} {problem}");
        return false;
    }

    /// <summary>Why a library of ABI <paramref name="found"/> cannot be used, or null if it can.</summary>
    internal static string? AbiProblem(uint found) => found == Abi
        ? null
        : $"has ABI {found} of the kmipkit-agility library, and this package needs ABI {Abi}: "
            + $"use a release of kmipkit_agility_c with ABI {Abi} (docs/releases.md)";

    // ---- what it lends

    /// <summary>
    /// The structure the library lent at <paramref name="pointer"/>, whose size says how much of it there is: the
    /// fields an older library does not have are 0.
    /// </summary>
    internal static T Lent<T>(nint pointer) where T : unmanaged
    {
        T copy = default;
        Buffer.MemoryCopy((void*)pointer, &copy, sizeof(T), Math.Min((long)*(nuint*)pointer, sizeof(T)));
        return copy;
    }

    /// <summary>The text the library gave at <paramref name="text"/>, which is then freed.</summary>
    internal static string Owned(nint text)
    {
        try
        {
            return NativeRead.Text(text) ?? string.Empty;
        }
        finally
        {
            kmip_agility_string_free(text);
        }
    }

    /// <summary>The texts of a kmip_agility_strings, which is then freed.</summary>
    internal static IReadOnlyList<string> Strings(nint strings)
    {
        try
        {
            var texts = new string[checked((int)kmip_agility_strings_count(strings))];
            for (int index = 0; index < texts.Length; index++)
            {
                texts[index] = NativeRead.Text(kmip_agility_strings_at(strings, (nuint)index))!;
            }
            return Array.AsReadOnly(texts);
        }
        finally
        {
            kmip_agility_strings_free(strings);
        }
    }

    // ---- the listeners

    internal static nint FindingPtr => (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&OnFinding;

    internal static nint ChangePtr => (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&OnChange;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnFinding(nint user, nint finding) =>
        Tell("a listener of findings failed; the request goes on",
            () => (Upcalls.Get(user) as Action<Finding>)?.Invoke(Finding.Read(finding)));

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnChange(nint user, nint change) =>
        Tell("a listener of changes failed; the store goes on",
            () => (Upcalls.Get(user) as Action<Change>)?.Invoke(Change.Read(change)));

    internal static nint ConnectPtr => (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&OnConnect;

    /// <summary>The library is about to connect. With no answer it does not.</summary>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnConnect(nint user, nint connecting) =>
        Tell("a function that gives a connection failed, and so did saying why",
            () => (Upcalls.Get(user) as Action<nint>)?.Invoke(connecting));

    /// <summary>Runs a listener. What it throws does not cross into the library: it is traced, as <paramref
    /// name="failed"/>.</summary>
    private static void Tell(string failed, Action listener) => Upcalls.Guarded(() =>
    {
        try
        {
            listener();
        }
        catch (Exception failure)
        {
            System.Diagnostics.Trace.WriteLine($"[Error] KmipKit.Agility: {failed}: {failure}");
        }
    });

    // ---- the functions

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_abi_version();

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_error_status(nint error);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_error_message(nint error);

    [LibraryImport(LibraryName)]
    internal static partial nuint kmip_agility_error_line(nint error);

    [LibraryImport(LibraryName)]
    internal static partial nuint kmip_agility_error_column(nint error);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_error_key(nint error);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_error_named(nint error);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_error_replaced(nint error, nuint index);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_error_waiting(nint error, nuint index);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_error_named_kind(nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_error_replaced_kind(nint error, nuint index);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_error_waiting_kind(nint error, nuint index);

    /// <summary>Whether the library has those three: from 1.5.0 on.</summary>
    internal static readonly Lazy<bool> SaysKinds =
        new(() => NativeLibrary.TryGetExport(Loaded.Value, "kmip_agility_error_named_kind", out _));

    /// <summary>
    /// The identifier <paramref name="text"/>, of the kind of number <paramref name="kind"/> (KMIP_ID_*); null for null.
    /// </summary>
    internal static Id? Named(string? text, uint kind) => text is null ? null : (IdKind)kind switch
    {
        IdKind.Reference => Id.Reference(text),
        IdKind.Name => Id.Name(text),
        _ => Id.Of(text),
    };

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_error_check(nint error, nuint index);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_error_check_why(nint error, nuint index);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_error_free(nint error);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_string_free(nint text);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_policy_from_yaml(nint text, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_policy_from_file(nint path, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_policy_from_signed_yaml(nint text, nint keys, nuint count, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_policy_name(SafeHandle policy);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_policy_version(SafeHandle policy);

    [LibraryImport(LibraryName)]
    internal static partial ulong kmip_agility_policy_serial(SafeHandle policy);

    [LibraryImport(LibraryName)]
    [return: MarshalAs(UnmanagedType.U1)]
    internal static partial bool kmip_agility_policy_deprecated(SafeHandle policy);

    [LibraryImport(LibraryName)]
    internal static partial nuint kmip_agility_policy_recipe_count(SafeHandle policy);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_policy_recipe_name(SafeHandle policy, nuint index);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_policy_recipe(SafeHandle policy, nint recipe, nint made, out ulong rotateEvery, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_policy_under(SafeHandle policy, SafeHandle floor, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_policy_clone(nint policy);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_policy_free(nint policy);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_signing_key_from_pem(nint pem, nuint len, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_inventory_export(nint inventory, uint format, out nint written, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_inventory_cbom(nint inventory, nint certificates, out nint written, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_signing_key_sign(SafeHandle key, nint text, out nint signedText, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_signing_key_sign_with(SafeHandle key, nint text, nint digest, out nint signedText, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_signing_key_free(nint key);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_trusted_key_from_pem(nint pem, nuint len, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_trusted_key_free(nint key);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_guard_new(SafeHandle policy, uint mode, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_guard_free(nint guard);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_guard_set_policy(SafeHandle guard, SafeHandle policy, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_guard_set_mode(SafeHandle guard, uint mode, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_guard_mode(SafeHandle guard);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_guard_set_tag(SafeHandle guard, uint tag, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_guard_tag(SafeHandle guard);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_guard_policies(SafeHandle guard, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_guard_on_finding(SafeHandle guard, nint listener, nint user, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_guard_decide(SafeHandle guard, nint message, nuint len, nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_decision_free(nint decision);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_guard_key_request(SafeHandle guard, nint recipe, nint name, uint version, nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_key_request_free(nint request);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_step_free(nint step);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_guard_start(SafeHandle guard, nint task, uint version, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_inventory_start(uint pageSize, uint version, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_certificates_start(ulong withinSeconds, uint pageSize, uint version, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_renewal_start(nint renewal, uint version, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_steps_answer(nint steps, nint payload, nuint payloadLen, nint failure, [MarshalAs(UnmanagedType.U1)] bool connectionLost);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_steps_next(nint steps, nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_steps_free(nint steps);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_profile_load_file(nint path, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_profile_load_text(nint text, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_source_folder(nint path, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_source_kmip(nint connection, nint names, nuint count, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_connecting_use(nint connecting, nint connection, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_connecting_fail(nint connecting, nint reason, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_source_central(nint connection, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_source_free(nint source);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_store_new(nint source, nint options, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_store_free(nint store);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_store_guard(SafeHandle store, uint mode, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_store_policies(SafeHandle store, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial nuint kmip_agility_stored_count(nint stored);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_stored_policy(nint stored, nuint index);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_stored_fingerprint(nint stored, nuint index);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_stored_free(nint stored);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_policy_report(SafeHandle policy, uint version, nint payload, nuint len, out nint json, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_store_check_with(SafeHandle store, nint name, nint connection, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_store_refresh(SafeHandle store, out nint changes, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial nuint kmip_agility_changes_count(nint changes);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_changes_at(nint changes, nuint index);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_changes_free(nint changes);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_store_on_change(SafeHandle store, nint listener, nint user, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial nuint kmip_agility_strings_count(nint strings);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_strings_at(nint strings, nuint index);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_strings_free(nint strings);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_validate(nint folder, nint clientsFile, nint keys, nuint count, nint stateFolder, out nint mistakes, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_deprecate(nint folder, nint name, nint signing, out nint written, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_restore(nint folder, nint name, nint signing, out nint written, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_central_start(nint options, out nint made, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial nint kmip_agility_central_address(SafeHandle central);

    [LibraryImport(LibraryName)]
    internal static partial ushort kmip_agility_central_port(SafeHandle central);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_central_refresh(SafeHandle central, out nint names, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_central_clients(SafeHandle central, out nint json, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_central_policies(
        SafeHandle central, out nint names, out nint identifiers, out nint error);

    [LibraryImport(LibraryName)]
    private static partial uint kmip_agility_step_identifier_kind(nint step);

    private static readonly Lazy<bool> SaysReferences =
        new(() => NativeLibrary.TryGetExport(Loaded.Value, "kmip_agility_step_identifier_kind", out _));

    /// <summary>
    /// The identifier of <paramref name="step"/>, or null; a text with a library from before 1.3.0, which does not say its
    /// kind.
    /// </summary>
    internal static unsafe Id? Named(in KmipAgilityStep step)
    {
        fixed (KmipAgilityStep* at = &step)
        {
            return Named(
                NativeRead.Text(step.UniqueIdentifier),
                SaysReferences.Value ? kmip_agility_step_identifier_kind((nint)at) : 0);
        }
    }

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_status_has_trouble(nint json, out byte trouble, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_central_status(SafeHandle central, out nint json, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_central_check(SafeHandle central, nint policy, nint cn, ulong waitMs, out nint json, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial uint kmip_agility_check_with_server(nint stateFolder, nint policy, nint cn, ulong waitMs, out nint json, out nint error);

    [LibraryImport(LibraryName)]
    internal static partial void kmip_agility_central_free(nint central);
}

// ---- the structures of the header, an array of two as two fields

[StructLayout(LayoutKind.Sequential)]
internal struct KmipAgilityFinding
{
    public nuint Size;
    public nint Policy;
    public nint Rule;
    public uint Kind;
    public uint Operation;
    public nint Message;
    public byte Enforced;
}

[StructLayout(LayoutKind.Sequential)]
internal struct KmipAgilityDecision
{
    public nuint Size;
    public uint Verdict;
    public nint Reason;
    public nint Message;
    public nuint MessageLen;
}

[StructLayout(LayoutKind.Sequential)]
internal struct KmipAgilityKeyRequest
{
    public nuint Size;
    public uint Kind;
    public uint ObjectType;
    public nint Attributes;
    public nuint AttributesLen;
    public nint PrivateKeyAttributes;
    public nuint PrivateKeyAttributesLen;
    public nint PublicKeyAttributes;
    public nuint PublicKeyAttributesLen;
}

[StructLayout(LayoutKind.Sequential)]
internal struct KmipAgilityEncrypted
{
    public nuint Size;
    public nint UniqueIdentifier;
    public KmipBytes Data;
    public KmipBytes IvCounterNonce;
    public KmipBytes AuthenticatedEncryptionTag;
    public KmipBytes AuthenticatedEncryptionAdditionalData;
    public KmipBytes CryptographicParameters;
    public uint IdentifierKind;
}

[StructLayout(LayoutKind.Sequential)]
internal struct KmipAgilitySignWith
{
    public nuint Size;
    public nint Recipe;
    public nint Name;
    public KmipBytes CryptographicParameters;
}

[StructLayout(LayoutKind.Sequential)]
internal struct KmipAgilitySignature
{
    public nuint Size;
    public nint PublicKey;
    public KmipBytes Signature;
    public KmipBytes CryptographicParameters;
    public uint PublicKeyKind;
}

[StructLayout(LayoutKind.Sequential)]
internal struct KmipAgilityTask
{
    public nuint Size;
    public uint Kind;
    public uint PageSize;
    public nint Recipe;
    public nint Name;
    public nint Offset;
    public uint Options;
    public nint Encrypted;
    public KmipBytes CryptographicParameters;
    public KmipBytes Data;
    public nint Keys0;
    public nint Keys1;
    public nint Signatures0;
    public nint Signatures1;
}

[StructLayout(LayoutKind.Sequential)]
internal struct KmipAgilityRenewal
{
    public nuint Size;
    public nint Certificate;
    public nint Offset;
    public nint PublicKey;
    public KmipBytes CertificateRequest;
    public KmipBytes Attributes;
    public uint CertificateKind;
    public uint PublicKeyKind;
}

[StructLayout(LayoutKind.Sequential)]
internal struct KmipAgilityStep
{
    public nuint Size;
    public uint Operation;
    public int MaximumItems;
    public int OffsetItems;
    public uint Offset;
    public byte HasOffset;
    public uint Problems;
    public nint UniqueIdentifier;
    public nint PublicKey;
    public nint Items;
    public nuint ItemsLen;
    public nint Json;
    public nint Fields;
    public nuint FieldsLen;
    public byte Ephemeral;
    public nint Next;
    public nint Encrypted;
    public nint Signatures0;
    public nint Signatures1;
    public uint Checks0;
    public uint Checks1;
    public nint CheckWhys0;
    public nint CheckWhys1;
    public nint Owner;
}

[StructLayout(LayoutKind.Sequential)]
internal struct KmipAgilityConnection
{
    public nuint Size;
    public nint Host;
    public ushort Port;
    public nint CaFile;
    public nint CertificateFile;
    public nint KeyFile;
    public uint Version;
    public nint ProfileProduct;
    public nint ProfileVersion;
    public ulong TimeoutMs;
    public nint Options;
    public KmipBytes Credentials;
    public nint Connect;
    public nint ConnectUser;
}

[StructLayout(LayoutKind.Sequential)]
internal struct KmipAgilityStoreOptions
{
    public nuint Size;
    public ulong EveryMs;
    public nint Floor;
    public nint SignedBy;
    public nuint SignedByCount;
    public ulong ReconnectShortestMs;
    public ulong ReconnectLongestMs;
    public nint RememberSerials;
    public uint WhenUnavailable;
}

[StructLayout(LayoutKind.Sequential)]
internal struct KmipAgilityChange
{
    public nuint Size;
    public nint Policy;
    public uint Kind;
    public nint Message;
}

[StructLayout(LayoutKind.Sequential)]
internal struct KmipAgilityCentralOptions
{
    public nuint Size;
    public nint Folder;
    public nint CertificateFile;
    public nint KeyFile;
    public nint CaFile;
    public nint Address;
    public ulong EveryMs;
    public ulong PingMs;
    public nint SignedBy;
    public nuint SignedByCount;
    public nint ClientsFile;
    public nint StateFolder;
    public nuint Handshakes;
    public nuint HandshakesPerAddress;
    public ulong HandshakeTimeoutMs;
    public nuint MaxConnections;
    public nint CipherList;
    public nint CipherSuites;
    public uint MinimumTlsVersion;
    public ulong MessageTimeoutMs;
    public KmipBytes CertificatePem;
    public KmipBytes KeyPem;
    public KmipBytes Pkcs12;
    public nint Pkcs12Password;
    public nint KeyPassphrase;
    public KmipBytes CaPem;
    public long TimeoutMs;
    public long AcceptTimeoutMs;
    public nuint MaxMessageSize;
    public nuint MaxDepth;
}
