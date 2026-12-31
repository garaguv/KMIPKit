#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>What every example shares: where the server is, and what to do when a call fails. Not an example itself.</summary>
/// <remarks>
/// The server is named with environment variables, so that the examples run against any KMIP server without editing them:
/// <code>
/// KMIP_HOST              Host name of the server.            localhost
/// KMIP_PORT              Port.                               5696
/// KMIP_CA                PEM file with the authority that    the system's
///                        signed the server's certificate.
/// KMIP_CERT, KMIP_KEY    PEM files with the client           none
///                        certificate and its key.
/// KMIP_PROFILE           The product and version of the      none
///                        server, if the library has a
///                        profile for it: "Cosmian KMS
///                        5.30.0".
/// KMIP_CONNECTION        "per-request" opens a connection    one that
///                        for each request, for a server      stays open
///                        that closes it after each answer.
/// KMIP_TRACE             Set to anything to print every      off
///                        message exchanged.
/// </code>
/// </remarks>
internal static class Common
{
    /// <summary>A variable of the environment, or null if it is not set or is empty.</summary>
    internal static string? Variable(string name)
    {
        string? value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrEmpty(value) ? null : value;
    }

    /// <summary>The trace function of KMIP_TRACE: every event, as text, to stderr.</summary>
    internal static void Trace(Event ev)
    {
        if (!string.IsNullOrEmpty(ev.Text))
        {
            Console.Error.WriteLine(ev.Text);
        }
    }

    /// <summary>How to connect to the server the environment names. Connect.cs does the same step by step.</summary>
    internal static ClientOptions Options()
    {
        var opts = new ClientOptions(Variable("KMIP_HOST") ?? "localhost");
        string? ca = Variable("KMIP_CA");
        if (ca is not null) opts.WithCaFile(ca);
        string? cert = Variable("KMIP_CERT");
        string? key = Variable("KMIP_KEY");
        if (cert is not null && key is not null) opts.WithCertificateFile(cert).WithKeyFile(key);
        string? port = Variable("KMIP_PORT");
        if (port is not null) opts.WithPort(ParsePort(port));
        switch (Variable("KMIP_CONNECTION"))
        {
            case null or "persistent":
                break;
            case "per-request":
                opts.WithConnection(ConnectionMode.PerRequest);
                break;
            case var other:
                Console.Error.WriteLine($"KMIP_CONNECTION is persistent or per-request, not {other}");
                Environment.Exit(2);
                break;
        }
        if (Variable("KMIP_TRACE") is not null) opts.WithTrace(Trace);
        return opts.WithProfile(SelectedProfile());
    }

    /// <summary><see cref="Options"/> without a profile, whatever KMIP_PROFILE says: standard KMIP.</summary>
    internal static ClientOptions StandardOptions() => Options().WithProfile(null);

    /// <summary>The profile KMIP_PROFILE names, or null if it is not set. A profile the library does not have is a
    /// <see cref="KmipException"/> that says why.</summary>
    internal static Profile? SelectedProfile()
    {
        string? named = Variable("KMIP_PROFILE");
        if (named is null) return null;
        int space = named.LastIndexOf(' ');
        if (space <= 0)
        {
            throw new KmipLibraryException(ErrorKind.InvalidArgument, $"KMIP_PROFILE must be '<Product> <Version>': {named}");
        }
        return Profile.Find(named[..space], named[(space + 1)..]);
    }

    internal static int ParsePort(string text)
    {
        if (int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int port) && port is > 0 and <= 65535)
        {
            return port;
        }
        Console.Error.WriteLine($"KMIP_PORT is not a port number: {text}");
        Environment.Exit(2);
        return 0;
    }

    /// <summary>The name the specification gives to a value of the enumeration that the tag holds ("Create" for
    /// Tag.Operation and Operation.Create), or "?" for a value the standard does not define (a vendor's own).</summary>
    internal static string NameOf(uint tag, uint value) => Kmip.ValueName(tag, value) ?? "?";

    /// <summary>The names of the values of a list, separated by commas.</summary>
    internal static string Names(uint tag, IReadOnlyList<uint>? values)
    {
        if (values is null || values.Count == 0) return string.Empty;
        var list = new List<string>(values.Count);
        foreach (uint v in values) list.Add(NameOf(tag, v));
        return string.Join(", ", list);
    }

    /// <summary>Says why a call failed: the kind of error, what happened, what the server gave as its reason if it was the
    /// server that refused, and, when the library knows, what may fix it. Gives the exit code.</summary>
    internal static int Report(KmipException error)
    {
        Console.Error.WriteLine($"error ({error.Kind}): {error.Message}");
        if (error.ResultReason != 0)
        {
            Console.Error.WriteLine($"result reason: {NameOf(Tag.ResultReason, error.ResultReason)}");
        }
        if (error.Hint is not null)
        {
            Console.Error.WriteLine($"hint: {error.Hint}");
        }
        return 1;
    }

    /// <summary>Connects and runs an example, reporting its error if it fails; the exit code.</summary>
    internal static int Run(Action<Client> example)
    {
        try
        {
            using var client = Client.Connect(Options());
            example(client);
            return 0;
        }
        catch (KmipException ex)
        {
            return Report(ex);
        }
        catch (InvalidOperationException ex)
        {
            // The server answered, and not with what the example asked.
            Console.Error.WriteLine($"error: {ex.Message}");
            return 1;
        }
    }

    /// <summary>A name no other run of the examples uses.</summary>
    internal static string UniqueName(string what) => $"kmipkit-example-{what}-{Environment.ProcessId}";

    /// <summary>Why an object is revoked: the <em>Revocation Reason</em> structure. The examples always give the same
    /// code.</summary>
    internal static Item RevocationReason(string? message = null) =>
        Structures.RevocationReason(RevocationReasonCode.CessationOfOperation, message);

    /// <summary>Creates an AES key of 256 bits called <paramref name="name"/> that may do what <paramref name="usage"/> says
    /// (CryptographicUsageMask), and gives its identifier. KeyLifecycle.cs does the same step by step.</summary>
    internal static Id CreateAesKey(Client client, string name, uint usage) =>
        client.CreateAesKey(256, KeyPurpose.Encrypt).WithName(name).WithUsage(usage).Send().UniqueIdentifier!;

    /// <summary>Removes an object from the server whatever state it is in, so that an example leaves nothing behind:
    /// <c>client.Retire</c> revokes it if it is Active, then destroys it. KeyLifecycle.cs shows it too. If the server refuses
    /// that, it is asked again without a reason, which KMIP 3.0 lets a Deactivate leave out. Null is accepted: an object that
    /// was never created.</summary>
    internal static void Remove(Client client, Id? id)
    {
        if (id is null) return;
        try
        {
            client.Retire(id, RevocationReason()).Send();
        }
        catch (KmipException ex)
        {
            try { client.Deactivate(id).Send(); }
            catch (KmipException) { /* It may be out of use already: Destroy says it. */ }
            try { client.Destroy(id).Send(); }
            catch (KmipException) { Console.Error.WriteLine($"could not destroy {id}: {ex.Message}"); }
        }
    }
}
