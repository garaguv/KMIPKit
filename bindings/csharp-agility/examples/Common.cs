#nullable enable

using System;
using System.Collections.Concurrent;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using KmipKit.Spec;

namespace KmipKit.Agility.Examples;

/// <summary>
/// What the examples share: how to connect to the server the environment names, as the examples of the core do
/// (KMIP_HOST, KMIP_PORT, KMIP_CA, KMIP_CERT, KMIP_KEY), a unique name, how to leave nothing behind, and the central server
/// of the examples that have one.
/// </summary>
internal static class Common
{
    /// <summary>A variable of the environment, or null if it is not set or is empty.</summary>
    internal static string? Variable(string name)
    {
        string? value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrEmpty(value) ? null : value;
    }

    /// <summary>A variable that must be set; the program ends if it is not.</summary>
    internal static string Required(string name)
    {
        if (Variable(name) is { } value)
        {
            return value;
        }
        Console.Error.WriteLine($"error: {name} is not set");
        Environment.Exit(1);
        return string.Empty;
    }

    /// <summary>The port KMIP_PORT says; 5696 if it is not set.</summary>
    internal static ushort Port() =>
        Variable("KMIP_PORT") is { } port ? ushort.Parse(port, CultureInfo.InvariantCulture) : (ushort)5696;

    /// <summary>How to connect to the server the environment names.</summary>
    internal static ClientOptions Options()
    {
        ClientOptions options = new ClientOptions(Variable("KMIP_HOST") ?? "localhost").WithPort(Port());
        if (Variable("KMIP_CA") is { } ca)
        {
            options.WithCaFile(ca);
        }
        if (Variable("KMIP_CERT") is { } certificate && Variable("KMIP_KEY") is { } key)
        {
            options.WithCertificateFile(certificate).WithKeyFile(key);
        }
        return options;
    }

    /// <summary>
    /// <paramref name="text"/> with its control and format characters escaped: text of another program or of a KMS may
    /// hold anything, and it goes to a terminal.
    /// </summary>
    internal static string Escaped(string? text) => string.Concat((text ?? string.Empty).EnumerateRunes().Select(rune =>
        Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.PrivateUse
            or UnicodeCategory.OtherNotAssigned or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
            ? $"\\u{{{rune.Value:x}}}"
            : rune.ToString()));

    /// <summary>A name no other run of the example has.</summary>
    internal static string UniqueName(string what) => $"kmipkit-example-{what}-{Environment.ProcessId}";

    /// <summary>A symmetric key of <paramref name="algorithm"/>, written by the program, not by a recipe.</summary>
    internal static CreateRequest SymmetricKey(uint algorithm, int length) => new()
    {
        ObjectType = ObjectType.SymmetricKey,
        Attributes = new Attributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, algorithm)
            .AddInteger(Tag.CryptographicLength, length),
    };

    /// <summary>
    /// Puts a new version in the folder as a whole: written apart, then renamed over the old one. Windows refuses that while
    /// someone reads the old one, as a central server does every second: it is tried again for a second.
    /// </summary>
    internal static void Write(string folder, string text, string file = "payments.yaml")
    {
        string temporary = Path.Combine(folder, $".{file}.new");
        File.WriteAllText(temporary, text);
        for (int tries = 0; ; tries++)
        {
            try
            {
                File.Move(temporary, Path.Combine(folder, file), overwrite: true);
                return;
            }
            catch (Exception inUse) when ((inUse is IOException or UnauthorizedAccessException) && tries < 100)
            {
                Thread.Sleep(10);
            }
        }
    }

    /// <summary>The sample policy: the examples run from the root of the repository.</summary>
    internal static string Sample() => File.ReadAllText("docs/agility/samples/payments.yaml");

    /// <summary>
    /// Runs <paramref name="example"/> with a new folder, removed after; a real central server is given one.
    /// </summary>
    internal static int InFolder(string name, Func<string, int> example)
    {
        DirectoryInfo folder = Directory.CreateTempSubdirectory("kmipkit-example-" + name);
        try
        {
            return example(folder.FullName);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>
    /// A central server of <paramref name="folder"/> on a free port, which reads it five times a second. Its certificate,
    /// for localhost, is that of CENTRAL_CERT and CENTRAL_KEY; it asks the programs for one signed by the authority of
    /// KMIP_CA.
    /// </summary>
    internal static CentralServer Central(string folder) => CentralServer.Start(new CentralOptions(
        folder, Required("CENTRAL_CERT"), Required("CENTRAL_KEY"), Required("KMIP_CA"))
    {
        Address = "127.0.0.1:0",
        Every = TimeSpan.FromMilliseconds(200),
    });

    /// <summary>
    /// What the program reads its policies from: <paramref name="central"/>, with the certificate of KMIP_CERT.
    /// </summary>
    internal static Source CentralSource(CentralServer central) => Source.Central(new ServerConnection("localhost")
    {
        Port = central.Port,
        CaFile = Required("KMIP_CA"),
        CertificateFile = Required("KMIP_CERT"),
        KeyFile = Required("KMIP_KEY"),
    });

    /// <summary>Waits until the program listens to the server.</summary>
    internal static void WaitListening(CentralServer central)
    {
        for (int tries = 0; tries < 100; tries++)
        {
            if (central.Status().Contains("\"connected\": true"))
            {
                return;
            }
            Thread.Sleep(100);
        }
        throw new InvalidOperationException("the program does not listen");
    }

    /// <summary>Waits for the next change the store tells, which must be of <paramref name="kind"/>.</summary>
    internal static Change Expect(BlockingCollection<Change> changes, ChangeKind kind)
    {
        changes.TryTake(out Change? change, TimeSpan.FromSeconds(10));
        return change?.Kind == kind
            ? change
            : throw new InvalidOperationException($"expected {kind}, and the store told {change?.ToString() ?? "nothing"}");
    }

    /// <summary>Removes an object from the server whatever state it is in.</summary>
    internal static void Retire(Client client, string identifier)
    {
        try
        {
            client.Retire(identifier, Structures.RevocationReason(RevocationReasonCode.CessationOfOperation)).Send();
        }
        catch (KmipException error)
        {
            Console.Error.WriteLine($"could not destroy {identifier}: {error.Message}");
        }
    }
}
