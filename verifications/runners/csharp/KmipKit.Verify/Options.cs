#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Text;
using KmipKit;

namespace KmipKit.Verify;

/// <summary>
/// The options of a run: flags on the command line, or the same names in the
/// environment (<c>--tls-port</c> is <c>KMIPKIT_INTEROP_TLS_PORT</c>). A
/// flag wins.
/// </summary>
public static class Options
{
    /// <summary>The name the program gives itself in messages.</summary>
    public const string Program = "kmipkit-verify-csharp";

    /// <summary>
    /// What a run may ask of a machine or of a server: past it, an option is refused
    /// before anything is done.
    /// </summary>
    private const long MaxFileSize = 1 << 30;
    private const long MaxConcurrency = 256;

    /// <summary>One option: its flag, the placeholder of its value (empty for a switch) and what it is for.</summary>
    private sealed record Flag(string Name, string Value, string Help);

    /// <summary>Every option, in the order --help lists them.</summary>
    private static readonly IReadOnlyList<Flag> Flags = [
        new Flag("host", "HOST", "The server. The only option that is required."),
        new Flag("suite", "LIST",
            "What is tried, separated by commas: kmip (the default), post-quantum, agility, data, "
                + "signing, transfer, client, or a part of one (kmip:algorithms). all is every suite but "
                + "load. --list-suites says what each one tries and needs."),
        new Flag("list-suites", "",
            "Print the suites, their parts, what each needs of the server and its options."),
        new Flag("transports", "LIST",
            "How to talk to it, separated by commas: ttlv-tls, ttlv-https, json-https, xml-https. "
                + "Every check runs once over each. Default: ttlv-tls."),
        new Flag("versions", "LIST",
            "The KMIP versions to verify, separated by commas: 2.0, 2.1, 3.0. Default: those of "
                + "them the server lists in Discover Versions."),
        new Flag("tls-port", "PORT", "The port of KMIP over TLS. Default: 5696."),
        new Flag("https-port", "PORT", "The port of KMIP over HTTPS. Default: 5696."),
        new Flag("https-path", "PATH", "The path of KMIP over HTTPS. Default: /kmip."),
        new Flag("ca", "FILE", "The CA certificates the server is verified with (PEM)."),
        new Flag("cert", "FILE", "The client certificate (PEM), with --key."),
        new Flag("key", "FILE", "The client private key (PEM), with --cert."),
        new Flag("pkcs12", "FILE", "The client certificate and key as a PKCS#12 archive."),
        new Flag("pkcs12-password", "TEXT", "The password of the PKCS#12 archive."),
        new Flag("server-name", "NAME", "The name the server certificate is checked against."),
        new Flag("cipher-list", "LIST", "The TLS 1.2 cipher suites, as OpenSSL names them."),
        new Flag("allow-common-name", "", "Take the server certificate by its Common Name, if it has no other name."),
        new Flag("insecure", "", "Do not verify the server certificate."),
        new Flag("ipv6-host", "ADDRESS",
            "An IPv6 address of the server, for the IPv6 check. Default: one --host has."),
        new Flag("connection", "MODE",
            "The connection: persistent (one kept open, the default) or per-request (one for each "
                + "request, for a server that closes it after each answer)."),
        new Flag("timeout", "SECONDS",
            "How long to wait for the server in each read and write. Default: 30."),
        new Flag("username", "TEXT", "A Username and Password credential for every request."),
        new Flag("password", "TEXT", "Its password. Better in the environment than as a flag."),
        new Flag("vendor", "NAME",
            "The product, if KMIPKit knows what it adds to KMIP (cosmian). Its own items are "
                + "written by name in the flexible way, and the suite vendor runs too."),
        new Flag("profile", "FILE",
            "A server profile (docs/profiles/format.md), as kmipkit-probe writes it: the flexible "
                + "way is then its settings, at the newest version it lists, instead of every option "
                + "that adapts to a server."),
        new Flag("claims", "FILE",
            "What the server's documentation says it supports, to compare with what is measured "
                + "(see verifications/vendors for the format)."),
        new Flag("name", "NAME",
            "The name of the report file. Default: the server's name and version from Query."),
        new Flag("output", "DIR", "Where the report is written. Default: the current directory."),
        new Flag("only", "TEXT", "Run only the rows whose name contains this. No report is written."),
        new Flag("server-settings", "",
            "Also try what changes the whole server for a moment, for every client: Set Constraints "
                + "and Set Defaults. What the server says it had is put back after each check, also if the "
                + "check fails; not if the run is stopped (Ctrl-C). Not on a server that others use."),
        new Flag("policy", "PATH",
            "agility: policies of your own, a file or a folder, in place of the program's. Keys are "
                + "made by their recipes."),
        new Flag("policy-signers", "FILE",
            "agility: the public keys (PEM) that sign the policies of --policy."),
        new Flag("issuer", "ID",
            "agility: the certificate of the authority in the server that issues certificates. The "
                + "private key of that authority has to be Active."),
        new Flag("file-size", "BYTES",
            "data: the size of the large file. Default: 5242881, up to 1073741824."),
        new Flag("pkcs11-module", "FILE",
            "signing: the PKCS#11 module of KMIPKit, for the TLS servers that need it."),
        new Flag("cloud-key", "FILE",
            "transfer: the public key of a real cloud (PEM or DER), to wrap with. Default: one made "
                + "here, with which the result is opened and compared."),
        new Flag("to-host", "HOST",
            "transfer: the second server, which gets copies of keys that this program makes, and "
                + "destroys them. KMIP in TTLV over TLS."),
        new Flag("to-port", "PORT", "transfer: its port. Default: 5696."),
        new Flag("to-ca", "FILE", "transfer: the CA certificates it is verified with (PEM)."),
        new Flag("to-cert", "FILE", "transfer: the client certificate for it (PEM), with --to-key."),
        new Flag("to-key", "FILE", "transfer: the client private key for it (PEM), with --to-cert."),
        new Flag("to-profile", "FILE", "transfer: its server profile, as --profile."),
        new Flag("concurrency", "NUMBER",
            "client: how many threads, or calls at once. Default: 8, up to 256."),
        new Flag("listen", "ADDRESS:PORT",
            "client: where to wait for the requests of the server, an address it can reach. The "
                + "certificate shown there is that of --cert."),
        new Flag("verbose", "", "Print the checks that pass too."),
        new Flag("help", "", "Print this."),
    ];

    /// <summary>The value each flag was given on the command line.</summary>
    private static readonly Dictionary<string, string> Given = new(StringComparer.Ordinal);

    private static Flag? FindFlag(string name)
    {
        foreach (Flag flag in Flags)
        {
            if (flag.Name == name)
            {
                return flag;
            }
        }
        return null;
    }

    /// <summary>Reads the command line. Returns null, or what is wrong in it.</summary>
    public static string? Parse(string[] arguments)
    {
        for (int i = 0; i < arguments.Length; i++)
        {
            string argument = arguments[i];
            if (!argument.StartsWith("--", StringComparison.Ordinal))
            {
                return $"{argument}: options start with --";
            }
            string body = argument[2..];
            int equals = body.IndexOf('=');
            string name = equals >= 0 ? body[..equals] : body;
            Flag? flag = FindFlag(name);
            if (flag is null)
            {
                return $"--{name}: no such option";
            }
            string value;
            if (flag.Value.Length == 0)
            {
                if (equals >= 0)
                {
                    return $"--{flag.Name} takes no value";
                }
                value = "yes";
            }
            else if (equals >= 0)
            {
                value = body[(equals + 1)..];
            }
            else if (i + 1 < arguments.Length)
            {
                value = arguments[++i];
            }
            else
            {
                return $"--{flag.Name} needs a value";
            }
            Given[flag.Name] = value;
        }
        string? mode = ValueOf("connection");
        if (mode is not null && mode != "persistent" && mode != "per-request")
        {
            return $"--connection {mode}: persistent or per-request";
        }
        // Whatever is wrong with a port or a switch is said before anything is done.
        foreach (Flag flag in Flags)
        {
            string? value = ValueOf(flag.Name);
            if (flag.Value == "PORT" && !string.IsNullOrEmpty(value) && !IsPort(value))
            {
                return $"--{flag.Name} {value}: a port is a number from 1 to 65535";
            }
            if (flag.Value.Length == 0 && !string.IsNullOrEmpty(value) && SwitchValue(value) is null)
            {
                return $"{Variable(flag.Name)} is \"{value}\": a switch is 1, true, yes or on, or 0, false, no or off";
            }
        }
        foreach (string name in new[] { "suite", "transports", "versions" })
        {
            if (OptionList(name) is { Count: 0 })
            {
                return $"--{name} {ValueOf(name)}: the list is empty";
            }
        }
        string? address = Option("ipv6-host");
        if (address is not null && !IsIpv6(address))
        {
            return $"--ipv6-host {address}: not an IPv6 address";
        }
        try
        {
            CheckSuiteOptions();
        }
        catch (ArgumentException e)
        {
            return e.Message;
        }
        return null;
    }

    /// <summary>Throws with what is wrong with --suite and the options of suites.</summary>
    private static void CheckSuiteOptions()
    {
        _asked = AskedParts();
        foreach (Catalogue.Suite suite in Catalogue.Suites)
        {
            foreach (string name in suite.Options)
            {
                if (Option(name) is not null && !AsksSuite(suite.Key))
                {
                    throw new ArgumentException($"--{name} is only for --suite {suite.Key}");
                }
            }
        }
        foreach ((string name, long most) in new[] { ("file-size", MaxFileSize), ("concurrency", MaxConcurrency) })
        {
            if (Option(name) is string value
                && !(long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long number)
                    && number >= 1 && number <= most))
            {
                throw new ArgumentException($"--{name} {value}: a number from 1 to {most}");
            }
        }
        if (Option("listen") is string listen
            && !(IPEndPoint.TryParse(listen, out IPEndPoint? endpoint) && endpoint.Port != 0))
        {
            throw new ArgumentException($"--listen {listen}: an IP address and a port");
        }
        if (Option("to-port") is string port
            && !ushort.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out _))
        {
            throw new ArgumentException($"--to-port {port}: a port is a number");
        }
        foreach ((string name, string with) in new[]
        {
            ("policy-signers", "policy"), ("to-port", "to-host"), ("to-ca", "to-host"), ("to-cert", "to-host"),
            ("to-key", "to-host"), ("to-profile", "to-host"), ("to-cert", "to-key"), ("to-key", "to-cert"),
        })
        {
            if (Option(name) is not null && Option(with) is null)
            {
                throw new ArgumentException($"--{name} needs --{with}");
            }
        }
    }

    /// <summary>The suites the run asks for, each with its part if it names one (null: all of it).</summary>
    private static List<(string Suite, string? Part)> _asked = [("kmip", null)];

    private static List<(string Suite, string? Part)> AskedParts()
    {
        var asked = new List<(string Suite, string? Part)>();
        bool vendor = Option("vendor") is not null;
        foreach (string name in OptionList("suite") ?? (vendor ? ["kmip", "vendor"] : ["kmip"]))
        {
            if (name == "all")
            {
                asked.AddRange(Catalogue.Suites.Where(suite => suite.Key != "vendor" || vendor)
                    .Select(suite => (suite.Key, (string?)null)));
                continue;
            }
            string[] fields = name.Split(':', 2);
            if (Catalogue.OnlyRust.Contains(fields[0]))
            {
                throw new ArgumentException($"--suite {name}: only the program of Rust has it (verifications/runners/rust)");
            }
            Catalogue.Suite suite = Catalogue.Suites.FirstOrDefault(suite => suite.Key == fields[0])
                ?? throw new ArgumentException($"--suite {name}: it is one of "
                    + string.Join(", ", Catalogue.Suites.Select(suite => suite.Key)) + ", or all");
            if (suite.Key == "vendor" && !vendor)
            {
                throw new ArgumentException($"--suite {name} needs --vendor NAME: "
                    + string.Join(", ", suite.Parts.Select(one => one.Key).Where(one => one != "cases")));
            }
            string? part = fields.Length > 1 ? fields[1] : null;
            if (part is not null && !suite.Parts.Any(one => one.Key == part))
            {
                throw new ArgumentException($"--suite {name}: the parts of {suite.Key} are "
                    + string.Join(", ", suite.Parts.Select(one => one.Key)));
            }
            if (suite.Key == "vendor" && part is not (null or "cases") && !VendorIs(part))
            {
                throw new ArgumentException($"--suite {name} needs --vendor {part}");
            }
            asked.Add((suite.Key, part));
        }
        return asked;
    }

    /// <summary>Whether --vendor names this product, which is a part of the suite vendor.</summary>
    public static bool VendorIs(string product) => Option("vendor") is string vendor
        && Kmip.VendorProduct(vendor)?.StartsWith(product, StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>Whether the run is asked for something of this suite.</summary>
    public static bool AsksSuite(string suite) => _asked.Any(one => one.Suite == suite);

    /// <summary>The suites the run was asked for, in their order.</summary>
    public static IEnumerable<Catalogue.Suite> AskedSuites() =>
        Catalogue.Suites.Where(suite => AsksSuite(suite.Key));

    /// <summary>
    /// Whether a row counts in this suite, in a part that the run asks for. Of the products,
    /// only the one the server is.
    /// </summary>
    public static bool AsksIn(string suite, Catalogue.Table table, string row) =>
        (table.Suite != "vendor" || table.Part == "cases" || VendorIs(table.Part))
        && Catalogue.Places(table, row).Any(place => place.Suite == suite
            && _asked.Any(one => one.Suite == suite && (one.Part is null || one.Part == place.Part)));

    /// <summary>Whether a row counts in some suite the run asks for.</summary>
    public static bool AsksRow(Area area, string row) =>
        Catalogue.Suites.Any(suite => AsksIn(suite.Key, Catalogue.TableOf(area), row));

    /// <summary>
    /// Whether the run is asked for a row: some suite of it is, and --only does not
    /// leave it out.
    /// </summary>
    public static bool Asks(Area area, string row) =>
        (Option("only") is not string only || row.Contains(only, StringComparison.Ordinal)) && AsksRow(area, row);

    /// <summary>A number given in an option, which was checked when they were read.</summary>
    public static long Number(string name, long fallback) =>
        Option(name) is string value ? long.Parse(value, CultureInfo.InvariantCulture) : fallback;

    /// <summary>The text of --list-suites: that of verifications/catalog/suites.txt.</summary>
    public static string SuitesText()
    {
        var text = new StringBuilder("The suites of --suite LIST, separated by commas. SUITE:PART runs one part.\n"
            + "The default is kmip, and vendor too with --vendor. all is every suite but load, and has\n"
            + "vendor only with --vendor.\n");
        foreach (Catalogue.Suite suite in Catalogue.Suites)
        {
            text.Append($"\n{suite.Key}\n  {suite.Tries}\n  Needs of the server: {suite.Needs}.\n");
            if (suite.Options.Count > 0)
            {
                text.Append($"  Options of its own: --{string.Join(" --", suite.Options)}\n");
            }
            foreach ((string part, string tries) in suite.Parts)
            {
                text.Append($"    {part}: {tries}\n");
            }
        }
        return text.ToString();
    }

    /// <summary>
    /// Whether it is an IPv6 address, without looking at the zone of a
    /// link-local one, which is the system's.
    /// </summary>
    private static bool IsIpv6(string address)
    {
        string bare = address.Split('%', 2)[0];
        return !bare.Contains('[') && !bare.Contains('/') && IPAddress.TryParse(bare, out IPAddress? parsed)
            && parsed.AddressFamily == AddressFamily.InterNetworkV6 && !parsed.IsIPv4MappedToIPv6;
    }

    private static bool IsPort(string value) =>
        int.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int port)
        && port >= 1 && port <= 65535;

    /// <summary>What the value of a switch says; null if it says nothing.</summary>
    private static bool? SwitchValue(string value) => value.Trim().ToLowerInvariant() switch
    {
        "1" or "true" or "yes" or "on" => true,
        "0" or "false" or "no" or "off" => false,
        _ => null,
    };

    /// <summary>The variable of the environment of an option.</summary>
    private static string Variable(string name) =>
        "KMIPKIT_INTEROP_" + name.Replace('-', '_').ToUpperInvariant();

    /// <summary>What an option was given, on the command line or in the environment.</summary>
    private static string? ValueOf(string name) =>
        Given.TryGetValue(name, out string? value) ? value : Environment.GetEnvironmentVariable(Variable(name));

    /// <summary>
    /// The value of an option, from its flag or from the environment. Null if
    /// it is not set, is empty, or is a switch that says no.
    /// </summary>
    public static string? Option(string name)
    {
        Flag? flag = FindFlag(name);
        string? value = flag is null ? null : ValueOf(name);
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }
        return flag!.Value.Length == 0 && SwitchValue(value) != true ? null : value;
    }

    /// <summary>The items of an option that is a list separated by commas; null if it is not set.</summary>
    public static List<string>? OptionList(string name)
    {
        string? value = Option(name);
        if (value is null)
        {
            return null;
        }
        var items = new List<string>();
        foreach (string item in value.Split(','))
        {
            if (!string.IsNullOrWhiteSpace(item))
            {
                items.Add(item.Trim());
            }
        }
        return items;
    }

    private static readonly Dictionary<string, Profile> _profiles = new(StringComparer.Ordinal);

    /// <summary>
    /// The profile in the file that <paramref name="option"/> names (--profile, or --to-profile for the
    /// second server), at the newest version it lists; null if it is not set. Read once.
    /// </summary>
    /// <exception cref="ArgumentException">With what is wrong in it.</exception>
    public static Profile? LoadProfile(string option = "profile")
    {
        string? path = Option(option);
        if (path is null)
        {
            return null;
        }
        if (_profiles.TryGetValue(option, out Profile? read))
        {
            return read;
        }
        try
        {
            Profile.Load(path);
        }
        catch (KmipException e)
        {
            throw new ArgumentException($"--{option} {path}: {e.Message}", e);
        }
        List<string> versions = Profile.All().Select(p => p.Version).Distinct(StringComparer.Ordinal).ToList();
        versions.Sort((a, b) => VersionNumber(b).CompareTo(VersionNumber(a)));
        foreach (string version in versions)
        {
            try
            {
                return _profiles[option] = Profile.FromFile(path, version);
            }
            catch (KmipException)
            {
                // A version of another profile.
            }
        }
        throw new ArgumentException($"--{option} {path}: it lists no version");
    }

    /// <summary>The numbers of a version, to compare: major.minor.patch, each of 32 bits at most.</summary>
    private static BigInteger VersionNumber(string version)
    {
        BigInteger number = BigInteger.Zero;
        foreach (string part in version.Split('.'))
        {
            number = (number << 64) + BigInteger.Parse(part, CultureInfo.InvariantCulture);
        }
        return number;
    }

    /// <summary>The text of --help.</summary>
    public static string Usage()
    {
        var usage = new StringBuilder();
        usage.Append(Program).Append(": tries everything KMIP defines against a server and writes what it ")
            .Append("found as a report.\n\nUsage: ").Append(Program).Append(" --host HOST [options]\n\n")
            .Append("Every option can also be given in the environment: --tls-port is ")
            .Append("KMIPKIT_INTEROP_TLS_PORT. A switch is then 1, true, yes or on, or 0, false, no or ")
            .Append("off.\n\n");
        foreach (Flag flag in Flags)
        {
            if (flag.Value.Length == 0)
            {
                usage.Append("  --").Append(flag.Name).Append("\n      ").Append(flag.Help).Append('\n');
            }
            else
            {
                usage.Append("  --").Append(flag.Name).Append(' ').Append(flag.Value).Append("\n      ")
                    .Append(flag.Help).Append('\n');
            }
        }
        return usage.ToString();
    }
}
