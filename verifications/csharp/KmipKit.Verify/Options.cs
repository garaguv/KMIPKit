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

    /// <summary>One option: its flag, the placeholder of its value (empty for a switch) and what it is for.</summary>
    private sealed record Flag(string Name, string Value, string Help);

    /// <summary>Every option, in the order --help lists them.</summary>
    private static readonly IReadOnlyList<Flag> Flags = [
        new Flag("host", "HOST", "The server. The only option that is required."),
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
                + "written by name in the flexible way, and the checks of its extensions run."),
        new Flag("profile", "FILE",
            "A server profile (docs/profiles/format.md), as kmipkit-probe writes it: the flexible "
                + "way is then its settings, at the newest version it lists, instead of every option "
                + "that adapts to a server."),
        new Flag("claims", "FILE",
            "What the server's documentation says it supports, to compare with what is measured "
                + "(see verifications/claims for the format)."),
        new Flag("name", "NAME",
            "The name of the report file. Default: the server's name and version from Query."),
        new Flag("output", "DIR", "Where the report is written. Default: the current directory."),
        new Flag("only", "TEXT", "Run only the rows whose name contains this. No report is written."),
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
        foreach (string name in new[] { "transports", "versions" })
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
        return null;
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

    private static Profile? _profile;

    /// <summary>
    /// The profile in the file --profile names, at the newest version it lists;
    /// null if it is not set. Read once.
    /// </summary>
    /// <exception cref="ArgumentException">With what is wrong in it.</exception>
    public static Profile? LoadProfile()
    {
        string? path = Option("profile");
        if (path is null || _profile is not null)
        {
            return _profile;
        }
        try
        {
            Profile.Load(path);
        }
        catch (KmipException e)
        {
            throw new ArgumentException($"--profile {path}: {e.Message}", e);
        }
        List<string> versions = Profile.All().Select(p => p.Version).Distinct(StringComparer.Ordinal).ToList();
        versions.Sort((a, b) => VersionNumber(b).CompareTo(VersionNumber(a)));
        foreach (string version in versions)
        {
            try
            {
                _profile = Profile.FromFile(path, version);
                return _profile;
            }
            catch (KmipException)
            {
                // A version of another profile.
            }
        }
        throw new ArgumentException($"--profile {path}: it lists no version");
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
