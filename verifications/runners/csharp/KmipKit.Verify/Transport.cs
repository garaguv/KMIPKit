#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using KmipKit;

namespace KmipKit.Verify;

/// <summary>How messages travel to the server.</summary>
public enum Transport
{
    /// <summary>TTLV straight over TLS (--tls-port, 5696).</summary>
    TtlvTls,
    /// <summary>TTLV in HTTPS requests (--https-port, 5696).</summary>
    TtlvHttps,
    /// <summary>JSON in HTTPS requests.</summary>
    JsonHttps,
    /// <summary>XML in HTTPS requests.</summary>
    XmlHttps,
}

public static class TransportExtensions
{
    public static readonly Transport[] All = [Transport.TtlvTls, Transport.TtlvHttps, Transport.JsonHttps, Transport.XmlHttps];

    /// <summary>"TTLV/TLS"...</summary>
    public static string Label(this Transport transport) => transport switch
    {
        Transport.TtlvTls => "TTLV/TLS",
        Transport.TtlvHttps => "TTLV/HTTPS",
        Transport.JsonHttps => "JSON/HTTPS",
        Transport.XmlHttps => "XML/HTTPS",
        _ => transport.ToString(),
    };

    /// <summary>The name of the transport in --transports: "ttlv-tls"...</summary>
    public static string Key(this Transport transport) => transport switch
    {
        Transport.TtlvTls => "ttlv-tls",
        Transport.TtlvHttps => "ttlv-https",
        Transport.JsonHttps => "json-https",
        Transport.XmlHttps => "xml-https",
        _ => transport.ToString(),
    };

    /// <summary>
    /// The transports --transports names; TTLV over TLS, which every KMIP
    /// server has, when it is not set.
    /// </summary>
    /// <exception cref="ArgumentException">With what is wrong.</exception>
    public static List<Transport> Selected()
    {
        List<string>? keys = Options.OptionList("transports");
        var selected = new List<Transport>();
        if (keys is null)
        {
            selected.Add(Transport.TtlvTls);
            return selected;
        }
        foreach (string key in keys)
        {
            Transport? found = null;
            foreach (Transport t in All)
            {
                if (t.Key() == key)
                {
                    found = t;
                }
            }
            if (found is null)
            {
                throw new ArgumentException(
                    $"--transports {key}: it is one of ttlv-tls, ttlv-https, json-https, xml-https");
            }
            if (!selected.Contains(found.Value))
            {
                selected.Add(found.Value);
            }
        }
        return selected;
    }

    /// <summary>
    /// The number an option holds, or <paramref name="fallback"/> if it is not set. A
    /// value that is not a number from 0 to <paramref name="maximum"/> ends the program.
    /// </summary>
    internal static long NumberOption(string name, long fallback, long maximum, string what)
    {
        string? value = Options.Option(name);
        if (value is null)
        {
            return fallback;
        }
        if (!long.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long number)
            || number < 0 || number > maximum)
        {
            Console.Error.WriteLine($"{Options.Program}: --{name} {value}: {what}");
            Environment.Exit(1);
        }
        return number;
    }

    private static ConnectionMode Connection()
    {
        string? value = Options.Option("connection");
        if (value is null || value == "persistent")
        {
            return ConnectionMode.Persistent;
        }
        if (value == "per-request")
        {
            return ConnectionMode.PerRequest;
        }
        Console.Error.WriteLine($"{Options.Program}: --connection {value}: persistent or per-request");
        Environment.Exit(1);
        return ConnectionMode.Persistent;
    }

    private static int Port(string name, int fallback) =>
        (int)NumberOption(name, fallback, 65535, "a port is a number");

    private static string HttpsPath() => Options.Option("https-path") ?? "/kmip";

    /// <summary>The port of the server for this transport.</summary>
    public static int Port(this Transport transport) =>
        transport == Transport.TtlvTls ? Port("tls-port", 5696) : Port("https-port", 5696);

    /// <summary>The port and, over HTTPS, the path the transport uses in this run.</summary>
    public static string Address(this Transport transport)
    {
        if (transport == Transport.TtlvTls)
        {
            return $"port {transport.Port()}";
        }
        return $"port {transport.Port()}, path `{HttpsPath()}`";
    }

    /// <summary>
    /// Connects as the options say, changed as <paramref name="reach"/> says, in
    /// <paramref name="version"/> (null: the one the library negotiates), with the library
    /// behaving the <paramref name="way"/> asked.
    /// </summary>
    public static Client Connect(this Transport transport, KmipVersion? version, Way way, Reach reach) =>
        Client.Connect(transport.ConnectOptions(version, way, reach));

    /// <summary>
    /// The options <see cref="Connect"/> connects with, for a check that wants a pool, or
    /// says more of the connection.
    /// </summary>
    public static ClientOptions ConnectOptions(this Transport transport, KmipVersion? version, Way way, Reach reach)
    {
        string host = Options.Option("host")!;
        var options = new ClientOptions().WithHost(reach.Address ?? host);
        if (reach.MinimumTls is not null)
        {
            options.WithMinimumTlsVersion(reach.MinimumTls);
        }
        if (reach.MaximumTls is not null)
        {
            options.WithMaximumTlsVersion(reach.MaximumTls);
        }
        if (Options.Option("ca") is string ca)
        {
            options.WithCaFile(ca);
        }
        if (Options.Option("cert") is string cert && Options.Option("key") is string key)
        {
            options.WithCertificateFile(cert);
            options.WithKeyFile(key);
        }
        if (Options.Option("pkcs12") is string pkcs12Path)
        {
            byte[] archive;
            try
            {
                archive = File.ReadAllBytes(pkcs12Path);
            }
            catch (IOException)
            {
                Console.Error.WriteLine($"{Options.Program}: {pkcs12Path} cannot be read");
                Environment.Exit(1);
                return null!;
            }
            string password = Options.Option("pkcs12-password") ?? string.Empty;
            options.WithPkcs12(archive, password);
        }
        if (Options.Option("server-name") is string serverName)
        {
            options.WithServerName(serverName);
        }
        else if (reach.Address is not null)
        {
            options.WithServerName(host);
        }
        if (Options.Option("cipher-list") is string cipherList)
        {
            options.WithCipherList(cipherList);
        }
        if (reach.Groups is not null)
        {
            options.WithGroups(reach.Groups);
        }
        options.WithInsecureSkipVerification(Options.Option("insecure") is not null);
        options.WithAllowCommonName(Options.Option("allow-common-name") is not null);
        if (Options.Option("timeout") is not null)
        {
            options.WithTimeout(TimeSpan.FromSeconds(NumberOption("timeout", 30, 86400, "a number of seconds")));
        }
        options.WithConnection(Connection());
        if (version is not null)
        {
            options.WithVersion(version.Value);
        }
        options.WithPort(reach.Port ?? transport.Port());
        if (transport != Transport.TtlvTls)
        {
            options.WithHttps(true);
            options.WithHttpsPath(HttpsPath());
        }
        if (transport == Transport.JsonHttps)
        {
            options.WithEncoding(Encoding.Json);
        }
        else if (transport == Transport.XmlHttps)
        {
            options.WithEncoding(Encoding.Xml);
        }
        if (way == Way.Flexible && Options.LoadProfile() is Profile profile)
        {
            options.WithProfile(profile);
            if (Options.Option("vendor") is string vendor)
            {
                options.WithVendor(Vendor.Of(vendor));
            }
        }
        else if (way == Way.Flexible)
        {
            options.WithEnumerationNames(EnumerationNames.Hexadecimal);
            options.WithMaskNames(MaskNames.Number);
            options.WithUnreadableAttributes(UnreadableAttributes.Keep);
            if (Options.Option("vendor") is string vendor)
            {
                options.WithVendor(Vendor.Of(vendor));
                options.WithExtensionNames(ExtensionNames.ByName);
            }
        }
        if (Options.Option("username") is string username && !reach.NoCredential)
        {
            options.WithCredential(username, Options.Option("password"));
        }
        return options;
    }
}
