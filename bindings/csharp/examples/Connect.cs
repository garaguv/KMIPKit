#nullable enable

using System;
using System.Linq;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>Connect to a KMIP server with mutual TLS and ask it what it can do.</summary>
/// <remarks>
/// <para>This is the first thing to run against a new server: if it works, the certificates are right, and it prints which
/// KMIP versions and operations the server offers.</para>
/// <code>
/// KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
///     dotnet run --project bindings/csharp/examples -- Connect
/// </code>
/// </remarks>
internal static class Connect
{
    internal static int Run()
    {
        try
        {
            Example();
            return 0;
        }
        catch (KmipException error)
        {
            return Common.Report(error);
        }
    }

    private static void Example()
    {
        string host = Common.Variable("KMIP_HOST") ?? "localhost";

        // What is not set is the default of the library.
        var options = new ClientOptions(host);

        // Mutual TLS: the client checks the server's certificate against an authority, and proves who it is with a
        // certificate of its own. Most KMIP servers identify the user by that certificate.
        if (Common.Variable("KMIP_CA") is { } authority)
        {
            options.WithCaFile(authority); // if none, the authorities of the system
        }
        if (Common.Variable("KMIP_CERT") is { } certificate && Common.Variable("KMIP_KEY") is { } key)
        {
            options.WithCertificateFile(certificate).WithKeyFile(key);
        }

        // TTLV over TLS on port 5696 is what every KMIP server offers. Others:
        //   options.WithPort(9998).WithHttps(true)         messages in HTTPS requests
        //   options.WithEncoding(Encoding.Json)            JSON instead of TTLV
        //   options.WithVersions(KmipVersion.V2_1)         do not ask, speak this version
        //   options.WithCredential(name, password)         a user name and password too
        //   options.WithGroups("X25519MLKEM768:x25519")    a post-quantum key exchange first
        if (Common.Variable("KMIP_PORT") is { } port)
        {
            options.WithPort(Common.ParsePort(port));
        }
        // What the server needs beyond KMIP, and every message as text.
        options.WithProfile(Common.SelectedProfile());
        if (Common.Variable("KMIP_TRACE") is not null)
        {
            options.WithTrace(Common.Trace);
        }

        // Connecting agrees on the newest KMIP version both ends speak. The connection is closed when the `using` ends.
        using var client = Client.Connect(options);
        Console.WriteLine($"connected to {host}, speaking KMIP {client.Version.Label()}");
        // What TLS agreed on: the group is a post-quantum one (X25519MLKEM768) when both ends have OpenSSL 3.5 or
        // something like it.
        if (client.TlsDetails() is { } tls)
        {
            Console.WriteLine($"TLS: {tls.Version}, {tls.CipherSuite ?? "none"}, group {tls.Group ?? "none"}");
        }

        DiscoverVersionsResponse versions = client.DiscoverVersions(new DiscoverVersionsRequest());
        // One the library does not speak, 1.4, is in the list too.
        Console.WriteLine("the server speaks KMIP "
            + string.Join(", ", (versions.ProtocolVersions ?? []).Select(version => version.ProtocolVersionValue())));

        QueryResponse answer = client.Query(new QueryRequest().WithQueryFunctions([
            QueryFunction.QueryServerInformation,
            QueryFunction.QueryOperations,
            QueryFunction.QueryObjects,
        ]));
        if (answer.VendorIdentification is not null)
        {
            Console.WriteLine($"vendor: {answer.VendorIdentification}");
        }
        Console.WriteLine("operations: " + Common.Names(Tag.Operation, answer.Operations));
        Console.WriteLine("object types: " + Common.Names(Tag.ObjectType, answer.ObjectTypes));
    }
}
