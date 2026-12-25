#nullable enable

using System;
using System.Globalization;
using System.Security.Cryptography;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>The first request: connect, have the server make a key, read it back and destroy it.</summary>
/// <remarks>
/// <para>This file uses nothing of the other examples, so that it can be copied as the first file of a new project.</para>
/// <code>
/// KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
///     dotnet run --project bindings/csharp/examples -- Quickstart
/// </code>
/// <para>With a server the library has a profile for, say which it is, its product and version:
/// KMIP_PROFILE="Cosmian KMS 5.30.0".</para>
/// </remarks>
internal static class Quickstart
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
            // An error says what happened; its hint, what may fix it.
            Console.Error.WriteLine($"error: {error.Message}");
            if (error.Hint is not null)
            {
                Console.Error.WriteLine($"hint: {error.Hint}");
            }
            return 1;
        }
    }

    private static string? Variable(string name)
    {
        string? value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrEmpty(value) ? null : value;
    }

    private static void Example()
    {
        // Where the server is, from the environment.
        var options = new ClientOptions(Variable("KMIP_HOST") ?? "localhost")
            .WithPort(int.Parse(Variable("KMIP_PORT") ?? "5696", CultureInfo.InvariantCulture));

        // Whom to trust (the authority that signed the server's certificate) and who we are (a client certificate and
        // its private key).
        if (Variable("KMIP_CA") is { } authority)
        {
            options.WithCaFile(authority);
        }
        if (Variable("KMIP_CERT") is { } certificate && Variable("KMIP_KEY") is { } privateKey)
        {
            options.WithCertificateFile(certificate).WithKeyFile(privateKey);
        }

        // Which server it is, if it is a product the library has a profile for ("Cosmian KMS 5.30.0"): the profile sets
        // what that server needs where it reads only some of the forms KMIP allows. A server that follows KMIP needs none.
        if (Variable("KMIP_PROFILE") is { } named)
        {
            int space = named.LastIndexOf(' ');
            options.WithProfile(space < 0 ? Profile.Find(named, "") : Profile.Find(named[..space], named[(space + 1)..]));
        }

        // Connecting agrees on the KMIP version the server prefers of those both ends speak. The connection is closed when
        // the `using` ends.
        using var client = Client.Connect(options);
        Console.WriteLine($"connected, speaking KMIP {client.Version.Label()}");

        // The server makes a 256-bit AES key that may encrypt and decrypt, and answers with its identifier.
        CreateResponse created = client.CreateAesKey(256)
            .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
            .Send();
        Id key = created.UniqueIdentifier!;
        Console.WriteLine($"created {key}");

        try
        {
            // Get returns the object. The library's copy of the key is erased; this array is the program's to erase.
            GetResponse got = client.Get(key).Send();
            byte[] material = client.KeyBytes(got.Object!);
            Console.WriteLine($"read it back: {material.Length} bytes of key");
            CryptographicOperations.ZeroMemory(material);
        }
        finally
        {
            // Also if the Get failed.
            client.Destroy(key).Send();
            Console.WriteLine($"destroyed {key}");
        }
    }
}
