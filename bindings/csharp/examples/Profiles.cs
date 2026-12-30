#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>Talk to two servers that need different things, with the same code.</summary>
/// <remarks>
/// <para>Each server gets its own <see cref="ClientOptions"/>; one of them a server profile, the settings the library keeps
/// for a product at a version (masks written as numbers, enumeration values in hexadecimal... for Cosmian KMS 5.30.0). The
/// code that uses them never asks which server it talks to. One request then says something of its own, before what its
/// connection says. Each server is also asked which product it is, and which profile there is for it: only a suggestion,
/// which the program prints.</para>
/// <code>
/// KMIP_PROFILE_PORT=9998 KMIP_PROFILE_HTTPS=1 KMIP_PROFILE="Cosmian KMS 5.30.0" \
///     dotnet run --project bindings/csharp/examples -- Profiles
/// </code>
/// <para>The first server is the one KMIP_HOST, KMIP_PORT... name, taken as one that follows KMIP. The second is on the same
/// host, at KMIP_PROFILE_PORT (the same port if not set; with KMIP_PROFILE_HTTPS set, in HTTPS and JSON), with the profile
/// KMIP_PROFILE names: the product and its version (Cosmian KMS 5.30.0 if not set). KMIP_PROFILE_FILE is a profile to load
/// first (docs/profiles/format.md), which KMIP_PROFILE can then name.</para>
/// </remarks>
internal static class Profiles
{
    internal static int Run()
    {
        try
        {
            foreach ((string name, ClientOptions options) in Servers())
            {
                Console.WriteLine($"{name}:");
                using var client = Client.Connect(options);
                // What the server says it is, and its profile: the program decides whether to use it.
                Console.WriteLine($"  {client.DetectProfile()}");
                Use(client);
            }
            return 0;
        }
        catch (KmipException error)
        {
            return Common.Report(error);
        }
    }

    /// <summary>Each server, by what the program calls it, with its options.</summary>
    private static (string Name, ClientOptions Options)[] Servers()
    {
        // A profile the library does not have, from a file: loaded first, so that KMIP_PROFILE can name it.
        if (Common.Variable("KMIP_PROFILE_FILE") is { } file)
        {
            Profile.Load(file);
        }
        // A profile the library does not have, or a version it was not prepared for, is an error here, before anything is
        // sent: its message names the versions the library knows.
        Profile profile = Common.SelectedProfile() ?? Profile.Find("Cosmian KMS", "5.30.0");
        ClientOptions profiled = Common.StandardOptions().WithProfile(profile);
        if (Common.Variable("KMIP_PROFILE_PORT") is { } port)
        {
            profiled.WithPort(Common.ParsePort(port));
        }
        if (Common.Variable("KMIP_PROFILE_HTTPS") is not null)
        {
            profiled.WithHttps(true).WithEncoding(Encoding.Json);
        }
        return [("the standard", Common.StandardOptions()), (profile.ToString(), profiled)];
    }

    /// <summary>The same work, whatever the server: create a key, read it back, destroy it.</summary>
    private static void Use(Client client)
    {
        Id key = Common.CreateAesKey(client, Common.UniqueName("profiles"),
            CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt);
        try
        {
            // One request may say more than its connection: this one keeps apart the attributes of the answer it cannot read,
            // instead of failing (UnreadableAttributes.Keep), whatever the server's profile says.
            GetResponse got = client.Send(
                new GetRequest().WithUniqueIdentifier(key).WithKeyFormatType(KeyFormatType.Raw),
                new Call().WithUnreadableAttributes(UnreadableAttributes.Keep));
            byte[] material = client.KeyBytes(got.Object!);
            Console.WriteLine($"  created a key of {8 * material.Length} bits and read it back");
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(material);
        }
        finally
        {
            Common.Remove(client, key);
        }
    }
}
