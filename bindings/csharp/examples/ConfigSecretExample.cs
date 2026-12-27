#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>A setting of a program that comes from the KMS, without the package of ASP.NET Core.</summary>
/// <remarks>
/// <para>The configuration has the name of the secret (<c>name=database-password</c>) and the program reads its value once,
/// when it starts. If it cannot be read, the program does not start.</para>
/// <para>Copy <c>Secret</c>. The rest registers a secret to read, and destroys it at the end. docs/config-secrets.md says
/// what to look after.</para>
/// <code>dotnet run --project bindings/csharp/examples -- ConfigSecretExample</code>
/// </remarks>
internal static class ConfigSecretExample
{
    /// <summary>
    /// The text of the secret that <paramref name="reference"/> names: <c>name=NAME</c>, or a Unique Identifier. It fails
    /// if there is not exactly one, if it was revoked, if its state cannot be read, if it is empty or if it is not text;
    /// no error has the value.
    /// </summary>
    public static string Secret(Client client, string reference)
    {
        Exception Failed(string why, Exception? cause = null) =>
            new InvalidOperationException($"{reference}: {why}", cause);

        byte[] value;
        try
        {
            Id id = Id.Of(reference);
            if (reference.StartsWith("name=", StringComparison.Ordinal))
            {
                LocateResponse located = client.Locate().WithName(reference["name=".Length..]).Send();
                IReadOnlyList<Id> ids = located.UniqueIdentifiers ?? [];
                // A server may give the first alone, and say how many there are.
                int count = ids.Count == 1 ? Math.Max(1, located.LocatedItems ?? 1) : ids.Count;
                id = count == 1 ? ids[0] : throw Failed($"the KMS has {count} objects with that name");
            }
            GetAttributesResponse read = client.GetAttributes(id).WithAttribute(Tag.State).Send();
            // Set apart, and not an error, with UnreadableAttributes.Keep or a profile that has it.
            if (read.UnreadAttributes.Any(each => each.Tag == Tag.State))
            {
                throw Failed("its state cannot be read");
            }
            if (read.Attributes?.First(Tag.State)?.EnumerationValue is not (null or State.PreActive or State.Active))
            {
                throw Failed("it was revoked or destroyed");
            }
            Item found = client.Get(id).Send().Object!;
            value = found.Tag == Tag.SecretData ? client.KeyBytes(found) : throw Failed("it is not a Secret Data");
        }
        catch (KmipException error)
        {
            throw Failed(error.Message, error);
        }
        try
        {
            return value.Length > 0
                ? new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(value) : throw Failed("it is empty");
        }
        catch (DecoderFallbackException)
        {
            // Not the cause: its message has the bytes.
            throw Failed("it is not text in UTF-8");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(value);
        }
    }

    internal static int Run() => Common.Run(client =>
    {
        string name = Common.UniqueName("database-password");
        Item password = Structures.SecretData(SecretDataType.Password,
            Structures.KeyBlock(KeyFormatType.Opaque, "correct horse"u8.ToArray()));
        Id registered = client.Register(password).WithName(name).Send().UniqueIdentifier!;
        try
        {
            Example(client, name);
        }
        finally
        {
            Common.Remove(client, registered);
        }
    });

    private static void Example(Client client, string name)
    {
        Console.WriteLine($"a password of {Secret(client, "name=" + name).Length} characters");
        try
        {
            Secret(client, $"name={name}-of-another-program");
        }
        catch (InvalidOperationException error)
        {
            Console.WriteLine($"without it the program would not start: {error.Message}");
            return;
        }
        throw new InvalidOperationException("a secret that is not there was read");
    }
}
