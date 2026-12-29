using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using KmipKit.Spec;
using Microsoft.Extensions.Configuration;

namespace KmipKit.AspNetCore;

/// <summary><c>builder.Configuration.AddKmipSecrets(...)</c> (docs/config-secrets.md).</summary>
public static class KmipSecretsConfigurationExtensions
{
    /// <summary>
    /// Gives the settings that <c>Secrets</c> of <paramref name="section"/> lists (<c>configuration.GetSection("KmipKit")</c>)
    /// the values the KMS has: <c>"Secrets": { "Database:Password": "name=database-password" }</c>, by <em>Name</em>, or by
    /// Unique Identifier without <c>name=</c>. They are read now, and again at each <see cref="IConfigurationRoot.Reload"/>;
    /// nothing asks the KMS by itself. From 1.3.0 on.
    /// </summary>
    /// <param name="builder">The configuration.</param>
    /// <param name="section">The settings of the connection, and <c>Secrets</c>.</param>
    /// <param name="optional">
    /// Whether the program starts without the ones the KMS does not have, or without any if it does not answer. False by
    /// default: either is an error.
    /// </param>
    public static IConfigurationBuilder AddKmipSecrets(
        this IConfigurationBuilder builder, IConfiguration section, bool optional = false) =>
        builder.Add(new KmipSecretsSource(section, optional));

    private sealed class KmipSecretsSource(IConfiguration section, bool optional) : IConfigurationSource
    {
        public IConfigurationProvider Build(IConfigurationBuilder builder) => new KmipSecretsProvider(section, optional);
    }
}

internal sealed class KmipSecretsProvider(IConfiguration section, bool optional) : ConfigurationProvider
{
    /// <summary>Reads every secret. If one cannot be read, all stay as they were.</summary>
    public override void Load()
    {
        KeyValuePair<string, string?>[] wanted = section.GetSection("Secrets").AsEnumerable(makePathsRelative: true)
            .Where(each => each.Value is not null).ToArray();
        var fresh = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        if (wanted.Length > 0)
        {
            string? own = (section as IConfigurationSection)?.Path;
            // Of the whole configuration, only those that are of the connection.
            string[] mine = own is null
                ? [.. typeof(KmipKitOptions).GetProperties().Select(each => each.Name), "Secrets"]
                : [own];
            foreach ((string key, _) in wanted)
            {
                if (mine.Any(each => (key + ":").StartsWith(each + ":", StringComparison.OrdinalIgnoreCase)))
                {
                    throw Wrong(key, $"the settings of {own ?? "the connection"} say how to reach the KMS, so none of them can come from it");
                }
            }
            ClientOptions options = KmipKitServiceCollectionExtensions.Build(section.Get<KmipKitOptions>() ?? new());
            string at = "Secrets";
            try
            {
                using Client client = Client.Connect(options);
                foreach ((string key, string? reference) in wanted)
                {
                    at = $"Secrets:{key}: {reference}";
                    if (Read(client, key, reference!, options.ExchangeTimeout ?? TimeSpan.FromSeconds(120)) is { } value)
                    {
                        fresh[key] = value;
                    }
                }
            }
            catch (KmipException failure)
            {
                if (optional && failure.Kind is ErrorKind.Connection or ErrorKind.Timeout)
                {
                    return;
                }
                throw KmipKitServiceCollectionExtensions.Wrong(at, failure.Message, failure);
            }
        }
        Data = fresh;
    }

    /// <summary>
    /// The value, but for <see cref="ConfigurationRootExtensions.GetDebugView(IConfigurationRoot)"/>, which prints it and
    /// asks for it as anyone else does: only the stack tells them apart.
    /// </summary>
    public override bool TryGet(string key, out string? value)
    {
        bool found = base.TryGet(key, out value);
        if (found && new StackTrace().GetFrames().Any(frame =>
            frame.GetMethod()?.DeclaringType is { } type
            && (type == typeof(ConfigurationRootExtensions) || type.DeclaringType == typeof(ConfigurationRootExtensions))))
        {
            value = "(hidden)";
        }
        return found;
    }

    private static InvalidOperationException Wrong(string key, string why) =>
        KmipKitServiceCollectionExtensions.Wrong("Secrets:" + key, why);

    /// <summary>An identifier as the KMS wrote it, if it is of a kind that says an object; null otherwise.</summary>
    internal static Id? OfObject(Id id) => id.Kind is IdKind.Text or IdKind.Reference ? id : null;

    /// <summary>An identifier for a message: what a server wrote stays in one line, and a short one (docs/diagnostics.md).</summary>
    private static string Shown(Id id)
    {
        string text = id.ToString();
        return Regex.Replace(text.Length > 128 ? text[..128] + "..." : text, @"[\p{Cc}\p{Zl}\p{Zp}]",
            each => $"\\u{{{(int)each.Value[0]:x}}}");
    }

    private string? Read(Client client, string key, string reference, TimeSpan limit)
    {
        InvalidOperationException Refused(string why) => Wrong(key, $"{reference}: {why}");

        const string Named = "name=";
        string? name = reference.StartsWith(Named, StringComparison.Ordinal) ? reference[Named.Length..] : null;
        if (reference.Length == 0 || name?.Length == 0)
        {
            throw Refused("it names no object: name=NAME or a UNIQUE-IDENTIFIER");
        }
        List<Id> candidates = [];
        if (name is null)
        {
            candidates.Add(Id.Of(reference));
        }
        else
        {
            LocateResponse located = client.Locate().WithName(name).Send();
            IReadOnlyList<Id> given = located.UniqueIdentifiers ?? [];
            candidates.AddRange(given
                .Select(id => OfObject(id) ?? throw Refused($"the KMS answered with {Shown(id)}, which is not the identifier of an object"))
                .Distinct());
            // A server may give the first ones alone, and say how many there are.
            if (given.Count > 0 && located.LocatedItems > given.Count)
            {
                throw Refused($"{located.LocatedItems} objects of the KMS have that name");
            }
        }
        var found = new List<(Id Id, uint? State)>();
        // Each is a request more, and the server says how many there are.
        bool limited = limit >= TimeSpan.Zero && candidates.Count > 1;
        long start = Stopwatch.GetTimestamp();

        // What is left of the limit; an error if nothing is.
        TimeSpan Left()
        {
            TimeSpan left = limit - Stopwatch.GetElapsedTime(start);
            return left > TimeSpan.Zero ? left : throw new KmipException(ErrorKind.Timeout,
                $"the KMS gave {candidates.Count} objects for that name, "
                + "and to look at them took longer than KmipKit:ExchangeTimeout");
        }

        foreach (Id id in candidates)
        {
            Call call = limited ? new Call().WithExchangeTimeout(Left()) : new Call();
            GetAttributesResponse answer;
            try
            {
                var asked = client.GetAttributes(id).WithAttribute(Tag.State);
                // Of one given by its identifier the Name is not looked at: it may be one that cannot be read.
                answer = (name is null ? asked : asked.WithAttribute(Tag.Name)).WithCall(call).Send();
            }
            catch (KmipException failure) when (failure.ResultReason
                is ResultReason.ItemNotFound or ResultReason.ObjectNotFound or ResultReason.ObjectDestroyed)
            {
                continue;
            }
            catch (KmipException failure) when (limited && failure.Kind == ErrorKind.Timeout)
            {
                Left();
                throw;
            }
            if (limited)
            {
                Left();
            }
            // The profiles of Cosmian KMS and Utimaco ESKM read an answer without what cannot be read.
            if (answer.UnreadAttributes.Any(each => each.Tag is Tag.State or Tag.Name))
            {
                throw Refused($"the KMS does not write the State or the Name of {Shown(id)} as KMIP says");
            }
            Attributes attributes = answer.Attributes!;
            uint? state = attributes.First(Tag.State)?.EnumerationValue;
            // A server may find more than was asked for.
            if (state is not (State.Destroyed or State.DestroyedCompromised)
                && (name is null || attributes.All(Tag.Name).Any(each => (each.TextValue ?? each.Child(Tag.NameValue)?.TextValue) == name)))
            {
                found.Add((id, state));
            }
            if (found.Count > 1)
            {
                throw Refused($"at least 2 objects of the KMS have that name: {string.Join(", ", found.Select(each => Shown(each.Id)))}");
            }
        }
        if (found.Count == 0)
        {
            return optional ? null : throw Refused("the KMS has no such object, or shows none to this client");
        }
        (Id one, uint? its) = found[0];
        if (its is State.Deactivated or State.Compromised)
        {
            throw Refused($"{Shown(one)} is {Kmip.ValueName(Tag.State, its.Value)}: it is not to be used any more");
        }

        Item value = client.Get(one).Send().Object!;
        byte[] bytes;
        switch (value.Tag)
        {
            case Tag.SecretData:
                bytes = client.KeyBytes(value);
                break;
            case Tag.OpaqueObject:
                bytes = value.Child(Tag.OpaqueDataValue)!.BytesValue!;
                break;
            case Tag.Certificate when value.Child(Tag.CertificateType)?.EnumerationValue == CertificateType.X509:
                bytes = value.Child(Tag.CertificateValue)!.BytesValue!;
                if (bytes.Length > 0)
                {
                    return PemEncoding.WriteString("CERTIFICATE", bytes) + "\n";
                }
                break;
            default:
                throw Refused($"{Shown(one)} is a {Kmip.TagName(value.Tag)}: a setting takes a Secret Data, an Opaque Object or an X.509 certificate");
        }
        if (bytes.Length == 0)
        {
            throw Refused($"{Shown(one)} is empty");
        }
        try
        {
            return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            // Not the cause: its message has the bytes.
            throw Refused($"{Shown(one)} is not text in UTF-8");
        }
        finally
        {
            // The text stays, and this copy of it does not.
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}
