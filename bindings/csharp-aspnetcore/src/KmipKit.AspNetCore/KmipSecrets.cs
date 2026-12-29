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

    /// <summary>The most objects a name may bring, page after page: a KMS that always gives others would never end.</summary>
    private const int Most = 100_000;

    /// <summary>
    /// The objects of every page of a Locate, each once; <paramref name="page"/> is given how many came in the pages before.
    /// They are all once as many different ones came as the KMS says there are, or once a page comes empty. A page with
    /// nothing new proves nothing: it is of a KMS that does not look at Offset Items, or that gives an object twice and has
    /// others after it; so one is let pass, and not two together. Not to know that they are all is an error: another may
    /// have the name too.
    /// </summary>
    internal static IReadOnlyCollection<Id> EveryPage(
        Func<int, (IReadOnlyList<Id> Ids, int? Total)> page, Func<string, Exception> refused)
    {
        var known = new HashSet<Id>();
        List<Id> all = [];
        int received = 0;
        int total = -1;
        bool again = false;
        while (true)
        {
            (IReadOnlyList<Id> given, int? located) = page(received);
            int before = all.Count;
            foreach (Id id in given)
            {
                if (OfObject(id) is null)
                {
                    throw refused($"the KMS answered with {Shown(id)}, which is not the identifier of an object");
                }
                if (known.Add(id))
                {
                    all.Add(id);
                }
            }
            received += given.Count;
            total = Math.Max(total, located ?? -1);
            if (all.Count > Most)
            {
                throw refused($"the KMS gives more than {Most} objects for that name");
            }
            // One that comes twice may be counted twice too.
            if ((total >= 0 && all.Count >= total) || (given.Count == 0 && received >= total))
            {
                return all;
            }
            bool repeated = again;
            again = all.Count == before;
            if (given.Count == 0 || (again && repeated))
            {
                throw refused(total >= 0
                    ? $"the KMS says that {total} objects have that name, and gives {all.Count}"
                    : $"more objects of the KMS than the {all.Count} it gives may have that name: asked for the next ones, "
                        + "it gave the same again");
            }
        }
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
        // Each object of a name is a request more, and the server says how many there are: the time to go through them, from
        // the first answer on.
        long start = 0;

        // What is left of the limit; an error if nothing is.
        TimeSpan Left(int objects)
        {
            TimeSpan left = limit - Stopwatch.GetElapsedTime(start);
            return left > TimeSpan.Zero ? left : throw new KmipException(ErrorKind.Timeout,
                $"the KMS gave {objects} objects for that name, "
                + "and to look at them took longer than KmipKit:ExchangeTimeout");
        }

        // What `ask` gives in the time that is left.
        T Within<T>(int objects, Func<Call, T> ask)
        {
            if (limit < TimeSpan.Zero)
            {
                return ask(new Call());
            }
            T answer;
            try
            {
                answer = ask(new Call().WithExchangeTimeout(Left(objects)));
            }
            catch (KmipException failure) when (failure.Kind == ErrorKind.Timeout)
            {
                Left(objects);
                throw;
            }
            Left(objects);
            return answer;
        }

        (IReadOnlyList<Id>, int?) Page(int received)
        {
            var asked = client.Locate().WithName(name!);
            LocateResponse located;
            if (received == 0)
            {
                located = asked.Send();
                start = Stopwatch.GetTimestamp();
            }
            else
            {
                located = Within(received, call => asked.WithOffsetItems(received).WithCall(call).Send());
            }
            return (located.UniqueIdentifiers ?? [], located.LocatedItems);
        }

        IReadOnlyCollection<Id> candidates = name is null ? [Id.Of(reference)] : EveryPage(Page, Refused);
        var found = new List<(Id Id, uint? State)>();
        foreach (Id id in candidates)
        {
            GetAttributesResponse answer;
            try
            {
                var asked = client.GetAttributes(id).WithAttribute(Tag.State);
                // Of one given by its identifier the Name is not looked at: it may be one that cannot be read.
                answer = name is null ? asked.Send()
                    : Within(candidates.Count, call => asked.WithAttribute(Tag.Name).WithCall(call).Send());
            }
            catch (KmipException failure) when (failure.ResultReason
                is ResultReason.ItemNotFound or ResultReason.ObjectNotFound or ResultReason.ObjectDestroyed)
            {
                continue;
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
