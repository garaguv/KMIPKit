#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

using KmipKit.Spec;

namespace KmipKit.Agility;

/// <summary>
/// A certificate of a server: its attributes, and what its X.509 value says. Its texts come from the server: escape their
/// control characters before a terminal sees them. From 1.3.0 on.
/// </summary>
/// <param name="UniqueIdentifier">Its <i>Unique Identifier</i>.</param>
/// <param name="Names">Its names; one that was renewed has none.</param>
/// <param name="State">
/// A number of <see cref="Spec.State"/>, or null if the server does not say it, or if it cannot be read, which
/// <paramref name="Error"/> says.
/// </param>
/// <param name="Subject">Its subject, <c>CN=web.example.com, O=Example</c>, or null.</param>
/// <param name="AlternativeNames">Its <i>Subject Alternative Names</i>, <c>DNS:web.example.com</c>.</param>
/// <param name="Issuer">The subject of who signed it, or null.</param>
/// <param name="SerialNumber">Its serial number in hexadecimal, or null.</param>
/// <param name="NotBefore">From when it is valid, or null.</param>
/// <param name="NotAfter">
/// Until when it is valid, or null: the date in the certificate, not the <i>Deactivation Date</i> of the object.
/// </param>
/// <param name="PublicKey">The identifier of its public key in the server, or null.</param>
/// <param name="ReplacedBy">The identifier of the certificate that replaces it, or null.</param>
/// <param name="Expiring">
/// Whether it ends within the time asked, or has ended; false if it is not in use; null if it is not known, which is not a
/// no.
/// </param>
/// <param name="Error">Why it, or its <i>State</i>, could not be read, or null.</param>
public sealed record InventoryCertificate(
    Id UniqueIdentifier,
    IReadOnlyList<string> Names,
    uint? State,
    string? Subject,
    IReadOnlyList<string> AlternativeNames,
    string? Issuer,
    string? SerialNumber,
    DateTimeOffset? NotBefore,
    DateTimeOffset? NotAfter,
    Id? PublicKey,
    Id? ReplacedBy,
    bool? Expiring,
    string? Error)
{
    /// <summary>What <see cref="Of"/> reads, but the kind of each identifier, which no export says.</summary>
    internal JsonObject Written() => new()
    {
        ["unique_identifier"] = UniqueIdentifier.Text,
        ["names"] = Json.Texts(Names),
        ["state"] = State,
        ["subject"] = Subject,
        ["alternative_names"] = Json.Texts(AlternativeNames),
        ["issuer"] = Issuer,
        ["serial_number"] = SerialNumber,
        ["not_before"] = NotBefore?.ToUnixTimeSeconds(),
        ["not_after"] = NotAfter?.ToUnixTimeSeconds(),
        ["public_key"] = PublicKey?.Text,
        ["replaced_by"] = ReplacedBy?.Text,
        ["expiring"] = Expiring,
        ["error"] = Error,
        ["signature_algorithm"] = SignatureAlgorithm,
        ["key_algorithm"] = KeyAlgorithm,
        ["key_length"] = KeyLength,
    };

    internal static InventoryCertificate Of(JsonElement json) => new(
        json.Id("unique_identifier")!,
        json.GetProperty("names").All(name => name.GetString()!),
        json.Number("state"),
        json.Text("subject"),
        json.GetProperty("alternative_names").All(name => name.GetString()!),
        json.Text("issuer"),
        json.Text("serial_number"),
        Date(json.Value("not_before")),
        Date(json.Value("not_after")),
        json.Id("public_key"),
        json.Id("replaced_by"),
        json.Value("expiring")?.GetBoolean(),
        json.Text("error"))
    {
        SignatureAlgorithm = json.Text("signature_algorithm"),
        KeyAlgorithm = json.Text("key_algorithm"),
        KeyLength = json.Value("key_length")?.GetInt32(),
    };

    /// <summary>
    /// What it was signed with, by its name in OpenSSL (<c>sha256WithRSAEncryption</c>), or null. From 1.4.0 on, as
    /// <see cref="KeyAlgorithm"/> and <see cref="KeyLength"/>.
    /// </summary>
    public string? SignatureAlgorithm { get; init; }

    /// <summary>
    /// The algorithm of its public key, by its name in KMIP (<c>RSA</c>, <c>EC</c>, <c>ML-DSA-65</c>), or null.
    /// </summary>
    public string? KeyAlgorithm { get; init; }

    /// <summary>The bits of an RSA, a DSA or an EC key, or null.</summary>
    public int? KeyLength { get; init; }

    // X.509 has a year 0, which .NET does not: one such date is not an error of the others.
    private static DateTimeOffset? Date(JsonElement? seconds) => seconds is { } value
        ? DateTimeOffset.FromUnixTimeSeconds(Math.Max(value.GetInt64(), DateTimeOffset.MinValue.ToUnixTimeSeconds()))
        : null;
}

/// <summary>The certificates a client sees (<see cref="Certificates.List(Client, TimeSpan, int)"/>). From 1.3.0 on.</summary>
/// <param name="Certificates">The certificates.</param>
/// <param name="Complete">False if the server did not give every certificate it says it has.</param>
public sealed record CertificateInventory(IReadOnlyList<InventoryCertificate> Certificates, bool Complete)
{
    internal static CertificateInventory Of(JsonElement json) => new(
        json.GetProperty("certificates").All(InventoryCertificate.Of), json.GetProperty("complete").GetBoolean())
    {
        Json = json.GetRawText(),
    };

    /// <summary>The JSON the library reads, of the certificates there are now.</summary>
    internal string Written() => new JsonObject
    {
        ["complete"] = Complete,
        ["certificates"] = new JsonArray([.. Certificates.Select(certificate => certificate.Written())]),
    }.ToJsonString();

    /// <summary>
    /// The library's JSON of it, as it was read (from 1.4.0 on). <see cref="Inventory.Cbom(CertificateInventory)"/> does
    /// not look at it: it writes the <see cref="Certificates"/> there are.
    /// </summary>
    public string? Json { get; init; }

    /// <summary>Whether they have the same certificates and are as complete. <see cref="Json"/> is not compared: one made by
    /// the program has none, and is equal to the one read that has its certificates.</summary>
    public bool Equals(CertificateInventory? other) =>
        other is not null
        && EqualityComparer<IReadOnlyList<InventoryCertificate>>.Default.Equals(Certificates, other.Certificates)
        && Complete == other.Complete;

    /// <inheritdoc/>
    public override int GetHashCode() => HashCode.Combine(Certificates, Complete);
}

/// <summary>
/// What <see cref="Certificates.Renew(Client, string, RenewOptions?)"/> did: the server has the new certificate, whatever the problems are. From 1.3.0 on.
/// </summary>
/// <param name="Created">The new certificate, read afterwards.</param>
/// <param name="Replaced">The one it replaces, which the server keeps.</param>
/// <param name="Problems">
/// What is not as it should be; empty if nothing is. Look at them before you install the new one.
/// </param>
public sealed record Renewed(
    InventoryCertificate Created, InventoryCertificate Replaced, IReadOnlyList<RotationProblem> Problems)
{
    internal static Renewed Of(JsonElement json) => new(
        InventoryCertificate.Of(json.GetProperty("created")),
        InventoryCertificate.Of(json.GetProperty("replaced")),
        json.GetProperty("problems").All(RotationProblem.Of));
}

/// <summary>The options of <see cref="Certificates.Renew(Client, string, RenewOptions?)"/>. From 1.3.0 on.</summary>
public sealed record RenewOptions
{
    /// <summary>
    /// After how long the new certificate is <i>Active</i> in the server, in whole seconds; null for at once.
    /// </summary>
    public TimeSpan? Offset { get; init; }

    /// <summary>
    /// The public key of a new pair in the server, for a certificate of another key (<i>Certify</i>); null for the same key
    /// (<i>Re-certify</i>).
    /// </summary>
    public string? PublicKey { get; init; }

    /// <summary>
    /// <see cref="PublicKey"/> as an <see cref="Id"/>, which may be an <see cref="Id.Reference"/>, a <i>Reference</i> of KMIP
    /// 3.0: set one of the two. From 1.4.0 on, a reference.
    /// </summary>
    public Id? PublicKeyId
    {
        get => PublicKey is null ? null : Reference ? Id.Reference(PublicKey) : Id.Of(PublicKey);
        init
        {
            Reference = value is not null && AgilityNative.IsReference(value);
            PublicKey = value?.Text;
        }
    }

    internal bool Reference { get; init; }

    /// <summary>
    /// A PKCS#10 certificate request, DER or PEM, or null; not together with <see cref="PublicKey"/>. If its key is that of
    /// the certificate it is a <i>Re-certify</i>, otherwise a <i>Certify</i>.
    /// </summary>
    public byte[]? CertificateRequest { get; init; }

    /// <summary>
    /// The attributes of the request, without a <i>Name</i> and, with an <see cref="Offset"/>, without an
    /// <i>Activation Date</i>. If there are none, a <i>Certify</i> of a
    /// <see cref="PublicKey"/> has the subject of the old certificate.
    /// </summary>
    public IReadOnlyList<Item> Attributes { get; init; } = [];
}

/// <summary>
/// The certificates of a server: which end soon, and their renewal (docs/certificates.md). They need no
/// <see cref="Guard"/>. From 1.3.0 on.
/// </summary>
public static unsafe class Certificates
{
    /// <summary>
    /// What is added to the name of a certificate while <see cref="Renew(Client, string, RenewOptions?)"/> has a <i>Certify</i> make the new one.
    /// </summary>
    public const string RenewingSuffix = "-renewing";

    /// <summary>
    /// The certificates <paramref name="client"/> sees, and which end within <paramref name="within"/> or have ended
    /// (<see cref="InventoryCertificate.Expiring"/>). It only reads: a <i>Locate</i> for each page of
    /// <paramref name="pageSize"/> certificates (0 for 500), then two requests for each one, whose dates are read from the
    /// certificate itself. It fails only if they cannot be listed: one that cannot be read has its
    /// <see cref="InventoryCertificate.Error"/>, and an <c>Expiring</c> of null, of which a program that warns has to warn
    /// too.
    /// </summary>
    public static CertificateInventory List(Client client, TimeSpan within, int pageSize = 0) =>
        List(client, within, pageSize, TimeSpan.Zero);

    /// <summary>
    /// <see cref="List(Client, TimeSpan, int)"/> with a time limit of its own: <paramref name="timeLimit"/> is how long it
    /// may take in all; zero is an hour, and a negative one is for as long as it takes. If the server has not ended its list
    /// by then, it fails; if it has, those left have their <see cref="InventoryCertificate.Error"/>. From 1.6.0 on.
    /// </summary>
    public static CertificateInventory List(Client client, TimeSpan within, int pageSize, TimeSpan timeLimit) =>
        Steps.Now(ListWith(Steps.Sender.Of(client), within, pageSize, timeLimit));

    /// <summary>
    /// <see cref="List(Client, TimeSpan, int)"/> over the connections of <paramref name="pool"/>, without blocking a
    /// thread.
    /// </summary>
    public static Task<CertificateInventory> ListAsync(
        AsyncPool pool, TimeSpan within, int pageSize = 0, CancellationToken cancellationToken = default) =>
        ListAsync(pool, within, pageSize, TimeSpan.Zero, cancellationToken);

    /// <summary>
    /// <see cref="List(Client, TimeSpan, int, TimeSpan)"/> over the connections of <paramref name="pool"/>, without
    /// blocking a thread. From 1.6.0 on.
    /// </summary>
    public static Task<CertificateInventory> ListAsync(
        AsyncPool pool, TimeSpan within, int pageSize, TimeSpan timeLimit, CancellationToken cancellationToken = default) =>
        ListWith(Steps.Sender.Of(pool, cancellationToken), within, pageSize, timeLimit);

    /// <summary>
    /// <see cref="List(Client, TimeSpan, int, TimeSpan)"/> a request at a time, which the program sends with a client of KMIP <paramref name="version"/>. From
    /// 1.6.0 on.
    /// </summary>
    public static Steps<CertificateInventory> ListSteps(
        KmipVersion version, TimeSpan within, int pageSize = 0, TimeSpan timeLimit = default) =>
        new(version, sender => ListWith(sender, within, pageSize, timeLimit));

    private static Task<CertificateInventory> ListWith(
        Steps.Sender sender, TimeSpan within, int pageSize, TimeSpan timeLimit)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(within, TimeSpan.Zero);
        KmipAgilityInventoryOptions options = Steps.Listing(pageSize, timeLimit);
        return Steps.Start(sender, makes: false, _ =>
        {
            KmipAgilityInventoryOptions given = options;
            AgilityException.Check(
                AgilityNative.kmip_agility_certificates_start(
                    (ulong)(within.Ticks / TimeSpan.TicksPerSecond),
                    (nint)(&given),
                    (uint)sender.Version,
                    out nint steps,
                    out nint error),
                error);
            return steps;
        }).Then(done => Json.Read(done.Json!, CertificateInventory.Of));
    }

    /// <summary>
    /// Renews a certificate: the server issues another for the same subject, by <i>Re-certify</i> or, for another key, by
    /// <i>Certify</i>, and its names move to it. The old one is neither revoked nor destroyed.
    /// <para>
    /// Look at <see cref="Renewed.Problems"/> before you install the new one: once the server made it this does not fail.
    /// Before it, it throws <see cref="AgilityException"/>, or what the request threw: many servers do not have
    /// <i>Re-certify</i>. Call it again with the same options if it was interrupted or has problems: it goes on with the
    /// certificate made before.
    /// </para>
    /// </summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.NotKnown"/> if the certificate cannot be read, <see cref="AgilityStatus.Several"/> if it is
    /// not known which one renews it, <see cref="AgilityStatus.Refused"/> if what is asked cannot be done.
    /// </exception>
    public static Renewed Renew(Client client, string certificate, RenewOptions? options = null) =>
        Renew(client, Id.Of(certificate), options);

    /// <summary>
    /// <see cref="Renew(Client, string, RenewOptions?)"/> of a certificate that may be an <see cref="Id.Reference"/>, a
    /// <i>Reference</i> of KMIP 3.0. From 1.4.0 on, a reference.
    /// </summary>
    public static Renewed Renew(Client client, Id certificate, RenewOptions? options = null) =>
        Steps.Now(RenewWith(Steps.Sender.Of(client), certificate, options));

    /// <summary>
    /// <see cref="Renew(Client, string, RenewOptions?)"/> over the connections of <paramref name="pool"/>, without blocking a thread.
    /// <para>
    /// A cancelled one stops before its next request, never in the middle of one that may make the new certificate: once it is
    /// made this gives what was done, with the rest in <see cref="Renewed.Problems"/>.
    /// </para>
    /// </summary>
    public static Task<Renewed> RenewAsync(
        AsyncPool pool, string certificate, RenewOptions? options = null, CancellationToken cancellationToken = default) =>
        RenewAsync(pool, Id.Of(certificate), options, cancellationToken);

    /// <summary>
    /// <see cref="Renew(Client, Id, RenewOptions?)"/> over the connections of <paramref name="pool"/>, without blocking a
    /// thread. From 1.4.0 on.
    /// </summary>
    public static Task<Renewed> RenewAsync(
        AsyncPool pool, Id certificate, RenewOptions? options = null, CancellationToken cancellationToken = default) =>
        RenewWith(Steps.Sender.Of(pool, cancellationToken), certificate, options);

    /// <summary>
    /// <see cref="Renew(Client, Id, RenewOptions?)"/> a request at a time, which the program sends with a client of KMIP <paramref name="version"/>. From
    /// 1.6.0 on.
    /// </summary>
    public static Steps<Renewed> RenewSteps(KmipVersion version, Id certificate, RenewOptions? options = null) =>
        new(version, sender => RenewWith(sender, certificate, options));

    private static Task<Renewed> RenewWith(Steps.Sender sender, Id certificate, RenewOptions? options)
    {
        options ??= new RenewOptions();
        return Steps.Start(sender, makes: true, arena =>
        {
            KmipAgilityRenewal renewal = default;
            renewal.Size = (nuint)sizeof(KmipAgilityRenewal);
            _ = AgilityNative.IsReference(certificate); // another kind is refused
            renewal.Certificate = arena.WriteId(certificate, nameof(certificate));
            renewal.Offset = arena.WriteOptionalUInt(Guard.Seconds(options.Offset));
            renewal.PublicKey = arena.WriteId(options.PublicKeyId, nameof(options.PublicKey));
            renewal.CertificateRequest = arena.WriteBytes(options.CertificateRequest);
            if (options.Attributes.Count > 0)
            {
                renewal.Attributes = arena.WriteBytes(
                    Item.Structure(Tag.Attributes, options.Attributes).Encode(Encoding.Ttlv));
            }
            AgilityException.Check(
                AgilityNative.kmip_agility_renewal_start(
                    (nint)(&renewal), (uint)sender.Version, out nint steps, out nint error),
                error);
            return steps;
        }).Then(done => Json.Read(done.Json!, Renewed.Of));
    }
}
