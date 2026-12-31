#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace KmipKit.Agility;

/// <summary>The JSON the library gives.</summary>
internal static class Json
{
    /// <summary>What <paramref name="of"/> reads of <paramref name="text"/>.</summary>
    /// <exception cref="AgilityException"><see cref="AgilityStatus.Internal"/> if it cannot be read.</exception>
    internal static T Read<T>(string text, Func<JsonElement, T> of)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(text);
            return of(document.RootElement);
        }
        catch (Exception unreadable) when (unreadable
            is JsonException or InvalidOperationException or KeyNotFoundException or FormatException)
        {
            throw new AgilityException(
                AgilityStatus.Internal, $"kmipkit-agility: the library's JSON cannot be read: {unreadable.Message}");
        }
    }

    /// <summary>The value <paramref name="name"/>; null if it is null or is not there.</summary>
    internal static JsonElement? Value(this JsonElement json, string name) =>
        json.TryGetProperty(name, out JsonElement value) && value.ValueKind != JsonValueKind.Null ? value : null;

    internal static string? Text(this JsonElement json, string name) => json.Value(name)?.GetString();

    /// <summary>A text that is always there.</summary>
    internal static string Word(this JsonElement json, string name) =>
        json.GetProperty(name).GetString() ?? throw new FormatException($"{name} is null");

    /// <summary>The object <paramref name="json"/> as it is written, without the field <paramref name="name"/>.</summary>
    internal static string Without(JsonElement json, string name)
    {
        if (!json.TryGetProperty(name, out _))
        {
            return json.GetRawText();
        }
        IEnumerable<string> kept = json.EnumerateObject()
            .Where(field => field.Name != name)
            .Select(field => $"\"{JsonEncodedText.Encode(field.Name)}\":{field.Value.GetRawText()}");
        return $"{{{string.Join(',', kept)}}}";
    }

    /// <summary>The JSON of a list of texts.</summary>
    internal static JsonArray Texts(IEnumerable<string> texts) => new([.. texts.Select(text => JsonValue.Create(text))]);

    /// <summary>
    /// The identifier <paramref name="name"/>, of the kind next to it (none, from a library before 1.5.0); or null.
    /// </summary>
    internal static Id? Id(this JsonElement json, string name) =>
        AgilityNative.Named(json.Text(name), json.Number(name + "_kind") ?? 0);

    internal static uint? Number(this JsonElement json, string name) => json.Value(name)?.GetUInt32();

    internal static IReadOnlyList<T> All<T>(this JsonElement list, Func<JsonElement, T> of) =>
        Array.AsReadOnly(list.EnumerateArray().Select(of).ToArray());
}

// ---- what a KMS can do (docs/agility.md#can-the-kms-do-it)

/// <summary>Whether a KMS can make the key of a recipe.</summary>
public enum Capability
{
    /// <summary>Nothing says; or an answer of a newer library that this package does not know.</summary>
    Unknown,

    /// <summary>The verification made such a key on this product, over this version of KMIP.</summary>
    Yes,

    /// <summary>
    /// The server does not say it can, that version of KMIP does not have what the recipe asks, or the verification was
    /// refused such a key.
    /// </summary>
    No,
}

/// <summary>What a check found of one recipe.</summary>
/// <param name="Recipe">The recipe's name.</param>
/// <param name="Can">Whether the KMS can make its key.</param>
/// <param name="Why">Why, in words.</param>
public sealed record RecipeCheck(string Recipe, Capability Can, string Why);

/// <summary>
/// The version of a product whose verification a <see cref="KmsReport"/> compares with: the server's own may be another.
/// </summary>
/// <param name="Product">The product.</param>
/// <param name="Version">The version verified.</param>
public sealed record MeasuredOn(string Product, string Version);

/// <summary>What a KMS can do of what a policy asks (<see cref="Policy.Check"/>).</summary>
/// <param name="VendorIdentification"><i>Vendor Identification</i>, as the server says it, or null.</param>
/// <param name="ServerName"><i>Server Name</i>, as the server says it, or null.</param>
/// <param name="ProductName"><i>Product Name</i>, as the server says it, or null.</param>
/// <param name="ServerVersion"><i>Server Version</i>, as the server says it, or null.</param>
/// <param name="Version">
/// The version of KMIP of the connection; null for one of a newer library that <see cref="KmipVersion"/> does not have.
/// </param>
/// <param name="Measured">
/// What the recipes were compared with; null if the product is not recognised, or was not verified over this version of
/// KMIP.
/// </param>
/// <param name="Recipes">Each recipe of the policy, in its order.</param>
public sealed record KmsReport(
    string? VendorIdentification,
    string? ServerName,
    string? ProductName,
    string? ServerVersion,
    KmipVersion? Version,
    MeasuredOn? Measured,
    IReadOnlyList<RecipeCheck> Recipes)
{
    internal static KmsReport Of(JsonElement json)
    {
        string? kmip = json.Text("kmip");
        KmipVersion? version = null;
        foreach (KmipVersion known in KmipVersionExtensions.All)
        {
            if (known.Label() == kmip)
            {
                version = known;
            }
        }
        return new KmsReport(
            json.Text("vendor"),
            json.Text("server"),
            json.Text("product"),
            json.Text("server_version"),
            version,
            json.Value("measured") is { } on ? new MeasuredOn(on.Word("product"), on.Word("version")) : null,
            json.GetProperty("recipes").All(recipe => new RecipeCheck(
                recipe.Word("recipe"),
                recipe.Word("can") switch
                {
                    "yes" => Capability.Yes,
                    "no" => Capability.No,
                    _ => Capability.Unknown,
                },
                recipe.Word("why"))))
        {
            Json = Agility.Json.Without(json, "name"),
        };
    }

    /// <summary>
    /// The library's JSON of it, as it was read: the document that every language gives. Null in one that a program made.
    /// From 1.6.0 on.
    /// </summary>
    public string? Json { get; init; }

    private (string?, string?, string?, string?, KmipVersion?, MeasuredOn?, IReadOnlyList<RecipeCheck>) Compared =>
        (VendorIdentification, ServerName, ProductName, ServerVersion, Version, Measured, Recipes);

    /// <summary>Whether they say the same: <see cref="Json"/> says it again, and is not compared.</summary>
    public bool Equals(KmsReport? other) => other is not null && Compared.Equals(other.Compared);

    /// <inheritdoc/>
    public override int GetHashCode() => Compared.GetHashCode();
}

/// <summary>One connection registered with <see cref="Store.CheckWith(string, ServerConnection)"/>, checked.</summary>
/// <param name="Name">The name it was registered with.</param>
/// <param name="Report">The report; null if the KMS could not be asked.</param>
/// <param name="Error">Why it could not be asked; null if there is a report.</param>
public sealed record KmsCheck(string Name, KmsReport? Report, string? Error)
{
    internal static KmsCheck Of(JsonElement json)
    {
        string? error = json.Text("error");
        return new KmsCheck(json.Word("name"), error is null ? KmsReport.Of(json) : null, error);
    }
}

/// <summary>How a program answered to a check.</summary>
public enum CheckState
{
    /// <summary>A state of a newer library that this package does not know yet.</summary>
    Other,

    /// <summary>It checked its KMSs.</summary>
    Checked,

    /// <summary>It registered no connection to check.</summary>
    NoConnections,

    /// <summary>It cannot read the policy, which is valid for the server (another version of the library).</summary>
    Invalid,

    /// <summary>It does not know how to check.</summary>
    Unsupported,

    /// <summary>The server knows the program, and it has no connection that listens now.</summary>
    NotConnected,

    /// <summary>It did not answer in time, or its connection ended.</summary>
    NoAnswer,

    /// <summary>
    /// It refused the question, its answer cannot be read, or it has no line in <c>clients.yaml</c> any more and was not
    /// asked.
    /// </summary>
    Failed,
}

/// <summary>What a program answered to a check, or why there is no answer.</summary>
/// <param name="State">How it answered.</param>
/// <param name="Connections">With <see cref="CheckState.Checked"/>, its KMSs, each apart; else none.</param>
/// <param name="Why">With <see cref="CheckState.Invalid"/> and <see cref="CheckState.Failed"/>, why; else null.</param>
public sealed record CheckOutcome(CheckState State, IReadOnlyList<KmsCheck> Connections, string? Why)
{
    internal static CheckOutcome Of(JsonElement json) => new(
        json.Word("state") switch
        {
            "checked" => CheckState.Checked,
            "no connections" => CheckState.NoConnections,
            "invalid" => CheckState.Invalid,
            "unsupported" => CheckState.Unsupported,
            "not connected" => CheckState.NotConnected,
            "no answer" => CheckState.NoAnswer,
            "failed" => CheckState.Failed,
            _ => CheckState.Other,
        },
        json.Value("connections")?.All(KmsCheck.Of) ?? [],
        json.Text("why"));
}

/// <summary>What one program answered to <see cref="CentralServer.Check"/>.</summary>
/// <param name="Cn">The Common Name of the program's certificate.</param>
/// <param name="Connection">
/// The number of its connection, from 1, as in the server's status: two programs may have one name; null if it is not
/// connected.
/// </param>
/// <param name="Outcome">What it answered.</param>
/// <param name="HasTrouble">
/// Whether it did not answer, or one of its KMSs could not be asked or cannot make the key of a recipe; a recipe not
/// known, or a program without connections to check, is not trouble.
/// </param>
public sealed record CheckAnswer(string Cn, ulong? Connection, CheckOutcome Outcome, bool HasTrouble)
{
    internal static IReadOnlyList<CheckAnswer> All(JsonElement json) => json.All(answer => new CheckAnswer(
        answer.Word("cn"),
        answer.Value("connection")?.GetUInt64(),
        CheckOutcome.Of(answer.GetProperty("outcome")),
        answer.GetProperty("trouble").GetBoolean())
    {
        Json = answer.GetRawText(),
    });

    /// <summary>
    /// The library's JSON of it, as it was read: the document that every language gives. Null in one that a program made.
    /// From 1.6.0 on.
    /// </summary>
    public string? Json { get; init; }

    private (string, ulong?, CheckOutcome, bool) Compared => (Cn, Connection, Outcome, HasTrouble);

    /// <summary>Whether they say the same: <see cref="Json"/> says it again, and is not compared.</summary>
    public bool Equals(CheckAnswer? other) => other is not null && Compared.Equals(other.Compared);

    /// <inheritdoc/>
    public override int GetHashCode() => Compared.GetHashCode();
}

// ---- what a central server knows of each connection

/// <summary>What a program answered when it was sent a version of a policy.</summary>
public enum DeliveryAnswer
{
    /// <summary>An answer of a newer library that this package does not know.</summary>
    Other,

    /// <summary>It is in force there.</summary>
    Applied,

    /// <summary>It refused it: invalid, not signed, older than the version in force, or below its floor.</summary>
    Refused,

    /// <summary>It could not be sent, or the answer read: the connection ended.</summary>
    Failed,

    /// <summary>The policy is no longer given to it, and it keeps it: signatures, or another policy needs it.</summary>
    Kept,
}

/// <summary>The last version of a policy that a central server sent to a program, and its answer.</summary>
/// <param name="Policy">The name of the policy.</param>
/// <param name="Object">
/// The <i>Unique Identifier</i> of the version sent, the <c>version</c> of that policy in <see cref="CentralServer.Status"/>.
/// </param>
/// <param name="Answer">What the program answered.</param>
/// <param name="Why">
/// Why; null if it is <see cref="DeliveryAnswer.Applied"/>. The program may have written it: escape its control characters
/// before a terminal or a log sees it.
/// </param>
public sealed record Delivery(string Policy, string Object, DeliveryAnswer Answer, string? Why)
{
    internal static Delivery Of(JsonElement json) => new(
        json.Word("policy"),
        json.Word("object"),
        json.Word("answer") switch
        {
            "applied" => DeliveryAnswer.Applied,
            "refused" => DeliveryAnswer.Refused,
            "failed" => DeliveryAnswer.Failed,
            "kept" => DeliveryAnswer.Kept,
            _ => DeliveryAnswer.Other,
        },
        json.Text("why"));
}

/// <summary>A policy that a central server gives (<see cref="CentralServer.Policies"/>). From 1.4.0 on.</summary>
/// <param name="Name">The name of the policy.</param>
/// <param name="UniqueIdentifier">
/// The <i>Unique Identifier</i> of the version it gives: the <see cref="Delivery.Object"/> of a delivery.
/// </param>
public sealed record PublishedPolicy(string Name, string UniqueIdentifier);

/// <summary>What a central server knows of a connection (<see cref="CentralServer.Clients"/>).</summary>
/// <param name="Number">The number of the connection, from 1, in the order they were accepted.</param>
/// <param name="Identity">The subject of the client's certificate (<c>CN=payments, O=Example</c>).</param>
/// <param name="Address">From where it connected, host and port; null if it is not known.</param>
/// <param name="Connected">Whether the connection is open.</param>
/// <param name="Listening">Whether new versions are pushed on it.</param>
/// <param name="Policies">
/// The policies <c>clients.yaml</c> gives it; null if no line matches it: it is refused.
/// </param>
/// <param name="Deliveries">The last version of each policy sent, and the answer.</param>
public sealed record ClientReport(
    ulong Number,
    string Identity,
    string? Address,
    bool Connected,
    bool Listening,
    IReadOnlyList<string>? Policies,
    IReadOnlyList<Delivery> Deliveries)
{
    internal static IReadOnlyList<ClientReport> All(JsonElement json) => json.All(client => new ClientReport(
        client.GetProperty("number").GetUInt64(),
        client.Word("identity"),
        client.Text("address"),
        client.GetProperty("connected").GetBoolean(),
        client.GetProperty("listening").GetBoolean(),
        client.Value("policies")?.All(name => name.GetString()!),
        client.GetProperty("deliveries").All(Delivery.Of))
    {
        Json = client.GetRawText(),
    });

    /// <summary>
    /// The library's JSON of it, as it was read: the document that every language gives. Null in one that a program made.
    /// From 1.6.0 on.
    /// </summary>
    public string? Json { get; init; }

    private (ulong, string, string?, bool, bool, IReadOnlyList<string>?, IReadOnlyList<Delivery>) Compared =>
        (Number, Identity, Address, Connected, Listening, Policies, Deliveries);

    /// <summary>Whether they say the same: <see cref="Json"/> says it again, and is not compared.</summary>
    public bool Equals(ClientReport? other) => other is not null && Compared.Equals(other.Compared);

    /// <inheritdoc/>
    public override int GetHashCode() => Compared.GetHashCode();
}

/// <summary>
/// What a central server knows, read from the JSON of <see cref="CentralServer.Status"/> or of its <c>status.json</c>
/// (<see cref="Of"/>). From 1.4.0 on.
/// </summary>
/// <param name="Policies">Each policy published, by name.</param>
/// <param name="Clients">Each program that listens or listened, and each refused.</param>
/// <param name="Problems">What is wrong now: files left out, assignments not put in force.</param>
/// <param name="HasTrouble">
/// Whether something needs a person, as the library says it: a problem, a program that no line of <c>clients.yaml</c>
/// names, a policy that a program refused, or a status written over 60 seconds ago (from 1.6.0 on).
/// </param>
public sealed record CentralStatus(
    IReadOnlyList<PolicyStatus> Policies,
    IReadOnlyList<ClientStatus> Clients,
    IReadOnlyList<string> Problems,
    bool HasTrouble)
{
    /// <summary>
    /// When it was written: the server writes its file every 10 seconds. Null in the file of a server older than 1.6.0.
    /// </summary>
    public DateTimeOffset? Written { get; init; }

    /// <summary>The status that <paramref name="json"/> says.</summary>
    /// <param name="json">
    /// What <see cref="CentralServer.Status"/> gave, or the text of a <c>status.json</c>.
    /// </param>
    /// <exception cref="AgilityException"><see cref="AgilityStatus.InvalidArgument"/> if it is not a status.</exception>
    public static CentralStatus Of(string json)
    {
        using var arena = new MarshalArena();
        AgilityException.Check(
            AgilityNative.kmip_agility_status_has_trouble(arena.Required(json), out byte trouble, out nint error), error);
        return Json.Read(json, status => new CentralStatus(
            status.GetProperty("policies").All(PolicyStatus.Of),
            status.GetProperty("clients").All(ClientStatus.Of),
            status.GetProperty("problems").All(problem => problem.GetString()!),
            trouble != 0)
        {
            Written = status.Value("written") is { } at ? DateTimeOffset.FromUnixTimeSeconds(at.GetInt64()) : null,
        });
    }

    internal static DateTimeOffset Since(JsonElement json) =>
        DateTimeOffset.FromUnixTimeSeconds(json.GetProperty("since").GetInt64());
}

/// <summary>A policy that a central server publishes. From 1.4.0 on.</summary>
/// <param name="Name">Its name.</param>
/// <param name="Version">The <i>Unique Identifier</i> of the version published.</param>
/// <param name="Serial">Its serial.</param>
/// <param name="Deprecated">Whether that version says <c>deprecated: true</c>.</param>
/// <param name="Since">When it was published.</param>
public sealed record PolicyStatus(string Name, string Version, ulong Serial, bool Deprecated, DateTimeOffset Since)
{
    internal static PolicyStatus Of(JsonElement json) => new(
        json.Word("name"),
        json.Word("version"),
        json.GetProperty("serial").GetUInt64(),
        json.Word("state") == "deprecated",
        CentralStatus.Since(json));
}

/// <summary>A program, as one of its connections shows it to a central server. From 1.4.0 on.</summary>
/// <param name="Number">The number of the connection.</param>
/// <param name="Identity">The subject of its certificate.</param>
/// <param name="Cn">The Common Name of its certificate, or null.</param>
/// <param name="Line">
/// The line of <c>clients.yaml</c> that decides for it, from 1; null if none matches: it is refused.
/// </param>
/// <param name="Connected">Whether the connection is open.</param>
/// <param name="Since">Since when it is connected or, once it ended, since when it is gone.</param>
/// <param name="Policies">Each policy it is given, or keeps, and where it stands.</param>
public sealed record ClientStatus(
    ulong Number,
    string Identity,
    string? Cn,
    int? Line,
    bool Connected,
    DateTimeOffset Since,
    IReadOnlyList<PolicyStanding> Policies)
{
    internal static ClientStatus Of(JsonElement json) => new(
        json.GetProperty("number").GetUInt64(),
        json.Word("identity"),
        json.Text("cn"),
        json.Value("line")?.GetInt32(),
        json.GetProperty("connected").GetBoolean(),
        CentralStatus.Since(json),
        json.GetProperty("policies").All(PolicyStanding.Of));
}

/// <summary>Where a program stands with a policy. From 1.4.0 on.</summary>
/// <param name="Policy">The name of the policy.</param>
/// <param name="State">Where it stands.</param>
/// <param name="Why">
/// Why, if it is <see cref="PolicyStandingState.Refused"/> or <see cref="PolicyStandingState.Kept"/>; otherwise null. The
/// program may have written it: escape its control characters before a terminal or a log sees it.
/// </param>
public sealed record PolicyStanding(string Policy, PolicyStandingState State, string? Why)
{
    internal static PolicyStanding Of(JsonElement json) => new(
        json.Word("policy"),
        json.Word("state") switch
        {
            "applied" => PolicyStandingState.Applied,
            "deprecated" => PolicyStandingState.Deprecated,
            "refused" => PolicyStandingState.Refused,
            "kept" => PolicyStandingState.Kept,
            "pending" => PolicyStandingState.Pending,
            _ => PolicyStandingState.Other,
        },
        json.Text("why"));
}

/// <summary>Where a program stands with a policy. From 1.4.0 on.</summary>
public enum PolicyStandingState
{
    /// <summary>A state of a newer library that this package does not know.</summary>
    Other,

    /// <summary>The version published is in force there.</summary>
    Applied,

    /// <summary>The version published says <c>deprecated: true</c>, and the policy is no longer applied there.</summary>
    Deprecated,

    /// <summary>It refused the version published.</summary>
    Refused,

    /// <summary>It is no longer given it, and keeps it: signatures, or another policy needs it.</summary>
    Kept,

    /// <summary>It has not answered for the version published yet.</summary>
    Pending,
}

// ---- rotation and migration

/// <summary>What a <see cref="RotationProblem"/> is.</summary>
public enum RotationProblemKind
{
    /// <summary>A kind of a newer library that this package does not know.</summary>
    Other,

    /// <summary>
    /// A new key does not have the name: another program rotated the key first, or the server does not move names. A
    /// migration that stopped before its end always has it: call it again.
    /// </summary>
    NameNotMoved,

    /// <summary>A new key is not <i>Active</i>, and does not wait for an <i>Offset</i>.</summary>
    NotActive,

    /// <summary>A date of a new key ends its use, or will before its next rotation.</summary>
    Dates,

    /// <summary>
    /// With an <i>Offset</i>, a replaced key was not left <i>Active</i>: no key protects data until it passes.
    /// </summary>
    ReplacedNotActive,

    /// <summary>A new key does not have the mark of the policies in force.</summary>
    NotMarked,

    /// <summary>Something could not be read, so it is not known to be right.</summary>
    Unread,

    /// <summary>
    /// The server made a key that is not what the recipe says, or answered with the one to replace. A rotation neither
    /// activates nor marks it; a migration does not move the name to it.
    /// </summary>
    NotAsRecipe,

    /// <summary>
    /// Of a migration: the links between the two keys could not be written, or one has another: another program replaces
    /// the key too. The name was not moved.
    /// </summary>
    NotLinked,

    /// <summary>Of a migration: the replaced key has other names, which lead to it.</summary>
    OtherNames,

    /// <summary>
    /// Of a renewal: the new certificate is not for the subject, the names or the key it had to be, or the server answered
    /// with the one to replace. Do not install it. From 1.3.0 on.
    /// </summary>
    NotAsReplaced,

    /// <summary>
    /// Of a migration: the trial of the new pair could not be made, as when the program may not sign
    /// (<see cref="MigrateOptions.Trial"/>). The name was not moved. From 2.0.0 on.
    /// </summary>
    NotTried,

    /// <summary>
    /// Of a migration: in the trial, the server did not say <i>Valid</i> of what the new pair signed, or said it of another
    /// text. The name was not moved. From 2.0.0 on.
    /// </summary>
    WrongAnswer,
}

/// <summary>
/// Something that is not as it should be after a <see cref="Guard.Rotate"/>, a <see cref="Guard.Migrate"/> or a
/// <see cref="Certificates.Renew(Client, string, RenewOptions?)"/>, although the new key or certificate was made.
/// </summary>
/// <param name="Kind">What it is, for a program to decide by.</param>
/// <param name="Message">
/// The same in words, with the identifier of the key; text of a server: escape its control characters before a terminal
/// sees it.
/// </param>
public sealed record RotationProblem(RotationProblemKind Kind, string Message)
{
    internal static RotationProblem Of(JsonElement json) => new(
        json.Word("kind") switch
        {
            "name not moved" => RotationProblemKind.NameNotMoved,
            "not active" => RotationProblemKind.NotActive,
            "dates" => RotationProblemKind.Dates,
            "replaced not active" => RotationProblemKind.ReplacedNotActive,
            "not marked" => RotationProblemKind.NotMarked,
            "unread" => RotationProblemKind.Unread,
            "not as recipe" => RotationProblemKind.NotAsRecipe,
            "not linked" => RotationProblemKind.NotLinked,
            "other names" => RotationProblemKind.OtherNames,
            "not as replaced" => RotationProblemKind.NotAsReplaced,
            "not tried" => RotationProblemKind.NotTried,
            "wrong answer" => RotationProblemKind.WrongAnswer,
            _ => RotationProblemKind.Other,
        },
        json.Word("message"));
}

/// <summary>
/// What <see cref="Guard.Rotate"/> or <see cref="Guard.Migrate"/> did. A state is one of the numbers of
/// <see cref="Spec.State"/>, read afterwards; null if it could not be read, and those of the public keys if it is not a
/// pair.
/// </summary>
/// <param name="Created">The new key, which has the name now.</param>
/// <param name="State">Its state.</param>
/// <param name="PublicState">The state of its public key.</param>
/// <param name="Replaced">The key it replaces, which the server keeps: what decrypts the data encrypted before.</param>
/// <param name="ReplacedState">The state the server left it in.</param>
/// <param name="ReplacedPublicState">The state of its public key.</param>
/// <param name="Problems">What is not as it should be; empty if nothing is.</param>
public sealed record Rotated(
    Created Created,
    uint? State,
    uint? PublicState,
    Created Replaced,
    uint? ReplacedState,
    uint? ReplacedPublicState,
    IReadOnlyList<RotationProblem> Problems)
{
    internal static Rotated Of(JsonElement json)
    {
        JsonElement created = json.GetProperty("created");
        JsonElement replaced = json.GetProperty("replaced");
        return new Rotated(
            Key(created),
            created.Number("state"),
            created.Number("public_state"),
            Key(replaced),
            replaced.Number("state"),
            replaced.Number("public_state"),
            json.GetProperty("problems").All(RotationProblem.Of));
    }

    private static Created Key(JsonElement json) => new(json.Id("unique_identifier")!, json.Id("public_key"));
}

/// <summary>The options of <see cref="Guard.Migrate"/>. From 2.0.0 on.</summary>
public sealed record MigrateOptions
{
    /// <summary>
    /// Whether the new pair signs something of the library's own, and has it verified, before the name moves to it; true by
    /// default. Turn it off if this program may not sign. Only pairs of Ed25519, Ed448, ML-DSA and SLH-DSA are tried.
    /// </summary>
    public bool Trial { get; init; } = true;
}

/// <summary>
/// A key of a <see cref="MigrationPlan"/>. What is null, the server or the recipe did not say. From 2.0.0 on.
/// </summary>
/// <param name="UniqueIdentifier">The key; null if it is still to be made.</param>
/// <param name="Algorithm">A number of <see cref="Spec.CryptographicAlgorithm"/>.</param>
/// <param name="Length">Its <i>Cryptographic Length</i>, in bits.</param>
/// <param name="Usage">The numbers of <see cref="Spec.CryptographicUsageMask"/>, together.</param>
/// <param name="State">A number of <see cref="Spec.State"/>; null too if it is still to be made.</param>
public sealed record PlannedKey(Id? UniqueIdentifier, uint? Algorithm, int? Length, uint? Usage, uint? State)
{
    internal static PlannedKey Of(JsonElement json) => new(
        json.Id("unique_identifier"),
        json.Number("algorithm"),
        json.Value("length")?.GetInt32(),
        json.Number("usage"),
        json.Number("state"));
}

/// <summary>
/// What <see cref="Guard.Migrate"/> would do, as the server was when it was asked. It is advice: <c>Migrate</c> looks at
/// everything again. <see cref="ToString"/> says it all, for a person. From 2.0.0 on.
/// </summary>
/// <param name="Recipe">The recipe of the new key.</param>
/// <param name="Name">The name that moves.</param>
/// <param name="Replaced">The key that loses the name, which stays in the server (of a pair, the private one).</param>
/// <param name="ReplacedPublic">Of a pair, its public key; null otherwise.</param>
/// <param name="Replacement">The key that gets the name.</param>
/// <param name="ReplacementPublic">Of a pair, its public key; null otherwise.</param>
/// <param name="GoesOn">
/// Whether an earlier migration made the new key and did not end: <c>Migrate</c> goes on with it, and makes no other.
/// </param>
/// <param name="Certificates">
/// The certificates of the replaced public key, as its <i>Certificate Link</i> says: they are not of the new one, which needs
/// its own. Null if the server did not let it be read.
/// </param>
/// <param name="OtherOperation">
/// The usages of the replaced key, or of its public key, that neither new one has, as numbers of
/// <see cref="Spec.CryptographicUsageMask"/> together: 0 if none, null if a usage is not known.
/// </param>
/// <param name="Trial">
/// Whether the new pair is tried before it gets the name, unless <see cref="MigrateOptions.Trial"/> turns it off; null if the
/// server did not say whether its uses are counted.
/// </param>
/// <param name="Text">All of it in words, a line for each thing.</param>
public sealed record MigrationPlan(
    string Recipe,
    string Name,
    PlannedKey Replaced,
    PlannedKey? ReplacedPublic,
    PlannedKey Replacement,
    PlannedKey? ReplacementPublic,
    bool GoesOn,
    IReadOnlyList<Id>? Certificates,
    uint? OtherOperation,
    bool? Trial,
    string Text)
{
    /// <summary><see cref="Text"/>.</summary>
    public override string ToString() => Text;

    internal static MigrationPlan Of(JsonElement json) => new(
        json.Word("recipe"),
        json.Word("name"),
        PlannedKey.Of(json.GetProperty("replaced")),
        Public(json, "replaced_public"),
        PlannedKey.Of(json.GetProperty("replacement")),
        Public(json, "replacement_public"),
        json.GetProperty("goes_on").GetBoolean(),
        json.Value("certificates")?.All(one => one.Id("unique_identifier")!),
        json.Number("other_operation"),
        json.Value("trial")?.GetBoolean(),
        json.Word("text"));

    private static PlannedKey? Public(JsonElement json, string name) =>
        json.Value(name) is { } key ? PlannedKey.Of(key) : null;
}

// ---- the inventory

/// <summary>Which policies a key was made under, as its mark says.</summary>
public enum MadeUnder
{
    /// <summary>Its mark cannot be read; or an answer of a newer library that this package does not know.</summary>
    Unknown,

    /// <summary>Those in force.</summary>
    InForce,

    /// <summary>Another version, or another set of policies.</summary>
    Other,

    /// <summary>It has no mark.</summary>
    Unmarked,

    /// <summary>Not looked at, in an inventory without policies (<see cref="Inventory.Read(Client, int)"/>). From 1.4.0 on.</summary>
    NotAsked,
}

/// <summary>What the rules in force say of a key made today.</summary>
public enum RulesAnswer
{
    /// <summary>Something is not known; or an answer of a newer library that this package does not know.</summary>
    Unknown,

    /// <summary>It could be made today.</summary>
    Allowed,

    /// <summary>A rule refuses it.</summary>
    Refused,

    /// <summary>They were not asked, in an inventory without policies (<see cref="Inventory.Read(Client, int)"/>). From 1.4.0 on.</summary>
    NotAsked,
}

/// <summary>Whether the rules in force would allow a key to be made today.</summary>
/// <param name="Answer">What they say.</param>
/// <param name="Policy">With <see cref="RulesAnswer.Refused"/>, the policy; else null.</param>
/// <param name="Rule">With <see cref="RulesAnswer.Refused"/>, its rule; else null.</param>
/// <param name="Why">Why it is refused, or what is not known; null if it is allowed.</param>
public sealed record RulesToday(RulesAnswer Answer, string? Policy, string? Rule, string? Why)
{
    /// <summary>What <see cref="Of"/> reads.</summary>
    internal JsonObject Written() => new()
    {
        ["rules"] = Answer switch
        {
            RulesAnswer.Allowed => "allowed",
            RulesAnswer.Refused => "refused",
            _ => "unknown",
        },
        ["policy"] = Policy,
        ["rule"] = Rule,
        ["why"] = Why,
    };

    internal static RulesToday Of(JsonElement json) => new(
        json.Word("rules") switch
        {
            "allowed" => RulesAnswer.Allowed,
            "refused" => RulesAnswer.Refused,
            _ => RulesAnswer.Unknown,
        },
        json.Text("policy"),
        json.Text("rule"),
        json.Text("why"));
}

/// <summary>A policy that the mark of a key names.</summary>
/// <param name="Name">Its name.</param>
/// <param name="Version">Its version, 16 digits of its text's SHA-256.</param>
/// <param name="Serial">Its serial.</param>
public sealed record MarkedPolicy(string Name, string Version, ulong Serial);

/// <summary>
/// A key of an <see cref="Inventory"/>. Its texts come from the server: escape their control characters before a terminal
/// sees them. In an inventory without policies (<see cref="Inventory.Read(Client, int)"/>) nothing is said of them:
/// <c>MadeUnder</c> and <c>Today.Answer</c> are <c>NotAsked</c>, <c>Policies</c> is empty, and <c>Recipe</c> and
/// <c>Due</c> are null.
/// </summary>
/// <param name="UniqueIdentifier">Its <i>Unique Identifier</i>.</param>
/// <param name="ObjectType">Its type, a number of <see cref="Spec.ObjectType"/>.</param>
/// <param name="Names">Its names.</param>
/// <param name="State">A number of <see cref="Spec.State"/>, or null if the server does not say it.</param>
/// <param name="Algorithm">A number of <see cref="Spec.CryptographicAlgorithm"/>, or null.</param>
/// <param name="Length">Its <i>Cryptographic Length</i>, or null.</param>
/// <param name="MadeUnder">Which policies it was made under.</param>
/// <param name="Policies">The policies its mark names.</param>
/// <param name="Recipe">The recipe its mark names, or null.</param>
/// <param name="Today">Whether the rules would allow it today.</param>
/// <param name="Due">Whether it is older than its recipe's <c>rotate_every</c>; null if it is not known.</param>
/// <param name="Error">
/// Why the key could not be read, or null; in an inventory without policies, also which attribute the server gave and
/// cannot be read.
/// </param>
public sealed record InventoryKey(
    Id UniqueIdentifier,
    uint ObjectType,
    IReadOnlyList<string> Names,
    uint? State,
    uint? Algorithm,
    int? Length,
    MadeUnder MadeUnder,
    IReadOnlyList<MarkedPolicy> Policies,
    string? Recipe,
    RulesToday Today,
    bool? Due,
    string? Error)
{
    /// <summary>What <see cref="Of"/> reads, but the kind of the identifier, which no export says.</summary>
    internal JsonObject Written()
    {
        var json = new JsonObject
        {
            ["unique_identifier"] = UniqueIdentifier.Text,
            ["object_type"] = ObjectType,
            ["names"] = Json.Texts(Names),
            ["state"] = State,
            ["algorithm"] = Algorithm,
            ["length"] = Length,
            ["quantum_safe"] = QuantumSafe,
            ["error"] = Error,
        };
        if (MadeUnder == MadeUnder.NotAsked)
        {
            return json;
        }
        json["made_under"] = MadeUnder switch
        {
            MadeUnder.InForce => "in force",
            MadeUnder.Other => "other",
            MadeUnder.Unmarked => "unmarked",
            _ => "unknown",
        };
        json["policies"] = new JsonArray([.. Policies.Select(policy => new JsonObject
        {
            ["name"] = policy.Name,
            ["version"] = policy.Version,
            ["serial"] = policy.Serial,
        })]);
        json["recipe"] = Recipe;
        json["today"] = Today.Written();
        json["due"] = Due;
        return json;
    }

    internal static InventoryKey Of(JsonElement json) => new(
        json.Id("unique_identifier")!,
        json.GetProperty("object_type").GetUInt32(),
        json.GetProperty("names").All(name => name.GetString()!),
        json.Number("state"),
        json.Number("algorithm"),
        json.Value("length")?.GetInt32(),
        json.Text("made_under") switch
        {
            null => MadeUnder.NotAsked,
            "in force" => MadeUnder.InForce,
            "other" => MadeUnder.Other,
            "unmarked" => MadeUnder.Unmarked,
            _ => MadeUnder.Unknown,
        },
        json.Value("policies")?.All(policy => new MarkedPolicy(
            policy.Word("name"), policy.Word("version"), policy.GetProperty("serial").GetUInt64())) ?? [],
        json.Text("recipe"),
        json.Value("today") is { } today
            ? RulesToday.Of(today)
            : new RulesToday(RulesAnswer.NotAsked, null, null, null),
        json.Value("due")?.GetBoolean(),
        json.Text("error"))
    {
        QuantumSafe = json.Value("quantum_safe")?.GetBoolean(),
    };

    /// <summary>
    /// Whether it resists a quantum computer, from its algorithm and length; null if it is not known (from 1.2.0 on).
    /// </summary>
    public bool? QuantumSafe { get; init; }
}

/// <summary>
/// The keys a client sees (<see cref="Guard.Inventory(Client, int)"/>, or <see cref="Read(Client, int)"/> without policies).
/// </summary>
/// <param name="Keys">The keys.</param>
/// <param name="Complete">False if the server did not give every key it says it has.</param>
public sealed record Inventory(IReadOnlyList<InventoryKey> Keys, bool Complete)
{
    /// <summary>
    /// The keys <paramref name="client"/> sees, compared with nothing: for a program without policies that wants to know
    /// what is in the server. It needs no <see cref="Guard"/>. It only reads: a <i>Locate</i> for each page of
    /// <paramref name="pageSize"/> keys (0 for 500), then a request for each key. It fails only if the keys cannot be
    /// listed: one that cannot be read has its <see cref="InventoryKey.Error"/>. From 1.4.0 on.
    /// </summary>
    public static Inventory Read(Client client, int pageSize = 0) =>
        Read(client, pageSize, TimeSpan.Zero);

    /// <summary>
    /// <see cref="Read(Client, int)"/> with a time limit of its own: <paramref name="timeLimit"/> is how long it may take in
    /// all; zero is an hour, and a negative one is for as long as it takes. If the server has not ended its list by then, it
    /// fails; if it has, those left have their <see cref="InventoryKey.Error"/>. From 1.6.0 on.
    /// </summary>
    public static Inventory Read(Client client, int pageSize, TimeSpan timeLimit) =>
        Steps.Now(Steps.ReadInventory(null, Steps.Sender.Of(client), pageSize, timeLimit));

    /// <summary>
    /// <see cref="Read(Client, int)"/> over the connections of <paramref name="pool"/>, without blocking a thread.
    /// </summary>
    public static Task<Inventory> ReadAsync(
        AsyncPool pool, int pageSize = 0, CancellationToken cancellationToken = default) =>
        ReadAsync(pool, pageSize, TimeSpan.Zero, cancellationToken);

    /// <summary>
    /// <see cref="Read(Client, int, TimeSpan)"/> over the connections of <paramref name="pool"/>, without blocking a
    /// thread. From 1.6.0 on.
    /// </summary>
    public static Task<Inventory> ReadAsync(
        AsyncPool pool, int pageSize, TimeSpan timeLimit, CancellationToken cancellationToken = default) =>
        Steps.ReadInventory(null, Steps.Sender.Of(pool, cancellationToken), pageSize, timeLimit);

    /// <summary>
    /// <see cref="Read(Client, int, TimeSpan)"/> a request at a time, which the program sends with a client of KMIP <paramref name="version"/>. From
    /// 1.6.0 on.
    /// </summary>
    public static Steps<Inventory> ReadSteps(KmipVersion version, int pageSize = 0, TimeSpan timeLimit = default) =>
        new(version, sender => Steps.ReadInventory(null, sender, pageSize, timeLimit));

    internal static Inventory Of(JsonElement json) =>
        new(json.GetProperty("keys").All(InventoryKey.Of), json.GetProperty("complete").GetBoolean())
        {
            Json = json.GetRawText(),
        };

    /// <summary>
    /// The library's JSON of it, as it was read (from 1.2.0 on). <see cref="Csv"/> and <see cref="Cbom()"/> do not look at
    /// it: they write the <see cref="Keys"/> there are.
    /// </summary>
    public string? Json { get; init; }

    /// <summary>Whether they have the same keys and are as complete. <see cref="Json"/> is not compared: one made by the
    /// program has none, and is equal to the one read that has its keys.</summary>
    public bool Equals(Inventory? other) =>
        other is not null && EqualityComparer<IReadOnlyList<InventoryKey>>.Default.Equals(Keys, other.Keys)
        && Complete == other.Complete;

    /// <inheritdoc/>
    public override int GetHashCode() => HashCode.Combine(Keys, Complete);

    /// <summary>The <see cref="Keys"/> as CSV: a header, then a row for each. No request is sent. From 1.2.0 on.</summary>
    public string Csv() => Export(1);

    /// <summary>The <see cref="Keys"/> as a CycloneDX 1.6 CBOM in JSON. No request is sent. From 1.2.0 on.</summary>
    public string Cbom() => Export(2);

    /// <summary>
    /// <see cref="Cbom()"/> with the certificates of the same server, that <see cref="Certificates.List(Client, TimeSpan, int)"/> gave
    /// (docs/agility.md, "The certificates in the CBOM"). No request is sent. From 1.4.0 on.
    /// </summary>
    public string Cbom(CertificateInventory certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        using var arena = new MarshalArena();
        AgilityException.Check(
            AgilityNative.kmip_agility_inventory_cbom(
                arena.Required(Written()),
                arena.Required(certificates.Written()),
                out nint written,
                out nint error),
            error);
        return AgilityNative.Owned(written);
    }

    /// <summary>The JSON the library reads, of the keys there are now.</summary>
    private string Written() => new JsonObject
    {
        ["complete"] = Complete,
        ["keys"] = new JsonArray([.. Keys.Select(key => key.Written())]),
    }.ToJsonString();

    private string Export(uint format)
    {
        string json = Written();
        using var arena = new MarshalArena();
        AgilityException.Check(
            AgilityNative.kmip_agility_inventory_export(arena.Required(json), format, out nint written, out nint error),
            error);
        return AgilityNative.Owned(written);
    }
}
