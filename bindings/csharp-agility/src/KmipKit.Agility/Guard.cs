#nullable enable

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace KmipKit.Agility;

/// <summary>What a guard does with what its policies find.</summary>
public enum Mode : uint
{
    /// <summary>Nothing: every request is sent as it is.</summary>
    Off = 0,

    /// <summary>Only report: what would be refused or filled in is sent as it is, and told to the listener.</summary>
    Warn = 1,

    /// <summary>Refuse what the policies do not allow, and fill in what they say.</summary>
    Enforce = 2,

    /// <summary>
    /// One of a newer library that this package does not know yet. Never a number of the C ABI: a guard refuses it
    /// (<see cref="AgilityStatus.InvalidArgument"/>).
    /// </summary>
    Other = uint.MaxValue,
}

/// <summary>
/// Where a guard writes, in each object it makes, which policies it was made under
/// (docs/agility.md#which-policies-each-object-was-made-under).
/// </summary>
public enum PolicyTag : uint
{
    /// <summary>An <i>Application Specific Information</i> of the namespace <see cref="Guard.TagNamespace"/> (the default).</summary>
    ApplicationSpecificInformation = 0,

    /// <summary>A vendor attribute, <see cref="Guard.TagVendor"/> / <see cref="Guard.TagAttribute"/>.</summary>
    VendorAttribute = 1,

    /// <summary>The <i>Description</i>.</summary>
    Description = 2,

    /// <summary>Nowhere.</summary>
    Off = 3,

    /// <summary>One of a newer library, as <see cref="Mode.Other"/>.</summary>
    Other = uint.MaxValue,
}

/// <summary>What a <see cref="Finding"/> is.</summary>
public enum FindingKind : uint
{
    /// <summary>A kind of a newer library that this package does not know yet: the message says what happened.</summary>
    Other = 0,

    /// <summary>The request was refused, or would have been.</summary>
    Refused = 1,

    /// <summary>A rule of <c>effect: warn</c> matched.</summary>
    Warned = 2,

    /// <summary>A field was filled in, or would have been.</summary>
    Filled = 3,

    /// <summary>The policy could not be had, and the store refuses.</summary>
    Unavailable = 4,

    /// <summary>
    /// The object was sent unmarked: the program wrote the attribute the mark goes in (<see cref="Guard.Tag"/>) itself.
    /// The rule is "".
    /// </summary>
    NotMarked = 5,
}

/// <summary>What a rule of a policy did or found in a request.</summary>
/// <param name="Policy">The policy's <c>name</c>.</param>
/// <param name="Rule">
/// The rule's <c>rule</c>; "" for <see cref="FindingKind.Unavailable"/> and <see cref="FindingKind.NotMarked"/>.
/// </param>
/// <param name="Kind">What it is.</param>
/// <param name="Operation">The operation (<see cref="Spec.Operation"/>), or 0.</param>
/// <param name="Message">What it found, in words: <c>Cryptographic Algorithm DES is denied</c>.</param>
/// <param name="Enforced">
/// Whether it was applied: false in <see cref="Mode.Warn"/> for a refusal or a field filled in, which were only reported.
/// </param>
public sealed record Finding(string Policy, string Rule, FindingKind Kind, uint Operation, string Message, bool Enforced)
{
    internal static unsafe Finding Read(nint pointer)
    {
        var lent = *(KmipAgilityFinding*)pointer;
        return new Finding(
            NativeRead.Text(lent.Policy) ?? string.Empty,
            NativeRead.Text(lent.Rule) ?? string.Empty,
            Known((FindingKind)lent.Kind),
            lent.Operation,
            NativeRead.Text(lent.Message) ?? string.Empty,
            lent.Enforced != 0);
    }

    internal static FindingKind Known(FindingKind kind) => Enum.IsDefined(kind) ? kind : FindingKind.Other;
}

/// <summary>The key <see cref="Guard.CreateKey"/>, <see cref="Guard.Rotate"/> or <see cref="Guard.Migrate"/> made.</summary>
/// <param name="UniqueIdentifier">
/// The <i>Unique Identifier</i> of the object made, as the server wrote it (<see cref="Id.Reference"/> if as a <i>Reference</i>
/// of KMIP 3.0); of a pair, of the private key.
/// </param>
/// <param name="PublicKey">Of a pair, the public key's; null otherwise.</param>
public sealed record Created(Id UniqueIdentifier, Id? PublicKey);

/// <summary>What <see cref="Guard.KeyOrCreate"/> gives. From 2.0.0 on.</summary>
/// <param name="Key">
/// The <i>Unique Identifier</i> of the key, <i>Active</i> and compared with the recipe; as the server wrote it
/// (<see cref="Id.Reference"/> if as a <i>Reference</i> of KMIP 3.0).
/// </param>
/// <param name="Created">Whether this call made it.</param>
/// <param name="Left">
/// What this call may have made besides, when its <i>Create</i> had no answer and the key of another was found; empty if
/// nothing.
/// </param>
public sealed record KeyInUse(Id Key, bool Created, IReadOnlyList<Left> Left);

/// <summary>
/// The request that makes a key by recipe (<see cref="Guard.KeyRequest"/>), with the mark of the policies: to send
/// another way than <see cref="Guard.CreateKey"/>, in a batch or through a pool. It is a <see cref="Key"/> or a
/// <see cref="Pair"/>.
/// </summary>
public abstract record KeyRequest
{
    private KeyRequest()
    {
    }

    /// <summary>A <i>Create</i>.</summary>
    /// <param name="Create">The request.</param>
    public sealed record Key(CreateRequest Create) : KeyRequest;

    /// <summary>A <i>Create Key Pair</i>.</summary>
    /// <param name="CreateKeyPair">The request.</param>
    public sealed record Pair(CreateKeyPairRequest CreateKeyPair) : KeyRequest;
}

/// <summary>
/// Policies applied to every request of the clients it is the request hook of (<see cref="Hook"/>), and keys made by
/// recipe (<see cref="CreateKey"/>). Its members may be called from any thread. Disposed, it refuses every request. A
/// guard of a store keeps the store alive, so that it keeps following it.
/// </summary>
/// <example>
/// <code>
/// using var policy = Policy.FromFile("payments.yaml");
/// using var guard = new Guard(policy, Mode.Enforce);
/// using var client = Client.Connect(options.WithRequestHook(guard.Hook));
/// Created key = guard.CreateKey(client, "payments-dek", "orders-2026");
/// </code>
/// </example>
public sealed unsafe class Guard : NativeObject
{
    /// <summary>The namespace of the mark in an <i>Application Specific Information</i>.</summary>
    public const string TagNamespace = "kmipkit-agility";

    /// <summary>The vendor of the mark as a vendor attribute.</summary>
    public const string TagVendor = "kmipkit";

    /// <summary>The name of the mark as a vendor attribute.</summary>
    public const string TagAttribute = "agility-policy";

    /// <summary>What the name of the public key of a pair ends with.</summary>
    public const string PublicSuffix = "-public";

    /// <summary>What is added to a name while <see cref="Migrate"/> makes the new key.</summary>
    public const string MigratingSuffix = "-migrating";

    private readonly Listening<Finding> _listening;

    /// <summary>The store it follows, kept alive while it is.</summary>
    private readonly Store? _store;

    /// <summary>A guard with <paramref name="policy"/> (copied: dispose yours when you like) in <paramref name="mode"/>.</summary>
    public Guard(Policy policy, Mode mode)
        : this(Make(policy, mode), null)
    {
    }

    internal Guard(nint pointer, Store? store)
        : this(pointer, store, new Listening<Finding>())
    {
    }

    private Guard(nint pointer, Store? store, Listening<Finding> listening)
        : base(pointer, freed =>
        {
            AgilityNative.kmip_agility_guard_free(freed);
            listening.Forget();
        })
    {
        _listening = listening;
        _store = store;
    }

    private static nint Make(Policy policy, Mode mode)
    {
        ArgumentNullException.ThrowIfNull(policy);
        AgilityException.Check(
            AgilityNative.kmip_agility_guard_new(policy.Handle, (uint)mode, out nint made, out nint error), error);
        return made;
    }

    /// <summary>The mode, for the requests from now on.</summary>
    public Mode Mode
    {
        get => Known((Mode)AgilityNative.kmip_agility_guard_mode(Handle));
        set => AgilityException.Check(AgilityNative.kmip_agility_guard_set_mode(Handle, (uint)value, out nint error), error);
    }

    internal static Mode Known(Mode mode) => Enum.IsDefined(mode) ? mode : Mode.Other;

    /// <summary>Where the guard writes which policies each object was made under.</summary>
    public PolicyTag Tag
    {
        get => Known((PolicyTag)AgilityNative.kmip_agility_guard_tag(Handle));
        set => AgilityException.Check(AgilityNative.kmip_agility_guard_set_tag(Handle, (uint)value, out nint error), error);
    }

    internal static PolicyTag Known(PolicyTag tag) => Enum.IsDefined(tag) ? tag : PolicyTag.Other;

    /// <summary>Puts <paramref name="policy"/> (copied) in force, alone, for the requests from now on.</summary>
    public void SetPolicy(Policy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        AgilityException.Check(AgilityNative.kmip_agility_guard_set_policy(Handle, policy.Handle, out nint error), error);
    }

    /// <summary>The policies in force, by name: copies of them, for the caller to dispose.</summary>
    public IReadOnlyList<Policy> Policies()
    {
        // Taken at once: a store may change them between two calls.
        AgilityException.Check(AgilityNative.kmip_agility_guard_policies(Handle, out nint stored, out nint error), error);
        return Stored.All(stored, (policy, _) => policy);
    }

    /// <summary>
    /// Calls <paramref name="listener"/> with every finding from now on, on the thread that sends the request, before it
    /// is sent; null stops it, and once that returns, or once the guard is freed, the old listener is called no more. It
    /// must be quick and must not block; what it throws is traced. It may use its guard (a request of its own is
    /// decided, and its findings told, on the same thread), but not change any listener, its own or another's
    /// (<see cref="AgilityStatus.InvalidArgument"/>) nor dispose it.
    /// </summary>
    public void OnFinding(Action<Finding>? listener)
    {
        using var holds = new Holds();
        holds.Pointer(this);
        _listening.Set(listener, user => AgilityException.Check(
            AgilityNative.kmip_agility_guard_on_finding(
                Handle, user == 0 ? 0 : AgilityNative.FindingPtr, user, out nint error),
            error));
    }

    /// <summary>
    /// The request hook of this guard, for <see cref="ClientOptions.RequestHook"/>, <see cref="Client.SetRequestHook"/>
    /// or <see cref="AsyncPool.SetRequestHook"/>. A message the guard cannot read is refused, not sent: the policies are
    /// always followed.
    /// </summary>
    public Func<Item, Verdict> Hook => Decide;

    /// <summary>What the policies say of <paramref name="message"/>, a request message: the request hook's answer.</summary>
    public Verdict Decide(Item message)
    {
        ArgumentNullException.ThrowIfNull(message);
        byte[] encoded = message.Encode(Encoding.Ttlv);
        KmipAgilityDecision decision = default;
        decision.Size = (nuint)sizeof(KmipAgilityDecision);
        // The request may carry key material: wiped however this ends.
        try
        {
            fixed (byte* bytes = encoded)
            {
                AgilityException.Check(
                    AgilityNative.kmip_agility_guard_decide(
                        Handle, (nint)bytes, (nuint)encoded.Length, (nint)(&decision), out nint error),
                    error);
            }
            return Say(decision);
        }
        finally
        {
            AgilityNative.kmip_agility_decision_free((nint)(&decision));
            CryptographicOperations.ZeroMemory(encoded);
        }
    }

    /// <summary>
    /// The verdict of the guard's: sent as written only when it says so (0), filled (2) with its message; any other is
    /// refused, one this package does not know too.
    /// </summary>
    internal static Verdict Say(in KmipAgilityDecision decision) => decision.Verdict switch
    {
        0 => Verdict.Send(),
        2 => Verdict.Fill(Decoded(decision.Message, decision.MessageLen)),
        _ => Verdict.Refuse(NativeRead.Text(decision.Reason)
            ?? $"kmipkit-agility: a verdict this package does not know ({decision.Verdict})"),
    };

    /// <summary>The item in TTLV at <paramref name="data"/>; the copy it is read from is wiped.</summary>
    internal static Item Decoded(nint data, nuint length)
    {
        byte[] copy = NativeRead.Bytes(new KmipBytes { Data = data, Len = length }) ?? [];
        try
        {
            return Item.Decode(Encoding.Ttlv, copy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    /// <summary>
    /// The request <see cref="CreateKey"/> sends: the key the recipe <paramref name="recipe"/> says, named
    /// <paramref name="name"/> (of a pair, the private key), in the KMIP version <paramref name="version"/> of the
    /// client it is sent with, with the mark of the policies.
    /// </summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.Refused"/> if no policy in force has the recipe, or its policy is deprecated.
    /// </exception>
    public KeyRequest KeyRequest(string recipe, string name, KmipVersion version)
    {
        using var arena = new MarshalArena();
        KmipAgilityKeyRequest made = default;
        made.Size = (nuint)sizeof(KmipAgilityKeyRequest);
        try
        {
            AgilityException.Check(
                AgilityNative.kmip_agility_guard_key_request(
                    Handle, arena.Required(recipe), arena.Required(name), (uint)version, (nint)(&made), out nint error),
                error);
            return Read(made);
        }
        finally
        {
            AgilityNative.kmip_agility_key_request_free((nint)(&made));
        }
    }

    internal static KeyRequest Read(in KmipAgilityKeyRequest made) => made.Kind switch
    {
        1 => new KeyRequest.Key(new CreateRequest
        {
            ObjectType = made.ObjectType,
            Attributes = List(made.Attributes, made.AttributesLen),
        }),
        2 => new KeyRequest.Pair(new CreateKeyPairRequest
        {
            CommonAttributes = List(made.Attributes, made.AttributesLen),
            PrivateKeyAttributes = List(made.PrivateKeyAttributes, made.PrivateKeyAttributesLen),
            PublicKeyAttributes = List(made.PublicKeyAttributes, made.PublicKeyAttributesLen),
        }),
        _ => throw new AgilityException(
            AgilityStatus.Internal, $"kmipkit-agility: a kind of key request this package does not know ({made.Kind})"),
    };

    private static Attributes? List(nint data, nuint length) =>
        length == 0 ? null : new Attributes(Decoded(data, length).Children);

    /// <summary>
    /// Makes the key the recipe <paramref name="recipe"/> of a policy in force says, named <paramref name="name"/> (a
    /// pair: the private key <paramref name="name"/>, the public key <paramref name="name"/> +
    /// <see cref="PublicSuffix"/>), with <paramref name="client"/>, whose hook this guard should be.
    /// </summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.Refused"/> if no policy in force has the recipe, before anything is sent;
    /// <see cref="AgilityStatus.Internal"/> if the server answered without the text of an identifier: it may have made
    /// the key.
    /// </exception>
    public Created CreateKey(Client client, string recipe, string name)
    {
        ArgumentNullException.ThrowIfNull(client);
        KeyRequest request = KeyRequest(recipe, name, client.Version);
        if (request is KeyRequest.Key key)
        {
            return new Created(Made(client.Send(key.Create).UniqueIdentifier), null);
        }
        CreateKeyPairResponse two = client.Send(((KeyRequest.Pair)request).CreateKeyPair);
        return new Created(Made(two.PrivateKeyUniqueIdentifier), Made(two.PublicKeyUniqueIdentifier));
    }

    /// <summary>
    /// <see cref="CreateKey"/> over the connections of <paramref name="pool"/>, whose hook this guard should be, without
    /// blocking a thread. The token is looked at before the request, and not while its answer is waited for: it is the
    /// identifier of the new key.
    /// </summary>
    public Task<Created> CreateKeyAsync(
        AsyncPool pool, string recipe, string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pool);
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled<Created>(cancellationToken);
        }
        KeyRequest request;
        try
        {
            request = KeyRequest(recipe, name, pool.Version);
        }
        catch (AgilityException refused)
        {
            // As the other asynchronous functions: the task fails, and nothing is thrown here.
            return Task.FromException<Created>(refused);
        }
        return request switch
        {
            KeyRequest.Key key => pool.SendAsync(key.Create)
                .Then(one => new Created(Made(one.UniqueIdentifier), null)),
            var pair => pool.SendAsync(((KeyRequest.Pair)pair).CreateKeyPair)
                .Then(two => new Created(Made(two.PrivateKeyUniqueIdentifier), Made(two.PublicKeyUniqueIdentifier))),
        };
    }

    /// <summary><paramref name="id"/>, or null if it has no text, or an empty one.</summary>
    internal static Id? Named(Id? id) => string.IsNullOrEmpty(id?.Text) ? null : id;

    /// <summary>The identifier of a key made, as the server wrote it; one that has no text is refused.</summary>
    private static Id Made(Id? id) => Named(id) ?? throw new AgilityException(
        AgilityStatus.Internal, $"kmipkit-agility: the server named the key it made with {id}, which is no identifier");

    /// <summary>
    /// The <i>Unique Identifier</i> of the <i>Active</i> key named <paramref name="name"/>; of a pair, the private key's,
    /// and <paramref name="name"/> + <see cref="PublicSuffix"/> leads to the public one. It asks the server each time, so
    /// it follows a rotation. It is as the server wrote it: <see cref="Id.Reference"/> if as a <i>Reference</i> of KMIP 3.0.
    /// <paramref name="client"/> sends each request, which its hook sees, as in the methods that
    /// follow.
    /// </summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.NotFound"/> or <see cref="AgilityStatus.Several"/> if it is not one key;
    /// <see cref="AgilityStatus.NotKnown"/> if the server did not look at the name.
    /// </exception>
    public Id Key(Client client, string name) => Steps.Now(KeyWith(Steps.Sender.Of(client), name));

    /// <summary>
    /// <see cref="Key"/> over the connections of <paramref name="pool"/>, without blocking a thread.
    /// </summary>
    public Task<Id> KeyAsync(
        AsyncPool pool, string name, CancellationToken cancellationToken = default) =>
        KeyWith(Steps.Sender.Of(pool, cancellationToken), name);

    /// <summary>
    /// <see cref="Key"/> a request at a time, which the program sends with a client of KMIP <paramref name="version"/>. From
    /// 1.6.0 on.
    /// </summary>
    public Steps<Id> KeySteps(KmipVersion version, string name) => new(version, sender => KeyWith(sender, name));

    /// <summary>
    /// The key in use named <paramref name="name"/>, or a new one that the recipe <paramref name="recipe"/> says if
    /// nobody has the name: for a program that starts and wants its key. The key was read, and it is <i>Active</i>
    /// and compared with the recipe. Unlike <see cref="CreateKey"/>, which leaves a key <i>Pre-Active</i>, this one
    /// gives it <i>Active</i>. Symmetric keys only. From 2.0.0 on.
    /// <para>
    /// What is compared with the recipe: the type, the algorithm, the length and the usage mask; <i>Sensitive</i> and
    /// <i>Extractable</i>, if it says them; a <i>Protection Storage Mask</i> or a <i>NIST Key Type</i> that the
    /// server gives; and the recipe that the mark of the key names. Nothing else that the recipe sets is, as an
    /// <i>Object Group</i>: the server or somebody may have changed it since.
    /// </para>
    /// <para>
    /// It never destroys, renames nor activates what another made, and what it made stays. Nothing is made if an archived
    /// object has the name, or if a key waits for it (<see cref="AgilityStatus.Unfinished"/>):
    /// <see cref="Migrate"/>, called again, ends that. More than 16 objects with the name are
    /// <see cref="AgilityStatus.NotKnown"/>.
    /// </para>
    /// <para>
    /// KMIP has no request that makes a key only if there is none. Where names are unique, as KMIP says, two programs at
    /// once end with one key. On a server that repeats names (Eviden KMS does) they may make two, and one of them at least
    /// gets <see cref="AgilityStatus.Several"/>: make the keys of such a server from one place, or before the programs
    /// start.
    /// </para>
    /// </summary>
    /// <exception cref="AgilityException">
    /// As <see cref="Rotate"/>, and <see cref="AgilityStatus.Interrupted"/> after a <i>Create</i> whose answer did not
    /// come, or if something failed after it.
    /// </exception>
    public KeyInUse KeyOrCreate(Client client, string recipe, string name) =>
        Steps.Now(KeyOrCreateWith(Steps.Sender.Of(client), recipe, name));

    /// <summary>
    /// <see cref="KeyOrCreate"/> over the connections of <paramref name="pool"/>, without blocking a thread. A cancelled
    /// one sends no more: if the server had made the key by then, it is <see cref="AgilityStatus.Interrupted"/>. From 2.0.0
    /// on.
    /// </summary>
    public Task<KeyInUse> KeyOrCreateAsync(
        AsyncPool pool, string recipe, string name, CancellationToken cancellationToken = default) =>
        KeyOrCreateWith(Steps.Sender.Of(pool, cancellationToken), recipe, name);

    /// <summary>
    /// <see cref="KeyOrCreate"/> a request at a time, which the program sends with a client of KMIP
    /// <paramref name="version"/>. From 2.0.0 on.
    /// </summary>
    public Steps<KeyInUse> KeyOrCreateSteps(KmipVersion version, string recipe, string name) =>
        new(version, sender => KeyOrCreateWith(sender, recipe, name));

    private Task<KeyInUse> KeyOrCreateWith(Steps.Sender sender, string recipe, string name) =>
        Steps.Start(this, sender, Steps.KeyOrCreate, recipe, name)
            .Then(done => new KeyInUse(done.Key!, done.Created, done.Left));

    private Task<Id> KeyWith(Steps.Sender sender, string name) =>
        Steps.Start(this, sender, Steps.Key, null, name).Then(done => done.Key!);

    /// <summary>
    /// Gives the key named <paramref name="name"/>, made as the recipe <paramref name="recipe"/> says, new material with
    /// <i>Re-key</i> (<i>Re-key Key Pair</i> for a pair): a new key that has its name. The old one is left as the server
    /// leaves it. <paramref name="offset"/> is after how long the new key is <i>Active</i>, in whole seconds; null for at
    /// once.
    /// <para>
    /// Look at <see cref="Rotated.Problems"/>: once the server made the new key this does not fail, whatever the requests
    /// that follow throw (the connection lost, the client disposed, a hook that refuses). Before it, it throws
    /// <see cref="AgilityException"/>, or what the request threw. If that was the <i>Re-key</i>, and not a refusal, the
    /// server may have made the key: ask <see cref="Key"/> before trying again.
    /// </para>
    /// </summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.NotFound"/>, <see cref="AgilityStatus.Several"/>, <see cref="AgilityStatus.NotAsRecipe"/>,
    /// <see cref="AgilityStatus.NotKnown"/> or <see cref="AgilityStatus.Expired"/>; <see cref="AgilityStatus.Refused"/> if
    /// no policy in force has the recipe.
    /// </exception>
    public Rotated Rotate(Client client, string recipe, string name, TimeSpan? offset = null) =>
        Steps.Now(RotatedWith(Steps.Sender.Of(client), Steps.Rotate, recipe, name, offset))!;

    /// <summary>
    /// <see cref="Rotate"/> over the connections of <paramref name="pool"/>, without blocking a thread.
    /// <para>
    /// A cancelled one stops before its next request, never in the middle of one that may make the new key: once it is
    /// made this gives what was done, with the rest in <see cref="Rotated.Problems"/>.
    /// </para>
    /// </summary>
    public Task<Rotated> RotateAsync(
        AsyncPool pool, string recipe, string name, TimeSpan? offset = null, CancellationToken cancellationToken = default) =>
        RotatedWith(Steps.Sender.Of(pool, cancellationToken), Steps.Rotate, recipe, name, offset).Then(rotated => rotated!);

    /// <summary>
    /// <see cref="Rotate"/> a request at a time, which the program sends with a client of KMIP <paramref name="version"/>. From
    /// 1.6.0 on.
    /// </summary>
    public Steps<Rotated> RotateSteps(KmipVersion version, string recipe, string name, TimeSpan? offset = null) =>
        new(version, sender => RotatedWith(sender, Steps.Rotate, recipe, name, offset).Then(rotated => rotated!));

    /// <summary>
    /// <see cref="Rotate"/> if the key is older than the <c>rotate_every</c> of its recipe; null if it is not, or its
    /// recipe has none. Nothing calls it by itself: call it from one program, or one scheduled task.
    /// </summary>
    public Rotated? RotateIfDue(Client client, string recipe, string name, TimeSpan? offset = null) =>
        Steps.Now(RotatedWith(Steps.Sender.Of(client), Steps.RotateIfDue, recipe, name, offset));

    /// <summary>
    /// <see cref="RotateIfDue"/> over the connections of <paramref name="pool"/>, without blocking a thread.
    /// <para>
    /// A cancelled one stops before its next request, never in the middle of one that may make the new key: once it is
    /// made this gives what was done, with the rest in <see cref="Rotated.Problems"/>.
    /// </para>
    /// </summary>
    public Task<Rotated?> RotateIfDueAsync(
        AsyncPool pool, string recipe, string name, TimeSpan? offset = null, CancellationToken cancellationToken = default) =>
        RotatedWith(Steps.Sender.Of(pool, cancellationToken), Steps.RotateIfDue, recipe, name, offset);

    /// <summary>
    /// <see cref="RotateIfDue"/> a request at a time, which the program sends with a client of KMIP <paramref name="version"/>. From
    /// 1.6.0 on.
    /// </summary>
    public Steps<Rotated?> RotateIfDueSteps(KmipVersion version, string recipe, string name, TimeSpan? offset = null) =>
        new(version, sender => RotatedWith(sender, Steps.RotateIfDue, recipe, name, offset));

    /// <summary>A task that replaces a key: what it did, or null if the key is as it should be.</summary>
    private Task<Rotated?> RotatedWith(
        Steps.Sender sender, uint kind, string recipe, string name, TimeSpan? offset = null) =>
        Steps.Start(this, sender, kind, recipe, name, Offset(offset)).Then(done => done.Rotated);

    /// <summary>What gives a task its <i>Offset</i>; null for null.</summary>
    private static Steps.Fill? Offset(TimeSpan? offset) =>
        Seconds(offset) is { } seconds ? (arena, task) => task->Offset = arena.WriteOptionalUInt(seconds) : null;

    /// <summary>An <i>Offset</i> in seconds; null for null.</summary>
    internal static uint? Seconds(TimeSpan? offset)
    {
        if (offset is not { } given)
        {
            return null;
        }
        long seconds = given.Ticks / TimeSpan.TicksPerSecond;
        if (given < TimeSpan.Zero || seconds > uint.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(offset), given, "it is negative or too long");
        }
        return (uint)seconds;
    }

    /// <summary>
    /// The keys <paramref name="client"/> sees, and of each, which policies it was made under, whether the rules would
    /// allow it today and whether it is due to rotate. It only reads: a <i>Locate</i> for each page of
    /// <paramref name="pageSize"/> keys (0 for 500), then a request for each key. It fails only if the keys cannot be
    /// listed.
    /// </summary>
    public Inventory Inventory(Client client, int pageSize = 0) =>
        Inventory(client, pageSize, TimeSpan.Zero);

    /// <summary>
    /// <see cref="Inventory(Client, int)"/> with a time limit of its own: <paramref name="timeLimit"/> is how long it may
    /// take in all; zero is an hour, and a negative one is for as long as it takes. If the server has not ended its list by
    /// then, it fails; if it has, those left have their <see cref="InventoryKey.Error"/>. From 1.6.0 on.
    /// </summary>
    public Inventory Inventory(Client client, int pageSize, TimeSpan timeLimit) =>
        Steps.Now(Steps.ReadInventory(this, Steps.Sender.Of(client), pageSize, timeLimit));

    /// <summary>
    /// <see cref="Inventory(Client, int)"/> over the connections of <paramref name="pool"/>, without blocking a thread.
    /// </summary>
    public Task<Inventory> InventoryAsync(
        AsyncPool pool, int pageSize = 0, CancellationToken cancellationToken = default) =>
        InventoryAsync(pool, pageSize, TimeSpan.Zero, cancellationToken);

    /// <summary>
    /// <see cref="Inventory(Client, int, TimeSpan)"/> over the connections of <paramref name="pool"/>, without blocking a
    /// thread. From 1.6.0 on.
    /// </summary>
    public Task<Inventory> InventoryAsync(
        AsyncPool pool, int pageSize, TimeSpan timeLimit, CancellationToken cancellationToken = default) =>
        Steps.ReadInventory(this, Steps.Sender.Of(pool, cancellationToken), pageSize, timeLimit);

    /// <summary>
    /// <see cref="Inventory(Client, int, TimeSpan)"/> a request at a time, which the program sends with a client of KMIP <paramref name="version"/>. From
    /// 1.6.0 on.
    /// </summary>
    public Steps<Inventory> InventorySteps(KmipVersion version, int pageSize = 0, TimeSpan timeLimit = default) =>
        new(version, sender => Steps.ReadInventory(this, sender, pageSize, timeLimit));

    /// <summary>
    /// Replaces the <i>Active</i> key named <paramref name="name"/> with a new one, made as the recipe says now, if it is
    /// not what the recipe says (its algorithm, length or usage mask, of either key of a pair); null if it is. The old key
    /// is left <i>Active</i> and without the name, for the data under it (<see cref="Reencrypt"/>); nothing here revokes
    /// or destroys a key.
    /// <para>
    /// Look at <see cref="Rotated.Problems"/>: once the server made the new key this does not fail. With
    /// <see cref="RotationProblemKind.NameNotMoved"/> it stopped before its end: call it again, and it goes on with the
    /// same key. While the name moves, for a moment no key has it. If the request that makes the key fails without an
    /// answer, the server may have made it: the next call finds it and says so.
    /// </para>
    /// <para>
    /// A new pair of Ed25519, Ed448, ML-DSA or SLH-DSA is tried before it gets the name (from 2.0.0 on): it signs a text of
    /// the library's own, and the server has to say that the signature is valid, and that it is not of another text. So this
    /// program needs to be allowed to <i>Sign</i> and <i>Signature Verify</i>, or to turn it off
    /// (<see cref="MigrateOptions.Trial"/>). <see cref="PlanMigration"/> says what this would do.
    /// </para>
    /// </summary>
    /// <exception cref="AgilityException">
    /// As <see cref="Rotate"/>, and <see cref="AgilityStatus.Unfinished"/> if there are keys of an earlier migration it
    /// cannot go on with (<see cref="AgilityException.Unfinished"/>).
    /// </exception>
    public Rotated? Migrate(Client client, string recipe, string name, MigrateOptions? options = null) =>
        Steps.Now(MigratedWith(Steps.Sender.Of(client), recipe, name, options));

    /// <summary>
    /// <see cref="Migrate"/> over the connections of <paramref name="pool"/>, without blocking a thread.
    /// <para>
    /// A cancelled one stops before its next request, never in the middle of one that may make the new key: once it is
    /// made this gives what was done, with the rest in <see cref="Rotated.Problems"/>.
    /// </para>
    /// </summary>
    public Task<Rotated?> MigrateAsync(
        AsyncPool pool, string recipe, string name, CancellationToken cancellationToken = default) =>
        MigrateAsync(pool, recipe, name, null, cancellationToken);

    /// <summary>
    /// <see cref="MigrateAsync(AsyncPool, string, string, CancellationToken)"/> with its options. From 2.0.0 on.
    /// </summary>
    public Task<Rotated?> MigrateAsync(
        AsyncPool pool, string recipe, string name, MigrateOptions? options,
        CancellationToken cancellationToken = default) =>
        MigratedWith(Steps.Sender.Of(pool, cancellationToken), recipe, name, options);

    /// <summary>
    /// <see cref="Migrate"/> a request at a time, which the program sends with a client of KMIP <paramref name="version"/>. From
    /// 1.6.0 on.
    /// </summary>
    public Steps<Rotated?> MigrateSteps(
        KmipVersion version, string recipe, string name, MigrateOptions? options = null) =>
        new(version, sender => MigratedWith(sender, recipe, name, options));

    private Task<Rotated?> MigratedWith(Steps.Sender sender, string recipe, string name, MigrateOptions? options) =>
        Steps.Start(this, sender, Steps.Migrate, recipe, name, (_, task) => task->Options = options?.Trial == false ? 16u : 0)
            .Then(done => done.Rotated);

    /// <summary>
    /// What <see cref="Migrate"/> would do to the key named <paramref name="name"/>, or null if there is nothing to do. It
    /// changes nothing: it only looks for the keys and reads their attributes, and it fails where <c>Migrate</c> would before
    /// it makes a key. It is advice: <c>Migrate</c> looks at everything again. From 2.0.0 on.
    /// </summary>
    /// <exception cref="AgilityException">As <see cref="Migrate"/>.</exception>
    public MigrationPlan? PlanMigration(Client client, string recipe, string name) =>
        Steps.Now(PlannedWith(Steps.Sender.Of(client), recipe, name));

    /// <summary>
    /// <see cref="PlanMigration"/> over the connections of <paramref name="pool"/>, without blocking a thread. From 2.0.0 on.
    /// </summary>
    public Task<MigrationPlan?> PlanMigrationAsync(
        AsyncPool pool, string recipe, string name, CancellationToken cancellationToken = default) =>
        PlannedWith(Steps.Sender.Of(pool, cancellationToken), recipe, name);

    /// <summary>
    /// <see cref="PlanMigration"/> a request at a time, which the program sends with a client of KMIP
    /// <paramref name="version"/>. From 2.0.0 on.
    /// </summary>
    public Steps<MigrationPlan?> PlanMigrationSteps(KmipVersion version, string recipe, string name) =>
        new(version, sender => PlannedWith(sender, recipe, name));

    private Task<MigrationPlan?> PlannedWith(Steps.Sender sender, string recipe, string name) =>
        Steps.Start(this, sender, Steps.PlanMigration, recipe, name, null).Then(done => done.Plan);

    /// <summary>
    /// Encrypts <paramref name="data"/>, which an old key did, under the key in use named <paramref name="name"/>, which
    /// has to be what the recipe says now; null if that key encrypted it already. Store what it gives whole before letting
    /// go of <paramref name="data"/>: nothing is given that was not checked, and if it fails <paramref name="data"/> is as
    /// good as before.
    /// <para>
    /// The plaintext does not leave the server, and the status is <see cref="AgilityStatus.PlaintextNeeded"/> if it cannot
    /// do it, as Cosmian KMS 5.30.0. With <see cref="ReencryptOptions.ThroughTheClient"/> it comes to this program and goes
    /// back. It is never given nor logged; the memory of the C libraries is wiped, but not every array of .NET it was in,
    /// which stay until the garbage collector uses that memory again.
    /// </para>
    /// </summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.PlaintextNeeded"/>; <see cref="AgilityStatus.WrongData"/> if what the server encrypted is
    /// not the same data; <see cref="AgilityStatus.Refused"/>, without decrypting it, if its key or its parameters are not
    /// among those that <see cref="ReencryptOptions.OldKeys"/> says; or as <see cref="Rotate"/>.
    /// </exception>
    public Encrypted? Reencrypt(
        Client client, string recipe, string name, Encrypted data, ReencryptOptions? options = null) =>
        Steps.Now(ReencryptWith(Steps.Sender.Of(client), recipe, name, data, options));

    /// <summary>
    /// <see cref="Reencrypt"/> over the connections of <paramref name="pool"/>, without blocking a thread.
    /// </summary>
    public Task<Encrypted?> ReencryptAsync(
        AsyncPool pool,
        string recipe,
        string name,
        Encrypted data,
        ReencryptOptions? options = null,
        CancellationToken cancellationToken = default) =>
        ReencryptWith(Steps.Sender.Of(pool, cancellationToken), recipe, name, data, options);

    /// <summary>
    /// <see cref="Reencrypt"/> a request at a time, which the program sends with a client of KMIP <paramref name="version"/>. From
    /// 1.6.0 on.
    /// </summary>
    public Steps<Encrypted?> ReencryptSteps(
        KmipVersion version, string recipe, string name, Encrypted data, ReencryptOptions? options = null) =>
        new(version, sender => ReencryptWith(sender, recipe, name, data, options));

    private Task<Encrypted?> ReencryptWith(
        Steps.Sender sender, string recipe, string name, Encrypted data, ReencryptOptions? options)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Steps.Start(this, sender, Steps.Reencrypt, recipe, name, (arena, task) =>
        {
            task->Encrypted = data.Write(arena);
            task->CryptographicParameters = Steps.Parameters(arena, options?.CryptographicParameters);
            task->Options = options?.ThroughTheClient == true ? 1u : 0;
            if (options?.OldKeys is { Count: > 0 } keys)
            {
                var all = (nint*)arena.Alloc((nuint)keys.Count * (nuint)sizeof(nint));
                for (var index = 0; index < keys.Count; index++)
                {
                    all[index] = keys[index].Write(arena);
                }
                task->OldKeys = (nint)all;
                task->OldKeysCount = (nuint)keys.Count;
            }
        }).Then(done => done.Encrypted);
    }

    /// <summary>
    /// Signs <paramref name="data"/>, which may be empty, with the keys in use of the two of <paramref name="keys"/>, of
    /// different kinds (algorithm or length), for the program to keep both signatures, in the order of the keys. If either
    /// fails it fails, and gives none.
    /// </summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.Refused"/> if the two are of one kind; or as <see cref="Rotate"/>.
    /// </exception>
    public IReadOnlyList<KeySignature> SignDual(Client client, IReadOnlyList<SignWith> keys, byte[] data) =>
        Steps.Now(SignDualWith(Steps.Sender.Of(client), keys, data));

    /// <summary>
    /// <see cref="SignDual"/> over the connections of <paramref name="pool"/>, without blocking a thread.
    /// </summary>
    public Task<IReadOnlyList<KeySignature>> SignDualAsync(
        AsyncPool pool, IReadOnlyList<SignWith> keys, byte[] data, CancellationToken cancellationToken = default) =>
        SignDualWith(Steps.Sender.Of(pool, cancellationToken), keys, data);

    /// <summary>
    /// <see cref="SignDual"/> a request at a time, which the program sends with a client of KMIP <paramref name="version"/>. From
    /// 1.6.0 on.
    /// </summary>
    public Steps<IReadOnlyList<KeySignature>> SignDualSteps(
        KmipVersion version, IReadOnlyList<SignWith> keys, byte[] data) =>
        new(version, sender => SignDualWith(sender, keys, data));

    private Task<IReadOnlyList<KeySignature>> SignDualWith(
        Steps.Sender sender, IReadOnlyList<SignWith> keys, byte[] data)
    {
        ThrowIfNotTwo(keys);
        ArgumentNullException.ThrowIfNull(data);
        return Steps.Start(this, sender, Steps.SignDual, null, null, (arena, task) =>
        {
            task->Data = arena.WriteBytes(data);
            task->Keys0 = keys[0].Write(arena);
            task->Keys1 = keys[1].Write(arena);
        }).Then(done => done.Signatures!);
    }

    /// <summary>
    /// Verifies the two signatures of <paramref name="data"/>, which may be empty. It returns only if they are what was
    /// asked for, by default both valid: what each is, and so, with <see cref="VerifyOptions.OneIsEnough"/>, which is valid.
    /// <para>
    /// Whose the keys are is the program's to know: identifiers that came with the data from somebody else prove nothing.
    /// </para>
    /// </summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.NotVerified"/>, with what each is in <see cref="AgilityException.Checks"/>.
    /// </exception>
    public IReadOnlyList<SignatureCheck> VerifyDual(
        Client client, byte[] data, IReadOnlyList<KeySignature> signatures, VerifyOptions? options = null) =>
        Steps.Now(VerifyDualWith(Steps.Sender.Of(client), data, signatures, options));

    /// <summary>
    /// <see cref="VerifyDual"/> over the connections of <paramref name="pool"/>, without blocking a thread.
    /// </summary>
    public Task<IReadOnlyList<SignatureCheck>> VerifyDualAsync(
        AsyncPool pool,
        byte[] data,
        IReadOnlyList<KeySignature> signatures,
        VerifyOptions? options = null,
        CancellationToken cancellationToken = default) =>
        VerifyDualWith(Steps.Sender.Of(pool, cancellationToken), data, signatures, options);

    /// <summary>
    /// <see cref="VerifyDual"/> a request at a time, which the program sends with a client of KMIP <paramref name="version"/>. From
    /// 1.6.0 on.
    /// </summary>
    public Steps<IReadOnlyList<SignatureCheck>> VerifyDualSteps(
        KmipVersion version, byte[] data, IReadOnlyList<KeySignature> signatures, VerifyOptions? options = null) =>
        new(version, sender => VerifyDualWith(sender, data, signatures, options));

    private Task<IReadOnlyList<SignatureCheck>> VerifyDualWith(
        Steps.Sender sender, byte[] data, IReadOnlyList<KeySignature> signatures, VerifyOptions? options)
    {
        ThrowIfNotTwo(signatures);
        ArgumentNullException.ThrowIfNull(data);
        return Steps.Start(this, sender, Steps.VerifyDual, null, null, (arena, task) =>
        {
            task->Data = arena.WriteBytes(data);
            task->Signatures0 = signatures[0].Write(arena);
            task->Signatures1 = signatures[1].Write(arena);
            task->Options = (options?.OneIsEnough == true ? 2u : 0) | (options?.AcceptDenied == true ? 4u : 0)
                | (options?.WithoutPrivateKey == true ? 8u : 0);
        }).Then(done => done.Checks);
    }

    private static void ThrowIfNotTwo<T>(IReadOnlyList<T> two)
    {
        ArgumentNullException.ThrowIfNull(two);
        if (two.Count != 2)
        {
            throw new ArgumentException($"they are two, not {two.Count}", nameof(two));
        }
    }

    /// <summary>Frees it, and with it its listener. Its own listener cannot.</summary>
    /// <exception cref="InvalidOperationException">Its listener called it.</exception>
    public override void Dispose()
    {
        _listening.ThrowIfInside();
        base.Dispose();
    }
}
