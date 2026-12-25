#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using KmipKit.Spec;

namespace KmipKit.Agility;

/// <summary>
/// How a store connects to a KMIP server or a central server: a connection of the store's own, apart from the program's
/// clients. Either of a host, in TTLV over mutual TLS, with <see cref="CertificateFile"/> and <see cref="KeyFile"/>
/// required, or of the whole <see cref="ClientOptions"/> of the core: HTTPS, JSON, XML, a certificate from memory or in
/// PKCS #12, a user name and a password, and the rest.
/// </summary>
/// <param name="host">The server's host name.</param>
public sealed unsafe class ServerConnection(string host)
{
    private readonly ClientOptions? _options;

    /// <summary>
    /// The connection that <paramref name="options"/> describe, read when a source is made of it or it is given to a store:
    /// the other properties are not set with it. They have neither a trace nor a request hook, which are of a client. Their
    /// profile is one built in, or loaded into this library, which has its own.
    /// </summary>
    /// <param name="options">What <c>Client.Connect</c> takes.</param>
    public ServerConnection(ClientOptions options)
        : this((options ?? throw new ArgumentNullException(nameof(options))).Host ?? string.Empty) => _options = options;

    /// <summary>The server's host name.</summary>
    public string Host { get; } = host ?? throw new ArgumentNullException(nameof(host));

    /// <summary>The port; 5696 by default (or 0).</summary>
    public ushort Port { get; init; }

    /// <summary>A PEM file with the authority that signed the server's certificate; the system's by default.</summary>
    public string? CaFile { get; init; }

    /// <summary>A PEM file with the client's certificate.</summary>
    public string? CertificateFile { get; init; }

    /// <summary>A PEM file with its key.</summary>
    public string? KeyFile { get; init; }

    /// <summary>The KMIP version; the library's default otherwise.</summary>
    public KmipVersion? Version { get; init; }

    /// <summary>
    /// A server profile (docs/profiles.md): the product ("Cosmian KMS"), with <see cref="ProfileVersion"/>; standard KMIP
    /// otherwise.
    /// </summary>
    public string? ProfileProduct { get; init; }

    /// <summary>The version of <see cref="ProfileProduct"/> ("5.30.0").</summary>
    public string? ProfileVersion { get; init; }

    /// <summary>How long a request may take; 30 seconds by default (or zero). Less than a millisecond is one.</summary>
    public TimeSpan? Timeout { get; init; }

    internal nint Write(MarshalArena arena)
    {
        if (_options is not null)
        {
            if (Port != 0 || CaFile is not null || CertificateFile is not null || KeyFile is not null || Version is not null
                || ProfileProduct is not null || ProfileVersion is not null || Timeout is not null)
            {
                throw new InvalidOperationException("a ServerConnection of ClientOptions takes everything from them");
            }
            if (_options.Trace is not null || _options.RequestHook is not null)
            {
                throw new InvalidOperationException(
                    "a trace or a request hook is of a client: nobody would call it here");
            }
            var whole = (KmipAgilityConnection*)arena.Alloc((nuint)sizeof(KmipAgilityConnection));
            whole->Size = (nuint)sizeof(KmipAgilityConnection);
            whole->Options = _options.Write(arena, 0, 0);
            if (_options.Credentials.Count > 0)
            {
                // Items of the other library: this one takes them in TTLV.
                ((KmipOptions*)whole->Options)->Credentials = default;
                byte[] encoded = Item.Structure(Tag.Authentication, _options.Credentials).Encode(Encoding.Ttlv);
                whole->Credentials = arena.WriteBytes(encoded);
                CryptographicOperations.ZeroMemory(encoded);
            }
            return (nint)whole;
        }
        if (CertificateFile is null || KeyFile is null)
        {
            throw new InvalidOperationException(
                "a ServerConnection needs a CertificateFile and a KeyFile: every connection is mutual TLS");
        }
        var made = (KmipAgilityConnection*)arena.Alloc((nuint)sizeof(KmipAgilityConnection));
        made->Size = (nuint)sizeof(KmipAgilityConnection);
        made->Host = arena.Required(Host);
        made->Port = Port;
        made->CaFile = arena.WriteText(CaFile, nameof(CaFile));
        made->CertificateFile = arena.Required(CertificateFile);
        made->KeyFile = arena.Required(KeyFile);
        made->Version = (uint)(Version ?? 0);
        made->ProfileProduct = arena.WriteText(ProfileProduct, nameof(ProfileProduct));
        made->ProfileVersion = arena.WriteText(ProfileVersion, nameof(ProfileVersion));
        made->TimeoutMs = Given.Millis(Timeout);
        return (nint)made;
    }
}

/// <summary>
/// What a <see cref="Store"/> reads its policies from. A store takes its source: dispose one only if it was never given to
/// a store.
/// </summary>
public sealed unsafe class Source : NativeObject
{
    private Source(nint pointer)
        : base(pointer, AgilityNative.kmip_agility_source_free)
    {
    }

    /// <summary>
    /// A folder: every policy in it (each <c>*.yaml</c> and <c>*.yml</c> file), each the file that says its <c>name:</c>.
    /// </summary>
    public static Source Folder(string path)
    {
        using var arena = new MarshalArena();
        AgilityException.Check(
            AgilityNative.kmip_agility_source_folder(arena.Required(path), out nint made, out nint error), error);
        return new Source(made);
    }

    /// <summary>
    /// A KMIP server: the policies <paramref name="names"/>, each the <i>Opaque Object</i> whose <i>Name</i> it is. The
    /// store connects as <paramref name="connection"/> says.
    /// </summary>
    public static Source Kmip(ServerConnection connection, IReadOnlyList<string> names)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(names);
        using var arena = new MarshalArena();
        int count = names.Count;
        var array = arena.AllocArray<nint>(count);
        for (int index = 0; index < count; index++)
        {
            array[index] = arena.Required(names[index]);
        }
        AgilityException.Check(
            AgilityNative.kmip_agility_source_kmip(
                connection.Write(arena), (nint)array, (nuint)count, out nint made, out nint error),
            error);
        return new Source(made);
    }

    /// <summary>
    /// A central server of policies (docs/agility/central-server.md): every policy it gives this program, by the Common
    /// Name of its certificate, and each new version it sends.
    /// </summary>
    public static Source Central(ServerConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        using var arena = new MarshalArena();
        AgilityException.Check(
            AgilityNative.kmip_agility_source_central(connection.Write(arena), out nint made, out nint error), error);
        return new Source(made);
    }
}

/// <summary>What a store does when a policy cannot be had.</summary>
public enum WhenUnavailable : uint
{
    /// <summary>Keep the last valid version in force (the default).</summary>
    KeepLast = 0,

    /// <summary>Refuse every request of its guards until it can be had.</summary>
    Refuse = 1,
}

/// <summary>How a <see cref="Store"/> reads; every setting has a default.</summary>
public sealed class StoreOptions
{
    /// <summary>
    /// Refresh every so often (at least 10 ms), on a thread of the store's own; by default (or zero) there is none, and the
    /// program calls <see cref="Store.Refresh"/>.
    /// </summary>
    public TimeSpan? Every { get; init; }

    /// <summary>
    /// A local policy every policy of the store is put under (docs/agility/policy-format.md); the store copies it.
    /// </summary>
    public Policy? Floor { get; init; }

    /// <summary>Accept only policies signed by one of these keys, which the store copies.</summary>
    public IReadOnlyList<TrustedKey>? SignedBy { get; init; }

    /// <summary>For a central server: the first wait before connecting again; 1 second by default.</summary>
    public TimeSpan? ReconnectShortest { get; init; }

    /// <summary>The longest wait before connecting again; 5 minutes by default.</summary>
    public TimeSpan? ReconnectLongest { get; init; }

    /// <summary>
    /// With signatures: the file that keeps the highest serial taken of each policy, so that an older version is refused
    /// after a restart.
    /// </summary>
    public string? RememberSerials { get; init; }

    /// <summary>What to do when a policy cannot be had.</summary>
    public WhenUnavailable WhenUnavailable { get; init; }
}

/// <summary>What happened to a policy of a <see cref="Store"/>.</summary>
public enum ChangeKind : uint
{
    /// <summary>A kind of a newer library that this package does not know yet: the message says what happened.</summary>
    Other = 0,

    /// <summary>A new version was read, checked whole and put in force.</summary>
    Applied = 1,

    /// <summary>A new version is invalid, or below the floor: the previous one stays.</summary>
    Invalid = 2,

    /// <summary>The policy cannot be had.</summary>
    Unavailable = 3,

    /// <summary>It can be had again, unchanged.</summary>
    Available = 4,

    /// <summary>A new version says <c>deprecated: true</c>: it is no longer applied.</summary>
    Deprecated = 5,

    /// <summary>The source no longer gives it, and it is no longer applied.</summary>
    Withdrawn = 6,

    /// <summary>The source no longer gives it, and it stays in force: with signatures, or
    /// because another needs it.</summary>
    Kept = 7,
}

/// <summary>What happened to a policy of a <see cref="Store"/>.</summary>
/// <param name="Policy">The name of the policy; empty for a file of the folder that does not say it.</param>
/// <param name="Kind">What happened.</param>
/// <param name="Message">In words: the new fingerprint, or why.</param>
public sealed record Change(string Policy, ChangeKind Kind, string Message)
{
    internal static Change Read(nint pointer)
    {
        var lent = AgilityNative.Lent<KmipAgilityChange>(pointer);
        return new Change(
            NativeRead.Text(lent.Policy) ?? string.Empty,
            Known((ChangeKind)lent.Kind),
            NativeRead.Text(lent.Message) ?? string.Empty);
    }

    internal static ChangeKind Known(ChangeKind kind) => Enum.IsDefined(kind) ? kind : ChangeKind.Other;
}

/// <summary>A policy a <see cref="Store"/> holds.</summary>
/// <param name="Policy">The policy, a copy for the caller to dispose.</param>
/// <param name="Fingerprint">Its fingerprint, as its source gives it.</param>
public sealed record Stored(Policy Policy, string Fingerprint)
{
    /// <summary>What <paramref name="of"/> makes of each policy of a kmip_agility_stored, which is then freed.</summary>
    internal static IReadOnlyList<T> All<T>(nint stored, Func<Policy, string, T> of)
    {
        try
        {
            var all = new T[checked((int)AgilityNative.kmip_agility_stored_count(stored))];
            for (int index = 0; index < all.Length; index++)
            {
                all[index] = of(
                    Policy.Copy(AgilityNative.kmip_agility_stored_policy(stored, (nuint)index)),
                    NativeRead.Text(AgilityNative.kmip_agility_stored_fingerprint(stored, (nuint)index)) ?? string.Empty);
            }
            return Array.AsReadOnly(all);
        }
        finally
        {
            AgilityNative.kmip_agility_stored_free(stored);
        }
    }
}

/// <summary>
/// Policies read from a <see cref="Source"/>, kept up to date, and put in force in the guards it gives
/// (<see cref="Guard"/>). It reads nothing until the first guard does. Its members may be called from any thread.
/// </summary>
/// <example>
/// <code>
/// using var store = new Store(Source.Folder("policies"), new StoreOptions { Every = TimeSpan.FromSeconds(30) });
/// using Guard guard = store.Guard(Mode.Enforce);
/// </code>
/// </example>
public sealed unsafe class Store : NativeObject
{
    private readonly Listening<Change> _listening;

    /// <summary>A store of <paramref name="source"/>, which it takes, even if this fails.</summary>
    public Store(Source source, StoreOptions? options = null)
        : this(Make(source, options ?? new StoreOptions()), new Listening<Change>())
    {
    }

    private Store(nint pointer, Listening<Change> listening)
        : base(pointer, freed =>
        {
            AgilityNative.kmip_agility_store_free(freed);
            listening.Forget();
        })
    {
        _listening = listening;
    }

    private static nint Make(Source source, StoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(source);
        using var arena = new MarshalArena();
        using var holds = new Holds();
        KmipAgilityStoreOptions made = default;
        made.Size = (nuint)sizeof(KmipAgilityStoreOptions);
        nint taken = 0;
        try
        {
            taken = source.GiveAway();
            made.EveryMs = Given.Millis(options.Every);
            made.Floor = holds.Pointer(options.Floor);
            (made.SignedBy, made.SignedByCount) = holds.Pointers(arena, options.SignedBy);
            made.ReconnectShortestMs = Given.Millis(options.ReconnectShortest);
            made.ReconnectLongestMs = Given.Millis(options.ReconnectLongest);
            made.RememberSerials = arena.WriteText(options.RememberSerials, nameof(options.RememberSerials));
            made.WhenUnavailable = (uint)options.WhenUnavailable;
        }
        catch
        {
            AgilityNative.kmip_agility_source_free(taken);
            throw;
        }
        AgilityException.Check(
            AgilityNative.kmip_agility_store_new(taken, (nint)(&made), out nint store, out nint error), error);
        return store;
    }

    /// <summary>
    /// A guard of every policy of the store, in <paramref name="mode"/>, which the store keeps up to date. The first reads
    /// every policy of the source.
    /// </summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.Unavailable"/> if a policy cannot be had, <see cref="AgilityStatus.InvalidPolicy"/> if one
    /// cannot be put in force.
    /// </exception>
    public Guard Guard(Mode mode)
    {
        AgilityException.Check(
            AgilityNative.kmip_agility_store_guard(Handle, (uint)mode, out nint made, out nint error), error);
        return new Guard(made, this);
    }

    /// <summary>Every policy the store holds, deprecated ones too, by name: copies, for the caller to dispose.</summary>
    public IReadOnlyList<Stored> Policies()
    {
        AgilityException.Check(AgilityNative.kmip_agility_store_policies(Handle, out nint stored, out nint error), error);
        return Stored.All(stored, (policy, fingerprint) => new Stored(policy, fingerprint));
    }

    /// <summary>
    /// Reads the source again and puts in force what changed and is valid. It returns what happened: nothing for a policy
    /// that did not change.
    /// </summary>
    public IReadOnlyList<Change> Refresh()
    {
        AgilityException.Check(AgilityNative.kmip_agility_store_refresh(Handle, out nint changes, out nint error), error);
        try
        {
            var told = new Change[checked((int)AgilityNative.kmip_agility_changes_count(changes))];
            for (int index = 0; index < told.Length; index++)
            {
                told[index] = Change.Read(AgilityNative.kmip_agility_changes_at(changes, (nuint)index));
            }
            return Array.AsReadOnly(told);
        }
        finally
        {
            AgilityNative.kmip_agility_changes_free(changes);
        }
    }

    /// <summary>
    /// Lets a central server ask whether the KMS of <paramref name="connection"/> can make the keys of a policy
    /// (<see cref="CentralServer.Check"/>). The store opens the connection for each check; the server is told
    /// <paramref name="name"/>, what the KMS says it is and what it can do; the same name again replaces it. Only a store
    /// of <see cref="Source.Central"/> is ever asked.
    /// </summary>
    public void CheckWith(string name, ServerConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        using var arena = new MarshalArena();
        AgilityException.Check(
            AgilityNative.kmip_agility_store_check_with(Handle, arena.Required(name), connection.Write(arena), out nint error),
            error);
    }

    /// <summary>
    /// Calls <paramref name="listener"/> with every change from now on, on the thread that read the policy: the store's,
    /// the program's (<see cref="Refresh"/>, the first <see cref="Guard"/>), or the connection to a central server, maybe
    /// two at once. Null stops it; once this returns, or once the store is freed, the old listener is called no more. It
    /// may use its store (a refresh tells its changes on the same thread), but not change any listener, its own or another's
    /// (<see cref="AgilityStatus.InvalidArgument"/>) nor dispose the store; what it throws is ignored.
    /// </summary>
    public void OnChange(Action<Change>? listener)
    {
        using var holds = new Holds();
        holds.Pointer(this);
        _listening.Set(listener, user => AgilityException.Check(
            AgilityNative.kmip_agility_store_on_change(
                Handle, user == 0 ? 0 : AgilityNative.ChangePtr, user, out nint error),
            error));
    }

    /// <summary>
    /// Stops its thread (once a refresh in progress ends); its guards keep the policies they have. Its own listener cannot.
    /// </summary>
    /// <exception cref="InvalidOperationException">Its listener called it.</exception>
    public override void Dispose()
    {
        _listening.ThrowIfInside("store");
        base.Dispose();
    }
}
