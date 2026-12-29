#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;

namespace KmipKit.Agility;

/// <summary>What a recipe of a policy says (<see cref="Policy.Recipe"/>). From 1.4.0 on.</summary>
/// <param name="Name">Its name in the policy.</param>
/// <param name="Makes">
/// What it makes and the attributes it sets, as the request that makes it: a <i>Create</i>, or a <i>Create Key Pair</i>
/// for a pair. As written: it has no name nor the mark of the policies, which <see cref="Guard.KeyRequest"/> adds.
/// </param>
/// <param name="RotateEvery">
/// Its <c>rotate_every</c>: how old a key may be before <see cref="Guard.RotateIfDue"/> rotates it; null if it is never
/// due.
/// </param>
public sealed record Recipe(string Name, KeyRequest Makes, TimeSpan? RotateEvery);

/// <summary>
/// A policy, read and checked (docs/agility/policy-format.md): what may be sent, and how each key of a recipe is made.
/// A policy does not change once read; its name, version, serial and recipes are read once.
/// </summary>
public sealed class Policy : NativeObject
{
    /// <summary>
    /// What <see cref="CheckAnswer"/> reads of a <i>Query</i>: values of <see cref="QueryFunction"/>. From 1.3.0 on.
    /// </summary>
    public static IReadOnlyList<uint> CheckAsks { get; } = Array.AsReadOnly<uint>(
        [QueryFunction.QueryOperations, QueryFunction.QueryObjects, QueryFunction.QueryServerInformation]);

    private Policy(nint pointer)
        : base(pointer, AgilityNative.kmip_agility_policy_free)
    {
        Name = NativeRead.Text(AgilityNative.kmip_agility_policy_name(Handle))!;
        Version = NativeRead.Text(AgilityNative.kmip_agility_policy_version(Handle))!;
        Serial = AgilityNative.kmip_agility_policy_serial(Handle);
        Deprecated = AgilityNative.kmip_agility_policy_deprecated(Handle);
        var recipes = new string[checked((int)AgilityNative.kmip_agility_policy_recipe_count(Handle))];
        for (int index = 0; index < recipes.Length; index++)
        {
            recipes[index] = NativeRead.Text(AgilityNative.kmip_agility_policy_recipe_name(Handle, (nuint)index))!;
        }
        Recipes = Array.AsReadOnly(recipes);
    }

    /// <summary>Its <c>name</c>: what the policy is known by.</summary>
    public string Name { get; }

    /// <summary>
    /// Its version: the first 16 hexadecimal digits of the SHA-256 of the text it was read from, signature included.
    /// </summary>
    public string Version { get; }

    /// <summary>Its <c>serial</c>.</summary>
    public ulong Serial { get; }

    /// <summary>Whether it says <c>deprecated: true</c>: it is then no longer applied.</summary>
    public bool Deprecated { get; }

    /// <summary>The names of its recipes.</summary>
    public IReadOnlyList<string> Recipes { get; }

    /// <summary>Reads and checks the policy in <paramref name="text"/>, YAML.</summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.InvalidPolicy"/>, with the line, column and key of the problem.
    /// </exception>
    public static Policy FromYaml(string text)
    {
        using var arena = new MarshalArena();
        AgilityException.Check(
            AgilityNative.kmip_agility_policy_from_yaml(arena.Required(text), out nint made, out nint error), error);
        return new Policy(made);
    }

    /// <summary>Reads and checks the policy in the file <paramref name="path"/>.</summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.Io"/> or <see cref="AgilityStatus.InvalidPolicy"/>.
    /// </exception>
    public static Policy FromFile(string path)
    {
        using var arena = new MarshalArena();
        AgilityException.Check(
            AgilityNative.kmip_agility_policy_from_file(arena.Required(path), out nint made, out nint error), error);
        return new Policy(made);
    }

    /// <summary>
    /// Reads and checks the policy in <paramref name="text"/>, its signature as its last line, which must be signed by
    /// one of <paramref name="keys"/> (docs/rust/agility.md#signed-policies).
    /// </summary>
    /// <exception cref="AgilityException"><see cref="AgilityStatus.InvalidPolicy"/>.</exception>
    public static Policy FromSignedYaml(string text, IReadOnlyList<TrustedKey> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        using var arena = new MarshalArena();
        using var holds = new Holds();
        (nint signers, nuint count) = holds.Pointers(arena, keys);
        AgilityException.Check(
            AgilityNative.kmip_agility_policy_from_signed_yaml(
                arena.Required(text), signers, count, out nint made, out nint error),
            error);
        return new Policy(made);
    }

    /// <summary>A copy of the policy at <paramref name="lent"/>.</summary>
    internal static Policy Copy(nint lent) => new(AgilityNative.kmip_agility_policy_clone(lent));

    /// <summary>
    /// What its recipe <paramref name="name"/> says; null if it does not have it. From 1.4.0 on.
    /// </summary>
    public unsafe Recipe? Recipe(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        // Before the answer that needs none: a disposed policy says so for every name.
        SafeHandle policy = Handle;
        if (!Recipes.Contains(name))
        {
            return null;
        }
        using var arena = new MarshalArena();
        KmipAgilityKeyRequest made = default;
        made.Size = (nuint)sizeof(KmipAgilityKeyRequest);
        try
        {
            AgilityException.Check(
                AgilityNative.kmip_agility_policy_recipe(
                    policy, arena.Required(name), (nint)(&made), out ulong seconds, out nint error),
                error);
            // Of some 29 000 years: not said as a shorter one.
            if (seconds > (ulong)(TimeSpan.MaxValue.Ticks / TimeSpan.TicksPerSecond))
            {
                throw new AgilityException(AgilityStatus.InvalidPolicy,
                    $"kmipkit-agility: the rotate_every of the recipe {Show.EscapeControl(name)} ({seconds} seconds) does not fit in a TimeSpan");
            }
            TimeSpan? every = seconds == 0 ? null : TimeSpan.FromTicks((long)seconds * TimeSpan.TicksPerSecond);
            return new Recipe(name, Guard.Read(made), every);
        }
        finally
        {
            AgilityNative.kmip_agility_key_request_free((nint)(&made));
        }
    }

    /// <summary>
    /// This policy limited by <paramref name="floor"/>: the floor's rules come first and are always applied, with
    /// <c>floor/</c> before their names, then this policy's own. The floor's recipes are not used, and of a deprecated
    /// policy only the floor is left. From 1.4.0 on.
    /// </summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.InvalidPolicy"/> if a recipe of this policy breaks a rule of the floor.
    /// </exception>
    public Policy Under(Policy floor)
    {
        ArgumentNullException.ThrowIfNull(floor);
        AgilityException.Check(
            AgilityNative.kmip_agility_policy_under(Handle, floor.Handle, out nint made, out nint error), error);
        return new Policy(made);
    }

    /// <summary>
    /// Whether the server of <paramref name="client"/> can make the key of each recipe, as far as can be known without
    /// making one: a <i>Query</i> is sent and nothing else, and the policy is not applied
    /// (docs/agility.md#can-the-kms-do-it). The <i>Query</i> passes the client's hook, as any other request.
    /// </summary>
    /// <exception cref="KmipException">The client's own, if the <i>Query</i> fails.</exception>
    /// <exception cref="AgilityException">The answer cannot be read.</exception>
    public KmsReport Check(Client client)
    {
        ArgumentNullException.ThrowIfNull(client);
        // Held from before the Query: nothing is sent for a policy that is closed.
        using var holds = new Holds();
        SafeHandle policy = Handle;
        holds.Pointer(this);
        return Report(policy, client.SendRaw(new QueryRequest { QueryFunctions = CheckAsks }), client.Version);
    }

    /// <summary>
    /// <see cref="Check"/> over the connections of <paramref name="pool"/>, without blocking a thread. From 1.4.0 on.
    /// </summary>
    public Task<KmsReport> CheckAsync(AsyncPool pool, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pool);
        return Checked(Handle, pool, cancellationToken);
    }

    private async Task<KmsReport> Checked(SafeHandle policy, AsyncPool pool, CancellationToken cancellationToken)
    {
        // As in Check, until the answer is read.
        using var holds = new Holds();
        holds.Pointer(this);
        Item answer = await pool.SendRawAsync(
            new QueryRequest { QueryFunctions = CheckAsks }, cancellationToken: cancellationToken).ConfigureAwait(false);
        return Report(policy, answer, pool.Version);
    }

    /// <summary>
    /// The report of <see cref="Check"/> from the answer of a server to a <i>Query</i> of <see cref="CheckAsks"/> that the
    /// program sent itself: nothing is sent. From 1.3.0 on.
    /// </summary>
    /// <param name="answer">
    /// The payload of the answer, as <see cref="Client.SendRaw"/> or <see cref="AsyncPool.SendRawAsync"/> gives it.
    /// </param>
    /// <param name="version">The version of KMIP it was asked over.</param>
    /// <exception cref="AgilityException">The answer cannot be read.</exception>
    public KmsReport CheckAnswer(Item answer, KmipVersion version)
    {
        ArgumentNullException.ThrowIfNull(answer);
        return Report(Handle, answer, version);
    }

    private static KmsReport Report(SafeHandle policy, Item answer, KmipVersion version)
    {
        using var arena = new MarshalArena();
        KmipBytes payload = arena.WriteBytes(answer.Encode(Encoding.Ttlv));
        AgilityException.Check(
            AgilityNative.kmip_agility_policy_report(
                policy, (uint)version, payload.Data, payload.Len, out nint json, out nint error),
            error);
        return Json.Read(AgilityNative.Owned(json), KmsReport.Of);
    }

    /// <inheritdoc />
    public override string ToString() =>
        $"Policy[{Name} {Version}, serial {Serial}{(Deprecated ? ", deprecated" : string.Empty)}]";
}

/// <summary>A private key that signs policies (docs/rust/agility.md#signed-policies).</summary>
public sealed class SigningKey : NativeObject
{
    private SigningKey(nint pointer)
        : base(pointer, AgilityNative.kmip_agility_signing_key_free)
    {
    }

    /// <summary>The private key in <paramref name="pem"/>, of any algorithm OpenSSL signs with.</summary>
    /// <exception cref="AgilityException"><see cref="AgilityStatus.Signature"/> if it is not a key.</exception>
    public static SigningKey FromPem(byte[] pem)
    {
        ArgumentNullException.ThrowIfNull(pem);
        // The arena wipes its copy.
        using var arena = new MarshalArena();
        KmipBytes bytes = arena.WriteBytes(pem);
        AgilityException.Check(
            AgilityNative.kmip_agility_signing_key_from_pem(bytes.Data, bytes.Len, out nint made, out nint error), error);
        return new SigningKey(made);
    }

    /// <summary>
    /// <paramref name="text"/>, a policy, with its signature as the last line. A key that signs a digest signs the SHA-256.
    /// </summary>
    public string Sign(string text)
    {
        using var arena = new MarshalArena();
        AgilityException.Check(
            AgilityNative.kmip_agility_signing_key_sign(Handle, arena.Required(text), out nint signed, out nint error), error);
        return AgilityNative.Owned(signed);
    }

    /// <summary>
    /// As <see cref="Sign"/>, with the digest named <paramref name="digest"/>: <c>sha256</c>, <c>sha384</c>,
    /// <c>sha512</c>, <c>sha3-256</c>, <c>sha3-384</c>, <c>sha3-512</c> or <c>sm3</c>; null for a key that signs the text
    /// itself (Ed25519, ML-DSA). From 1.4.0 on.
    /// </summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.Signature"/> for any other digest, or if the key does not sign that way.
    /// </exception>
    public string SignWith(string text, string? digest)
    {
        using var arena = new MarshalArena();
        AgilityException.Check(
            AgilityNative.kmip_agility_signing_key_sign_with(
                Handle, arena.Required(text), digest is null ? 0 : arena.Required(digest), out nint signed, out nint error),
            error);
        return AgilityNative.Owned(signed);
    }
}

/// <summary>A public key that signed policies are checked with.</summary>
public sealed class TrustedKey : NativeObject
{
    private TrustedKey(nint pointer)
        : base(pointer, AgilityNative.kmip_agility_trusted_key_free)
    {
    }

    /// <summary>The public key in <paramref name="pem"/>.</summary>
    /// <exception cref="AgilityException"><see cref="AgilityStatus.Signature"/> if it is not a key.</exception>
    public static TrustedKey FromPem(byte[] pem)
    {
        ArgumentNullException.ThrowIfNull(pem);
        using var arena = new MarshalArena();
        KmipBytes bytes = arena.WriteBytes(pem);
        AgilityException.Check(
            AgilityNative.kmip_agility_trusted_key_from_pem(bytes.Data, bytes.Len, out nint made, out nint error), error);
        return new TrustedKey(made);
    }
}

/// <summary>
/// Server profiles (docs/profiles/format.md) loaded into the agility library, for
/// <see cref="ServerConnection.ProfileProduct"/>. Each library has its own: a profile loaded with the core's
/// <see cref="Profile"/> is not seen here, so a program that needs one in both loads it in both.
/// </summary>
public static class Profiles
{
    /// <summary>Loads the server profile in the file <paramref name="path"/>.</summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.InvalidArgument"/> if the file cannot be read or is refused, and why.
    /// </exception>
    public static void Load(string path)
    {
        using var arena = new MarshalArena();
        AgilityException.Check(AgilityNative.kmip_agility_profile_load_file(arena.Required(path), out nint error), error);
    }

    /// <summary>Loads a server profile from its text, in the format of its files.</summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.InvalidArgument"/> if the text is refused, and why.
    /// </exception>
    public static void LoadText(string text)
    {
        using var arena = new MarshalArena();
        AgilityException.Check(AgilityNative.kmip_agility_profile_load_text(arena.Required(text), out nint error), error);
    }
}

/// <summary>
/// What the products of vendors add to KMIP (vendors/README.md) loaded into the agility library, for
/// <see cref="ClientOptions.Vendors"/> of a store. Each library has its own: one loaded with
/// <see cref="Kmip.LoadVendor"/> is not seen here, so a program that needs one in both loads it in both. From 1.6.0 on.
/// </summary>
public static class LoadedVendors
{
    /// <summary>Loads the product in the file <paramref name="path"/>, a <c>vendor.yaml</c>.</summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.InvalidArgument"/> if the file cannot be read or is refused, and all that is wrong.
    /// </exception>
    public static void Load(string path)
    {
        using var arena = new MarshalArena();
        AgilityException.Check(AgilityNative.kmip_agility_vendor_load_file(arena.Required(path), out nint error), error);
    }

    /// <summary>Loads it from the text of a <c>vendor.yaml</c>.</summary>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.InvalidArgument"/> if the text is refused, and all that is wrong.
    /// </exception>
    public static void LoadText(string text)
    {
        using var arena = new MarshalArena();
        AgilityException.Check(AgilityNative.kmip_agility_vendor_load_text(arena.Required(text), out nint error), error);
    }
}
