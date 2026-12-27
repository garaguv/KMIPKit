#nullable enable

using System;
using System.Collections.Generic;

namespace KmipKit.Agility;

/// <summary>
/// The status of an <see cref="AgilityException"/>. One that is not here is an <see cref="ErrorKind"/> of the core's,
/// with the same number: that of a KMS that could not be asked.
/// </summary>
public enum AgilityStatus : uint
{
    /// <summary>A server profile that does not exist, or a setting that cannot be used.</summary>
    Configuration = ErrorKind.Configuration,

    /// <summary>
    /// A request that cannot be made in the KMIP version asked for, such as a recipe's attribute that version does not
    /// have.
    /// </summary>
    InvalidRequest = ErrorKind.InvalidRequest,

    /// <summary>The guard refused: no policy in force has the recipe, or its policy is deprecated.</summary>
    Refused = ErrorKind.Refused,

    /// <summary>An argument that cannot be used.</summary>
    InvalidArgument = ErrorKind.InvalidArgument,

    /// <summary>What the library, or this package, did not expect, such as an answer of a newer library.</summary>
    Internal = ErrorKind.Internal,

    /// <summary>A policy that cannot be read or is not valid.</summary>
    InvalidPolicy = 120,

    /// <summary>A file that cannot be read or written.</summary>
    Io = 121,

    /// <summary>
    /// A key that cannot be read, or a signature that cannot be made. A signed policy whose signature is missing, of a
    /// key not trusted, or wrong is <see cref="InvalidPolicy"/>.
    /// </summary>
    Signature = 122,

    /// <summary>A store's source could not give its policies the first time.</summary>
    Unavailable = 123,

    /// <summary>
    /// <see cref="Admin.Deprecate"/> or <see cref="Admin.Restore"/> could not write the new version, or
    /// <see cref="Admin.CheckWithServer"/> has no answers.
    /// </summary>
    Failed = 124,

    /// <summary>No <i>Active</i> key has the name; if a <i>Pre-Active</i> one has, the message has its identifier.</summary>
    NotFound = 125,

    /// <summary>More than one <i>Active</i> key has the name.</summary>
    Several = 126,

    /// <summary>The key is not what the recipe says, or its mark names another recipe.</summary>
    NotAsRecipe = 127,

    /// <summary>The server did not say something that has to be known, or says what cannot be.</summary>
    NotKnown = 128,

    /// <summary>The new key could not protect data, for the dates it takes from the old one.</summary>
    Expired = 129,

    /// <summary>There are keys of a migration that did not end: <see cref="AgilityException.Unfinished"/> says which.</summary>
    Unfinished = 131,

    /// <summary>
    /// The server does not re-encrypt without giving the plaintext to the program, which did not allow it
    /// (<see cref="ReencryptOptions.ThroughTheClient"/>).
    /// </summary>
    PlaintextNeeded = 132,

    /// <summary>What the server encrypted again is not the data, or cannot be decrypted: keep the old data.</summary>
    WrongData = 133,

    /// <summary>The two signatures are not what was asked for: <see cref="AgilityException.Checks"/> says what each is.</summary>
    NotVerified = 134,
}

/// <summary>
/// The keys of a migration <see cref="Guard.Migrate"/> does not go on with (<see cref="AgilityStatus.Unfinished"/>).
/// </summary>
/// <param name="Named">The <i>Active</i> key with the name; null if none has it.</param>
/// <param name="Replaced">Those that <b>have the data, and are not to be destroyed</b>; empty if they are not known.</param>
/// <param name="Waiting">The new ones, which wait for the name.</param>
public sealed record Unfinished(Id? Named, IReadOnlyList<Id> Replaced, IReadOnlyList<Id> Waiting);

/// <summary>
/// What went wrong in a call of kmipkit-agility: its <see cref="Status"/> and, for a policy that cannot be read, where
/// in its text.
/// </summary>
public sealed class AgilityException : Exception
{
    /// <summary>The failure of a request, told to the library, ends the task: that failure is thrown.</summary>
    internal const AgilityStatus Sending = (AgilityStatus)130;

    internal AgilityException(AgilityStatus status, string message)
        : base(message)
    {
        Status = status;
        Key = string.Empty;
    }

    private AgilityException(AgilityStatus status, nint error)
        : base(NativeRead.Text(AgilityNative.kmip_agility_error_message(error)) ?? $"kmipkit-agility: status {(uint)status}")
    {
        Status = status;
        Line = (long)AgilityNative.kmip_agility_error_line(error);
        Column = (long)AgilityNative.kmip_agility_error_column(error);
        Key = NativeRead.Text(AgilityNative.kmip_agility_error_key(error)) ?? string.Empty;
        if (status == AgilityStatus.Unfinished)
        {
            Unfinished = new Unfinished(
                AgilityNative.Named(
                    NativeRead.Text(AgilityNative.kmip_agility_error_named(error)),
                    AgilityNative.SaysKinds.Value ? AgilityNative.kmip_agility_error_named_kind(error) : 0),
                Keys(AgilityNative.kmip_agility_error_replaced, AgilityNative.kmip_agility_error_replaced_kind, error),
                Keys(AgilityNative.kmip_agility_error_waiting, AgilityNative.kmip_agility_error_waiting_kind, error));
        }
        uint one = AgilityNative.kmip_agility_error_check(error, 0);
        uint other = AgilityNative.kmip_agility_error_check(error, 1);
        if (one != 0 || other != 0)
        {
            Checks =
            [
                SignatureCheck.Of(one, AgilityNative.kmip_agility_error_check_why(error, 0)),
                SignatureCheck.Of(other, AgilityNative.kmip_agility_error_check_why(error, 1)),
            ];
        }
    }

    /// <summary>What went wrong.</summary>
    public AgilityStatus Status { get; }

    /// <summary>For a policy that cannot be read, the line of the problem, from 1; or 0.</summary>
    public long Line { get; }

    /// <summary>Its column, from 1; or 0.</summary>
    public long Column { get; }

    /// <summary>The key of the policy the problem is in (<c>rules[2].allow</c>), or "".</summary>
    public string Key { get; }

    /// <summary>The keys of the migration that did not end; null unless the status is <see cref="AgilityStatus.Unfinished"/>.</summary>
    public Unfinished? Unfinished { get; }

    /// <summary>
    /// With <see cref="AgilityStatus.NotVerified"/>, what each of the two signatures is, in their order; null if they
    /// were not looked at: one key, or one signature, twice, or two keys of the same algorithm and length.
    /// </summary>
    public IReadOnlyList<SignatureCheck>? Checks { get; }

    /// <summary>Throws what <paramref name="error"/> says, which is freed, unless <paramref name="status"/> is 0.</summary>
    internal static void Check(uint status, nint error)
    {
        if (status == 0)
        {
            return;
        }
        try
        {
            throw new AgilityException((AgilityStatus)status, error);
        }
        finally
        {
            AgilityNative.kmip_agility_error_free(error);
        }
    }

    /// <summary>The identifiers <paramref name="at"/> gives of <paramref name="error"/>, up to its null.</summary>
    private static IReadOnlyList<Id> Keys(Func<nint, nuint, nint> at, Func<nint, nuint, uint> kind, nint error)
    {
        var keys = new List<Id>();
        while (NativeRead.Text(at(error, (nuint)keys.Count)) is { } key)
        {
            keys.Add(AgilityNative.Named(key, AgilityNative.SaysKinds.Value ? kind(error, (nuint)keys.Count) : 0)!);
        }
        return keys.AsReadOnly();
    }
}
