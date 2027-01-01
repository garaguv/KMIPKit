#nullable enable

using System.Collections.Generic;

namespace KmipKit;

/// <summary>What is not as it should be after a key was rotated (<see cref="KeyProblem.Kind"/>). From 2.0.0 on.</summary>
public enum KeyProblemKind : uint
{
    /// <summary>
    /// The new key has not a name of the one it replaces, or not alone: another program rotated that one first, or the
    /// server does not move names.
    /// </summary>
    NameNotMoved = 1,

    /// <summary>The new key is not <em>Active</em>.</summary>
    NotActive = 2,

    /// <summary>The <em>Protect Stop Date</em> or the <em>Deactivation Date</em> of the new key has passed.</summary>
    Dates = 3,

    /// <summary>Something could not be read, so it is not known to be right.</summary>
    Unread = 4,

    /// <summary>
    /// The new key is not of the type, the algorithm, the length or the usage of the one it replaces; or it may leave the
    /// server, and that one could not; or the server answered with the one to replace. It was not activated.
    /// </summary>
    NotAsReplaced = 5,
}

/// <summary>
/// Something that is not as it should be although the new key was made (<see cref="RotatedKey.Problems"/>). From 2.0.0 on.
/// </summary>
/// <param name="Kind">What it is, for a program to decide by.</param>
/// <param name="Message">The same in words, with the identifier of the key.</param>
public sealed record KeyProblem(KeyProblemKind Kind, string Message);

/// <summary>
/// What <see cref="Client.RotateKey"/> did: the server has the new key, whatever <see cref="Problems"/> says. From 2.0.0 on.
/// </summary>
/// <param name="UniqueIdentifier">The new key; of a pair, the private one.</param>
/// <param name="PublicKey">Of a pair, the new public key; else null.</param>
/// <param name="State">The state of the new key (<see cref="Spec.State"/>); null if it could not be read.</param>
/// <param name="PublicState">Of a pair, the state of the new public key; null if it could not be read.</param>
/// <param name="Replaced">
/// The key it replaces, which the server keeps: what decrypts the data that was encrypted before.
/// </param>
/// <param name="ReplacedPublicKey">Of a pair, the public key that was replaced; else null.</param>
/// <param name="ReplacedState">The state the server left the replaced key in; null if it could not be read.</param>
/// <param name="ReplacedPublicState">Of a pair, the state of the replaced public key; null if it could not be read.</param>
/// <param name="Problems">What is not as it should be although the new key was made. Empty if nothing is.</param>
public sealed record RotatedKey(
    Id UniqueIdentifier,
    Id? PublicKey,
    uint? State,
    uint? PublicState,
    Id Replaced,
    Id? ReplacedPublicKey,
    uint? ReplacedState,
    uint? ReplacedPublicState,
    IReadOnlyList<KeyProblem> Problems)
{
    internal static unsafe RotatedKey Read(nint rotated)
    {
        var c = (KmipRotatedKey*)rotated;
        bool pair = c->IsPair != 0;
        var problems = new KeyProblem[(int)c->Problems.Count];
        for (int each = 0; each < problems.Length; each++)
        {
            KmipKeyProblem problem = ((KmipKeyProblem*)c->Problems.Items)[each];
            problems[each] = new KeyProblem((KeyProblemKind)problem.Kind, NativeRead.Text(problem.Message) ?? "");
        }
        return new RotatedKey(
            NativeRead.Id(c->UniqueIdentifier)!,
            pair ? NativeRead.Id(c->PublicKey) : null,
            StateOf(c->State),
            StateOf(c->PublicState),
            NativeRead.Id(c->Replaced)!,
            pair ? NativeRead.Id(c->ReplacedPublicKey) : null,
            StateOf(c->ReplacedState),
            StateOf(c->ReplacedPublicState),
            problems);
    }

    private static uint? StateOf(uint state) => state == 0 ? null : state;
}
