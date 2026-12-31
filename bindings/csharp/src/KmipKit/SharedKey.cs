#nullable enable

using System;
using System.Collections.Generic;

namespace KmipKit;

/// <summary>
/// An AES key that the other side can make too: what <see cref="Client.EncapsulateAesKey(Id, int, byte[], uint?, Call?)"/>
/// and the others give. Rust: <c>kmipkit::client::SharedKey</c>. From 2.0.0 on.
/// </summary>
/// <param name="Key">
/// The AES key, <em>Active</em> and in the server. It is not <em>Extractable</em>. Its name is random: give it another with
/// <em>Modify Attribute</em>.
/// </param>
/// <param name="Encapsulated">
/// What the other side needs to make the same key: it is no secret. Empty for who received it.
/// </param>
/// <param name="KemKey">The key of the KEM that was used, by its identifier.</param>
/// <param name="Left">
/// The shared secret, if it could not be destroyed. Whoever may use it can derive this key again: destroy it. Empty: nothing
/// was left.
/// </param>
public sealed record SharedKey(Id Key, byte[] Encapsulated, Id KemKey, IReadOnlyList<Left> Left)
{
    internal static unsafe SharedKey Read(nint shared)
    {
        var c = (KmipSharedKey*)shared;
        return new SharedKey(
            NativeRead.Id(c->Key)!,
            NativeRead.Bytes(c->Encapsulated) ?? [],
            NativeRead.Id(c->KemKey)!,
            KmipKit.Left.List(c->Left));
    }
}

/// <summary>What a shared key is asked with, read once for the client and the pool.</summary>
internal sealed class SharedKeyRequest
{
    private readonly Id _kemKey;
    private readonly byte[]? _encapsulated;
    private readonly int _bits;
    private readonly byte[] _information;
    private readonly uint _usage;
    private readonly Call? _call;

    internal SharedKeyRequest(Id kemKey, byte[]? encapsulated, int bits, byte[] information, uint? usage, Call? call)
    {
        ArgumentNullException.ThrowIfNull(kemKey);
        ArgumentNullException.ThrowIfNull(information);
        if (usage is 0)
        {
            throw new ArgumentOutOfRangeException(nameof(usage), "It says what the key may be used for.");
        }
        _kemKey = kemKey;
        _encapsulated = encapsulated;
        _bits = bits;
        _information = information;
        _usage = usage ?? 0;
        _call = call;
    }

    internal uint Blocking(nint client, MarshalArena arena, nint shared, nint error)
    {
        nint key = arena.IdPointer(_kemKey, "id");
        KmipBytes info = arena.WriteBytes(_information);
        nint call = arena.WriteCall(_call);
        KmipBytes sent = arena.WriteBytes(_encapsulated);
        return _encapsulated is null
            ? Native.kmip_encapsulate_aes_key(client, key, _bits, info.Data, info.Len, _usage, call, shared, error)
            : Native.kmip_decapsulate_aes_key(
                client, key, sent.Data, sent.Len, _bits, info.Data, info.Len, _usage, call, shared, error);
    }

    internal uint Later(nint pool, MarshalArena arena, nint user, nint error)
    {
        nint key = arena.IdPointer(_kemKey, "id");
        KmipBytes info = arena.WriteBytes(_information);
        nint call = arena.WriteCall(_call);
        KmipBytes sent = arena.WriteBytes(_encapsulated);
        return _encapsulated is null
            ? Native.kmip_async_encapsulate_aes_key(
                pool, key, _bits, info.Data, info.Len, _usage, call, Upcalls.CompletionPtr, user, error)
            : Native.kmip_async_decapsulate_aes_key(
                pool, key, sent.Data, sent.Len, _bits, info.Data, info.Len, _usage, call, Upcalls.CompletionPtr, user, error);
    }
}
