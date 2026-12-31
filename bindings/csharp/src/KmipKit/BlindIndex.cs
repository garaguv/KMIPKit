#nullable enable

using System;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace KmipKit;

/// <summary>
/// Finds a row by the exact value of an encrypted column (<c>kmip_blind_index</c> in C): a second column holds a keyed
/// fingerprint of the value (HMAC-SHA-256), always the same for the same value.
/// </summary>
/// <remarks>
/// <b>Equal values are seen as equal</b> by whoever reads the table, and how often each appears: a column of few
/// possible values must not have one. docs/blind-index.md says what else it reveals. One index is of one column, and
/// used by many threads at once. The KMS is asked only to make it, and less than each method says if the envelope reuses
/// its data keys or keeps them in its cache.
/// </remarks>
public sealed unsafe class BlindIndex : IDisposable
{
    private readonly HandleLock _lock;

    /// <summary>The index of one column, with one <em>Decrypt</em>. The envelope and the client are not needed after
    /// this. Throws <see cref="KmipException"/> of kind <see cref="ErrorKind.Integrity"/> if it is not such a
    /// key. One of no column opens for any, and a line of the logs says so: <see cref="OpenBound(Envelope, Client, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/> takes none.</summary>
    /// <param name="envelope">The envelope that sealed the key, or that accepts its KMS key.</param>
    /// <param name="client">The client, its own or one of a pool.</param>
    /// <param name="sealedKey">What <see cref="NewKey(Envelope, Client, ReadOnlySpan{byte})"/> gave.</param>
    /// <param name="context">The name of the column, as <c>customers.iban</c>: equal values of columns with different
    /// contexts have different fingerprints, and the key of another column does not open.</param>
    public BlindIndex(Envelope envelope, Client client, ReadOnlySpan<byte> sealedKey, ReadOnlySpan<byte> context)
        : this(envelope, client, sealedKey, context, bound: false)
    {
    }

    private BlindIndex(
        Envelope envelope, Client client, ReadOnlySpan<byte> sealedKey, ReadOnlySpan<byte> context, bool bound)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        fixed (byte* s = sealedKey, c = context)
        {
            nint sp = (nint)s, cp = (nint)c;
            int sl = sealedKey.Length, cl = context.Length;
            nint opened = envelope.Call(client, (sealer, handle, arena, error) =>
            {
                nint outPtr = arena.AllocPointer();
                KmipException.Check(
                    bound
                        ? Native.kmip_blind_index_open_bound(sealer, handle, sp, (nuint)sl, cp, (nuint)cl, outPtr, error)
                        : Native.kmip_blind_index_open(sealer, handle, sp, (nuint)sl, cp, (nuint)cl, outPtr, error),
                    error);
                return *(nint*)outPtr;
            });
            _lock = new HandleLock(opened, handle => Native.kmip_blind_index_free(handle), "blind index");
        }
    }

    /// <inheritdoc cref="BlindIndex(Envelope, Client, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>
    /// <exception cref="ArgumentNullException"><paramref name="sealedKey"/> is null: what is missing is not empty.</exception>
    public BlindIndex(Envelope envelope, Client client, byte[] sealedKey, ReadOnlySpan<byte> context)
        : this(envelope, client, (sealedKey ?? throw new ArgumentNullException(nameof(sealedKey))).AsSpan(), context)
    {
    }

    ~BlindIndex() => _lock?.FreeFromFinalizer(this);

    /// <summary>The index with a key that is of the column <paramref name="context"/> names, and no other: one of no
    /// column, as every key before 1.6.0, throws a <see cref="KmipException"/> of kind
    /// <see cref="ErrorKind.Integrity"/> until <see cref="BindKey(Envelope, Client, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/> binds it. From 1.6.0 on.</summary>
    /// <param name="envelope">The envelope that sealed the key, or that accepts its KMS key.</param>
    /// <param name="client">The client, its own or one of a pool.</param>
    /// <param name="sealedKey">The sealed key of the column.</param>
    /// <param name="context">The name of the column.</param>
    public static BlindIndex OpenBound(
        Envelope envelope, Client client, ReadOnlySpan<byte> sealedKey, ReadOnlySpan<byte> context) =>
        new(envelope, client, sealedKey, context, bound: true);

    /// <inheritdoc cref="OpenBound(Envelope, Client, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>
    /// <exception cref="ArgumentNullException"><paramref name="sealedKey"/> is null: what is missing is not empty.</exception>
    public static BlindIndex OpenBound(
        Envelope envelope, Client client, byte[] sealedKey, ReadOnlySpan<byte> context) =>
        OpenBound(envelope, client, (sealedKey ?? throw new ArgumentNullException(nameof(sealedKey))).AsSpan(), context);

    /// <summary>
    /// A new random key for the fingerprints of the column that <paramref name="context"/> names, sealed by
    /// <paramref name="envelope"/> with one <em>Encrypt</em>: it opens for that column alone. The program keeps it, and
    /// every program that uses the column needs the same: if it is lost, every fingerprint must be computed again.
    /// <see cref="Envelope.Rewrap(Client, ReadOnlySpan{byte}, Id)"/> moves it to another KMS key, and the fingerprints
    /// do not change. From 1.6.0 on.
    /// </summary>
    public static byte[] NewKey(Envelope envelope, Client client, ReadOnlySpan<byte> context)
    {
        fixed (byte* c = context)
        {
            nint cp = (nint)c;
            int cl = context.Length;
            return Sealed(envelope, client, (sealer, handle, buffer, error) =>
                Native.kmip_blind_index_new_key(sealer, handle, cp, (nuint)cl, buffer, error));
        }
    }

    /// <summary>
    /// A new random key that opens for any column, as those of 1.5: for one that several columns share, or that a
    /// program older than 1.6.0 reads. For any other, <see cref="NewKey"/>. From 2.0.0 on.
    /// </summary>
    public static byte[] NewKeyForAnyColumn(Envelope envelope, Client client) =>
        Sealed(envelope, client, Native.kmip_blind_index_new_key_for_any_column);

    /// <summary>
    /// The key <paramref name="sealedKey"/>, of no column or already of the one <paramref name="context"/> names, sealed
    /// again for that column alone, with one <em>Decrypt</em> and one <em>Encrypt</em>. <b>The fingerprints do not
    /// change.</b> One key that several columns share gives one for each. From 1.6.0 on.
    /// </summary>
    public static byte[] BindKey(
        Envelope envelope, Client client, ReadOnlySpan<byte> sealedKey, ReadOnlySpan<byte> context)
    {
        fixed (byte* s = sealedKey, c = context)
        {
            nint sp = (nint)s, cp = (nint)c;
            int sl = sealedKey.Length, cl = context.Length;
            return Sealed(envelope, client, (sealer, handle, buffer, error) =>
                Native.kmip_blind_index_bind_key(sealer, handle, sp, (nuint)sl, cp, (nuint)cl, buffer, error));
        }
    }

    /// <inheritdoc cref="BindKey(Envelope, Client, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>
    /// <exception cref="ArgumentNullException"><paramref name="sealedKey"/> is null: what is missing is not empty.</exception>
    public static byte[] BindKey(Envelope envelope, Client client, byte[] sealedKey, ReadOnlySpan<byte> context) =>
        BindKey(envelope, client, (sealedKey ?? throw new ArgumentNullException(nameof(sealedKey))).AsSpan(), context);

    private static byte[] Sealed(Envelope envelope, Client client, Func<nint, nint, nint, nint, uint> seal)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        return envelope.Call(client, (sealer, handle, arena, error) =>
        {
            KmipBuffer* buffer = arena.AllocBuffer();
            uint status = seal(sealer, handle, (nint)buffer, error);
            if (status != 0)
            {
                Native.kmip_buffer_free((nint)buffer);
                KmipException.Check(status, error);
            }
            return Envelope.TakeBuffer(buffer, wipe: false);
        });
    }

    /// <summary>
    /// The fingerprint of a text, that of its UTF-8: 64 hexadecimal digits in lower case; null for null. Upper case,
    /// accents and spaces count: write a value in one way before this, when it is stored and when it is looked for.
    /// </summary>
    [return: NotNullIfNotNull(nameof(value))]
    public string? Fingerprint(string? value)
    {
        if (value is null)
        {
            return null;
        }
        byte[] utf8;
        try
        {
            utf8 = MarshalArena.Strict.GetBytes(value);
        }
        catch (System.Text.EncoderFallbackException)
        {
            // Not as the inner one, which says which characters they are.
            throw KmipException.OfBinding(
                ErrorKind.InvalidArgument, "value: contains half of a surrogate pair, which is no character");
        }
        try
        {
            return Fingerprint(utf8);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }

    /// <summary>The fingerprint of bytes: 64 hexadecimal digits in lower case; null for null.</summary>
    [return: NotNullIfNotNull(nameof(value))]
    public string? Fingerprint(byte[]? value)
    {
        if (value is null)
        {
            return null;
        }
        return _lock.Use(index =>
        {
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer(), error = arena.AllocPointer();
            fixed (byte* v = value)
            {
                KmipException.Check(
                    Native.kmip_blind_index_fingerprint(index, (nint)v, (nuint)value.Length, outPtr, error), error);
            }
            return NativeRead.OwnedText(*(nint*)outPtr)!;
        });
    }

    /// <summary>Frees the index, erasing its key. Waits for the calls running.</summary>
    public void Dispose()
    {
        _lock.Close();
        GC.SuppressFinalize(this);
    }
}
