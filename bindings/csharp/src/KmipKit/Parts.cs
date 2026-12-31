#nullable enable

using System;
using System.Threading;
using System.Threading.Tasks;

namespace KmipKit;

/// <summary>
/// A piece of plaintext that nobody has verified: what <see cref="DecryptParts.Add"/> gives. A server may give it before
/// it looks at the tag, and if the end is refused all of it is false. Without a tag (CBC, CTR) nothing ever says that it is
/// right. Its text does not show it. From 2.0.0 on.
/// </summary>
public sealed class Unverified
{
    private readonly byte[] _data;

    internal Unverified(byte[] data) => _data = data;

    /// <summary>The plaintext: to keep apart until the end is right. Without a tag, nothing verifies it.</summary>
    public byte[] UnverifiedBytes() => _data;

    /// <inheritdoc />
    public override string ToString() => "<unverified>";
}

/// <summary>The parts of a client: what the three classes share.</summary>
public abstract class PartsOf<TResponse> : IDisposable where TResponse : Response
{
    private readonly Client _client;
    private readonly Request<TResponse> _request;
    private readonly HandleLock _parts;

    private protected PartsOf(Client client, Request<TResponse> request, Call? call)
    {
        ArgumentNullException.ThrowIfNull(request);
        _client = client;
        _request = request;
        _parts = client.Within(h => PartsMemory.Begin(
            (arena, made, error) => Native.kmip_parts_new(
                h, request.Operation, request.Write(arena), arena.WriteCall(call), made, error),
            Native.kmip_parts_free));
    }

    /// <summary>Frees what was not disposed of.</summary>
    ~PartsOf() => _parts?.FreeFromFinalizer(this);

    /// <summary>
    /// Runs what adds. Unless it ends well the parts are closed: with what comes after, the result would be of other data.
    /// </summary>
    private T Adding<T>(Func<T> body)
    {
        try
        {
            return body();
        }
        catch
        {
            _parts.AlsoInside(Native.kmip_parts_close);
            throw;
        }
    }

    private protected byte[] Add(byte[] data, bool unverified) => Adding(() => AddOne(data, unverified));

    private protected void AddFile(string path, int partSize) => Adding(() => AddOneFile(path, partSize));

    private unsafe byte[] AddOne(byte[] data, bool unverified)
    {
        ArgumentNullException.ThrowIfNull(data);
        // The client first: nothing it calls meanwhile can close it.
        return _client.Within(_ => _parts.Use(parts =>
        {
            using var arena = new MarshalArena();
            KmipBytes given = arena.WriteBytes(data);
            var piece = arena.AllocBuffer();
            nint error = arena.AllocPointer();
            try
            {
                KmipException.Check(
                    unverified
                        ? Native.kmip_decrypt_parts_add(parts, given.Data, given.Len, (nint)piece, error)
                        : Native.kmip_parts_add(parts, given.Data, given.Len, (nint)piece, error),
                    error);
                return NativeRead.Buffer(piece);
            }
            finally
            {
                Native.kmip_buffer_free((nint)piece);
            }
        }));
    }

    private bool AddOneFile(string path, int partSize)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentOutOfRangeException.ThrowIfNegative(partSize);
        return _client.Within(_ => _parts.Use(parts =>
        {
            using var arena = new MarshalArena();
            nint error = arena.AllocPointer();
            KmipException.Check(
                Native.kmip_parts_add_file(parts, arena.WriteUtf8(path, nameof(path)), (nuint)partSize, error), error);
            return true;
        }));
    }

    /// <summary>
    /// Sends the last part, and gives the answer of the operation: what was left of the output, and the tag and the IV,
    /// the signature, the MAC, the digest or whether it is valid. Those are never missing: if the server gives none, it is
    /// an error.
    /// </summary>
    /// <exception cref="KmipException">It did not end well: what was given before is not whole.</exception>
    public unsafe TResponse Finish() => _client.Within(_ => _parts.Use(parts =>
    {
        using var arena = new MarshalArena();
        nint response = arena.Alloc(_request.ResponseSize);
        *(nuint*)response = _request.ResponseSize;
        nint error = arena.AllocPointer();
        try
        {
            KmipException.Check(Native.kmip_parts_finish(parts, response, error), error);
            return _request.ReadResponse(response);
        }
        finally
        {
            Native.kmip_response_free(response);
        }
    }));

    /// <summary>Ends the parts, finished or not.</summary>
    public void Dispose()
    {
        _parts.Close();
        GC.SuppressFinalize(this);
    }
}

/// <summary>
/// Data that goes to the server in several requests, of an operation that gives its result at the end: <em>Sign</em>,
/// <em>Signature Verify</em>, <em>MAC</em>, <em>MAC Verify</em> and <em>Hash</em>. What <see cref="Client.HashParts"/> and
/// the like give.
/// </summary>
/// <remarks>
/// One part is always held back here. Meanwhile the client sends nothing else. What comes back is checked, no part is ever
/// sent twice, whatever <see cref="Retry"/> says. What could not be added, for any reason, closes the parts: the data has to
/// begin again. From 2.0.0 on.
/// </remarks>
public sealed class Parts<TResponse> : PartsOf<TResponse> where TResponse : Response
{
    internal Parts(Client client, Request<TResponse> request, Call? call)
        : base(client, request, call)
    {
    }

    /// <summary>Adds data, of any length. The part before leaves.</summary>
    public void Add(byte[] data) => Add(data, false);

    /// <summary>
    /// Adds a file, from its beginning to its end, in parts of <paramref name="partSize"/> bytes (from 16 to 16 MiB; 0:
    /// 64 KiB), and finishes.
    /// </summary>
    public TResponse File(string path, int partSize = 0)
    {
        AddFile(path, partSize);
        return Finish();
    }
}

/// <summary>
/// An <em>Encrypt</em> in parts. The ciphertext is what each <see cref="Add"/> gave, one after another, and then the data of
/// the end, which has the IV and the tag too. For a file, <see cref="Envelope"/> keeps them together. The rest is as in
/// <see cref="Parts{TResponse}"/>. From 2.0.0 on.
/// </summary>
public sealed class EncryptParts : PartsOf<EncryptResponse>
{
    internal EncryptParts(Client client, EncryptRequest request, Call? call)
        : base(client, request, call)
    {
    }

    /// <summary>
    /// Adds data, of any length. The part before leaves, and what the server gave for it comes back: often nothing, which is
    /// no sign of a failure.
    /// </summary>
    public byte[] Add(byte[] data) => Add(data, false);
}

/// <summary>
/// A <em>Decrypt</em> in parts, whose plaintext is not verified until it ends well. The rest is as in
/// <see cref="Parts{TResponse}"/>. From 2.0.0 on.
/// </summary>
public sealed class DecryptParts : PartsOf<DecryptResponse>
{
    internal DecryptParts(Client client, DecryptRequest request, Call? call)
        : base(client, request, call)
    {
    }

    /// <summary>
    /// Adds ciphertext, of any length. The part before leaves, and the plaintext the server gave for it comes back.
    /// </summary>
    public Unverified Add(byte[] data) => new(Add(data, true));
}

/// <summary>The parts of an <see cref="AsyncClient"/>: what the three classes share.</summary>
public abstract class AsyncPartsOf<TResponse> : IDisposable where TResponse : Response
{
    private readonly AsyncClient _client;
    private readonly Request<TResponse> _request;
    private readonly HandleLock _parts;

    private protected AsyncPartsOf(AsyncClient client, Request<TResponse> request, Call? call)
    {
        ArgumentNullException.ThrowIfNull(request);
        _client = client;
        _request = request;
        _parts = client.WithClient(h => PartsMemory.Begin(
            (arena, made, error) => Native.kmip_async_parts_new(
                h, request.Operation, request.Write(arena), arena.WriteCall(call), made, error),
            Native.kmip_async_parts_free));
    }

    /// <summary>Frees what was not disposed of.</summary>
    ~AsyncPartsOf() => _parts?.FreeFromFinalizer(this);

    /// <summary>
    /// Awaits what adds. Unless it ends well for the program the parts are closed, also if the library had the part and
    /// the program was told that it was cancelled: with what comes after, the result would be of other data.
    /// </summary>
    private async Task<byte[]> Adding(Func<Task<byte[]>> body)
    {
        try
        {
            return await body().ConfigureAwait(false);
        }
        catch
        {
            _parts.AlsoInside(Native.kmip_async_parts_close);
            throw;
        }
    }

    private protected Task<byte[]> AddAsync(byte[] data, bool unverified, CancellationToken cancellationToken) =>
        Adding(() =>
        {
            ArgumentNullException.ThrowIfNull(data);
            return _client.PartAsync(
                (arena, user, error) => _parts.Use(parts =>
                {
                    KmipBytes given = arena.WriteBytes(data);
                    return unverified
                        ? Native.kmip_async_decrypt_parts_add(
                            parts, given.Data, given.Len, Upcalls.CompletionPtr, user, error)
                        : Native.kmip_async_parts_add(parts, given.Data, given.Len, Upcalls.CompletionPtr, user, error);
                }),
                cancellationToken);
        });

    private protected Task<byte[]> AddFileAsync(string path, int partSize, CancellationToken cancellationToken) =>
        Adding(() =>
        {
            ArgumentNullException.ThrowIfNull(path);
            ArgumentOutOfRangeException.ThrowIfNegative(partSize);
            return _client.PartAsync(
                (arena, user, error) => _parts.Use(parts => Native.kmip_async_parts_add_file(
                    parts, arena.WriteUtf8(path, nameof(path)), (nuint)partSize, Upcalls.CompletionPtr, user, error)),
                cancellationToken);
        });

    /// <summary>
    /// Sends the last part, and gives the answer of the operation: what was left of the output, and the tag and the IV,
    /// the signature, the MAC, the digest or whether it is valid. Those are never missing: if the server gives none, it is
    /// an error.
    /// </summary>
    public Task<TResponse> FinishAsync(CancellationToken cancellationToken = default) => _client.PartAsync(
        _request.ReadResponse,
        (_, user, error) => _parts.Use(
            parts => Native.kmip_async_parts_finish(parts, Upcalls.CompletionPtr, user, error)),
        cancellationToken);

    /// <summary>Ends the parts, finished or not. It does not wait: a part under way ends as it would.</summary>
    public void Dispose()
    {
        _parts.Close();
        GC.SuppressFinalize(this);
    }
}

/// <summary>
/// <see cref="Parts{TResponse}"/> without blocking, of a client that <see cref="AsyncPool.AcquireAsync(CancellationToken)"/> gave: every part goes
/// over its connection. The next part is added when the one before has ended; before it, it is refused
/// (<see cref="ErrorKind.InvalidArgument"/>). What was not added closes the parts: one that is refused or fails, and one that
/// is cancelled at any moment. From 2.0.0 on.
/// </summary>
public sealed class AsyncParts<TResponse> : AsyncPartsOf<TResponse> where TResponse : Response
{
    internal AsyncParts(AsyncClient client, Request<TResponse> request, Call? call)
        : base(client, request, call)
    {
    }

    /// <summary>Adds data, of any length. The part before leaves.</summary>
    public Task AddAsync(byte[] data, CancellationToken cancellationToken = default) =>
        AddAsync(data, false, cancellationToken);

    /// <summary>
    /// Adds a file, from its beginning to its end, in parts of <paramref name="partSize"/> bytes (from 16 to 16 MiB; 0:
    /// 64 KiB), and finishes. It is read on another thread.
    /// </summary>
    public async Task<TResponse> FileAsync(string path, int partSize = 0, CancellationToken cancellationToken = default)
    {
        await AddFileAsync(path, partSize, cancellationToken).ConfigureAwait(false);
        return await FinishAsync(cancellationToken).ConfigureAwait(false);
    }
}

/// <summary><see cref="EncryptParts"/> without blocking, as <see cref="AsyncParts{TResponse}"/>. From 2.0.0 on.</summary>
public sealed class AsyncEncryptParts : AsyncPartsOf<EncryptResponse>
{
    internal AsyncEncryptParts(AsyncClient client, EncryptRequest request, Call? call)
        : base(client, request, call)
    {
    }

    /// <summary>
    /// Adds data, of any length. The part before leaves, and what the server gave for it comes back: often nothing.
    /// </summary>
    public Task<byte[]> AddAsync(byte[] data, CancellationToken cancellationToken = default) =>
        AddAsync(data, false, cancellationToken);
}

/// <summary><see cref="DecryptParts"/> without blocking, as <see cref="AsyncParts{TResponse}"/>. From 2.0.0 on.</summary>
public sealed class AsyncDecryptParts : AsyncPartsOf<DecryptResponse>
{
    internal AsyncDecryptParts(AsyncClient client, DecryptRequest request, Call? call)
        : base(client, request, call)
    {
    }

    /// <summary>
    /// Adds ciphertext, of any length. The part before leaves, and the plaintext the server gave for it comes back.
    /// </summary>
    public async Task<Unverified> AddAsync(byte[] data, CancellationToken cancellationToken = default) =>
        new(await AddAsync(data, true, cancellationToken).ConfigureAwait(false));
}

internal static class PartsMemory
{
    /// <summary>What <paramref name="begin"/> made, one call at a time.</summary>
    internal static unsafe HandleLock Begin(Func<MarshalArena, nint, nint, uint> begin, Action<nint> free)
    {
        using var arena = new MarshalArena();
        nint made = arena.AllocPointer();
        nint error = arena.AllocPointer();
        KmipException.Check(begin(arena, made, error), error);
        return new HandleLock(*(nint*)made, free, "data in parts", oneAtATime: true);
    }
}
