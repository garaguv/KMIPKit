#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace KmipKit;

/// <summary>
/// What sealed data of an <see cref="Envelope"/> says of itself, read without the KMS (<c>kmip_sealed_info</c> in C).
/// Nothing of it is authenticated until the data is opened.
/// </summary>
/// <param name="Key">The <em>Unique Identifier</em> of the KMS key it names.</param>
/// <param name="SegmentSize">The size of its segments.</param>
/// <param name="HeaderSize">The size of its header.</param>
/// <param name="SealedSize">Its size, header included.</param>
/// <param name="PlaintextSize">The size of the data once opened.</param>
public sealed record SealedInfo(string Key, uint SegmentSize, ulong HeaderSize, ulong SealedSize, ulong PlaintextSize)
{
    /// <summary>For ToString, on one line: whoever wrote the data chose the key it names.</summary>
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append(CultureInfo.InvariantCulture, $"Key = {Show.EscapeControl(Key ?? "")}, SegmentSize = {SegmentSize}, ");
        builder.Append(CultureInfo.InvariantCulture, $"HeaderSize = {HeaderSize}, SealedSize = {SealedSize}, ");
        builder.Append(CultureInfo.InvariantCulture, $"PlaintextSize = {PlaintextSize}");
        return true;
    }
}

/// <summary>What <see cref="Envelope.RewrapFiles"/> did (<c>kmip_rewrap_report</c> in C): how many files this run
/// rewrapped, how many were already under the envelope's key, and each file that failed with its
/// exception (it was left as it was, unless the exception says that it was replaced; one given twice is there once,
/// with its last).</summary>
public sealed record RewrapReport(ulong Rewrapped, ulong Already, IReadOnlyDictionary<string, KmipException> Failed);

/// <summary>
/// Envelope encryption (<c>kmip_envelope</c> in C): data sealed here with a key of its own, used once, that a key of
/// the KMS protects. The KMS sees 32 bytes per message, never the data, and its key never leaves it.
/// </summary>
/// <remarks>
/// The context is bytes of the caller's, not stored, that must be the same to open. Data that was changed, or a
/// context or KMS key that is another, fails with <see cref="ErrorKind.Integrity"/>. It opens only with its own key
/// and those given to <see cref="Accept"/>: the identifier in the data is not trusted. Synchronous only. One envelope
/// is used by many threads at once, each with its own client (a <see cref="Pool"/> gives them); its settings wait for
/// the calls running. docs/envelope.md says what it is and what each setting costs.
/// </remarks>
public sealed unsafe class Envelope : IDisposable
{
    /// <summary>The size of the segments unless <see cref="WithSegmentSize"/> says another: 64 KiB.</summary>
    public const uint DefaultSegmentSize = Abi.EnvelopeSegmentSize;
    /// <summary>The smallest size <see cref="WithSegmentSize"/> takes: 16 bytes.</summary>
    public const uint MinSegmentSize = Abi.EnvelopeMinSegmentSize;
    /// <summary>The largest size <see cref="WithSegmentSize"/> takes: 16 MiB.</summary>
    public const uint MaxSegmentSize = Abi.EnvelopeMaxSegmentSize;
    /// <summary>How many bytes a reused data key seals unless <see cref="WithReuseDataKeyBytes"/> says another number:
    /// 1 GiB.</summary>
    public const ulong DefaultReuseBytes = Abi.EnvelopeReuseBytes;
    /// <summary>The most messages one data key seals, whatever <see cref="WithReuseDataKey"/> is told: 2^32.</summary>
    public const ulong MaxReuseMessages = Abi.EnvelopeMaxReuseMessages;
    /// <summary>The most bytes one reused data key seals, whatever <see cref="WithReuseDataKeyBytes"/> is told:
    /// 1 TiB.</summary>
    public const ulong MaxReuseBytes = Abi.EnvelopeMaxReuseBytes;

    private readonly HandleLock _lock;
    /// <summary>Calls share the envelope; a setting has it alone.</summary>
    private readonly ReaderWriterLockSlim _settings = new(LockRecursionPolicy.NoRecursion);
    /// <summary>Held while a setting changes, once it has the envelope alone, and while the data keys are cleared: that
    /// waits for neither the calls running nor a setting that waits for them.</summary>
    private readonly object _changing = new();

    /// <summary>An envelope that seals with the KMS key <paramref name="key"/> and opens only what it sealed.</summary>
    /// <param name="key">The <em>Unique Identifier</em> of the KMS key: an AES key, <em>Active</em>, that may
    /// <em>Encrypt</em> and <em>Decrypt</em>.</param>
    public Envelope(Id key)
    {
        ArgumentNullException.ThrowIfNull(key);
        using var arena = new MarshalArena();
        nint outPtr = arena.AllocPointer();
        nint errPtr = arena.AllocPointer();
        KmipException.Check(Native.kmip_envelope_new(arena.IdPointer(key, "key"), outPtr, errPtr), errPtr);
        // A callback of a call (a stream, a function of the client) may use the envelope shared, as that call does.
        _lock = new HandleLock(*(nint*)outPtr, handle => Native.kmip_envelope_free(handle), "envelope", nests: true);
        Key = key;
    }

    /// <summary>The <em>Unique Identifier</em> of the KMS key it seals with, as the constructor was given it.</summary>
    public Id Key { get; }

    // Null if the constructor failed.
    ~Envelope() => _lock?.FreeFromFinalizer(this);

    private Envelope Set(Func<nint, MarshalArena, nint, uint> setting)
    {
        // It would wait for the call it is in.
        if (_lock.IsInCallHere)
        {
            throw new InvalidOperationException(
                "the envelope is in a call on this thread: a callback cannot change its settings");
        }
        _settings.EnterWriteLock();
        try
        {
            return Change(setting);
        }
        finally
        {
            _settings.ExitWriteLock();
        }
    }

    private Envelope Change(Func<nint, MarshalArena, nint, uint> change)
    {
        _lock.Use(handle =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            lock (_changing)
            {
                KmipException.Check(change(handle, arena, errPtr), errPtr);
            }
            return 0;
        });
        return this;
    }

    /// <summary>Also opens (and rewraps) data sealed with the KMS key <paramref name="key"/>: an older one.</summary>
    public Envelope Accept(Id key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Set((handle, arena, error) => Native.kmip_envelope_accept(handle, arena.IdPointer(key, "key"), error));
    }

    /// <summary>
    /// Opens data sealed with any KMS key the client may use. Off by default: whoever can write sealed data then
    /// chooses the key it is opened with.
    /// </summary>
    public Envelope AcceptAnyKey() => Set((handle, _, error) => Native.kmip_envelope_accept_any_key(handle, error));

    /// <summary>
    /// The suite of what it seals: 1, the default, or 2, for a program that must use approved cryptography
    /// (docs/fips.md). A library before 1.5.0 does not open 2. Any other number makes sealing fail. Opening reads the
    /// suite from the data, and rewrapping keeps it (docs/envelope.md).
    /// </summary>
    public Envelope WithSuite(uint suite)
    {
        return Set((handle, _, error) => Native.kmip_envelope_set_suite(handle, suite, error));
    }

    /// <summary>The size of the segments it seals, 16 bytes to 16 MiB; 64 KiB by default.</summary>
    public Envelope WithSegmentSize(uint bytes) =>
        Set((handle, _, error) => Native.kmip_envelope_set_segment_size(handle, bytes, error));

    /// <summary>
    /// Seals up to <paramref name="messages"/> messages with one data key, within <paramref name="time"/> and up to the
    /// bytes of <see cref="WithReuseDataKeyBytes"/>. Off by default; zero for either turns it off, and more than 2^32
    /// messages count as 2^32. A time under a millisecond counts as one, and a negative one is an
    /// <see cref="ArgumentOutOfRangeException"/>. A KMS key revoked still seals until the time passes, or
    /// <see cref="ClearDataKeys"/>.
    /// What it costs: docs/envelope.md.
    /// </summary>
    public Envelope WithReuseDataKey(ulong messages, TimeSpan time) =>
        Set((handle, _, error) => Native.kmip_envelope_set_reuse_data_key(handle, messages, Milliseconds(time), error));

    /// <summary>
    /// How many bytes of data a data key reused by <see cref="WithReuseDataKey"/> seals: 1 GiB by default, and more
    /// than 1 TiB counts as 1 TiB. A message that would pass it gets a new data key; the size of a stream counts at its
    /// end. Zero turns the reuse off.
    /// </summary>
    public Envelope WithReuseDataKeyBytes(ulong bytes)
    {
        return Set((handle, _, error) => Native.kmip_envelope_set_reuse_data_key_bytes(handle, bytes, error));
    }

    /// <summary>
    /// Keeps up to <paramref name="entries"/> data keys the KMS opened, each for at most <paramref name="time"/>.
    /// Off by default; zero for either turns it off. A KMS key revoked, or a permission withdrawn, still opens until the
    /// time passes, or <see cref="ClearDataKeys"/>; and the keys kept open for every client the envelope is used with.
    /// A time under a millisecond counts as one, and a negative one is an <see cref="ArgumentOutOfRangeException"/>.
    /// What it costs: docs/envelope.md.
    /// </summary>
    public Envelope WithCacheDataKeys(int entries, TimeSpan time)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(entries);
        return Set((handle, _, error) =>
            Native.kmip_envelope_set_cache_data_keys(handle, (nuint)entries, Milliseconds(time), error));
    }

    /// <summary>
    /// Erases the data keys kept to seal and to open with, without waiting for the calls running: the next message of
    /// each kind asks the KMS. For when the KMS key was revoked or a permission withdrawn.
    /// </summary>
    public void ClearDataKeys()
    {
        Change((handle, _, error) => Native.kmip_envelope_clear_data_keys(handle, error));
    }

    /// <summary>
    /// What <paramref name="body"/> gives, with the envelope shared. A callback of a call on this thread has it shared
    /// already: asking again would fail, or wait for a setting that waits for that call.
    /// </summary>
    private T Shared<T>(Func<T> body)
    {
        if (_lock.IsInCallHere)
        {
            return body();
        }
        _settings.EnterReadLock();
        try
        {
            return body();
        }
        finally
        {
            _settings.ExitReadLock();
        }
    }

    internal static ulong Milliseconds(TimeSpan time)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(time, TimeSpan.Zero);
        // Under a millisecond is one, not zero, which is off.
        return time == TimeSpan.Zero ? 0 : Math.Max(1, (ulong)time.TotalMilliseconds);
    }

    /// <summary>A call with the envelope shared and the client held.</summary>
    internal T Call<T>(Client client, Func<nint, nint, MarshalArena, nint, T> body)
    {
        ArgumentNullException.ThrowIfNull(client);
        return Shared(() => _lock.Use(envelope => client.WithHandle(handle =>
        {
            using var arena = new MarshalArena();
            return body(envelope, handle, arena, arena.AllocPointer());
        })));
    }

    internal static byte[] TakeBuffer(KmipBuffer* buffer, bool wipe)
    {
        try
        {
            return NativeRead.Buffer(buffer);
        }
        finally
        {
            if (wipe)
            {
                NativeRead.WipeBuffer(buffer);
            }
            Native.kmip_buffer_free((nint)buffer);
        }
    }

    /// <summary>Seals <paramref name="data"/>, bound to <paramref name="context"/>, with one <em>Encrypt</em>.</summary>
    /// <param name="client">The client, its own or one of a pool.</param>
    /// <param name="data">The data.</param>
    /// <param name="context">Bytes of the caller's, not stored, needed to open. Empty, or null, is no context.</param>
    /// <returns>The sealed data.</returns>
    public byte[] Seal(Client client, ReadOnlySpan<byte> data, ReadOnlySpan<byte> context)
    {
        fixed (byte* d = data, c = context)
        {
            nint dp = (nint)d, cp = (nint)c;
            int dl = data.Length, cl = context.Length;
            return Call(client, (envelope, handle, arena, error) =>
            {
                KmipBuffer* buffer = arena.AllocBuffer();
                uint status = Native.kmip_envelope_seal(envelope, handle, dp, (nuint)dl, cp, (nuint)cl, (nint)buffer, error);
                if (status != 0)
                {
                    Native.kmip_buffer_free((nint)buffer);
                    KmipException.Check(status, error);
                }
                return TakeBuffer(buffer, wipe: false);
            });
        }
    }

    /// <inheritdoc cref="Seal(Client, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>
    /// <exception cref="ArgumentNullException"><paramref name="data"/> is null: what is missing is not empty.</exception>
    public byte[] Seal(Client client, byte[] data, ReadOnlySpan<byte> context)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Seal(client, data.AsSpan(), context);
    }

    /// <summary>
    /// Opens <paramref name="sealedData"/>, which must have been sealed with <paramref name="context"/>, with one
    /// <em>Decrypt</em> (none if its data key is in the cache). The array returned is the caller's to erase. Throws
    /// <see cref="KmipException"/> of kind <see cref="ErrorKind.Integrity"/> if the data was changed, or the context
    /// or the key is another.
    /// </summary>
    public byte[] Open(Client client, ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> context)
    {
        fixed (byte* s = sealedData, c = context)
        {
            nint sp = (nint)s, cp = (nint)c;
            int sl = sealedData.Length, cl = context.Length;
            return Call(client, (envelope, handle, arena, error) =>
            {
                KmipBuffer* buffer = arena.AllocBuffer();
                uint status = Native.kmip_envelope_open(envelope, handle, sp, (nuint)sl, cp, (nuint)cl, (nint)buffer, error);
                if (status != 0)
                {
                    Native.kmip_buffer_free((nint)buffer);
                    KmipException.Check(status, error);
                }
                return TakeBuffer(buffer, wipe: true);
            });
        }
    }

    /// <inheritdoc cref="Open(Client, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>
    /// <exception cref="ArgumentNullException"><paramref name="sealedData"/> is null: what is missing is not empty.</exception>
    public byte[] Open(Client client, byte[] sealedData, ReadOnlySpan<byte> context)
    {
        ArgumentNullException.ThrowIfNull(sealedData);
        return Open(client, sealedData.AsSpan(), context);
    }

    /// <summary>
    /// The same sealed data for the KMS key <paramref name="newKey"/>: only its key part changes, the data is copied,
    /// and the context is not needed. Its key must be one this envelope accepts.
    /// </summary>
    public byte[] Rewrap(Client client, ReadOnlySpan<byte> sealedData, Id newKey)
    {
        ArgumentNullException.ThrowIfNull(newKey);
        fixed (byte* s = sealedData)
        {
            nint sp = (nint)s;
            int sl = sealedData.Length;
            return Call(client, (envelope, handle, arena, error) =>
            {
                KmipBuffer* buffer = arena.AllocBuffer();
                uint status = Native.kmip_envelope_rewrap(envelope, handle, sp, (nuint)sl,
                    arena.IdPointer(newKey, "newKey"), (nint)buffer, error);
                if (status != 0)
                {
                    Native.kmip_buffer_free((nint)buffer);
                    KmipException.Check(status, error);
                }
                return TakeBuffer(buffer, wipe: false);
            });
        }
    }

    /// <inheritdoc cref="Rewrap(Client, ReadOnlySpan{byte}, Id)"/>
    /// <exception cref="ArgumentNullException"><paramref name="sealedData"/> is null: what is missing is not empty.</exception>
    public byte[] Rewrap(Client client, byte[] sealedData, Id newKey)
    {
        ArgumentNullException.ThrowIfNull(sealedData);
        return Rewrap(client, sealedData.AsSpan(), newKey);
    }

    /// <summary>Seals what <paramref name="input"/> gives until its end to <paramref name="output"/>, a segment at a
    /// time. Neither is closed. What a stream throws, this throws, but for a <see cref="KmipException"/>, which
    /// is of another call: that is the <see cref="Exception.InnerException"/> of the one this throws.</summary>
    public void SealStream(Client client, Stream input, Stream output, ReadOnlySpan<byte> context) =>
        Stream(client, input, output, context, seal: true);

    /// <summary>
    /// Opens what <paramref name="input"/> gives to <paramref name="output"/>, a segment at a time. <b>Bytes are
    /// written to <paramref name="output"/> before the end is verified</b>: if this throws, discard everything it
    /// wrote. <see cref="OpenFile"/> does that for files.
    /// </summary>
    public void OpenStream(Client client, Stream input, Stream output, ReadOnlySpan<byte> context) =>
        Stream(client, input, output, context, seal: false);

    private void Stream(Client client, Stream input, Stream output, ReadOnlySpan<byte> context, bool seal)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        var streams = new Streams(input, output);
        nint user = Upcalls.Register(streams);
        try
        {
            fixed (byte* c = context)
            {
                nint cp = (nint)c;
                int cl = context.Length;
                Call(client, (envelope, handle, arena, error) =>
                {
                    nint read = (nint)(delegate* unmanaged[Cdecl]<nint, byte*, nuint, nuint*, int>)&OnRead;
                    nint write = (nint)(delegate* unmanaged[Cdecl]<nint, byte*, nuint, int>)&OnWrite;
                    uint status = seal
                        ? Native.kmip_envelope_seal_stream(envelope, handle, read, user, write, user, cp, (nuint)cl, error)
                        : Native.kmip_envelope_open_stream(envelope, handle, read, user, write, user, cp, (nuint)cl, error);
                    if (streams.Failure is not null)
                    {
                        if (streams.Failure is KmipException other)
                        {
                            // It is of another call: what was sent, the envelope says.
                            KmipException.Check(status, error, other);
                        }
                        else if (status != 0 && *(nint*)error != 0)
                        {
                            Native.kmip_error_free(*(nint*)error);
                        }
                        System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(streams.Failure);
                    }
                    KmipException.Check(status, error);
                    return 0;
                });
            }
        }
        finally
        {
            Upcalls.Unregister(user);
        }
    }

    private sealed class Streams(Stream input, Stream output)
    {
        internal readonly Stream Input = input;
        internal readonly Stream Output = output;
        internal Exception? Failure;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int OnRead(nint user, byte* buffer, nuint capacity, nuint* read)
    {
        if (Upcalls.Get(user) is not Streams streams)
        {
            return 2;
        }
        try
        {
            int got = streams.Input.Read(new Span<byte>(buffer, (int)Math.Min(capacity, (nuint)(1 << 20))));
            *read = (nuint)got;
            return 0;
        }
        catch (Exception failure)
        {
            streams.Failure = failure;
            return 1;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int OnWrite(nint user, byte* bytes, nuint length)
    {
        if (Upcalls.Get(user) is not Streams streams)
        {
            return 2;
        }
        try
        {
            streams.Output.Write(new ReadOnlySpan<byte>(bytes, checked((int)length)));
            return 0;
        }
        catch (Exception failure)
        {
            streams.Failure = failure;
            return 1;
        }
    }

    /// <summary>Seals the file <paramref name="source"/> into the file <paramref name="target"/>, written beside it
    /// and renamed at the end: whole or not at all. If all that fails is to write that rename to the disk (Unix), the
    /// exception says that the target was replaced.</summary>
    public void SealFile(Client client, string source, string target, ReadOnlySpan<byte> context) =>
        File(client, source, target, context, seal: true);

    /// <summary>
    /// Opens the file <paramref name="source"/> into the file <paramref name="target"/>. The data is written to a new
    /// file beside the target that only its owner may read (on Unix), renamed to it only once the last segment is
    /// verified: a failure leaves the target as it was and removes what was written, but for the one after the rename,
    /// whose exception says that the target was replaced.
    /// </summary>
    public void OpenFile(Client client, string source, string target, ReadOnlySpan<byte> context) =>
        File(client, source, target, context, seal: false);

    private void File(Client client, string source, string target, ReadOnlySpan<byte> context, bool seal)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(target);
        fixed (byte* c = context)
        {
            nint cp = (nint)c;
            int cl = context.Length;
            Call(client, (envelope, handle, arena, error) =>
            {
                nint s = arena.WriteText(source, "source"), t = arena.WriteText(target, "target");
                KmipException.Check(seal
                    ? Native.kmip_envelope_seal_file(envelope, handle, s, t, cp, (nuint)cl, error)
                    : Native.kmip_envelope_open_file(envelope, handle, s, t, cp, (nuint)cl, error), error);
                return 0;
            });
        }
    }

    /// <summary><see cref="Rewrap(Client, ReadOnlySpan{byte}, Id)"/> of the file <paramref name="source"/> into the file <paramref name="target"/>,
    /// which may be the source: whole or not at all. An exception after the rename says that the target was
    /// replaced. A target that is a link to another file is an error.</summary>
    public void RewrapFile(Client client, string source, string target, Id newKey)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(newKey);
        Call(client, (envelope, handle, arena, error) =>
        {
            KmipException.Check(Native.kmip_envelope_rewrap_file(envelope, handle, arena.WriteText(source, "source"),
                arena.WriteText(target, "target"), arena.IdPointer(newKey, "newKey"), error), error);
            return 0;
        });
    }

    /// <summary>
    /// Moves sealed files to this envelope's key, in place: what a rotation of the KMS key needs. A file already under
    /// it is left alone; any other is rewrapped, so its key must be one the envelope accepts (<see cref="Accept"/>).
    /// The header of each file is read, every time, so a run that was stopped goes on where it was when it is run
    /// again. A file that fails is in the report with its exception, and the others go on. A path given twice is done,
    /// and counted, once.
    /// </summary>
    public RewrapReport RewrapFiles(Client client, IReadOnlyList<string> files)
    {
        ArgumentNullException.ThrowIfNull(files);
        // A copy: another thread may change the list, and its size is told to C.
        string[] paths = files.ToArray();
        return Call(client, (envelope, handle, arena, error) =>
        {
            nint* texts = arena.AllocArray<nint>(Math.Max(paths.Length, 1));
            for (int i = 0; i < paths.Length; i++)
            {
                texts[i] = arena.WriteText(paths[i] ?? throw new ArgumentNullException(nameof(files)), "files");
            }
            nint outPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_envelope_rewrap_files(envelope, handle, (nint)texts, (nuint)paths.Length,
                outPtr, error), error);
            nint report = *(nint*)outPtr;
            try
            {
                var failed = new Dictionary<string, KmipException>();
                nuint count = Native.kmip_rewrap_report_failed_count(report);
                for (nuint i = 0; i < count; i++)
                {
                    nint lent = Native.kmip_rewrap_report_failed_error(report, i);
                    failed[NativeRead.Text(Native.kmip_rewrap_report_failed_path(report, i))!] =
                        KmipException.Lent(Native.kmip_error_status(lent), lent);
                }
                return new RewrapReport(Native.kmip_rewrap_report_rewrapped(report),
                    Native.kmip_rewrap_report_already(report), failed);
            }
            finally
            {
                Native.kmip_rewrap_report_free(report);
            }
        });
    }

    /// <inheritdoc cref="Info(ReadOnlySpan{byte})"/>
    /// <exception cref="ArgumentNullException"><paramref name="sealedData"/> is null: what is missing is not empty.</exception>
    public static SealedInfo Info(byte[] sealedData)
    {
        ArgumentNullException.ThrowIfNull(sealedData);
        return Info(sealedData.AsSpan());
    }

    /// <summary>What <paramref name="sealedData"/> says of itself, without the KMS.</summary>
    public static SealedInfo Info(ReadOnlySpan<byte> sealedData)
    {
        using var arena = new MarshalArena();
        nint outPtr = arena.AllocPointer();
        nint errPtr = arena.AllocPointer();
        fixed (byte* s = sealedData)
        {
            KmipException.Check(Native.kmip_envelope_info((nint)s, (nuint)sealedData.Length, outPtr, errPtr), errPtr);
        }
        return ReadInfo(*(nint*)outPtr);
    }

    /// <summary>What the sealed file <paramref name="path"/> says of itself, without the KMS.</summary>
    public static SealedInfo InfoFile(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        using var arena = new MarshalArena();
        nint outPtr = arena.AllocPointer();
        nint errPtr = arena.AllocPointer();
        KmipException.Check(Native.kmip_envelope_info_file(arena.WriteText(path, "path"), outPtr, errPtr), errPtr);
        return ReadInfo(*(nint*)outPtr);
    }

    private static SealedInfo ReadInfo(nint pointer)
    {
        try
        {
            var info = *(KmipSealedInfo*)pointer;
            return new SealedInfo(NativeRead.Text(info.Key) ?? "", info.SegmentSize, info.HeaderSize, info.SealedSize,
                info.PlaintextSize);
        }
        finally
        {
            Native.kmip_sealed_info_free(pointer);
        }
    }

    /// <summary>Whether it is closed, or being closed. From 1.3.0 on.</summary>
    public bool IsClosed => _lock.IsClosed;

    /// <summary>Frees the envelope and the data keys it kept. Waits for the calls running.</summary>
    public void Dispose()
    {
        // Without the lock of the settings, which waits for the calls running: it is being closed from now on.
        _lock.Close();
        GC.SuppressFinalize(this);
    }
}
