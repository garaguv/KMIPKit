#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace KmipKit;

/// <summary>
/// A server response that arrived whole but could not be decoded as KMIP,
/// kept only when requested via <c>KeepUnreadAnswer</c>. May contain secrets:
/// call <see cref="Erase"/> once inspected.
/// </summary>
public sealed class UnreadAnswer
{
    /// <summary>Maximum bytes an error keeps (1 MiB, <c>KMIP_UNREAD_ANSWER_MAX</c>).</summary>
    public const int Max = (int)Abi.UnreadAnswerMax;

    private readonly byte[] _bytes;
    private readonly byte[] _textBytes;

    internal UnreadAnswer(Encoding encoding, byte[] bytes, ulong totalLength, byte[] textBytes)
    {
        Encoding = encoding;
        _bytes = bytes;
        TotalLength = totalLength;
        _textBytes = textBytes;
    }

    /// <summary>The wire encoding of the unread answer.</summary>
    public Encoding Encoding { get; }

    /// <summary>The full length of the server answer in bytes (may exceed the kept prefix).</summary>
    public ulong TotalLength { get; }

    /// <summary>Whether the kept bytes are a prefix of a larger server answer.</summary>
    public bool Truncated => TotalLength > (ulong)_bytes.Length;

    /// <summary>A copy of the kept bytes.</summary>
    public byte[] Bytes() => (byte[])_bytes.Clone();

    /// <summary>The kept bytes as UTF-8 text (invalid sequences replaced).</summary>
    public string Text() => System.Text.Encoding.UTF8.GetString(_textBytes);

    /// <summary>Overwrites the kept byte buffers in memory with zeros.</summary>
    public void Erase()
    {
        CryptographicOperations.ZeroMemory(_bytes);
        CryptographicOperations.ZeroMemory(_textBytes);
    }

    /// <summary>Describes encoding and sizes without exposing the potentially secret content.</summary>
    public override string ToString() =>
        $"UnreadAnswer{{Encoding={Encoding}, Kept={_bytes.Length}, TotalLength={TotalLength}}}";
}

/// <summary>
/// Why a KMIPKit call failed: origin (<see cref="Origin"/>), error kind (<see cref="Kind"/>),
/// human-readable message, optional hint, technical detail, and server refusal fields.
/// What the library throws is always either <see cref="KmipServerException"/> or
/// <see cref="KmipLibraryException"/>.
/// </summary>
public class KmipException : Exception
{
    internal const string LibraryPrefix = "KMIPKit: ";
    private const string ServerPrefix = "KMIP server: ";

    private readonly byte[] _correlationValue;

    /// <summary>Creates an exception constructed by user code.</summary>
    public KmipException(ErrorKind kind, string message, string? hint = null)
        : base(message)
    {
        Kind = kind;
        Hint = hint;
        Detail = null;
        ResultStatus = 0;
        ResultReason = 0;
        ResultMessage = null;
        _correlationValue = Array.Empty<byte>();
        NothingWasSent = kind is ErrorKind.InvalidArgument or ErrorKind.ListenerClosed;
        IsConnectionFailure = false;
        IsNotInVersion = false;
        UnreadAnswer = null;
        Values = null;
    }

    internal KmipException(uint status, nint error, Exception? inner = null)
        : base(TranslateMessage(status, ReadMessage(status, error)), inner)
    {
        Kind = ErrorKindExtensions.FromStatus(status);
        Hint = CNames.Translate(NativeRead.Text(Native.kmip_error_hint(error)));
        Detail = NativeRead.Text(Native.kmip_error_detail(error));
        ResultStatus = Native.kmip_error_result_status(error);
        ResultReason = Native.kmip_error_result_reason(error);
        ResultMessage = NativeRead.Text(Native.kmip_error_result_message(error));
        _correlationValue = NativeRead.Bytes(Native.kmip_error_correlation_value(error)) ?? Array.Empty<byte>();
        NothingWasSent = Native.kmip_error_nothing_was_sent(error);
        IsConnectionFailure = Native.kmip_error_is_connection_failure(error);
        ClosedHere = Native.kmip_error_closed_here(error);
        IsNotInVersion = Native.kmip_error_is_not_in_version(error);
        UnreadAnswer = ReadUnreadAnswer(error);
        UnreadEncoding = Native.kmip_error_has_unread_answer(error)
            ? (Encoding)Native.kmip_error_unread_encoding(error)
            : null;
        Values = ErrorValues.Of(error);
        Problems = LoadProblem.List(error);
        Sent = Sent.Of(error);
    }

    /// <summary>What kind of failure occurred.</summary>
    public ErrorKind Kind { get; }

    /// <summary>Where the error originated: <see cref="Origin.Server"/> or <see cref="Origin.Library"/>.</summary>
    public Origin Origin => Kind is ErrorKind.Server or ErrorKind.Pending or ErrorKind.NotPerformed
        ? Origin.Server
        : Origin.Library;

    /// <summary>Actionable suggestion for fixing the failure, or null.</summary>
    public string? Hint { get; }

    /// <summary>Technical detail separate from the message (e.g., OpenSSL or OS error), or null.</summary>
    public string? Detail { get; }

    /// <summary>KMIP Result Status when the server refused, or 0.</summary>
    public uint ResultStatus { get; }

    /// <summary>KMIP Result Reason when the server refused, or 0.</summary>
    public uint ResultReason { get; }

    /// <summary>KMIP Result Message from the server, or null.</summary>
    public string? ResultMessage { get; }

    /// <summary>Asynchronous Correlation Value when <see cref="Kind"/> is <see cref="ErrorKind.Pending"/>.</summary>
    public byte[] CorrelationValue => (byte[])_correlationValue.Clone();

    /// <summary>Whether the request definitely never reached the server and is safe to retry.</summary>
    public bool NothingWasSent { get; internal set; }

    /// <summary>Whether this error indicates a connection/transport failure.</summary>
    public bool IsConnectionFailure { get; }

    /// <summary>
    /// Whether the <see cref="Connection"/> of a listener ended because this program closed it
    /// (<see cref="Connection.Dispose"/>), and not because it was lost: the end that was asked for. From 1.5.0 on.
    /// </summary>
    public bool ClosedHere { get; }

    /// <summary>Whether this error is due to a feature not defined in the negotiated KMIP version.</summary>
    public bool IsNotInVersion { get; }

    /// <summary>
    /// What the error knows as values, apart from its text: the identifiers of an answer about another object, the
    /// versions the server offered, where a profile is wrong... Null if it has none of them.
    /// </summary>
    public ErrorValues? Values { get; }

    /// <summary>
    /// All that is wrong in the file of a vendor that was refused (<see cref="Kmip.LoadVendor"/>,
    /// <see cref="Kmip.ValidateVendor"/>), in the order of the file; of a profile that was, the first thing only. Empty
    /// for any other failure. From 1.6.0 on.
    /// </summary>
    public IReadOnlyList<LoadProblem> Problems { get; } = [];

    /// <summary>
    /// How the request that the server refused was written: its operation, the encoding, the settings in use and the
    /// profile. Null if the server did not refuse it, or if this library did not write it. From 1.6.0 on.
    /// </summary>
    public Sent? Sent { get; }

    /// <summary>The unread server response if kept via <c>KeepUnreadAnswer</c>, or null.</summary>
    public UnreadAnswer? UnreadAnswer { get; }

    /// <summary>
    /// The encoding that an answer that could not be read arrived in, kept (<see cref="UnreadAnswer"/>) or not; null
    /// for any other failure. From 1.6.0 on.
    /// </summary>
    public Encoding? UnreadEncoding { get; }

    /// <summary>Unwraps a <see cref="KmipException"/> from an <see cref="AggregateException"/> if present.</summary>
    public static KmipException? From(Exception? failure)
    {
        var cur = failure;
        while (cur is AggregateException agg && agg.InnerExceptions.Count == 1)
        {
            cur = agg.InnerException;
        }
        return cur as KmipException;
    }

    internal static KmipLibraryException OfBinding(ErrorKind kind, string message, string? hint = null) =>
        new(kind, LibraryPrefix + message, hint);

    internal static KmipException Lent(uint status, nint error) => Create(status, error);

    internal static unsafe void Check(uint status, nint errorSlot, Exception? inner = null)
    {
        if (status == 0)
        {
            return;
        }
        nint error = *(nint*)errorSlot;
        try
        {
            throw Create(status, error, inner);
        }
        finally
        {
            if (error != 0)
            {
                Native.kmip_error_free(error);
            }
        }
    }

    private static KmipException Create(uint status, nint error, Exception? inner = null)
    {
        return Native.kmip_status_origin(status) == Abi.OriginServer
            ? new KmipServerException(status, error)
            : new KmipLibraryException(status, error, inner);
    }

    private static string ReadMessage(uint status, nint error)
    {
        string? msg = error == 0 ? null : NativeRead.Text(Native.kmip_error_message(error));
        if (msg is not null)
        {
            return msg;
        }
        string? name = NativeRead.Text(Native.kmip_status_name(status));
        string prefix = Native.kmip_status_origin(status) == Abi.OriginServer ? ServerPrefix : LibraryPrefix;
        return prefix + (name ?? $"status {status}");
    }

    private static string TranslateMessage(uint status, string message)
    {
        if (status == (uint)ErrorKind.InvalidArgument)
        {
            return CNames.Argument(message);
        }
        return Native.kmip_status_origin(status) == Abi.OriginServer
            ? message
            : CNames.Translate(message) ?? message;
    }

    private static UnreadAnswer? ReadUnreadAnswer(nint error)
    {
        if (error == 0)
        {
            return null;
        }
        byte[]? text = NativeRead.TextBytes(Native.kmip_error_unread_answer_text(error));
        if (text is null)
        {
            return null;
        }
        byte[] bytes = NativeRead.Bytes(Native.kmip_error_unread_answer(error)) ?? Array.Empty<byte>();
        var encoding = (Encoding)Native.kmip_error_unread_encoding(error);
        ulong total = Native.kmip_error_unread_answer_length(error);
        return new UnreadAnswer(encoding, bytes, total, text);
    }

    /// <summary>The type, the kind, the message, the hint if there is one, and the stack trace.</summary>
    public override string ToString()
    {
        string text = $"{GetType().Name}[{Kind}]: {Message}";
        if (Hint is not null)
        {
            text += $" (hint: {Hint})";
        }
        return StackTrace is null ? text : text + Environment.NewLine + StackTrace;
    }
}

/// <summary>
/// Exception thrown when the KMIP server returned a valid KMIP answer that was not a success
/// (<see cref="ErrorKind.Server"/>, <see cref="ErrorKind.Pending"/>, or <see cref="ErrorKind.NotPerformed"/>).
/// </summary>
public sealed class KmipServerException : KmipException
{
    /// <summary>Creates a server-origin exception.</summary>
    public KmipServerException(ErrorKind kind, string message, string? hint = null)
        : base(kind, message, hint)
    {
    }

    internal KmipServerException(uint status, nint error)
        : base(status, error)
    {
    }
}

/// <summary>
/// Exception thrown when the library failed without a KMIP answer from the server
/// (connection, TLS, timeout, invalid argument, invalid response, configuration, etc.).
/// </summary>
public sealed class KmipLibraryException : KmipException
{
    /// <summary>Creates a library-origin exception.</summary>
    public KmipLibraryException(ErrorKind kind, string message, string? hint = null)
        : base(kind, message, hint)
    {
    }

    internal KmipLibraryException(uint status, nint error, Exception? inner = null)
        : base(status, error, inner)
    {
    }
}

/// <summary>
/// Thrown by a server-to-client <see cref="Handler"/> callback to refuse a server request
/// with a specific KMIP Result Reason and optional Result Message.
/// </summary>
public sealed class KmipRefusal : Exception
{
    /// <summary>Creates a refusal with a KMIP Result Reason and optional message.</summary>
    public KmipRefusal(uint reason, string? message = null)
        : base(message ?? string.Empty)
    {
        if (reason == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(reason), "result reason must be non-zero");
        }
        Reason = reason;
    }

    /// <summary>The KMIP Result Reason constant (<see cref="Spec.ResultReason"/>).</summary>
    public uint Reason { get; }
}
