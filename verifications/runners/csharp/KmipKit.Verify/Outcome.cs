#nullable enable

using System;
using System.Globalization;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Verify;

/// <summary>
/// What a check found. Immutable; <see cref="Text"/> is the outcome in one line,
/// as the report shows it.
/// </summary>
public sealed class Outcome : IEquatable<Outcome>
{
    /// <summary>The kinds of outcome.</summary>
    public enum OutcomeKind
    {
        /// <summary>The server did it and the result is right.</summary>
        Pass,
        /// <summary>The server refused or failed: Result Status other than Success.</summary>
        Refused,
        /// <summary>The library could not write the request or read the response.</summary>
        Library,
        /// <summary>Everything was exchanged, and the result is not what it must be.</summary>
        Wrong,
        /// <summary>The library says the request does not exist in this KMIP version.</summary>
        NotInVersion,
        /// <summary>The message could not be exchanged.</summary>
        Transport,
        /// <summary>The check passes only the flexible way; <see cref="Standard"/> is the outcome of the standard way.</summary>
        Flexible,
        /// <summary>
        /// Nothing was tried, and why: an option of the run, or something of the server, that the
        /// check needs and is not there. It is no failure.
        /// </summary>
        NotRun,
    }

    private static readonly Outcome PassInstance = new(OutcomeKind.Pass, null, null, null, null, "pass");

    private Outcome(OutcomeKind kind, string? step, string? reason, string? message, Outcome? standard, string text)
    {
        Kind = kind;
        Step = step;
        Reason = reason;
        Message = message;
        Standard = standard;
        Text = text;
    }

    public static string KindLabel(OutcomeKind kind) => kind switch
    {
        OutcomeKind.Pass => "pass",
        OutcomeKind.Refused => "server refuses",
        OutcomeKind.Library => "library error",
        OutcomeKind.Wrong => "wrong result",
        OutcomeKind.NotInVersion => "not in this version",
        OutcomeKind.Transport => "transport error",
        OutcomeKind.Flexible => "pass, flexible only",
        OutcomeKind.NotRun => "not run",
        _ => string.Empty,
    };

    public static Outcome Pass() => PassInstance;

    /// <summary>
    /// The server refused <paramref name="step"/>: <paramref name="reason"/> is the name of its
    /// Result Reason ("no Result Reason" if it had none) and <paramref name="message"/>
    /// its Result Message ("" if none).
    /// </summary>
    public static Outcome Refused(string step, string reason, string message) =>
        new(OutcomeKind.Refused, step, reason, message, null,
            $"server refuses {step}: {reason}: {message}"
                // The one reason that says whose it is (KMIP 2.1, 11.48.2).
                + (reason == "Constraint Violation" ? " (a constraint set in the server, and not a fault of it)" : ""));

    /// <summary>The server refused <paramref name="step"/> with this Result Reason (0: none) and Result Message (may be null).</summary>
    public static Outcome Refused(string step, uint reason, string? message) =>
        Refused(step, ReasonName(reason), message ?? string.Empty);

    /// <summary>The library failed at <paramref name="step"/>: <paramref name="error"/> says how.</summary>
    public static Outcome Library(string step, string error) =>
        new(OutcomeKind.Library, step, null, null, null, $"library error at {step}: {error}");

    public static Outcome Wrong(string what) =>
        new(OutcomeKind.Wrong, null, null, null, null, $"wrong result: {what}");

    public static Outcome NotInVersion(string what) =>
        new(OutcomeKind.NotInVersion, null, null, null, null, $"not in this version: {what}");

    public static Outcome NotRun(string why) =>
        new(OutcomeKind.NotRun, null, null, null, null, $"not run: {why}");

    public static Outcome Transport(string step, string error) =>
        new(OutcomeKind.Transport, step, null, null, null, $"transport error at {step}: {error}");

    /// <summary>Passed only the flexible way; <paramref name="standard"/> is how the standard way ended.</summary>
    public static Outcome Flexible(Outcome standard) =>
        new(OutcomeKind.Flexible, null, null, null, standard,
            $"pass only the flexible way; the standard way: {standard.Text}");

    /// <summary>The name of a Result Reason as the report prints it.</summary>
    internal static string ReasonName(uint reason)
    {
        if (reason == 0)
        {
            return "no Result Reason";
        }
        string? name = Kmip.ValueName(Tag.ResultReason, reason);
        return name ?? string.Format(CultureInfo.InvariantCulture, "0x{0:X8}", reason);
    }

    /// <summary>Whether <paramref name="kind"/> is a failure of the transport: the message could not be exchanged.</summary>
    internal static bool IsTransportFailure(ErrorKind kind) =>
        kind is ErrorKind.Connection or ErrorKind.Timeout or ErrorKind.Tls or ErrorKind.Http;

    /// <summary>
    /// What a failed call means for the check that made it: the same
    /// classification as the C verifier, from the kind of the error.
    /// </summary>
    public static Outcome Of(string step, KmipException error)
    {
        string message = string.IsNullOrEmpty(error.Message) ? "no details" : error.Message;
        ErrorKind kind = error.Kind;
        if (kind == ErrorKind.Server)
        {
            return Refused(step, error.ResultReason, error.ResultMessage);
        }
        if (kind == ErrorKind.InvalidRequest && error.IsNotInVersion)
        {
            return NotInVersion(message);
        }
        if (IsTransportFailure(kind))
        {
            return Transport(step, message);
        }
        if (kind == ErrorKind.Configuration)
        {
            // What the library cannot do with what it has: a public key it cannot read.
            return Library(step, message);
        }
        if (kind is ErrorKind.InvalidRequest or ErrorKind.InvalidArgument)
        {
            return Library(step, $"the request cannot be encoded: {message}");
        }
        string where = error.Detail is not null ? $" ({error.Detail})" : string.Empty;
        return Library(step, $"the response cannot be read: {message}{where}");
    }

    public OutcomeKind Kind { get; }

    /// <summary>The step that failed (Refused, Library, Transport); else null.</summary>
    public string? Step { get; }

    /// <summary>The name of the Result Reason (Refused); else null.</summary>
    public string? Reason { get; }

    /// <summary>The Result Message (Refused; "" if the server sent none); else null.</summary>
    public string? Message { get; }

    /// <summary>The outcome of the standard way (Flexible); else null.</summary>
    public Outcome? Standard { get; }

    /// <summary>The outcome in one line, as the report shows it.</summary>
    public string Text { get; }

    /// <summary>The check passes, the standard way or the flexible one.</summary>
    public bool IsPass => Kind is OutcomeKind.Pass or OutcomeKind.Flexible;

    /// <summary>The check passes with the library as it is by default.</summary>
    public bool IsStandardPass => Kind == OutcomeKind.Pass;

    /// <summary>
    /// Whether it says something of the server: neither what was not run nor what the
    /// version of KMIP does not have is in a total.
    /// </summary>
    public bool Counts => Kind is not (OutcomeKind.NotRun or OutcomeKind.NotInVersion);

    /// <summary>The server refused a request.</summary>
    public bool IsRefused => Kind == OutcomeKind.Refused;

    /// <summary>The server answered Operation Not Supported.</summary>
    public bool IsNotSupported => Kind == OutcomeKind.Refused && Reason == "Operation Not Supported";

    public bool Equals(Outcome? other) =>
        other is not null && other.Kind == Kind && other.Text == Text;

    public override bool Equals(object? obj) => obj is Outcome other && Equals(other);

    public override int GetHashCode() => HashCode.Combine(Kind, Text);

    public override string ToString() => Text;
}
