#nullable enable

using System;

namespace KmipKit.Verify;

/// <summary>
/// Why a check stops before passing: the failure of a step, carrying its
/// <see cref="Outcome"/>. Steps throw it; the harness catches it and records the
/// outcome. Only the first one counts: a body that catches one to look at it
/// goes on as if nothing had failed (what the C verifier calls forgive()).
/// </summary>
public sealed class Fail : Exception
{
    public Fail(Outcome outcome)
        : base(outcome.Text)
    {
        Outcome = outcome;
    }

    /// <summary>Everything was exchanged, and the result is not what it must be.</summary>
    public static Fail Wrong(string what) => new(Outcome.Wrong(what));

    /// <summary>The check is not run, for something it needs that only shows while it runs.</summary>
    public static Fail NotRun(string why) => new(Outcome.NotRun(why));

    /// <summary>
    /// The server refused <paramref name="step"/> with this Result Reason (0: none) and
    /// Result Message (may be null), for the checks that read the response
    /// message themselves.
    /// </summary>
    public static Fail Refused(string step, uint reason, string? message) =>
        new(Outcome.Refused(step, reason, message));

    public Outcome Outcome { get; }

    /// <summary>Whether the server refused a request.</summary>
    public bool WasRefused => Outcome.IsRefused;

    /// <summary>Whether the library failed, not the server.</summary>
    public bool WasLibraryError => Outcome.Kind == Outcome.OutcomeKind.Library;

    /// <summary>The name of the Result Reason of a refusal; "" if it is not one.</summary>
    public string RefusalReason => Outcome.IsRefused ? (Outcome.Reason ?? string.Empty) : string.Empty;

    /// <summary>The Result Message of a refusal; "" if it is not one.</summary>
    public string RefusalMessage => Outcome.IsRefused ? (Outcome.Message ?? string.Empty) : string.Empty;
}
