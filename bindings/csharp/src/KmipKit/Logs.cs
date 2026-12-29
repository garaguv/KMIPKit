#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;

namespace KmipKit;

/// <summary>
/// Callback receiving a log line from the native KMIPKit library.
/// </summary>
public delegate void LogSink(LogLevel level, string target, string message);

/// <summary>
/// Manages the native library's log sink and verbosity level.
/// By default logs are off unless enabled via <see cref="Kmip.EnableLogging"/> or <c>KMIPKIT_LOG</c>.
/// </summary>
internal static class Logs
{
    private const string Prefix = "KmipKit";
    private const string HintMarker = "; hint: ";

    /// <summary>How long the end of the process waits for the sinks that are running.</summary>
    private static readonly TimeSpan LastLines = TimeSpan.FromSeconds(2);

    /// <summary>The sinks the library was given and has not replaced for certain.</summary>
    private static readonly List<nint> Given = new();

    /// <summary>
    /// The <c>kmip_log_set</c> of the other libraries of KMIPKit in the program, each given the level, the function and its
    /// user, and what the program said last, for one that is loaded later.
    /// </summary>
    private static readonly List<Action<uint, nint, nint>> Others = new();
    private static (uint Level, nint Function, nint User)? _said;

    private static int _hooked;
    private static volatile bool _ended;

    internal static void Enable(LogLevel level, LogSink? sink = null)
    {
        if (level == LogLevel.Off)
        {
            Disable();
            return;
        }
        if (!_ended && Interlocked.Exchange(ref _hooked, 1) == 0)
        {
            AppDomain.CurrentDomain.ProcessExit += OnProcessExit;
        }
        if (_ended)
        {
            return;
        }
        uint status = Set((uint)level, sink ?? DefaultSink);
        if (status != 0)
        {
            throw KmipException.OfBinding(ErrorKindExtensions.FromStatus(status), "the library refused the log level");
        }
        if (_ended)
        {
            Disable();
        }
    }

    /// <summary>
    /// The logs of another library of KMIPKit, <c>kmipkit_agility_c</c>, go where these do, from now on.
    /// </summary>
    internal static void Also(Action<uint, nint, nint> set)
    {
        (uint Level, nint Function, nint User)? said;
        lock (Given)
        {
            Others.Add(set);
            said = _said;
        }
        if (said is { } last)
        {
            set(last.Level, last.Function, last.User);
        }
    }

    internal static void Disable() => Set(Abi.LogOff, null);

    /// <summary>
    /// Gives the library <paramref name="sink"/>, with a number of its own: two threads may do it at once, and only the
    /// library knows which came last. There is no lock: whoever had it may be waiting for a sink that does this.
    /// </summary>
    private static uint Set(uint level, LogSink? sink)
    {
        nint user = Upcalls.Register(sink);
        nint[] before;
        lock (Given)
        {
            // Those whose call has returned: this one replaces them, whatever other threads do.
            before = Given.ToArray();
            Given.Clear();
        }
        uint status = Native.kmip_log_set(level, sink is null ? 0 : Upcalls.LogPtr, user);
        if (status != 0)
        {
            Upcalls.Unregister(user);
            lock (Given)
            {
                Given.AddRange(before);
            }
            return status;
        }
        Action<uint, nint, nint>[] others;
        lock (Given)
        {
            _said = (level, sink is null ? 0 : Upcalls.LogPtr, user);
            others = Others.ToArray();
        }
        // Before the sinks replaced are forgotten: these had them too.
        Array.ForEach(others, set => set(level, sink is null ? 0 : Upcalls.LogPtr, user));
        Array.ForEach(before, Upcalls.Unregister);
        if (user != 0)
        {
            lock (Given)
            {
                Given.Add(user);
            }
        }
        return 0;
    }

    internal static LogLevel CurrentLevel() => (LogLevel)Native.kmip_log_level();

    internal static void Deliver(LogSink sink, uint level, string? target, string? text)
    {
        if (text is not null)
        {
            sink((LogLevel)level, MapTarget(target), TranslateLine(level, text));
        }
    }

    internal static string MapTarget(string? target)
    {
        if (string.IsNullOrEmpty(target) || (target != "kmipkit" && !target.StartsWith("kmipkit::", StringComparison.Ordinal)))
        {
            return Prefix;
        }
        return Prefix + target["kmipkit".Length..].Replace("::", ".");
    }

    internal static string TranslateLine(uint level, string line)
    {
        if (level != Abi.LogError)
        {
            return line;
        }
        int idx = line.IndexOf(HintMarker, StringComparison.Ordinal);
        if (idx < 0)
        {
            return line;
        }
        return line[..idx] + (CNames.Translate(line[idx..]) ?? line[idx..]);
    }

    internal static unsafe void ApplyEnvironmentDefault(nint libraryHandle)
    {
        // The native library itself honours KMIPKIT_LOG and KMIPKIT_LOG_FILE on initialization,
        // so nothing extra is needed unless a managed sink is installed.
        _ = libraryHandle;
    }

    private static void DefaultSink(LogLevel level, string target, string message)
    {
        Trace.WriteLine($"[{level}] {target}: {message}");
    }

    private static void OnProcessExit(object? sender, EventArgs e)
    {
        _ended = true;
        var off = new Thread(() =>
        {
            try
            {
                Disable();
            }
            catch
            {
                // Process is exiting.
            }
        })
        { IsBackground = true };
        off.Start();
        // Turning the logs off waits for the sinks that are running, and one may never return.
        off.Join(LastLines);
    }
}
