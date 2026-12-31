#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Threading;

namespace KmipKit;

/// <summary>One wire-compatibility finding measured by <see cref="Probe.Run"/>.</summary>
public sealed record ProbeFinding(
    string Setting,
    ProbeOutcome Outcome,
    string? Value,
    string? Why,
    string? Text,
    IReadOnlyList<uint> Evidence,
    IReadOnlyList<string> Details);

/// <summary>An observation made by <see cref="Probe.Run"/> that does not correspond to a client setting.</summary>
public sealed record ProbeObservation(
    string Subject,
    ProbeTransport Transport,
    KmipVersion Version,
    ProbeVerdict Verdict,
    string? Text,
    IReadOnlyList<uint> Evidence);

/// <summary>An object created on the server during a probe run and its cleanup status.</summary>
public sealed record ProbeObject(
    string? UniqueIdentifier,
    string? Name,
    string? Kind,
    string? Destroyed,
    ProbeRemains Remains,
    string? RemainsText);

/// <summary>Objects whose server state could not be confirmed during cleanup.</summary>
public sealed record ProbeLost(
    IReadOnlyList<string> Names,
    string? Why);

/// <summary>Immutable result returned by <see cref="Probe.Run"/> or <see cref="Probe.Cleanup"/>.</summary>
public sealed record ProbeResult(
    ProbeExit Exit,
    bool Stopped,
    string? Run,
    IReadOnlyList<string> Problems,
    string? VendorIdentification,
    string? ServerName,
    string? ProductName,
    string? ServerVersion,
    IReadOnlyList<ProbeFinding> Findings,
    IReadOnlyList<ProbeObservation> Observations,
    IReadOnlyList<ProbeObject> Objects,
    IReadOnlyList<ProbeLost> Lost,
    string? Profile,
    string? Report,
    string? Transcript,
    string? ReplayMismatch)
{
    internal static unsafe ProbeResult Read(nint r)
    {
        var problems = new List<string>();
        nuint problemCount = Native.kmip_probe_result_problem_count(r);
        for (nuint i = 0; i < problemCount; i++)
        {
            string? text = NativeRead.Text(Native.kmip_probe_result_problem_at(r, i));
            if (text is not null) problems.Add(text);
        }

        var findings = new List<ProbeFinding>();
        nuint findingCount = Native.kmip_probe_result_finding_count(r);
        for (nuint i = 0; i < findingCount; i++)
        {
            nint ptr = Native.kmip_probe_result_finding_at(r, i);
            if (ptr == 0) continue;
            var f = *(KmipProbeFinding*)ptr;
            findings.Add(new ProbeFinding(
                NativeRead.Text(f.Setting) ?? string.Empty,
                (ProbeOutcome)f.Outcome,
                NativeRead.Text(f.Value),
                NativeRead.Text(f.Why),
                NativeRead.Text(f.Text),
                NativeRead.UIntList(f.Evidence) ?? Array.Empty<uint>(),
                NativeRead.Texts(f.Details) ?? Array.Empty<string>()));
        }

        var observations = new List<ProbeObservation>();
        nuint obsCount = Native.kmip_probe_result_observation_count(r);
        for (nuint i = 0; i < obsCount; i++)
        {
            nint ptr = Native.kmip_probe_result_observation_at(r, i);
            if (ptr == 0) continue;
            var o = *(KmipProbeObservation*)ptr;
            observations.Add(new ProbeObservation(
                NativeRead.Text(o.Subject) ?? string.Empty,
                (ProbeTransport)o.Transport,
                KmipVersionExtensions.FromNumber(o.Version),
                (ProbeVerdict)o.Verdict,
                NativeRead.Text(o.Text),
                NativeRead.UIntList(o.Evidence) ?? Array.Empty<uint>()));
        }

        var objects = new List<ProbeObject>();
        nuint objCount = Native.kmip_probe_result_object_count(r);
        for (nuint i = 0; i < objCount; i++)
        {
            nint ptr = Native.kmip_probe_result_object_at(r, i);
            if (ptr == 0) continue;
            var o = *(KmipProbeObject*)ptr;
            objects.Add(new ProbeObject(
                NativeRead.Text(o.UniqueIdentifier),
                NativeRead.Text(o.Name),
                NativeRead.Text(o.Kind),
                NativeRead.Text(o.Destroyed),
                (ProbeRemains)o.Remains,
                NativeRead.Text(o.RemainsText)));
        }

        var lost = new List<ProbeLost>();
        nuint lostCount = Native.kmip_probe_result_lost_count(r);
        for (nuint i = 0; i < lostCount; i++)
        {
            nint ptr = Native.kmip_probe_result_lost_at(r, i);
            if (ptr == 0) continue;
            var l = *(KmipProbeLost*)ptr;
            lost.Add(new ProbeLost(
                NativeRead.Texts(l.Names) ?? Array.Empty<string>(),
                NativeRead.Text(l.Why)));
        }

        return new ProbeResult(
            (ProbeExit)Native.kmip_probe_result_exit(r),
            Native.kmip_probe_result_stopped(r),
            NativeRead.Text(Native.kmip_probe_result_run(r)),
            problems.AsReadOnly(),
            NativeRead.Text(Native.kmip_probe_result_vendor_identification(r)),
            NativeRead.Text(Native.kmip_probe_result_server_name(r)),
            NativeRead.Text(Native.kmip_probe_result_product_name(r)),
            NativeRead.Text(Native.kmip_probe_result_server_version(r)),
            findings.AsReadOnly(),
            observations.AsReadOnly(),
            objects.AsReadOnly(),
            lost.AsReadOnly(),
            NativeRead.Text(Native.kmip_probe_result_profile(r)),
            NativeRead.Text(Native.kmip_probe_result_report(r)),
            NativeRead.Text(Native.kmip_probe_result_transcript(r)),
            NativeRead.Text(Native.kmip_probe_result_replay_mismatch(r)));
    }
}

/// <summary>Configuration for <see cref="Probe.Run"/> and <see cref="Probe.Cleanup"/> (<c>kmip_probe_options</c> in C).</summary>
public sealed class ProbeOptions
{
    private readonly List<ProbeTransport> _transports = new();

    /// <summary>Connection options describing how to reach the server.</summary>
    public ClientOptions? Connection { get; set; }

    /// <summary>KMIP-over-TLS port (0 uses default, 5696).</summary>
    public ushort TlsPort { get; set; }

    /// <summary>KMIP-over-HTTPS port (0 uses default, 5696).</summary>
    public ushort HttpsPort { get; set; }

    /// <summary>Transports to measure (empty measures all four).</summary>
    public IReadOnlyList<ProbeTransport> Transports => _transports;

    /// <summary>Vendor extension table name (e.g., <c>"cosmian"</c>) to test extension naming.</summary>
    public string? Vendor { get; set; }

    /// <summary>Override product name written into the generated profile.</summary>
    public string? Product { get; set; }

    /// <summary>Override product version written into the generated profile.</summary>
    public string? ProductVersion { get; set; }

    /// <summary>Override product vendor written into the generated profile.</summary>
    public string? ProductVendor { get; set; }

    /// <summary>Run identifier embedded in temporary object names (letters and digits, at most 32).</summary>
    public string? Run { get; set; }

    /// <summary>Date written into profile notes (default: today UTC).</summary>
    public DateOnly? Date { get; set; }

    /// <summary>Path to the ledger file listing objects created during the run.</summary>
    public string? Ledger { get; set; }

    /// <summary>When true, sends no operations that create or mutate server objects.</summary>
    public bool ReadOnly { get; set; }

    /// <summary>When true, records a redacted transcript of every exchange.</summary>
    public bool Record { get; set; }

    /// <summary>Transcript text to replay instead of talking to a live server.</summary>
    public string? Replay { get; set; }

    /// <summary>
    /// Optional progress callback invoked before each probe request. It must not call <see cref="Environment.Exit"/>, which
    /// would wait for the run, and the run for it: cancel the token.
    /// </summary>
    public Action<ulong, string>? Progress { get; set; }

    public ProbeOptions WithConnection(ClientOptions? connection) { Connection = connection; return this; }

    public ProbeOptions WithTlsPort(int port)
    {
        if (port < 0 || port > 65535) throw new ArgumentOutOfRangeException(nameof(port), $"not a port: {port}");
        TlsPort = (ushort)port;
        return this;
    }

    public ProbeOptions WithHttpsPort(int port)
    {
        if (port < 0 || port > 65535) throw new ArgumentOutOfRangeException(nameof(port), $"not a port: {port}");
        HttpsPort = (ushort)port;
        return this;
    }

    public ProbeOptions WithTransports(params ProbeTransport[]? transports)
    {
        _transports.Clear();
        if (transports is not null) _transports.AddRange(transports);
        return this;
    }

    public ProbeOptions WithVendor(string? vendor) { Vendor = vendor; return this; }
    public ProbeOptions WithProduct(string? product) { Product = product; return this; }
    public ProbeOptions WithProductVersion(string? version) { ProductVersion = version; return this; }
    public ProbeOptions WithProductVendor(string? vendor) { ProductVendor = vendor; return this; }
    public ProbeOptions WithRun(string? run) { Run = run; return this; }
    public ProbeOptions WithDate(DateOnly? date) { Date = date; return this; }
    public ProbeOptions WithLedger(string? path) { Ledger = path; return this; }
    public ProbeOptions WithReadOnly(bool readOnly = true) { ReadOnly = readOnly; return this; }
    public ProbeOptions WithRecord(bool record = true) { Record = record; return this; }
    public ProbeOptions WithReplay(string? transcript) { Replay = transcript; return this; }
    public ProbeOptions WithProgress(Action<ulong, string>? progress) { Progress = progress; return this; }

    internal unsafe nint Write(MarshalArena arena, nint traceUser, nint hookUser, nint progressUser, nint stop)
    {
        if (Connection is null)
        {
            throw KmipException.OfBinding(ErrorKind.InvalidArgument, "ProbeOptions.Connection is not set");
        }
        var o = (KmipProbeOptions*)arena.Alloc((nuint)sizeof(KmipProbeOptions));
        o->Size = (nuint)sizeof(KmipProbeOptions);
        o->Connection = Connection.Write(arena, traceUser, hookUser);
        o->TlsPort = TlsPort;
        o->HttpsPort = HttpsPort;
        if (_transports.Count > 0)
        {
            uint[] nums = new uint[_transports.Count];
            for (int i = 0; i < _transports.Count; i++)
            {
                nums[i] = (uint)_transports[i];
            }
            o->Transports = arena.WriteUIntList(nums);
        }
        o->Vendor = arena.WriteText(Vendor, "ProbeOptions.Vendor");
        o->Product = arena.WriteText(Product, "ProbeOptions.Product");
        o->ProductVersion = arena.WriteText(ProductVersion, "ProbeOptions.ProductVersion");
        o->ProductVendor = arena.WriteText(ProductVendor, "ProbeOptions.ProductVendor");
        o->Run = arena.WriteText(Run, "ProbeOptions.Run");
        o->Date = arena.WriteText(Date?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), "ProbeOptions.Date");
        o->Ledger = arena.WriteText(Ledger, "ProbeOptions.Ledger");
        o->ReadOnly = ReadOnly ? (byte)1 : (byte)0;
        o->Record = Record ? (byte)1 : (byte)0;
        o->Replay = arena.WriteText(Replay, "ProbeOptions.Replay");
        o->Progress = progressUser == 0 ? 0 : Upcalls.ProbeProgressPtr;
        o->ProgressUser = progressUser;
        o->Stop = stop;
        return (nint)o;
    }
}

/// <summary>
/// Measures a KMIP server's wire behavior and produces a ready-to-use <see cref="Profile"/>,
/// cleaning up every temporary object it creates (even on cancellation, Ctrl-C, SIGTERM or process exit).
/// </summary>
public static class Probe
{
    /// <summary>Measures a server according to <paramref name="options"/>.</summary>
    public static ProbeResult Run(ProbeOptions options, CancellationToken cancellationToken = default) =>
        Execute(options, Native.kmip_probe_run, cancellationToken);

    /// <summary>Cleans up any objects left behind by a previously interrupted probe run.</summary>
    public static ProbeResult Cleanup(ProbeOptions options, CancellationToken cancellationToken = default) =>
        Execute(options, Native.kmip_probe_cleanup, cancellationToken);

    /// <summary>Runs the <c>kmipkit-probe</c> command-line interface and returns its exit code.</summary>
    public static unsafe int Command(string[] arguments, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        Library.RequireProbe();
        using var running = new RunningProbe(cancellationToken);
        using var arena = new MarshalArena();
        int count = arguments.Length;
        nint* texts = arena.AllocArray<nint>(Math.Max(count, 1));
        for (int i = 0; i < count; i++)
        {
            texts[i] = arena.WriteText(arguments[i] ?? string.Empty, "argument");
        }
        nint codePtr = arena.Alloc((nuint)sizeof(uint));
        nint errPtr = arena.AllocPointer();
        uint status = Native.kmip_probe_command((nint)texts, (nuint)count, running.StopHandle, codePtr, errPtr);
        KmipException.Check(status, errPtr);
        return unchecked((int)(*(uint*)codePtr));
    }

    private static unsafe ProbeResult Execute(
        ProbeOptions options,
        Func<nint, nint, nint, uint> call,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        Library.RequireProbe();
        if (options.Connection is null)
        {
            throw KmipException.OfBinding(ErrorKind.InvalidArgument, "ProbeOptions.Connection is not set");
        }

        nint traceUser = Upcalls.Register(options.Connection.Trace);
        // Given to the library as the trace is, which refuses both: a probe sends its own requests.
        nint hookUser = Upcalls.Register(options.Connection.RequestHook);
        nint progressUser = 0;
        try
        {
            using var running = new RunningProbe(cancellationToken);
            Action<ulong, string> progress = (num, what) =>
            {
                try
                {
                    options.Progress?.Invoke(num, what);
                }
                finally
                {
                    if (cancellationToken.IsCancellationRequested)
                    {
                        running.Stop();
                    }
                }
            };
            progressUser = Upcalls.Register(progress);

            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = call(
                options.Write(arena, traceUser, hookUser, progressUser, running.StopHandle),
                outPtr,
                errPtr);
            KmipException.Check(status, errPtr);
            nint resPtr = *(nint*)outPtr;
            try
            {
                return ProbeResult.Read(resPtr);
            }
            finally
            {
                Native.kmip_probe_result_free(resPtr);
            }
        }
        finally
        {
            Upcalls.Unregister(traceUser);
            Upcalls.Unregister(hookUser);
            Upcalls.Unregister(progressUser);
        }
    }

    private sealed class RunningProbe : IDisposable
    {
        private readonly object _sync = new();
        private readonly CancellationTokenRegistration _cancelReg;
        private readonly List<PosixSignalRegistration> _signals = [];
        private bool _done;
        private nint _stop;

        internal RunningProbe(CancellationToken ct)
        {
            _stop = Native.kmip_probe_stop_new();
            if (ct.IsCancellationRequested)
            {
                Native.kmip_probe_stop_now(_stop);
            }
            try
            {
                _cancelReg = ct.Register(Stop);
                // None of them ends a .NET process with a ProcessExit.
                _signals.Add(PosixSignalRegistration.Create(PosixSignal.SIGINT, OnSignal));
                _signals.Add(PosixSignalRegistration.Create(PosixSignal.SIGTERM, OnSignal));
                if (OperatingSystem.IsWindows())
                {
                    // Its console is closed.
                    _signals.Add(PosixSignalRegistration.Create(PosixSignal.SIGHUP, OnSignal));
                }
            }
            catch
            {
                Dispose();
                throw;
            }
            // Last: it waits for Dispose, which nobody would call if this failed.
            AppDomain.CurrentDomain.ProcessExit += OnProcessExit;
        }

        internal nint StopHandle => _stop;

        internal void Stop()
        {
            lock (_sync)
            {
                if (!_done && _stop != 0)
                {
                    Native.kmip_probe_stop_now(_stop);
                }
            }
        }

        /// <summary>
        /// Cleans up before the signal does what it does without this handler, which changes nothing of
        /// that. The last handler registered runs first: one of the program that did it during the run, and
        /// cancels the signal, has decided that the run goes on; one from before only decides about the process.
        /// </summary>
        private void OnSignal(PosixSignalContext signal)
        {
            if (!signal.Cancel)
            {
                OnProcessExit(null, EventArgs.Empty);
            }
        }

        private void OnProcessExit(object? sender, EventArgs e)
        {
            lock (_sync)
            {
                if (!_done && _stop != 0)
                {
                    Native.kmip_probe_stop_now(_stop);
                    while (!_done)
                    {
                        Monitor.Wait(_sync);
                    }
                }
            }
        }

        public void Dispose()
        {
            AppDomain.CurrentDomain.ProcessExit -= OnProcessExit;
            _cancelReg.Dispose();
            lock (_sync)
            {
                _done = true;
                Monitor.PulseAll(_sync);
                if (_stop != 0)
                {
                    Native.kmip_probe_stop_free(_stop);
                    _stop = 0;
                }
            }
            // Last: a handler that is running waits for what is above.
            _signals.ForEach(signal => signal.Dispose());
        }
    }
}
