#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Threading;
using KmipKit.Spec;

namespace KmipKit.Tests;

/// <summary>
/// What needs a process of its own (the library is loaded once in each, and some tests end it):
/// this assembly, started as a program with the name of one of these and its arguments.
/// </summary>
internal static class ChildProgram
{
    private static int Main(string[] arguments)
    {
        switch (arguments[0])
        {
            case "first-call":
                Console.WriteLine(Item.Text(Tag.NameValue, "x").Encode(Encoding.Ttlv).Length);
                return 0;
            case "fips-state":
                Console.WriteLine(Kmip.FipsState());
                return 0;
            case "other-library":
                try
                {
                    Kmip.LoadLibrary(arguments[1]);
                }
                catch (InvalidOperationException refused)
                {
                    Console.WriteLine(refused.Message);
                }
                Console.WriteLine(Kmip.LibraryVersion);
                return 0;
            case "older-library":
                Kmip.LoadLibrary(arguments[1]);
                foreach (var options in new[]
                {
                    new ClientOptions("localhost").WithRequestHook(_ => Verdict.Send()),
                    new ClientOptions("localhost").WithGroups("x25519"),
                })
                {
                    try
                    {
                        using var client = Client.Connect(options.WithPort(1));
                        Console.WriteLine("accepted");
                    }
                    catch (NotSupportedException refused)
                    {
                        Console.WriteLine(refused.Message);
                    }
                }
                return 0;
            case "older-listener":
                Kmip.LoadLibrary(arguments[1]);
                foreach (var options in new[]
                {
                    new ListenerOptions("127.0.0.1").WithMessageTimeout(TimeSpan.FromSeconds(1)),
                    new ListenerOptions("127.0.0.1").WithMinimumTlsVersion(TlsVersion.Tls1_3),
                    new ListenerOptions("127.0.0.1").WithCipherList("AES256-SHA256"),
                    new ListenerOptions("127.0.0.1").WithCipherSuites("TLS_AES_256_GCM_SHA384"),
                })
                {
                    try
                    {
                        using var listener = Listener.Bind(options);
                        Console.WriteLine("accepted");
                    }
                    catch (NotSupportedException refused)
                    {
                        Console.WriteLine(refused.Message);
                    }
                }
                return 0;
            case "older-envelope":
                Kmip.LoadLibrary(arguments[1]);
                foreach (Action use in new Action[]
                {
                    () => new Envelope("a key").Dispose(),
                    () => Envelope.Info(new byte[1]),
                    () => Envelope.InfoFile("sealed"),
                })
                {
                    try
                    {
                        use();
                        Console.WriteLine("accepted");
                    }
                    catch (NotSupportedException refused)
                    {
                        Console.WriteLine(refused.Message);
                    }
                }
                return 0;
            case "busy-sink":
                BusySink();
                return 7;
            case "probe":
                return RunProbe(arguments);
            case "deep":
                ReadDeepAnswers(Options(arguments));
                return 0;
            default:
                return 64;
        }
    }

    /// <summary>Starts this assembly as a program.</summary>
    internal static Process Start(IReadOnlyDictionary<string, string?> environment, params string[] arguments)
    {
        var info = new ProcessStartInfo(ExamplesTest.LocateDotnet())
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            WorkingDirectory = Path.GetTempPath(),
        };
        info.ArgumentList.Add(typeof(ChildProgram).Assembly.Location);
        foreach (string argument in arguments)
        {
            info.ArgumentList.Add(argument);
        }
        info.Environment["KMIPKIT_LIBRARY"] = ExamplesTest.LocateNativeLibrary();
        foreach (var (name, value) in environment)
        {
            info.Environment[name] = value;
        }
        return Process.Start(info) ?? throw new InvalidOperationException("the program did not start");
    }

    /// <summary>Runs it to its end: its exit code and its standard output.</summary>
    internal static (int Code, string Output) Run(params string[] arguments)
    {
        using var process = Start(new Dictionary<string, string?>(), arguments);
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(120_000))
        {
            process.Kill();
            throw new TimeoutException($"{arguments[0]} did not end");
        }
        return (process.ExitCode, output.Result + errors.Result);
    }

    private static ClientOptions Options(string[] arguments) => new ClientOptions("localhost")
        .WithPort(int.Parse(arguments[1], CultureInfo.InvariantCulture))
        .WithCaFile(Path.Combine(arguments[2], "ca.pem"))
        .WithCertificateFile(Path.Combine(arguments[2], "client.pem"))
        .WithKeyFile(Path.Combine(arguments[2], "client.key"));

    /// <summary>Returns while a sink, in another thread, never does.</summary>
    private static void BusySink()
    {
        using var inside = new ManualResetEventSlim();
        Kmip.EnableLogging(LogLevel.Trace, (_, _, _) =>
        {
            inside.Set();
            Thread.Sleep(Timeout.Infinite);
        });
        new Thread(() =>
        {
            try
            {
                Client.Connect(new ClientOptions("127.0.0.1").WithPort(1)).Dispose();
            }
            catch (KmipException)
            {
                // Only its log lines matter.
            }
        })
        { IsBackground = true }.Start();
        Console.WriteLine(inside.Wait(TimeSpan.FromSeconds(30)) ? "inside" : "no line");
    }

    private static int RunProbe(string[] arguments)
    {
        bool own = arguments[3] == "own";
        if (own)
        {
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                Console.WriteLine("own handler");
            };
        }
        ClientOptions connection = Options(arguments);
        int port = connection.Port!.Value;
        ProbeResult result = Probe.Run(new ProbeOptions()
            .WithConnection(connection.WithPort(null))
            .WithTlsPort(port)
            .WithTransports(ProbeTransport.TtlvTls)
            .WithProduct("Test Server")
            .WithProductVersion("1.0.0")
            .WithProductVendor("Test")
            .WithProgress((_, _) => Thread.Sleep(10)));
        Console.WriteLine($"stopped {result.Stopped}");
        // A signal that was not cancelled ends the program here, not its return.
        if (!own)
        {
            Thread.Sleep(20_000);
        }
        return 0;
    }

    /// <summary>Answers as deep as the default MaxDepth allows, read in threads with the stack of .NET's pool.</summary>
    private static void ReadDeepAnswers(ClientOptions options)
    {
        foreach (var encoding in new[] { Encoding.Json, Encoding.Xml, Encoding.Ttlv })
        {
            Exception? failure = null;
            var thread = new Thread(() =>
            {
                try
                {
                    using var client = Client.Connect(options.WithHttps().WithEncoding(encoding));
                    Id id = client.CreateAesKey(256).Send().UniqueIdentifier!;
                    Item deep = client.Get(new GetRequest().WithUniqueIdentifier(id)).Extensions[0];
                    int levels = 0;
                    for (Item? at = deep; at is not null; at = at.Children.Count > 0 ? at.Children[0] : null)
                    {
                        levels++;
                    }
                    Item again = Item.Decode(encoding, deep.Encode(encoding));
                    Console.WriteLine($"{encoding} {levels} {again.Equals(deep)} {again.ToString().Length > 0}");
                }
                catch (Exception thrown)
                {
                    failure = thrown;
                }
            });
            thread.Start();
            thread.Join();
            if (failure is not null)
            {
                throw new InvalidOperationException($"{encoding}", failure);
            }
        }
    }
}
