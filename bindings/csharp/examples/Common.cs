#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

internal static class Common
{
    internal static string? Variable(string name)
    {
        string? value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrEmpty(value) ? null : value;
    }

    internal static void Trace(Event ev)
    {
        if (!string.IsNullOrEmpty(ev.Text))
        {
            Console.Error.WriteLine(ev.Text);
        }
    }

    internal static ClientOptions Options()
    {
        var opts = new ClientOptions(Variable("KMIP_HOST") ?? "localhost");
        string? ca = Variable("KMIP_CA");
        if (ca is not null) opts.WithCaFile(ca);
        string? cert = Variable("KMIP_CERT");
        string? key = Variable("KMIP_KEY");
        if (cert is not null && key is not null) opts.WithCertificateFile(cert).WithKeyFile(key);
        string? port = Variable("KMIP_PORT");
        if (port is not null) opts.WithPort(ParsePort(port));
        switch (Variable("KMIP_CONNECTION"))
        {
            case null or "persistent":
                break;
            case "per-request":
                opts.WithConnection(ConnectionMode.PerRequest);
                break;
            case var other:
                Console.Error.WriteLine($"KMIP_CONNECTION is persistent or per-request, not {other}");
                Environment.Exit(2);
                break;
        }
        if (Variable("KMIP_TRACE") is not null) opts.WithTrace(Trace);
        return opts.WithProfile(SelectedProfile());
    }

    internal static ClientOptions StandardOptions() => Options().WithProfile(null);

    internal static Profile? SelectedProfile()
    {
        string? named = Variable("KMIP_PROFILE");
        if (named is null) return null;
        int space = named.LastIndexOf(' ');
        if (space <= 0)
        {
            throw new KmipLibraryException(ErrorKind.InvalidArgument, $"KMIP_PROFILE must be '<Product> <Version>': {named}");
        }
        return Profile.Find(named[..space], named[(space + 1)..]);
    }

    internal static int ParsePort(string text)
    {
        if (int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int port) && port is > 0 and <= 65535)
        {
            return port;
        }
        Console.Error.WriteLine($"KMIP_PORT is not a port number: {text}");
        Environment.Exit(2);
        return 0;
    }

    internal static string NameOf(uint tag, uint value) => Kmip.ValueName(tag, value) ?? "?";

    internal static string Names(uint tag, IReadOnlyList<uint>? values)
    {
        if (values is null || values.Count == 0) return string.Empty;
        var list = new List<string>(values.Count);
        foreach (uint v in values) list.Add(NameOf(tag, v));
        return string.Join(", ", list);
    }

    internal static int Report(KmipException error)
    {
        Console.Error.WriteLine($"error ({error.Kind}): {error.Message}");
        if (error.ResultReason != 0)
        {
            Console.Error.WriteLine($"result reason: {NameOf(Tag.ResultReason, error.ResultReason)}");
        }
        if (error.Hint is not null)
        {
            Console.Error.WriteLine($"hint: {error.Hint}");
        }
        return 1;
    }

    internal static int Run(Action<Client> example)
    {
        try
        {
            using var client = Client.Connect(Options());
            example(client);
            return 0;
        }
        catch (KmipException ex)
        {
            return Report(ex);
        }
    }

    internal static void Remove(Client client, Id? id)
    {
        if (id is null) return;
        try
        {
            client.Retire(id, Structures.RevocationReason(RevocationReasonCode.CessationOfOperation)).Send();
        }
        catch (KmipException ex)
        {
            Console.Error.WriteLine($"cleanup warning for {id}: {ex.Message}");
        }
    }
}
