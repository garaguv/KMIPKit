#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using KmipKit;
using KmipKit.Spec;
using KmipKit.Verify.Checks;

namespace KmipKit.Verify;

/// <summary>
/// Verifies what a KMIP server does: tries everything KMIP defines against it
/// with KMIPKit, through its C# binding, check by check, and writes what it
/// found as a report.
///
/// --suite says what is tried (--list-suites): what KMIP defines, by default. Each
/// suite has its own result. A check that needs an option or an operation that is not
/// there is not run, which is no failure.
///
/// The process ends with 0 when the verification was done, whatever the server
/// supports; with 1 when it could not be done, left objects on the server, or the
/// constraints or the defaults of the server are not those of before.
/// </summary>
public static class Program
{
    private sealed class Problem : Exception
    {
        public Problem(string message) : base(message) { }
    }

    public static int Main(string[] arguments)
    {
        int result;
        try
        {
            string? wrong = Options.Parse(arguments);
            if (wrong is not null)
            {
                throw new Problem(wrong);
            }
            result = Run();
        }
        catch (Problem problem)
        {
            Console.Error.WriteLine($"{Options.Program}: {problem.Message}");
            result = 1;
        }
        Console.Out.Flush();
        return result;
    }

    private static List<KmipVersion> AskedVersions()
    {
        List<string>? names = Options.OptionList("versions");
        var versions = new List<KmipVersion>();
        if (names is null)
        {
            return versions;
        }
        foreach (string name in names)
        {
            KmipVersion? version = Claims.VersionFromLabel(name);
            if (version is null)
            {
                throw new Problem($"--versions {name}: KMIPKit speaks 2.0, 2.1 and 3.0");
            }
            if (!versions.Contains(version.Value))
            {
                versions.Add(version.Value);
            }
        }
        return versions;
    }

    private static Report.Server Identify(Transport transport, KmipVersion? version)
    {
        string name = string.Empty;
        string serverVersion = string.Empty;
        string vendor = string.Empty;
        string offered = string.Empty;
        Client client;
        try
        {
            client = transport.Connect(version, Way.Standard, Reach.Run);
        }
        catch (KmipException e)
        {
            string message = string.IsNullOrEmpty(e.Message) ? "no details" : e.Message;
            throw new Problem(e.Hint is not null
                ? $"cannot connect over {transport.Label()}: {message}. {e.Hint}"
                : $"cannot connect over {transport.Label()}: {message}");
        }
        using (client)
        {
            try
            {
                DiscoverVersionsResponse discovered = client.DiscoverVersions(new DiscoverVersionsRequest());
                var listed = new List<string>();
                if (discovered.ProtocolVersions is not null)
                {
                    foreach (Item item in discovered.ProtocolVersions)
                    {
                        Item? major = item.Child(Tag.ProtocolVersionMajor);
                        Item? minor = item.Child(Tag.ProtocolVersionMinor);
                        int a = major?.IntegerValue ?? 0;
                        int b = minor?.IntegerValue ?? 0;
                        listed.Add($"{a}.{b}");
                    }
                }
                offered = string.Join(", ", listed);
            }
            catch (KmipException)
            {
                // The versions stay unknown.
            }
            try
            {
                QueryResponse answer = client.Query(
                    new QueryRequest().WithQueryFunctions([QueryFunction.QueryServerInformation]));
                if (answer.VendorIdentification is not null)
                {
                    vendor = answer.VendorIdentification;
                }
                Item? information = answer.ServerInformation;
                if (information is not null)
                {
                    Item? n = information.Child(Tag.ServerName);
                    Item? v = information.Child(Tag.ServerVersion);
                    if (n?.TextValue is not null)
                    {
                        name = n.TextValue;
                    }
                    if (v?.TextValue is not null)
                    {
                        serverVersion = v.TextValue;
                    }
                }
            }
            catch (KmipException)
            {
                // The server stays unnamed.
            }
        }
        return new Report.Server(name, serverVersion, vendor, offered);
    }

    private static string FileName(Report.Server server)
    {
        string name = Options.Option("name") ?? $"{server.Name} {server.Version}";
        var slug = new StringBuilder();
        foreach (char c in name)
        {
            bool alnum = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
            if (alnum || c == '.')
            {
                slug.Append(char.ToLowerInvariant(c));
            }
            else if (slug.Length > 0 && slug[^1] != '-')
            {
                slug.Append('-');
            }
        }
        while (slug.Length > 0 && slug[^1] == '-')
        {
            slug.Length--;
        }
        return slug.Length == 0 ? "kmip-server" : slug.ToString();
    }

    private static string Command()
    {
        string[] shown = ["host", "transports", "versions", "tls-port", "https-port", "https-path", "connection", "vendor", "name",
            "suite", "file-size", "concurrency"];
        var parts = new List<string>();
        foreach (string name in shown)
        {
            if (Options.Option(name) is string val)
            {
                parts.Add($"--{name} {val}");
            }
        }
        if (Options.Option("server-settings") is not null)
        {
            parts.Add("--server-settings");
        }
        foreach (string name in new[] { "profile", "claims" })
        {
            if (Options.Option(name) is string path)
            {
                int slash = path.LastIndexOf('/');
                string file = path.StartsWith('/') && slash >= 0 && slash + 1 < path.Length
                    ? path[(slash + 1)..] : path;
                parts.Add($"--{name} {file}");
            }
        }
        return string.Join(" ", parts);
    }

    private static int Run()
    {
        if (Options.Option("help") is not null)
        {
            Console.Write(Options.Usage());
            return 0;
        }
        if (Options.Option("list-suites") is not null)
        {
            Console.Write(Options.SuitesText());
            return 0;
        }
        if (Options.Option("host") is null)
        {
            throw new Problem("--host is required (--help lists the options)");
        }
        string? product = null;
        if (Options.Option("vendor") is string vendorOption)
        {
            product = Kmip.VendorProduct(vendorOption);
            if (product is null)
            {
                throw new Problem($"--vendor {vendorOption}: KMIPKit has tables for "
                    + string.Join(", ", Kmip.VendorProducts()));
            }
        }
        Profile? profile;
        try
        {
            profile = Options.LoadProfile();
            Options.LoadProfile("to-profile");
        }
        catch (ArgumentException e)
        {
            throw new Problem(e.Message);
        }
        Claims? documented = null;
        if (Options.Option("claims") is string claimsPath)
        {
            string text;
            try
            {
                text = File.ReadAllText(claimsPath, System.Text.Encoding.UTF8);
            }
            catch (IOException e)
            {
                throw new Problem($"{claimsPath}: {e.Message}");
            }
            try
            {
                documented = Claims.Parse(text);
            }
            catch (ArgumentException e)
            {
                throw new Problem($"{claimsPath}: {e.Message}");
            }
        }
        List<Transport> transports;
        try
        {
            transports = TransportExtensions.Selected();
        }
        catch (ArgumentException e)
        {
            throw new Problem(e.Message);
        }
        List<KmipVersion> versions = AskedVersions();
        Report.Server server = Identify(transports[0], versions.Count == 0 ? null : versions[0]);
        Console.WriteLine($"server: {server.Name} {server.Version}");
        if (versions.Count == 0)
        {
            foreach (KmipVersion v in KmipVersionExtensions.All)
            {
                if (($", {server.Versions},").Contains($", {v.Label()},", StringComparison.Ordinal))
                {
                    versions.Add(v);
                }
            }
            if (versions.Count == 0)
            {
                throw new Problem("the server offers no KMIP version KMIPKit speaks (Discover Versions: "
                    + $"{server.Versions}); --versions says which to try anyway");
            }
        }

        var configs = new List<Config>();
        foreach (KmipVersion v in versions)
        {
            foreach (Transport t in transports)
            {
                configs.Add(new Config(v, t));
            }
        }
        // Before anything else is asked, whatever the suites.
        var had = new ServerSettings(configs);
        Told told = had.Before();
        told.Notes.ForEach(Console.WriteLine);
        told.Warnings.ForEach(warning => Console.WriteLine($"WARNING: {warning}"));

        var all = new List<Record>();
        var leftBehind = new List<string>();
        foreach (Config c in configs)
        {
            Console.WriteLine($"--- KMIP {c.Label()} ---");
            Console.Out.Flush();
            using var s = new Session(c);
            Operations.Run(s);
            Messages.Run(s);
            Checks.Connection.Run(s);
            Objects.Run(s);
            Algorithms.Run(s);
            Checks.Attributes.Run(s);
            Versions.Run(s);
            Checks.Agility.Run(s);
            Policies.Run(s);
            Envelopes.Run(s);
            DataChecks.Run(s);
            Signing.Run(s);
            Transfers.Run(s);
            ClientChecks.Run(s);
            VendorChecks.Run(s);
            foreach (Catalogue.Suite suite in Options.AskedSuites())
            {
                Console.WriteLine($"{suite.Key}, {c.Label()}: {Report.SuiteTally.Of(s.Records, suite, c)}");
            }
            all.AddRange(s.Records);
            leftBehind.AddRange(s.LeftBehind);
        }

        List<string> changed = had.Changed(new ServerSettings(configs));
        told.Warnings.AddRange(changed);
        Console.WriteLine("--- result of each suite ---");
        foreach (Catalogue.Suite suite in Options.AskedSuites())
        {
            Report.SuiteTally tally = Report.SuiteTally.Of(all, suite, null);
            Console.WriteLine($"{suite.Key}: {tally}{told.Beside(tally)}");
        }
        changed.ForEach(warning => Console.WriteLine($"WARNING: {warning}"));

        string document;
        try
        {
            document = Report.Render(new Report.Run(all, configs, server, leftBehind, told, documented, product, profile,
                Command()));
        }
        catch (InvalidOperationException e)
        {
            throw new Problem(e.Message);
        }
        if (Options.Option("only") is not null)
        {
            Console.WriteLine("partial run (--only): the report is not written");
        }
        else
        {
            string directory = Options.Option("output") ?? ".";
            string file = FileName(server) + "-results.md";
            string path = Path.Combine(directory, file);
            try
            {
                Directory.CreateDirectory(directory);
                File.WriteAllText(path, document, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }
            catch (IOException e)
            {
                throw new Problem($"{path}: {e.Message}");
            }
            Console.WriteLine($"report written to {directory}/{file}");
        }

        int result = changed.Count > 0 ? 1 : 0;
        if (leftBehind.Count > 0)
        {
            Console.Error.WriteLine("objects left on the server: " + string.Join(", ", leftBehind));
            result = 1;
        }
        int unreachable = all.Count(x => x.Outcome.Kind == Outcome.OutcomeKind.Transport && x.Outcome.Step == "connect");
        if (unreachable > 0)
        {
            Console.Error.WriteLine(string.Format(CultureInfo.InvariantCulture, "{0} checks could not connect", unreachable));
            result = 1;
        }
        return result;
    }
}
