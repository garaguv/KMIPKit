#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using KmipKit.Spec;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Xunit;

namespace KmipKit.AspNetCore.Tests;

// Here, or KmipKit's own would win.
using Encoding = System.Text.Encoding;
using LogLevel = Microsoft.Extensions.Logging.LogLevel;

/// <summary>Secrets of the KMS in the configuration of a host, against the fake server.</summary>
public sealed class KmipSecretsTest
{
    public sealed class Mail
    {
        public string? User { get; set; }

        public string? Password { get; set; }
    }

    /// <summary>A host whose appsettings.json has <c>Mail:Password</c> among the secrets.</summary>
    private static HostApplicationBuilder Builder(
        string reference, bool optional = false, Dictionary<string, string?>? changes = null)
    {
        Dictionary<string, string?> settings = TestServer.Get().Settings();
        // The fake server answers Get Attributes as this one does.
        settings["KmipKit:Profile"] = "Cosmian KMS 5.30.0";
        settings["KmipKit:Secrets:Mail:Password"] = reference;
        settings["Mail:User"] = "app";
        foreach (KeyValuePair<string, string?> change in changes ?? new())
        {
            settings[change.Key] = change.Value;
        }
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(new());
        builder.Configuration.AddInMemoryCollection(settings);
        builder.Configuration.AddKmipSecrets(builder.Configuration.GetSection("KmipKit"), optional);
        builder.Services.Configure<Mail>(builder.Configuration.GetSection("Mail"));
        return builder;
    }

    private static string? Password(string reference)
    {
        using IHost host = Builder(reference).Build();
        return host.Services.GetRequiredService<IOptions<Mail>>().Value.Password;
    }

    /// <summary>They are all if the KMS says how many, or if it has no more after them; the same ones again say nothing.</summary>
    [Fact]
    public void TheObjectsOfANameAreAllOfThem()
    {
        // Of a KMS that has `ids`, gives `size` at a time and looks at Offset Items or not.
        static string Every(string ids, int size, int? total, bool looks) =>
            string.Concat(KmipSecretsProvider.EveryPage(
                received => (ids.Skip(looks ? received : 0).Take(size).Select(each => Id.Of(each.ToString())).ToArray(), total),
                why => new InvalidOperationException(why)));

        Assert.Equal("ab", Every("ab", 1, null, true));
        Assert.Equal("ab", Every("ab", 1, 2, true));
        Assert.Equal("ab", Every("ab", 2, 2, false));
        Assert.Equal("", Every("", 1, null, true));
        Assert.Equal("ab", Every("aabb", 1, null, true));
        string Refusal(int? total, bool looks) =>
            Assert.Throws<InvalidOperationException>(() => Every("ab", 1, total, looks)).Message;
        Assert.Contains("the same again", Refusal(null, false));
        Assert.Contains("says that 2 objects", Refusal(2, false));
        Assert.Contains("says that 3 objects", Refusal(3, true));
    }

    private static string Failure(string reference, bool optional = false, Dictionary<string, string?>? changes = null) =>
        Assert.Throws<InvalidOperationException>(() => Builder(reference, optional, changes)).ToString();

    private static Client Connect(int? port = null, KmipVersion? version = null)
    {
        Dictionary<string, string?> settings = TestServer.Get().Settings();
        return Client.Connect(new ClientOptions
        {
            Host = "localhost",
            Port = (ushort)(port ?? TestServer.Get().Port),
            CaFile = settings["KmipKit:Ca"],
            CertificateFile = settings["KmipKit:Cert"],
            KeyFile = settings["KmipKit:Key"],
            Profile = Profile.Find("Cosmian KMS", "5.30.0"),
            Version = version,
        });
    }

    private static Item SecretData(byte[] value) =>
        Structures.SecretData(SecretDataType.Password, Structures.KeyBlock(KeyFormatType.Opaque, value));

    private static string Register(string name, Item value, int? port = null)
    {
        using Client client = Connect(port);
        return client.Register(value).WithName(name).Send().UniqueIdentifier!.Text!;
    }

    private static string Register(string name, string value) => Register(name, SecretData(Encoding.UTF8.GetBytes(value)));

    /// <summary>A name, or a value, that no other test has.</summary>
    private static string Unique(string what) => $"{what}-{Guid.NewGuid()}";

    private static readonly Dictionary<string, string?> Down = new() { ["KmipKit:Port"] = "1" };

    [Fact]
    public void ByNameOrByIdentifierAndAsItIs()
    {
        string name = Unique("a:name");
        const string value = " p\u00e9\u20ac;x=\"1\"\n";
        string id = Register(name, value);
        Assert.Equal(value, Password("name=" + name));
        Assert.Equal(value, Password(id));

        string opaque = Unique("opaque");
        Register(opaque, Item.Structure(Tag.OpaqueObject,
            Item.Enumeration(Tag.OpaqueDataType, 0x80000001), Item.Bytes(Tag.OpaqueDataValue, "token"u8.ToArray())));
        Assert.Equal("token", Password("name=" + opaque));

        using var certificate = X509Certificate2.CreateFromPem(File.ReadAllText(TestServer.Get().Settings()["KmipKit:Cert"]!));
        string named = Unique("certificate");
        Register(named, Structures.Certificate(CertificateType.X509, certificate.RawData));
        using var read = X509Certificate2.CreateFromPem(Password("name=" + named));
        Assert.Equal(certificate.RawData, read.RawData);
    }

    [Fact]
    public void WhatCannotBeASettingStopsTheStart()
    {
        string missing = "name=" + Unique("missing");
        Assert.Contains($"KmipKit:Secrets:Mail:Password: {missing}: the KMS has no such object", Failure(missing));
        Assert.Contains("the KMS has no such object", Failure("no-such-id"));
        Assert.Contains("it names no object", Failure("name="));

        string binary = Unique("binary");
        string id = Register(binary, SecretData([.. "hunter"u8, 0xff]));
        string said = Failure("name=" + binary);
        Assert.Contains($"{id} is not text in UTF-8", said);
        Assert.DoesNotContain("hunter", said);
        Assert.DoesNotContain("FF", said);

        string twice = Unique("twice");
        foreach (string port in new[] { $"{TestServer.Get().Repeats}", TestServer.Get().FirstAlone() })
        {
            int repeats = int.Parse(port, System.Globalization.CultureInfo.InvariantCulture);
            Register(twice, SecretData([.. "one"u8]), repeats);
            Register(twice, SecretData([.. "two"u8]), repeats);
            Dictionary<string, string?> there = new() { ["KmipKit:Port"] = port };
            Assert.Contains("2 objects of the KMS have that name", Failure("name=" + twice, changes: there));
            // Optional says that it may not be there, not that anything goes.
            Assert.Contains("2 objects of the KMS have that name", Failure("name=" + twice, optional: true, there));
        }

        // Two are enough to know it: the others are not asked about.
        string third = Register(twice, SecretData([.. "three"u8]), TestServer.Get().Repeats);
        string many = Failure("name=" + twice, changes: new() { ["KmipKit:Port"] = $"{TestServer.Get().Repeats}" });
        Assert.Contains("at least 2 objects of the KMS have that name: ", many);
        Assert.DoesNotContain(third, many);

        Assert.Contains("a setting takes a Secret Data", Failure(AspNetCoreTest.AesKey()));
        string empty = Register(Unique("empty"), Structures.Certificate(CertificateType.X509, []));
        Assert.Contains($"{empty} is empty", Failure(empty));
    }

    [Fact]
    public void ARevokedOrDestroyedSecretIsRefused()
    {
        string name = Unique("revoked");
        string id = Register(name, "old");
        using Client client = Connect();
        client.Activate(id).Send();
        client.Revoke(id, Structures.RevocationReason(RevocationReasonCode.CessationOfOperation)).Send();
        Assert.Contains($"{id} is Deactivated", Failure("name=" + name));
        Assert.Contains($"{id} is Deactivated", Failure(id));
        client.Destroy(id).Send();
        Assert.Contains("the KMS has no such object", Failure(id));
    }

    /// <summary>The profile of the server reads the answer without them.</summary>
    [Theory]
    [InlineData("State")]
    [InlineData("Name")]
    public void AStateOrANameThatCannotBeReadIsRefused(string tag)
    {
        string name = Unique("garbled");
        string id = Register(name, "value");
        TestServer.Get().Garbles(tag);
        try
        {
            string why = $"does not write the State or the Name of {id}";
            Assert.Contains(why, Failure("name=" + name));
            if (tag == "State")
            {
                Assert.Contains(why, Failure(id, optional: true));
            }
            else
            {
                // Its Name is not needed to find it by its identifier.
                Assert.Equal("value", Password(id));
            }
        }
        finally
        {
            TestServer.Get().Garbles("");
        }
        Assert.Equal("value", Password(id));
    }

    /// <summary>KMIP 3.0 may write an identifier as a Reference.</summary>
    [Fact]
    public void WhatIsFoundByNameIsAnIdentifier()
    {
        Assert.Equal(Id.Reference("one"), KmipSecretsProvider.OfObject(Id.Reference("one")));
        Assert.All([Id.Name("one"), Id.Index(1), Id.Placeholder()], other => Assert.Null(KmipSecretsProvider.OfObject(other)));
    }

    /// <summary>What a server calls its objects does not break the line of a message, nor fill a log.</summary>
    [Fact]
    public void AnIdentifierInAMessageIsOnOneLine()
    {
        string name = Unique("lines");
        string port = TestServer.Get().Importing();
        using (Client client = Connect(int.Parse(port, System.Globalization.CultureInfo.InvariantCulture)))
        {
            client.Send(new ImportRequest
            {
                UniqueIdentifier = "one\nWARN two\u001b[2K\u2028" + new string('x', 500),
                ObjectType = ObjectType.SecretData,
                Attributes = new Attributes().AddName(name),
                Object = SecretData([0xff]),
            });
        }
        Assert.Matches(
            @"one\\u\{a}WARN two\\u\{1b}\[2K\\u\{2028}x{50,120}\.\.\. is not text in UTF-8",
            Failure("name=" + name, changes: new() { ["KmipKit:Port"] = port }));
    }

    /// <summary>A server may name any number of objects, and answer each in time.</summary>
    [Fact]
    public void TheObjectsOfANameAreLookedAtForSoLongAtMost()
    {
        string port = TestServer.Get().AnyName(100);
        for (int each = 0; each < 30; each++)
        {
            Register(Unique("another"), SecretData([1]), int.Parse(port, System.Globalization.CultureInfo.InvariantCulture));
        }
        string name = "name=" + Unique("many");
        Dictionary<string, string?> settings = new()
        {
            ["KmipKit:Port"] = port,
            ["KmipKit:ExchangeTimeout"] = "00:00:01",
        };
        Assert.Contains(
            "the KMS gave 30 objects for that name, and to look at them took longer than KmipKit:ExchangeTimeout",
            Failure(name, changes: settings));
        // It counts as a KMS that does not answer.
        using (IHost host = Builder(name, optional: true, settings).Build())
        {
            Assert.Null(host.Services.GetRequiredService<IOptions<Mail>>().Value.Password);
        }
        // Without a limit it goes through all of them.
        settings["KmipKit:ExchangeTimeout"] = "-00:00:01";
        Assert.Contains("the KMS has no such object", Failure(name, changes: settings));
    }

    /// <summary>Nor is an answer taken that comes after the limit, though each comes before it.</summary>
    [Fact]
    public void TheLastObjectOfANameIsLookedAtInTheTimeThatIsLeft()
    {
        string port = TestServer.Get().AnyName(750);
        int number = int.Parse(port, System.Globalization.CultureInfo.InvariantCulture);
        string name = Unique("late");
        Register(Unique("another"), SecretData([1]), number);
        Register(name, SecretData([.. "value"u8]), number);
        Dictionary<string, string?> settings = new()
        {
            ["KmipKit:Port"] = port,
            ["KmipKit:ExchangeTimeout"] = "00:00:01",
        };
        Assert.Contains(
            "the KMS gave 2 objects for that name, and to look at them took longer than KmipKit:ExchangeTimeout",
            Failure("name=" + name, changes: settings));
        settings["KmipKit:ExchangeTimeout"] = "00:00:10";
        using IHost host = Builder("name=" + name, changes: settings).Build();
        Assert.Equal("value", host.Services.GetRequiredService<IOptions<Mail>>().Value.Password);
    }

    /// <summary>A server of KMIP 3.0 that names every object by a Reference, and wants it back so.</summary>
    [Fact]
    public void AReferenceIsGivenBackAsAReference()
    {
        string name = Unique("referred");
        string port = TestServer.Get().References();
        using (Client client = Connect(int.Parse(port, System.Globalization.CultureInfo.InvariantCulture), KmipVersion.V3_0))
        {
            client.Register(SecretData([.. "value"u8])).WithName(name).Send();
        }
        using IHost host = Builder("name=" + name, changes: new()
        {
            ["KmipKit:Port"] = port,
            ["KmipKit:KmipVersion"] = "3.0",
        }).Build();
        Assert.Equal("value", host.Services.GetRequiredService<IOptions<Mail>>().Value.Password);
    }

    [Fact]
    public void WithTheKmsDown()
    {
        Assert.Contains("could not connect", Failure("name=any", changes: Down));
        Assert.Contains("KmipKit:Host: not set", Failure("name=any", changes: new() { ["KmipKit:Host"] = "" }));
        // Said to be optional: the setting is not there.
        using (IHost host = Builder("name=any", optional: true, Down).Build())
        {
            Assert.Null(host.Services.GetRequiredService<IOptions<Mail>>().Value.Password);
        }
        using (IHost host = Builder("name=" + Unique("missing"), optional: true).Build())
        {
            Assert.Null(host.Services.GetRequiredService<IConfiguration>()["Mail:Password"]);
        }
        // A program that names no secret starts without the KMS.
        Builder("x", changes: new(Down) { ["KmipKit:Secrets:Mail:Password"] = null }).Build().Dispose();
    }

    [Fact]
    public void TheConnectionItselfCannotComeFromTheKms() =>
        Assert.Contains("none of them can come from it", Failure("name=any", changes: new()
        {
            ["KmipKit:Secrets:KmipKit:Password"] = "name=any",
        }));

    [Theory]
    [InlineData("Host")]
    [InlineData("envelope:Key")]
    [InlineData("Secrets:Mail:Password")]
    public void NorWithoutASectionOfItsOwn(string setting)
    {
        var configuration = new ConfigurationManager();
        foreach (IConfigurationSection each in Builder("x", changes: new(Down) { ["KmipKit:Secrets:Mail:Password"] = null })
            .Configuration.GetSection("KmipKit").GetChildren())
        {
            configuration[each.Key] = each.Value;
        }
        configuration["Secrets:" + setting] = "name=any";
        string said = Assert.Throws<InvalidOperationException>(() => configuration.AddKmipSecrets(configuration)).Message;
        Assert.Contains($"{setting}: the settings of the connection say how to reach the KMS", said, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AReloadReadsThemAgainAndAFailedOneChangesNothing()
    {
        string name = Unique("rotated");
        string old = Register(name, "first");
        using IHost host = Builder("name=" + name).Build();
        await host.StartAsync();
        var configuration = (IConfigurationRoot)host.Services.GetRequiredService<IConfiguration>();
        IOptionsMonitor<Mail> mail = host.Services.GetRequiredService<IOptionsMonitor<Mail>>();
        Assert.Equal("first", mail.CurrentValue.Password);
        int changes = 0;
        using IDisposable watching = ChangeToken.OnChange(configuration.GetReloadToken, () => changes++);
        using (Client client = Connect())
        {
            client.Destroy(old).Send();
        }
        // Between the old one and the new one.
        Assert.Throws<InvalidOperationException>(configuration.Reload);
        Assert.Equal("first", mail.CurrentValue.Password);

        Register(name, "second");
        Assert.Equal("first", mail.CurrentValue.Password);
        configuration.Reload();
        Assert.True(changes > 0);
        Assert.Equal("second", mail.CurrentValue.Password);
        Assert.Equal("second", configuration["Mail:Password"]);
        await host.StopAsync();
    }

    [Fact]
    public async Task TheValueIsNowhereItShouldNotBe()
    {
        string name = Unique("hidden");
        string value = Unique("needle");
        Register(name, value);
        var logs = new StringWriter();
        HostApplicationBuilder builder = Builder("name=" + name);
        builder.Logging.AddProvider(new Writes(logs)).SetMinimumLevel(LogLevel.Trace);
        builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"));
        using IHost host = builder.Build();
        await host.StartAsync();
        var configuration = (IConfigurationRoot)host.Services.GetRequiredService<IConfiguration>();
        Assert.Equal(value, configuration["Mail:Password"]);
        Assert.Equal(value, configuration.GetSection("Mail").Get<Mail>()!.Password);

        string view = configuration.GetDebugView();
        Assert.Contains("Password=(hidden) (KmipSecretsProvider)", view);
        Assert.DoesNotContain("needle", view);
        Assert.DoesNotContain("needle", configuration.GetDebugView(context => context.Value ?? ""));
        // Also for a configuration built the other way.
        IConfigurationRoot root = new ConfigurationBuilder()
            .AddKmipSecrets(configuration.GetSection("KmipKit")).Build();
        Assert.Equal(value, root["Mail:Password"]);
        Assert.DoesNotContain("needle", root.GetDebugView());

        Assert.All(configuration.Providers, provider => Assert.DoesNotContain("needle", provider.ToString()));
        await host.StopAsync();
        Assert.NotEmpty(logs.ToString());
        Assert.DoesNotContain("needle", logs.ToString());
    }

    /// <summary>Every line of the log of the host.</summary>
    private sealed class Writes(StringWriter to) : ILoggerProvider, ILogger
    {
        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (to)
            {
                to.WriteLine(formatter(state, exception) + exception);
            }
        }

        public void Dispose()
        {
        }
    }
}
