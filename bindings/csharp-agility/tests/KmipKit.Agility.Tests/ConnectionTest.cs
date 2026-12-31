#nullable enable

using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Agility.Tests;

/// <summary>
/// Every setting of the connection of a store, by what the server sees of it. The library of crypto-agility reads the
/// options of a connection with code of its own.
/// </summary>
public class ConnectionTest
{
    private const string Passphrase = "kmipkit test passphrase";

    private static readonly CultureInfo Plain = CultureInfo.InvariantCulture;

    private static TimeSpan Milliseconds(string value) => TimeSpan.FromMilliseconds(int.Parse(value, Plain));

    /// <summary>The attempts, the delay, the backoff and the longest delay of a line.</summary>
    private static Retry RetryOf(string value)
    {
        string[] parts = value.Split(':');
        Retry retry = Retry.Of(uint.Parse(parts[0], Plain), Milliseconds(parts[1]));
        retry = parts[2] == "0" ? retry : retry.WithBackoff(uint.Parse(parts[2], Plain));
        return parts[3] == "0" ? retry : retry.MaxDelay(Milliseconds(parts[3]));
    }

    private static ClientOptions With(ClientOptions options, string name, string value)
    {
        string? path = value == "-" ? null : TestServer.Get().File(value);
        return name switch
        {
            "host" => options.WithHost(value),
            "ca_file" => options.WithCaFile(path),
            "ca_files" => options.WithCaFiles(path!),
            "ca_pem" => options.WithCaPem(File.ReadAllBytes(path!)),
            "certificate_file" => options.WithCertificateFile(path),
            "key_file" => options.WithKeyFile(path),
            "certificate_pem" => options.WithCertificatePem(File.ReadAllBytes(path!)),
            "key_pem" => options.WithKeyPem(File.ReadAllBytes(path!)),
            "pkcs12" => options.WithPkcs12(File.ReadAllBytes(path!), Passphrase),
            "pkcs12_password" => options, // Given with the archive.
            "key_passphrase" => options.WithKeyPassphrase(Passphrase),
            "server_name" => options.WithServerName(value),
            "insecure_skip_verification" => options.WithInsecureSkipVerification(),
            "allow_common_name" => options.WithAllowCommonName(),
            "cipher_list" => options.WithCipherList(value),
            "cipher_suites" => options.WithCipherSuites(value),
            "groups" => options.WithGroups(value),
            "signature_algorithms" => options.WithSignatureAlgorithms(value),
            "minimum_tls_version" => options.WithMinimumTlsVersion(TlsVersion.Tls1_3),
            "maximum_tls_version" => options.WithMaximumTlsVersion(TlsVersion.Tls1_2),
            "crl_file" => options.WithCrlFile(path),
            "crl_files" => options.WithCrlFiles(path!),
            "crl_pem" => options.WithCrlPem(File.ReadAllBytes(path!)),
            "disable_tls_session_reuse" => options.WithDisableTlsSessionReuse(),
            "connection" => options.WithConnection(ConnectionMode.PerRequest),
            "https" => options.WithHttps(),
            "https_path" => options.WithHttpsPath(value),
            "encoding" => options.WithEncoding(value == "json" ? Encoding.Json : Encoding.Xml),
            "version" => options.WithVersion(KmipVersion.V2_0),
            "versions" => options.WithVersions(KmipVersion.V2_0),
            "timeout_ms" => options.WithTimeout(Milliseconds(value)),
            "connect_timeout_ms" => options.WithConnectTimeout(Milliseconds(value)),
            "exchange_timeout_ms" => options.WithExchangeTimeout(Milliseconds(value)),
            "max_message_size" => options.WithMaxMessageSize(nuint.Parse(value, Plain)),
            "max_depth" => options.WithMaxDepth(nuint.Parse(value, Plain)),
            "max_message_items" => options.WithMaxMessageItems(nuint.Parse(value, Plain)),
            "username" => options.WithCredential(value, null),
            "password" => options.WithCredential("alice", value),
            "credentials" => options.WithCredential(Item.Structure(Tag.Credential, Item.Enumeration(Tag.CredentialType, CredentialType.Device),
                        Item.Structure(Tag.CredentialValue, Item.Text(Tag.DeviceSerialNumber, value)))),
            "retry" => options.WithRetry(RetryOf(value)),
            "connect_retry" => options.WithConnectRetry(RetryOf(value)),
            "negotiation" => options.WithNegotiation(Negotiation.OnlyRefusals),
            "text_reading" => options.WithTextReading(TextReading.Strict),
            "vendors" => options.WithVendor(new Vendor("Cosmian KMS")),
            "unreadable_attributes" => options.WithUnreadableAttributes(UnreadableAttributes.Keep),
            "identifier_check" => options.WithIdentifierCheck(IdentifierCheck.Off),
            "profile" => options.WithProfile(Profile.Find("Cosmian KMS", value)),
            "tag_names" => options.WithTagNames(TagNames.Hexadecimal),
            "enumeration_names" => options.WithEnumerationNames(EnumerationNames.Hexadecimal),
            "json_numbers" => options.WithJsonNumbers(JsonNumbers.Hexadecimal),
            "json_date_times" => options.WithJsonDateTimes(JsonDateTimes.Hexadecimal),
            "structure_types" => options.WithStructureTypes(StructureTypes.Written),
            "xml_namespace" => options.WithXmlNamespace(XmlNamespace.Written),
            "maximum_response_size" => options.WithHeaderFields(new HeaderFields { MaximumResponseSize = int.Parse(value, Plain) }),
            "attestation_capable" => options.WithHeaderFields(new HeaderFields { AttestationCapable = true }),
            "attestation_type" => options.WithHeaderFields(new HeaderFields { AttestationTypes = [uint.Parse(value, Plain)] }),
            "server_correlation_value" => options.WithHeaderFields(new HeaderFields { ServerCorrelationValue = value }),
            "time_stamp" => options.WithHeaderFields(value == "now"
                ? new HeaderFields { TimeStamp = TimeStamp.Now }
                : new HeaderFields
                {
                    TimeStamp = TimeStamp.At,
                    TimeStampAt = DateTimeOffset.FromUnixTimeSeconds(long.Parse(value, Plain)),
                }),
            _ => throw new ArgumentException(name, nameof(name)),
        };
    }

    [Fact]
    public void CommonAgilitySettingsOfAConnection()
    {
        TestServer server = TestServer.Get();
        foreach (string[] row in CommonCasesTest.Rows("agility_settings_of_a_connection"))
        {
            string line = string.Join(' ', row);
            int port = int.Parse(server.Say("watch " + row[1], "watch"), Plain);
            ClientOptions options = row[0].Split(',').Select(each => each.Split('=', 2)).Aggregate(
                server.Options(port).WithTimeout(null), (all, each) => With(all, each[0], each[1]));
            var connection = new ServerConnection(options);
            Source source = row[1] == "given" ? Source.Central(connection) : Source.Kmip(connection, ["orders"]);
            var watch = Stopwatch.StartNew();
            using (var store = new Store(source, new StoreOptions { WhenUnavailable = WhenUnavailable.Refuse }))
            {
                if (row[2] == "taken")
                {
                    using Guard guard = store.Guard(Mode.Enforce);
                    Policy policy = Assert.Single(guard.Policies());
                    policy.Dispose();
                }
                else
                {
                    var refused = Assert.Throws<AgilityException>(() => store.Guard(Mode.Enforce));
                    Assert.True(refused.Status == AgilityStatus.Unavailable, line);
                }
            }
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20), line);
            if (row[3] != "-")
            {
                Assert.Equal(line + row[4], line + server.Say($"seen {port} {row[3].Replace(':', ' ')}", "seen"));
            }
        }
    }

    [Fact]
    public void CommonAgilityCentralServerWithADepth()
    {
        TestServer server = TestServer.Get();
        using var folder = new Folder();
        File.WriteAllText(folder.At("orders.yaml"), "format: 1\nname: orders\n");
        File.WriteAllText(folder.At("clients.yaml"),
            "format: 1\nclients:\n  - cn: client\n    policies: [orders]\n");
        foreach (int depth in new[] { 1, 0 })
        {
            using CentralServer central = CentralServer.Start(new CentralOptions(
                folder.Path, server.File("server.pem"), server.File("server.key"), server.File("ca.pem"))
            {
                Address = "127.0.0.1:0",
                MaxDepth = depth,
            });
            ClientOptions options = server.Options(central.Port);
            if (depth == 0)
            {
                Client.Connect(options).Dispose();
            }
            else
            {
                Assert.ThrowsAny<KmipException>(() => Client.Connect(options));
            }
        }
    }

    [Fact]
    public void CommonAgilityRenewalOfAReference()
    {
        TestServer server = TestServer.Get();
        using Client client = Client.Connect(
            server.Options(server.Another("links-by-name")).WithVersion(KmipVersion.V3_0));
        InventoryCertificate web =
            Certificates.List(client, TimeSpan.Zero).Certificates.First(one => one.Names.Contains("web"));
        Id key = client.CreateKeyPair(CryptographicAlgorithm.Ec, 256, KeyPurpose.Sign).Send().PublicKeyUniqueIdentifier!;
        client.Activate(key).Send();
        Assert.Equal(IdKind.Reference, key.Kind);
        var asText = new RenewOptions { PublicKey = key.Text };
        Assert.Contains("reference", Assert.ThrowsAny<Exception>(
            () => Certificates.Renew(client, web.UniqueIdentifier, asText)).Message);
        Renewed renewed = Certificates.Renew(client, web.UniqueIdentifier, new RenewOptions { PublicKeyId = key });
        Assert.Empty(renewed.Problems);
        Assert.Equal(key, renewed.Created.PublicKey);
    }
}
