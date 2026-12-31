using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace KmipKit.AspNetCore;

/// <summary>
/// <c>services.AddKmipKit(...)</c>: the <see cref="ClientOptions"/> of the section <c>KmipKit</c>, a <see cref="Pool"/>
/// (connecting at its first use, disposed with the host) and the <see cref="Envelope"/> of
/// <c>KmipKit:Envelope:Key</c>, each only when the program has not added its own before.
/// </summary>
public static class KmipKitServiceCollectionExtensions
{
    /// <summary>The settings of <paramref name="section"/> (<c>configuration.GetSection("KmipKit")</c>), then of <paramref name="configure"/>.</summary>
    public static IServiceCollection AddKmipKit(
        this IServiceCollection services, IConfiguration section, Action<KmipKitOptions>? configure = null)
    {
        services.AddOptions<KmipKitOptions>().Bind(section);
        if (configure is not null)
        {
            services.Configure(configure);
        }
        return Add(services);
    }

    /// <summary>The settings given in code.</summary>
    public static IServiceCollection AddKmipKit(this IServiceCollection services, Action<KmipKitOptions> configure)
    {
        services.Configure(configure);
        return Add(services);
    }

    private static IServiceCollection Add(IServiceCollection services)
    {
        services.TryAddSingleton(provider =>
        {
            KmipKitOptions settings = provider.GetRequiredService<IOptions<KmipKitOptions>>().Value;
            ClientOptions options = Build(settings);
            if (settings.Telemetry)
            {
                options.Trace = KmipKit.Telemetry.Record;
            }
            settings.Client?.Invoke(options);
            return options;
        });
        services.TryAddSingleton(provider =>
        {
            KmipKitOptions settings = provider.GetRequiredService<IOptions<KmipKitOptions>>().Value;
            int size = settings.PoolSize;
            if (size < 1)
            {
                throw Wrong("PoolSize", $"{size} is not a size: at least 1");
            }
            Pool pool = Pool.Open(provider.GetRequiredService<ClientOptions>(), size);
            if (settings.Telemetry)
            {
                KmipKit.Telemetry.ObservePool("kmipkit", pool);
            }
            return pool;
        });
        services.TryAddSingleton(provider =>
        {
            EnvelopeOptions settings = provider.GetRequiredService<IOptions<KmipKitOptions>>().Value.Envelope;
            if (string.IsNullOrEmpty(settings.Key))
            {
                throw Wrong("Envelope:Key", "not set: the envelope and Data Protection need the KMS key");
            }
            if (settings.Suite is not (1 or 2))
            {
                throw Wrong("Envelope:Suite", $"{settings.Suite} is not 1 or 2");
            }
            Envelope envelope = new Envelope(settings.Key).WithSuite((uint)settings.Suite);
            foreach (string former in settings.Accept)
            {
                envelope.Accept(former);
            }
            return envelope;
        });
        services.AddHostedService<Start>();
        return services;
    }

    internal static InvalidOperationException Wrong(string setting, string why, Exception? inner = null) =>
        new($"KmipKit:{setting}: {why}", inner);

    internal static ClientOptions Build(KmipKitOptions settings)
    {
        if (string.IsNullOrWhiteSpace(settings.Host))
        {
            throw Wrong("Host", "not set: the server is required");
        }
        if (settings.RequiresAltName)
        {
            throw Wrong("RequireSubjectAltName", KmipKitOptions.AltNameIsGone);
        }
        var options = new ClientOptions { Host = settings.Host };
        switch (settings.Transport)
        {
            case "ttlv-tls":
                break;
            case "ttlv-https":
                options.Https = true;
                break;
            case "json-https":
                options.Https = true;
                options.Encoding = Encoding.Json;
                break;
            case "xml-https":
                options.Https = true;
                options.Encoding = Encoding.Xml;
                break;
            default:
                throw Wrong("Transport", $"{settings.Transport} is not one of ttlv-tls, ttlv-https, json-https, xml-https");
        }
        int port = settings.Port ?? 5696;
        if (port < 1 || port > 65535)
        {
            throw Wrong("Port", $"{port} is not a port");
        }
        options.Port = (ushort)port;
        if (settings.HttpsPath is { } path)
        {
            if (!options.Https)
            {
                throw Wrong("HttpsPath", "it needs KmipKit:Transport to be ttlv-https, json-https or xml-https");
            }
            if (!path.StartsWith('/'))
            {
                throw Wrong("HttpsPath", "it has to begin with /");
            }
            options.HttpsPath = path;
        }
        options.CaFile = settings.Ca;
        options.ServerName = settings.ServerName;
        options.MinimumTlsVersion = TlsVersionOf("MinimumTlsVersion", settings.MinimumTlsVersion);
        options.MaximumTlsVersion = TlsVersionOf("MaximumTlsVersion", settings.MaximumTlsVersion);
        options.CipherList = settings.CipherList;
        options.CipherSuites = settings.CipherSuites;
        options.Groups = settings.Groups;
        options.SignatureAlgorithms = settings.SignatureAlgorithms;
        options.AllowCommonName = settings.AllowCommonName;
        options.DisableTlsSessionReuse = settings.DisableTlsSessionReuse;
        options.CrlFile = settings.CrlFile;
        // Before the key is given: one in a device would be logged in to twice. The first connection says what is wrong with it.
        try
        {
            options.CheckTls();
        }
        catch (KmipException failure) when (failure.Values?.Setting is { } setting)
        {
            // "cipher_list" is CipherList.
            string name = string.Concat(setting.Split('_').Select(word => char.ToUpperInvariant(word[0]) + word[1..]));
            throw Wrong(name == "CaFile" ? "Ca" : name, failure.Message, failure);
        }
        if (settings.Cert is null != settings.Key is null)
        {
            throw Wrong(settings.Cert is null ? "Cert" : "Key", "not set: Cert and Key go together");
        }
        options.CertificateFile = settings.Cert;
        options.KeyFile = settings.Key;
        if (settings.KeyPassphrase is not null && settings.Key is null)
        {
            throw Wrong("KeyPassphrase", "it needs KmipKit:Key, which it opens");
        }
        options.KeyPassphrase = settings.KeyPassphrase;
        if (settings.Pkcs12 is { } archive)
        {
            if (settings.Cert is not null)
            {
                throw Wrong("Pkcs12", "it has the certificate and the key: it goes without KmipKit:Cert and KmipKit:Key");
            }
            byte[]? bytes = null;
            try
            {
                bytes = File.ReadAllBytes(archive);
                options.WithPkcs12(bytes, settings.Pkcs12Password);
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                throw Wrong("Pkcs12", $"{archive} cannot be read", failure);
            }
            finally
            {
                // The options keep a copy of their own: this one, with the private key, does not stay in the heap.
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
        else if (settings.Pkcs12Password is not null)
        {
            throw Wrong("Pkcs12Password", "it needs KmipKit:Pkcs12, which it opens");
        }
        if (settings.KmipVersion is { } version)
        {
            KmipVersion[] known = Enum.GetValues<KmipVersion>();
            KmipVersion chosen = known.FirstOrDefault(each => Name(each) == version);
            if (Name(chosen) != version)
            {
                throw Wrong("KmipVersion", $"{version} is not one of 2.0, 2.1, 3.0");
            }
            options.WithVersion(chosen);
        }
        if (settings.ProfileFile is not null)
        {
            try
            {
                Profile.Load(settings.ProfileFile);
            }
            catch (Exception failure)
            {
                throw Wrong("ProfileFile", failure.Message, failure);
            }
        }
        if (settings.Profile?.Trim() is { } profile)
        {
            int space = profile.LastIndexOf(' ');
            if (space < 1)
            {
                throw Wrong("Profile", $"{profile} is not a product and its version: \"Cosmian KMS 5.30.0\"");
            }
            try
            {
                options.Profile = Profile.Find(profile[..space], profile[(space + 1)..]);
            }
            catch (Exception failure)
            {
                throw Wrong("Profile", failure.Message, failure);
            }
        }
        options.Timeout = Limit("Timeout", settings.Timeout);
        options.ConnectTimeout = Limit("ConnectTimeout", settings.ConnectTimeout);
        options.ExchangeTimeout = Limit("ExchangeTimeout", settings.ExchangeTimeout);
        options.PoolWait = settings.PoolWait;
        options.Connection = settings.Connection switch
        {
            "persistent" => null,
            "per-request" => ConnectionMode.PerRequest,
            _ => throw Wrong("Connection", $"{settings.Connection} is not one of persistent, per-request"),
        };
        if (settings.Username is null != settings.Password is null)
        {
            throw Wrong(settings.Username is null ? "Username" : "Password", "not set: Username and Password go together");
        }
        options.Username = settings.Username;
        options.Password = settings.Password;
        if (settings.DeviceSerialNumber is not null || settings.DeviceIdentifier is not null
            || settings.NetworkIdentifier is not null || settings.MachineIdentifier is not null
            || settings.MediaIdentifier is not null)
        {
            options.WithCredential(new Types.CredentialDevice
            {
                DeviceSerialNumber = settings.DeviceSerialNumber,
                Password = settings.DevicePassword,
                DeviceIdentifier = settings.DeviceIdentifier,
                NetworkIdentifier = settings.NetworkIdentifier,
                MachineIdentifier = settings.MachineIdentifier,
                MediaIdentifier = settings.MediaIdentifier,
            }.ToItem());
        }
        else if (settings.DevicePassword is not null)
        {
            throw Wrong("DevicePassword", "it needs KmipKit:DeviceSerialNumber or another field of the device");
        }
        return options;
    }

    private static TimeSpan? Limit(string setting, TimeSpan? limit) =>
        limit == TimeSpan.Zero ? throw Wrong(setting, "zero is not a time to wait") : limit;

    private static TlsVersion? TlsVersionOf(string setting, string? version) => version switch
    {
        null => null,
        "1.2" => TlsVersion.Tls1_2,
        "1.3" => TlsVersion.Tls1_3,
        _ => throw Wrong(setting, $"{version} is not 1.2 or 1.3"),
    };

    private static string Name(KmipVersion version) => $"{(uint)version >> 8}.{(uint)version & 0xFF}";

    /// <summary>At the start of the host: the settings checked, and with ConnectAtStart, a connection made.</summary>
    private sealed class Start(IServiceProvider provider, IOptions<KmipKitOptions> settings) : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken)
        {
            Pool pool = provider.GetRequiredService<Pool>();
            if (settings.Value.ConnectAtStart)
            {
                try
                {
                    pool.Acquire().Dispose();
                }
                catch (KmipException failure)
                {
                    throw Wrong("ConnectAtStart", $"cannot connect to {settings.Value.Host}: {failure.Message}", failure);
                }
            }
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
