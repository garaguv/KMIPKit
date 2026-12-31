using System;
using System.Security.Cryptography;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace KmipKit.AspNetCore;

/// <summary><c>AddDataProtection().ProtectKeysWithKmip()</c>.</summary>
public static class KmipDataProtectionBuilderExtensions
{
    /// <summary>
    /// Seals each key of the key ring with the <see cref="Envelope"/> (<c>KmipKit:Envelope:Key</c>), on whatever
    /// store keeps the ring; the keys of <c>KmipKit:Envelope:Accept</c> still open those sealed before a change of
    /// the KMS key.
    /// </summary>
    public static IDataProtectionBuilder ProtectKeysWithKmip(this IDataProtectionBuilder builder)
    {
        builder.Services.AddSingleton<IConfigureOptions<KeyManagementOptions>>(provider =>
            new ConfigureOptions<KeyManagementOptions>(options => options.XmlEncryptor = new KmipXmlEncryptor(provider)));
        return builder;
    }
}

/// <summary>Seals a key of the key ring of Data Protection with the <see cref="Envelope"/>.</summary>
/// <param name="services">Where the <see cref="Pool"/> and the <see cref="Envelope"/> are, taken at the first use.</param>
public sealed class KmipXmlEncryptor(IServiceProvider services) : IXmlEncryptor
{
    /// <summary>
    /// The context every key is sealed with: what the envelope sealed for something else does not open as a key of
    /// the ring.
    /// </summary>
    internal static readonly byte[] Context = "KmipKit.AspNetCore: a key of the Data Protection key ring"u8.ToArray();

    /// <inheritdoc/>
    public EncryptedXmlInfo Encrypt(XElement plaintextElement)
    {
        byte[] plaintext = System.Text.Encoding.UTF8.GetBytes(plaintextElement.ToString(SaveOptions.DisableFormatting));
        byte[] sealedData;
        try
        {
            using Client client = services.GetRequiredService<Pool>().Acquire();
            sealedData = services.GetRequiredService<Envelope>().Seal(client, plaintext, Context);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
        return new EncryptedXmlInfo(
            new XElement("encryptedKey",
                new XComment(" Sealed with a KMS key by KmipKit.AspNetCore (docs/csharp/aspnetcore.md) "),
                new XElement("value", Convert.ToBase64String(sealedData))),
            typeof(KmipXmlDecryptor));
    }
}

/// <summary>Opens what <see cref="KmipXmlEncryptor"/> sealed. Data Protection makes it, with the services.</summary>
/// <param name="services">Where the <see cref="Pool"/> and the <see cref="Envelope"/> are.</param>
public sealed class KmipXmlDecryptor(IServiceProvider services) : IXmlDecryptor
{
    /// <inheritdoc/>
    public XElement Decrypt(XElement encryptedElement)
    {
        string value = encryptedElement.Element("value")?.Value
            ?? throw new FormatException("not a key sealed by KmipKit.AspNetCore: no <value>");
        using Client client = services.GetRequiredService<Pool>().Acquire();
        byte[] plaintext = services.GetRequiredService<Envelope>()
            .Open(client, Convert.FromBase64String(value), KmipXmlEncryptor.Context);
        try
        {
            return XElement.Parse(System.Text.Encoding.UTF8.GetString(plaintext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }
}
