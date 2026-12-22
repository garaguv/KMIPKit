using System;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace KmipKit.AspNetCore;

/// <summary>
/// <c>.IsEncryptedWithKmip(...)</c> in <c>OnModelCreating</c>: a property that Entity Framework Core seals with an
/// <see cref="Envelope"/> when it writes it and opens when it reads it. A null is stored as null. It needs the
/// program's own reference to Entity Framework Core 8 or later, which this package does not bring.
/// </summary>
// Only this static class names types of EF Core: a public type that derives from one would break the programs without
// it that list the types of this assembly.
public static class KmipFieldEncryption
{
    // Without annotations, so that properties of string and of string? are both taken without a warning.
#nullable disable annotations
    /// <summary>Seals a text: the column holds the sealed bytes in base64.</summary>
    /// <param name="property">The property.</param>
    /// <param name="envelope">The envelope, with the KMS key of the column; the model keeps it.</param>
    /// <param name="pool">The pool that each value takes a client from; the model keeps it.</param>
    /// <param name="context">
    /// Where the value lives, such as <c>customers.iban</c>: a value copied to a column of another context does not open.
    /// </param>
    /// <returns><paramref name="property"/>.</returns>
    /// <remarks>Text that is not valid Unicode (half a surrogate pair) is refused with an
    /// <see cref="ArgumentException"/>.</remarks>
    public static PropertyBuilder<string> IsEncryptedWithKmip(
        this PropertyBuilder<string> property, Envelope envelope, Pool pool, string context)
    {
        ArgumentNullException.ThrowIfNull(property);
        byte[] bound = Bound(envelope, pool, context);
        return property.HasConversion(new ValueConverter<string, string>(
            value => SealText(envelope, pool, value, bound, context),
            column => OpenText(envelope, pool, column, bound, context)));
    }

    /// <summary>Seals bytes: the column holds the sealed bytes.</summary>
    /// <param name="property">The property.</param>
    /// <param name="envelope">The envelope, with the KMS key of the column; the model keeps it.</param>
    /// <param name="pool">The pool that each value takes a client from; the model keeps it.</param>
    /// <param name="context">
    /// Where the value lives, such as <c>customers.photo</c>: a value copied to a column of another context does not open.
    /// </param>
    /// <returns><paramref name="property"/>.</returns>
    public static PropertyBuilder<byte[]> IsEncryptedWithKmip(
        this PropertyBuilder<byte[]> property, Envelope envelope, Pool pool, string context)
    {
        ArgumentNullException.ThrowIfNull(property);
        byte[] bound = Bound(envelope, pool, context);
        return property.HasConversion(new ValueConverter<byte[], byte[]>(
            value => Seal(envelope, pool, value, bound), column => Open(envelope, pool, column, bound)));
    }
#nullable restore annotations

    private static byte[] Bound(Envelope envelope, Pool pool, string context)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ArgumentNullException.ThrowIfNull(pool);
        ArgumentNullException.ThrowIfNull(context);
        return Utf8.GetBytes(context);
    }

    // Not Encoding.UTF8, which puts U+FFFD where it cannot convert.
    private static readonly System.Text.UTF8Encoding Utf8 = new(false, throwOnInvalidBytes: true);

    // Nothing of these errors is the cause of another: the text of .NET's has the characters or the bytes that are
    // wrong, and where. A program must be able to log its errors.
    private static string SealText(Envelope envelope, Pool pool, string value, byte[] bound, string context)
    {
        byte[] text;
        try
        {
            text = Utf8.GetBytes(value);
        }
        catch (ArgumentException)
        {
            throw NotUnicode(context);
        }
        try
        {
            return Convert.ToBase64String(Seal(envelope, pool, text, bound));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(text);
        }
    }

    private static string OpenText(Envelope envelope, Pool pool, string column, byte[] bound, string context)
    {
        byte[] sealedData;
        try
        {
            sealedData = Convert.FromBase64String(column);
        }
        catch (FormatException)
        {
            throw new FormatException($"{context}: the column does not hold a sealed value: it is not base64");
        }
        byte[] opened = Open(envelope, pool, sealedData, bound);
        try
        {
            return Utf8.GetString(opened);
        }
        catch (ArgumentException)
        {
            throw NotUnicode(context);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(opened);
        }
    }

    private static ArgumentException NotUnicode(string context) => new($"{context}: the text is not valid Unicode");

    private static byte[] Seal(Envelope envelope, Pool pool, byte[] value, byte[] context)
    {
        using Client client = pool.Get();
        return envelope.Seal(client, value, context);
    }

    private static byte[] Open(Envelope envelope, Pool pool, byte[] column, byte[] context)
    {
        using Client client = pool.Get();
        return envelope.Open(client, column, context);
    }
}
