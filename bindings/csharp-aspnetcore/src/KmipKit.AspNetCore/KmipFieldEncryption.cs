using System;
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
        byte[] bound = Bound(envelope, pool, context);
        return property.HasConversion(new ValueConverter<string, string>(
            value => Convert.ToBase64String(Seal(envelope, pool, Encoded(value, context), bound)),
            column => Decoded(Open(envelope, pool, Convert.FromBase64String(column), bound), context)));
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
        return System.Text.Encoding.UTF8.GetBytes(context);
    }

    // Not Encoding.UTF8, which puts U+FFFD where it cannot convert.
    private static readonly System.Text.UTF8Encoding Utf8 = new(false, throwOnInvalidBytes: true);

    private static byte[] Encoded(string value, string context)
    {
        try
        {
            return Utf8.GetBytes(value);
        }
        catch (ArgumentException failure)
        {
            throw NotUnicode(context, failure);
        }
    }

    private static string Decoded(byte[] opened, string context)
    {
        try
        {
            return Utf8.GetString(opened);
        }
        catch (ArgumentException failure)
        {
            throw NotUnicode(context, failure);
        }
    }

    private static ArgumentException NotUnicode(string context, ArgumentException failure) =>
        new($"{context}: the text is not valid Unicode", failure);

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
