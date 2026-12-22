using System;
using System.Reflection;
using System.Threading;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace KmipKit.AspNetCore;

/// <summary>
/// <c>.IsEncryptedWithKmip(...)</c> in <c>OnModelCreating</c>: a property that Entity Framework Core seals with an
/// <see cref="Envelope"/> when it writes it and opens when it reads it. A null is stored as null. It needs the
/// program's own reference to Entity Framework Core 8 or later, which this package does not bring.
/// <c>.IsFingerprintedWithKmip(...)</c> is the column beside it that finds its rows by their exact value.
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
    public static PropertyBuilder<string> IsEncryptedWithKmip(
        this PropertyBuilder<string> property, Envelope envelope, Pool pool, string context)
    {
        byte[] bound = Bound(envelope, pool, context);
        return property.HasConversion(new ValueConverter<string, string>(
            value => Convert.ToBase64String(Seal(envelope, pool, System.Text.Encoding.UTF8.GetBytes(value), bound)),
            column => System.Text.Encoding.UTF8.GetString(Open(envelope, pool, Convert.FromBase64String(column), bound))));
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

    /// <summary>
    /// The fingerprint of an encrypted text, to find rows by its exact value (docs/blind-index.md says what it reveals):
    /// the column holds 64 hexadecimal digits, and a query compares the property with the value itself. The property
    /// returns the encrypted one and its setter does nothing:
    /// <c>public string? IbanSearch { get =&gt; Iban; private set { } }</c>.
    /// </summary>
    /// <param name="property">The property that returns the encrypted one.</param>
    /// <param name="envelope">The envelope that sealed <paramref name="indexKey"/>; the model keeps it.</param>
    /// <param name="pool">The pool a client is taken from, once, for the first value; the model keeps it.</param>
    /// <param name="indexKey">What <see cref="BlindIndex.NewKey"/> gave.</param>
    /// <param name="context">The name of the column, such as <c>customers.iban</c>: equal values of columns with
    /// different contexts have different fingerprints.</param>
    /// <returns><paramref name="property"/>.</returns>
    /// <exception cref="ArgumentException">The property holds a value of its own.</exception>
    public static PropertyBuilder<string> IsFingerprintedWithKmip(
        this PropertyBuilder<string> property, Envelope envelope, Pool pool, byte[] indexKey, string context)
    {
        Lazy<BlindIndex> index = Index(property, envelope, pool, indexKey, context);
        return property.HasMaxLength(64).HasConversion(new ValueConverter<string, string>(
            value => index.Value.Fingerprint(value), column => column));
    }

    /// <summary>The same for encrypted bytes.</summary>
    /// <param name="property">The property that returns the encrypted one.</param>
    /// <param name="envelope">The envelope that sealed <paramref name="indexKey"/>; the model keeps it.</param>
    /// <param name="pool">The pool a client is taken from, once, for the first value; the model keeps it.</param>
    /// <param name="indexKey">What <see cref="BlindIndex.NewKey"/> gave.</param>
    /// <param name="context">The name of the column, such as <c>customers.document</c>.</param>
    /// <returns><paramref name="property"/>.</returns>
    /// <exception cref="ArgumentException">The property holds a value of its own.</exception>
    public static PropertyBuilder<byte[]> IsFingerprintedWithKmip(
        this PropertyBuilder<byte[]> property, Envelope envelope, Pool pool, byte[] indexKey, string context)
    {
        Lazy<BlindIndex> index = Index(property, envelope, pool, indexKey, context);
        return property.HasMaxLength(64).HasConversion(new ValueConverter<byte[], string>(
            value => index.Value.Fingerprint(value), column => Convert.FromHexString(column)));
    }
#nullable restore annotations

    /// <summary>The index, opened with the first value: the tools that only build the model need no KMS.</summary>
    private static Lazy<BlindIndex> Index(
        PropertyBuilder property, Envelope envelope, Pool pool, byte[] indexKey, string context)
    {
        byte[] bound = Bound(envelope, pool, context);
        ArgumentNullException.ThrowIfNull(indexKey);
        // One that holds what was read, a fingerprint, would be written as the fingerprint of a fingerprint.
        if (property.Metadata.PropertyInfo is not { } info || info.DeclaringType?.GetField(
                $"<{info.Name}>k__BackingField", BindingFlags.Instance | BindingFlags.NonPublic) is not null)
        {
            throw new ArgumentException(
                $"the property {property.Metadata.Name} must return the encrypted one and hold nothing: "
                + $"{property.Metadata.Name} {{ get => ...; private set {{ }} }}", nameof(property));
        }
        // A KMS that does not answer is asked again with the next value.
        return new Lazy<BlindIndex>(
            () =>
            {
                using Client client = pool.Get();
                return new BlindIndex(envelope, client, indexKey, bound);
            },
            LazyThreadSafetyMode.PublicationOnly);
    }

    private static byte[] Bound(Envelope envelope, Pool pool, string context)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ArgumentNullException.ThrowIfNull(pool);
        ArgumentNullException.ThrowIfNull(context);
        return System.Text.Encoding.UTF8.GetBytes(context);
    }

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
