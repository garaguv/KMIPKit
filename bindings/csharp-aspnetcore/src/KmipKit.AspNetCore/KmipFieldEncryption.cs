using System;
using System.Reflection;
using System.Security.Cryptography;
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

    /// <summary>
    /// The fingerprint of an encrypted text, to find rows by its exact value (docs/blind-index.md says what it reveals):
    /// the column holds 64 hexadecimal digits, and a query compares the property with the value itself. The property
    /// returns the encrypted one and its setter does nothing:
    /// <c>public string? IbanSearch { get =&gt; Iban; private set { } }</c>.
    /// </summary>
    /// <param name="property">The property that returns the encrypted one.</param>
    /// <param name="envelope">The envelope that sealed <paramref name="indexKey"/>; the model keeps it.</param>
    /// <param name="pool">The pool a client is taken from, once, for the first value; the model keeps it.</param>
    /// <param name="indexKey">What <see cref="BlindIndex.NewKey(Envelope, Client, ReadOnlySpan{byte})"/> gave.</param>
    /// <param name="context">The name of the column, such as <c>customers.iban</c>: equal values of columns with
    /// different contexts have different fingerprints.</param>
    /// <returns><paramref name="property"/>.</returns>
    /// <exception cref="ArgumentException">The property holds a value of its own.</exception>
    public static PropertyBuilder<string> IsFingerprintedWithKmip(
        this PropertyBuilder<string> property, Envelope envelope, Pool pool, byte[] indexKey, string context) =>
        IsFingerprintedWithKmip(property, envelope, pool, indexKey, context, bound: false);

    /// <summary>The same, which says whether only a key of that column is taken. From 1.6.0 on.</summary>
    /// <param name="property">The property that returns the encrypted one.</param>
    /// <param name="envelope">The envelope that sealed <paramref name="indexKey"/>; the model keeps it.</param>
    /// <param name="pool">The pool a client is taken from, once, for the first value; the model keeps it.</param>
    /// <param name="indexKey">What <see cref="BlindIndex.NewKey(Envelope, Client, ReadOnlySpan{byte})"/> or
    /// <see cref="BlindIndex.BindKey(Envelope, Client, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/> gave.</param>
    /// <param name="context">The name of the column, such as <c>customers.iban</c>.</param>
    /// <param name="bound">True: a key of no column, as every one before 1.6.0, does not open
    /// (<see cref="BlindIndex.OpenBound(Envelope, Client, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>).</param>
    /// <returns><paramref name="property"/>.</returns>
    /// <exception cref="ArgumentException">The property holds a value of its own.</exception>
    public static PropertyBuilder<string> IsFingerprintedWithKmip(
        this PropertyBuilder<string> property, Envelope envelope, Pool pool, byte[] indexKey, string context, bool bound)
    {
        Lazy<BlindIndex> index = Index(property, envelope, pool, indexKey, context, bound);
        return property.HasMaxLength(64).HasConversion(new ValueConverter<string, string>(
            value => index.Value.Fingerprint(value), column => column));
    }

    /// <summary>The same for encrypted bytes.</summary>
    /// <param name="property">The property that returns the encrypted one.</param>
    /// <param name="envelope">The envelope that sealed <paramref name="indexKey"/>; the model keeps it.</param>
    /// <param name="pool">The pool a client is taken from, once, for the first value; the model keeps it.</param>
    /// <param name="indexKey">What <see cref="BlindIndex.NewKey(Envelope, Client, ReadOnlySpan{byte})"/> gave.</param>
    /// <param name="context">The name of the column, such as <c>customers.document</c>.</param>
    /// <returns><paramref name="property"/>.</returns>
    /// <exception cref="ArgumentException">The property holds a value of its own.</exception>
    public static PropertyBuilder<byte[]> IsFingerprintedWithKmip(
        this PropertyBuilder<byte[]> property, Envelope envelope, Pool pool, byte[] indexKey, string context) =>
        IsFingerprintedWithKmip(property, envelope, pool, indexKey, context, bound: false);

    /// <summary>The same, which says whether only a key of that column is taken. From 1.6.0 on.</summary>
    /// <param name="property">The property that returns the encrypted one.</param>
    /// <param name="envelope">The envelope that sealed <paramref name="indexKey"/>; the model keeps it.</param>
    /// <param name="pool">The pool a client is taken from, once, for the first value; the model keeps it.</param>
    /// <param name="indexKey">What <see cref="BlindIndex.NewKey(Envelope, Client, ReadOnlySpan{byte})"/> or
    /// <see cref="BlindIndex.BindKey(Envelope, Client, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/> gave.</param>
    /// <param name="context">The name of the column, such as <c>customers.document</c>.</param>
    /// <param name="bound">True: a key of no column, as every one before 1.6.0, does not open
    /// (<see cref="BlindIndex.OpenBound(Envelope, Client, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>).</param>
    /// <returns><paramref name="property"/>.</returns>
    /// <exception cref="ArgumentException">The property holds a value of its own.</exception>
    public static PropertyBuilder<byte[]> IsFingerprintedWithKmip(
        this PropertyBuilder<byte[]> property, Envelope envelope, Pool pool, byte[] indexKey, string context, bool bound)
    {
        Lazy<BlindIndex> index = Index(property, envelope, pool, indexKey, context, bound);
        return property.HasMaxLength(64).HasConversion(new ValueConverter<byte[], string>(
            value => index.Value.Fingerprint(value), column => Convert.FromHexString(column)));
    }
#nullable restore annotations

    /// <summary>The index, opened with the first value: the tools that only build the model need no KMS.</summary>
    private static Lazy<BlindIndex> Index(
        PropertyBuilder property, Envelope envelope, Pool pool, byte[] indexKey, string context, bool bound)
    {
        ArgumentNullException.ThrowIfNull(property);
        byte[] name = Bound(envelope, pool, context);
        ArgumentNullException.ThrowIfNull(indexKey);
        byte[] key = [.. indexKey];
        // One that holds what was read, a fingerprint, would be written as the fingerprint of a fingerprint. EF Core
        // writes in the field it finds, such as _ibanSearch, without the setter.
        if (property.Metadata.PropertyInfo is not { } info || property.Metadata.FieldInfo is not null
            || info.DeclaringType?.GetField(
                $"<{info.Name}>k__BackingField", BindingFlags.Instance | BindingFlags.NonPublic) is not null)
        {
            throw new ArgumentException(
                $"the property {property.Metadata.Name} must return the encrypted one and hold nothing: "
                + $"{property.Metadata.Name} {{ get => ...; private set {{ }} }}", nameof(property));
        }
        // A KMS that does not answer is asked again with the next value. Of several opened at once, the finalizer frees
        // those that are not kept.
        return new Lazy<BlindIndex>(
            () =>
            {
                using Client client = pool.Get();
                return bound
                    ? BlindIndex.OpenBound(envelope, client, key, name)
                    : new BlindIndex(envelope, client, key, name);
            },
            LazyThreadSafetyMode.PublicationOnly);
    }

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
