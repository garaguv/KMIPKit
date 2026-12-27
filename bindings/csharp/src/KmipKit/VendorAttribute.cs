#nullable enable

using System;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>
/// The name of a vendor attribute: its Vendor Identification and its Attribute Name. A pair of texts is one,
/// <c>("example", "tier")</c>; the names of a product are constants (<c>Cosmian.Attribute.RequestedValidityDays</c>).
/// </summary>
/// <param name="VendorIdentification">The Vendor Identification.</param>
/// <param name="AttributeName">The Attribute Name.</param>
public readonly record struct VendorAttributeName(string VendorIdentification, string AttributeName)
{
    /// <summary>The name given as a pair of texts.</summary>
    public static implicit operator VendorAttributeName((string VendorIdentification, string AttributeName) name) =>
        new(name.VendorIdentification, name.AttributeName);

    /// <summary>The item with this tag that names the attribute, with what is given after the name.</summary>
    internal Item ToItem(uint tag, params Item[] more)
    {
        ArgumentNullException.ThrowIfNull(VendorIdentification);
        ArgumentNullException.ThrowIfNull(AttributeName);
        return Item.Structure(
            tag,
            [Item.Text(Tag.VendorIdentification, VendorIdentification), Item.Text(Tag.AttributeName, AttributeName), .. more]);
    }
}

/// <summary>
/// The value of a vendor attribute, which these convert to: a <see cref="string"/>, an <see cref="int"/> (an Integer),
/// a <see cref="long"/> (a Long Integer), a <see cref="bool"/>, a <see cref="DateTimeOffset"/> (a Date Time, to the
/// second), a <c>byte[]</c>, or, for any other type, an <see cref="Item"/> with the tag <c>Tag.AttributeValue</c>.
/// </summary>
public readonly struct VendorAttributeValue
{
    private readonly Item? _item;

    private VendorAttributeValue(Item item) => _item = item;

    internal Item ToItem() => _item ?? throw new ArgumentNullException("value");

    /// <summary>A Text String.</summary>
    public static implicit operator VendorAttributeValue(string value) => new(Item.Text(Tag.AttributeValue, value));

    /// <summary>An Integer.</summary>
    public static implicit operator VendorAttributeValue(int value) => new(Item.Integer(Tag.AttributeValue, value));

    /// <summary>A Long Integer.</summary>
    public static implicit operator VendorAttributeValue(long value) => new(Item.LongInteger(Tag.AttributeValue, value));

    /// <summary>A Boolean.</summary>
    public static implicit operator VendorAttributeValue(bool value) => new(Item.Bool(Tag.AttributeValue, value));

    /// <summary>A Date Time, to the second.</summary>
    public static implicit operator VendorAttributeValue(DateTimeOffset value) =>
        new(Item.DateTime(Tag.AttributeValue, value));

    /// <summary>A Byte String.</summary>
    public static implicit operator VendorAttributeValue(byte[] value) => new(Item.Bytes(Tag.AttributeValue, value));

    /// <summary>The value as an item, of any type, with the tag <c>Tag.AttributeValue</c>.</summary>
    public static implicit operator VendorAttributeValue(Item value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Tag != Tag.AttributeValue)
        {
            throw KmipException.OfBinding(
                ErrorKind.InvalidArgument,
                "an item that is the value of a vendor attribute has the tag Tag.AttributeValue");
        }
        return new(value);
    }
}
