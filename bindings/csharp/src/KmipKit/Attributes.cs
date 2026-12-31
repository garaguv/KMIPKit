#nullable enable

using System;
using System.Collections;
using System.Collections.Generic;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>
/// A list of KMIP attributes for requests and responses.
/// Mutable while building a request; value-copied out of C on responses.
/// </summary>
public sealed partial class Attributes : IEnumerable<Item>, IEquatable<Attributes>
{
    private readonly List<Item> _items;
    private readonly HashSet<int> _rawIndices = new();
    private string? _nativeName;

    /// <summary>Creates an empty attribute list.</summary>
    public Attributes()
    {
        _items = new List<Item>();
    }

    /// <summary>Creates an attribute list initialized with <paramref name="items"/>.</summary>
    public Attributes(IEnumerable<Item> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        _items = new List<Item>();
        foreach (var item in items)
        {
            _items.Add(item ?? throw new ArgumentNullException(nameof(items), "attribute item cannot be null"));
        }
    }

    public Attributes AddInteger(uint tag, int value) { _items.Add(Item.Integer(tag, value)); return this; }
    public Attributes AddMask(uint tag, uint bits) { _items.Add(Item.Mask(tag, bits)); return this; }
    public Attributes AddUsage(uint bits) => AddMask(Tag.CryptographicUsageMask, bits);
    /// <summary>
    /// Adds an Activation Date that has passed (one hour ago), which makes the new object Active, ready to use, in the
    /// one request that makes it, without an Activate. Of a pair, in the common attributes. The answer does not have the
    /// state: <see cref="CreateCall{TResult}.WithActive"/> says how to look.
    /// </summary>
    public Attributes AddActive()
    {
        nint list = Native.kmip_attributes_new();
        try
        {
            Native.kmip_attributes_add_active(list);
            _items.AddRange(FromNative(list)._items);
            return this;
        }
        finally
        {
            Native.kmip_attributes_free(list);
        }
    }

    /// <summary>
    /// Says for how many years, 1 to 136, what the object protects has to be safe, and how well (a
    /// <see cref="ProtectionLevel"/>), also against a quantum computer: the attributes Protection Period, Protection Level and
    /// Quantum Safe, in the place of those that are in the list. Of a pair, in the common attributes. KMIP does not say what the
    /// server does with them: <see cref="Client.GetProtection"/> says what it kept. Another number of years is an
    /// <see cref="ErrorKind.InvalidRequest"/>. A year is of 365.25 days.
    /// <para>The NIST Security Category of KMIP 3.0 is not among them: it is a fact of the algorithm, which the server may set.
    /// A program that has to say it writes <c>.AddInteger(Tag.NistSecurityCategory, 5)</c>.</para>
    /// From 2.0.0 on.
    /// </summary>
    public Attributes AddProtection(int years, uint level)
    {
        nint list = Native.kmip_attributes_new();
        try
        {
            using var arena = new MarshalArena();
            nint error = arena.AllocPointer();
            KmipException.Check(Native.kmip_attributes_add_protection(list, years, level, error), error);
            foreach (Item item in FromNative(list))
            {
                _items.Add(item);
                Settled();
            }
            return this;
        }
        finally
        {
            Native.kmip_attributes_free(list);
        }
    }

    private static bool IsOneOnly(uint tag) =>
        tag is Tag.CryptographicUsageMask or Tag.ActivationDate or Tag.ProtectionPeriod or Tag.ProtectionLevel
            or Tag.QuantumSafe;

    /// <summary>
    /// An object has one Cryptographic Usage Mask, one Activation Date and one of what says how it protects: if the last
    /// attribute is one of them, it takes the place of the one that was there.
    /// </summary>
    internal Attributes Settled()
    {
        int last = _items.Count - 1;
        uint tag = _items[last].Tag;
        int there = _items.FindIndex(item => item.Tag == tag);
        if (IsOneOnly(tag) && there < last)
        {
            _items[there] = _items[last];
            _items.RemoveAt(last);
            _rawIndices.Remove(there);
        }
        return this;
    }

    /// <summary>These without the usage: null if nothing is left.</summary>
    internal Attributes? WithoutUsage()
    {
        var left = new Attributes();
        for (int at = 0; at < _items.Count; at++)
        {
            if (_items[at].Tag != Tag.CryptographicUsageMask)
            {
                _ = _rawIndices.Contains(at) ? left.AddRaw(_items[at]) : left.AddItem(_items[at]);
            }
        }
        return left._items.Count == 0 ? null : left;
    }

    public Attributes AddLongInteger(uint tag, long value) { _items.Add(Item.LongInteger(tag, value)); return this; }
    public Attributes AddEnumeration(uint tag, uint value) { _items.Add(Item.Enumeration(tag, value)); return this; }
    public Attributes AddBoolean(uint tag, bool value) { _items.Add(Item.Bool(tag, value)); return this; }
    public Attributes AddText(uint tag, string text) { _items.Add(Item.Text(tag, text)); return this; }
    public Attributes AddBytes(uint tag, byte[] bytes) { _items.Add(Item.Bytes(tag, bytes)); return this; }
    public Attributes AddDateTime(uint tag, long seconds) { _items.Add(Item.DateTime(tag, seconds)); return this; }
    public Attributes AddDateTime(uint tag, DateTimeOffset instant) { _items.Add(Item.DateTime(tag, instant)); return this; }
    public Attributes AddInterval(uint tag, uint seconds) { _items.Add(Item.Interval(tag, seconds)); return this; }

    public Attributes AddName(string name, uint nameType = NameType.UninterpretedTextString)
    {
        ArgumentNullException.ThrowIfNull(name);
        _items.Add(Item.Structure(
            Tag.Name,
            Item.Text(Tag.NameValue, name),
            Item.Enumeration(Tag.NameType, nameType == 0 ? NameType.UninterpretedTextString : nameType)));
        return this;
    }

    public Attributes AddItem(Item item)
    {
        ArgumentNullException.ThrowIfNull(item);
        _items.Add(item);
        return this;
    }

    /// <summary>
    /// Adds a vendor attribute, by its name and its value: <c>AddVendorAttribute(("example", "tier"), "gold")</c>,
    /// <c>AddVendorAttribute(Cosmian.Attribute.RequestedValidityDays, 365)</c>.
    /// </summary>
    public Attributes AddVendorAttribute(VendorAttributeName name, VendorAttributeValue value) =>
        AddItem(Item.VendorAttribute(name, value));

    public Attributes AddRaw(Item item)
    {
        ArgumentNullException.ThrowIfNull(item);
        _rawIndices.Add(_items.Count);
        _items.Add(item);
        return this;
    }

    public IReadOnlyList<Item> Items => _items.AsReadOnly();
    public int Count => _items.Count;
    public bool IsEmpty => _items.Count == 0;
    public Item At(int index) => _items[index];

    public Item? First(uint tag)
    {
        foreach (var item in _items)
        {
            if (item.Tag == tag)
            {
                return item;
            }
        }
        return null;
    }

    /// <summary>
    /// The value of the first vendor attribute with this name that has one, or null if none has:
    /// <c>attributes.VendorAttribute(("example", "tier"))?.TextValue</c>. Both parts of the name are compared exactly.
    /// </summary>
    public Item? VendorAttribute(VendorAttributeName name)
    {
        foreach (var item in All(Tag.Attribute))
        {
            if (item.Child(Tag.VendorIdentification)?.TextValue is { } vendor
                && item.Child(Tag.AttributeName)?.TextValue is { } attribute
                && item.Child(Tag.AttributeValue) is { } value
                && new VendorAttributeName(vendor, attribute) == name)
            {
                return value;
            }
        }
        return null;
    }

    public IReadOnlyList<Item> All(uint tag)
    {
        var list = new List<Item>();
        foreach (var item in _items)
        {
            if (item.Tag == tag)
            {
                list.Add(item);
            }
        }
        return list;
    }

    /// <summary>The first Name attribute value (in either KMIP 2.x structure or 3.0 text form), or null.</summary>
    public string? Name()
    {
        foreach (var item in _items)
        {
            if (item.Tag == Tag.Name)
            {
                if (item.TextValue is not null)
                {
                    return item.TextValue;
                }
                var val = item.Child(Tag.NameValue);
                if (val?.TextValue is not null)
                {
                    return val.TextValue;
                }
            }
        }
        return _nativeName;
    }

    internal nint ToNative()
    {
        nint list = Native.kmip_attributes_new();
        if (list == 0)
        {
            throw KmipException.OfBinding(ErrorKind.Internal, "could not allocate native attributes");
        }
        try
        {
            for (int i = 0; i < _items.Count; i++)
            {
                nint ptr = _items[i].ToNative();
                bool ok = _rawIndices.Contains(i)
                    ? Native.kmip_attributes_add_raw(list, ptr)
                    : Native.kmip_attributes_add_item(list, ptr);
                // Both take the item whatever they return: freeing it here would free it twice.
                if (!ok)
                {
                    throw KmipException.OfBinding(ErrorKind.InvalidArgument, "could not add item to attributes");
                }
            }
            return list;
        }
        catch
        {
            Native.kmip_attributes_free(list);
            throw;
        }
    }

    internal static Attributes FromNative(nint ptr)
    {
        int count = checked((int)Native.kmip_attributes_count(ptr));
        var list = new Attributes
        {
            _nativeName = NativeRead.OwnedText(Native.kmip_attributes_copy_name(ptr)),
        };
        for (int i = 0; i < count; i++)
        {
            nint elem = Native.kmip_attributes_at(ptr, (nuint)i);
            if (elem != 0)
            {
                list._items.Add(Item.FromNative(elem));
            }
        }
        return list;
    }

    public IEnumerator<Item> GetEnumerator() => _items.GetEnumerator();
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    public bool Equals(Attributes? other) => other is not null && Show.Same(_items, other._items);
    public override bool Equals(object? obj) => obj is Attributes other && Equals(other);
    public override int GetHashCode() => Show.Hash(_items);
    public override string ToString() => $"Attributes[{string.Join(", ", _items)}]";
}
