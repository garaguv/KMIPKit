#nullable enable

using System;
using System.Collections.Generic;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>A KMIP link attribute: link type and target unique identifier.</summary>
public readonly record struct ItemLink(uint LinkType, string LinkedObject);

/// <summary>
/// An immutable KMIP TTLV item: a tagged scalar value or a structure of child items.
/// Holds no native memory between calls.
/// </summary>
public sealed class Item : IEquatable<Item>
{
    private readonly object _value;

    private Item(uint tag, uint type, object value)
    {
        Tag = tag;
        Type = type;
        _value = value;
    }

    /// <summary>The KMIP tag (<see cref="Spec.Tag"/> or vendor tag).</summary>
    public uint Tag { get; }

    /// <summary>The KMIP item type (<see cref="ItemType"/>).</summary>
    public uint Type { get; }

    /// <summary>Whether this item is a structure.</summary>
    public bool IsStructure => Type == ItemType.Structure;

    // ---- Constructors ------------------------------------------------------

    public static Item Structure(uint tag, params Item[] items) => Structure(tag, (IReadOnlyList<Item>)items);

    public static Item Structure(uint tag, IReadOnlyList<Item> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        var copy = new Item[items.Count];
        for (int i = 0; i < items.Count; i++)
        {
            copy[i] = items[i] ?? throw new ArgumentNullException(nameof(items), "an item of a structure cannot be null");
        }
        return new Item(tag, ItemType.Structure, copy);
    }

    public Item With(Item item)
    {
        if (!IsStructure)
        {
            throw new InvalidOperationException("only a structure has items inside");
        }
        ArgumentNullException.ThrowIfNull(item);
        var prev = (Item[])_value;
        var next = new Item[prev.Length + 1];
        Array.Copy(prev, next, prev.Length);
        next[prev.Length] = item;
        return new Item(Tag, Type, next);
    }

    public static Item Integer(uint tag, int value) => new(tag, ItemType.Integer, value);

    public static Item Mask(uint tag, uint bits) => new(tag, ItemType.Integer, unchecked((int)bits));

    public static Item LongInteger(uint tag, long value) => new(tag, ItemType.LongInteger, value);

    public static Item BigInteger(uint tag, byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        return new Item(tag, ItemType.BigInteger, (byte[])bytes.Clone());
    }

    public static Item Enumeration(uint tag, uint value) => new(tag, ItemType.Enumeration, value);

    public static Item Bool(uint tag, bool value) => new(tag, ItemType.Boolean, value);

    public static Item Text(uint tag, string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return new Item(tag, ItemType.TextString, text);
    }

    public static Item Bytes(uint tag, byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        return new Item(tag, ItemType.ByteString, (byte[])bytes.Clone());
    }

    public static Item DateTime(uint tag, long seconds) => new(tag, ItemType.DateTime, seconds);

    public static Item DateTime(uint tag, DateTimeOffset instant) =>
        new(tag, ItemType.DateTime, instant.ToUnixTimeSeconds());

    public static Item Interval(uint tag, uint seconds) => new(tag, ItemType.Interval, seconds);

    public static Item DateTimeExtended(uint tag, long microseconds) =>
        new(tag, ItemType.DateTimeExtended, microseconds);

    public static Item Identifier(uint tag, string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return new Item(tag, ItemType.Identifier, text);
    }

    public static Item Reference(uint tag, string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return new Item(tag, ItemType.Reference, text);
    }

    public static Item NameReference(uint tag, string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return new Item(tag, ItemType.NameReference, text);
    }

    public static Item UniqueIdentifier(uint tag, string text, KmipVersion version)
    {
        ArgumentNullException.ThrowIfNull(text);
        using var arena = new MarshalArena();
        nint ptr = Native.kmip_item_unique_identifier(tag, arena.WriteText(text, "text"), (uint)version);
        return TakeNative(ptr, "invalid UniqueIdentifier");
    }

    public static uint LinkTag(uint linkType, KmipVersion version) =>
        Native.kmip_link_tag(linkType, (uint)version);

    /// <summary>
    /// A vendor attribute, by its name and its value: the item that Add Attribute, Set Attribute and Modify Attribute
    /// take. <c>Item.VendorAttribute(("example", "tier"), "gold")</c>.
    /// </summary>
    public static Item VendorAttribute(VendorAttributeName name, VendorAttributeValue value) =>
        name.ToItem(Spec.Tag.Attribute, value.ToItem());

    public static Item Link(uint linkType, string linkedObject, KmipVersion version)
    {
        ArgumentNullException.ThrowIfNull(linkedObject);
        return Link(linkType, Id.Of(linkedObject), version);
    }

    /// <summary>
    /// <see cref="Link(uint, string, KmipVersion)"/> with an identifier of any kind: in KMIP 3.0, an
    /// <see cref="Id.Reference"/> or, with <see cref="Id.Name"/>, the Name of the object. From 1.6.0 on.
    /// </summary>
    public static Item Link(uint linkType, Id linkedObject, KmipVersion version)
    {
        ArgumentNullException.ThrowIfNull(linkedObject);
        using var arena = new MarshalArena();
        nint ptr = Native.kmip_item_link_to(linkType, arena.IdPointer(linkedObject, "linkedObject"), (uint)version);
        return TakeNative(ptr, "invalid Link");
    }

    /// <summary>
    /// The identifier of the object that this attribute, a link, points to, with its kind, which tells the Name of the
    /// object (KMIP 3.0) from its identifier. Null for what is not a link to <see cref="AsLink"/>. From 1.6.0 on.
    /// </summary>
    public unsafe Id? LinkedId()
    {
        nint ptr = ToNative();
        try
        {
            KmipId id = default;
            if (!Native.kmip_item_copy_linked_id(ptr, (nint)(&id)))
            {
                return null;
            }
            try
            {
                return NativeRead.Id(id);
            }
            finally
            {
                Native.kmip_string_free(id.Text);
            }
        }
        finally
        {
            Native.kmip_item_free(ptr);
        }
    }

    /// <summary>
    /// The Object Type (<see cref="Spec.ObjectType"/>) of this item as a managed object (a Symmetric Key, a
    /// Certificate...), read from its tag; null if it is not one. From 1.6.0 on.
    /// </summary>
    public uint? ObjectType()
    {
        nint ptr = ToNative();
        try
        {
            uint type = Native.kmip_item_object_type(ptr);
            return type == 0 ? null : type;
        }
        finally
        {
            Native.kmip_item_free(ptr);
        }
    }

    public ItemLink? AsLink()
    {
        nint ptr = ToNative();
        try
        {
            uint lt = Native.kmip_item_link_type(ptr);
            if (lt == 0)
            {
                return null;
            }
            string? target = NativeRead.OwnedText(Native.kmip_item_copy_linked_object(ptr));
            return target is null ? null : new ItemLink(lt, target);
        }
        finally
        {
            Native.kmip_item_free(ptr);
        }
    }

    public unsafe ProtocolVersion? ProtocolVersionValue()
    {
        nint ptr = ToNative();
        try
        {
            uint ver = 0;
            if (!Native.kmip_item_get_protocol_version(ptr, (nint)(&ver)))
            {
                return null;
            }
            return new ProtocolVersion((int)((ver >> 8) & 0xFF), (int)(ver & 0xFF));
        }
        finally
        {
            Native.kmip_item_free(ptr);
        }
    }

    // ---- Inspection --------------------------------------------------------

    public IReadOnlyList<Item> Children => Array.AsReadOnly(Inside);

    /// <summary><see cref="Children"/> themselves, not to be changed.</summary>
    private Item[] Inside => IsStructure ? (Item[])_value : Array.Empty<Item>();

    public int Count => Inside.Length;

    /// <summary>Erases its bytes, for one that the program never sees.</summary>
    internal void Wipe()
    {
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(_value as byte[]);
        foreach (Item item in Inside)
        {
            item.Wipe();
        }
    }

    public Item At(int index) => Inside[index];

    public Item? Child(uint tag)
    {
        foreach (var child in Inside)
        {
            if (child.Tag == tag)
            {
                return child;
            }
        }
        return null;
    }

    public IReadOnlyList<Item> ChildrenWith(uint tag)
    {
        var list = new List<Item>();
        foreach (var child in Inside)
        {
            if (child.Tag == tag)
            {
                list.Add(child);
            }
        }
        return list;
    }

    public Item? Find(uint tag)
    {
        if (Tag == tag)
        {
            return this;
        }
        foreach (var child in Inside)
        {
            var found = child.Find(tag);
            if (found is not null)
            {
                return found;
            }
        }
        return null;
    }

    public int? IntegerValue => Type == ItemType.Integer ? (int)_value : null;
    public long? LongValue => Type == ItemType.LongInteger ? (long)_value : null;
    public uint? EnumerationValue => Type == ItemType.Enumeration ? (uint)_value : null;
    public bool? BooleanValue => Type == ItemType.Boolean ? (bool)_value : null;
    public long? DateTimeValue => Type is ItemType.DateTime or ItemType.DateTimeExtended ? (long)_value : null;
    public uint? IntervalValue => Type == ItemType.Interval ? (uint)_value : null;
    public string? TextValue => Type is ItemType.TextString or ItemType.Identifier or ItemType.Reference or ItemType.NameReference ? (string)_value : null;
    public byte[]? BytesValue => Type is ItemType.ByteString or ItemType.BigInteger ? (byte[])((byte[])_value).Clone() : null;

    /// <summary>Extracts raw key bytes from a managed object item (equivalent to <see cref="Kmip.ObjectKeyBytes"/>).</summary>
    public byte[] KeyBytes(KmipVersion version) => Kmip.ObjectKeyBytes(this, version);

    /// <summary>
    /// The DER of a managed object, the object of a <see cref="GetResponse"/> for example: that of an X.509
    /// certificate, of a PKCS#10 request, of a public key (SubjectPublicKeyInfo) or of a private one (PKCS#8, not
    /// encrypted), which is read in PKCS#8, PKCS#1, ECPrivateKey or Transparent EC Private Key.
    /// </summary>
    /// <exception cref="KmipException">
    /// Of the kind <see cref="ErrorKind.Configuration"/> if it is another object, is wrapped, or came in a format that is
    /// not read here: a Get with the Key Format Type PKCS#8 or X.509 may give it.
    /// </exception>
    public byte[] ToDer() => Kmip.Written(this, Native.kmip_item_to_der);

    /// <summary>The same as <see cref="ToDer"/> in PEM: the text of a <c>.pem</c> file.</summary>
    public string ToPem() => System.Text.Encoding.ASCII.GetString(Kmip.Written(this, Native.kmip_item_to_pem));

    /// <summary>
    /// Human-readable description from the native library with secrets redacted and, from 1.6.0 on, the texts and
    /// numbers that KMIP does not say what they are: the value of a vendor's attribute, and what is under a tag that is
    /// not KMIP's. It is cut at 1 MiB, and its last line then says how many items are not shown whole.
    /// </summary>
    public string Describe()
    {
        nint ptr = ToNative();
        try
        {
            return NativeRead.OwnedText(Native.kmip_item_describe(ptr, 0)) ?? string.Empty;
        }
        finally
        {
            Native.kmip_item_free(ptr);
        }
    }

    /// <summary>
    /// <see cref="Describe()"/> with the items and values of the products in the vendors of <paramref name="naming"/>
    /// by their names instead of their numbers; nothing else of it is looked at. From 1.4.0 on.
    /// </summary>
    /// <exception cref="ArgumentException">The library knows no product called as one of the vendors.</exception>
    public string Describe(Naming naming)
    {
        ArgumentNullException.ThrowIfNull(naming);
        using var arena = new MarshalArena();
        nint names = arena.WriteNaming(naming);
        nint ptr = ToNative();
        try
        {
            return NativeRead.OwnedText(Native.kmip_item_describe(ptr, names))
                ?? throw new ArgumentException("Naming.Vendors: the library knows no product called so", nameof(naming));
        }
        finally
        {
            Native.kmip_item_free(ptr);
        }
    }

    /// <summary>Encodes this item into TTLV, JSON, or XML.</summary>
    public unsafe byte[] Encode(Encoding encoding, Naming? naming = null)
    {
        nint ptr = ToNative();
        try
        {
            using var arena = new MarshalArena();
            var buf = arena.AllocBuffer();
            nint err = arena.AllocPointer();
            uint status = Native.kmip_item_encode(ptr, (uint)encoding, arena.WriteNaming(naming), (nint)buf, err);
            try
            {
                KmipException.Check(status, err);
                return NativeRead.Buffer(buf);
            }
            finally
            {
                NativeRead.WipeBuffer(buf);
                Native.kmip_buffer_free((nint)buf);
            }
        }
        finally
        {
            Native.kmip_item_free(ptr);
        }
    }

    /// <summary>
    /// Decodes an item from TTLV, JSON, or XML: TTLV of any size, and JSON and XML up to 16 MiB, nested up to 64 levels.
    /// </summary>
    public static Item Decode(Encoding encoding, byte[] bytes, Naming? naming = null) =>
        Decode(encoding, bytes, naming, null);

    /// <summary>
    /// Decodes an item within limits, for bytes the program does not trust: <paramref name="maxMessageSize"/> is the
    /// most bytes read, in the three encodings, and <paramref name="maxDepth"/> the deepest nesting (at most 128). 0 is
    /// the default of each, 16 MiB and 64 levels. What is beyond a limit is <see cref="ErrorKind.InvalidArgument"/>, as
    /// anything else that cannot be read. From 1.4.0 on.
    /// </summary>
    public static Item Decode(Encoding encoding, byte[] bytes, Naming? naming, nuint maxMessageSize, nuint maxDepth)
    {
        return Decode(encoding, bytes, naming, (maxMessageSize, maxDepth, 0));
    }

    /// <summary>
    /// Decodes an item within limits, the items it may have among them: <paramref name="maxMessageItems"/> counts each
    /// structure and each field, and 0 is its default, 262,144, or one for each 64 bytes of
    /// <paramref name="maxMessageSize"/> if that is more. From 1.6.0 on.
    /// </summary>
    public static Item Decode(
        Encoding encoding, byte[] bytes, Naming? naming, nuint maxMessageSize, nuint maxDepth, nuint maxMessageItems)
    {
        return Decode(encoding, bytes, naming, (maxMessageSize, maxDepth, maxMessageItems));
    }

    /// <summary>Without <paramref name="limits"/>, TTLV of any size.</summary>
    private static unsafe Item Decode(
        Encoding encoding, byte[] bytes, Naming? naming,
        (nuint MaxMessageSize, nuint MaxDepth, nuint MaxMessageItems)? limits)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        using var arena = new MarshalArena();
        var raw = arena.WriteBytes(bytes);
        nint outSlot = arena.AllocPointer();
        nint err = arena.AllocPointer();
        KmipReading* how = null;
        // The names are for text: none for TTLV, which is then of any size.
        if (limits is not null || (naming is not null && encoding != Encoding.Ttlv))
        {
            (nuint size, nuint depth, nuint items) = limits ?? default;
            how = (KmipReading*)arena.Alloc((nuint)sizeof(KmipReading));
            how->Size = (nuint)sizeof(KmipReading);
            how->Names = arena.WriteNaming(naming);
            how->MaxMessageSize = size;
            how->MaxDepth = depth;
            how->MaxMessageItems = items;
        }
        uint status = Native.kmip_item_decode((uint)encoding, raw.Data, raw.Len, (nint)how, outSlot, err);
        KmipException.Check(status, err);
        nint ptr = *(nint*)outSlot;
        try
        {
            return FromNative(ptr);
        }
        finally
        {
            Native.kmip_item_free(ptr);
        }
    }

    // ---- Native conversion -------------------------------------------------

    internal static Item TakeNative(nint ptr, string message)
    {
        if (ptr == 0)
        {
            throw KmipException.OfBinding(ErrorKind.InvalidArgument, message);
        }
        try
        {
            return FromNative(ptr);
        }
        finally
        {
            Native.kmip_item_free(ptr);
        }
    }

    internal unsafe nint ToNative()
    {
        using var arena = new MarshalArena();
        nint ptr = Type switch
        {
            ItemType.Structure => Native.kmip_item_structure(Tag),
            ItemType.Integer => Native.kmip_item_integer(Tag, (int)_value),
            ItemType.LongInteger => Native.kmip_item_long_integer(Tag, (long)_value),
            ItemType.BigInteger => MakeBytes(Native.kmip_item_big_integer, arena, (byte[])_value),
            ItemType.Enumeration => Native.kmip_item_enumeration(Tag, (uint)_value),
            ItemType.Boolean => Native.kmip_item_boolean(Tag, (bool)_value),
            ItemType.TextString => MakeText(Native.kmip_item_text, arena, "Item.Text"),
            ItemType.ByteString => MakeBytes(Native.kmip_item_bytes, arena, (byte[])_value),
            ItemType.DateTime => Native.kmip_item_date_time(Tag, (long)_value),
            ItemType.Interval => Native.kmip_item_interval(Tag, (uint)_value),
            ItemType.DateTimeExtended => Native.kmip_item_date_time_extended(Tag, (long)_value),
            ItemType.Identifier => MakeText(Native.kmip_item_identifier, arena, "Item.Identifier"),
            ItemType.Reference => MakeText(Native.kmip_item_reference, arena, "Item.Reference"),
            ItemType.NameReference => MakeText(Native.kmip_item_name_reference, arena, "Item.NameReference"),
            _ => throw KmipException.OfBinding(ErrorKind.InvalidArgument, $"unsupported ItemType 0x{Type:X2}"),
        };
        if (ptr == 0)
        {
            throw KmipException.OfBinding(ErrorKind.InvalidArgument, $"could not build native item for tag 0x{Tag:X6}");
        }
        if (IsStructure)
        {
            try
            {
                foreach (var child in (Item[])_value)
                {
                    nint childPtr = child.ToNative();
                    // kmip_item_add takes the child whatever it returns: freeing it here would free it twice.
                    if (!Native.kmip_item_add(ptr, childPtr))
                    {
                        throw KmipException.OfBinding(ErrorKind.InvalidArgument, "failed to add child to structure");
                    }
                }
            }
            catch
            {
                Native.kmip_item_free(ptr);
                throw;
            }
        }
        return ptr;
    }

    private nint MakeText(Func<uint, nint, nint> ctor, MarshalArena arena, string field)
    {
        string text = (string)_value;
        nint utf8 = arena.WriteUtf8(text, field);
        if (!text.Contains('\0'))
        {
            return ctor(Tag, utf8);
        }
        // C text would end there; an item that was read can have it.
        return Native.kmip_item_text_of(Tag, Type, utf8, (nuint)System.Text.Encoding.UTF8.GetByteCount(text));
    }

    private nint MakeBytes(Func<uint, nint, nuint, nint> ctor, MarshalArena arena, byte[] data)
    {
        var raw = arena.WriteBytes(data);
        return ctor(Tag, raw.Data, raw.Len);
    }

    internal static unsafe Item FromNative(nint ptr)
    {
        uint tag = Native.kmip_item_tag(ptr);
        uint type = Native.kmip_item_type(ptr);
        switch (type)
        {
            case ItemType.Structure:
            {
                int count = checked((int)Native.kmip_item_count(ptr));
                var children = new Item[count];
                for (int i = 0; i < count; i++)
                {
                    children[i] = FromNative(Native.kmip_item_at(ptr, (nuint)i));
                }
                return new Item(tag, type, children);
            }
            case ItemType.Integer:
            {
                int v = 0;
                Native.kmip_item_get_integer(ptr, (nint)(&v));
                return new Item(tag, type, v);
            }
            case ItemType.LongInteger:
            {
                long v = 0;
                Native.kmip_item_get_long_integer(ptr, (nint)(&v));
                return new Item(tag, type, v);
            }
            case ItemType.Enumeration:
            {
                uint v = 0;
                Native.kmip_item_get_enumeration(ptr, (nint)(&v));
                return new Item(tag, type, v);
            }
            case ItemType.Boolean:
            {
                byte v = 0;
                Native.kmip_item_get_boolean(ptr, (nint)(&v));
                return new Item(tag, type, v != 0);
            }
            case ItemType.DateTime:
            case ItemType.DateTimeExtended:
            {
                long v = 0;
                Native.kmip_item_get_date_time(ptr, (nint)(&v));
                return new Item(tag, type, v);
            }
            case ItemType.Interval:
            {
                uint v = 0;
                Native.kmip_item_get_interval(ptr, (nint)(&v));
                return new Item(tag, type, v);
            }
            case ItemType.TextString:
            case ItemType.Identifier:
            case ItemType.Reference:
            case ItemType.NameReference:
            {
                string s = NativeRead.BytesAsUtf8(Native.kmip_item_get_text(ptr)) ?? string.Empty;
                return new Item(tag, type, s);
            }
            case ItemType.ByteString:
            case ItemType.BigInteger:
            {
                byte[] b = NativeRead.Bytes(Native.kmip_item_get_bytes(ptr)) ?? Array.Empty<byte>();
                return new Item(tag, type, b);
            }
            default:
                throw KmipException.OfBinding(ErrorKind.Internal, $"unknown KMIP ItemType 0x{type:X2}");
        }
    }

    // ---- Equality & ToString (secrets redacted) ----------------------------

    public bool Equals(Item? other) =>
        other is not null && Tag == other.Tag && Type == other.Type && Show.Same(_value, other._value);

    public override bool Equals(object? obj) => obj is Item other && Equals(other);

    public override int GetHashCode() => Show.Hash(Tag, Type, _value);

    public override string ToString()
    {
        try
        {
            string desc = Describe().TrimEnd('\r', '\n');
            if (!IsStructure)
            {
                int colon = desc.IndexOf(": ", StringComparison.Ordinal);
                if (colon > 0)
                {
                    string head = desc[..colon];
                    string val = desc[(colon + 2)..];
                    if (TextValue is not null)
                    {
                        // A password is not shown: the library's own description hides it.
                        if (val == "(hidden)")
                        {
                            return $"Item({head}=<{TextValue.Length} characters>)";
                        }
                        return $"Item({head}=\"{Show.EscapeControl(TextValue)}\")";
                    }
                    return $"Item({head}={val})";
                }
            }
            return $"Item({desc.Replace("\n", "; ")})";
        }
        catch
        {
            return $"Item(0x{Tag:X6}, type=0x{Type:X2})";
        }
    }
}
