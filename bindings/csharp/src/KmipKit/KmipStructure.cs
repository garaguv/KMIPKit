#nullable enable

using System;
using System.Diagnostics.CodeAnalysis;
using System.Linq;

namespace KmipKit;

/// <summary>
/// What the classes of <c>KmipKit.Types</c> do, and <see cref="CryptographicParameters"/>: a structure of
/// KMIP by its fields, which becomes the <see cref="Item"/> of a request (<see cref="ToItem"/>) and is read
/// from the one of a response (<c>Of</c>).
/// </summary>
/// <remarks>
/// <para>The library writes and reads the items, as it does in Rust. Messages and headers use the version
/// in the header. A request sends other structures in its connection's version and fails before anything
/// leaves if that version lacks a field it uses. A value of an enumeration the library does not
/// know is its number, read and written. A field the class has no place for, or a required one that is
/// absent, is a <see cref="KmipException"/> that names it: nothing an item says is lost without a word, and
/// the item can still be read by tag.</para>
/// <para><see cref="ToString"/> says how many bytes there are and not which, and that there is a password
/// and not what it is. Two are equal if they are of one class and their properties are: do not change one
/// that is a key of a dictionary. A property is what was given to it, not a copy. Not safe to change from several
/// threads at once.</para>
/// </remarks>
public abstract class KmipStructure
{
    private protected KmipStructure()
    {
    }

    /// <summary>Its number (<c>KMIP_TYPE_*</c>).</summary>
    private protected abstract uint StructureType { get; }

    private protected abstract nuint NativeSize { get; }

    /// <summary>Its properties: what each is, and how it is shown.</summary>
    private protected abstract (string Name, object? Value, object? Shown)[] Fields { get; }

    private protected abstract void WriteFields(MarshalArena arena, nint pointer);

    private protected abstract void ReadFields(nint pointer);

    /// <summary>What it has as the item a request, a list of attributes or another item takes.</summary>
    /// <exception cref="KmipException">A required property is unset, or they cannot go together.</exception>
    public unsafe Item ToItem()
    {
        using var arena = new MarshalArena();
        nint made = arena.AllocPointer();
        nint error = arena.AllocPointer();
        KmipException.Check(Native.kmip_type_to_item(StructureType, Write(arena), made, error), error);
        return Item.TakeNative(*(nint*)made, $"invalid {GetType().Name}");
    }

    /// <summary>
    /// <see cref="ToItem"/>, where an <see cref="Item"/> is asked for: a request, a shortcut, an attribute. Null for
    /// null. From 2.0.0 on.
    /// </summary>
    /// <exception cref="KmipException">As <see cref="ToItem"/>.</exception>
    [return: NotNullIfNotNull(nameof(structure))]
    public static implicit operator Item?(KmipStructure? structure) => structure?.ToItem();

    /// <summary>The structure of C, in memory of <paramref name="arena"/>.</summary>
    internal unsafe nint Write(MarshalArena arena)
    {
        nint pointer = arena.Alloc(NativeSize);
        *(nuint*)pointer = NativeSize;
        WriteFields(arena, pointer);
        return pointer;
    }

    /// <summary>Reads the structure of C the library filled.</summary>
    internal void Fill(nint pointer) => ReadFields(pointer);

    /// <summary>Fills <paramref name="empty"/> with what an item says.</summary>
    private protected static unsafe T Read<T>(T empty, Item item) where T : KmipStructure
    {
        ArgumentNullException.ThrowIfNull(item);
        using var arena = new MarshalArena();
        nint pointer = arena.Alloc(empty.NativeSize);
        *(nuint*)pointer = empty.NativeSize;
        nint error = arena.AllocPointer();
        KmipException.Check(
            Native.kmip_type_from_item(empty.StructureType, arena.WriteItem(item), pointer, error), error);
        try
        {
            empty.Fill(pointer);
        }
        finally
        {
            Native.kmip_type_free(empty.StructureType, pointer);
        }
        return empty;
    }

    /// <summary>An enumeration as it is shown: none if it is 0.</summary>
    private protected static object? Number(uint value) => value == 0 ? null : value;

    /// <summary>A number whose 0 says something: one that is not given is refused.</summary>
    private protected static T Said<T>(T? value, string field) where T : struct =>
        value ?? throw KmipException.OfBinding(ErrorKind.InvalidArgument, $"{field}: is required");

    /// <summary>A secret as it is shown.</summary>
    private protected static object? Secret(object? value) => value is null ? null : Hidden.Instance;

    /// <summary>The properties that are set: of bytes, how many; of a password, that there is one.</summary>
    public override string ToString() => Show.Structure(
        GetType().Name,
        Fields.Where(field => field.Shown is byte[] or not System.Collections.ICollection { Count: 0 })
            .SelectMany(field => new[] { field.Name, field.Shown })
            .ToArray());

    /// <inheritdoc />
    public override bool Equals(object? obj) =>
        obj is KmipStructure other && other.GetType() == GetType()
        && Fields.Zip(other.Fields).All(pair => Show.Same(pair.First.Value, pair.Second.Value));

    /// <inheritdoc />
    public override int GetHashCode() => Show.Hash(Fields.Select(field => field.Value).ToArray());

    private sealed class Hidden
    {
        internal static readonly Hidden Instance = new();

        public override string ToString() => "<redacted>";
    }
}
