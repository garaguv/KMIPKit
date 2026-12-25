#nullable enable

using System;
using System.Linq;

namespace KmipKit;

/// <summary>
/// What the classes of <c>KmipKit.Types</c> do, and <see cref="CryptographicParameters"/>: a structure of
/// KMIP by its fields, which becomes the <see cref="Item"/> of a request (<see cref="ToItem"/>) and is read
/// from the one of a response (<c>Of</c>).
/// </summary>
/// <remarks>
/// <para>The library writes and reads the items, as it does in Rust. No version of KMIP is asked for: a
/// request sends the structure as the version of its connection writes it, and fails, before anything
/// leaves, if that version does not have something it says. A value of an enumeration the library does not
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
    /// <exception cref="NotSupportedException">The kmipkit_c library is older than 1.4.0; <see
    /// cref="CryptographicParameters"/> does with 1.0.0.</exception>
    public unsafe Item ToItem()
    {
        using var arena = new MarshalArena();
        if (this is CryptographicParameters && !Library.Has("kmip_type_to_item"))
        {
            return Item.TakeNative(
                Native.kmip_item_cryptographic_parameters(Write(arena)), "invalid CryptographicParameters");
        }
        Library.Require("kmip_type_to_item", "kmipkit_c 1.4.0");
        nint made = arena.AllocPointer();
        nint error = arena.AllocPointer();
        KmipException.Check(Native.kmip_type_to_item(StructureType, Write(arena), made, error), error);
        return Item.TakeNative(*(nint*)made, $"invalid {GetType().Name}");
    }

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
        Library.Require("kmip_type_from_item", "kmipkit_c 1.4.0");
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

    /// <summary>A password as it is shown.</summary>
    private protected static object? Secret(string? value) => value is null ? null : Hidden.Instance;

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
