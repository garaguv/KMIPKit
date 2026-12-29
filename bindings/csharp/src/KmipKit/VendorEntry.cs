using System;
using System.Collections.Generic;
using System.Globalization;

namespace KmipKit;

/// <summary>
/// One tag, or one enumeration value, that a vendor's product adds to KMIP (<see cref="Kmip.VendorTags"/>,
/// <see cref="Kmip.VendorValues"/>).
/// </summary>
/// <param name="Value">The number of the tag, or of the value.</param>
/// <param name="Name">A name for people: <c>"Certificate Attributes"</c>.</param>
/// <param name="WireName">
/// The name the product uses in JSON and XML, or null if it is always written in hexadecimal, because the product's
/// name is one KMIP gives to something else.
/// </param>
/// <param name="ItemType">The type of a tag's value (<see cref="Spec.ItemType"/>); 0 for an enumeration value.</param>
/// <param name="Enumeration">The name of the enumeration in the specification; null for a tag.</param>
/// <param name="Tags">
/// The standard tags whose values are of that enumeration; empty for a tag, and for an enumeration of the vendor's own,
/// which has the name of its tag.
/// </param>
/// <param name="Since">The first version of the product known to have it; <c>0.0.0</c> if its file says none.</param>
/// <param name="Introduced">
/// Whether the product introduced it in <paramref name="Since"/>; if not, that is the oldest version checked.
/// </param>
/// <param name="Until">The last version that has it, or null while it is still there.</param>
public sealed record VendorEntry(
    uint Value,
    string Name,
    string? WireName,
    uint ItemType,
    string? Enumeration,
    IReadOnlyList<uint> Tags,
    string Since,
    bool Introduced,
    string? Until)
{
    internal static unsafe IReadOnlyList<VendorEntry> List(nuint count, Func<nuint, nint> at)
    {
        var entries = new List<VendorEntry>(checked((int)count));
        for (nuint i = 0; i < count; i++)
        {
            var e = *(KmipVendorEntry*)at(i);
            entries.Add(new VendorEntry(
                e.Value,
                NativeRead.Text(e.Name) ?? string.Empty,
                NativeRead.Text(e.WireName),
                e.ItemType,
                NativeRead.Text(e.Enumeration),
                NativeRead.UIntList(e.Tags) ?? [],
                NativeRead.Text(e.Since) ?? string.Empty,
                e.Introduced != 0,
                NativeRead.Text(e.Until)));
        }
        return entries.AsReadOnly();
    }
}
