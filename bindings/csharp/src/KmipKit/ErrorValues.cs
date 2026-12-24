using System;
using System.Collections.Generic;

namespace KmipKit;

/// <summary>
/// What an error knows as values, apart from its text (<see cref="KmipException.Values"/>). What is not of the failure
/// is null, empty or 0.
/// </summary>
/// <param name="RequestedIdentifier">The answer is about another object: the identifier the request named.</param>
/// <param name="AnsweredIdentifier">The identifier that answer carries.</param>
/// <param name="UnreadableAttributes">The tags of the attributes of the answer that are not as KMIP defines them.</param>
/// <param name="ServerVersions">No version of KMIP in common: those the server offered, as <c>"1.4"</c>.</param>
/// <param name="Waited">Every connection of the pool was in use: how long the call waited.</param>
/// <param name="VendorItem">
/// The version of the vendor's product lacks something of the request: the name of the tag or value.
/// </param>
/// <param name="Product">That product.</param>
/// <param name="ProductVersion">Its version: <c>"5.30.0"</c>.</param>
/// <param name="ProfileFile">A profile was refused: its file, if it was read from one.</param>
/// <param name="ProfileLine">The line, from 1; 0 when it is about the whole profile.</param>
/// <param name="ProfileColumn">The column, from 1; 0 with no line.</param>
/// <param name="ProfileKey">The key the problem is in: <c>"settings[2].value"</c>.</param>
public sealed record ErrorValues(
    string? RequestedIdentifier,
    string? AnsweredIdentifier,
    IReadOnlyList<uint> UnreadableAttributes,
    IReadOnlyList<string> ServerVersions,
    TimeSpan? Waited,
    string? VendorItem,
    string? Product,
    string? ProductVersion,
    string? ProfileFile,
    int ProfileLine,
    int ProfileColumn,
    string? ProfileKey)
{
    /// <summary>A copy of the values the error has, or null: also with a library older than 1.4.0.</summary>
    internal static unsafe ErrorValues? Of(nint error)
    {
        nint pointer = Library.Has("kmip_error_get_values") ? Native.kmip_error_get_values(error) : 0;
        if (pointer == 0)
        {
            return null;
        }
        var v = *(KmipErrorValues*)pointer;
        return new ErrorValues(
            NativeRead.Text(v.RequestedIdentifier),
            NativeRead.Text(v.AnsweredIdentifier),
            NativeRead.UIntList(v.UnreadableAttributes) ?? [],
            NativeRead.Texts(v.ServerVersions) ?? [],
            v.WaitedMs < 0 ? null : TimeSpan.FromMilliseconds(v.WaitedMs),
            NativeRead.Text(v.VendorItem),
            NativeRead.Text(v.Product),
            NativeRead.Text(v.ProductVersion),
            NativeRead.Text(v.ProfileFile),
            (int)v.ProfileLine,
            (int)v.ProfileColumn,
            NativeRead.Text(v.ProfileKey));
    }
}
