#nullable enable

using System;

namespace KmipKit;

/// <summary>The format of a tape (<see cref="Tape"/>): which <em>Application Namespace</em> its key is in, and how long
/// its KAD can be. From 1.6.0 on.</summary>
public enum TapeFormat : uint
{
    /// <summary><c>LIBRARY-LTO</c>: any format. The profile gives it no limits.</summary>
    Lto = Abi.TapeFormatLto,
    /// <summary><c>LIBRARY-LTO4</c>: at most 32 unauthenticated and 12 authenticated bytes.</summary>
    Lto4 = Abi.TapeFormatLto4,
    /// <summary><c>LIBRARY-LTO5</c>: at most 32 unauthenticated and 60 authenticated bytes.</summary>
    Lto5 = Abi.TapeFormatLto5,
    /// <summary><c>LIBRARY-LTO6</c>: at most 32 unauthenticated and 60 authenticated bytes.</summary>
    Lto6 = Abi.TapeFormatLto6,
    /// <summary><c>LIBRARY-LTO7</c>. The profile gives it no limits.</summary>
    Lto7 = Abi.TapeFormatLto7,
}

/// <summary>
/// The attributes of the keys of tapes, as the <em>Tape Library Client</em> profile of KMIP writes them
/// (<c>kmip_tape_*</c> in C): the barcode of a tape in an <em>Alternative Name</em>, and its <em>Key Associated
/// Data</em> (KAD), the bytes by which its key is found, in an <em>Application Specific Information</em>.
/// </summary>
/// <remarks>
/// Nothing here asks the KMS: the program adds the attributes to the request it sends. docs/tape.md says what is left to
/// the program. From 1.6.0 on.
/// </remarks>
public static unsafe class Tape
{
    /// <summary>
    /// The key identifier of a tape: its KAD as a text, two hexadecimal digits in upper case for each byte, first those
    /// of the unauthenticated KAD and then those of the authenticated one. It is the <em>Application Data</em> of the
    /// key.
    /// </summary>
    /// <remarks>
    /// Give each KAD with the length it has on the tape, not filled up to its maximum: other bytes are another key. One
    /// of the two can be empty. A KAD longer than the format allows, and both empty, throw <see cref="KmipException"/>
    /// of kind <see cref="ErrorKind.InvalidArgument"/>.
    /// </remarks>
    public static string KeyIdentifier(TapeFormat format, byte[] unauthenticatedKad, byte[] authenticatedKad)
    {
        ArgumentNullException.ThrowIfNull(unauthenticatedKad);
        ArgumentNullException.ThrowIfNull(authenticatedKad);
        using var arena = new MarshalArena();
        nint outPtr = arena.AllocPointer(), error = arena.AllocPointer();
        fixed (byte* u = unauthenticatedKad, a = authenticatedKad)
        {
            KmipException.Check(
                Native.kmip_tape_key_identifier((uint)format, (nint)u, (nuint)unauthenticatedKad.Length, (nint)a,
                    (nuint)authenticatedKad.Length, outPtr, error),
                error);
        }
        return NativeRead.OwnedText(*(nint*)outPtr)!;
    }

    /// <summary>
    /// The attributes that the <em>Create</em>, or the <em>Register</em>, of the key of a tape needs: the
    /// <em>Alternative Name</em> with the <paramref name="barcode"/>, and that of <see cref="AttributesToLocate"/>. The
    /// program adds the rest to the list: the algorithm, the length, the usage, and a name if it wants one.
    /// </summary>
    /// <remarks>What <see cref="KeyIdentifier"/> refuses, and an empty barcode, throw <see cref="KmipException"/> of
    /// kind <see cref="ErrorKind.InvalidArgument"/>.</remarks>
    public static Attributes AttributesToCreate(
        TapeFormat format, byte[] unauthenticatedKad, byte[] authenticatedKad, string barcode)
    {
        ArgumentNullException.ThrowIfNull(unauthenticatedKad);
        ArgumentNullException.ThrowIfNull(authenticatedKad);
        ArgumentNullException.ThrowIfNull(barcode);
        using var arena = new MarshalArena();
        nint text = arena.WriteText(barcode, "barcode");
        fixed (byte* u = unauthenticatedKad, a = authenticatedKad)
        {
            nint up = (nint)u, ap = (nint)a;
            return Added(arena, (list, error) => Native.kmip_tape_attributes_to_create((uint)format, up,
                (nuint)unauthenticatedKad.Length, ap, (nuint)authenticatedKad.Length, text, list, error));
        }
    }

    /// <summary>
    /// The attributes that the <em>Locate</em> of the key of a tape needs: only the <em>Application Specific
    /// Information</em>. The barcode is not one of them: the profile forbids to look for the key by it, since two keys
    /// can have the same.
    /// </summary>
    /// <remarks>What <see cref="KeyIdentifier"/> refuses throws <see cref="KmipException"/> of kind
    /// <see cref="ErrorKind.InvalidArgument"/>.</remarks>
    public static Attributes AttributesToLocate(TapeFormat format, byte[] unauthenticatedKad, byte[] authenticatedKad)
    {
        ArgumentNullException.ThrowIfNull(unauthenticatedKad);
        ArgumentNullException.ThrowIfNull(authenticatedKad);
        using var arena = new MarshalArena();
        fixed (byte* u = unauthenticatedKad, a = authenticatedKad)
        {
            nint up = (nint)u, ap = (nint)a;
            return Added(arena, (list, error) => Native.kmip_tape_attributes_to_locate((uint)format, up,
                (nuint)unauthenticatedKad.Length, ap, (nuint)authenticatedKad.Length, list, error));
        }
    }

    private static Attributes Added(MarshalArena arena, Func<nint, nint, uint> add)
    {
        nint error = arena.AllocPointer(), list = Native.kmip_attributes_new();
        try
        {
            KmipException.Check(add(list, error), error);
            return Attributes.FromNative(list);
        }
        finally
        {
            Native.kmip_attributes_free(list);
        }
    }
}
