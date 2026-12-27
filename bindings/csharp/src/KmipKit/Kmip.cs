#nullable enable

using System;
using System.Collections.Generic;

namespace KmipKit;

/// <summary>
/// Answer of a client to a single server-to-client message returned by <see cref="Kmip.Respond"/>.
/// </summary>
public sealed class Reply : IEquatable<Reply>
{
    private readonly byte[] _bytes;

    /// <summary>Creates a reply from TTLV bytes and the resulting <see cref="Spec.EndpointRole"/>.</summary>
    public Reply(byte[] bytes, uint role)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        _bytes = (byte[])bytes.Clone();
        Role = role;
    }

    /// <summary>A copy of the TTLV response message.</summary>
    public byte[] Bytes => (byte[])_bytes.Clone();

    /// <summary>The endpoint role after answering (<see cref="Spec.EndpointRole"/>).</summary>
    public uint Role { get; }

    /// <inheritdoc />
    public bool Equals(Reply? other) =>
        other is not null && Role == other.Role && Show.Same(_bytes, other._bytes);

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is Reply other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => Show.Hash(Role, _bytes);

    /// <inheritdoc />
    public override string ToString() => $"Reply[Bytes=<{_bytes.Length} bytes>, Role=0x{Role:X8}]";
}

/// <summary>
/// Static entry points for library loading, logging, KMIP specification metadata,
/// vendor registries, key extraction, and stateless server-to-client replies.
/// </summary>
public static class Kmip
{
    /// <summary>Explicitly loads <c>kmipkit_c</c> from <paramref name="path"/> (or default search order when null).</summary>
    public static void LoadLibrary(string? path = null) => Library.Load(path);

    /// <summary>Version of the loaded native <c>kmipkit_c</c> library (e.g., <c>"1.3.0"</c>).</summary>
    public static string LibraryVersion
    {
        get
        {
            Library.EnsureLoaded();
            return NativeRead.Text(Native.kmip_library_version()) ?? string.Empty;
        }
    }

    /// <summary>
    /// The file <c>kmipkit_c</c> was loaded from, to know which of several it was. Only its name when the system's
    /// loader or .NET's found it, since they do not say where. From 1.3.0 on.
    /// </summary>
    public static string LibraryPath => Library.LoadedFrom;

    /// <summary>
    /// The OpenSSL the native library runs with, as OpenSSL names itself (<c>"OpenSSL 3.5.4 30 Sep 2025"</c>):
    /// the system's or the one built into the library, read at run time. Whether a vulnerability of OpenSSL
    /// reaches the program is a question of this version.
    /// </summary>
    /// <exception cref="NotSupportedException">The library is older than kmipkit_c 1.1.0 and does not say.</exception>
    public static string OpenSslVersion
    {
        get
        {
            Library.EnsureLoaded();
            Library.Require("kmip_openssl_version", "kmipkit_c 1.1.0");
            return NativeRead.Text(Native.kmip_openssl_version()) ?? string.Empty;
        }
    }

    /// <summary>
    /// Whether OpenSSL's FIPS module is in use by the native library, and which: to write it in a log when a program
    /// starts, to refuse to start without it, or to show it to an auditor. It is about the OpenSSL of the library, not
    /// about the cryptography of .NET, and it is read each time. From 1.5.0 on.
    /// </summary>
    /// <exception cref="NotSupportedException">The library is older than kmipkit_c 1.5.0 and does not say.</exception>
    public static unsafe FipsState FipsState()
    {
        Library.EnsureLoaded();
        Library.Require("kmip_copy_fips_state", "kmipkit_c 1.5.0");
        bool byDefault = false, loaded = false;
        nint name = 0, version = 0;
        bool inUse = Native.kmip_copy_fips_state((nint)(&byDefault), (nint)(&loaded), (nint)(&name), (nint)(&version));
        return new FipsState(
            inUse, OpenSslVersion, byDefault, loaded, NativeRead.OwnedText(name), NativeRead.OwnedText(version));
    }

    /// <summary>Binary interface version of the loaded native library (must match <see cref="Abi.AbiVersion"/>).</summary>
    public static uint AbiVersion
    {
        get
        {
            Library.EnsureLoaded();
            return Native.kmip_abi_version();
        }
    }

    /// <summary>Whether the loaded native library was built with asynchronous pool support.</summary>
    public static bool HasAsync => Library.HasAsync;

    /// <summary>Whether the loaded native library was built with server probe support.</summary>
    public static bool HasProbe => Library.HasProbe;

    /// <summary>Enables native library logging at <paramref name="level"/> and forwards lines to <paramref name="sink"/>.</summary>
    public static void EnableLogging(LogLevel level, LogSink? sink = null) => Logs.Enable(level, sink);

    /// <summary>Disables native library logging.</summary>
    public static void DisableLogging() => Logs.Disable();

    /// <summary>The current native library log level.</summary>
    public static LogLevel LoggingLevel => Logs.CurrentLevel();

    /// <summary>Name of a C ABI status code (e.g., <c>"SERVER"</c>).</summary>
    public static string? StatusName(uint status)
    {
        Library.EnsureLoaded();
        return NativeRead.Text(Native.kmip_status_name(status));
    }

    /// <summary>Specification name of a KMIP tag (e.g., <c>"Unique Identifier"</c>), or null.</summary>
    public static string? TagName(uint tag)
    {
        Library.EnsureLoaded();
        return NativeRead.Text(Native.kmip_tag_name(tag));
    }

    /// <summary>Specification name of an enumeration value or mask bit for <paramref name="tag"/>, or null.</summary>
    public static string? ValueName(uint tag, uint value)
    {
        Library.EnsureLoaded();
        return NativeRead.Text(Native.kmip_value_name(tag, value));
    }

    /// <summary>Describes the bits of a mask joined by <c>" | "</c>, or null if <paramref name="tag"/> is not a mask.</summary>
    public static string? MaskDescribe(uint tag, uint bits)
    {
        Library.EnsureLoaded();
        return NativeRead.OwnedText(Native.kmip_mask_describe(tag, bits));
    }

    /// <summary>Whether <paramref name="tag"/> is defined in KMIP <paramref name="version"/>.</summary>
    public static bool TagInVersion(uint tag, KmipVersion version)
    {
        Library.EnsureLoaded();
        return Native.kmip_tag_in_version(tag, (uint)version);
    }

    /// <summary>Canonical product name of a known vendor (e.g., <c>"Cosmian KMS"</c> for <c>"cosmian"</c>), or null.</summary>
    public static string? VendorProduct(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        return NativeRead.Text(Native.kmip_vendor_product(arena.WriteText(name, nameof(name))));
    }

    /// <summary>
    /// Loads what a vendor's product adds to KMIP from the file <paramref name="path"/>, a <c>vendor.yaml</c>
    /// (vendors/README.md in the repository), for the rest of the program: for a product the library does not have.
    /// From then on the name it gives goes wherever the library takes one (<see cref="Vendor"/>,
    /// <see cref="Naming.WithVendor"/>, <see cref="VendorTag"/>). The same table loaded again is the one loaded first.
    /// Its <c>attributes</c> are checked and not kept: a vendor attribute is asked for with its two texts. Safe from
    /// any thread. From 1.5.0 on.
    /// </summary>
    /// <exception cref="KmipException">
    /// Of kind <see cref="ErrorKind.InvalidArgument"/>, whose message says the line and the key: the file is not in the
    /// format, uses a number or a name KMIP does not leave to vendors, says something else than the table the library
    /// has of that product, or the program has loaded 256.
    /// </exception>
    public static string LoadVendor(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return LoadedVendor(path, nameof(path), Native.kmip_vendor_load_file);
    }

    /// <summary>
    /// Loads what a vendor's product adds to KMIP from the text of a <c>vendor.yaml</c>, as <see cref="LoadVendor"/>
    /// does from a file. From 1.5.0 on.
    /// </summary>
    /// <exception cref="KmipException">Of kind <see cref="ErrorKind.InvalidArgument"/>: the text is refused.</exception>
    public static string LoadVendorText(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return LoadedVendor(text, nameof(text), Native.kmip_vendor_load_text);
    }

    private static unsafe string LoadedVendor(string given, string what, Func<nint, nint, nint, uint> load)
    {
        using var arena = new MarshalArena();
        nint product = arena.AllocPointer();
        nint error = arena.AllocPointer();
        KmipException.Check(load(arena.WriteText(given, what), product, error), error);
        return NativeRead.Text(*(nint*)product)!;
    }

    /// <summary>All products the library has the tables of: those built into it, then those loaded.</summary>
    public static IReadOnlyList<string> VendorProducts()
    {
        Library.EnsureLoaded();
        nuint count = Native.kmip_vendor_product_count();
        var list = new List<string>(checked((int)count));
        for (nuint i = 0; i < count; i++)
        {
            string? name = NativeRead.Text(Native.kmip_vendor_product_at(i));
            if (name is not null) list.Add(name);
        }
        return list.AsReadOnly();
    }

    /// <summary>Every tag a vendor's product adds to KMIP; empty if the product is unknown. From 1.4.0 on.</summary>
    /// <exception cref="NotSupportedException">The kmipkit_c library is older than 1.4.0.</exception>
    public static IReadOnlyList<VendorEntry> VendorTags(string product)
    {
        ArgumentNullException.ThrowIfNull(product);
        Library.Require("kmip_vendor_tag_at", "kmipkit_c 1.4.0");
        using var arena = new MarshalArena();
        nint name = arena.WriteText(product, nameof(product));
        return VendorEntry.List(Native.kmip_vendor_tag_count(name), i => Native.kmip_vendor_tag_at(name, i));
    }

    /// <summary>
    /// Every value a vendor's product adds to the enumerations of KMIP; empty if the product is unknown. From 1.4.0 on.
    /// </summary>
    /// <exception cref="NotSupportedException">The kmipkit_c library is older than 1.4.0.</exception>
    public static IReadOnlyList<VendorEntry> VendorValues(string product)
    {
        ArgumentNullException.ThrowIfNull(product);
        Library.Require("kmip_vendor_value_at", "kmipkit_c 1.4.0");
        using var arena = new MarshalArena();
        nint name = arena.WriteText(product, nameof(product));
        return VendorEntry.List(Native.kmip_vendor_value_count(name), i => Native.kmip_vendor_value_at(name, i));
    }

    /// <summary>Numeric tag of a vendor extension by product and wire name, or 0 if unknown.</summary>
    public static uint VendorTag(string product, string name)
    {
        ArgumentNullException.ThrowIfNull(product);
        ArgumentNullException.ThrowIfNull(name);
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        return Native.kmip_vendor_tag(arena.WriteText(product, nameof(product)), arena.WriteText(name, nameof(name)));
    }

    /// <summary>Numeric enumeration value added by a vendor to <paramref name="tag"/>, or 0 if unknown.</summary>
    public static uint VendorValue(string product, uint tag, string name)
    {
        ArgumentNullException.ThrowIfNull(product);
        ArgumentNullException.ThrowIfNull(name);
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        return Native.kmip_vendor_value(arena.WriteText(product, nameof(product)), tag, arena.WriteText(name, nameof(name)));
    }

    /// <summary>Extracts raw key/secret bytes from an unwrapped KMIP managed object returned in <paramref name="version"/>.</summary>
    public static unsafe byte[] ObjectKeyBytes(Item managedObject, KmipVersion version)
    {
        ArgumentNullException.ThrowIfNull(managedObject);
        Library.EnsureLoaded();
        nint itemPtr = managedObject.ToNative();
        try
        {
            using var arena = new MarshalArena();
            KmipBuffer* buffer = arena.AllocBuffer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_object_key_bytes(itemPtr, (uint)version, (nint)buffer, errPtr);
            try
            {
                KmipException.Check(status, errPtr);
                return NativeRead.Buffer(buffer) ?? Array.Empty<byte>();
            }
            finally
            {
                NativeRead.WipeBuffer(buffer);
                Native.kmip_buffer_free((nint)buffer);
            }
        }
        finally
        {
            Native.kmip_item_free(itemPtr);
        }
    }

    /// <summary>Answers a single raw TTLV server-to-client request message using <paramref name="handler"/>.</summary>
    /// <param name="handler">What to answer.</param>
    /// <param name="request">The message, in TTLV.</param>
    /// <param name="timeStamp">
    /// The Time Stamp of the response, to the second; null is now. This and the two limits are from 1.5.0 on: given to
    /// an older kmipkit_c they are a <see cref="NotSupportedException"/>.
    /// </param>
    /// <param name="maxMessageSize">
    /// The largest request read, in bytes; 0: 16 MiB. One over a limit is answered with an Invalid Message failure.
    /// </param>
    /// <param name="maxDepth">The deepest nesting read; 0: 64 levels.</param>
    public static unsafe Reply Respond(
        Handler handler, byte[] request, DateTimeOffset? timeStamp = null, nuint maxMessageSize = 0, nuint maxDepth = 0)
    {
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(request);
        bool plain = timeStamp is null && maxMessageSize == 0 && maxDepth == 0;
        if (!plain)
        {
            Library.Require("kmip_respond_with", "kmipkit_c 1.5.0");
        }
        Library.EnsureLoaded();
        return handler.WithNative((arena, handlerPtr) =>
        {
            var rawReq = arena.WriteBytes(request);
            KmipBuffer* replyBuf = arena.AllocBuffer();
            nint rolePtr = arena.Alloc((nuint)sizeof(uint));
            nint errPtr = arena.AllocPointer();
            long time = timeStamp?.ToUnixTimeSeconds() ?? 0;
            uint status = plain
                ? Native.kmip_respond(handlerPtr, rawReq, (nint)replyBuf, rolePtr, errPtr)
                : Native.kmip_respond_with(
                    handlerPtr, rawReq, timeStamp is null ? 0 : (nint)(&time), maxMessageSize, maxDepth, (nint)replyBuf,
                    rolePtr, errPtr);
            try
            {
                KmipException.Check(status, errPtr);
                return new Reply(NativeRead.Buffer(replyBuf) ?? Array.Empty<byte>(), *(uint*)rolePtr);
            }
            finally
            {
                Native.kmip_buffer_free((nint)replyBuf);
            }
        });
    }

    /// <summary>
    /// The size in bytes, header included, of the TTLV message that starts with <paramref name="header"/>, its first
    /// 8 bytes or more: for an <see cref="ITransport"/> that reads its messages from a stream. Throws
    /// <see cref="KmipException"/> if they do not start a KMIP message, or it is larger than
    /// <paramref name="maxMessageSize"/> (0: 16 MiB). From 1.4.0 on: with an older kmipkit_c it is a
    /// <see cref="NotSupportedException"/>.
    /// </summary>
    public static unsafe long MessageLength(byte[] header, long maxMessageSize = 0)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentOutOfRangeException.ThrowIfNegative(maxMessageSize);
        Library.Require("kmip_message_length", "kmipkit_c 1.4.0");
        nuint length = 0;
        nint error = 0;
        fixed (byte* at = header)
        {
            KmipException.Check(
                Native.kmip_message_length(
                    (nint)at, (nuint)header.Length, (nuint)maxMessageSize, (nint)(&length), (nint)(&error)),
                (nint)(&error));
        }
        return (long)length;
    }
}
