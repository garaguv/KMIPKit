#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace KmipKit;

/// <summary>
/// Owns all temporary native memory allocated for a single C ABI call.
/// Every allocation is overwritten with zeros via <see cref="CryptographicOperations.ZeroMemory"/>
/// before being freed in <see cref="Dispose"/>. The length of a list is read once: another thread may change it.
/// </summary>
internal sealed unsafe class MarshalArena : IDisposable
{
    /// <summary>UTF-8 that replaces nothing: another text could name another object.</summary>
    internal static readonly System.Text.UTF8Encoding Strict = new(false, throwOnInvalidBytes: true);

    private readonly List<(nint Ptr, nuint Size)> _blocks = new();
    private readonly List<nint> _items = new();
    private readonly List<nint> _attributes = new();
    private bool _disposed;

    internal nint Alloc(nuint size)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        nuint actual = size == 0 ? 1 : size;
        void* ptr = NativeMemory.AllocZeroed(actual);
        _blocks.Add(((nint)ptr, actual));
        return (nint)ptr;
    }

    /// <summary>Room for <paramref name="count"/> values, whose size in bytes may be more than an int.</summary>
    internal T* AllocArray<T>(int count) where T : unmanaged =>
        (T*)Alloc(checked((nuint)count * (nuint)sizeof(T)));

    internal nint AllocPointer() => Alloc((nuint)sizeof(nint));

    internal nint WriteText(string? text, string field)
    {
        if (text is null)
        {
            return 0;
        }
        if (text.IndexOf('\0') >= 0)
        {
            throw KmipException.OfBinding(
                ErrorKind.InvalidArgument,
                $"{field}: contains a NUL byte, which C strings cannot carry");
        }
        return WriteUtf8(text, field);
    }

    /// <summary>The same for a function that takes the length too: a NUL is one character more.</summary>
    internal nint WriteUtf8(string text, string field)
    {
        try
        {
            return WriteTextUnchecked(text, Strict);
        }
        catch (System.Text.EncoderFallbackException)
        {
            // Not as the inner one, which says which characters they are.
            throw KmipException.OfBinding(
                ErrorKind.InvalidArgument,
                $"{field}: contains half of a surrogate pair, which is no character");
        }
    }

    /// <summary>A text only to be read by people: what cannot be written in it is replaced.</summary>
    internal nint WriteMessage(string text)
    {
        string safe = text.IndexOf('\0') >= 0 ? text.Replace('\0', (char)0xFFFD) : text;
        return WriteTextUnchecked(safe, System.Text.Encoding.UTF8);
    }

    private nint WriteTextUnchecked(string text, System.Text.Encoding utf8)
    {
        int byteCount = utf8.GetByteCount(text);
        nint ptr = Alloc((nuint)(byteCount + 1));
        if (byteCount > 0)
        {
            utf8.GetBytes(text, new Span<byte>((void*)ptr, byteCount));
        }
        ((byte*)ptr)[byteCount] = 0;
        return ptr;
    }

    internal KmipBytes WriteBytes(byte[]? data)
    {
        if (data is null)
        {
            return default;
        }
        nint ptr = Alloc((nuint)data.Length);
        if (data.Length > 0)
        {
            data.AsSpan().CopyTo(new Span<byte>((void*)ptr, data.Length));
        }
        return new KmipBytes { Data = ptr, Len = (nuint)data.Length };
    }

    internal KmipBytesList WriteBytesList(IReadOnlyList<byte[]>? list, string field)
    {
        if (list is null)
        {
            return default;
        }
        int count = list.Count;
        if (count == 0)
        {
            return new KmipBytesList { Items = Alloc(1), Count = 0 };
        }
        var arr = AllocArray<KmipBytes>(count);
        for (int i = 0; i < count; i++)
        {
            arr[i] = WriteBytes(list[i] ?? throw NullIn(field));
        }
        return new KmipBytesList { Items = (nint)arr, Count = (nuint)count };
    }

    /// <summary>A null in a list: sent as an empty value, the server would take it for one.</summary>
    private static KmipException NullIn(string field) =>
        KmipException.OfBinding(ErrorKind.InvalidArgument, $"{field}: null in the list");

    internal KmipTextList WriteTexts(IReadOnlyList<string>? list, string field)
    {
        if (list is null)
        {
            return default;
        }
        int count = list.Count;
        if (count == 0)
        {
            return new KmipTextList { Items = Alloc(1), Count = 0 };
        }
        var arr = AllocArray<nint>(count);
        for (int i = 0; i < count; i++)
        {
            arr[i] = WriteText(list[i] ?? throw NullIn(field), field);
        }
        return new KmipTextList { Items = (nint)arr, Count = (nuint)count };
    }

    internal KmipU32List WriteUIntList(IReadOnlyList<uint>? list)
    {
        if (list is null)
        {
            return default;
        }
        int count = list.Count;
        if (count == 0)
        {
            return new KmipU32List { Items = Alloc(1), Count = 0 };
        }
        var arr = AllocArray<uint>(count);
        for (int i = 0; i < count; i++)
        {
            arr[i] = list[i];
        }
        return new KmipU32List { Items = (nint)arr, Count = (nuint)count };
    }

    internal KmipId WriteId(Id? id, string field)
    {
        if (id is null)
        {
            return default;
        }
        return new KmipId
        {
            Kind = (uint)id.Kind,
            Text = id.Text is null ? 0 : WriteText(id.Text, field),
            Number = id.Number,
        };
    }

    /// <summary>The C identifier of <paramref name="id"/>, for the functions that are not requests.</summary>
    internal nint IdPointer(Id id, string field)
    {
        var pointer = AllocArray<KmipId>(1);
        *pointer = WriteId(id, field);
        return (nint)pointer;
    }

    internal KmipIdList WriteIds(IReadOnlyList<Id>? list, string field)
    {
        if (list is null)
        {
            return default;
        }
        int count = list.Count;
        if (count == 0)
        {
            return new KmipIdList { Items = Alloc(1), Count = 0 };
        }
        var arr = AllocArray<KmipId>(count);
        for (int i = 0; i < count; i++)
        {
            var entry = list[i] ?? throw KmipException.OfBinding(ErrorKind.InvalidArgument, $"{field}: null id in list");
            arr[i] = WriteId(entry, field);
        }
        return new KmipIdList { Items = (nint)arr, Count = (nuint)count };
    }

    internal KmipData WriteData(OperationData? data)
    {
        if (data is null)
        {
            return default;
        }
        var bytes = WriteBytes(data.Own);
        return new KmipData
        {
            Kind = (uint)data.Kind,
            Data = bytes.Data,
            Len = bytes.Len,
            Number = data.Number,
        };
    }

    internal nint WriteItem(Item? item)
    {
        if (item is null)
        {
            return 0;
        }
        nint ptr = item.ToNative();
        _items.Add(ptr);
        return ptr;
    }

    internal KmipItemList WriteMessageExtensions(IReadOnlyList<Types.MessageExtension> extensions) =>
        WriteItems(extensions.Select(each => each.ToItem()).ToList());

    internal KmipItemList WriteItems(IReadOnlyList<Item>? list)
    {
        if (list is null)
        {
            return default;
        }
        int count = list.Count;
        if (count == 0)
        {
            return new KmipItemList { Items = Alloc(1), Count = 0 };
        }
        var arr = AllocArray<nint>(count);
        for (int i = 0; i < count; i++)
        {
            var entry = list[i] ?? throw KmipException.OfBinding(ErrorKind.InvalidArgument, "null item in list");
            arr[i] = WriteItem(entry);
        }
        return new KmipItemList { Items = (nint)arr, Count = (nuint)count };
    }

    internal nint WriteStructure(KmipStructure? structure) => structure is null ? 0 : structure.Write(this);

    internal KmipItemList WriteStructures(IReadOnlyList<KmipStructure>? list, string field)
    {
        if (list is null)
        {
            return default;
        }
        int count = list.Count;
        var arr = AllocArray<nint>(count);
        for (int i = 0; i < count; i++)
        {
            var entry = list[i] ?? throw KmipException.OfBinding(ErrorKind.InvalidArgument, $"{field}: null in the list");
            arr[i] = WriteStructure(entry);
        }
        return new KmipItemList { Items = (nint)arr, Count = (nuint)count };
    }

    internal nint WriteAttributes(Attributes? attributes)
    {
        if (attributes is null)
        {
            return 0;
        }
        nint ptr = attributes.ToNative();
        _attributes.Add(ptr);
        return ptr;
    }

    internal nint WriteOptionalInt(int? value)
    {
        if (!value.HasValue)
        {
            return 0;
        }
        var ptr = (int*)Alloc((nuint)sizeof(int));
        *ptr = value.Value;
        return (nint)ptr;
    }

    internal nint WriteOptionalUInt(uint? value)
    {
        if (!value.HasValue)
        {
            return 0;
        }
        var ptr = (uint*)Alloc((nuint)sizeof(uint));
        *ptr = value.Value;
        return (nint)ptr;
    }

    internal nint WriteOptionalLong(long? value)
    {
        if (!value.HasValue)
        {
            return 0;
        }
        var ptr = (long*)Alloc((nuint)sizeof(long));
        *ptr = value.Value;
        return (nint)ptr;
    }

    internal nint WriteOptionalBool(bool? value)
    {
        if (!value.HasValue)
        {
            return 0;
        }
        var ptr = (byte*)Alloc(1);
        *ptr = value.Value ? (byte)1 : (byte)0;
        return (nint)ptr;
    }

    internal KmipVendor WriteVendor(Vendor vendor, string field)
    {
        return new KmipVendor
        {
            Size = (nuint)sizeof(KmipVendor),
            Product = WriteText(vendor.Product, $"{field}.Product"),
            Versioned = vendor.Versioned ? (byte)1 : (byte)0,
            Major = vendor.Major,
            Minor = vendor.Minor,
            Patch = vendor.Patch,
        };
    }

    internal KmipVendorList WriteVendors(IReadOnlyList<Vendor>? list, string field)
    {
        int count = list?.Count ?? 0;
        if (list is null || count == 0)
        {
            return default;
        }
        var arr = AllocArray<KmipVendor>(count);
        for (int i = 0; i < count; i++)
        {
            arr[i] = WriteVendor(list[i], field);
        }
        return new KmipVendorList { Items = (nint)arr, Count = (nuint)count };
    }

    internal nint WriteRetry(Retry? retry)
    {
        if (retry is null)
        {
            return 0;
        }
        var ptr = (KmipRetry*)Alloc((nuint)sizeof(KmipRetry));
        ptr->Size = (nuint)sizeof(KmipRetry);
        ptr->Attempts = retry.Attempts;
        // 0 is the default for the longest wait there: with a zero, no first wait, and so none.
        ptr->DelayMs = retry.MaxDelayMs is 0 ? 0 : retry.DelayMs;
        // Without attempts it says nothing, unless the program did: that is refused.
        ptr->Backoff = retry.Attempts == 0 && retry.Backoff == 2 ? 0 : retry.Backoff;
        ptr->MaxDelayMs = retry.MaxDelayMs is { } longest ? Math.Max(1, longest) : 0;
        ptr->Also = WriteUIntList(retry.Also);
        return (nint)ptr;
    }

    internal nint WriteHeaderFields(HeaderFields? fields)
    {
        if (fields is null)
        {
            return 0;
        }
        var ptr = (KmipHeaderFields*)Alloc((nuint)sizeof(KmipHeaderFields));
        ptr->Size = (nuint)sizeof(KmipHeaderFields);
        ptr->MaximumResponseSize = fields.MaximumResponseSize switch
        {
            null => 0,
            <= 0 => throw new ArgumentOutOfRangeException(
                nameof(fields), "HeaderFields.MaximumResponseSize must be above 0"),
            int bytes => bytes,
        };
        ptr->AttestationCapable = WriteOptionalBool(fields.AttestationCapable);
        ptr->AttestationTypes = WriteUIntList(fields.AttestationTypes);
        ptr->ServerCorrelationValue = WriteText(fields.ServerCorrelationValue, "HeaderFields.ServerCorrelationValue");
        ptr->TimeStamp = (uint)(fields.TimeStamp ?? 0);
        ptr->TimeStampAt = fields.TimeStampAt.ToUnixTimeSeconds();
        return (nint)ptr;
    }

    /// <summary>The <em>Request Payload</em> of an operation of a vendor, with these fields.</summary>
    internal nint WriteVendorPayload(IReadOnlyList<Item> payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        return WriteItem(Item.Structure(Spec.Tag.RequestPayload, payload));
    }

    internal nint WriteNaming(Naming? naming)
    {
        if (naming is null)
        {
            return 0;
        }
        var ptr = (KmipNaming*)Alloc((nuint)sizeof(KmipNaming));
        ptr->Size = (nuint)sizeof(KmipNaming);
        ptr->Vendors = WriteTexts(naming.Vendors, "Naming.Vendors");
        ptr->VendorNames = naming.VendorNames ? (byte)1 : (byte)0;
        ptr->HexadecimalEnumerations = naming.HexadecimalEnumerations ? (byte)1 : (byte)0;
        ptr->HexadecimalTags = naming.HexadecimalTags ? (byte)1 : (byte)0;
        ptr->MaskNumbers = naming.MaskNumbers ? (byte)1 : (byte)0;
        ptr->HexadecimalNumbers = naming.HexadecimalNumbers ? (byte)1 : (byte)0;
        ptr->HexadecimalDateTimes = naming.HexadecimalDateTimes ? (byte)1 : (byte)0;
        ptr->StructureTypes = naming.StructureTypes ? (byte)1 : (byte)0;
        ptr->XmlNamespace = naming.XmlNamespace ? (byte)1 : (byte)0;
        ptr->StrictReading = naming.StrictReading ? (byte)1 : (byte)0;
        return (nint)ptr;
    }

    internal nint WriteCall(Call? call)
    {
        if (call is null)
        {
            return 0;
        }
        var ptr = (KmipCall*)Alloc((nuint)sizeof(KmipCall));
        ptr->Size = (nuint)sizeof(KmipCall);
        ptr->Asynchronous = call.Asynchronous ?? 0;
        ptr->Extensions = WriteItems(call.Extensions);
        ptr->ValuesAsGiven = call.ValuesAsGiven ? (byte)1 : (byte)0;
        ptr->TagNames = (uint)(call.TagNames ?? 0);
        ptr->EnumerationNames = (uint)(call.EnumerationNames ?? 0);
        ptr->MaskNames = (uint)(call.MaskNames ?? 0);
        ptr->ExtensionNames = (uint)(call.ExtensionNames ?? 0);
        ptr->JsonNumbers = (uint)(call.JsonNumbers ?? 0);
        ptr->JsonDateTimes = (uint)(call.JsonDateTimes ?? 0);
        ptr->StructureTypes = (uint)(call.StructureTypes ?? 0);
        ptr->XmlNamespace = (uint)(call.XmlNamespace ?? 0);
        ptr->TextReading = (uint)(call.TextReading ?? 0);
        ptr->UnreadableAttributes = (uint)(call.UnreadableAttributes ?? 0);
        ptr->KeepUnreadAnswer = call.KeepUnreadAnswerValue;
        ptr->IdentifierCheck = (uint)(call.IdentifierCheck ?? 0);
        ptr->ExchangeTimeoutMs = call.ExchangeTimeoutMs;
        if (call.ClientCorrelationValue is not null)
        {
            Library.RequireClientCorrelationValue();
        }
        ptr->ClientCorrelationValue = WriteText(call.ClientCorrelationValue, "Call.ClientCorrelationValue");
        ptr->HeaderFields = WriteHeaderFields(call.HeaderFields);
        if (call.MessageExtensions is not null)
        {
            ptr->MessageExtensions = WriteMessageExtensions(call.MessageExtensions);
        }
        return (nint)ptr;
    }

    internal nint WriteSettings(Settings settings)
    {
        var ptr = (KmipSettings*)Alloc((nuint)sizeof(KmipSettings));
        ptr->Size = (nuint)sizeof(KmipSettings);
        ptr->TagNames = (uint)(settings.TagNames ?? 0);
        ptr->EnumerationNames = (uint)(settings.EnumerationNames ?? 0);
        ptr->MaskNames = (uint)(settings.MaskNames ?? 0);
        ptr->ExtensionNames = (uint)(settings.ExtensionNames ?? 0);
        ptr->JsonNumbers = (uint)(settings.JsonNumbers ?? 0);
        ptr->JsonDateTimes = (uint)(settings.JsonDateTimes ?? 0);
        ptr->StructureTypes = (uint)(settings.StructureTypes ?? 0);
        ptr->XmlNamespace = (uint)(settings.XmlNamespace ?? 0);
        ptr->TextReading = (uint)(settings.TextReading ?? 0);
        ptr->UnreadableAttributes = (uint)(settings.UnreadableAttributes ?? 0);
        ptr->KeepUnreadAnswer = settings.KeepUnreadAnswerValue;
        ptr->IdentifierCheck = (uint)(settings.IdentifierCheck ?? 0);
        return (nint)ptr;
    }

    internal KmipBuffer* AllocBuffer()
    {
        var ptr = (KmipBuffer*)Alloc((nuint)sizeof(KmipBuffer));
        ptr->Size = (nuint)sizeof(KmipBuffer);
        return ptr;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        foreach (nint item in _items)
        {
            Native.kmip_item_free(item);
        }
        _items.Clear();
        foreach (nint attrs in _attributes)
        {
            Native.kmip_attributes_free(attrs);
        }
        _attributes.Clear();
        foreach (var (ptr, size) in _blocks)
        {
            WipeNative(ptr, size);
            NativeMemory.Free((void*)ptr);
        }
        _blocks.Clear();
    }

    internal static void WipeNative(nint ptr, nuint size)
    {
        if (ptr == 0 || size == 0)
        {
            return;
        }
        nuint remaining = size;
        byte* cur = (byte*)ptr;
        while (remaining > 0)
        {
            int chunk = remaining > int.MaxValue ? int.MaxValue : (int)remaining;
            CryptographicOperations.ZeroMemory(new Span<byte>(cur, chunk));
            cur += chunk;
            remaining -= (nuint)chunk;
        }
    }
}
