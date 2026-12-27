#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;

namespace KmipKit;

/// <summary>
/// Copies C ABI values out of native memory into managed C# values.
/// </summary>
internal static unsafe class NativeRead
{
    internal static string? Text(nint ptr) =>
        ptr == 0 ? null : Marshal.PtrToStringUTF8(ptr);

    internal static byte[]? TextBytes(nint ptr)
    {
        if (ptr == 0)
        {
            return null;
        }
        byte* p = (byte*)ptr;
        int len = 0;
        while (p[len] != 0)
        {
            len++;
        }
        if (len == 0)
        {
            return Array.Empty<byte>();
        }
        var copy = new byte[len];
        new ReadOnlySpan<byte>(p, len).CopyTo(copy);
        return copy;
    }

    internal static string? OwnedText(nint ptr)
    {
        if (ptr == 0)
        {
            return null;
        }
        try
        {
            return Marshal.PtrToStringUTF8(ptr);
        }
        finally
        {
            Native.kmip_string_free(ptr);
        }
    }

    internal static byte[]? Bytes(KmipBytes raw)
    {
        if (raw.Data == 0)
        {
            return null;
        }
        if (raw.Len == 0)
        {
            return Array.Empty<byte>();
        }
        int len = checked((int)raw.Len);
        var copy = new byte[len];
        new ReadOnlySpan<byte>((void*)raw.Data, len).CopyTo(copy);
        return copy;
    }

    internal static string? BytesAsUtf8(KmipBytes raw)
    {
        if (raw.Data == 0)
        {
            return null;
        }
        if (raw.Len == 0)
        {
            return string.Empty;
        }
        int len = checked((int)raw.Len);
        return System.Text.Encoding.UTF8.GetString((byte*)raw.Data, len);
    }

    internal static byte[] Buffer(KmipBuffer* buffer)
    {
        if (buffer->Data == 0 || buffer->Len == 0)
        {
            return Array.Empty<byte>();
        }
        int len = checked((int)buffer->Len);
        var copy = new byte[len];
        new ReadOnlySpan<byte>((void*)buffer->Data, len).CopyTo(copy);
        return copy;
    }

    internal static void WipeBuffer(KmipBuffer* buffer)
    {
        if (buffer->Data != 0 && buffer->Len > 0)
        {
            MarshalArena.WipeNative(buffer->Data, buffer->Len);
        }
    }

    internal static IReadOnlyList<byte[]>? BytesList(KmipBytesList raw)
    {
        if (raw.Items == 0)
        {
            return null;
        }
        int count = checked((int)raw.Count);
        if (count == 0)
        {
            return Array.Empty<byte[]>();
        }
        var ptr = (KmipBytes*)raw.Items;
        var result = new byte[count][];
        for (int i = 0; i < count; i++)
        {
            result[i] = Bytes(ptr[i]) ?? Array.Empty<byte>();
        }
        return result;
    }

    internal static IReadOnlyList<string>? Texts(KmipTextList raw)
    {
        if (raw.Items == 0)
        {
            return null;
        }
        int count = checked((int)raw.Count);
        if (count == 0)
        {
            return Array.Empty<string>();
        }
        var ptr = (nint*)raw.Items;
        var result = new string[count];
        for (int i = 0; i < count; i++)
        {
            result[i] = Text(ptr[i]) ?? string.Empty;
        }
        return result;
    }

    internal static IReadOnlyList<uint>? UIntList(KmipU32List raw)
    {
        if (raw.Items == 0)
        {
            return null;
        }
        int count = checked((int)raw.Count);
        if (count == 0)
        {
            return Array.Empty<uint>();
        }
        var ptr = (uint*)raw.Items;
        var result = new uint[count];
        for (int i = 0; i < count; i++)
        {
            result[i] = ptr[i];
        }
        return result;
    }

    internal static Id? Id(KmipId raw)
    {
        if (raw.Kind == 0)
        {
            if (raw.Text == 0)
            {
                return null;
            }
            return KmipKit.Id.Of(Text(raw.Text)!);
        }
        return (IdKind)raw.Kind switch
        {
            IdKind.Text => raw.Text == 0 ? null : KmipKit.Id.Of(Text(raw.Text)!),
            IdKind.Placeholder => KmipKit.Id.Placeholder((uint)raw.Number),
            IdKind.Index => KmipKit.Id.Index(raw.Number),
            IdKind.Reference => KmipKit.Id.Reference(Text(raw.Text) ?? string.Empty),
            IdKind.Name => KmipKit.Id.Name(Text(raw.Text) ?? string.Empty),
            _ => raw.Text == 0 ? null : KmipKit.Id.Of(Text(raw.Text)!),
        };
    }

    internal static IReadOnlyList<Id>? Ids(KmipIdList raw)
    {
        if (raw.Items == 0)
        {
            return null;
        }
        int count = checked((int)raw.Count);
        if (count == 0)
        {
            return Array.Empty<Id>();
        }
        var ptr = (KmipId*)raw.Items;
        var result = new Id[count];
        for (int i = 0; i < count; i++)
        {
            result[i] = Id(ptr[i]) ?? KmipKit.Id.Of(string.Empty);
        }
        return result;
    }

    internal static OperationData? Data(KmipData raw)
    {
        if (raw.Kind == 0)
        {
            if (raw.Data == 0)
            {
                return null;
            }
            return OperationData.Owning(Bytes(new KmipBytes { Data = raw.Data, Len = raw.Len })!);
        }
        return (DataKind)raw.Kind switch
        {
            DataKind.Bytes => raw.Data == 0
                ? null
                : OperationData.Owning(Bytes(new KmipBytes { Data = raw.Data, Len = raw.Len })!),
            DataKind.OutputOf => OperationData.OutputOf(unchecked((uint)raw.Number)),
            DataKind.Index => OperationData.Index(raw.Number),
            _ => null,
        };
    }

    internal static Item? Item(nint ptr) =>
        ptr == 0 ? null : KmipKit.Item.FromNative(ptr);

    internal static IReadOnlyList<Types.MessageExtension>? MessageExtensions(KmipItemList raw) =>
        Items(raw)?.Select(Types.MessageExtension.Of).ToList();

    internal static IReadOnlyList<Item>? Items(KmipItemList raw)
    {
        if (raw.Items == 0)
        {
            return null;
        }
        int count = checked((int)raw.Count);
        if (count == 0)
        {
            return Array.Empty<Item>();
        }
        var ptr = (nint*)raw.Items;
        var result = new Item[count];
        for (int i = 0; i < count; i++)
        {
            result[i] = KmipKit.Item.FromNative(ptr[i]);
        }
        return result;
    }

    internal static T? Structure<T>(nint ptr) where T : KmipStructure, new()
    {
        if (ptr == 0)
        {
            return null;
        }
        var structure = new T();
        structure.Fill(ptr);
        return structure;
    }

    internal static IReadOnlyList<T> Structures<T>(KmipItemList raw) where T : KmipStructure, new()
    {
        var list = new T[raw.Items == 0 ? 0 : checked((int)raw.Count)];
        for (int i = 0; i < list.Length; i++)
        {
            list[i] = Structure<T>(((nint*)raw.Items)[i])!;
        }
        return Array.AsReadOnly(list);
    }

    internal static Attributes? Attributes(nint ptr) =>
        ptr == 0 ? null : KmipKit.Attributes.FromNative(ptr);

    internal static int? OptionalInt(nint ptr) =>
        ptr == 0 ? null : *(int*)ptr;

    internal static uint? OptionalUInt(nint ptr) =>
        ptr == 0 ? null : *(uint*)ptr;

    internal static long? OptionalLong(nint ptr) =>
        ptr == 0 ? null : *(long*)ptr;

    internal static bool? OptionalBool(nint ptr) =>
        ptr == 0 ? null : (*(byte*)ptr != 0);
}
