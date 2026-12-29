#nullable enable

using System;
using System.Collections;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace KmipKit;

/// <summary>
/// Formatting and value-equality helpers for responses, requests and structures.
/// Byte arrays are never printed (they may hold keys or plaintext): only their length.
/// </summary>
internal static class Show
{
    internal static IReadOnlyList<T>? Copy<T>(IReadOnlyList<T>? list)
    {
        if (list is null)
        {
            return null;
        }
        if (list.Count == 0)
        {
            return Array.Empty<T>();
        }
        var arr = new T[list.Count];
        for (int i = 0; i < list.Count; i++)
        {
            arr[i] = list[i];
        }
        return Array.AsReadOnly(arr);
    }

    /// <summary>Puts a copy of <paramref name="value"/>, a key, in <paramref name="kept"/>, and erases what it had.</summary>
    internal static void Keep(ref byte[]? kept, byte[]? value)
    {
        byte[]? before = kept;
        kept = (byte[]?)value?.Clone();
        CryptographicOperations.ZeroMemory(before);
    }

    internal static IReadOnlyList<T> List<T>(IReadOnlyList<T>? list) =>
        Copy(list) ?? Array.Empty<T>();

    internal static bool Same(object? a, object? b)
    {
        if (ReferenceEquals(a, b))
        {
            return true;
        }
        if (a is null || b is null)
        {
            return false;
        }
        if (a is byte[] ba && b is byte[] bb)
        {
            return ba.AsSpan().SequenceEqual(bb);
        }
        if (a is IList la && b is IList lb)
        {
            if (la.Count != lb.Count)
            {
                return false;
            }
            for (int i = 0; i < la.Count; i++)
            {
                if (!Same(la[i], lb[i]))
                {
                    return false;
                }
            }
            return true;
        }
        return a.Equals(b);
    }

    internal static int Hash(params object?[] values)
    {
        var hash = new HashCode();
        foreach (var v in values)
        {
            AddHash(ref hash, v);
        }
        return hash.ToHashCode();
    }

    private static void AddHash(ref HashCode hash, object? value)
    {
        if (value is null)
        {
            hash.Add(0);
            return;
        }
        if (value is byte[] bytes)
        {
            hash.AddBytes(bytes);
            return;
        }
        if (value is IList list)
        {
            hash.Add(list.Count);
            for (int i = 0; i < list.Count; i++)
            {
                AddHash(ref hash, list[i]);
            }
            return;
        }
        hash.Add(value);
    }

    internal static string Structure(string name, params object?[] pairs)
    {
        var sb = new StringBuilder(name);
        sb.Append('{');
        bool any = false;
        for (int i = 0; i + 1 < pairs.Length; i += 2)
        {
            var value = pairs[i + 1];
            if (value is null)
            {
                continue;
            }
            if (any)
            {
                sb.Append(", ");
            }
            any = true;
            sb.Append(pairs[i]);
            sb.Append('=');
            AppendValue(sb, value);
        }
        sb.Append('}');
        return sb.ToString();
    }

    private static void AppendValue(StringBuilder sb, object value)
    {
        switch (value)
        {
            case byte[] bytes:
                sb.Append('<').Append(bytes.Length).Append(" bytes>");
                break;
            case string s:
                sb.Append('"').Append(EscapeControl(s)).Append('"');
                break;
            case Id id:
                sb.Append(EscapeControl(id.ToString()));
                break;
            case IList list:
                sb.Append('[');
                for (int i = 0; i < list.Count; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(", ");
                    }
                    var elem = list[i];
                    if (elem is null)
                    {
                        sb.Append("null");
                    }
                    else
                    {
                        AppendValue(sb, elem);
                    }
                }
                sb.Append(']');
                break;
            default:
                sb.Append(value);
                break;
        }
    }

    /// <summary>The path of an HTTPS request without its query, which may hold a credential.</summary>
    internal static string? WithoutQuery(string? path) => path?.Split('?')[0];

    internal static string EscapeControl(string text)
    {
        var sb = new StringBuilder(text.Length);
        foreach (char c in text)
        {
            switch (c)
            {
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20 || (c >= 0x7F && c <= 0x9F) || c == 0x2028 || c == 0x2029)
                    {
                        sb.Append("\\u{").Append(((int)c).ToString("x")).Append('}');
                    }
                    else
                    {
                        sb.Append(c);
                    }
                    break;
            }
        }
        return sb.ToString();
    }
}
