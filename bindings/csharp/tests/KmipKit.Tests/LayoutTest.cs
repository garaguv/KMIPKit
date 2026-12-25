#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Xunit;

namespace KmipKit.Tests;

/// <summary>
/// The structures of the binding have the layout C gives the header's, computed here from the header with
/// the rules of C on a 64-bit system: a second reading, independent of the generator's.
/// </summary>
public sealed class LayoutTest
{
    private readonly Dictionary<string, List<(string Name, string Type, bool Pointer)>> _structs = new();
    private readonly HashSet<string> _functions = new();

    private void Parse(string header)
    {
        string text = Regex.Replace(File.ReadAllText(header), @"/\*.*?\*/|//[^\n]*", "", RegexOptions.Singleline);
        _functions.UnionWith(Regex.Matches(text, @"typedef \w+ \(\*(\w+)\)").Select(one => one.Groups[1].Value));
        foreach (Match found in Regex.Matches(text, @"typedef struct (\w+) \{(.*?)\} \1;", RegexOptions.Singleline))
        {
            var fields = new List<(string, string, bool)>();
            foreach (string declaration in found.Groups[2].Value.Split(';').Where(one => one.Trim().Length > 0))
            {
                if (Regex.Match(declaration, @"\(\*(\w+)\)") is { Success: true } function)
                {
                    fields.Add((function.Groups[1].Value, "void", true));
                    continue;
                }
                var words = Regex.Matches(declaration, @"\w+").Select(one => one.Value).Where(one => one != "const").ToList();
                fields.Add((words[^1], words[0], declaration.Contains('*') || _functions.Contains(words[0])));
            }
            _structs[found.Groups[1].Value] = fields;
        }
    }

    private (int Size, int Align, Dictionary<string, int> Offsets) Layout(string name)
    {
        int offset = 0;
        int align = 1;
        var offsets = new Dictionary<string, int>();
        foreach (var field in _structs[name])
        {
            (int size, int own) = field.Pointer ? (8, 8) : field.Type switch
            {
                "size_t" or "int64_t" or "uint64_t" => (8, 8),
                "uint32_t" or "int32_t" or "kmip_status" => (4, 4),
                "uint16_t" or "int16_t" => (2, 2),
                "uint8_t" or "int8_t" or "bool" or "char" => (1, 1),
                _ => (Layout(field.Type).Size, Layout(field.Type).Align),
            };
            offset = (offset + own - 1) / own * own;
            offsets[Camel(field.Name)] = offset;
            offset += size;
            align = Math.Max(align, own);
        }
        return ((offset + align - 1) / align * align, align, offsets);
    }

    private static string Camel(string snake) =>
        string.Concat(snake.Split('_', StringSplitOptions.RemoveEmptyEntries).Select(word => char.ToUpperInvariant(word[0]) + word[1..]));

    [Fact]
    public void TheStructuresAreLaidOutAsInTheHeader()
    {
        Assert.Equal(8, IntPtr.Size);
        string include = Path.Combine(TestServer.RepositoryRoot(), "crates", "kmipkit-ffi", "include");
        Parse(Path.Combine(include, "kmipkit.h"));
        Parse(Path.Combine(include, "kmipkit_operations.h"));
        var names = _structs.Keys.ToDictionary(Camel);

        int checkedOnes = 0;
        foreach (Type type in typeof(Client).Assembly.GetTypes().Where(one => one.IsValueType && one.IsLayoutSequential))
        {
            // KmipOptions is kmip_options; EncryptRequest.NativeStruct, kmip_encrypt_request.
            string name = type.Name == "NativeStruct" ? "Kmip" + type.DeclaringType!.Name : type.Name;
            name = name == "KmipProfileVersion" ? "KmipProfileVersionNumber" : name;
            if (!names.TryGetValue(name, out string? c))
            {
                Assert.NotEqual("NativeStruct", type.Name);
                continue;
            }
            var (size, _, offsets) = Layout(c);
            Assert.True(size == Marshal.SizeOf(type), $"{c}: {size} bytes, {Marshal.SizeOf(type)} in C#");
            var fields = type.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
            Assert.Equal(
                offsets.OrderBy(one => one.Key),
                fields.ToDictionary(one => one.Name, one => (int)Marshal.OffsetOf(type, one.Name)).OrderBy(one => one.Key));
            checkedOnes++;
        }
        Assert.True(checkedOnes > 210, $"checked {checkedOnes}");
    }
}
