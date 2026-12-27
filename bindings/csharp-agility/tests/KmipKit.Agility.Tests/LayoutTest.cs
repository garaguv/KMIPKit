#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Xunit;

namespace KmipKit.Agility.Tests;

/// <summary>
/// The structures and the functions of the package are those of the header; the layout is computed here with the rules of C
/// on a 64-bit system.
/// </summary>
public sealed class LayoutTest
{
    private static readonly string Header = Regex.Replace(
        File.ReadAllText(Path.Combine(TestServer.Repository, "crates/kmipkit-agility-ffi/include/kmipkit_agility.h")),
        @"/\*.*?\*/|//[^\n]*",
        string.Empty,
        RegexOptions.Singleline);

    private static string Camel(string snake) =>
        string.Concat(snake.Split('_', StringSplitOptions.RemoveEmptyEntries).Select(word => char.ToUpperInvariant(word[0]) + word[1..]));

    [Fact]
    public void TheStructuresAreLaidOutAsInTheHeader()
    {
        Assert.Equal(8, IntPtr.Size);
        var types = typeof(Guard).Assembly.GetTypes().Where(type => type.Name.StartsWith("KmipAgility", StringComparison.Ordinal))
            .ToDictionary(type => type.Name);
        Assert.Equal(13, types.Count);
        foreach (Type type in types.Values)
        {
            Match found = Assert.Single(
                Regex.Matches(Header, @"typedef struct (\w+) \{(.*?)\} \1;", RegexOptions.Singleline),
                one => Camel(one.Groups[1].Value) == type.Name);
            int offset = 0;
            var offsets = new List<(string, int)>();
            foreach (string declaration in found.Groups[2].Value.Split(';').Where(one => one.Trim().Length > 0))
            {
                Match field = Regex.Match(declaration, @"(\w+)(\[2\])?\s*$");
                string kind = Regex.Match(declaration, @"\w+").Value;
                (int size, int align) = declaration.Contains('*') ? (8, 8) : kind switch
                {
                    "kmip_bytes" => (16, 8),
                    "size_t" or "uint64_t" or "int64_t" or "kmip_agility_connect_function" => (8, 8),
                    "uint32_t" or "int32_t" => (4, 4),
                    "uint16_t" => (2, 2),
                    "bool" => (1, 1),
                    _ => throw new InvalidOperationException(declaration),
                };
                foreach (string index in field.Groups[2].Success ? new[] { "0", "1" } : [string.Empty])
                {
                    offset = (offset + align - 1) / align * align;
                    offsets.Add((Camel(field.Groups[1].Value) + index, offset));
                    offset += size;
                }
            }
            Assert.Equal((offset + 7) / 8 * 8, Marshal.SizeOf(type));
            Assert.Equal(offsets, type.GetFields().Select(one => (one.Name, (int)Marshal.OffsetOf(type, one.Name))));
        }
    }

    /// <summary>The library of the tests is of the package's ABI; one of another is refused.</summary>
    [Fact]
    public void ALibraryOfAnotherAbiIsRefused()
    {
        Assert.Contains($"#define KMIP_AGILITY_ABI_VERSION {AgilityNative.Abi}u", Header, StringComparison.Ordinal);
        Assert.Equal(AgilityNative.Abi, AgilityNative.kmip_agility_abi_version());
        Assert.Null(AgilityNative.AbiProblem(AgilityNative.Abi));
        Assert.StartsWith("has ABI 99 of the kmipkit-agility library, and this package needs ABI 1:", AgilityNative.AbiProblem(99), StringComparison.Ordinal);
    }

    /// <summary>The core's library is one without the certificates, as an older one is.</summary>
    [Fact]
    public void ALibraryOlderThanTheCertificatesSaysWhichIsNeeded()
    {
        AgilityNative.RequireCertificates();
        nint core = NativeLibrary.Load(Environment.GetEnvironmentVariable(Library.EnvironmentVariable)!);
        NotSupportedException refused = Assert.Throws<NotSupportedException>(
            () => AgilityNative.RequireCertificates(core));
        AgilityNative.RequireInventory();
        Assert.Throws<NotSupportedException>(() => AgilityNative.RequireInventory(core));
        // What came with 1.3.0 says so, and is no missing entry point.
        AgilityNative.RequireFrom130("kmip_agility_policy_recipe");
        NotSupportedException older = Assert.Throws<NotSupportedException>(
            () => AgilityNative.RequireFrom130(core, "kmip_agility_policy_recipe"));
        Assert.Contains("kmip_agility_policy_recipe: use 1.3.0 or later", older.Message, StringComparison.Ordinal);
        Assert.Contains("kmipkit_agility_c 1.2.0 or later", refused.Message, StringComparison.Ordinal);
    }

    /// <summary>Every function of the header is there; but two that Guard.Policies does not need, and one that the
    /// JSON of a step says.</summary>
    [Fact]
    public void EveryFunctionIsDeclared()
    {
        var declared = typeof(AgilityNative).GetMethods(System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)
            .Select(one => one.Name).Where(name => name.StartsWith("kmip_agility_", StringComparison.Ordinal)).Order();
        // Declared at the start of a line, and not static inline.
        var header = Regex.Matches(Header, @"^(?!static|typedef)\w[\w ]*[ *](kmip_agility_\w+)\(", RegexOptions.Multiline)
            .Select(one => one.Groups[1].Value)
            .Except(["kmip_agility_guard_policy_count", "kmip_agility_guard_policy", "kmip_agility_step_public_key_kind"])
            .Distinct().Order();
        Assert.Equal(header, declared);
    }
}
