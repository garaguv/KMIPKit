#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using KmipKit.Spec;
using KmipKit.Types;
using Xunit;

namespace KmipKit.Tests;

/// <summary>The structures of KMIP as classes (<see cref="KmipStructure"/>).</summary>
public sealed class TypesTest
{
    static TypesTest() => TestServer.EnsureLibraryLoaded();

    internal sealed record Line(string Field, string Kind, string Value);

    private sealed record Sample(string Type, List<Line> Lines, byte[] Ttlv);

    /// <summary>The values of tests/types.txt, which Rust wrote, by name ("Name full").</summary>
    private static readonly Dictionary<string, Sample> Samples = ReadSamples();

    private static Dictionary<string, Sample> ReadSamples()
    {
        var samples = new Dictionary<string, Sample>();
        string name = "";
        var lines = new List<Line>();
        foreach (string line in File.ReadLines(
            Path.Combine(TestServer.RepositoryRoot(), "crates", "kmipkit-ffi", "tests", "types.txt")))
        {
            if (line.StartsWith('['))
            {
                name = line[1..^1];
                lines = new List<Line>();
            }
            else if (line.StartsWith("= ", StringComparison.Ordinal))
            {
                samples.Add(name, new Sample(name.Split(' ')[0], lines, Convert.FromHexString(line[2..])));
            }
            else if (line.Length > 0 && line[0] != '#')
            {
                string[] parts = line.Split(' ', 3);
                lines.Add(new Line(parts[0], parts[1], parts.Length > 2 ? parts[2] : ""));
            }
        }
        return samples;
    }

    private static Type TypeOf(string name) =>
        typeof(KmipStructure).Assembly.GetType($"KmipKit.Types.{name}")
        ?? typeof(KmipStructure).Assembly.GetType($"KmipKit.{name}", throwOnError: true)!;

    internal static PropertyInfo Property(Type type, string field)
    {
        const BindingFlags Any = BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase;
        string name = field.Replace("_", "");
        // C# has no member with the name of its class.
        return type.GetProperty(name.Equals(type.Name, StringComparison.OrdinalIgnoreCase) ? "Values" : name, Any)
            ?? throw new InvalidOperationException($"{type.Name} has no {field}");
    }

    internal static Item ItemOf(string hex) => Item.Decode(Encoding.Ttlv, Convert.FromHexString(hex));

    /// <summary>A list of the type of the property's elements.</summary>
    private static Array ListOf(string value, Type type, Func<string, object> of)
    {
        object[] each = value.Split('|').Select(of).ToArray();
        var list = Array.CreateInstance(type.GetGenericArguments()[0], each.Length);
        each.CopyTo(list, 0);
        return list;
    }

    internal static object Value(Line line, Type type)
    {
        string value = line.Value;
        Type number = Nullable.GetUnderlyingType(type) ?? type;
        return line.Kind switch
        {
            "text" => value,
            "texts" => ListOf(value, type, each => each),
            "bytes" => Convert.FromHexString(value),
            "bytes_list" => ListOf(value, type, Convert.FromHexString),
            "number" when type == typeof(KmipVersion) =>
                KmipVersionExtensions.FromNumber(uint.Parse(value, System.Globalization.CultureInfo.InvariantCulture)),
            "number" => Convert.ChangeType(value, number, System.Globalization.CultureInfo.InvariantCulture),
            "numbers" => ListOf(value, type, each => uint.Parse(each, System.Globalization.CultureInfo.InvariantCulture)),
            "boolean" => bool.Parse(value),
            "id" => Id.Of(value),
            "ids" => ListOf(value, type, each => Id.Of(each)),
            "nested" => Build(value),
            "nested_list" => ListOf(value, type, Build),
            "item" => ItemOf(value),
            "items" => ListOf(value, type, ItemOf),
            "attributes" => value.Split('|').Aggregate(new Attributes(), (all, each) => all.AddItem(ItemOf(each))),
            _ => throw new InvalidOperationException($"no kind {line.Kind}"),
        };
    }

    internal static KmipStructure Build(string name)
    {
        Type type = TypeOf(Samples[name].Type);
        var made = (KmipStructure)Activator.CreateInstance(type)!;
        foreach (Line line in Samples[name].Lines)
        {
            PropertyInfo property = Property(type, line.Field);
            property.SetValue(made, Value(line, property.PropertyType));
        }
        return made;
    }

    [Fact]
    public void EveryStructureIsWrittenAsRustDoesAndReadBack()
    {
        Assert.True(Samples.Count > 150, $"{Samples.Count} samples");
        foreach (var (name, sample) in Samples)
        {
            if (sample.Type == "ProtocolVersion")
            {
                Item version = Item.Decode(Encoding.Ttlv, sample.Ttlv);
                Assert.Equal(version, version.ProtocolVersionValue()!.Value.ToItem());
                continue;
            }
            KmipStructure made = Build(name);
            Item item = made.ToItem();
            Assert.True(sample.Ttlv.AsSpan().SequenceEqual(item.Encode(Encoding.Ttlv)), name);
            var read = (KmipStructure)made.GetType().GetMethod("Of", [typeof(Item)])!.Invoke(null, [item])!;
            Assert.Equal(made.ToString(), read.ToString());
            Assert.True(made.Equals(read), name);
            Assert.Equal(made.GetHashCode(), read.GetHashCode());
            foreach (Line line in sample.Lines)
            {
                PropertyInfo property = Property(made.GetType(), line.Field);
                Assert.True(Show.Same(Value(line, property.PropertyType), property.GetValue(read)), $"{name}.{line.Field}");
            }
        }
    }

    [Fact]
    public void AWrappingSpecificationInARequest()
    {
        var wrapping = new KeyWrappingSpecification
        {
            WrappingMethod = WrappingMethod.Encrypt,
            EncryptionKeyInformation = new KeyInformation
            {
                UniqueIdentifier = "wrapping",
                CryptographicParameters = new CryptographicParameters().WithBlockCipherMode(BlockCipherMode.NISTKeyWrap),
            },
            AttributeNames = ["Name"],
        };
        KeyWrappingSpecification read = KeyWrappingSpecification.Of(wrapping.ToItem());
        Assert.Equal("wrapping", read.EncryptionKeyInformation!.UniqueIdentifier.Text);
        Assert.Equal(BlockCipherMode.NISTKeyWrap, read.EncryptionKeyInformation.CryptographicParameters!.BlockCipherMode);
        Assert.Equal(["Name"], read.AttributeNames);
        Assert.Equal(wrapping, read);
    }

    [Fact]
    public void ASecretIsNotShownAndIsCompared()
    {
        var credential = new CredentialUsernameAndPassword { Username = "ana", Password = "secreto" };
        Assert.Equal("CredentialUsernameAndPassword{Username=\"ana\", Password=<redacted>}", credential.ToString());
        Assert.NotEqual(credential, new CredentialUsernameAndPassword { Username = "ana", Password = "otro" });
        var key = new SymmetricKey
        {
            KeyBlock = new KeyBlock { KeyFormatType = KeyFormatType.Raw, KeyMaterial = new byte[16] },
        };
        Assert.Contains("KeyMaterial=<16 bytes>", key.ToString());
        Assert.Equal(new byte[16], SymmetricKey.Of(key.ToItem()).KeyBlock.KeyMaterial);
    }

    [Fact]
    public void WhatHasNoPlaceIsAnErrorThatNamesIt()
    {
        Item limits = new UsageLimits { Total = 100, Unit = UsageLimitsUnit.Byte }.ToItem();
        Assert.Equal(100, UsageLimits.Of(limits).Total);
        Item more = Item.Structure(Tag.UsageLimits, [.. limits.Children, Item.Integer(0x540001, 7)]);
        var extra = Assert.ThrowsAny<KmipException>(() => UsageLimits.Of(more));
        Assert.Contains("540001", extra.Message);
        Assert.Equal((false, true), (extra.Values!.Missing, extra.Values.Unexpected));
        var less = Assert.ThrowsAny<KmipException>(() => UsageLimits.Of(Item.Structure(Tag.UsageLimits)));
        Assert.Contains("Usage Limits Total", less.Message);
        Assert.Equal((true, false), (less.Values!.Missing, less.Values.Unexpected));
        Assert.Equal(Tag.UsageLimitsTotal, less.Values.Tag);
        // What the failure does not say is null, and not a 0.
        Assert.Null(less.Values.ExpectedTag);
        Assert.Null(less.Values.FoundType);
        var other = Assert.ThrowsAny<KmipException>(() => UsageLimits.Of(Item.Structure(Tag.Name)));
        Assert.Equal(ErrorKind.InvalidArgument, other.Kind);
        // A value no version defines is its number.
        Assert.Equal(0x80000001u, UsageLimits.Of(new UsageLimits { Total = 1, Unit = 0x80000001 }.ToItem()).Unit);
        var nul = Assert.ThrowsAny<KmipException>(() => new KeyInformation { UniqueIdentifier = "a\0b" }.ToItem());
        Assert.Contains("KeyInformation.UniqueIdentifier", nul.Message);
        var unset = Assert.ThrowsAny<KmipException>(() => new KeyInformation().ToItem());
        Assert.Contains("UniqueIdentifier: is required", unset.Message);
    }

    /// <summary>Each With method of a structure sets the property of its name, and returns the structure.</summary>
    [Fact]
    public void TheMethodsOfAStructureSetItsProperties()
    {
        int tried = 0;
        foreach (Type type in typeof(KmipStructure).Assembly.GetExportedTypes())
        {
            if (!type.IsSubclassOf(typeof(KmipStructure)) || type.IsAbstract)
            {
                continue;
            }
            foreach (PropertyInfo property in type.GetProperties().Where(each => each.SetMethod is { IsPublic: true }))
            {
                MethodInfo method = type.GetMethod("With" + property.Name)
                    ?? throw new InvalidOperationException($"{type.Name} has no With{property.Name}");
                object structure = Activator.CreateInstance(type)!;
                Type of = Nullable.GetUnderlyingType(property.PropertyType) ?? property.PropertyType;
                object? value = of switch
                {
                    _ when of == typeof(string) => "x",
                    _ when of == typeof(bool) => true,
                    _ when of.IsPrimitive => Convert.ChangeType(3, of, System.Globalization.CultureInfo.InvariantCulture),
                    _ when of.IsEnum => Enum.ToObject(of, 3),
                    _ when of == typeof(Item) => Item.Text(Tag.Comment, "x"),
                    _ when of == typeof(Id) => Id.Of("x"),
                    _ when of.IsArray => Array.CreateInstance(of.GetElementType()!, 1),
                    _ when of.IsGenericType => Array.CreateInstance(of.GetGenericArguments()[0], 1),
                    _ => Activator.CreateInstance(of),
                };
                Assert.Same(structure, method.Invoke(structure, [value]));
                Assert.Equal(value, property.GetValue(structure));
                tried++;
            }
        }
        Assert.True(tried > 200, $"{tried}");
    }
}
