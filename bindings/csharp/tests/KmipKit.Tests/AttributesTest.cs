using System;
using System.IO;
using System.Linq;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

/// <summary>The attributes of KMIP by their names (<c>AddActivationDate</c>, <c>ActivationDate</c>...).</summary>
public class AttributesTest
{
    static AttributesTest() => TestServer.EnsureLibraryLoaded();

    private static object ValueOf(string kind, string text, Type type, Item item) => kind switch
    {
        "text" => text,
        "boolean" => bool.Parse(text),
        "bytes" => Convert.FromHexString(text),
        "structure" => type.GetMethod("Of", [typeof(Item)])!.Invoke(null, [item])!,
        _ => Convert.ChangeType(text, type, System.Globalization.CultureInfo.InvariantCulture),
    };

    /// <summary>Each line of tests/attributes.txt, which Rust wrote: added, compared and read back.</summary>
    [Fact]
    public void EveryAttributeIsAddedByItsNameAndReadBack()
    {
        var lines = File.ReadAllLines(
                Path.Combine(TestServer.RepositoryRoot(), "crates", "kmipkit-ffi", "tests", "attributes.txt"))
            .Where(line => !line.StartsWith('#')).ToList();
        Assert.Equal(122, lines.Count);
        foreach (var parts in lines.Select(line => line.Split('\t')).Where(parts => parts[0] != "Name"))
        {
            var adder = typeof(Attributes).GetMethod("Add" + parts[0])!;
            var reader = typeof(Attributes).GetMethod(parts[0], Type.EmptyTypes)!;
            var attributes = new Attributes();
            Assert.Null(reader.Invoke(attributes, null));
            var item = Item.Decode(Encoding.Ttlv, Convert.FromHexString(parts[4]));
            var value = ValueOf(parts[2], parts[3], adder.GetParameters()[0].ParameterType, item);
            Assert.Same(attributes, adder.Invoke(attributes, [value]));
            Assert.Equal(parts[4], Convert.ToHexString(Assert.Single(attributes).Encode(Encoding.Ttlv)));
            Assert.Equal(value, reader.Invoke(attributes, null));
        }
    }

    [Fact]
    public void TheFirstIsReadAndOneOfAnotherTypeIsNot()
    {
        var attributes = new Attributes().AddComment("one").AddComment("two").AddText(Tag.ActivationDate, "soon");
        Assert.Equal("one", attributes.Comment());
        Assert.Equal(2, attributes.All(Tag.Comment).Count);
        Assert.Null(attributes.ActivationDate());
        Assert.Equal("soon", attributes.First(Tag.ActivationDate)?.TextValue);
    }

    [Fact]
    public void AStructureThatCannotBeReadIsAnErrorThatNamesIt()
    {
        var attributes = new Attributes().AddItem(Item.Structure(Tag.Digest));
        var refused = Assert.ThrowsAny<KmipException>(() => attributes.Digest());
        Assert.Contains("Hashing Algorithm", refused.Message);
        Assert.ThrowsAny<Exception>(() => attributes.AddUsageLimits(new Types.UsageLimits()));
        Assert.Single(attributes);
    }
}
