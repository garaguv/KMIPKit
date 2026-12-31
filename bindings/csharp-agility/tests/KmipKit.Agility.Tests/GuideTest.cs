#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Xunit;

namespace KmipKit.Agility.Tests;

/// <summary>
/// What the guide (docs/csharp/agility.md) and the README of the package show is what the package has: every block of C#
/// compiles with every warning an error; a block marked <c>csharp-example: path#part</c> is that part of the example, to
/// the letter (the lines between <c>// [part]</c> and <c>// [/part]</c>, less their indent); every relative link leads to a
/// file that exists.
/// </summary>
public sealed class GuideTest
{
    private static readonly string[] Pages = ["docs/csharp/agility.md", "bindings/csharp-agility/README.md"];

    private static string Text(string path) => File.ReadAllText(Path.Combine(TestServer.Repository, path)).Replace("\r\n", "\n");

    /// <summary>Each block of C# of the pages, with the mark before it, or "".</summary>
    private static IEnumerable<(string Mark, string Code)> Blocks() => Pages
        .SelectMany(page => Regex.Matches(
            Text(page), @"(?:^<!-- csharp-example: ([^\n]*?) -->\n)?^```csharp\n(.*?)^```$", RegexOptions.Singleline | RegexOptions.Multiline))
        .Select(found => (found.Groups[1].Value, found.Groups[2].Value));

    private static string Part(string path, string part)
    {
        List<string> lines = [.. Text(path).Split('\n')];
        int start = lines.FindIndex(line => line.Trim() == $"// [{part}]") + 1;
        int end = lines.FindIndex(line => line.Trim() == $"// [/{part}]");
        Assert.True(start > 0 && end >= start, $"{path} has no part {part}");
        List<string> kept = lines[start..end];
        int indent = kept.Where(line => line.Length > 0).Min(line => line.Length - line.TrimStart().Length);
        return string.Concat(kept.Select(line => (line.Length == 0 ? line : line[indent..]) + "\n"));
    }

    [Fact]
    public void TheExamplesShownAreTheExamples()
    {
        string[] marked = Blocks().Where(block => block.Mark.Length > 0).Select(block =>
        {
            string[] target = block.Mark.Split('#');
            Assert.Equal(Part(target[0], target[1]), block.Code);
            return block.Mark;
        }).ToArray();
        Assert.True(marked.Length >= 6, "the guide shows the examples");
    }

    [Fact]
    public void TheCodeOfEveryPageCompiles()
    {
        string[] blocks = Blocks().Where(block => block.Mark.Length == 0).Select(block => block.Code).ToArray();
        Assert.True(blocks.Length >= 2);
        // What a fragment takes as given: a client, a guard, and for what awaits a pool and a token.
        var guide = new StringBuilder("using System;\nusing System.Collections.Generic;\nusing System.Threading;\nusing System.Threading.Tasks;\nusing KmipKit;\nusing KmipKit.Agility;\n")
            .Append("internal static class Guide\n{\n");
        for (int index = 0; index < blocks.Length; index++)
        {
            guide.Append($"internal static async Task Block{index}(")
                .Append("Client client, Guard guard, AsyncPool pool, CancellationToken cancelled)\n")
                .Append($"{{\nawait Task.CompletedTask;\n{blocks[index]}}}\n");
        }
        guide.Append("}\n");
        static string Reference(Type type) =>
            $"""<Reference Include="{type.Assembly.GetName().Name}"><HintPath>{type.Assembly.Location}</HintPath></Reference>""";
        using var folder = new Folder();
        File.WriteAllText(folder.At("Guide.cs"), guide.ToString());
        File.WriteAllText(folder.At("Guide.csproj"), $"""
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup>
                <TargetFramework>net10.0</TargetFramework>
                <LangVersion>12.0</LangVersion>
                <Nullable>enable</Nullable>
                <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
              </PropertyGroup>
              <ItemGroup>{Reference(typeof(Client))}{Reference(typeof(Guard))}</ItemGroup>
            </Project>
            """);
        var start = new ProcessStartInfo(TestServer.Dotnet) { WorkingDirectory = folder.Path };
        foreach (string argument in new[] { "build", "--nologo", "-nodeReuse:false", "-p:UseSharedCompilation=false" })
        {
            start.ArgumentList.Add(argument);
        }
        TestServer.Output(start);
    }

    [Fact]
    public void EveryLinkLeadsSomewhere()
    {
        foreach (string page in Pages)
        {
            string folder = Path.GetDirectoryName(Path.Combine(TestServer.Repository, page))!;
            foreach (Match found in Regex.Matches(Text(page), @"\]\(([^)#\s]+)(?:#[^)]*)?\)"))
            {
                string target = found.Groups[1].Value;
                Assert.True(
                    target.Contains("://") || Path.Exists(Path.Combine(folder, target)),
                    $"{page} links to {target}, which does not exist");
            }
        }
    }
}
