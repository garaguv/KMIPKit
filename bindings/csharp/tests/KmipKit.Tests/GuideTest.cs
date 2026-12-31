#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Xunit;

namespace KmipKit.Tests;

/// <summary>
/// Every block of C# of the guide compiles against the binding as it is. Each page is a class of
/// its own: the methods and types a block declares are members of it, and its other lines are the
/// body of a method, with what docs/csharp.md says is given.
/// </summary>
public sealed class GuideTest
{
    private static readonly Regex Block = new(
        @"^```csharp\n(.*?)^```$", RegexOptions.Multiline | RegexOptions.Singleline);

    private static readonly Regex Member = new(
        @"^(?:static|sealed|abstract|public|internal|class|record|struct|enum|interface)\b", RegexOptions.Multiline);

    private static readonly Regex Using = new(@"^using (?:static )?[\w.]+;\n", RegexOptions.Multiline);

    private const string Given = """
        global using System;
        global using System.Buffers.Binary;
        global using System.Collections.Concurrent;
        global using System.Collections.Generic;
        global using System.IO;
        global using System.Linq;
        global using System.Net.Http;
        global using System.Security.Cryptography;
        global using System.Threading;
        global using System.Threading.Tasks;
        global using KmipKit;
        global using KmipKit.Spec;

        class Given
        {
            protected static Client client = null!;
            protected static ClientOptions options = null!;
            protected static string key = "", privateKey = "", publicKey = "", certificate = "", wrappingKey = "";
            protected static byte[] data = [], signature = [];
            protected static Handler handler = null!;
            protected static AsyncPool pool = null!;
            protected static CancellationToken cancellationToken = default;
        }
        """;

    private static string Read(string page) =>
        File.ReadAllText(Path.Combine(TestServer.RepositoryRoot(), page)).Replace("\r\n", "\n", StringComparison.Ordinal);

    private static List<string> Pages()
    {
        string root = TestServer.RepositoryRoot();
        IEnumerable<string> guide = Directory
            .EnumerateFiles(Path.Combine(root, "docs", "csharp"), "*.md", SearchOption.AllDirectories)
            .Select(file => Path.GetRelativePath(root, file).Replace('\\', '/'))
            // The pages of other packages, KmipKit.Agility and KmipKit.AspNetCore: their own tests read them.
            .Where(page => page is not ("docs/csharp/agility.md" or "docs/csharp/aspnetcore.md"
                or "docs/csharp/field-encryption.md"))
            .Order(StringComparer.Ordinal);
        return ["docs/csharp.md", .. guide, "bindings/csharp/README.md"];
    }

    [Fact]
    public void EveryBlockCompiles()
    {
        string directory = Directory.CreateTempSubdirectory("kmipkit-guide-").FullName;
        try
        {
            int blocks = 0;
            int number = 0;
            foreach (string page in Pages())
            {
                string text = Read(page);
                MatchCollection found = Block.Matches(text);
                Assert.True(Regex.Count(text, "```csharp") == found.Count, $"{page}: a block this test does not read");
                var usings = new SortedSet<string>(StringComparer.Ordinal);
                var body = new StringBuilder();
                foreach (Match block in found)
                {
                    string code = block.Groups[1].Value;
                    blocks++;
                    // An error names the page and its line.
                    int line = text.AsSpan(0, block.Groups[1].Index).Count('\n') + 1;
                    code = Using.Replace(code, match =>
                    {
                        usings.Add(match.Value);
                        return "\n";
                    });
                    Match member = Member.Match(code);
                    int split = member.Success ? member.Index : code.Length;
                    string lines = code[..split];
                    string wait = lines.Contains("await ", StringComparison.Ordinal) ? "async Task" : "void";
                    body.Append($"static {wait} Block{blocks}() {{\n#line {line} \"{page}\"\n{lines}\n}}\n");
                    body.Append($"#line {line + lines.Count(c => c == '\n')} \"{page}\"\n{code[split..]}\n");
                }
                File.WriteAllText(
                    Path.Combine(directory, $"Page{++number}.cs"), $"{string.Concat(usings)}class Page{number} : Given {{\n{body}}}\n");
            }
            Assert.True(blocks >= 200, $"only {blocks} blocks of C#");

            File.WriteAllText(Path.Combine(directory, "Given.cs"), Given);
            File.WriteAllText(Path.Combine(directory, "Guide.csproj"), $"""
                <Project Sdk="Microsoft.NET.Sdk">
                  <PropertyGroup>
                    <TargetFramework>net10.0</TargetFramework>
                    <LangVersion>12</LangVersion>
                    <Nullable>enable</Nullable>
                    <WarningsAsErrors>nullable</WarningsAsErrors>
                  </PropertyGroup>
                  <ItemGroup>
                    <Reference Include="KmipKit"><HintPath>{typeof(Client).Assembly.Location}</HintPath></Reference>
                  </ItemGroup>
                </Project>
                """);
            (int exit, string output) = Build(directory);
            Assert.True(exit == 0, string.Join('\n', output.Split('\n').Where(line => line.Contains("error", StringComparison.Ordinal)).Distinct()));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static (int Exit, string Output) Build(string directory)
    {
        var start = new ProcessStartInfo(ExamplesTest.LocateDotnet())
        {
            WorkingDirectory = directory,
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        // No process stays behind that would keep the output of this one open.
        foreach (string argument in new[] { "build", "--nologo", "-v:q", "-nodeReuse:false", "-p:UseSharedCompilation=false" })
        {
            start.ArgumentList.Add(argument);
        }
        using Process build = Process.Start(start)!;
        var output = build.StandardOutput.ReadToEndAsync();
        if (!build.WaitForExit(300_000))
        {
            build.Kill(entireProcessTree: true);
            Assert.Fail("dotnet build does not end");
        }
        return (build.ExitCode, output.GetAwaiter().GetResult());
    }
}
