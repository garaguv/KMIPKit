#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;

namespace KmipKit.Verify;

/// <summary>A folder for the files of a check, removed when it ends.</summary>
internal sealed class Folder : IDisposable
{
    private readonly string _path;

    public Folder(Session s) => _path = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), s.Name())).FullName;

    /// <summary>Its name, which no other check of any run has.</summary>
    public string Name => Path.GetFileName(_path);

    public string File(string name) => Path.Combine(_path, name);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_path, true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Only a temporary folder is left behind.
        }
    }
}

/// <summary>What this program carries: the data of the common tests (tests/common/cases.txt) and the keys to register.</summary>
internal static class Common
{
    /// <summary>The fields of each <c>data</c> line of a case.</summary>
    public static List<string[]> Data(string name)
    {
        using Stream list = Assembly.GetExecutingAssembly().GetManifestResourceStream("cases.txt")!;
        using var reader = new StreamReader(list);
        List<string[]> found = reader.ReadToEnd().Split('\n').Select(line => line.TrimEnd('\r'))
            .SkipWhile(line => line != "case " + name).Skip(1)
            .TakeWhile(line => !line.StartsWith("case ", StringComparison.Ordinal))
            .Where(line => line.StartsWith("data ", StringComparison.Ordinal))
            .Select(line => line["data ".Length..].Split(' ')).ToList();
        return found.Count > 0 ? found : throw new InvalidOperationException($"no data of {name}");
    }

    /// <summary>A key of verifications/fixtures/post-quantum, which is in this program.</summary>
    public static byte[] PostQuantum(string file)
    {
        using Stream key = Assembly.GetExecutingAssembly().GetManifestResourceStream(file)!;
        using var bytes = new MemoryStream();
        key.CopyTo(bytes);
        return bytes.ToArray();
    }

    /// <summary>The bytes a line has in hexadecimal; <c>-</c> is none.</summary>
    public static byte[] Unhex(string text) => text == "-" ? [] : Convert.FromHexString(text);
}
