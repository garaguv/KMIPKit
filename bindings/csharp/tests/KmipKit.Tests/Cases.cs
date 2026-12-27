#nullable enable

using System;
using System.IO;
using System.Linq;

namespace KmipKit.Tests;

/// <summary>The data of the common tests (tests/common/cases.txt).</summary>
internal static class Cases
{
    /// <summary>The bytes that a line has in hexadecimal; <c>-</c> is none.</summary>
    internal static byte[] Unhex(string digits) => digits == "-" ? [] : Convert.FromHexString(digits);

    /// <summary>The fields of each <c>data</c> line of the case <paramref name="name"/>.</summary>
    internal static string[][] Rows(string name)
    {
        string[] lines = File.ReadAllLines(
            Path.Combine(TestServer.RepositoryRoot(), "tests", "common", "cases.txt"));
        string[][] rows = [.. lines.SkipWhile(line => line != "case " + name).Skip(1)
            .TakeWhile(line => !line.StartsWith("case ", StringComparison.Ordinal))
            .Where(line => line.StartsWith("data ", StringComparison.Ordinal))
            .Select(line => line["data ".Length..].Split(' '))];
        return rows.Length > 0 ? rows : throw new ArgumentException($"no data of {name}", nameof(name));
    }
}
