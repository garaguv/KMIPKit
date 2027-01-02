#nullable enable

using System;
using System.Collections.Generic;
using KmipKit;

namespace KmipKit.Verify;

/// <summary>
/// What a server's documentation says it supports, read from a file, so that
/// the report can compare it with what the checks measure. The format is
/// described at the top of verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims; it
/// is the same file the Rust and C verifiers read.
/// </summary>
public sealed class Claims
{
    /// <summary>What the documentation says about one row, for one KMIP version.</summary>
    public enum Claim
    {
        /// <summary>Supported.</summary>
        Yes,
        /// <summary>Not implemented.</summary>
        No,
        /// <summary>Not defined in that KMIP version.</summary>
        NotApplicable,
        /// <summary>Not mentioned.</summary>
        Unlisted,
        /// <summary>
        /// Not covered: the file says nothing of that KMIP version, or has no section for the table.
        /// Nothing is compared.
        /// </summary>
        NotCovered,
    }

    private sealed record Row(List<Claim> Values, string Remark);

    private string _product = string.Empty;
    private string _source = string.Empty;
    private readonly List<KmipVersion> _versions = new();
    private readonly Dictionary<Area, string> _sources = new();
    private readonly HashSet<Area> _tables = new();
    private readonly Dictionary<string, Row> _rows = new(StringComparer.Ordinal);

    private Claims() { }

    private static string Key(Area area, string row) => area + "\0" + row;

    /// <summary>The version with that label ("2.1"), or null.</summary>
    public static KmipVersion? VersionFromLabel(string label)
    {
        foreach (KmipVersion v in KmipVersionExtensions.All)
        {
            if (v.Label() == label)
            {
                return v;
            }
        }
        return null;
    }

    /// <summary>
    /// Reads a claims file's text.
    /// </summary>
    /// <exception cref="ArgumentException">Saying the line that is wrong.</exception>
    public static Claims Parse(string fileText)
    {
        var c = new Claims();
        Catalogue.Table? current = null;
        string[] lines = fileText.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        int count = lines.Length;
        if (count > 0 && lines[count - 1].Length == 0)
        {
            count--;
        }
        for (int number = 1; number <= count; number++)
        {
            string line = lines[number - 1].Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }
            try
            {
                current = c.ReadLine(current, line);
            }
            catch (ArgumentException e)
            {
                throw new ArgumentException($"line {number}: {e.Message}");
            }
        }
        if (c._versions.Count == 0)
        {
            throw new ArgumentException("no \"versions:\" line");
        }
        return c;
    }

    private Catalogue.Table? ReadLine(Catalogue.Table? current, string line)
    {
        if (line.StartsWith('[') && line.EndsWith(']'))
        {
            string key = line[1..^1].Trim();
            foreach (Catalogue.Table t in Catalogue.Tables)
            {
                if (t.Key == key)
                {
                    _tables.Add(t.Area);
                    return t;
                }
            }
            throw new ArgumentException($"no table is called {key}");
        }
        int equals = line.IndexOf(" = ", StringComparison.Ordinal);
        if (equals >= 0)
        {
            if (current is null)
            {
                throw new ArgumentException("a row before any [table]");
            }
            ReadRow(current, line[..equals], line[(equals + 3)..]);
            return current;
        }
        int colon = line.IndexOf(':');
        string name = colon >= 0 ? line[..colon] : string.Empty;
        string value = colon >= 0 ? line[(colon + 1)..].Trim() : string.Empty;
        if (name == "source")
        {
            if (current is null)
            {
                _source = value;
            }
            else
            {
                _sources[current.Area] = value;
            }
            return current;
        }
        if (name == "product" && current is null)
        {
            _product = value;
            return current;
        }
        if (name == "versions" && current is null)
        {
            foreach (string label in value.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries))
            {
                KmipVersion? version = VersionFromLabel(label);
                if (version is null)
                {
                    throw new ArgumentException($"{label} is not a KMIP version");
                }
                if (_versions.Count == KmipVersionExtensions.All.Length)
                {
                    throw new ArgumentException("more versions than KMIPKit speaks");
                }
                _versions.Add(version.Value);
            }
            return current;
        }
        throw new ArgumentException($"cannot read \"{line}\"");
    }

    /// <summary>Reads "Name = claim claim | remark" (already split at " = ").</summary>
    private void ReadRow(Catalogue.Table table, string name, string rest)
    {
        if (!table.HasRow(name))
        {
            throw new ArgumentException($"the table {table.Key} has no row {name}");
        }
        int bar = rest.IndexOf(" | ", StringComparison.Ordinal);
        string values = (bar >= 0 ? rest[..bar] : rest).Trim();
        var read = new List<Claim>();
        foreach (string word in values.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries))
        {
            read.Add(word switch
            {
                "yes" => Claim.Yes,
                "no" => Claim.No,
                "n/a" => Claim.NotApplicable,
                "-" => Claim.Unlisted,
                _ => throw new ArgumentException($"{word} is not yes, no, n/a or -"),
            });
        }
        if (read.Count == 1)
        {
            while (read.Count < _versions.Count)
            {
                read.Add(read[0]);
            }
        }
        if (read.Count != _versions.Count)
        {
            throw new ArgumentException($"{read.Count} claims for {_versions.Count} versions");
        }
        _rows[Key(table.Area, name)] = new Row(read, bar >= 0 ? rest[(bar + 3)..].Trim() : string.Empty);
    }

    /// <summary>The product and version the claims are about.</summary>
    public string Product => _product;

    /// <summary>Where they were read.</summary>
    public string Source => _source;

    /// <summary>
    /// What is claimed about a row in a KMIP version: NotCovered if the file does not have the
    /// version or a section for the table, Unlisted if it has both and not the row.
    /// </summary>
    public Claim ClaimOf(Area area, string row, KmipVersion version)
    {
        int index = _versions.IndexOf(version);
        if (index < 0 || !_tables.Contains(area))
        {
            return Claim.NotCovered;
        }
        return _rows.TryGetValue(Key(area, row), out Row? found) ? found.Values[index] : Claim.Unlisted;
    }

    /// <summary>The remark about a row; empty if there is none.</summary>
    public string Remark(Area area, string row) =>
        _rows.TryGetValue(Key(area, row), out Row? found) ? found.Remark : string.Empty;

    /// <summary>Where the claims of a table were read, or null.</summary>
    public string? SourceOf(Area area) =>
        _sources.TryGetValue(area, out string? src) ? src : null;
}
