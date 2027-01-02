#nullable enable

using System.Collections.Generic;
using System.Linq;

namespace KmipKit.Verify;

/// <summary>
/// One check, in one configuration.
/// </summary>
public sealed class Record
{
    public Record(Area area, string row, string variant, string sent, Config config, Outcome outcome,
        IEnumerable<string> notes)
    {
        Area = area;
        Row = row;
        Variant = variant;
        Sent = sent;
        Config = config;
        Outcome = outcome;
        Notes = notes.ToArray();
    }

    public Area Area { get; }
    public string Row { get; }
    public string Variant { get; }
    public string Sent { get; }
    public Config Config { get; }
    public Outcome Outcome { get; }
    public IReadOnlyList<string> Notes { get; }
}
