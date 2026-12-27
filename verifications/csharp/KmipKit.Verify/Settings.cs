#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Verify;

/// <summary>
/// What the server applies to every request without being asked: its Constraints, or its
/// defaults. They change what a check gets, so they are looked at before the first one,
/// whatever the suites, and again at the end: a run must not leave others, and whoever
/// reads a failure must know that it may be theirs (docs/decisions/0082).
/// </summary>
public sealed class Setting
{
    /// <summary>The constraints, with Get Constraints and Set Constraints.</summary>
    public static readonly Setting Constraints = new("constraints", Tag.Constraint,
        client =>
        {
            GetConstraintsResponse answer = client.GetConstraints(new GetConstraintsRequest());
            return Whole(answer.Constraints, answer);
        },
        (client, had) =>
        {
            try
            {
                client.SetConstraints(new SetConstraintsRequest().WithConstraints(had));
            }
            catch (KmipException) when (had is null)
            {
                // None are taken away as the test cases TC-MD-22 to 24 do (no Constraints)
                // and, if a server refuses that, with an empty Constraints (2.1 Table 325
                // has the field REQUIRED).
                client.SetConstraints(new SetConstraintsRequest().WithConstraints(Item.Structure(Tag.Constraints)));
            }
        });

    /// <summary>The defaults, which Query says, with Set Defaults.</summary>
    public static readonly Setting Defaults = new("defaults", Tag.ObjectDefaults,
        client =>
        {
            QueryResponse answer = client.Query(
                new QueryRequest().WithQueryFunctions([QueryFunction.QueryDefaultsInformation]));
            return Whole(answer.DefaultsInformation, answer);
        },
        (client, had) => client.SetDefaults(new SetDefaultsRequest().WithDefaultsInformation(had)));

    private readonly uint _each;
    private readonly Func<Client, Item?> _read;
    private readonly Action<Client, Item?> _write;

    private Setting(string what, uint each, Func<Client, Item?> read, Action<Client, Item?> write)
    {
        What = what;
        _each = each;
        _read = read;
        _write = write;
    }

    /// <summary>Its name in the messages.</summary>
    public string What { get; }

    /// <summary>
    /// What was read, null if it is empty, if nothing of the answer was left unread: the
    /// flexible way keeps apart what it does not understand, and then this is not all there is.
    /// </summary>
    private static Item? Whole(Item? item, Response answer)
    {
        if (answer.UnreadAttributes.Count > 0)
        {
            throw new KmipException(ErrorKind.InvalidResponse, "a part of the answer could not be read");
        }
        return item is null || item.Count == 0 ? null : item;
    }

    /// <summary>What the server has, null if none, read on a connection of its own.</summary>
    private Item? ReadNow(Config config, Way way)
    {
        using Client client = config.Connect(way, Reach.Run);
        return _read(client);
    }

    private void WriteNow(Config config, Way way, Item? had)
    {
        using Client client = config.Connect(way, Reach.Run);
        _write(client, had);
    }

    /// <summary>
    /// Runs <paramref name="body"/>, which changes this setting of the whole server, and
    /// leaves the server with the one it had, whatever happened in between.
    ///
    /// It is read and compared the standard way, always: the flexible one reads an answer
    /// without what it does not understand, and that would be put back without it. What
    /// cannot be read cannot be put back, and then nothing is changed. It is put back on a
    /// connection of its own, since the one of the check may be what failed.
    /// </summary>
    public T Keeping<T>(Session s, Func<T> body)
    {
        Item? had;
        try
        {
            had = ReadNow(s.Config, Way.Standard);
        }
        catch (KmipException e)
        {
            Fail failed = Session.FailFrom($"read the {What}", e);
            throw failed.Outcome.Kind == Outcome.OutcomeKind.NotInVersion ? failed
                : Fail.NotRun($"the {What} of the server cannot be read, so they could not be put back ({failed.Outcome.Text})");
        }
        T done;
        try
        {
            done = body();
        }
        catch (Exception)
        {
            PutBack(s, had);
            throw;
        }
        if (PutBack(s, had) is string left)
        {
            throw Fail.Wrong($"the {What} of before were not put back: {left}");
        }
        return done;
    }

    /// <summary>
    /// Null if the server has again what it had; else why not, which is said even if the
    /// check failed: somebody has to look at the server.
    /// </summary>
    private string? PutBack(Session s, Item? had)
    {
        string left = string.Empty;
        // The second time, in case the server takes only that.
        foreach (Way way in new[] { Way.Standard, Way.Flexible })
        {
            string? failed = null;
            try
            {
                WriteNow(s.Config, way, had);
            }
            catch (KmipException e)
            {
                failed = e.Message;
            }
            try
            {
                if (Equals(ReadNow(s.Config, Way.Standard), had))
                {
                    return null;
                }
                left = failed ?? "the server says others";
            }
            catch (KmipException e)
            {
                left = failed ?? e.Message;
            }
        }
        s.Leave($"the {What} of before, not put back ({left})");
        return left;
    }

    /// <summary>Asks the server, in the newest version of the run that has it.</summary>
    internal Found Look(IReadOnlyList<Config> configs)
    {
        // The first transport of each version.
        foreach (Config config in configs.DistinctBy(c => c.Version).OrderByDescending(c => c.Version))
        {
            string why = string.Empty;
            bool notInVersion = false;
            foreach (Way way in new[] { Way.Standard, Way.Flexible })
            {
                try
                {
                    Item? item = ReadNow(config, way);
                    return item is null ? new Found(FoundKind.None) : new Found(FoundKind.Some, item, Words(item));
                }
                catch (KmipException e) when (e.Kind == ErrorKind.InvalidRequest && e.IsNotInVersion)
                {
                    notInVersion = true;
                    break;
                }
                catch (KmipException e) when (e.Kind == ErrorKind.Server
                    && e.ResultReason is ResultReason.OperationNotSupported or ResultReason.FeatureNotSupported)
                {
                    return new Found(FoundKind.NoFunction);
                }
                catch (KmipException e)
                {
                    why = e.Message;
                }
            }
            if (!notInVersion)
            {
                return new Found(FoundKind.Unreadable, null, why);
            }
        }
        return new Found(FoundKind.NoFunction);
    }

    /// <summary>
    /// The constraints, or the defaults, in words: the types of object and the attributes.
    /// The names of the groups, and the values that may say something of somebody, are not
    /// in them.
    /// </summary>
    private string Words(Item item) => string.Join("; ", item.ChildrenWith(_each).Select(one =>
    {
        IEnumerable<Item> types = one.ChildrenWith(Tag.ObjectType)
            .Concat(one.Child(Tag.ObjectTypes)?.ChildrenWith(Tag.ObjectType) ?? []);
        string words = string.Join(", ", types.Select(type => Kit.EnumName(Tag.ObjectType, type.EnumerationValue ?? 0)));
        if (words.Length == 0)
        {
            words = "every type of object";
        }
        if (one.Child(Tag.ObjectGroups) is Item groups)
        {
            words += $" in {groups.Count} object groups";
        }
        if (one.Child(Tag.Attributes) is Item { Count: > 0 } attributes)
        {
            words += $" ({string.Join(", ", attributes.Children.Select(AttributeWords))})";
        }
        return words;
    }));

    /// <summary>An attribute, with its value only if it says nothing of anybody.</summary>
    private static string AttributeWords(Item attribute)
    {
        string? value = attribute.Tag switch
        {
            Tag.CryptographicAlgorithm when attribute.EnumerationValue is uint named => Kit.EnumName(attribute.Tag, named),
            Tag.CryptographicLength => attribute.IntegerValue?.ToString(),
            Tag.Sensitive or Tag.Extractable => attribute.BooleanValue?.ToString().ToLowerInvariant(),
            _ => null,
        };
        return Kit.TagLabel(attribute.Tag) + (value is null ? ", whose value is not shown" : $" {value}");
    }

    internal enum FoundKind
    {
        /// <summary>The server says that it has none.</summary>
        None,
        /// <summary>It has, and which.</summary>
        Some,
        /// <summary>It has no such function, or no version of the run has it.</summary>
        NoFunction,
        /// <summary>Nobody knows, and why.</summary>
        Unreadable,
    }

    /// <summary>
    /// What was found at one moment: whole, to be compared and never shown (Some), and in
    /// words, to be shown (Some), or why it could not be read (Unreadable).
    /// </summary>
    internal sealed record Found(FoundKind Kind, Item? Item = null, string Text = "")
    {
        internal string InWords => Kind switch
        {
            FoundKind.None => "none",
            FoundKind.NoFunction => "the server no longer says",
            FoundKind.Unreadable => $"they could not be read ({Text})",
            _ => Text,
        };
    }
}

/// <summary>The constraints and the defaults of the server, at one moment.</summary>
public sealed class ServerSettings
{
    private static readonly Setting[] Both = [Setting.Constraints, Setting.Defaults];

    private readonly Setting.Found[] _found;

    /// <summary>Asks the server, in the newest version of the run that has each.</summary>
    public ServerSettings(IReadOnlyList<Config> configs) =>
        _found = Both.Select(setting => setting.Look(configs)).ToArray();

    /// <summary>What the screen and the report say of them before the checks.</summary>
    public Told Before()
    {
        var told = new Told([], []);
        foreach ((Setting setting, Setting.Found found) in Both.Zip(_found))
        {
            string what = setting.What;
            switch (found.Kind)
            {
                case Setting.FoundKind.None:
                    told.Notes.Add($"The server says that it has no {what} of its own: it was asked before the checks.");
                    break;
                case Setting.FoundKind.NoFunction:
                    told.Notes.Add($"The server has no way to say its {what}: it was asked before the checks. If it has any, "
                        + "a failure may be theirs.");
                    break;
                case Setting.FoundKind.Some:
                    told.Warnings.Add($"The server has {what} of its own: {found.Text}. They apply to what this program asks "
                        + "too: the server may refuse a request or fill it in, so a failure may be theirs.");
                    break;
                default:
                    told.Warnings.Add($"Nobody knows whether the server has {what} of its own: they could not be read "
                        + $"({found.Text}). If it has, a failure may be theirs.");
                    break;
            }
        }
        return told;
    }

    /// <summary>
    /// After the checks: one warning for each that is not what it was. What was not known
    /// before cannot be compared.
    /// </summary>
    public List<string> Changed(ServerSettings now)
    {
        var warnings = new List<string>();
        for (int i = 0; i < Both.Length; i++)
        {
            Setting.Found before = _found[i];
            if (before.Kind is Setting.FoundKind.None or Setting.FoundKind.Some && before != now._found[i])
            {
                warnings.Add($"The {Both[i].What} of the server are not those of before the run. Before: "
                    + $"{before.InWords}. Now: {now._found[i].InWords}. If nobody else changed them, put them back by hand.");
            }
        }
        return warnings;
    }
}

/// <summary>
/// What the screen and the report say of the settings of the server: what may change the
/// results, or did change during the run; and that they were looked at, and there is
/// nothing to warn of.
/// </summary>
public sealed record Told(List<string> Warnings, List<string> Notes)
{
    /// <summary>
    /// What goes next to the result of a suite with failures, if the server has constraints
    /// or defaults of its own, or nobody knows.
    /// </summary>
    public string Beside(Report.SuiteTally tally) => Warnings.Count > 0 && tally.Fail > 0
        ? " (see the WARNING: a failure may be of the server's settings)" : string.Empty;
}
