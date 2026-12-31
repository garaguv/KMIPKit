using System;
using System.Collections.Generic;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>
/// What an error knows as values, apart from its text (<see cref="KmipException.Values"/>). What is not of the failure
/// is null, empty or 0.
/// </summary>
/// <param name="RequestedIdentifier">The answer is about another object: the identifier the request named.</param>
/// <param name="AnsweredIdentifier">The identifier that answer carries.</param>
/// <param name="UnreadableAttributes">The tags of the attributes of the answer that are not as KMIP defines them.</param>
/// <param name="ServerVersions">No version of KMIP in common: those the server offered, as <c>"1.4"</c>.</param>
/// <param name="Waited">Every connection of the pool was in use: how long the call waited.</param>
/// <param name="ItemName">
/// The version of KMIP (<paramref name="KmipVersion"/>), or that of the vendor's product (<paramref
/// name="ProductVersion"/>), lacks something of the request: the name of the field, tag or value.
/// </param>
/// <param name="KmipVersion">
/// The version of KMIP that lacks it, or the one of a message the library does not support: <c>"2.1"</c>.
/// </param>
/// <param name="Product">The vendor's product, or the one a profile was asked for.</param>
/// <param name="ProductVersion">Its version: <c>"5.30.0"</c>.</param>
/// <param name="ProductVersions">The profile is not prepared for that version: those it knows.</param>
/// <param name="Tag">
/// The tag of the item that is wrong, missing or not expected in a message. Null for any other failure.
/// </param>
/// <param name="ParentTag">
/// The tag of the structure that lacks it, or that it does not belong in. Null if the failure does not say.
/// </param>
/// <param name="ExpectedTag">
/// The tag that was expected instead of <paramref name="Tag"/>. Null if the failure is not that.
/// </param>
/// <param name="ExpectedType">
/// The type KMIP gives the item, which has another (<see cref="ItemType"/>); null if the failure is not that.
/// </param>
/// <param name="FoundType">The type the item has, or the number that is none; null if the failure does not say.</param>
/// <param name="TtlvProblem">What is wrong with the TTLV: a number without a name is one of a newer kmipkit_c. Null for any other failure.</param>
/// <param name="TtlvValue">
/// The number <paramref name="TtlvProblem"/> is about: the length, the boolean, or the levels a message to send can
/// have. 0 for the others.
/// </param>
/// <param name="TtlvOffset">The byte of the message where the TTLV is wrong, from 0. -1 for any other failure.</param>
/// <param name="ItemPath">Where the JSON or XML is wrong: <c>"ResponseMessage/BatchItem/Operation"</c>.</param>
/// <param name="Problem">What is wrong, alone: with a value of an item, a JSON or XML document or a profile.</param>
/// <param name="Step">
/// What a call of several requests was doing when it stopped, and how to go on (<paramref name="Interrupted"/>). The
/// other values are those of that failure.
/// </param>
/// <param name="ProfileFile">A profile was refused: its file, if it was read from one.</param>
/// <param name="ProfileLine">The line, from 1; 0 when it is about the whole profile.</param>
/// <param name="ProfileColumn">The column, from 1; 0 with no line.</param>
/// <param name="ProfileKey">The key the problem is in: <c>"settings[2].value"</c>.</param>
/// <param name="Missing">
/// Whether the item <paramref name="Tag"/> is missing in the structure <paramref name="ParentTag"/>.
/// </param>
/// <param name="Unexpected">
/// Whether the item <paramref name="Tag"/> does not belong in the structure <paramref name="ParentTag"/>, or is in it
/// more times than KMIP allows.
/// </param>
/// <param name="Setting">
/// A setting of TLS cannot be used: which, by the name of its field in C (<c>"key_passphrase"</c>), the same word in
/// every language. From 1.5.0 on.
/// </param>
/// <param name="Interrupted">
/// A call of several requests stopped after one of them did something, or may have: the next four say what. From 2.0.0
/// on.
/// </param>
/// <param name="During">
/// The request that did not go well (<see cref="Spec.Operation"/>). Null for any other failure. From 2.0.0 on.
/// </param>
/// <param name="MayRepeat">Whether making the same call again can do nothing twice. From 2.0.0 on.</param>
/// <param name="Done">What was done to objects of the program, in order. From 2.0.0 on.</param>
/// <param name="Left">What the call made and is in the server, or may be. From 2.0.0 on.</param>
public sealed record ErrorValues(
    string? RequestedIdentifier,
    string? AnsweredIdentifier,
    IReadOnlyList<uint> UnreadableAttributes,
    IReadOnlyList<string> ServerVersions,
    TimeSpan? Waited,
    string? ItemName,
    string? KmipVersion,
    string? Product,
    string? ProductVersion,
    IReadOnlyList<string> ProductVersions,
    uint? Tag,
    uint? ParentTag,
    uint? ExpectedTag,
    uint? ExpectedType,
    uint? FoundType,
    TtlvProblem? TtlvProblem,
    ulong TtlvValue,
    long TtlvOffset,
    string? ItemPath,
    string? Problem,
    string? Step,
    string? ProfileFile,
    int ProfileLine,
    int ProfileColumn,
    string? ProfileKey,
    bool Missing,
    bool Unexpected,
    string? Setting,
    bool Interrupted,
    uint? During,
    bool MayRepeat,
    IReadOnlyList<Done> Done,
    IReadOnlyList<Left> Left)
{
    /// <summary>A copy of the values the error has, or null.</summary>
    internal static unsafe ErrorValues? Of(nint error)
    {
        nint pointer = Native.kmip_error_get_values(error);
        if (pointer == 0)
        {
            return null;
        }
        var v = *(KmipErrorValues*)pointer;
        var problem = (TtlvProblem)v.TtlvProblem;
        return new ErrorValues(
            NativeRead.Text(v.RequestedIdentifier),
            NativeRead.Text(v.AnsweredIdentifier),
            NativeRead.UIntList(v.UnreadableAttributes) ?? [],
            NativeRead.Texts(v.ServerVersions) ?? [],
            v.WaitedMs < 0 ? null : TimeSpan.FromMilliseconds(v.WaitedMs),
            NativeRead.Text(v.ItemName),
            NativeRead.Text(v.KmipVersion),
            NativeRead.Text(v.Product),
            NativeRead.Text(v.ProductVersion),
            NativeRead.Texts(v.ProductVersions) ?? [],
            Said(v.Tag, problem == KmipKit.TtlvProblem.InvalidTag),
            Said(v.ParentTag, false),
            Said(v.ExpectedTag, false),
            Said(v.ExpectedType, false),
            Said(v.FoundType, problem == KmipKit.TtlvProblem.UnknownItemType),
            problem == 0 ? null : problem,
            v.TtlvValue,
            v.TtlvOffset,
            NativeRead.Text(v.ItemPath),
            NativeRead.Text(v.Problem),
            NativeRead.Text(v.Step),
            NativeRead.Text(v.ProfileFile),
            (int)v.ProfileLine,
            (int)v.ProfileColumn,
            NativeRead.Text(v.ProfileKey),
            v.Missing != 0,
            v.Unexpected != 0,
            NativeRead.Text(v.Setting),
            v.Interrupted != 0,
            Said(v.During, false),
            v.MayRepeat != 0,
            KmipKit.Done.List(v.Done),
            KmipKit.Left.List(v.Left));
    }

    /// <summary>A zero is a value when it is what is wrong, and no value otherwise.</summary>
    private static uint? Said(uint value, bool wrong) => value != 0 || wrong ? value : null;
}

/// <summary>
/// Something a call of several requests did to an object of the program (<see cref="ErrorValues.Done"/>). From 2.0.0 on.
/// </summary>
/// <param name="Operation">What was asked for (<see cref="Spec.Operation"/>).</param>
/// <param name="Object">The object; null if it is of none.</param>
/// <param name="Sure">False if its answer did not come.</param>
public sealed record Done(uint Operation, Id? Object, bool Sure)
{
    internal static unsafe IReadOnlyList<Done> List(KmipDoneList list)
    {
        var all = new Done[checked((int)list.Count)];
        for (int i = 0; i < all.Length; i++)
        {
            var d = ((KmipDone*)list.Items)[i];
            all[i] = new Done(d.Operation, d.HasObject != 0 ? NativeRead.Id(d.Object) : null, d.Sure != 0);
        }
        return Array.AsReadOnly(all);
    }
}

/// <summary>
/// Something a call of several requests made and could not take away (<see cref="ErrorValues.Left"/>). From 2.0.0 on.
/// </summary>
/// <param name="Object">Its identifier; null if it is not known: look for its name.</param>
/// <param name="Name">Its Name, or null if the call gave it none.</param>
/// <param name="ObjectType">What it is (<see cref="Spec.ObjectType"/>).</param>
/// <param name="Sure">False if it may exist, now or in a while.</param>
/// <param name="Why">Why it was not taken away.</param>
public sealed record Left(Id? Object, string? Name, uint ObjectType, bool Sure, string Why)
{
    internal static unsafe IReadOnlyList<Left> List(KmipLeftList list)
    {
        var all = new Left[checked((int)list.Count)];
        for (int i = 0; i < all.Length; i++)
        {
            var l = ((KmipLeft*)list.Items)[i];
            all[i] = new Left(
                l.HasObject != 0 ? NativeRead.Id(l.Object) : null,
                NativeRead.Text(l.Name),
                l.ObjectType,
                l.Sure != 0,
                NativeRead.Text(l.Why) ?? string.Empty);
        }
        return Array.AsReadOnly(all);
    }
}

/// <summary>
/// One thing that is wrong in the file of a vendor or of a profile (<see cref="KmipException.Problems"/>). From 1.6.0 on.
/// </summary>
/// <param name="Line">The line, from 1; 0 when it is about the whole file.</param>
/// <param name="Column">The column, from 1; 0 with no line.</param>
/// <param name="Key">The key it is in: <c>"tags[0].value"</c>; null if none.</param>
/// <param name="Message">What is wrong.</param>
public sealed record LoadProblem(int Line, int Column, string? Key, string Message)
{
    /// <summary>A copy of those of an error.</summary>
    internal static unsafe IReadOnlyList<LoadProblem> List(nint error)
    {
        var problems = new LoadProblem[checked((int)Native.kmip_error_problem_count(error))];
        for (int i = 0; i < problems.Length; i++)
        {
            var p = *(KmipLoadProblem*)Native.kmip_error_problem_at(error, (nuint)i);
            problems[i] = new LoadProblem(
                (int)p.Line, (int)p.Column, NativeRead.Text(p.Key), NativeRead.Text(p.Message) ?? string.Empty);
        }
        return Array.AsReadOnly(problems);
    }
}

/// <summary>
/// How a request was written that the server refused (<see cref="KmipException.Sent"/>): what tells whether a setting of
/// the connection may be why. From 1.6.0 on.
/// </summary>
/// <param name="Operation">
/// The operation refused (<see cref="Spec.Operation"/>, or the number of a vendor's); 0 if it is not known.
/// </param>
/// <param name="Encoding">The encoding of the connection, or null if it is not known.</param>
/// <param name="Settings">
/// The settings that wrote the request: the call's, then the connection's, then its profile's. What none says is the
/// standard's.
/// </param>
/// <param name="Profile">The profile of the connection, or null if it has none.</param>
public sealed record Sent(uint Operation, Encoding? Encoding, Settings Settings, Profile? Profile)
{
    // Null for KMIP_ENCODING_UNKNOWN.
    internal static Encoding? Known(uint encoding) =>
        encoding == uint.MaxValue ? null : (Encoding)encoding;

    /// <summary>A copy of what the error says, or null.</summary>
    internal static unsafe Sent? Of(nint error)
    {
        nint pointer = Native.kmip_error_sent(error);
        if (pointer == 0)
        {
            return null;
        }
        var sent = *(KmipSent*)pointer;
        return new Sent(
            sent.Operation,
            Known(sent.Encoding),
            Settings.FromNative(*(KmipSettings*)sent.Settings),
            sent.Profile == 0 ? null : new Profile(sent.Profile));
    }
}
