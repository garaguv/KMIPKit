#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;

namespace KmipKit;

/// <summary>What happened to an object of a <see cref="Transfer"/>.</summary>
public enum TransferOutcome : uint
{
    /// <summary>This run put the object in the target, and both servers say the same of it.</summary>
    Moved = Abi.TransferOutcomeMoved,
    /// <summary>It was there already, by an earlier run, and both servers say the same of it.</summary>
    AlreadyThere = Abi.TransferOutcomeAlreadyThere,
    /// <summary>Only in a rehearsal: it would be moved.</summary>
    WouldMove = Abi.TransferOutcomeWouldMove,
    /// <summary>It is in the target, and the servers do not say the same of it or it could not be compared: the reason says
    /// which.</summary>
    Differs = Abi.TransferOutcomeDiffers,
    /// <summary>It is not in the target, or it is not known.</summary>
    NotMoved = Abi.TransferOutcomeNotMoved,
}

/// <summary>How a <see cref="Transfer"/> makes an object in the target.</summary>
public enum TransferWay : uint
{
    /// <summary>With <em>Import</em>, which takes the state, the dates and the identifier.</summary>
    Import = Abi.TransferWayImport,
    /// <summary>With <em>Register</em>, and its state rebuilt with other operations.</summary>
    Register = Abi.TransferWayRegister,
}

/// <summary>How the material of an object travels in a <see cref="Transfer"/>.</summary>
public enum TransferMaterial : uint
{
    /// <summary>Wrapped by the source with the key both servers have.</summary>
    Wrapped = Abi.TransferMaterialWrapped,
    /// <summary>Wrapped with another key, as the source keeps it.</summary>
    AsStored = Abi.TransferMaterialAsStored,
    /// <summary>Not secret: a certificate, a public key.</summary>
    Public = Abi.TransferMaterialPublic,
    /// <summary>In clear through the memory of this process.</summary>
    Clear = Abi.TransferMaterialClear,
}

/// <summary>What became of an object of the source.</summary>
/// <param name="SourceId">Its <em>Unique Identifier</em> in the source; empty if it has a zero character, and
/// <paramref name="Reason"/> says so.</param>
/// <param name="TargetId">That in the target; null if it is not there, or if it has a zero character, and
/// <paramref name="Reason"/> says so.</param>
/// <param name="ObjectType">Its <em>Object Type</em>, by its name in KMIP; null if the source did not say.</param>
/// <param name="Name">Its first <em>Name</em>; null if it has none.</param>
/// <param name="Outcome">What happened to it.</param>
/// <param name="Reason">Why it was not moved, or differs; null otherwise.</param>
/// <param name="Way">How it is made in the target; null if it did not get there.</param>
/// <param name="Material">How its material travels; null if it did not get there.</param>
/// <param name="Lost">What the target does not have of it, each with its reason.</param>
/// <param name="Compared">What both servers say the same of. Only <c>Digest</c> and <c>Use</c> say that it is the same
/// key.</param>
/// <param name="NotCompared">What could not be compared, and why.</param>
public sealed record TransferredObject(
    string SourceId,
    string? TargetId,
    string? ObjectType,
    string? Name,
    TransferOutcome Outcome,
    string? Reason,
    TransferWay? Way,
    TransferMaterial? Material,
    IReadOnlyList<string> Lost,
    IReadOnlyList<string> Compared,
    IReadOnlyList<string> NotCompared);

/// <summary>What <see cref="Transfer.Run"/> did: a copy, with nothing to dispose.</summary>
/// <param name="Complete">Whether the run got to its end, every object is in the target (or would be, in a rehearsal) and
/// the servers say nothing different of any. What was lost on the way, and what could not be compared, is in each
/// object.</param>
/// <param name="Stopped">Why the run stopped before its end; null if it did not. A connection that was lost or a journal
/// that could not be written, and then run it again; a source that gave in clear a key it was asked for wrapped, or that
/// does not list all of its objects.</param>
/// <param name="DryRun">Whether it was a rehearsal.</param>
/// <param name="Source">The name the source was given.</param>
/// <param name="Notes">What there is to say of the run as a whole.</param>
/// <param name="Objects">Each object, in the order they were moved.</param>
/// <param name="Text">The report for people.</param>
/// <param name="Json">The report as one JSON document.</param>
/// <param name="Csv">The table of identifiers, <c>source_id,target_id,object_type,name,outcome</c>, with a line for each
/// object that is in the target, but for one with a zero character in an identifier. What a spreadsheet would run as a
/// formula has a <c>'</c> before it.</param>
public sealed record TransferReport(
    bool Complete,
    string? Stopped,
    bool DryRun,
    string Source,
    IReadOnlyList<string> Notes,
    IReadOnlyList<TransferredObject> Objects,
    string Text,
    string Json,
    string Csv)
{
    internal static unsafe TransferReport Read(nint r)
    {
        var notes = new List<string>();
        nuint noteCount = Native.kmip_transfer_report_note_count(r);
        for (nuint i = 0; i < noteCount; i++)
        {
            notes.Add(NativeRead.Text(Native.kmip_transfer_report_note(r, i)) ?? "");
        }
        var objects = new List<TransferredObject>();
        nuint objectCount = Native.kmip_transfer_report_object_count(r);
        for (nuint i = 0; i < objectCount; i++)
        {
            KmipTransferredObject o = *(KmipTransferredObject*)Native.kmip_transfer_report_object(r, i);
            objects.Add(new TransferredObject(
                NativeRead.Text(o.SourceId) ?? "",
                NativeRead.Text(o.TargetId),
                NativeRead.Text(o.ObjectType),
                NativeRead.Text(o.Name),
                (TransferOutcome)o.Outcome,
                NativeRead.Text(o.Reason),
                o.Way == 0 ? null : (TransferWay)o.Way,
                o.Material == 0 ? null : (TransferMaterial)o.Material,
                NativeRead.Texts(o.Lost) ?? [],
                NativeRead.Texts(o.Compared) ?? [],
                NativeRead.Texts(o.NotCompared) ?? []));
        }
        return new TransferReport(
            Native.kmip_transfer_report_complete(r),
            NativeRead.Text(Native.kmip_transfer_report_stopped(r)),
            Native.kmip_transfer_report_dry_run(r),
            NativeRead.Text(Native.kmip_transfer_report_source(r)) ?? "",
            notes.AsReadOnly(),
            objects.AsReadOnly(),
            NativeRead.Text(Native.kmip_transfer_report_text(r)) ?? "",
            NativeRead.Text(Native.kmip_transfer_report_json(r)) ?? "",
            NativeRead.Text(Native.kmip_transfer_report_csv(r)) ?? "");
    }
}

/// <summary>
/// How a <see cref="Transfer"/> is done. It has to say what is moved, <see cref="Everything"/> or <see cref="Only"/>;
/// and secret material is not, by default: say how it may travel with <see cref="WithWrappingKey"/> or <see cref="AllowClearMaterial"/>.
/// </summary>
public sealed class TransferOptions
{
    /// <summary>A rehearsal: asks both servers and says what would happen to each object. Nothing is written in either,
    /// nor is the journal written. Default: false.</summary>
    public bool DryRun { get; set; }

    /// <summary>All that the client of the source can see. Either this or <see cref="Only"/> has to be given, and not both.
    /// Default: false. From 2.0.0 on.</summary>
    public bool Everything { get; set; }

    /// <summary>Only these objects, by their <em>Unique Identifier</em> in the source; an empty list moves none. Default:
    /// null, and then <see cref="Everything"/> is needed.</summary>
    public IReadOnlyList<string>? Only { get; set; }

    /// <summary>The key that wraps the others on the way, by its <em>Unique Identifier</em> in the source. With
    /// <see cref="WrappingKeyInTarget"/>. Default: null, none.</summary>
    public string? WrappingKeyInSource { get; set; }

    /// <summary>The same AES key, by its <em>Unique Identifier</em> in the target.</summary>
    public string? WrappingKeyInTarget { get; set; }

    /// <summary>Lets secret material pass in clear through the memory of this process, where it cannot go wrapped.
    /// Default: false, and such an object is not moved.</summary>
    public bool AllowClearMaterial { get; set; }

    /// <summary>Uses <em>Register</em> also if the target has <em>Import</em>. Default: false.</summary>
    public bool RegisterOnly { get; set; }

    /// <summary>Uses each key: the target encrypts or signs, and the key of the source decrypts or verifies. Default: false.</summary>
    public bool CheckUse { get; set; }

    /// <summary>Sets <see cref="DryRun"/>.</summary>
    public TransferOptions WithDryRun(bool dryRun = true) { DryRun = dryRun; return this; }

    /// <summary>Sets <see cref="Everything"/>. From 2.0.0 on.</summary>
    public TransferOptions WithEverything(bool everything = true) { Everything = everything; return this; }

    /// <summary>Sets <see cref="Only"/>.</summary>
    public TransferOptions WithOnly(IReadOnlyList<string>? ids) { Only = ids; return this; }

    /// <summary>The key that wraps the others on the way: the same AES key, Active in both servers. Sets
    /// <see cref="WrappingKeyInSource"/> and <see cref="WrappingKeyInTarget"/>.</summary>
    public TransferOptions WithWrappingKey(string inSource, string inTarget)
    {
        ArgumentNullException.ThrowIfNull(inSource);
        ArgumentNullException.ThrowIfNull(inTarget);
        (WrappingKeyInSource, WrappingKeyInTarget) = (inSource, inTarget);
        return this;
    }

    /// <summary>Sets <see cref="AllowClearMaterial"/>.</summary>
    public TransferOptions WithAllowClearMaterial(bool allow = true) { AllowClearMaterial = allow; return this; }

    /// <summary>Sets <see cref="RegisterOnly"/>.</summary>
    public TransferOptions WithRegisterOnly(bool registerOnly = true) { RegisterOnly = registerOnly; return this; }

    /// <summary>Sets <see cref="CheckUse"/>.</summary>
    public TransferOptions WithCheckUse(bool checkUse = true) { CheckUse = checkUse; return this; }

    internal unsafe nint Write(MarshalArena arena)
    {
        var o = (KmipTransferOptions*)arena.Alloc((nuint)sizeof(KmipTransferOptions));
        o->Size = (nuint)sizeof(KmipTransferOptions);
        o->DryRun = (byte)(DryRun ? 1 : 0);
        o->Everything = (byte)(Everything ? 1 : 0);
        o->AllowClearMaterial = (byte)(AllowClearMaterial ? 1 : 0);
        o->RegisterOnly = (byte)(RegisterOnly ? 1 : 0);
        o->CheckUse = (byte)(CheckUse ? 1 : 0);
        o->WrappingKeyInSource = arena.WriteText(WrappingKeyInSource, "TransferOptions.WrappingKeyInSource");
        o->WrappingKeyInTarget = arena.WriteText(WrappingKeyInTarget, "TransferOptions.WrappingKeyInTarget");
        // A copy: another thread may change the list, and its size is told to C.
        string[]? only = Only?.ToArray();
        if (only is not null && Array.IndexOf(only, null) >= 0)
        {
            throw new ArgumentNullException(nameof(Only), "an identifier of TransferOptions.Only is null");
        }
        o->Only = arena.WriteTexts(only, "TransferOptions.Only");
        return (nint)o;
    }
}

/// <summary>
/// Moves the keys and other objects of a KMIP server to another (<c>kmip_transfer</c> in C), with their attributes,
/// state and links: a rehearsal, a run that goes on after a stop, and a report with the old and the new identifier of
/// each.
/// </summary>
/// <remarks>
/// docs/transfer.md has what is moved, what each way loses, how to put the wrapping key in both servers and what does
/// not work. It is not the migration of crypto-agility, which moves data to a new key in one server.
/// </remarks>
public static unsafe class Transfer
{
    /// <summary>
    /// Moves the objects of the server of <paramref name="source"/> to that of <paramref name="target"/>. The source is
    /// only read. Neither client answers another thread meanwhile.
    /// </summary>
    /// <remarks>
    /// An object that cannot be moved is in the report with its reason, and the others go on; so is a connection that is
    /// lost once it has begun (<see cref="TransferReport.Stopped"/>). It throws <see cref="KmipException"/> if none can
    /// be moved: of kind <see cref="ErrorKind.Configuration"/> for a name, a journal or a wrapping key that cannot be
    /// used, and for a target that makes no objects; <see cref="ErrorKind.InvalidArgument"/> if both clients are the same
    /// one, or if the options say neither <see cref="TransferOptions.Everything"/> nor <see cref="TransferOptions.Only"/>,
    /// or both; or the error of listing the source.
    /// </remarks>
    /// <param name="source">The client of the server the objects are in.</param>
    /// <param name="target">The client of the one they go to.</param>
    /// <param name="sourceName">A name for the source, that you choose and keep: 1 to 64 letters, digits, <c>-</c>,
    /// <c>_</c> or <c>.</c>. Every object that is made has it in an <em>Alternative Name</em>, by which a later run knows
    /// it.</param>
    /// <param name="journal">A file with what was done, by identifiers and with no key: the same one to run it again after
    /// a stop. It is made if it does not exist.</param>
    /// <param name="options">What is moved, and how.</param>
    public static TransferReport Run(
        Client source, Client target, string sourceName, string journal, TransferOptions options)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(sourceName);
        ArgumentNullException.ThrowIfNull(journal);
        options ??= new TransferOptions();
        if (ReferenceEquals(source, target))
        {
            throw KmipException.OfBinding(ErrorKind.InvalidArgument, "source and target are the same client");
        }
        // Before either is held: waiting for the other here could be waiting for a transfer that waits for the call
        // this one is in.
        if (source.IsInCallHere || target.IsInCallHere)
        {
            throw new InvalidOperationException(
                "the client is already in a call on this thread: a callback cannot re-enter it");
        }
        // Always in the same order, or two transfers in opposite directions would wait for each other.
        return source.Order < target.Order
            ? source.WithHandle(from => target.WithHandle(to => Move(from, to, sourceName, journal, options)))
            : target.WithHandle(to => source.WithHandle(from => Move(from, to, sourceName, journal, options)));
    }

    private static TransferReport Move(nint from, nint to, string sourceName, string journal, TransferOptions options)
    {
        using var arena = new MarshalArena();
        nint outPtr = arena.AllocPointer();
        nint error = arena.AllocPointer();
        KmipException.Check(
            Native.kmip_transfer(from, to, arena.WriteText(sourceName, "sourceName"),
                arena.WriteText(journal, "journal"), options.Write(arena), outPtr, error),
            error);
        nint report = *(nint*)outPtr;
        try
        {
            return TransferReport.Read(report);
        }
        finally
        {
            Native.kmip_transfer_report_free(report);
        }
    }
}
