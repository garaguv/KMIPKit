#nullable enable

using System;
using System.Collections.Generic;

namespace KmipKit;

/// <summary>What an object is linked to (<see cref="PurgePlan.Links"/>). From 2.0.0 on.</summary>
/// <param name="LinkType">How (<see cref="Spec.LinkType"/>).</param>
/// <param name="Object">To which object.</param>
public sealed record PurgeLink(uint LinkType, Id Object)
{
    internal static unsafe IReadOnlyList<PurgeLink> List(KmipPurgeLinkList list)
    {
        var all = new PurgeLink[checked((int)list.Count)];
        for (int i = 0; i < all.Length; i++)
        {
            var link = ((KmipPurgeLink*)list.Items)[i];
            all[i] = new PurgeLink(link.LinkType, NativeRead.Id(link.Object)!);
        }
        return Array.AsReadOnly(all);
    }
}

/// <summary>
/// What <see cref="Client.Purge"/> would do to an object, and all that it compares before: what
/// <see cref="Client.PlanPurge"/> read. Of one moment: it is not for later, nor for a second time.
/// <see cref="ToString"/> is for a person to read before saying yes. From 2.0.0 on.
/// </summary>
public sealed class PurgePlan
{
    private readonly string _text;
    private readonly byte[] _plan;

    private PurgePlan(KmipPurgePlan c)
    {
        KmipVersion = NativeRead.Text(c.KmipVersion) ?? string.Empty;
        VendorIdentification = NativeRead.Text(c.VendorIdentification);
        ServerName = NativeRead.Text(c.ServerName);
        ServerSerialNumber = NativeRead.Text(c.ServerSerialNumber);
        UniqueIdentifier = NativeRead.Id(c.UniqueIdentifier)!;
        ObjectType = c.ObjectType;
        InitialDate = c.InitialDate;
        State = c.State;
        Names = NativeRead.Texts(c.Names) ?? [];
        CryptographicAlgorithm = c.CryptographicAlgorithm == 0 ? null : c.CryptographicAlgorithm;
        CryptographicLength = c.CryptographicLength == 0 ? null : c.CryptographicLength;
        Links = PurgeLink.List(c.Links);
        ReasonCode = c.ReasonCode == 0 ? null : c.ReasonCode;
        ReasonMessage = NativeRead.Text(c.ReasonMessage);
        Steps = NativeRead.UIntList(c.Steps) ?? [];
        _text = NativeRead.Text(c.Text) ?? string.Empty;
        _plan = NativeRead.Bytes(c.Plan) ?? [];
    }

    /// <summary>The version of KMIP of the connection, as <c>"3.0"</c>.</summary>
    public string KmipVersion { get; }

    /// <summary>Who the server says it is, or null. With the two after it, what tells one server from another.</summary>
    public string? VendorIdentification { get; }

    /// <summary>Its Server Name, or null.</summary>
    public string? ServerName { get; }

    /// <summary>Its Server Serial Number, or null.</summary>
    public string? ServerSerialNumber { get; }

    /// <summary>The object, as the server identifies it.</summary>
    public Id UniqueIdentifier { get; }

    /// <summary>Its Object Type (<see cref="Spec.ObjectType"/>).</summary>
    public uint ObjectType { get; }

    /// <summary>When it was made: its Initial Date, in seconds since 1970.</summary>
    public long InitialDate { get; }

    /// <summary>Its State (<see cref="Spec.State"/>).</summary>
    public uint State { get; }

    /// <summary>Its names.</summary>
    public IReadOnlyList<string> Names { get; }

    /// <summary>Its Cryptographic Algorithm (<see cref="Spec.CryptographicAlgorithm"/>), or null.</summary>
    public uint? CryptographicAlgorithm { get; }

    /// <summary>Its Cryptographic Length, or null.</summary>
    public int? CryptographicLength { get; }

    /// <summary>What it is linked to, which stays as it is.</summary>
    public IReadOnlyList<PurgeLink> Links { get; }

    /// <summary>Why, as the program said it (<see cref="Spec.RevocationReasonCode"/>), or null.</summary>
    public uint? ReasonCode { get; }

    /// <summary>The message of that reason, or null.</summary>
    public string? ReasonMessage { get; }

    /// <summary>What would be asked for, in order (<see cref="Spec.Operation"/>).</summary>
    public IReadOnlyList<uint> Steps { get; }

    /// <summary>The plan as text of several lines.</summary>
    public override string ToString() => _text;

    internal static unsafe PurgePlan Read(nint plan) => new(*(KmipPurgePlan*)plan);

    /// <summary>The structure of a purge: of it the library reads the plan alone.</summary>
    internal unsafe nint Write(MarshalArena arena)
    {
        var c = (KmipPurgePlan*)arena.Alloc((nuint)sizeof(KmipPurgePlan));
        c->Size = (nuint)sizeof(KmipPurgePlan);
        c->Plan = arena.WriteBytes(_plan);
        return (nint)c;
    }
}

/// <summary>What <see cref="Client.Purge"/> did. From 2.0.0 on.</summary>
/// <param name="UniqueIdentifier">The object that was.</param>
/// <param name="Done">What was done to it, in order.</param>
/// <param name="Confirmed">
/// Whether the server, asked after, says that there is no such object: that it no longer shows it to this client, and
/// nothing of its disks.
/// </param>
public sealed record Purged(Id UniqueIdentifier, IReadOnlyList<Done> Done, bool Confirmed)
{
    internal static unsafe Purged Read(nint purged)
    {
        var c = (KmipPurged*)purged;
        return new Purged(NativeRead.Id(c->UniqueIdentifier)!, KmipKit.Done.List(c->Done), c->Confirmed != 0);
    }
}
