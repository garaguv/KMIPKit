#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using KmipKit;
using KmipKit.Spec;
using KmipKit.Vendors;
using KmipAttributes = KmipKit.Attributes;

namespace KmipKit.Verify.Checks;

/// <summary>
/// One or more checks for every operation of KMIP 2.0 and 2.1, the ones the
/// server says it does not support included. Those KMIP 3.0 adds are in
/// <see cref="Versions"/>.
/// </summary>
public static class Operations
{
    private const Area Op = Area.Operation;

    public static void Run(Session s)
    {
        Discovery(s);
        LifeCycle(s);
        Storing(s);
        AttributeOperations(s);
        Cryptography(s);
        KeyDerivationAndRotation(s);
        Certificates(s);
        SplitKeys(s);
        Sessions(s);
        Unsupported(s);
    }

    // ---- What the checks of this file share

    internal static string Quoted(IReadOnlyList<string> list)
    {
        var parts = new List<string>(list.Count);
        foreach (string text in list)
        {
            parts.Add($"\"{text}\"");
        }
        return "[" + string.Join(", ", parts) + "]";
    }

    internal static string IdsLine(IReadOnlyList<Id> ids)
    {
        var parts = new List<string>(ids.Count);
        foreach (Id id in ids)
        {
            parts.Add($"Id(\"{id.Text ?? string.Empty}\")");
        }
        return "[" + string.Join(", ", parts) + "]";
    }

    internal static IReadOnlyList<T> ListOf<T>(IReadOnlyList<T>? list) => list ?? Array.Empty<T>();

    internal static bool OnlyId(IReadOnlyList<Id> ids, string id) =>
        ids.Count == 1 && ids[0].Text == id;

    private static string MaybeLine(Item? item) =>
        item is null ? "None" : $"Some({Kit.ItemLine(item)})";

    internal static string MaybeEnum(uint tag, uint value) =>
        value == 0 ? "None" : $"Some({Kit.EnumName(tag, value)})";

    private static bool OnlyItem(IReadOnlyList<Item> items, Item item) =>
        items.Count == 1 && Kit.ItemEqual(items[0], item);

    private static string Hex(byte[]? bytes) => bytes is null ? string.Empty : Kit.Hex(bytes);

    private static int Length(byte[]? bytes) => bytes?.Length ?? 0;

    internal static string Refusal(Fail f)
    {
        if (!f.WasRefused)
        {
            throw f;
        }
        return f.RefusalReason;
    }

    internal static Item Gcm() => Kit.Mode(CryptographicAlgorithm.Aes, BlockCipherMode.Gcm, 0);

    internal static string CreateAes(Session s, int bits, string? name, Item? extra)
    {
        KmipAttributes attributes = new KmipAttributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, bits);
        if (name is not null)
        {
            attributes.AddName(name);
        }
        attributes.AddMask(Tag.CryptographicUsageMask, Kit.CipherUsage);
        if (extra is not null)
        {
            attributes.AddItem(extra);
        }
        Id? id = s.Go("Create", new CreateRequest().WithObjectType(ObjectType.SymmetricKey).WithAttributes(attributes))
            .UniqueIdentifier;
        s.Track(id);
        return Kit.TextOf(id)!;
    }

    internal static QueryResponse Query(Session s, string step, params uint[] functions) =>
        s.Go(step, new QueryRequest().WithQueryFunctions(functions));

    // ---- Discover Versions, Query, Ping, Log

    private static int IntegerOf(Item? parent, uint tag) => parent?.Child(tag)?.IntegerValue ?? 0;

    private static string ProtocolVersionLabel(Item version) =>
        $"{IntegerOf(version, Tag.ProtocolVersionMajor)}.{IntegerOf(version, Tag.ProtocolVersionMinor)}";

    private static void DiscoverWithoutList(Session s)
    {
        DiscoverVersionsResponse answer = s.Go("Discover Versions", new DiscoverVersionsRequest());
        string version = s.Version.Label();
        var listed = new List<string>();
        foreach (Item item in ListOf(answer.ProtocolVersions))
        {
            listed.Add(ProtocolVersionLabel(item));
        }
        s.Note("versions: " + string.Join(", ", listed));
        Session.Ensure(listed.Contains(version), () => $"{version} is not among {Quoted(listed)}");
    }

    private static string VersionPair(int major, int minor) => $"({major}, {minor})";

    private static List<string> VersionPairs(DiscoverVersionsResponse answer)
    {
        var pairs = new List<string>();
        foreach (Item version in ListOf(answer.ProtocolVersions))
        {
            pairs.Add(VersionPair(IntegerOf(version, Tag.ProtocolVersionMajor),
                IntegerOf(version, Tag.ProtocolVersionMinor)));
        }
        return pairs;
    }

    private static int VersionMajor(KmipVersion v) => (int)(((uint)v >> 8) & 0xFF);
    private static int VersionMinor(KmipVersion v) => (int)((uint)v & 0xFF);

    private static void DiscoverWithList(Session s)
    {
        KmipVersion[] all = KmipVersionExtensions.All;
        var versions = new List<Item>(all.Length);
        for (int i = all.Length - 1; i >= 0; i--)
        {
            versions.Add(Item.Structure(Tag.ProtocolVersion,
                Item.Integer(Tag.ProtocolVersionMajor, VersionMajor(all[i])),
                Item.Integer(Tag.ProtocolVersionMinor, VersionMinor(all[i]))));
        }
        DiscoverVersionsResponse answer =
            s.Go("Discover Versions", new DiscoverVersionsRequest().WithProtocolVersions(versions));
        List<string> listed = VersionPairs(answer);
        List<string> shared = VersionPairs(s.Go("Discover Versions", new DiscoverVersionsRequest()));
        shared.RemoveAll(pair => !all.Any(v => VersionPair(VersionMajor(v), VersionMinor(v)) == pair));
        Session.Ensure(listed.Count > 0 && listed.SequenceEqual(shared),
            () => $"the server answered [{string.Join(", ", listed)}], expected the versions shared: [{string.Join(", ", shared)}]");
    }

    private static void QueryMain(Session s)
    {
        QueryResponse answer = Query(s, "Query", QueryFunction.QueryOperations, QueryFunction.QueryObjects,
            QueryFunction.QueryServerInformation);
        var names = new List<string>();
        foreach (uint operation in ListOf(answer.Operations))
        {
            names.Add(Kit.EnumName(Tag.Operation, operation));
        }
        s.Note("operations: " + string.Join(", ", names));
        names.Clear();
        foreach (uint type in ListOf(answer.ObjectTypes))
        {
            names.Add(Kit.EnumName(Tag.ObjectType, type));
        }
        s.Note("object types: " + string.Join(", ", names));
        if (answer.VendorIdentification is not null)
        {
            s.Note($"vendor: Some(\"{answer.VendorIdentification}\")");
        }
        else
        {
            s.Note("vendor: None");
        }
        Session.Ensure(ListOf(answer.Operations).Count > 0, "no operations");
        Session.Ensure(ListOf(answer.ObjectTypes).Count > 0, "no object types");
        Session.Ensure(answer.ServerInformation is not null, "no Server Information");
    }

    private sealed record QueryAsked(uint Function, string Label, string? BaseObject);

    private static readonly IReadOnlyList<QueryAsked> OtherQueries = [
        new QueryAsked(QueryFunction.QueryApplicationNamespaces, "Query Application Namespaces", null),
        new QueryAsked(QueryFunction.QueryExtensionList, "Query Extension List", "Extension Information"),
        new QueryAsked(QueryFunction.QueryExtensionMap, "Query Extension Map", "Extension Information"),
        new QueryAsked(QueryFunction.QueryAttestationTypes, "Query Attestation Types", null),
        new QueryAsked(QueryFunction.QueryRNGs, "Query RNGs", "RNG Parameters"),
        new QueryAsked(QueryFunction.QueryValidations, "Query Validations", "Validation Information"),
        new QueryAsked(QueryFunction.QueryProfiles, "Query Profiles", "Profile Information"),
        new QueryAsked(QueryFunction.QueryCapabilities, "Query Capabilities", "Capability Information"),
        new QueryAsked(QueryFunction.QueryClientRegistrationMethods, "Query Client Registration Methods", null),
        new QueryAsked(QueryFunction.QueryDefaultsInformation, "Query Defaults Information", null),
        new QueryAsked(QueryFunction.QueryStorageProtectionMasks, "Query Storage Protection Masks", null),
    ];

    private static void QueryBaseObject(Session s, QueryAsked asked)
    {
        QueryResponse answer = Query(s, "Query", asked.Function);
        IReadOnlyList<Item>? carried = asked.Function switch
        {
            QueryFunction.QueryExtensionList or QueryFunction.QueryExtensionMap => answer.ExtensionInformation,
            QueryFunction.QueryRNGs => answer.RngParameters,
            QueryFunction.QueryValidations => answer.ValidationInformation,
            QueryFunction.QueryProfiles => answer.ProfileInformation,
            _ => answer.CapabilityInformation,
        };
        if (ListOf(carried).Count == 0)
        {
            // It has none to tell of, which is an answer.
            throw Fail.NotRun($"the server offers no {asked.BaseObject}");
        }
    }

    private static void Discovery(Session s)
    {
        s.Check(Op, "Discover Versions", "without a list", "Discover Versions with no Protocol Version",
            DiscoverWithoutList);
        s.Check(Op, "Discover Versions", "with the client's list",
            "Discover Versions with Protocol Version 3.0, 2.1, 2.0", DiscoverWithList);

        s.Check(Op, "Query", "operations, objects, server information",
            "Query with Query Operations, Query Objects, Query Server Information", QueryMain);
        s.Also(Area.BaseObject, "Server Information");

        foreach (QueryAsked asked in OtherQueries)
        {
            QueryAsked q = asked;
            string sent = "Query with " + q.Label;
            s.Check(Op, "Query", q.Label, sent, x => Query(x, "Query", q.Function));
            if (q.BaseObject is not null)
            {
                s.Check(Area.BaseObject, q.BaseObject, "returned by " + q.Label, sent,
                    x => QueryBaseObject(x, q));
            }
        }

        s.Check(Op, "Ping", "plain", "Ping", x => x.Go("Ping", new PingRequest()));
        s.Check(Op, "Log", "a message", "Log with a Log Message",
            x => x.Go("Log", new LogRequest().WithLogMessage("kmipkit-interop: a line for the server's log")));
    }

    // ---- Create, Activate, Revoke, Destroy, Locate, Check

    private static void CreateAes256(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        byte[] key = Kit.GetBytes(s, id);
        Session.Ensure(key.Length == 32, () => $"the key has {key.Length} bytes");
        Kit.ExpectState(s, id, State.PreActive);
    }

    private static void GetRevoked(Session s, uint reason, uint state)
    {
        string id = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        if (state == State.Deactivated && s.Version >= KmipVersion.V3_0)
        {
            s.Go("Deactivate", new DeactivateRequest().WithUniqueIdentifier(id));
        }
        else
        {
            Kit.Revoke(s, id, reason);
        }
        Kit.ExpectState(s, id, state);
        byte[] key = Kit.GetBytes(s, id);
        Session.Ensure(key.Length == 32, () => $"the key has {key.Length} bytes");
    }

    private static void ActivatePreActive(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        Kit.Activate(s, id);
        Kit.ExpectState(s, id, State.Active);
    }

    private static void RevokeCessation(Session s)
    {
        string id = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        Kit.Revoke(s, id, RevocationReasonCode.CessationOfOperation);
        // KMIP 3.0 (6.1.51): Compromised, whatever the reason is.
        Kit.ExpectState(s, id, s.Version >= KmipVersion.V3_0 ? State.Compromised : State.Deactivated);
    }

    private static void RevokeCompromiseDate(Session s)
    {
        string id = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        Item reason = Item.Structure(Tag.RevocationReason,
            Item.Enumeration(Tag.RevocationReasonCode, RevocationReasonCode.KeyCompromise));
        s.Go("Revoke", new RevokeRequest().WithUniqueIdentifier(id).WithRevocationReason(reason)
            .WithCompromiseOccurrenceDate(1700000000L));
        Kit.ExpectState(s, id, State.Compromised);
    }

    private static void Destroy(Session s, string id) =>
        s.Go("Destroy", new DestroyRequest().WithUniqueIdentifier(id));

    private static void DestroyPreActive(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        // Without this, a server that refuses every Get would pass.
        Kit.GetBytes(s, id);
        Destroy(s, id);
        bool got;
        try
        {
            Kit.Get(s, id);
            got = true;
        }
        catch (Fail f)
        {
            s.Note("Get after Destroy: " + Refusal(f));
            got = false;
        }
        if (got)
        {
            throw Fail.Wrong("Get returns the key after Destroy");
        }
        uint state;
        try
        {
            state = Kit.GetState(s, id);
        }
        catch (Fail f)
        {
            s.Note("Get Attributes after Destroy: " + Refusal(f));
            return;
        }
        Session.Ensure(state == State.Destroyed,
            () => $"the State after Destroy is {Kit.EnumName(Tag.State, state)}");
    }

    private static void DestroyActive(Session s)
    {
        string id = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        try
        {
            Destroy(s, id);
        }
        catch (Fail f)
        {
            s.Note("refused with " + Refusal(f));
            return;
        }
        throw Fail.Wrong("an Active key was destroyed");
    }

    private static IReadOnlyList<Id> Locate(Session s, KmipAttributes attributes, int? maximumItems, int? offsetItems,
        int?[]? locatedItems)
    {
        LocateResponse found = s.Go("Locate", new LocateRequest()
            .WithMaximumItems(maximumItems)
            .WithOffsetItems(offsetItems)
            .WithAttributes(attributes));
        if (locatedItems is not null)
        {
            locatedItems[0] = found.LocatedItems;
        }
        return ListOf(found.UniqueIdentifiers);
    }

    internal static IReadOnlyList<Id> Locate(Session s, KmipAttributes attributes) =>
        Locate(s, attributes, null, null, null);

    /// <summary>Whether the two lists have the same identifiers, in any order.</summary>
    private static bool SameIds(IEnumerable<Id> found, IEnumerable<string> expected) =>
        found.Select(id => id.Text).Order(StringComparer.Ordinal)
            .SequenceEqual(expected.Order(StringComparer.Ordinal));

    private static KmipAttributes Named(string name) => new KmipAttributes().AddName(name);

    private static void LocateByName(Session s)
    {
        string name = s.Name();
        string id = CreateAes(s, 128, name, null);
        IReadOnlyList<Id> found = Locate(s, Named(name));
        Session.Ensure(OnlyId(found, id), () => $"Locate found {IdsLine(found)}, expected [{id}]");
    }

    private static void LocateBySeveral(Session s)
    {
        string name = s.Name();
        string id = CreateAes(s, 192, name, null);
        KmipAttributes all = Named(name).AddEnumeration(Tag.ObjectType, ObjectType.SymmetricKey)
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, 192);
        IReadOnlyList<Id> found = Locate(s, all);
        Session.Ensure(OnlyId(found, id), () => $"Locate found {IdsLine(found)}, expected [{id}]");
        foreach (Item other in new[]
        {
            Item.Enumeration(Tag.ObjectType, ObjectType.SecretData),
            Item.Enumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.TripleDes),
            Item.Integer(Tag.CryptographicLength, 256),
        })
        {
            IReadOnlyList<Id> none = Locate(s, Named(name).AddItem(other));
            Session.Ensure(none.Count == 0, () => $"Locate with {Kit.ItemLine(other)} still found {IdsLine(none)}");
        }
    }

    private static Item PagingMark(string ns) =>
        Item.Structure(Tag.ApplicationSpecificInformation, Item.Text(Tag.ApplicationNamespace, ns),
            Item.Text(Tag.ApplicationData, "paging"));

    private static void LocatePages(Session s)
    {
        string ns = s.Name();
        var ids = new List<string>();
        for (int i = 0; i < 3; i++)
        {
            ids.Add(CreateAes(s, 128, null, PagingMark(ns)));
        }
        KmipAttributes byGroup = new KmipAttributes().AddItem(PagingMark(ns));
        IReadOnlyList<Id> all = Locate(s, byGroup);
        Session.Ensure(SameIds(all, ids), () => $"Locate (the attribute) found {IdsLine(all)}, expected {Quoted(ids)}");
        int?[] located = new int?[1];
        IReadOnlyList<Id> first = Locate(s, byGroup, 2, null, located);
        Session.Ensure(first.Count == 2, () => $"Maximum Items 2 returned {first.Count}");
        s.Note(located[0] is not null ? $"Located Items: Some({located[0]})" : "Located Items: None");
        IReadOnlyList<Id> rest = Locate(s, byGroup, 2, 2, null);
        Session.Ensure(rest.Count == 1, () => $"Offset Items 2 returned {rest.Count}");
        List<Id> pages = [.. first, .. rest];
        Session.Ensure(SameIds(pages, ids), () => $"the two pages are {IdsLine(pages)}, expected {Quoted(ids)}");
    }

    private static void LocateServerLimit(Session s)
    {
        int?[] locatedItems = new int?[1];
        IReadOnlyList<Id> all = Locate(s, new KmipAttributes(), null, null, locatedItems);
        int returned = all.Count;
        if (locatedItems[0] is not int located)
        {
            s.Note($"{returned} identifiers, without Located Items: a limit of the server cannot be seen");
            return;
        }
        Session.Ensure(located >= 0, () => $"Located Items is {located}");
        Session.Ensure(located >= returned,
            () => $"Located Items is {located}, and {returned} identifiers came back");
        if (located == returned)
        {
            s.Note("every object came back: " + returned);
            return;
        }
        s.Note($"without Maximum Items the server returns {returned} of {located} (Located Items)");
        IReadOnlyList<Id> next = Locate(s, new KmipAttributes(), null, returned, null);
        Session.Ensure(next.Count > 0, () => $"Offset Items {returned} returned nothing, of {located}");
        var first = new HashSet<string>(StringComparer.Ordinal);
        foreach (Id id in all)
        {
            if (id.Text is not null)
            {
                first.Add(id.Text);
            }
        }
        bool repeated = false;
        foreach (Id id in next)
        {
            repeated = repeated || (id.Text is not null && first.Contains(id.Text));
        }
        Session.Ensure(!repeated, "Offset Items returned identifiers of the first answer");
    }

    private static void LocateByState(Session s)
    {
        string name = s.Name();
        string id = CreateAes(s, 128, name, null);
        Kit.Activate(s, id);
        IReadOnlyList<Id> active = Locate(s, Named(name).AddEnumeration(Tag.State, State.Active));
        Session.Ensure(OnlyId(active, id), () => $"Locate (Active) found {IdsLine(active)}");
        IReadOnlyList<Id> pre = Locate(s, Named(name).AddEnumeration(Tag.State, State.PreActive));
        Session.Ensure(pre.Count == 0, () => $"Locate (Pre-Active) found {IdsLine(pre)}");
    }

    private static void CheckUsageMask(Session s)
    {
        string id = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        CheckResponse allowed = s.Go("Check",
            new CheckRequest().WithUniqueIdentifier(id).WithCryptographicUsageMask(CryptographicUsageMask.Encrypt));
        string? answered = Kit.TextOf(allowed.UniqueIdentifier);
        Session.Ensure(id == answered, () => $"Check answered for {answered ?? string.Empty}");
        // KMIP 2.1 §6.1.8: if the client may not use the object so, the
        // server does not return the Unique Identifier, and returns the
        // attribute that caused the denial.
        CheckResponse answer;
        try
        {
            answer = s.Go("Check",
                new CheckRequest().WithUniqueIdentifier(id).WithCryptographicUsageMask(CryptographicUsageMask.Sign));
        }
        catch (Fail f)
        {
            s.Note("Check (Sign) refused with " + Refusal(f));
            return;
        }
        uint? mask = answer.CryptographicUsageMask;
        if (mask is not null)
        {
            string? bits = Kmip.MaskDescribe(Tag.CryptographicUsageMask, mask.Value);
            s.Note($"Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask Some({bits ?? string.Empty})");
        }
        else
        {
            s.Note("Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask None");
        }
        Session.Ensure(answer.UniqueIdentifier is null && mask is not null,
            "Check allows Sign on a key that cannot sign");
    }

    private static void LifeCycle(Session s)
    {
        s.Check(Op, "Create", "AES-256 symmetric key",
            "Create (Symmetric Key, AES, 256, Encrypt|Decrypt, Name); Get; Get Attributes (State)",
            CreateAes256);

        s.Check(Op, "Get", "a Deactivated key", "Create; Activate; Revoke (Cessation of Operation), or Deactivate in KMIP 3.0; Get",
            x => GetRevoked(x, RevocationReasonCode.CessationOfOperation, State.Deactivated));
        s.Check(Op, "Get", "a Compromised key", "Create; Activate; Revoke (Key Compromise); Get",
            x => GetRevoked(x, RevocationReasonCode.KeyCompromise, State.Compromised));

        s.Check(Op, "Activate", "a Pre-Active key", "Create; Activate; Get Attributes (State)",
            ActivatePreActive);

        s.Check(Op, "Revoke", "Cessation of Operation",
            "Create; Activate; Revoke (Cessation of Operation); Get Attributes (State)", RevokeCessation);
        s.Check(Op, "Revoke", "Key Compromise with a Compromise Occurrence Date",
            "Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (State)",
            RevokeCompromiseDate);

        s.Check(Op, "Destroy", "a Pre-Active key", "Create; Get; Destroy; Get (must fail); Get Attributes (State)",
            DestroyPreActive);
        s.Check(Op, "Destroy", "an Active key is refused", "Create; Activate; Destroy (must fail)",
            DestroyActive);

        s.Check(Op, "Locate", "by Name", "Create with a Name; Locate (Name)", LocateByName);
        s.Check(Op, "Locate", "by several attributes",
            "Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length); Locate (Name and "
                + "another value of each of the other three in turn, which must find nothing)",
            LocateBySeveral);
        s.Check(Op, "Locate", "Maximum Items and Offset Items",
            "Create three keys with one Application Specific Information; Locate (the attribute) with Maximum "
                + "Items 2, then Offset Items 2",
            LocatePages);
        s.Check(Op, "Locate", "without Maximum Items: the server's own limit, and Offset Items past it",
            "Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate again with Offset"
                + " Items",
            LocateServerLimit);
        s.Check(Op, "Locate", "by State", "Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active)",
            LocateByState);

        s.Check(Op, "Check", "Cryptographic Usage Mask",
            "Create (Encrypt|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail, or return a mask "
                + "and no Unique Identifier)",
            CheckUsageMask);
    }

    // ---- Register, Get, Export, Import

    private static void RegisterAes256(Session s)
    {
        byte[] material = Kit.Bytes(1, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material, Kit.CipherUsage);
        byte[] got = Kit.GetBytes(s, id);
        Session.Ensure(got.AsSpan().SequenceEqual(material), "Get returned other key material");
    }

    private static void ExportSymmetric(Session s, bool tolerant)
    {
        byte[] material = Kit.Bytes(2, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material, Kit.CipherUsage);
        ExportRequest request = new ExportRequest().WithUniqueIdentifier(id);
        Item? obj;
        IReadOnlyList<Item> attributes;
        if (tolerant)
        {
            Kit.Exported exported = Kit.Export(s, request);
            obj = exported.Object;
            attributes = exported.Attributes;
        }
        else
        {
            ExportResponse answer = s.Go("Export", request);
            obj = answer.Object;
            attributes = answer.Attributes?.Items ?? Array.Empty<Item>();
        }
        byte[]? key = Kit.KeyBytes(s, obj);
        Session.Ensure(key is not null && key.AsSpan().SequenceEqual(material),
            () => $"Export returned {Kit.Describe(obj)}");
        uint[] expected = [Tag.State, Tag.CryptographicAlgorithm, Tag.CryptographicLength,
            Tag.CryptographicUsageMask, Tag.Name];
        var missing = new List<string>();
        foreach (uint tag in expected)
        {
            if (Kit.ItemsGet(attributes, tag) is null)
            {
                missing.Add(Kit.TagLabel(tag));
            }
        }
        Session.Ensure(missing.Count == 0, () => $"the exported attributes lack {string.Join(", ", missing)}");
    }

    private static string? ImportObject(Session s, string step, string id, Item obj, KmipAttributes attributes,
        bool? replaceExisting) =>
        Kit.TextOf(s.Go(step, new ImportRequest().WithUniqueIdentifier(id).WithObjectType(Kit.ObjectTypeOf(obj))
            .WithReplaceExisting(replaceExisting).WithAttributes(attributes).WithObject(obj)).UniqueIdentifier);

    private static void ImportExported(Session s)
    {
        byte[] material = Kit.Bytes(3, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material, Kit.CipherUsage);
        Kit.Exported exported = Kit.Export(s, new ExportRequest().WithUniqueIdentifier(id));
        string newId = s.Name();
        var attributes = new KmipAttributes();
        foreach (Item attribute in exported.Attributes)
        {
            if (attribute.Tag is Tag.CryptographicAlgorithm or Tag.CryptographicLength or Tag.CryptographicUsageMask
                or Tag.State or Tag.ActivationDate)
            {
                attributes.AddItem(attribute);
            }
        }
        string? stored = ImportObject(s, "Import", newId, exported.Object, attributes, null);
        s.Track(stored);
        Session.Ensure(stored is not null && stored == newId,
            () => $"Import stored the object as {stored ?? string.Empty} instead of {newId}");
        byte[] got = Kit.GetBytes(s, stored!);
        Session.Ensure(got.AsSpan().SequenceEqual(material), "Get returned other key material");
        Kit.ExpectState(s, stored!, State.Active);
    }

    private static Item SeededKey(int seed) =>
        Kit.SymmetricKey(Kit.Bytes(seed, 32), CryptographicAlgorithm.Aes, 256);

    private static KmipAttributes Aes256Attributes() =>
        Kit.KeyAttributes(CryptographicAlgorithm.Aes, 256, Kit.CipherUsage);

    /// <summary>What marks an object as that of another server (docs/transfer.md).</summary>
    private static Item AlternativeName(string value) =>
        Item.Structure(Tag.AlternativeName, Item.Text(Tag.AlternativeNameValue, value),
            Item.Enumeration(Tag.AlternativeNameType, AlternativeNameType.UninterpretedTextString));

    private static KmipAttributes Aes256With(Item[] given)
    {
        KmipAttributes attributes = Aes256Attributes();
        foreach (Item item in given)
        {
            attributes.AddItem(item);
        }
        return attributes;
    }

    /// <summary>Fails unless the object has these attributes as they were given.</summary>
    private static void Kept(Session s, string step, string id, Item[] given)
    {
        IReadOnlyList<Item> found = Kit.GetAttributes(s, id, given.Select(item => item.Tag).ToArray());
        string[] lost = given.Where(item => !Kit.ItemsContain(found, item)).Select(item => Kit.TagLabel(item.Tag))
            .ToArray();
        Session.Ensure(lost.Length == 0, () => $"{step} did not keep {string.Join(", ", lost)}");
    }

    private static void ImportOfAnotherServer(Session s)
    {
        string newId = s.Name();
        Item[] given = [
            Item.Enumeration(Tag.State, State.Deactivated),
            Item.DateTime(Tag.InitialDate, 1_500_000_000),
            Item.DateTime(Tag.ActivationDate, 1_500_000_100),
            Item.DateTime(Tag.DeactivationDate, 1_600_000_000),
            AlternativeName(s.Name()),
        ];
        string stored = ImportObject(s, "Import", newId, SeededKey(6), Aes256With(given), null)!;
        s.Track(stored);
        Kept(s, "Import", stored, given);
    }

    private static void RegisterOfAnotherServer(Session s)
    {
        Item mark = AlternativeName(s.Name());
        Item[] given = [
            Item.DateTime(Tag.ActivationDate, 1_500_000_100),
            Item.DateTime(Tag.OriginalCreationDate, 1_500_000_000),
            mark,
        ];
        string id = Kit.Register(s, SeededKey(7), Aes256With(given));
        Kept(s, "Register", id, given);
        IReadOnlyList<Id> found = Locate(s, new KmipAttributes().AddItem(mark));
        // Others found with it are the fault of Locate, whose own checks say so.
        Session.Ensure(found.Any(each => each.Text == id), () => $"Locate did not find [{id}]");
    }

    private static void ImportReplaceExisting(Session s)
    {
        string newId = s.Name();
        string first = ImportObject(s, "Import", newId, SeededKey(4), Aes256Attributes(), null)!;
        s.Track(first);
        try
        {
            ImportObject(s, "Import again without Replace Existing", newId, SeededKey(5), Aes256Attributes(), null);
        }
        catch (Fail f)
        {
            s.Note("a second Import without Replace Existing: " + Refusal(f));
            ImportObject(s, "Import with Replace Existing", newId, SeededKey(5), Aes256Attributes(), true);
            byte[] got = Kit.GetBytes(s, first);
            Session.Ensure(got.AsSpan().SequenceEqual(Kit.Bytes(5, 32)), "Get returned the material of the first Import");
            return;
        }
        throw Fail.Wrong("Import over an existing identifier without Replace Existing succeeded");
    }

    private static void Storing(Session s)
    {
        s.Check(Op, "Register", "AES-256 symmetric key", "Register (Symmetric Key, Raw key block); Get",
            RegisterAes256);
        s.Also(Op, "Get");
        s.Also(Area.BaseObject, "Key Block");
        s.Also(Area.BaseObject, "Key Value");

        s.Check(Op, "Export", "a symmetric key with its attributes, as the library reads it",
            "Register (AES-256); Activate; Export", x => ExportSymmetric(x, false));
        s.Check(Op, "Export",
            "a symmetric key with its attributes, accepting a Text String as Short Unique Identifier",
            "Register (AES-256); Activate; Export", x => ExportSymmetric(x, true));

        s.Check(Op, "Import", "what Export returned, under a new identifier",
            "Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique "
                + "Identifier, the exported object and attributes); Get; Get Attributes",
            ImportExported);
        s.Check(Op, "Import", "Replace Existing",
            "Import (new identifier); Import again with Replace Existing and other material; Get",
            ImportReplaceExisting);
        // What moving the keys of a server to another needs (docs/transfer.md).
        s.Check(Op, "Import", "a Deactivated key of another server, with its dates",
            "Import (new Unique Identifier; State Deactivated; Initial, Activation and Deactivation Date; "
                + "Alternative Name); Get Attributes",
            ImportOfAnotherServer);
        s.Check(Op, "Register", "a key of another server, with its dates and an Alternative Name",
            "Register (AES-256; Activation Date in the past, Original Creation Date, Alternative Name); "
                + "Get Attributes; Locate (Alternative Name)",
            RegisterOfAnotherServer);
    }

    // ---- Attribute operations

    private static void GetNamedAttributes(Session s)
    {
        string name = s.Name();
        string id = CreateAes(s, 256, name, null);
        uint[] wanted = [Tag.State, Tag.CryptographicAlgorithm, Tag.CryptographicLength, Tag.CryptographicUsageMask,
            Tag.Name, Tag.ObjectType];
        IReadOnlyList<Item> found = Kit.GetAttributes(s, id, wanted);
        Item[] expected = [
            Item.Enumeration(Tag.State, State.PreActive),
            Item.Enumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes),
            Item.Integer(Tag.CryptographicLength, 256),
            Item.Mask(Tag.CryptographicUsageMask, Kit.CipherUsage),
            Kit.MakeName(name),
            Item.Enumeration(Tag.ObjectType, ObjectType.SymmetricKey),
        ];
        foreach (Item item in expected)
        {
            Item cur = item;
            Session.Ensure(Kit.ItemsContain(found, cur),
                () => $"{Kit.ItemLine(cur)} is not among {Kit.ItemsLine(found)}");
        }
        Session.Ensure(found.Count == wanted.Length,
            () => $"asked for {wanted.Length} attributes, received {found.Count}: {Kit.ItemsLine(found)}");
    }

    private static void GetAllAttributes(Session s, bool tolerant)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        IReadOnlyList<Item> found = tolerant ? Kit.AllAttributes(s, id) : Kit.GetAttributes(s, id);
        var names = new List<string>();
        var others = new List<string>();
        foreach (Item item in found)
        {
            names.Add(Kit.TagLabel(item.Tag));
            if (Kmip.TagName(item.Tag) is null)
            {
                others.Add(Kit.TagLabel(item.Tag));
            }
        }
        s.Note("attributes: " + string.Join(", ", names));
        if (others.Count > 0)
        {
            s.Note("not KMIP attributes: " + string.Join(", ", others));
        }
        Session.Ensure(Kit.ItemsGet(found, Tag.State) is not null, () => $"no State among {Quoted(names)}");
    }

    private static void GetAttributeList(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        GetAttributeListResponse list = s.Go("Get Attribute List", new GetAttributeListRequest().WithUniqueIdentifier(id));
        IReadOnlyList<Item> references = ListOf(list.AttributeReferences);
        var names = new List<string>();
        foreach (Item reference in references)
        {
            uint? tag = reference.EnumerationValue;
            if (tag is not null)
            {
                names.Add(Kit.TagLabel(tag.Value));
            }
            else
            {
                string vendor = Kit.ChildText(reference, Tag.VendorIdentification) ?? string.Empty;
                string attribute = Kit.ChildText(reference, Tag.AttributeName) ?? string.Empty;
                names.Add($"{vendor}:{attribute}");
            }
        }
        s.Note("attributes: " + string.Join(", ", names));
        foreach (uint expected in new[] { Tag.State, Tag.CryptographicAlgorithm, Tag.Name })
        {
            uint exp = expected;
            bool listed = false;
            foreach (Item reference in references)
            {
                listed = listed || reference.EnumerationValue == exp;
            }
            Session.Ensure(listed, () => $"{Kit.TagLabel(exp)} is not in the list {Quoted(names)}");
        }
    }

    internal static void AddAttribute(Session s, string id, Item attribute) =>
        s.Go("Add Attribute", new AddAttributeRequest().WithUniqueIdentifier(id).WithNewAttribute(attribute));

    private static void SetAttribute(Session s, string id, Item attribute) =>
        s.Go("Set Attribute", new SetAttributeRequest().WithUniqueIdentifier(id).WithNewAttribute(attribute));

    private static void ModifyAttribute(Session s, string id, Item? current, Item newValue) =>
        s.Go("Modify Attribute",
            new ModifyAttributeRequest().WithUniqueIdentifier(id).WithCurrentAttribute(current).WithNewAttribute(newValue));

    private static void DeleteAttribute(Session s, string id, Item? current, Item? reference) =>
        s.Go("Delete Attribute",
            new DeleteAttributeRequest().WithUniqueIdentifier(id).WithCurrentAttribute(current).WithAttributeReference(reference));

    private static void AddSingleValued(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        Item comment = Item.Text(Tag.Comment, "added by kmipkit");
        AddAttribute(s, id, comment);
        Item? found = Kit.GetAttribute(s, id, Tag.Comment);
        Session.Ensure(comment.Equals(found), () => $"Get Attributes returned {MaybeLine(found)}");
    }

    /// <summary>Create with a Name and Add Attribute of a second one, read back: the key and its two Names.</summary>
    private static (string Id, Item First, Item Second) WithTwoNames(Session s)
    {
        string name = s.Name();
        string id = CreateAes(s, 256, name, null);
        Item first = Kit.MakeName(name);
        Item second = Kit.MakeName(s.Name());
        AddAttribute(s, id, second);
        IReadOnlyList<Item> names = Kit.GetAttributes(s, id, Tag.Name);
        foreach (Item each in new[] { first, second })
        {
            Session.Ensure(Kit.ItemsContain(names, each),
                () => $"{Kit.ItemLine(each)} is not among {Kit.ItemsLine(names)}");
        }
        return (id, first, second);
    }

    private static void SetAttributeTwice(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        SetAttribute(s, id, Item.Text(Tag.Description, "first"));
        Item second = Item.Text(Tag.Description, "second");
        SetAttribute(s, id, second);
        IReadOnlyList<Item> found = Kit.GetAttributes(s, id, Tag.Description);
        Session.Ensure(OnlyItem(found, second), () => $"Get Attributes returned {Kit.ItemsLine(found)}");
    }

    private static void ModifySingleValued(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        AddAttribute(s, id, Item.Text(Tag.Comment, "before"));
        Item after = Item.Text(Tag.Comment, "after");
        ModifyAttribute(s, id, null, after);
        IReadOnlyList<Item> found = Kit.GetAttributes(s, id, Tag.Comment);
        Session.Ensure(OnlyItem(found, after), () => $"Get Attributes returned {Kit.ItemsLine(found)}");
    }

    private static void ModifyMultiValued(Session s)
    {
        var (id, first, second) = WithTwoNames(s);
        Item third = Kit.MakeName(s.Name());
        ModifyAttribute(s, id, first, third);
        IReadOnlyList<Item> found = Kit.GetAttributes(s, id, Tag.Name);
        Session.Ensure(found.Count == 2 && Kit.ItemsContain(found, second) && Kit.ItemsContain(found, third),
            () => $"Get Attributes returned {Kit.ItemsLine(found)}, expected {Kit.ItemLine(second)} and "
                + Kit.ItemLine(third));
    }

    private static void DeleteByReference(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        Item comment = Item.Text(Tag.Comment, "to delete");
        AddAttribute(s, id, comment);
        Item? added = Kit.GetAttribute(s, id, Tag.Comment);
        Session.Ensure(comment.Equals(added), () => $"after Add Attribute, Get Attributes returned {MaybeLine(added)}");
        DeleteAttribute(s, id, null, Kit.MakeReference(Tag.Comment));
        Item? found = Kit.GetAttribute(s, id, Tag.Comment);
        Session.Ensure(found is null, () => $"the Comment is still there: {MaybeLine(found)}");
    }

    private static void DeleteByCurrent(Session s)
    {
        var (id, first, second) = WithTwoNames(s);
        DeleteAttribute(s, id, second, null);
        IReadOnlyList<Item> found = Kit.GetAttributes(s, id, Tag.Name);
        Session.Ensure(OnlyItem(found, first), () => $"Get Attributes returned {Kit.ItemsLine(found)}");
    }

    private static void AdjustInterval(Session s)
    {
        string id = CreateAes(s, 256, null, Item.Interval(Tag.ProtectionPeriod, 100));
        s.Go("Adjust Attribute", new AdjustAttributeRequest().WithUniqueIdentifier(id)
            .WithAttributeReference(Kit.MakeReference(Tag.ProtectionPeriod))
            .WithAdjustmentType(AdjustmentType.Increment)
            .WithAdjustmentValue(Item.Interval(Tag.AdjustmentValue, 5)));
        Item? found = Kit.GetAttribute(s, id, Tag.ProtectionPeriod);
        Item expected = Item.Interval(Tag.ProtectionPeriod, 105);
        Session.Ensure(expected.Equals(found), () => $"Get Attributes returned {MaybeLine(found)}");
    }

    private static void AttributeOperations(Session s)
    {
        s.Check(Op, "Get Attributes", "named attributes",
            "Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, "
                + "Name, Object Type)",
            GetNamedAttributes);
        s.Check(Op, "Get Attributes", "all attributes, as the library reads them",
            "Create; Get Attributes with no Attribute Reference", x => GetAllAttributes(x, false));
        s.Check(Op, "Get Attributes", "all attributes, accepting a Text String as Short Unique Identifier",
            "Create; Get Attributes with no Attribute Reference", x => GetAllAttributes(x, true));

        s.Check(Op, "Get Attribute List", "a symmetric key", "Create; Get Attribute List", GetAttributeList);

        s.Check(Op, "Add Attribute", "a single-valued attribute not yet set",
            "Create; Add Attribute (Comment); Get Attributes (Comment)", AddSingleValued);
        s.Check(Op, "Add Attribute", "another instance of a multi-valued attribute",
            "Create with a Name; Add Attribute (a second Name); Get Attributes (Name)", x => WithTwoNames(x));

        s.Check(Op, "Set Attribute", "replace the value of an attribute",
            "Create; Set Attribute (Description) twice; Get Attributes (Description)", SetAttributeTwice);

        s.Check(Op, "Modify Attribute", "a single-valued attribute",
            "Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get Attributes",
            ModifySingleValued);
        s.Check(Op, "Modify Attribute", "one instance of a multi-valued attribute",
            "Create with a Name; Add Attribute (a second Name); Get Attributes; Modify Attribute (Current Attribute: "
                + "the first Name, New Attribute: a third Name); Get Attributes",
            ModifyMultiValued);

        s.Check(Op, "Delete Attribute", "by Attribute Reference",
            "Create; Add Attribute (Comment); Get Attributes; Delete Attribute (Attribute Reference: Comment); Get "
                + "Attributes",
            DeleteByReference);
        s.Check(Op, "Delete Attribute", "by Current Attribute",
            "Create with a Name; Add Attribute (a second Name); Get Attributes; Delete Attribute (Current Attribute: "
                + "the second Name); Get Attributes",
            DeleteByCurrent);

        s.Check(Op, "Adjust Attribute", "increment an Interval",
            "Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes",
            AdjustInterval);
    }

    // ---- Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, RNG

    private static void EncryptGcm(Session s)
    {
        byte[] material = Kit.Bytes(6, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material, Kit.CipherUsage);
        byte[] plaintext = Kit.Text("a message for one reader");
        EncryptResponse encrypted = s.Go("Encrypt", new EncryptRequest().WithUniqueIdentifier(id)
            .WithCryptographicParameters(Kit.Gcm()).WithData(OperationData.Of(plaintext)));
        if (encrypted.Data is null)
        {
            throw Fail.Wrong("no Data");
        }
        if (encrypted.IvCounterNonce is null)
        {
            throw Fail.Wrong("no IV/Counter/Nonce in the response");
        }
        if (encrypted.AuthenticatedEncryptionTag is null)
        {
            throw Fail.Wrong("no Authenticated Encryption Tag in the response");
        }
        bool same;
        try
        {
            byte[] opened = Local.Open(Local.AesGcmFor(material), material, encrypted.IvCounterNonce, Array.Empty<byte>(),
                encrypted.Data, encrypted.AuthenticatedEncryptionTag);
            same = opened.AsSpan().SequenceEqual(plaintext);
        }
        catch (Fail)
        {
            same = false;
        }
        Session.Ensure(same, "OpenSSL cannot decrypt what the server encrypted");
    }

    private static void DecryptGcm(Session s)
    {
        byte[] material = Kit.Bytes(7, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material, Kit.CipherUsage);
        byte[] plaintext = Kit.Text("a message for one reader");
        byte[] iv = Kit.Bytes(8, 12);
        Local.Sealed sealedData = Local.Seal(Local.AesGcmFor(material), material, iv, Array.Empty<byte>(), plaintext);
        DecryptResponse decrypted = s.Go("Decrypt", new DecryptRequest().WithUniqueIdentifier(id)
            .WithCryptographicParameters(Gcm()).WithData(OperationData.Of(sealedData.Ciphertext))
            .WithIvCounterNonce(iv).WithAuthenticatedEncryptionTag(sealedData.Tag));
        Session.Ensure(decrypted.Data is not null && decrypted.Data.AsSpan().SequenceEqual(plaintext),
            "Decrypt returned other data");
    }

    private static Item PssSha256() =>
        Kit.Padded(CryptographicAlgorithm.Rsa, PaddingMethod.Pss, HashingAlgorithm.Sha256);

    private static void SignPss(Session s)
    {
        Kit.Pair pair = Kit.KeyPair(s, CryptographicAlgorithm.Rsa, 2048, 0, CryptographicUsageMask.Sign,
            CryptographicUsageMask.Verify);
        byte[] data = Kit.Text("signed by the server");
        SignResponse signed = s.Go("Sign", new SignRequest().WithUniqueIdentifier(pair.PrivateId)
            .WithCryptographicParameters(PssSha256()).WithData(OperationData.Of(data)));
        if (signed.SignatureData is null)
        {
            throw Fail.Wrong("no Signature Data");
        }
        Local.LocalPublicKey key = Local.PublicKeyFromDer(Kit.PublicKeyInfo(s, pair.PublicId));
        bool valid = Local.Verify(key, HashingAlgorithm.Sha256, Local.RsaScheme.Pss, data, signed.SignatureData);
        Session.Ensure(valid, "OpenSSL does not accept the server's signature");
    }

    internal static void ExpectInvalid(Session s, string what, Func<uint> verify)
    {
        uint indicator;
        try
        {
            indicator = verify();
        }
        catch (Fail f)
        {
            s.Note($"{what}: refused with {Refusal(f)} instead of answering Invalid");
            return;
        }
        Session.Ensure(indicator == ValidityIndicator.Invalid,
            () => $"{what} gives {MaybeEnum(Tag.ValidityIndicator, indicator)}, expected Invalid");
    }

    private static void SignatureVerifyPss(Session s)
    {
        Local.LocalKeyPair key = Local.Rsa();
        byte[] spki = Local.PublicKeyToDer(key.Public);
        Item obj = Kit.MakeKey(Tag.PublicKey,
            Kit.MakeKeyBlock(KeyFormatType.X509, spki, CryptographicAlgorithm.Rsa, 2048));
        string publicId = Kit.Register(s, obj,
            Kit.KeyAttributes(CryptographicAlgorithm.Rsa, 2048, CryptographicUsageMask.Verify));
        Kit.Activate(s, publicId);
        byte[] data = Kit.Text("signed by the client");
        byte[] signature = Local.Sign(key.Private, HashingAlgorithm.Sha256, Local.RsaScheme.Pss, data);
        SignatureVerifyResponse verified = s.Go("Signature Verify", new SignatureVerifyRequest()
            .WithUniqueIdentifier(publicId).WithCryptographicParameters(PssSha256()).WithData(OperationData.Of(data))
            .WithSignatureData(signature));
        Session.Ensure(verified.ValidityIndicator == ValidityIndicator.Valid,
            () => $"a valid signature gives {MaybeEnum(Tag.ValidityIndicator, verified.ValidityIndicator)}");
        ExpectInvalid(s, "Signature Verify of altered data", () => s.Go("Signature Verify of altered data",
            new SignatureVerifyRequest().WithUniqueIdentifier(publicId).WithCryptographicParameters(PssSha256())
                .WithData(OperationData.Of(Kit.Text("signed by someone else"))).WithSignatureData(signature))
            .ValidityIndicator);
    }

    private static Item HmacSha256() => Kit.Padded(CryptographicAlgorithm.HmacSha256, 0, 0);

    private static void MacHmac(Session s)
    {
        byte[] material = Kit.Bytes(9, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.HmacSha256, material, Kit.MacUsage);
        byte[] data = Kit.Text("authenticated by the server");
        MacResponse mac = s.Go("MAC", new MacRequest().WithUniqueIdentifier(id).WithCryptographicParameters(HmacSha256())
            .WithData(OperationData.Of(data)));
        byte[] expected = Local.Hmac(HashingAlgorithm.Sha256, material, data)!;
        Session.Ensure(mac.MacData is not null && mac.MacData.AsSpan().SequenceEqual(expected),
            () => $"MAC Data is {Hex(mac.MacData)}, OpenSSL computes {Hex(expected)}");
    }

    private static void MacVerifyHmac(Session s)
    {
        byte[] material = Kit.Bytes(10, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.HmacSha256, material, Kit.MacUsage);
        byte[] data = Kit.Text("authenticated by the client");
        byte[]? mac = Local.Hmac(HashingAlgorithm.Sha256, material, data);
        if (mac is null)
        {
            throw Fail.Wrong("the local computation failed: HMAC-SHA256");
        }
        MacVerifyResponse verified = s.Go("MAC Verify", new MacVerifyRequest().WithUniqueIdentifier(id)
            .WithCryptographicParameters(HmacSha256()).WithData(data).WithMacData(mac));
        Session.Ensure(verified.ValidityIndicator == ValidityIndicator.Valid,
            () => $"a valid MAC gives {MaybeEnum(Tag.ValidityIndicator, verified.ValidityIndicator)}");
        ExpectInvalid(s, "MAC Verify of altered data", () => s.Go("MAC Verify of altered data",
            new MacVerifyRequest().WithUniqueIdentifier(id).WithCryptographicParameters(HmacSha256())
                .WithData(Kit.Text("something else")).WithMacData(mac)).ValidityIndicator);
    }

    private static void HashSha256(Session s)
    {
        byte[] data = Kit.Text("abc");
        HashResponse hashed = s.Go("Hash", new HashRequest()
            .WithCryptographicParameters(new Kit.Parameters().Hash(HashingAlgorithm.Sha256).ToItem())
            .WithData(OperationData.Of(data)));
        byte[]? expected = Local.Hashed(HashingAlgorithm.Sha256, data);
        if (expected is null)
        {
            throw Fail.Wrong("the local computation failed: SHA-256");
        }
        Session.Ensure(hashed.Data is not null && hashed.Data.AsSpan().SequenceEqual(expected),
            "the digest is not SHA-256 of the data");
    }

    private static void RngRetrieveTwice(Session s)
    {
        RngRetrieveRequest request = new RngRetrieveRequest().WithDataLength(32);
        RngRetrieveResponse first = s.Go("RNG Retrieve", request);
        RngRetrieveResponse second = s.Go("RNG Retrieve", request);
        Session.Ensure(Length(first.Data) == 32 && Length(second.Data) == 32,
            () => $"the server returned {Length(first.Data)} and {Length(second.Data)} bytes");
        Session.Ensure(!first.Data!.AsSpan().SequenceEqual(second.Data!), "two requests returned the same bytes");
    }

    private static void RngSeed32(Session s)
    {
        RngSeedResponse seeded = s.Go("RNG Seed", new RngSeedRequest().WithData(Kit.Bytes(11, 32)));
        int used = seeded.DataLength;
        s.Note("Data Length in the response: " + used);
        Session.Ensure(used >= 0 && used <= 32, () => $"the server says it used {used} of 32 bytes");
    }

    private static void Cryptography(Session s)
    {
        s.Check(Op, "Encrypt", "AES-256-GCM, IV from the server",
            "Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL",
            EncryptGcm);
        s.Also(Area.BaseObject, "Data");
        s.Also(Area.BaseObject, "Authenticated Encryption Tag");
        s.Check(Op, "Decrypt", "AES-256-GCM, encrypted here",
            "Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag)", DecryptGcm);

        s.Check(Op, "Sign", "RSA-2048, RSASSA-PSS with SHA-256",
            "Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with "
                + "OpenSSL",
            SignPss);
        s.Also(Area.BaseObject, "Signature Data");
        s.Check(Op, "Signature Verify", "RSA-2048, RSASSA-PSS with SHA-256, signed here",
            "Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature Verify (valid, then "
                + "altered data)",
            SignatureVerifyPss);

        s.Check(Op, "MAC", "HMAC-SHA256", "Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL",
            MacHmac);
        s.Also(Area.BaseObject, "MAC Data");
        s.Check(Op, "MAC Verify", "HMAC-SHA256, computed here",
            "Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data)", MacVerifyHmac);

        s.Check(Op, "Hash", "SHA-256", "Hash (SHA-256); compare with OpenSSL", HashSha256);

        s.Check(Op, "RNG Retrieve", "32 bytes", "RNG Retrieve (Data Length 32), twice", RngRetrieveTwice);
        s.Also(Area.BaseObject, "Data Length");
        s.Check(Op, "RNG Seed", "32 bytes", "RNG Seed (Data: 32 bytes)", RngSeed32);
    }

    // ---- Derive Key, Re-key, Re-key Key Pair, Create Key Pair

    private static void CreateKeyPairRsa(Session s)
    {
        Kit.Pair pair = Kit.CreateKeyPair(s, CryptographicAlgorithm.Rsa, 2048, 0, CryptographicUsageMask.Sign,
            CryptographicUsageMask.Verify);
        Item? privateObject = Kit.Get(s, pair.PrivateId);
        Session.Ensure(Kit.ObjectTypeOf(privateObject) == ObjectType.PrivateKey,
            () => $"the private key is a {Kit.Describe(privateObject)}");
        Item? publicObject = Kit.Get(s, pair.PublicId);
        Session.Ensure(Kit.ObjectTypeOf(publicObject) == ObjectType.PublicKey,
            () => $"the public key is a {Kit.Describe(publicObject)}");
        ExpectLink(s, pair.PrivateId, LinkType.PublicKeyLink, pair.PublicId);
        ExpectLink(s, pair.PublicId, LinkType.PrivateKeyLink, pair.PrivateId);
    }

    private static void DeriveKeyPbkdf2(Session s)
    {
        byte[] password = Kit.Text("correct horse battery staple");
        string baseId = RegisterPassword(s, password);
        byte[] salt = Kit.Bytes(12, 16);
        Item parameters = Item.Structure(Tag.DerivationParameters,
            new Kit.Parameters().Hash(HashingAlgorithm.Sha256).ToItem(),
            Item.Bytes(Tag.Salt, salt),
            Item.Integer(Tag.IterationCount, 1000));
        Id? derived = s.Go("Derive Key", new DeriveKeyRequest().WithObjectType(ObjectType.SymmetricKey)
            .WithUniqueIdentifiers([Id.Of(baseId)]).WithDerivationMethod(DerivationMethod.Pbkdf2)
            .WithDerivationParameters(parameters).WithAttributes(Aes256Attributes())).UniqueIdentifier;
        s.Track(derived);
        byte[] key = Kit.GetBytes(s, Kit.TextOf(derived)!);
        byte[]? expected = Local.Pbkdf2(HashingAlgorithm.Sha256, password, salt, 1000, 32);
        Session.Ensure(expected is not null && key.AsSpan().SequenceEqual(expected),
            "the derived key is not PBKDF2-HMAC-SHA256 of the password");
    }

    private static void ReKeyActive(Session s)
    {
        string old = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        // Before Re-key: after it a server may have deactivated the old key,
        // and not let Get read it.
        byte[] oldKey = Kit.GetBytes(s, old);
        string newId = Kit.ReKey(s, old);
        byte[] newKey = Kit.GetBytes(s, newId);
        uint state = Kit.GetState(s, old);
        s.Note("State of the old key: " + Kit.EnumName(Tag.State, state));
        Session.Ensure(newKey.Length == 32 && !newKey.AsSpan().SequenceEqual(oldKey),
            "the new key is not a different 256-bit key");
        ExpectLink(s, newId, LinkType.ReplacedObjectLink, old);
        ExpectLink(s, old, LinkType.ReplacementObjectLink, newId);
    }

    private static void ReKeyWithOffset(Session s)
    {
        string old = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        string newId = Kit.ReKey(s, old, new ReKeyRequest().WithOffset(3600u));
        uint state = Kit.GetState(s, newId);
        string stateName = Kit.EnumName(Tag.State, state);
        s.Note("State of the new key: " + stateName);
        Session.Ensure(state == State.PreActive,
            () => $"the new key is {stateName}; with an Offset in the future it must be Pre-Active");
        IReadOnlyList<Item> dates = Kit.GetAttributes(s, newId, Tag.InitialDate, Tag.ActivationDate);
        long? initial = DateOf(dates, Tag.InitialDate);
        long? activation = DateOf(dates, Tag.ActivationDate);
        // A few seconds: the server may read its clock twice.
        Session.Ensure(initial is not null && activation is not null
            && Math.Abs(activation.Value - initial.Value - 3600) <= 5,
            () => $"Initial Date {Maybe(initial)} and Activation Date {Maybe(activation)} are not 3600 seconds apart");
    }

    private static long? DateOf(IReadOnlyList<Item> attributes, uint tag) =>
        Kit.ItemsGet(attributes, tag)?.DateTimeValue;

    private static string Maybe(long? value) => value is null ? "None" : $"Some({value})";

    private static void ReKeyKeyPairRsa(Session s)
    {
        Kit.Pair pair = Kit.KeyPair(s, CryptographicAlgorithm.Rsa, 2048, 0, CryptographicUsageMask.Sign,
            CryptographicUsageMask.Verify);
        ReKeyKeyPairResponse answer = s.Go("Re-key Key Pair",
            new ReKeyKeyPairRequest().WithPrivateKeyUniqueIdentifier(pair.PrivateId));
        string newPrivate = Kit.TextOf(answer.PrivateKeyUniqueIdentifier)!;
        string newPublic = Kit.TextOf(answer.PublicKeyUniqueIdentifier)!;
        s.Track(newPublic);
        s.Track(newPrivate);
        Session.Ensure(pair.PrivateId != newPrivate, "Re-key Key Pair returned the same private key");
        Session.Ensure(pair.PublicId != newPublic, "Re-key Key Pair returned the same public key");
        ExpectLink(s, newPrivate, LinkType.PublicKeyLink, newPublic);
        ExpectLink(s, newPrivate, LinkType.ReplacedObjectLink, pair.PrivateId);
        ExpectLink(s, pair.PrivateId, LinkType.ReplacementObjectLink, newPrivate);
    }

    private static void KeyDerivationAndRotation(Session s)
    {
        s.Check(Op, "Create Key Pair", "RSA-2048",
            "Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link)", CreateKeyPairRsa);

        s.Check(Op, "Derive Key", "PBKDF2 with HMAC-SHA256",
            "Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 "
                + "iterations, AES-256); Get; compare with OpenSSL",
            DeriveKeyPbkdf2);

        s.Check(Op, "Re-key", "an Active AES key",
            "Create; Activate; Get; Re-key; Get the new key; Get Attributes (Link) of both",
            ReKeyActive);
        s.Check(Op, "Re-key", "with an Offset",
            "Create; Activate; Re-key (Offset 3600); Get Attributes (State, Initial Date, Activation Date)",
            ReKeyWithOffset);

        s.Check(Op, "Re-key Key Pair", "an Active RSA-2048 pair",
            "Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old private keys",
            ReKeyKeyPairRsa);
    }

    public static string RegisterPassword(Session s, byte[] password)
    {
        Item secret = Item.Structure(Tag.SecretData, Item.Enumeration(Tag.SecretDataType, SecretDataType.Password),
            Kit.MakeKeyBlock(KeyFormatType.Raw, password, 0, password.Length * 8));
        string id = Kit.Register(s, secret,
            new KmipAttributes().AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.DeriveKey));
        Kit.Activate(s, id);
        return id;
    }

    public static void ExpectLink(Session s, string from, uint linkType, string to)
    {
        IReadOnlyList<Item> links = Kit.GetAttributes(s, from, Kit.LinkTag(s, linkType));
        Item wanted = Kit.MakeLinkAttribute(s, linkType, to);
        Session.Ensure(Kit.ItemsContain(links, wanted),
            () => $"{from} has no {Kit.EnumName(Tag.LinkType, linkType)} to {to}; its links: {Kit.ItemsLine(links)}");
    }

    // ---- Certify, Re-certify, Validate

    public sealed record Certified(string Certificate, string PrivateId, string PublicId);

    private static void AddSubjectAttributes(KmipAttributes attributes, string commonName) =>
        attributes.AddText(Tag.CertificateSubjectCn, commonName)
            .AddText(Tag.CertificateSubjectO, "KMIPKit interoperability")
            .AddText(Tag.CertificateSubjectC, "ES");

    private static Item CosmianSubject(string commonName) =>
        new Cosmian.CertificateAttributes()
            .WithSubjectCn(commonName)
            .WithSubjectO("KMIPKit interoperability")
            .WithSubjectC("ES")
            .ToItem();

    private static Kit.Pair CertifyingPair(Session s) =>
        Kit.KeyPair(s, CryptographicAlgorithm.Rsa, 2048, 0,
            CryptographicUsageMask.Sign | CryptographicUsageMask.CertificateSign, CryptographicUsageMask.Verify);

    internal static string Certify(Session s, string step, string? publicId, uint certificateRequestType,
        byte[]? certificateRequest, KmipAttributes? attributes)
    {
        CertifyRequest request = new CertifyRequest()
            .WithCertificateRequestType(certificateRequestType)
            .WithCertificateRequestValue(certificateRequest)
            .WithAttributes(attributes);
        if (publicId is not null)
        {
            request.WithUniqueIdentifier(publicId);
        }
        Id? certificate = Certifying(s, () => s.Go(step, request).UniqueIdentifier);
        s.Track(certificate);
        return Kit.TextOf(certificate)!;
    }

    private const string CertifyNeeds = "Certify and Re-certify sign with a certificate authority of the "
        + "server: a refusal can mean it has none, or this user may not use it";

    private static T Certifying<T>(Session s, Func<T> step)
    {
        try
        {
            return step();
        }
        catch (Fail f)
        {
            string reason = f.RefusalReason;
            if (reason == "Permission Denied" || reason.EndsWith("Not Supported", StringComparison.Ordinal))
            {
                s.Note(CertifyNeeds);
            }
            throw;
        }
    }

    /// <summary>
    /// Certify a new RSA public key, self-signed. The subject is given as the attributes KMIP
    /// defines, or, the flexible way against Cosmian KMS, in the structure it reads.
    /// </summary>
    public static Certified SelfSigned(Session s, string commonName)
    {
        KmipAttributes attributes = new KmipAttributes().AddEnumeration(Tag.CertificateType, CertificateType.X509);
        if (s.Way == Way.Flexible && s.ServerIs("cosmian"))
        {
            s.Note("the subject is in the structure of the vendor");
            attributes.AddItem(CosmianSubject(commonName));
        }
        else
        {
            AddSubjectAttributes(attributes, commonName);
        }
        return CertifiedWith(s, attributes);
    }

    private static Certified CertifiedWith(Session s, KmipAttributes attributes)
    {
        Kit.Pair pair = CertifyingPair(s);
        string certificate = Certify(s, "Certify", pair.PublicId, 0, null, attributes);
        return new Certified(certificate, pair.PrivateId, pair.PublicId);
    }

    /// <summary>The certificate that Certify of a new public key makes with one of Cosmian's vendor attributes.</summary>
    private static Local.X509 CertifiedByVendor(Session s, KmipAttributes attributes) =>
        GetCertificate(s, CertifiedWith(s, attributes
            .AddEnumeration(Tag.CertificateType, CertificateType.X509).AddItem(CosmianSubject(s.Name()))).Certificate);

    private static void CertifyForDays(Session s)
    {
        byte[] der = CertifiedByVendor(s, new KmipAttributes()
            .AddVendorAttribute(Cosmian.Attribute.RequestedValidityDays, 7)).Der;
        using var certificate = new X509Certificate2(der);
        int days = (certificate.NotAfter - certificate.NotBefore).Days;
        Session.Ensure(days == 7, () => $"the certificate lasts {days} days");
    }

    private static void CertifyWithExtension(Session s)
    {
        // Basic Constraints in DER: critical, an authority, with a path length of 0.
        byte[] wanted = Convert.FromHexString("30120603551D130101FF040830060101FF020100");
        byte[] der = CertifiedByVendor(s, new KmipAttributes().AddVendorAttribute(Cosmian.Attribute.X509Extension,
            "[v3_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n"u8.ToArray())).Der;
        Session.Ensure(der.AsSpan().IndexOf(wanted) >= 0,
            "the certificate does not have the Basic Constraints asked for");
    }

    public static string Issued(Session s, string commonName)
    {
        try
        {
            return SelfSigned(s, commonName).Certificate;
        }
        catch (Fail f)
        {
            if (!f.WasRefused)
            {
                throw;
            }
        }
        string certificate = CertifyRequest(s, commonName);
        s.Note("the server did not certify a public key from attributes: the certificate "
            + "is of a PKCS#10 request, signed by an authority of the server");
        return certificate;
    }

    private static string CertifyRequest(Session s, string commonName)
    {
        byte[] request = Local.CertificateRequest(Local.Rsa(), commonName);
        return Certify(s, "Certify a certificate request", null, CertificateRequestType.Pkcs10, request, null);
    }

    /// <summary>Get of a certificate, parsed.</summary>
    internal static Local.X509 GetCertificate(Session s, string id)
    {
        Item? obj = Kit.Get(s, id);
        if (obj is null || obj.Tag != Tag.Certificate)
        {
            throw Fail.Wrong($"Get returned a {Kit.Describe(obj)}");
        }
        byte[]? der = Kit.ChildBytes(obj, Tag.CertificateValue);
        if (der is null)
        {
            throw Fail.Wrong("the local computation failed: no Certificate Value");
        }
        return Local.X509FromDer(der);
    }

    /// <summary>
    /// Get of a certificate, which must have the subject the checks ask for
    /// with this common name, and this public key.
    /// </summary>
    private static Local.X509 ExpectCertificate(Session s, string id, string commonName, Local.LocalPublicKey key)
    {
        Local.X509 certificate = GetCertificate(s, id);
        string subject = Local.Subject(certificate);
        s.Note("subject: " + subject);
        foreach (var (name, label, value) in new[]
        {
            ("commonName", "CN", commonName),
            ("organizationName", "O", "KMIPKit interoperability"),
            ("countryName", "C", "ES"),
        })
        {
            Session.Ensure(certificate.SubjectEntries.Where(entry => entry.Name == name).Select(entry => entry.Value)
                .SequenceEqual([value]), () => $"the {label} of the subject {subject} is not {value}");
        }
        Session.Ensure(Local.PublicEquals(certificate.PublicKey, key), "the certificate has another public key");
        return certificate;
    }

    /// <summary>The same, with the key of a public key of the server.</summary>
    private static void ExpectCertificateOf(Session s, string id, string commonName, string publicId) =>
        ExpectCertificate(s, id, commonName, Objects.PublicOf(s, Kit.GetBlock(s, publicId, 0)));

    private static void CertifyKmipSubject(Session s)
    {
        Kit.Pair pair = CertifyingPair(s);
        string commonName = s.Name();
        KmipAttributes attributes = new KmipAttributes().AddEnumeration(Tag.CertificateType, CertificateType.X509);
        AddSubjectAttributes(attributes, commonName);
        string certificate = Certify(s, "Certify", pair.PublicId, 0, null, attributes);
        ExpectCertificateOf(s, certificate, commonName, pair.PublicId);
        ExpectLink(s, certificate, LinkType.PublicKeyLink, pair.PublicId);
        ExpectLink(s, pair.PublicId, LinkType.CertificateLink, certificate);
    }

    private static void CertifyCosmianSubject(Session s)
    {
        string commonName = s.Name();
        Certified made = CertifiedWith(s, new KmipAttributes()
            .AddEnumeration(Tag.CertificateType, CertificateType.X509).AddItem(CosmianSubject(commonName)));
        ExpectCertificateOf(s, made.Certificate, commonName, made.PublicId);
        ExpectLink(s, made.Certificate, LinkType.PublicKeyLink, made.PublicId);
        ExpectLink(s, made.PublicId, LinkType.CertificateLink, made.Certificate);
    }

    private static void CertifyPkcs10(Session s)
    {
        string issuerName = s.Name();
        Certified issuer = SelfSigned(s, issuerName);
        string commonName = s.Name();
        byte[] request = Local.CertificateRequest(Local.Rsa(), commonName);
        KmipAttributes attributes = new KmipAttributes().AddItem(Kit.MakeLinkAttribute(s, LinkType.PrivateKeyLink, issuer.PrivateId));
        string certificate = Certify(s, "Certify a certificate request", null, CertificateRequestType.Pkcs10, request,
            attributes);
        Local.X509 issued = ExpectCertificate(s, certificate, commonName, Local.Rsa().Public);
        Local.X509 issuerCertificate = GetCertificate(s, issuer.Certificate);
        Session.Ensure(Local.VerifyCertificateSignature(issued, issuerCertificate),
            "the certificate is not signed by the issuer");
    }

    private static void CertifyRequestAlone(Session s)
    {
        string commonName = s.Name();
        string certificate = CertifyRequest(s, commonName);
        Local.X509 issued = ExpectCertificate(s, certificate, commonName, Local.Rsa().Public);
        s.Note("issuer: " + Local.Issuer(issued));
    }

    /// <summary>
    /// Re-certify, and if the server refuses it, again with a PKCS#10 request:
    /// the new certificate, and the public key it must have.
    /// </summary>
    private static (Id? Id, Local.LocalPublicKey Key) ReCertify(Session s, string certificate, Local.LocalPublicKey key,
        string commonName)
    {
        try
        {
            return (s.Go("Re-certify", new ReCertifyRequest().WithUniqueIdentifier(certificate)).UniqueIdentifier, key);
        }
        catch (Fail refusal)
        {
            if (!refusal.WasRefused)
            {
                throw;
            }
            byte[] request = Local.CertificateRequest(Local.Rsa(), commonName);
            Id? renewed;
            try
            {
                renewed = s.Go("Re-certify with a certificate request",
                    new ReCertifyRequest().WithUniqueIdentifier(certificate)
                        .WithCertificateRequestType(CertificateRequestType.Pkcs10)
                        .WithCertificateRequestValue(request)).UniqueIdentifier;
            }
            catch (Fail)
            {
                throw refusal;
            }
            s.Note("the server renews the certificate with its request sent again");
            return (renewed, Local.Rsa().Public);
        }
    }

    private static void ReCertifyIssued(Session s)
    {
        string commonName = s.Name();
        string certificate = Issued(s, commonName);
        Local.X509 original = GetCertificate(s, certificate);
        try
        {
            Kit.Activate(s, certificate);
        }
        catch (Fail)
        {
            // Forgiven.
        }
        var (id, key) = Certifying(s, () => ReCertify(s, certificate, original.PublicKey, commonName));
        s.Track(id);
        string renewed = Kit.TextOf(id)!;
        Session.Ensure(certificate != renewed, "Re-certify returned the same Unique Identifier");
        Local.X509 made = ExpectCertificate(s, renewed, commonName, key);
        Session.Ensure(!made.Der.AsSpan().SequenceEqual(original.Der), "Re-certify returned the same certificate");
        ExpectLink(s, renewed, LinkType.ReplacedObjectLink, certificate);
        ExpectLink(s, certificate, LinkType.ReplacementObjectLink, renewed);
    }

    /// <summary>Validate: what the server says.</summary>
    private static uint Validate(Session s, string step, ValidateRequest request)
    {
        uint indicator = s.Go(step, request).ValidityIndicator;
        s.Note("Validity Indicator: " + Kit.EnumName(Tag.ValidityIndicator, indicator));
        return indicator;
    }

    /// <summary>Validate of one certificate of the server: what the server says of it.</summary>
    private static uint ValidateStored(Session s, string id) =>
        Validate(s, "Validate", new ValidateRequest().WithUniqueIdentifiers([Id.Of(id)]));

    /// <summary>A Certificate object with this X.509 certificate.</summary>
    private static Item X509Object(byte[] der) =>
        Item.Structure(Tag.Certificate, Item.Enumeration(Tag.CertificateType, CertificateType.X509),
            Item.Bytes(Tag.CertificateValue, der));

    /// <summary>A certificate with the last byte of its signature changed.</summary>
    private static byte[] Altered(byte[] der)
    {
        byte[] output = (byte[])der.Clone();
        output[^1] ^= 1;
        return output;
    }

    /// <summary>
    /// Runs a validation that must not say Valid: the server may say anything
    /// else, or refuse the certificate.
    /// </summary>
    private static void ExpectNotValid(Session s, Func<uint> validation)
    {
        try
        {
            Session.Ensure(validation() != ValidityIndicator.Valid, "a certificate with its signature altered is Valid");
        }
        catch (Fail f)
        {
            if (!f.WasRefused)
            {
                throw;
            }
            s.Note($"the altered certificate: {f.Outcome.Step} refused with {f.RefusalReason}");
        }
        finally
        {
            // INTEROP 2026-12-16, Cosmian KMS 5.30.0: over HTTPS it closes the
            // connection after it answers Invalid, without saying so. HTTP
            // allows it; what comes next is not what this looks at.
            s.Reconnect();
        }
    }

    private static uint ValidateValue(Session s, string step, byte[] der) =>
        Validate(s, step, new ValidateRequest().WithCertificates([X509Object(der)]));

    private static void ValidateInRequest(Session s)
    {
        byte[] der = Local.Certificate(Local.EcPair(Ec.Curve.P256), "kmipkit-interop-validate");
        if (ValidateValue(s, "Validate", der) == ValidityIndicator.Valid)
        {
            ExpectNotValid(s, () => ValidateValue(s, "Validate of an altered certificate", Altered(der)));
            return;
        }
        s.Note("the server does not hold valid a self-signed certificate it does not know, "
            + "which KMIP leaves to its policy: the certificate sent is one the server "
            + "issued, read with Get");
        string certificate = Issued(s, s.Name());
        byte[] value = GetCertificate(s, certificate).Der;
        uint indicator = ValidateValue(s, "Validate a certificate the server issued", value);
        Session.Ensure(indicator == ValidityIndicator.Valid,
            () => $"a certificate the server issued, sent in the request, is {Kit.EnumName(Tag.ValidityIndicator, indicator)}");
        ExpectNotValid(s, () => ValidateValue(s, "Validate of an altered certificate", Altered(value)));
    }

    private static void ValidateOnServer(Session s)
    {
        string certificate = Issued(s, s.Name());
        uint indicator = ValidateStored(s, certificate);
        Session.Ensure(indicator == ValidityIndicator.Valid,
            () => $"a certificate the server issued is {Kit.EnumName(Tag.ValidityIndicator, indicator)}");
        byte[] der = Altered(GetCertificate(s, certificate).Der);
        ExpectNotValid(s, () => ValidateStored(s, Kit.Register(s, X509Object(der), null)));
    }

    private static void Certificates(Session s)
    {
        s.Check(Op, "Certify", "a public key, subject as KMIP attributes",
            "Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); "
                + "Get of the certificate and of the public key; compare the subject and the key",
            CertifyKmipSubject);
        s.Check(Area.VendorCosmian, "Certify: the subject in its Certificate Attributes", "a public key",
            "Create Key Pair (RSA 2048); Certify (public key; subject inside a structure with Cosmian's extension "
                + "tag); Get of the certificate and of the public key; compare the subject and the key",
            CertifyCosmianSubject);
        s.Check(Area.VendorCosmian, "Vendor Attribute: requested_validity_days", "7 days",
            "Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute); Get of the "
                + "certificate, which must last 7 days",
            CertifyForDays);
        s.Check(Area.VendorCosmian, "Vendor Attribute: x509-extension", "Basic Constraints",
            "Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute, with a Basic "
                + "Constraints that is critical and has a path length of 0); Get of the certificate, which "
                + "must have it",
            CertifyWithExtension);
        s.Check(Op, "Certify", "a PKCS#10 certificate request, signed by an issuer on the server",
            "Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link "
                + "to the issuer's private key); Get; the subject and the public key are those of the request; verify "
                + "the signature with the issuer's certificate",
            CertifyPkcs10);

        s.Check(Op, "Certify", "a PKCS#10 certificate request, signed by an authority of the server",
            "Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; the subject "
                + "and the public key are those of the request",
            CertifyRequestAlone);

        s.Check(Op, "Re-certify", "a certificate the server issued",
            "Certify; Get; Activate; Re-certify, with a PKCS#10 request if the server refuses without one; Get "
                + "(another certificate with the same subject and public key, or the request's); Get Attributes (Link)",
            ReCertifyIssued);

        s.Check(Op, "Validate", "a certificate in the request",
            "Validate (Certificate: self-signed, made here, or else one the server issued); Validate of the same with "
                + "its signature altered (must not be Valid)",
            ValidateInRequest);
        s.Check(Op, "Validate", "a certificate on the server",
            "Certify; Validate (Unique Identifier); Get; Register the certificate with its signature altered; Validate "
                + "(its Unique Identifier; must not be Valid)",
            ValidateOnServer);
    }

    // ---- Create Split Key, Join Split Key

    private sealed record SplitMethod(uint Method, string Label, int Parts, int Threshold);

    private static readonly IReadOnlyList<SplitMethod> SplitMethods = [
        new SplitMethod(SplitKeyMethod.Xor, "XOR", 3, 3),
        new SplitMethod(SplitKeyMethod.PolynomialSharingGf2_8, "Polynomial Sharing GF(2^8)", 5, 3),
        new SplitMethod(SplitKeyMethod.PolynomialSharingGf2_16, "Polynomial Sharing GF(2^16)", 5, 3),
        new SplitMethod(SplitKeyMethod.PolynomialSharingPrimeField, "Polynomial Sharing Prime Field", 5, 3),
    ];

    private static IReadOnlyList<Id> CreateSplitKey(Session s, SplitMethod how, string? of)
    {
        KmipAttributes attributes = Aes256Attributes();
        CreateSplitKeyRequest request = new CreateSplitKeyRequest().WithObjectType(ObjectType.SplitKey)
            .WithSplitKeyParts(how.Parts).WithSplitKeyThreshold(how.Threshold).WithSplitKeyMethod(how.Method)
            .WithAttributes(attributes);
        if (of is not null)
        {
            request.WithUniqueIdentifier(of);
        }
        IReadOnlyList<Id> ids = ListOf(s.Go("Create Split Key", request).UniqueIdentifiers);
        foreach (Id id in ids)
        {
            s.Track(id);
        }
        Session.Ensure(ids.Count == how.Parts && ids.Select(id => id.Text).Distinct().Count() == ids.Count,
            () => $"the server returned {IdsLine(ids)} for {how.Parts} parts");
        return ids;
    }

    private static void CreateSplitKeyNew(Session s, SplitMethod how, bool existing)
    {
        string? of = existing ? Kit.CreateAes(s, 256, Kit.CipherUsage) : null;
        IReadOnlyList<Id> ids = CreateSplitKey(s, how, of);
        Item splitKey = Item.Enumeration(Tag.ObjectType, ObjectType.SplitKey);
        for (int i = 0; i < ids.Count; i++)
        {
            Item? found = Kit.GetAttribute(s, ids[i].Text!, Tag.ObjectType);
            int part = i + 1;
            Session.Ensure(splitKey.Equals(found), () => $"the Object Type of part {part} is {MaybeLine(found)}");
        }
    }

    private static void GetSplitKeyParts(Session s, SplitMethod how)
    {
        string original = Kit.CreateAes(s, 256, Kit.CipherUsage);
        IReadOnlyList<Id> ids = CreateSplitKey(s, how, original);
        var numbers = new List<int>();
        for (int i = 0; i < ids.Count; i++)
        {
            Item? obj = Kit.Get(s, ids[i].Text!);
            int part = i + 1;
            if (obj is null || obj.Tag != Tag.SplitKey)
            {
                throw Fail.Wrong($"part {part} is a {Kit.Describe(obj)}");
            }
            int parts = IntegerOf(obj, Tag.SplitKeyParts);
            int threshold = IntegerOf(obj, Tag.SplitKeyThreshold);
            uint method = Kit.ChildEnumeration(obj, Tag.SplitKeyMethod);
            Session.Ensure(parts == how.Parts && threshold == how.Threshold && method == how.Method,
                () => $"part {part} says {parts} parts, threshold {threshold}, {Kit.EnumName(Tag.SplitKeyMethod, method)}");
            numbers.Add(IntegerOf(obj, Tag.KeyPartIdentifier));
        }
        numbers.Sort();
        Session.Ensure(numbers.SequenceEqual([1, 2, 3]),
            () => $"the Key Part Identifiers are [{string.Join(", ", numbers)}]");
    }

    private static void JoinSplitKey(Session s, SplitMethod how)
    {
        byte[] material = Kit.Bytes(13, 32);
        string original = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material, Kit.CipherUsage);
        IReadOnlyList<Id> ids = CreateSplitKey(s, how, original);
        int count = Math.Min(how.Threshold, ids.Count);
        var chosen = new List<Id>(count);
        for (int i = 0; i < count; i++)
        {
            chosen.Add(ids[ids.Count - 1 - i]);
        }
        Id? joined = s.Go("Join Split Key", new JoinSplitKeyRequest().WithObjectType(ObjectType.SymmetricKey)
            .WithUniqueIdentifiers(chosen).WithAttributes(Aes256Attributes())).UniqueIdentifier;
        s.Track(joined);
        byte[] key = Kit.GetBytes(s, Kit.TextOf(joined)!);
        Session.Ensure(key.AsSpan().SequenceEqual(material), "the joined key is not the key that was split");
    }

    private static void SplitKeys(Session s)
    {
        foreach (SplitMethod how in SplitMethods)
        {
            SplitMethod m = how;
            s.Check(Op, "Create Split Key", "a new key, " + m.Label,
                $"Create Split Key ({m.Parts} parts, threshold {m.Threshold}, {m.Label}, AES-256); Get Attributes (Object Type) of each part",
                x => CreateSplitKeyNew(x, m, false));
            if (m.Method == SplitKeyMethod.Xor)
            {
                s.Check(Op, "Create Split Key", "an existing key, XOR",
                    "Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, XOR); "
                        + "Get Attributes of each part (Object Type)",
                    x => CreateSplitKeyNew(x, m, true));
                s.Check(Area.ObjectType, "Split Key", "Get a part that Create Split Key made",
                    "Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part",
                    x => GetSplitKeyParts(x, m));
            }
            s.Check(Op, "Join Split Key", "the threshold of the parts of an existing key, " + m.Label,
                $"Register (AES-256); Create Split Key (of that key, {m.Parts} parts, threshold {m.Threshold}, {m.Label}); Join Split Key ({m.Threshold} parts); Get; compare",
                x => JoinSplitKey(x, m));
        }
    }

    // ---- Login, Logout, constraints, defaults

    private static Item TicketCredential(Item ticket) =>
        Item.Structure(Tag.Credential, Item.Enumeration(Tag.CredentialType, CredentialType.Ticket),
            Item.Structure(Tag.CredentialValue, ticket));

    /// <summary>
    /// Create on a new connection whose requests carry <paramref name="ticket"/> (null:
    /// none) and not the credential of the run, if it has one.
    /// </summary>
    private static void CreateWithTicket(Session s, Item? ticket)
    {
        s.SetReach(new Reach(null, null, null, true, null));
        try
        {
            if (ticket is not null)
            {
                s.WithCredential(TicketCredential(ticket));
            }
            Kit.CreateAes(s, 256, Kit.CipherUsage);
        }
        finally
        {
            s.SetReach(Reach.Run);
        }
    }

    private static void Logout(Session s, Item? ticket) =>
        s.Go("Logout", new LogoutRequest().WithTicket(ticket));

    private static void LoginTicket(Session s)
    {
        bool without;
        try
        {
            CreateWithTicket(s, null);
            without = true;
        }
        catch (Fail)
        {
            without = false;
        }
        if (without)
        {
            s.Note("the server also does it without a Credential (it knows the client by its TLS certificate, or "
                + "asks for none): that it reads the ticket is not proved");
        }
        Item? ticket = s.Go("Login", new LoginRequest().WithLeaseTime(Item.Interval(Tag.LeaseTime, 60)).WithRequestCount(5))
            .Ticket;
        s.Note($"ticket of {Length(Kit.ChildBytes(ticket, Tag.TicketValue))} bytes");
        try
        {
            CreateWithTicket(s, ticket);
        }
        finally
        {
            try
            {
                Logout(s, ticket);
            }
            catch (Fail)
            {
                // Whether Logout works is another check's business.
            }
        }
    }

    private static void LogoutTicket(Session s)
    {
        Item? ticket = s.Go("Login", new LoginRequest()).Ticket;
        CreateWithTicket(s, ticket);
        Logout(s, ticket);
        try
        {
            CreateWithTicket(s, ticket);
        }
        catch (Fail f)
        {
            s.Note("after Logout the ticket is refused with " + Refusal(f));
            return;
        }
        throw Fail.Wrong("the ticket still works after Logout");
    }

    private static void DelegatedLogin(Session s)
    {
        Item rights = Item.Structure(Tag.Rights, Item.Structure(Tag.Right,
            Item.Structure(Tag.Operations, Item.Enumeration(Tag.Operation, Operation.Get))));
        s.Go("Delegated Login", new DelegatedLoginRequest().WithRights(rights));
    }

    /// <summary>
    /// What a check that changes the settings of the whole server needs: nobody runs it by
    /// accident where there are other clients.
    /// </summary>
    internal static readonly string[] OfTheServer = ["--server-settings"];

    internal static void SetConstraints(Session s, Item constraints) =>
        s.Go("Set Constraints", new SetConstraintsRequest().WithConstraints(constraints));

    private static Item? GetConstraints(Session s) =>
        s.Go("Get Constraints", new GetConstraintsRequest()).Constraints;

    private static void SetConstraintsOfTheSuite(Session s)
    {
        uint[] objectTypes = [
            ObjectType.Certificate, ObjectType.SymmetricKey, ObjectType.PublicKey,
            ObjectType.PrivateKey, ObjectType.SplitKey, ObjectType.SecretData, ObjectType.OpaqueObject,
            ObjectType.PgpKey, ObjectType.CertificateRequest,
        ];
        var types = new List<Item>(objectTypes.Length);
        foreach (uint type in objectTypes)
        {
            types.Add(Item.Enumeration(Tag.ObjectType, type));
        }
        Item constraints = Item.Structure(Tag.Constraints,
            Item.Structure(Tag.Constraint, Item.Structure(Tag.ObjectTypes, types)));

        Item? set = Setting.Constraints.Keeping(s, () =>
        {
            SetConstraints(s, constraints);
            return GetConstraints(s);
        });
        Session.Ensure(constraints.Equals(set), () => $"Get Constraints returned {MaybeLine(set)}");
    }

    private static void GetNoConstraints(Session s)
    {
        // KMIP 3.0, 6.1.28: the constraints being applied, which may be the
        // server's own: any it says.
        Item? answer = GetConstraints(s);
        if (answer is not null)
        {
            s.Note($"{answer.Count} constraints of the server");
        }
    }

    private static void SetDefaultLength(Session s)
    {
        Item defaults = Item.Structure(Tag.DefaultsInformation, Item.Structure(Tag.ObjectDefaults,
            Item.Enumeration(Tag.ObjectType, ObjectType.SymmetricKey),
            Item.Structure(Tag.Attributes, Item.Integer(Tag.CryptographicLength, 256))));
        Setting.Defaults.Keeping(s,
            () => s.Go("Set Defaults", new SetDefaultsRequest().WithDefaultsInformation(defaults)));
    }

    private static void Sessions(Session s)
    {
        s.Check(Op, "Login", "a ticket that authenticates later requests",
            "Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, Request Count 5); "
                + "Create with the Ticket as the only Credential",
            LoginTicket);
        s.Also(Area.BaseObject, "Credential");
        s.Check(Op, "Logout", "the ticket stops working",
            "Login; Create with the Ticket as the only Credential; Logout (Ticket); the same Create (must fail)",
            LogoutTicket);
        s.Check(Op, "Delegated Login", "rights over one operation", "Delegated Login (Rights: Operations [Get])",
            DelegatedLogin);

        s.CheckIf(Op, "Set Constraints", "a constraint every object of this suite satisfies, then those of before",
            "Get Constraints; Set Constraints (Object Types: the nine of KMIP 2.1); Get Constraints; Set Constraints "
                + "(those of before, none or else empty); Get Constraints",
            OfTheServer, SetConstraintsOfTheSuite);
        s.Check(Op, "Get Constraints", "with no constraints set by the client", "Get Constraints", GetNoConstraints);

        s.CheckIf(Op, "Set Defaults", "a default Cryptographic Length for symmetric keys",
            "Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length "
                + "256); Set Defaults (those of before, or none); Query (Query Defaults Information)",
            OfTheServer, SetDefaultLength);
    }

    // ---- Operations the server is expected to refuse

    private static void GetUsageAllocation(Session s)
    {
        Item limits = Item.Structure(Tag.UsageLimits, Item.LongInteger(Tag.UsageLimitsTotal, 1000),
            Item.Enumeration(Tag.UsageLimitsUnit, UsageLimitsUnit.Object));
        string id = CreateAes(s, 256, null, limits);
        Kit.Activate(s, id);
        s.Go("Get Usage Allocation", new GetUsageAllocationRequest().WithUniqueIdentifier(id).WithUsageLimitsCount(10));
    }

    private static void SetEndpointRole(Session s)
    {
        try
        {
            s.Go("Set Endpoint Role", new SetEndpointRoleRequest().WithEndpointRole(EndpointRole.Server));
        }
        finally
        {
            s.Reconnect();
        }
    }

    private static void UnknownValue(Session s, Action asking)
    {
        try
        {
            asking();
        }
        catch (Fail f)
        {
            if (f.RefusalReason != "Invalid Asynchronous Correlation Value")
            {
                throw;
            }
            s.Note("the server says the value is not one of its own, as KMIP has it say");
        }
    }

    private static void Unsupported(Session s)
    {
        s.Check(Op, "Archive", "a key", "Create; Archive",
            x => x.Go("Archive", new ArchiveRequest().WithUniqueIdentifier(Kit.CreateAes(x, 256, Kit.CipherUsage))));
        s.Check(Op, "Recover", "a key", "Create; Archive; Recover; Get", x =>
        {
            string id = Kit.CreateAes(x, 256, Kit.CipherUsage);
            x.Go("Archive", new ArchiveRequest().WithUniqueIdentifier(id));
            x.Go("Recover", new RecoverRequest().WithUniqueIdentifier(id));
            Kit.Get(x, id);
        });
        s.Check(Op, "Obtain Lease", "a key", "Create; Obtain Lease", x => x.Go("Obtain Lease",
            new ObtainLeaseRequest().WithUniqueIdentifier(Kit.CreateAes(x, 256, Kit.CipherUsage))));
        s.Check(Op, "Get Usage Allocation", "a key with Usage Limits",
            "Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10)", GetUsageAllocation);
        s.Check(Op, "Cancel", "an unknown Asynchronous Correlation Value",
            "Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one "
                + "of its own",
            x => UnknownValue(x,
                () => x.Go("Cancel", new CancelRequest().WithAsynchronousCorrelationValue(Kit.Bytes(14, 8)))));
        s.Check(Op, "Poll", "an unknown Asynchronous Correlation Value",
            "Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one "
                + "of its own",
            x => UnknownValue(x,
                () => x.Go("Poll", new PollRequest().WithAsynchronousCorrelationValue(Kit.Bytes(14, 8)))));
        s.Check(Op, "Process", "an unknown Asynchronous Correlation Value",
            "Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one "
                + "of its own",
            x => UnknownValue(x,
                () => x.Go("Process", new ProcessRequest().WithAsynchronousCorrelationValue(Kit.Bytes(14, 8)))));
        s.Check(Op, "Query Asynchronous Requests", "all requests", "Query Asynchronous Requests with no filter",
            x => x.Go("Query Asynchronous Requests", new QueryAsynchronousRequestsRequest()));
        s.Check(Op, "Notify", "sent by the client", "Notify (Unique Identifier, Attributes: State) as a client request",
            x => x.Go("Notify", new NotifyRequest().WithUniqueIdentifier("kmipkit-interop-notify")
                .WithAttributes(new KmipAttributes().AddEnumeration(Tag.State, State.Active))));
        s.Check(Op, "Put", "sent by the client",
            "Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request",
            x => x.Go("Put", new PutRequest().WithUniqueIdentifier("kmipkit-interop-put").WithPutFunction(PutFunction.New)
                .WithObject(Kit.SymmetricKey(Kit.Bytes(15, 16), CryptographicAlgorithm.Aes, 128))));
        s.Check(Op, "Set Endpoint Role", "the client asks to be the server", "Set Endpoint Role (Server)",
            SetEndpointRole);
        s.Check(Op, "PKCS#11", "C_Initialize", "PKCS#11 (Function 1, C_Initialize)",
            x => x.Go("PKCS#11", new Pkcs11Request().WithFunction(Pkcs11Function.CInitialize).WithInputParameters([1])));
        s.Check(Op, "Interop", "Begin", "Interop (Begin, an identifier)", x => x.Go("Interop",
            new InteropRequest().WithInteropFunction(InteropFunction.Begin).WithInteropIdentifier("kmipkit-interop")));
        // Never sent, whatever the options: the server that does it makes invalid the
        // credential of whoever asks (KMIP 2.1, section 6.1.48; 3.0 the same).
        s.NotRun(Op, "Re-Provision", "never sent", "nothing", "it would make the credential of this run invalid");
    }
}
