#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using KmipKit;
using KmipKit.Spec;
using KmipAttributes = KmipKit.Attributes;

namespace KmipKit.Verify.Checks;

/// <summary>
/// What each KMIP version defines of its own.
/// </summary>
public static class Versions
{
    private const Area TableArea = Area.Version;
    private const uint SignUsage = CryptographicUsageMask.Sign;
    private const uint VerifyUsage = CryptographicUsageMask.Verify;

    public static void Run(Session s)
    {
        EveryVersion(s);
        Since21(s);
        Retirement(s);
        Credentials(s);
        UsersAndGroups(s);
        VersionAttributes(s);
        Encapsulation(s);
    }

    internal static void Since(Session s, KmipVersion first, string what)
    {
        if (s.Version < first)
        {
            throw new Fail(Outcome.NotInVersion($"{what} does not exist in KMIP {s.Version.Label()}"));
        }
    }

    // ---- Every version

    private static string NamesAmong(uint tag, IReadOnlyList<uint> listed, List<uint> later)
    {
        var names = new List<string>();
        foreach (uint value in listed)
        {
            if (later.Contains(value))
            {
                names.Add(Kit.EnumName(tag, value));
            }
        }
        return string.Join(", ", names);
    }

    private static void QueryOperations(Session s)
    {
        QueryResponse answer = Operations.Query(s, "Query", QueryFunction.QueryOperations);
        IReadOnlyList<uint> operations = Operations.ListOf(answer.Operations);
        var later = new List<uint>();
        if (s.Version < KmipVersion.V2_1)
        {
            later.AddRange([Operation.Ping, Operation.Process, Operation.QueryAsynchronousRequests,
                Operation.SetConstraints, Operation.GetConstraints, Operation.SetDefaults]);
        }
        if (s.Version < KmipVersion.V3_0)
        {
            later.AddRange([Operation.CreateCredential, Operation.CreateGroup, Operation.CreateUser,
                Operation.Deactivate, Operation.Decapsulate, Operation.Encapsulate, Operation.Obliterate]);
        }
        string wrong = NamesAmong(Tag.Operation, operations, later);
        s.Note($"{operations.Count} operations listed");
        Session.Ensure(operations.Count > 0, "no operations");
        Session.Ensure(wrong.Length == 0,
            () => $"lists operations KMIP {s.Version.Label()} does not have: {wrong}");
    }

    private static void QueryObjects(Session s)
    {
        QueryResponse answer = Operations.Query(s, "Query", QueryFunction.QueryObjects);
        IReadOnlyList<uint> types = Operations.ListOf(answer.ObjectTypes);
        List<uint> later = s.Version >= KmipVersion.V3_0
            ? new List<uint>()
            : [ObjectType.User, ObjectType.Group, ObjectType.PasswordCredential, ObjectType.DeviceCredential,
                ObjectType.OneTimePasswordCredential, ObjectType.HashedPasswordCredential];
        string wrong = NamesAmong(Tag.ObjectType, types, later);
        s.Note($"{types.Count} object types listed");
        Session.Ensure(types.Count > 0, "no object types");
        Session.Ensure(wrong.Length == 0,
            () => $"lists object types KMIP {s.Version.Label()} does not have: {wrong}");
    }

    private static void EveryAttribute(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        GetAttributesResponse answer = s.Go("Get Attributes", new GetAttributesRequest().WithUniqueIdentifier(id));
        if (answer.UnreadAttributes.Count > 0)
        {
            var unread = new List<string>();
            foreach (Item attribute in answer.UnreadAttributes)
            {
                unread.Add(Kit.TagLabel(attribute.Tag));
            }
            s.Note("could not be read: " + string.Join(", ", unread));
        }
        int read = answer.Attributes?.Count ?? 0;
        s.Note($"{read} attributes read");
        Session.Ensure(read > 0, "Get Attributes returns no attribute");
    }

    private static void LinksOfAPair(Session s)
    {
        Kit.Pair pair = Kit.CreateKeyPair(s, CryptographicAlgorithm.Rsa, 2048, 0, SignUsage, VerifyUsage);
        Operations.ExpectLink(s, pair.PrivateId, LinkType.PublicKeyLink, pair.PublicId);
        Operations.ExpectLink(s, pair.PublicId, LinkType.PrivateKeyLink, pair.PrivateId);
    }

    private static void ObjectsOfAGroup(Session s)
    {
        Item group = s.Version >= KmipVersion.V3_0
            ? Item.Reference(Tag.GroupLink, CreateGroup(s))
            : Item.Text(Tag.ObjectGroup, s.Name());
        var members = new List<string>();
        for (int i = 0; i < 2; i++)
        {
            members.Add(Operations.CreateAes(s, 256, null, group));
        }
        string outside = Kit.CreateAes(s, 256, Kit.CipherUsage);
        var found = new List<string>();
        foreach (Id id in Operations.Locate(s, new KmipAttributes().AddItem(group)))
        {
            if (id.Text is not null)
            {
                found.Add(id.Text);
            }
        }
        Session.Ensure(found.Count == 2 && members.All(found.Contains) && !found.Contains(outside),
            () => $"Locate (the group) found {found.Count} objects, not the 2 in it");
    }

    private static void GetByName(Session s)
    {
        Since(s, KmipVersion.V3_0, "Name Reference");
        string name = s.Name();
        string id = Operations.CreateAes(s, 256, name, null);
        GetResponse got = s.Go("Get", new GetRequest().WithUniqueIdentifier(Id.Name(name)));
        string? returned = Kit.TextOf(got.UniqueIdentifier);
        Session.Ensure(id == returned, () => $"Get returned {returned} for the Name of {id}");
    }

    private static void EveryVersion(Session s)
    {
        // [versions/query-operations-only-operations]
        // The server says only operations that exist in the version of KMIP of the request.
        // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Query"/>
        //   <RequestPayload>
        //     <QueryFunction type="Enumeration" value="QueryOperations"/>
        //   </RequestPayload>
        s.Check(TableArea, "Query Operations: only operations of the version", "the answer in this version",
            "Query (Query Operations)", QueryOperations);
        // [versions/query-objects-only-object-types]
        // The server says only types of object that exist in the version of KMIP of the request.
        // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Query"/>
        //   <RequestPayload>
        //     <QueryFunction type="Enumeration" value="QueryObjects"/>
        //   </RequestPayload>
        s.Check(TableArea, "Query Objects: only object types of the version", "the answer in this version",
            "Query (Query Objects)", QueryObjects);
        // [versions/get-attributes-every-attribute-as]
        // Every attribute that the server gives of a key exists in the version of KMIP of the
        // request, and has the type that KMIP says.
        // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.Check(TableArea, "Get Attributes: every attribute as the version defines it", "all those of a symmetric key",
            "Create (AES-256); Get Attributes with no Attribute Reference", EveryAttribute);
        // [versions/links-link-2-0-2-1-an-attribute]
        // Each key of a pair says which is the other: with a Link in KMIP 2.x, and in 3.0 with an
        // attribute for each type of link.
        // KMIP: Link (4.31 in 2.0 and 2.1); Private Key Link (4.35.15 in 3.0); Public Key Link
        // (4.35.16 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="Link"/>
        //   </RequestPayload>
        s.Check(TableArea, "Links: Link (2.0, 2.1), an attribute for each type (3.0)", "between the keys of a pair",
            "Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other)", LinksOfAPair);
        // [versions/groups-object-group-2-0-2-1-group-link-3]
        // Locate finds the two keys of a group and not the third: by an Object Group in KMIP 2.x,
        // and in 3.0 by a Group Link to a group that exists.
        // KMIP: Object Group (4.35 in 2.0 and 2.1); Group Link (4.35.7 in 3.0); Locate (6.1.27 in
        // 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <Attributes>
        //       <ObjectGroup type="TextString" value="$NAME_0"/>
        //     </Attributes>
        //   </RequestPayload>
        s.Check(TableArea, "Groups: Object Group (2.0, 2.1), Group Link (3.0)", "Locate finds the objects of a group",
            "Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the group)",
            ObjectsOfAGroup);
        // [versions/unique-identifier-a-name-reference-3-0]
        // In KMIP 3.0 an object can be asked for by its Name in the place of its identifier: Get
        // gives that object.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36 in
        // 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="NameReference" value="$NAME_0"/>
        //   </RequestPayload>
        s.Check(TableArea, "Unique Identifier: a Name Reference (3.0)", "Get of an object by its Name",
            "Create (AES-256, Name); Get (Unique Identifier: a Name Reference)", GetByName);
    }

    // ---- Since KMIP 2.1

    internal sealed record Pending(string Name, byte[] Correlation);

    private static Fail Failed(Session s, string step, KmipException e)
    {
        if (e.IsConnectionFailure)
        {
            s.Reconnect();
        }
        return Session.FailFrom(step, e);
    }

    private static Pending PendingCreate(Session s)
    {
        string name = s.Name();
        KmipAttributes attributes = new KmipAttributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, 256)
            .AddName(name)
            .AddMask(Tag.CryptographicUsageMask, Kit.CipherUsage);
        CreateRequest request = new CreateRequest().WithObjectType(ObjectType.SymmetricKey).WithAttributes(attributes);
        CreateResponse created;
        try
        {
            created = s.Client().Send(request, new Call().WithAsynchronous(AsynchronousIndicator.Mandatory));
        }
        catch (KmipException e)
        {
            if (e.Kind == ErrorKind.Pending)
            {
                return new Pending(name, e.CorrelationValue);
            }
            throw Failed(s, "Create (asynchronous)", e);
        }
        s.Track(created.UniqueIdentifier);
        throw Fail.Wrong("the server performed the request synchronously, with no Asynchronous Correlation Value");
    }

    /// <summary>
    /// Waits for a pending Create with Poll and tracks its key, found by its
    /// name, whatever Poll says. The last answer must be that of the Create
    /// (KMIP 2.1 §6.1.38), with the same key. Returns how many times Poll said
    /// it was still pending.
    /// </summary>
    internal static int Finish(Session s, Pending create)
    {
        int pending = 0;
        bool unfinished = false;
        Fail? failure = null;
        IReadOnlyList<Item>? created = null;
        while (true)
        {
            try
            {
                created = s.Client().Send(
                    new PollRequest().WithAsynchronousCorrelationValue(create.Correlation), null).Fields;
                break;
            }
            catch (KmipException e)
            {
                if (e.Kind != ErrorKind.Pending || pending >= 20)
                {
                    unfinished = e.Kind == ErrorKind.Pending;
                    failure = Failed(s, "Poll", e);
                    break;
                }
            }
            catch (Fail f)
            {
                failure = f;
                break;
            }
            pending++;
            Thread.Sleep(250);
        }
        uint? type = Kit.ItemsGet(Operations.ListOf(created), Tag.ObjectType)?.EnumerationValue;
        string? key = Kit.ItemsGet(Operations.ListOf(created), Tag.UniqueIdentifier)?.TextValue;
        if (failure is null && (type is null || key is null))
        {
            failure = new Fail(Outcome.Library("Poll",
                "the response is not that of the Create: it lacks the Object Type or the Unique Identifier"));
        }
        IReadOnlyList<Id> found = [];
        try
        {
            found = Operations.Locate(s, new KmipAttributes().AddName(create.Name));
        }
        catch (Fail f)
        {
            unfinished = true;
            failure ??= f;
        }
        if (unfinished)
        {
            // The key may be there, or be made later: it is reported as left
            // behind, by its name.
            s.Leave(create.Name);
        }
        List<string> own = Kit.TrackNamed(s, found, create.Name);
        if (failure is not null)
        {
            throw failure;
        }
        Session.Ensure(found.Count == 1,
            () => $"Poll ended, and Locate finds {found.Count} keys with the Name");
        Session.Ensure(type == ObjectType.SymmetricKey && key == found[0].Text,
            () => $"Poll answers with the {Kit.EnumName(Tag.ObjectType, type!.Value)} {key}, and the key created is "
                + found[0].Text);
        Session.Ensure(own.Contains(key!),
            "Get Attributes does not give the key that Poll answers with the Name it was created with");
        return pending;
    }

    private static void PendingCreateIsListed(Session s)
    {
        Since(s, KmipVersion.V2_1, "Query Asynchronous Requests");
        Pending create = PendingCreate(s);
        Item wanted = Item.Structure(Tag.AsynchronousCorrelationValues,
            Item.Bytes(Tag.AsynchronousCorrelationValue, create.Correlation));
        QueryAsynchronousRequestsResponse? listed = null;
        Fail? failure = null;
        try
        {
            listed = s.Go("Query Asynchronous Requests",
                new QueryAsynchronousRequestsRequest().WithAsynchronousCorrelationValues(wanted));
        }
        catch (Fail f)
        {
            failure = f;
        }
        Finish(s, create);
        if (failure is not null)
        {
            throw failure;
        }
        IReadOnlyList<Item> requests = Operations.ListOf(listed!.AsynchronousRequests);
        Item? found = null;
        foreach (Item request in requests)
        {
            byte[]? corr = Kit.ChildBytes(request, Tag.AsynchronousCorrelationValue);
            if (found is null && corr is not null && corr.AsSpan().SequenceEqual(create.Correlation))
            {
                found = request;
            }
        }
        Session.Ensure(Kit.ChildEnumeration(found, Tag.Operation) == Operation.Create,
            () => $"{requests.Count} requests are listed, none of them the pending Create");
    }

    private static void ProcessPendingCreate(Session s)
    {
        Since(s, KmipVersion.V2_1, "Process");
        Pending create = PendingCreate(s);
        Fail? failure = null;
        try
        {
            s.Go("Process", new ProcessRequest().WithAsynchronousCorrelationValue(create.Correlation));
        }
        catch (Fail f)
        {
            failure = f;
        }
        int pending = Finish(s, create);
        if (failure is not null)
        {
            throw failure;
        }
        Session.Ensure(pending == 0, "Poll answers Operation Pending after Process");
    }

    /// <summary>Whether the Defaults Information has the Cryptographic Length 256 among the attributes of Symmetric Keys.</summary>
    private static bool HasDefaultLength(Item? information)
    {
        if (information is null)
        {
            return false;
        }
        Item length = Item.Integer(Tag.CryptographicLength, 256);
        Item symmetric = Item.Enumeration(Tag.ObjectType, ObjectType.SymmetricKey);
        foreach (Item defaults in information.ChildrenWith(Tag.ObjectDefaults))
        {
            Item? types = defaults.Child(Tag.ObjectTypes);
            if (!Kit.ItemsContain(defaults.Children, symmetric)
                && (types is null || !Kit.ItemsContain(types.Children, symmetric)))
            {
                continue;
            }
            foreach (Item attributes in defaults.ChildrenWith(Tag.Attributes))
            {
                if (Kit.ItemsContain(attributes.Children, length))
                {
                    return true;
                }
            }
        }
        return false;
    }

    private static void DefaultsAreReturned(Session s)
    {
        Item defaults = Item.Structure(Tag.DefaultsInformation, Item.Structure(Tag.ObjectDefaults,
            Item.Enumeration(Tag.ObjectType, ObjectType.SymmetricKey),
            Item.Structure(Tag.Attributes, Item.Integer(Tag.CryptographicLength, 256))));
        QueryResponse answer = Setting.Defaults.Keeping(s, () =>
        {
            s.Go("Set Defaults", new SetDefaultsRequest().WithDefaultsInformation(defaults));
            return Operations.Query(s, "Query", QueryFunction.QueryDefaultsInformation);
        });
        Session.Ensure(HasDefaultLength(answer.DefaultsInformation),
            "Query Defaults Information does not return the default that was set");
    }

    private static void RotateLatestOfTheReplaced(Session s)
    {
        Since(s, KmipVersion.V2_1, "Rotate Latest");
        string id = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        string replacement = Kit.ReKey(s, id);
        Item? found = Kit.GetAttribute(s, id, Tag.RotateLatest);
        s.Note(found is not null ? "the replaced key has the attribute" : "the replaced key has no Rotate Latest");
        Session.Ensure(found is null || found.BooleanValue != true,
            "Rotate Latest is true on a key that has a replacement");
        // A server without the attribute does not say which is the latest.
        Session.Ensure(Kit.GetAttribute(s, replacement, Tag.RotateLatest)?.BooleanValue == true,
            "Rotate Latest is not true on the replacement either");
    }

    private static void Since21(Session s)
    {
        // [operations/query-asynchronous-requests/a-pending-create-is-listed]
        // A Create that the server left for later is in its list, by the value it gave, and Poll
        // gives its answer.
        // KMIP: Query Asynchronous Requests (6.1.41 in 2.1, 6.1.48 in 3.0); Poll (6.1.36 in 2.0,
        // 6.1.38 in 2.1, 6.1.45 in 3.0).
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <AsynchronousIndicator type="Enumeration" value="Mandatory"/>
        //       <BatchCount type="Integer" value="1"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="256"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //           <Name>
        //             <NameValue type="TextString" value="$NAME_0"/>
        //             <NameType type="Enumeration" value="UninterpretedTextString"/>
        //           </Name>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.Check(Area.Operation, "Query Asynchronous Requests", "a pending Create is listed",
            "Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous Correlation "
                + "Value); Poll, whose answer must be that of the Create",
            PendingCreateIsListed);
        // [operations/process/a-pending-create]
        // A Create that the server left for later is done when Process asks for it: Poll gives its
        // answer at once.
        // KMIP: Process (6.1.39 in 2.1, 6.1.46 in 3.0); Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45
        // in 3.0).
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <AsynchronousIndicator type="Enumeration" value="Mandatory"/>
        //       <BatchCount type="Integer" value="1"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="256"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //           <Name>
        //             <NameValue type="TextString" value="$NAME_0"/>
        //             <NameType type="Enumeration" value="UninterpretedTextString"/>
        //           </Name>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.Check(Area.Operation, "Process", "a pending Create",
            "Create (Asynchronous Indicator Mandatory); Process; Poll, whose answer must be that of the Create, "
                + "and not Operation Pending",
            ProcessPendingCreate);
        // [operations/set-defaults/query-defaults-information-returns]
        // Query says the default that was set, and after the check those of before. Only with
        // --server-settings: it changes what every client gets.
        // KMIP: Set Defaults (6.1.53 in 2.1, 6.1.60 in 3.0); Query (6.1.37 in 2.0, 6.1.40 in 2.1,
        // 6.1.47 in 3.0); Defaults Information (7.7 in 2.0, 7.11 in 2.1, 7.12 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="SetDefaults"/>
        //   <RequestPayload>
        //     <DefaultsInformation>
        //       <ObjectDefaults>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicLength type="Integer" value="256"/>
        //         </Attributes>
        //       </ObjectDefaults>
        //     </DefaultsInformation>
        //   </RequestPayload>
        s.CheckIf(Area.Operation, "Set Defaults", "Query Defaults Information returns them",
            "Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length "
                + "256); Query (Query Defaults Information); Set Defaults (those of before, or none); Query (Query "
                + "Defaults Information)",
            Operations.OfTheServer, DefaultsAreReturned);
        // [attributes/rotate-latest]
        // After a Re-key, Rotate Latest is true on the new key and not on the one it takes the
        // place of.
        // KMIP: Rotate Latest (4.52 in 2.1, 4.58 in 3.0); Re-key (6.1.42 in 2.0, 6.1.46 in 2.1,
        // 6.1.53 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="RotateLatest"/>
        //   </RequestPayload>
        s.Check(Area.Attribute, "Rotate Latest", "not true on the key that was replaced",
            "Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of each key",
            RotateLatestOfTheReplaced);
    }

    // ---- KMIP 3.0: Deactivate, Obliterate

    private static void QueryCredentialInformation(Session s)
    {
        Since(s, KmipVersion.V3_0, "Query Credential Information");
        Operations.Query(s, "Query", QueryFunction.QueryCredentialInformation);
    }

    private static void DeactivateActive(Session s)
    {
        Since(s, KmipVersion.V3_0, "Deactivate");
        string id = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        s.Go("Deactivate", new DeactivateRequest().WithUniqueIdentifier(id));
        Kit.ExpectState(s, id, State.Deactivated);
    }

    private static void DeactivationReasonCheck(Session s)
    {
        Since(s, KmipVersion.V3_0, "Deactivation Reason");
        string id = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        Item reason = Item.Structure(Tag.DeactivationReason,
            Item.Enumeration(Tag.DeactivationReasonCode, DeactivationReasonCode.UsageLimit),
            Item.Text(Tag.DeactivationMessage, "kmipkit interoperability test"));
        s.Go("Deactivate", new DeactivateRequest().WithUniqueIdentifier(id).WithDeactivationReason(reason));
        Item? found = Kit.GetAttribute(s, id, Tag.DeactivationReason);
        Session.Ensure(
            Kit.ChildEnumeration(found, Tag.DeactivationReasonCode) == DeactivationReasonCode.UsageLimit,
            "Get Attributes does not return the Deactivation Reason that was given");
    }

    private static void ObliteratePreActive(Session s)
    {
        Since(s, KmipVersion.V3_0, "Obliterate");
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        s.Go("Obliterate", new ObliterateRequest().WithUniqueIdentifier(id));
        string? reason;
        try
        {
            Kit.GetAttribute(s, id, Tag.State);
            reason = null;
        }
        catch (Fail f)
        {
            reason = Operations.Refusal(f);
        }
        if (reason is null)
        {
            throw Fail.Wrong("Get Attributes still answers for the object after Obliterate");
        }
        s.Note("Get Attributes after Obliterate: " + reason);
        Session.Ensure(reason == "Object Not Found" || reason == "Item Not Found",
            $"the object is refused with {reason}, not as one that is not there");
    }

    private static void Retirement(Session s)
    {
        // [operations/query/query-credential-information]
        // The server says which credentials it takes.
        // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0); Credential Information (7.9 in
        // 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="Query"/>
        //   <RequestPayload>
        //     <QueryFunction type="Enumeration" value="QueryCredentialInformation"/>
        //   </RequestPayload>
        s.Check(Area.Operation, "Query", "Query Credential Information", "Query with Query Credential Information",
            QueryCredentialInformation);
        // [operations/deactivate/an-active-key]
        // An Active key is Deactivated after it, with no reason given.
        // KMIP: Deactivate (6.1.14 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="Deactivate"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.Check(Area.Operation, "Deactivate", "an Active key",
            "Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State)",
            DeactivateActive);
        // [attributes/deactivation-reason]
        // The key keeps the reason that the Deactivate gave.
        // KMIP: Deactivation Reason (4.21 in 3.0); Deactivate (6.1.14 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="Deactivate"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <DeactivationReason>
        //       <DeactivationReasonCode type="Enumeration" value="UsageLimit"/>
        //       <DeactivationMessage type="TextString" value="kmipkit interoperability test"/>
        //     </DeactivationReason>
        //   </RequestPayload>
        s.Check(Area.Attribute, "Deactivation Reason", "set by the server: the one Deactivate gave",
            "Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason)",
            DeactivationReasonCheck);
        // [operations/obliterate/a-pre-active-key]
        // After it nothing is left of the key: Get Attributes does not find it, as it finds the
        // record of one that was destroyed.
        // KMIP: Obliterate (6.1.41 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="Obliterate"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.Check(Area.Operation, "Obliterate", "a Pre-Active key",
            "Create; Obliterate; Get Attributes (State), which must not find the object",
            ObliteratePreActive);
    }

    // ---- KMIP 3.0: credentials, users, groups

    private static Item PasswordCredential(string password) =>
        Item.Structure(Tag.PasswordCredential, Item.Text(Tag.Password, password));

    private static string CreateCredential(Session s, uint credentialType, Item credential)
    {
        string id = Kit.TextOf(s.Go("Create Credential", new CreateCredentialRequest()
            .WithCredentialType(credentialType)
            .WithAttributes(new KmipAttributes())
            .WithCredential(credential)).UniqueIdentifier)!;
        s.TrackSystem(id);
        return id;
    }

    private static string CreatePassword(Session s) =>
        CreateCredential(s, CredentialType.Password, PasswordCredential(s.Name()));

    private static string CreateGroup(Session s)
    {
        string id = Kit.TextOf(s.Go("Create Group",
            new CreateGroupRequest().WithAttributes(new KmipAttributes().AddName(s.Name()))).UniqueIdentifier)!;
        s.TrackSystem(id);
        return id;
    }

    private static string CreateUser(Session s, string credential)
    {
        KmipAttributes attributes = new KmipAttributes().AddName(s.Name())
            .AddItem(Item.Reference(Tag.CredentialLink, credential));
        string id = Kit.TextOf(s.Go("Create User", new CreateUserRequest().WithAttributes(attributes)).UniqueIdentifier)!;
        s.TrackSystem(id);
        return id;
    }

    private static bool IsValue(Item? attribute, uint expected) =>
        attribute is not null && attribute.EnumerationValue == expected;

    private static bool LinksTo(Item? attribute, string id) =>
        attribute is not null && attribute.TextValue == id;

    private static void ExpectType(Session s, string id, uint expected)
    {
        Item? found = Kit.GetAttribute(s, id, Tag.ObjectType);
        Session.Ensure(IsValue(found, expected),
            () => $"the Object Type is not {Kit.EnumName(Tag.ObjectType, expected)}");
    }

    private sealed record CredentialCase(string Row, string Variant, uint CredentialType, uint ObjectType, Item Item);

    private static readonly IReadOnlyList<CredentialCase> CredentialCases = [
        new CredentialCase("Password Credential", "a password", CredentialType.Password, ObjectType.PasswordCredential,
            PasswordCredential("kmipkit-interop-password")),
        new CredentialCase("Device Credential", "a device", CredentialType.Device, ObjectType.DeviceCredential,
            Item.Structure(Tag.DeviceCredential,
                Item.Text(Tag.DeviceSerialNumber, "kmipkit-interop-serial"),
                Item.Text(Tag.DeviceIdentifier, "kmipkit-interop-device"),
                Item.Text(Tag.NetworkIdentifier, "kmipkit-interop-network"),
                Item.Text(Tag.MachineIdentifier, "kmipkit-interop-machine"),
                Item.Text(Tag.MediaIdentifier, "kmipkit-interop-media"))),
        new CredentialCase("One Time Password Credential", "a one time password (TOTP)", CredentialType.OneTimePassword,
            ObjectType.OneTimePasswordCredential,
            Item.Structure(Tag.OtpCredential,
                Item.Enumeration(Tag.OtpAlgorithm, OtpAlgorithm.Totp),
                Item.Enumeration(Tag.OtpDigest, CryptographicAlgorithm.HmacSha1),
                Item.Text(Tag.OtpSerial, "kmipkit-interop-otp"),
                Item.Bytes(Tag.OtpSeed, Kit.Bytes(40, 20)),
                Item.Interval(Tag.OtpInterval, 30),
                Item.Integer(Tag.OtpDigits, 6))),
        new CredentialCase("Hashed Password Credential", "a hashed password", CredentialType.HashedPassword,
            ObjectType.HashedPasswordCredential,
            Item.Structure(Tag.HashedPasswordCredential,
                Item.Enumeration(Tag.HashingAlgorithm, HashingAlgorithm.Sha256),
                Item.Bytes(Tag.HashedUsernamePassword, Kit.Bytes(41, 32)),
                Item.Bytes(Tag.HashedPasswordUsername, Kit.Bytes(42, 32)))),
    ];

    private static void CertificateCredential(Session s)
    {
        Since(s, KmipVersion.V3_0, "Create Credential");
        Item certificate = Item.Structure(Tag.Certificate,
            Item.Enumeration(Tag.CertificateType, CertificateType.X509),
            Item.Bytes(Tag.CertificateValue, Local.Certificate(Local.Rsa(), "kmipkit-interop-user")));
        string id = CreateCredential(s, CredentialType.Certificate, certificate);
        ExpectType(s, id, ObjectType.Certificate);
    }

    private static void Credentials(Session s)
    {
        foreach (CredentialCase credential in CredentialCases)
        {
            CredentialCase c = credential;
            // [operations/create-credential/a-value]
            // The server makes the credential, which is an object of that type.
            // It makes 8 checks: Create Credential: a password | Password Credential: a password |
            // Create Credential: a device | Device Credential: a device | and more.
            // KMIP: Create Credential (6.1.9 in 3.0).
            // It sends, in KMIP 3.0, for Create Credential: a password (in the others change
            // CredentialType, DeviceCredential, DeviceIdentifier, DeviceSerialNumber,
            // HashedPasswordCredential and more):
            //   <Operation type="Enumeration" value="CreateCredential"/>
            //   <RequestPayload>
            //     <CredentialType type="Enumeration" value="Password"/>
            //     <Attributes/>
            //     <PasswordCredential>
            //       <Password type="TextString" value="kmipkit-interop-password"/>
            //     </PasswordCredential>
            //   </RequestPayload>
            s.Check(Area.Operation, "Create Credential", c.Variant,
                $"Create Credential ({c.Row}); Get Attributes (Object Type)", x =>
                {
                    Since(x, KmipVersion.V3_0, "Create Credential");
                    string id = CreateCredential(x, c.CredentialType, c.Item);
                    ExpectType(x, id, c.ObjectType);
                });
            s.Also(Area.ObjectType, c.Row);
        }
        // [operations/create-credential/a-certificate]
        // The server makes a credential of a certificate, which is an object.
        // KMIP: Create Credential (6.1.9 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="CreateCredential"/>
        //   <RequestPayload>
        //     <CredentialType type="Enumeration" value="Certificate"/>
        //     <Attributes/>
        //     <Certificate>
        //       <CertificateType type="Enumeration" value="X_509"/>
        //       <CertificateValue type="ByteString" value="(bytes)"/>
        //     </Certificate>
        //   </RequestPayload>
        s.Check(Area.Operation, "Create Credential", "a certificate",
            "Create Credential (Certificate: X.509); Get Attributes (Object Type)", CertificateCredential);
    }

    private static void UserWithPassword(Session s)
    {
        Since(s, KmipVersion.V3_0, "Create User");
        string credential = CreatePassword(s);
        string user = CreateUser(s, credential);
        ExpectType(s, user, ObjectType.User);
    }

    private static void CredentialLink(Session s)
    {
        Since(s, KmipVersion.V3_0, "Credential Link");
        string credential = CreatePassword(s);
        string user = CreateUser(s, credential);
        Item? found = Kit.GetAttribute(s, user, Tag.CredentialLink);
        Session.Ensure(LinksTo(found, credential), "Get Attributes does not return the link to the credential");
    }

    private static void GroupWithName(Session s)
    {
        Since(s, KmipVersion.V3_0, "Create Group");
        ExpectType(s, CreateGroup(s), ObjectType.Group);
    }

    private static void GroupLink(Session s)
    {
        Since(s, KmipVersion.V3_0, "Group Link");
        string group = CreateGroup(s);
        string key = Operations.CreateAes(s, 256, null, Item.Reference(Tag.GroupLink, group));
        Item? found = Kit.GetAttribute(s, key, Tag.GroupLink);
        Session.Ensure(LinksTo(found, group), "Get Attributes does not return the link to the group");
    }

    private static void UsersAndGroups(Session s)
    {
        // [operations/create-user/with-a-password]
        // The server makes a user with that credential, which is an object of the type User.
        // It makes 2 checks: Create User | User.
        // KMIP: Create User (6.1.13 in 3.0).
        // It sends, in KMIP 3.0, for Create User:
        //   <Operation type="Enumeration" value="CreateUser"/>
        //   <RequestPayload>
        //     <Attributes>
        //       <Name type="TextString" value="$NAME_0"/>
        //       <CredentialLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
        //     </Attributes>
        //   </RequestPayload>
        s.Check(Area.Operation, "Create User", "with a password",
            "Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object "
                + "Type)",
            UserWithPassword);
        s.Also(Area.ObjectType, "User");
        // [attributes/credential-link]
        // A user has the link to the credential it was made with.
        // KMIP: Create User (6.1.13 in 3.0); Credential Link (4.35.4 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="CreateUser"/>
        //   <RequestPayload>
        //     <Attributes>
        //       <Name type="TextString" value="$NAME_0"/>
        //       <CredentialLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
        //     </Attributes>
        //   </RequestPayload>
        s.Check(Area.Attribute, "Credential Link", "set by the client when a user is created",
            "Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes "
                + "(Credential Link)",
            CredentialLink);
        // [operations/create-group/with-a-name]
        // The server makes a group, which is an object of the type Group.
        // It makes 2 checks: Create Group | Group.
        // KMIP: Create Group (6.1.10 in 3.0).
        // It sends, in KMIP 3.0, for Create Group:
        //   <Operation type="Enumeration" value="CreateGroup"/>
        //   <RequestPayload>
        //     <Attributes>
        //       <Name type="TextString" value="$NAME_0"/>
        //     </Attributes>
        //   </RequestPayload>
        s.Check(Area.Operation, "Create Group", "with a Name", "Create Group (Name); Get Attributes (Object Type)",
            GroupWithName);
        s.Also(Area.ObjectType, "Group");
        // [attributes/group-link]
        // A key has the link to the group it was made in.
        // KMIP: Group Link (4.35.7 in 3.0); Create Group (6.1.10 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <GroupLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
        //     </Attributes>
        //   </RequestPayload>
        s.Check(Area.Attribute, "Group Link", "set by the client when a key is created",
            "Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link)", GroupLink);
    }

    // ---- KMIP 3.0: attributes

    private static void ExpectCount(Session s, string id, uint tag, long expected)
    {
        Item? found = Kit.GetAttribute(s, id, tag);
        if (found?.LongValue is null)
        {
            throw Fail.Wrong("Get Attributes does not return the attribute, which a key always has");
        }
        long count = found.LongValue.Value;
        Session.Ensure(count == expected, () => $"the count is {count}, expected {expected}");
    }

    private static Item Pkcs1() =>
        Kit.Padded(CryptographicAlgorithm.Rsa, PaddingMethod.Pkcs1V1_5, HashingAlgorithm.Sha256);

    private static Kit.Pair RsaPair(Session s) =>
        Kit.KeyPair(s, CryptographicAlgorithm.Rsa, 2048, 0, SignUsage, VerifyUsage);

    private static byte[] Sign(Session s, string id, byte[] data, Item parameters)
    {
        byte[]? signature = s.Go("Sign", new SignRequest().WithUniqueIdentifier(id).WithData(data)
            .WithCryptographicParameters(parameters)).SignatureData;
        if (signature is null)
        {
            throw Fail.Wrong("no Signature Data");
        }
        return signature;
    }

    private static void ObjectClassCheck(Session s)
    {
        Since(s, KmipVersion.V3_0, "Object Class");
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        Session.Ensure(IsValue(Kit.GetAttribute(s, id, Tag.ObjectClass), ObjectClass.User),
            "the Object Class is not User");
    }

    private static void EncryptCounter(Session s)
    {
        Since(s, KmipVersion.V3_0, "Encrypt Counter");
        string id = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        ExpectCount(s, id, Tag.EncryptCounter, 0);
        for (int i = 0; i < 2; i++)
        {
            s.Go("Encrypt", new EncryptRequest().WithUniqueIdentifier(id).WithData(Kit.Bytes(43, 16))
                .WithCryptographicParameters(Operations.Gcm()).WithIvCounterNonce(Kit.Bytes(46 + i, 12)));
            ExpectCount(s, id, Tag.EncryptCounter, i + 1);
        }
    }

    private static void DecryptCounter(Session s)
    {
        Since(s, KmipVersion.V3_0, "Decrypt Counter");
        ExpectCount(s, Kit.CreateAes(s, 256, Kit.CipherUsage), Tag.DecryptCounter, 0);
    }

    private static void SignCounter(Session s)
    {
        Since(s, KmipVersion.V3_0, "Sign Counter");
        string privateId = RsaPair(s).PrivateId;
        ExpectCount(s, privateId, Tag.SignCounter, 0);
        s.Go("Sign", new SignRequest().WithUniqueIdentifier(privateId).WithData(Kit.Bytes(44, 32))
            .WithCryptographicParameters(Pkcs1()));
        ExpectCount(s, privateId, Tag.SignCounter, 1);
    }

    private static void SignatureVerifyCounter(Session s)
    {
        Since(s, KmipVersion.V3_0, "Signature Verify Counter");
        Kit.Pair pair = RsaPair(s);
        byte[] data = Kit.Bytes(44, 32);
        byte[] signature = Sign(s, pair.PrivateId, data, Pkcs1());
        ExpectCount(s, pair.PublicId, Tag.SignatureVerifyCounter, 0);
        uint validity = s.Go("Signature Verify", new SignatureVerifyRequest().WithUniqueIdentifier(pair.PublicId)
            .WithData(data).WithSignatureData(signature).WithCryptographicParameters(Pkcs1())).ValidityIndicator;
        Session.Ensure(validity == ValidityIndicator.Valid,
            () => $"the signature is {Operations.MaybeEnum(Tag.ValidityIndicator, validity)}");
        ExpectCount(s, pair.PublicId, Tag.SignatureVerifyCounter, 1);
    }

    private static void CertifyCounter(Session s)
    {
        Since(s, KmipVersion.V3_0, "Certify Counter");
        // KMIP 3.0, 4.13.1: of a Public Key or a Certificate Request.
        Kit.Pair pair = Kit.CreateKeyPair(s, CryptographicAlgorithm.Rsa, 2048, 0, SignUsage, VerifyUsage);
        ExpectCount(s, pair.PublicId, Tag.CertifyCounter, 0);
    }

    private static void NistSecurityCategory(Session s)
    {
        Since(s, KmipVersion.V3_0, "NIST Security Category");
        // The client says it: KMIP 3.0, 4.39 lets a server that was not told have none.
        CreateKeyPairResponse pair = s.Go("Create Key Pair", new CreateKeyPairRequest()
            .WithCommonAttributes(new KmipAttributes()
                .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.MlDsa65))
            .WithPrivateKeyAttributes(new KmipAttributes().AddName(s.Name())
                .AddMask(Tag.CryptographicUsageMask, SignUsage).AddInteger(Tag.NistSecurityCategory, 3))
            .WithPublicKeyAttributes(new KmipAttributes().AddName(s.Name())
                .AddMask(Tag.CryptographicUsageMask, VerifyUsage)));
        s.Track(pair.PublicKeyUniqueIdentifier);
        s.Track(pair.PrivateKeyUniqueIdentifier);
        Item? found = Kit.GetAttribute(s, Kit.TextOf(pair.PrivateKeyUniqueIdentifier)!, Tag.NistSecurityCategory);
        Session.Ensure(found is not null && found.IntegerValue == 3, () => "Get Attributes returns "
            + (found is null ? "None" : $"Some(NistSecurityCategory({found.IntegerValue}))") + ", not the category 3");
    }

    private static void VersionAttributes(Session s)
    {
        // [attributes/object-class]
        // A key made without an Object Class is of the class User.
        // KMIP: Object Class (4.40 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="ObjectClass"/>
        //   </RequestPayload>
        s.Check(Area.Attribute, "Object Class", "User, for a key created without it",
            "Create (AES-256); Get Attributes (Object Class)", ObjectClassCheck);
        // [attributes/encrypt-counter]
        // The count is 0 for a new key, and goes up by one with each Encrypt.
        // KMIP: Encrypt Counter (4.13.3 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="EncryptCounter"/>
        //   </RequestPayload>
        s.Check(Area.Attribute, "Encrypt Counter", "goes up with each Encrypt",
            "Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get Attributes "
                + "(Encrypt Counter) before and after each: 0, 1, 2",
            EncryptCounter);
        // [attributes/decrypt-counter]
        // The count is 0 for a key that decrypted nothing.
        // KMIP: Decrypt Counter (4.13.2 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="DecryptCounter"/>
        //   </RequestPayload>
        s.Check(Area.Attribute, "Decrypt Counter", "0 for a key never used",
            "Create (AES-256); Get Attributes (Decrypt Counter)", DecryptCounter);
        // [attributes/sign-counter]
        // The count is 0 for a new key, and 1 after a Sign.
        // KMIP: Sign Counter (4.13.4 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="SignCounter"/>
        //   </RequestPayload>
        s.Check(Area.Attribute, "Sign Counter", "goes up with each Sign",
            "Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter) before and after: 0, 1",
            SignCounter);
        // [attributes/signature-verify-counter]
        // The count is 0 for a new key, and 1 after a Signature Verify.
        // KMIP: Signature Verify Counter (4.13.5 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="SignatureVerifyCounter"/>
        //   </RequestPayload>
        s.Check(Area.Attribute, "Signature Verify Counter", "goes up with each Signature Verify",
            "Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once (Valid); Get Attributes (Signature "
                + "Verify Counter) before and after: 0, 1",
            SignatureVerifyCounter);
        // [attributes/certify-counter]
        // The count is 0 for a key that certified nothing.
        // KMIP: Certify Counter (4.13.1 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="CertifyCounter"/>
        //   </RequestPayload>
        s.Check(Area.Attribute, "Certify Counter", "0 for a key never used",
            "Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the public key",
            CertifyCounter);
        // [attributes/nist-security-category]
        // An ML-DSA-65 key says that it is of category 3, as it was made.
        // KMIP: NIST Security Category (4.39 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="CreateKeyPair"/>
        //   <RequestPayload>
        //     <CommonAttributes>
        //       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
        //     </CommonAttributes>
        //     <PrivateKeyAttributes>
        //       <Name type="TextString" value="$NAME_0"/>
        //       <CryptographicUsageMask type="Integer" value="Sign"/>
        //       <NISTSecurityCategory type="Integer" value="3"/>
        //     </PrivateKeyAttributes>
        //     <PublicKeyAttributes>
        //       <Name type="TextString" value="$NAME_1"/>
        //       <CryptographicUsageMask type="Integer" value="Verify"/>
        //     </PublicKeyAttributes>
        //   </RequestPayload>
        s.Check(Area.Attribute, "NIST Security Category", "3, for ML-DSA-65",
            "Create Key Pair (ML-DSA-65, NIST Security Category 3 for the private key); Get Attributes "
                + "(NIST Security Category) of the private key",
            NistSecurityCategory);
    }

    // ---- KMIP 3.0: key encapsulation and post-quantum keys

    /// <summary>
    /// A way of encapsulating a key: <paramref name="Bits"/> 0 leaves Cryptographic
    /// Length out; <paramref name="Length"/> is the bytes sent to the peer, which each
    /// mechanism fixes: FIPS 203, table 3, and the RSA modulus (SP 800-56B, 7.2.1.2).
    /// </summary>
    private sealed record Mechanism(string Variant, uint Algorithm, int Bits, uint Kem, int Length);

    private static readonly IReadOnlyList<Mechanism> Mechanisms = [
        new Mechanism("ML-KEM-768", CryptographicAlgorithm.MlKem768, 0, KemAlgorithm.Mlkem, 1088),
        new Mechanism("RSA-2048, RSASVE", CryptographicAlgorithm.Rsa, 2048, KemAlgorithm.Rsasve, 256),
    ];

    /// <summary>
    /// What the private key of an encapsulation is for. KMIP has no usage of
    /// its own for it; these are those of agreeing on a key.
    /// </summary>
    internal const uint KemPrivateUsage = CryptographicUsageMask.UnwrapKey | CryptographicUsageMask.Decrypt;

    /// <summary>The same, of the public key.</summary>
    internal const uint KemPublicUsage = CryptographicUsageMask.WrapKey | CryptographicUsageMask.Encrypt;

    private static Kit.Pair KemPair(Session s, uint algorithm, int bits) =>
        Kit.KeyPair(s, algorithm, bits, 0, KemPrivateUsage, KemPublicUsage);

    /// <summary>
    /// The secret an encapsulation made: 32 bytes for ML-KEM (FIPS 203); what
    /// RSASVE gives, KMIP does not say how long.
    /// </summary>
    private static byte[] SharedSecret(Session s, string id, uint kem)
    {
        byte[] secret = Kit.BytesOf(s, id, ObjectType.SecretData);
        Session.Ensure(kem == KemAlgorithm.Mlkem ? secret.Length == 32 : secret.Length > 0,
            () => $"a secret of {secret.Length} bytes");
        return secret;
    }

    private static Item KemParameters(uint kem) => new Kit.Parameters().Kem(kem).ToItem();

    private sealed record Encapsulated(string Secret, byte[] Data);

    private static Encapsulated Encapsulate(Session s, string id, uint kem)
    {
        EncapsulateResponse answer = s.Go("Encapsulate",
            new EncapsulateRequest().WithUniqueIdentifier(id).WithCryptographicParameters(KemParameters(kem)));
        s.Track(answer.UniqueIdentifier);
        return new Encapsulated(Kit.TextOf(answer.UniqueIdentifier)!, answer.Data ?? Array.Empty<byte>());
    }

    private static void EncapsulateNew(Session s, Mechanism how)
    {
        Since(s, KmipVersion.V3_0, "Encapsulate");
        Kit.Pair pair = KemPair(s, how.Algorithm, how.Bits);
        Encapsulated made = Encapsulate(s, pair.PublicId, how.Kem);
        s.Note($"{made.Data.Length} bytes encapsulated");
        Session.Ensure(made.Data.Length == how.Length,
            () => $"{made.Data.Length} bytes of Data, expected {how.Length}");
        SharedSecret(s, made.Secret, how.Kem);
    }

    private static void DecapsulateSame(Session s, Mechanism how)
    {
        Since(s, KmipVersion.V3_0, "Decapsulate");
        Decapsulates(s, KemPair(s, how.Algorithm, how.Bits), how.Kem);
    }

    /// <summary>Encapsulate and Decapsulate with the keys of a pair: the same secret.</summary>
    private static void Decapsulates(Session s, Kit.Pair pair, uint kem)
    {
        Encapsulated made = Encapsulate(s, pair.PublicId, kem);
        string received = Kit.TextOf(s.Go("Decapsulate", new DecapsulateRequest()
            .WithUniqueIdentifier(pair.PrivateId)
            .WithData(made.Data)
            .WithCryptographicParameters(KemParameters(kem))).UniqueIdentifier)!;
        s.Track(received);
        Session.Ensure(made.Secret != received, "Decapsulate answers with the object Encapsulate made");
        byte[] sent = SharedSecret(s, made.Secret, kem);
        Session.Ensure(sent.AsSpan().SequenceEqual(SharedSecret(s, received, kem)),
            "Decapsulate recovers another secret than Encapsulate made");
    }

    /// <summary>
    /// An algorithm with its sizes in bytes, and a key pair of it that everybody has, for
    /// Register (verifications/fixtures/post-quantum/README.md).
    /// </summary>
    private sealed record PostQuantum(string Family, uint Algorithm, string Name, int Length, int SeedLength,
        uint PrivateUsage, uint PublicUsage)
    {
        /// <summary>PKCS#8, with the seed and the key.</summary>
        private readonly byte[] _private = Common.PostQuantum(Name.ToLowerInvariant() + ".key.der");

        /// <summary>SubjectPublicKeyInfo.</summary>
        private readonly byte[] _public = Common.PostQuantum(Name.ToLowerInvariant() + ".pub.der");

        private byte[] Seed => _private[30..(30 + SeedLength)];

        private byte[] Key => _private[(30 + SeedLength + 4)..];

        /// <summary>The sizes of FIPS 203 and 204, in bits.</summary>
        public int Bits(bool isPrivate) => 8 * (isPrivate ? Key.Length : Length);

        public Item Block(uint format, bool isPrivate)
        {
            if (format == KeyFormatType.SeedPrivateKey)
            {
                // KMIP 3.0, 3.4: with both, more servers take it.
                return Kit.MakeTransparentBlock(format, Item.Structure(Tag.KeyMaterial, Item.Bytes(Tag.Seed, Seed),
                    Item.Bytes(Tag.Key, Key)), Algorithm, Bits(isPrivate));
            }
            byte[] bytes = isPrivate ? _private : format == KeyFormatType.Raw ? _public[^Length..] : _public;
            return Kit.MakeKeyBlock(format, bytes, Algorithm, Bits(isPrivate));
        }

        /// <summary>
        /// Whether what came back is this key: a server may write it in another of the ways its
        /// format has, with the seed, the key or both.
        /// </summary>
        public bool Is(Item block, bool isPrivate)
        {
            Item? material = Kit.KeyMaterial(block);
            if (material is { IsStructure: true })
            {
                return (Kit.ChildBytes(material, Tag.Seed) ?? Seed).AsSpan().SequenceEqual(Seed)
                    && (Kit.ChildBytes(material, Tag.Key) ?? Key).AsSpan().SequenceEqual(Key);
            }
            return material?.BytesValue is byte[] der && (isPrivate
                ? der.AsSpan().IndexOf(Seed) >= 0 || der.AsSpan().IndexOf(Key) >= 0
                : der.AsSpan().SequenceEqual(_public));
        }
    }

    private static readonly PostQuantum[] PostQuantumPairs = [
        new("ML-KEM", CryptographicAlgorithm.MlKem768, "ML-KEM-768", 1184, 64, KemPrivateUsage, KemPublicUsage),
        new("ML-DSA", CryptographicAlgorithm.MlDsa65, "ML-DSA-65", 1952, 32, SignUsage, VerifyUsage),
    ];

    /// <summary>
    /// The keys of a post-quantum pair in the formats of KMIP 3.0: as the server gives those it
    /// made, and one it is given.
    /// </summary>
    private static void PostQuantumFormats(Session s)
    {
        foreach (PostQuantum one in PostQuantumPairs)
        {
            foreach ((bool isPrivate, uint format, string title) in new[]
            {
                (true, KeyFormatType.SeedPrivateKey, "Seed Private Key"),
                (true, KeyFormatType.Pkcs8, "PKCS#8"),
                (false, KeyFormatType.X509, "X.509"),
            })
            {
                string of = isPrivate ? "private" : "public";
                string row = $"{one.Family} {(isPrivate ? "Private" : "Public")} Key: {title}";
                // [key-formats/post-quantum/generated]
                // Get gives a key of a pair that the server made in that format, and its bytes are
                // those of a key of that algorithm.
                // It makes 6 checks: ML-KEM Private Key: Seed Private Key | ML-KEM Private Key:
                // PKCS#8 | ML-KEM Public Key: X.509 | ML-DSA Private Key: Seed Private Key | and
                // more.
                // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0
                // and 2.1, 4.29 in 3.0).
                // It sends, in KMIP 3.0, for ML-DSA Private Key: Seed Private Key (in the others
                // change KeyFormatType):
                //   <Operation type="Enumeration" value="Get"/>
                //   <RequestPayload>
                //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
                //     <KeyFormatType type="Enumeration" value="SeedPrivateKey"/>
                //   </RequestPayload>
                s.Check(Area.KeyFormat, row, "generated by the server",
                    $"Create Key Pair ({one.Name}); Get the {of} key (Key Format Type: {title})",
                    s1 => Generated(s1, one, isPrivate, format));
                string otherwise = !isPrivate ? "" : "; if it does not leave the server, " + (one.Family == "ML-KEM"
                    ? "Encapsulate with its public key and Decapsulate with it"
                    : "Sign with it and Signature Verify with its public key");
                // [key-formats/post-quantum/registered]
                // The server takes a key made elsewhere in that format, and gives it back the same,
                // or uses it as that key if it does not let it out.
                // It makes 6 checks: ML-KEM Private Key: Seed Private Key | ML-KEM Private Key:
                // PKCS#8 | ML-KEM Public Key: X.509 | ML-DSA Private Key: Seed Private Key | and
                // more.
                // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type
                // (4.26 in 2.0 and 2.1, 4.29 in 3.0).
                // It sends, in KMIP 3.0, for ML-KEM Private Key: Seed Private Key (in the others
                // change CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, Key,
                // KeyFormatType and more):
                //   <Operation type="Enumeration" value="Register"/>
                //   <RequestPayload>
                //     <ObjectType type="Enumeration" value="PrivateKey"/>
                //     <Attributes>
                //       <CryptographicAlgorithm type="Enumeration" value="ML_KEM_768"/>
                //       <CryptographicLength type="Integer" value="19200"/>
                //       <CryptographicUsageMask type="Integer" value="Decrypt UnwrapKey"/>
                //       <Name type="TextString" value="$NAME_0"/>
                //     </Attributes>
                //     <PrivateKey>
                //       <KeyBlock>
                //         <KeyFormatType type="Enumeration" value="SeedPrivateKey"/>
                //         <KeyValue>
                //           <KeyMaterial>
                //             <Seed type="ByteString" value="(64 bytes)"/>
                //             <Key type="ByteString" value="(2400 bytes)"/>
                //           </KeyMaterial>
                //         </KeyValue>
                //         <CryptographicAlgorithm type="Enumeration" value="ML_KEM_768"/>
                //         <CryptographicLength type="Integer" value="19200"/>
                //       </KeyBlock>
                //     </PrivateKey>
                //   </RequestPayload>
                s.Check(Area.KeyFormat, row, "registered",
                    $"Register (a {of} key of {one.Name}, {title}); Get (the same){otherwise}",
                    s1 => Registered(s1, one, isPrivate, format));
            }
        }
    }

    private static void ExpectFormat(Item block, uint expected)
    {
        uint format = Kit.ChildEnumeration(block, Tag.KeyFormatType);
        Session.Ensure(format == expected, () => $"the key came as {Kit.EnumName(Tag.KeyFormatType, format)}");
    }

    private static void Generated(Session s, PostQuantum one, bool isPrivate, uint format)
    {
        Since(s, KmipVersion.V3_0, one.Name);
        Kit.Pair pair = Kit.KeyPair(s, one.Algorithm, 0, 0, one.PrivateUsage, one.PublicUsage);
        Item block = Kit.GetBlock(s, isPrivate ? pair.PrivateId : pair.PublicId, format);
        ExpectFormat(block, format);
        IsThatKey(block, one, isPrivate);
    }

    private static void Registered(Session s, PostQuantum one, bool isPrivate, uint format)
    {
        Since(s, KmipVersion.V3_0, one.Name);
        string id = RegisterKnown(s, one, format, isPrivate);
        Item block;
        try
        {
            block = Kit.GetBlock(s, id, format);
        }
        catch (Fail f) when (isPrivate && f.RefusalReason == "Not Extractable")
        {
            // What a server may do, and says nothing of the format: that it read the key is told
            // by using it.
            Used(s, one, id);
            s.Note("the key does not leave the server: proved by its use");
            return;
        }
        ExpectFormat(block, format);
        Session.Ensure(one.Is(block, isPrivate), "Get returned another key than the one registered");
    }

    /// <summary>Registers one key of a known pair, for what it is for.</summary>
    private static string RegisterKnown(Session s, PostQuantum one, uint format, bool isPrivate) =>
        Kit.Register(s, Kit.MakeKey(isPrivate ? Tag.PrivateKey : Tag.PublicKey, one.Block(format, isPrivate)),
            Kit.KeyAttributes(one.Algorithm, one.Bits(isPrivate), isPrivate ? one.PrivateUsage : one.PublicUsage));

    /// <summary>
    /// Uses a registered private key of a known pair with its public key, which is registered
    /// apart: only the right one fits.
    /// </summary>
    private static void Used(Session s, PostQuantum one, string privateId)
    {
        string publicId;
        try
        {
            publicId = RegisterKnown(s, one, KeyFormatType.X509, false);
        }
        catch (Fail f) when (f.WasRefused)
        {
            publicId = RegisterKnown(s, one, KeyFormatType.Raw, false);
        }
        Kit.Activate(s, privateId);
        Kit.Activate(s, publicId);
        var pair = new Kit.Pair(privateId, publicId);
        if (one.Family == "ML-KEM")
        {
            Decapsulates(s, pair, KemAlgorithm.Mlkem);
        }
        else
        {
            Algorithms.ServerSignature(s, pair, null, false);
        }
    }

    /// <summary>
    /// Whether a key block has a key of this kind: the Seed or the Key of a Seed Private Key
    /// (FIPS 203 and 204 say how long the seed is), a PrivateKeyInfo of the algorithm, or its
    /// SubjectPublicKeyInfo.
    /// </summary>
    private static void IsThatKey(Item block, PostQuantum one, bool isPrivate)
    {
        if (Kit.KeyMaterial(block) is { IsStructure: true } material)
        {
            Session.Ensure(Kit.ChildBytes(material, Tag.Seed) is byte[] seed
                    ? seed.Length == one.SeedLength
                    : Kit.ChildBytes(material, Tag.Key) is { Length: > 0 },
                "the Seed Private Key has neither a Seed as long as the standard says nor a Key");
            return;
        }
        byte[] start = Algorithms.SpkiStart(one.Algorithm);
        byte[] der = Kit.BlockBytes(block);
        if (!isPrivate)
        {
            Session.Ensure(der.AsSpan().StartsWith(start) && der.Length == start.Length + one.Length,
                "it is not a SubjectPublicKeyInfo of the algorithm");
            return;
        }
        // SEQUENCE, its length, the version, and the same AlgorithmIdentifier as in the public key.
        byte[] algorithm = start[4..17];
        Session.Ensure(der.Length > 0 && der[0] == 0x30
                && der.AsSpan(0, Math.Min(der.Length, 15 + algorithm.Length)).IndexOf(algorithm) >= 0,
            "it is not a PrivateKeyInfo of the algorithm");
    }

    private static Item WithContext(string context) =>
        new Kit.Parameters().Algorithm(CryptographicAlgorithm.MlDsa65).ContextString(Kit.Text(context)).ToItem();

    private static void ContextString(Session s)
    {
        Since(s, KmipVersion.V3_0, "Context String");
        Kit.Pair pair = Kit.KeyPair(s, CryptographicAlgorithm.MlDsa65, 0, 0, SignUsage, VerifyUsage);
        byte[] data = Kit.Bytes(45, 32);
        byte[] signature = Sign(s, pair.PrivateId, data, WithContext("kmipkit"));
        SignatureVerifyRequest MakeVerify() => new SignatureVerifyRequest()
            .WithUniqueIdentifier(pair.PublicId).WithData(data).WithSignatureData(signature);
        uint same = s.Go("Signature Verify", MakeVerify().WithCryptographicParameters(WithContext("kmipkit")))
            .ValidityIndicator;
        Session.Ensure(same == ValidityIndicator.Valid,
            () => $"the signature is {Operations.MaybeEnum(Tag.ValidityIndicator, same)}");
        const string what = "Signature Verify (another Context String)";
        Operations.ExpectInvalid(s, what,
            () => s.Go(what, MakeVerify().WithCryptographicParameters(WithContext("another"))).ValidityIndicator);
    }

    private static void Encapsulation(Session s)
    {
        foreach (Mechanism how in Mechanisms)
        {
            Mechanism m = how;
            // [operations/encapsulate/each-algorithm]
            // With a public key the server makes a new secret, which it keeps, and the data that
            // give it to who has the private one, with the length of that algorithm.
            // It makes 2 checks: ML-KEM-768 | RSA-2048, RSASVE.
            // KMIP: Encapsulate (6.1.22 in 3.0).
            // It sends, in KMIP 3.0, for RSA-2048, RSASVE:
            //   <Operation type="Enumeration" value="Encapsulate"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
            //     <CryptographicParameters>
            //       <KEMAlgorithm type="Enumeration" value="RSASVE"/>
            //     </CryptographicParameters>
            //   </RequestPayload>
            s.Check(Area.Operation, "Encapsulate", m.Variant,
                $"Create Key Pair ({m.Variant}); Activate; Encapsulate with the public key ({m.Length} "
                    + "bytes of Data); Get the new Secret Data",
                x => EncapsulateNew(x, m));
            // [operations/decapsulate/each-algorithm]
            // From the data of an Encapsulate, the private key gives the same secret, in another
            // object.
            // It makes 2 checks: ML-KEM-768 | RSA-2048, RSASVE.
            // KMIP: Decapsulate (6.1.15 in 3.0); Encapsulate (6.1.22 in 3.0).
            // It sends, in KMIP 3.0, for RSA-2048, RSASVE:
            //   <Operation type="Enumeration" value="Decapsulate"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
            //     <CryptographicParameters>
            //       <KEMAlgorithm type="Enumeration" value="RSASVE"/>
            //     </CryptographicParameters>
            //     <Data type="ByteString" value="(32 bytes)"/>
            //   </RequestPayload>
            s.Check(Area.Operation, "Decapsulate", m.Variant,
                $"Create Key Pair ({m.Variant}); Activate; Encapsulate; Decapsulate with the private key; "
                    + "Get both Secret Data, which must be two objects with the same secret",
                x => DecapsulateSame(x, m));
        }
        PostQuantumFormats(s);
        // [signatures/ml-dsa-65]
        // A signature made with a Context String is Valid with the same one, and is not with
        // another.
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
        // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18
        // in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
        //       <ContextString type="ByteString" value="6B6D69706B6974"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
        s.Check(Area.Signature, "ML-DSA-65", "with a Context String",
            "Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the same Context "
                + "String (valid), then with another",
            ContextString);
    }
}
