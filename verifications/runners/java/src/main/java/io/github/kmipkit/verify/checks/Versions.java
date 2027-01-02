package io.github.kmipkit.verify.checks;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.Call;
import io.github.kmipkit.CreateCredentialRequest;
import io.github.kmipkit.CreateGroupRequest;
import io.github.kmipkit.CreateKeyPairRequest;
import io.github.kmipkit.CreateKeyPairResponse;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.CreateResponse;
import io.github.kmipkit.CreateUserRequest;
import io.github.kmipkit.DeactivateRequest;
import io.github.kmipkit.DecapsulateRequest;
import io.github.kmipkit.EncapsulateRequest;
import io.github.kmipkit.EncapsulateResponse;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.GetAttributesRequest;
import io.github.kmipkit.GetAttributesResponse;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.ObliterateRequest;
import io.github.kmipkit.PollRequest;
import io.github.kmipkit.ProcessRequest;
import io.github.kmipkit.QueryAsynchronousRequestsRequest;
import io.github.kmipkit.QueryAsynchronousRequestsResponse;
import io.github.kmipkit.QueryResponse;
import io.github.kmipkit.SetDefaultsRequest;
import io.github.kmipkit.SignRequest;
import io.github.kmipkit.SignatureVerifyRequest;
import io.github.kmipkit.spec.AsynchronousIndicator;
import io.github.kmipkit.spec.CertificateType;
import io.github.kmipkit.spec.CredentialType;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.DeactivationReasonCode;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.ItemType;
import io.github.kmipkit.spec.KemAlgorithm;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.LinkType;
import io.github.kmipkit.spec.ObjectClass;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.OtpAlgorithm;
import io.github.kmipkit.spec.PaddingMethod;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.ValidityIndicator;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Local;
import io.github.kmipkit.verify.Outcome;
import io.github.kmipkit.verify.Session;
import io.github.kmipkit.verify.Settings;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.function.Supplier;

/**
 * What each KMIP version defines of its own.
 *
 * <p>Every other check runs in each version too, in the forms of that version
 * (a Name is a structure in 2.x and a Text String in 3.0; the library writes
 * the one that is due). Here is what those do not say:
 *
 * <ul>
 *   <li><b>every version</b>: that what the server says in a version is of
 *       that version, and the two things KMIP does with other means since 3.0,
 *       the links and the groups;
 *   <li><b>since 2.1</b>: the requests a client leaves pending, the defaults
 *       read back and what a rotation does to the key it replaces. The other
 *       additions of 2.1 (Ping, Set Constraints, the Rotate attributes) are
 *       with their operation or attribute;
 *   <li><b>3.0</b>: the seven operations it adds, users, groups and
 *       credentials, its attributes, references by name and key encapsulation.
 * </ul>
 *
 * <p>In a version that does not have a thing the check sends nothing, and its
 * outcome is "not in this version".
 *
 * <p>The counterpart of verifications/runners/rust/src/checks/versions.rs: the same
 * checks, in the same order, with the same rows, variants and texts.
 */
public final class Versions {
    private Versions() {}

    private static final Area AREA = Area.VERSION;
    private static final int SIGN = CryptographicUsageMask.SIGN;
    private static final int VERIFY = CryptographicUsageMask.VERIFY;

    public static void run(Session s) {
        everyVersion(s);
        since21(s);
        retirement(s);
        credentials(s);
        usersAndGroups(s);
        attributes(s);
        encapsulation(s);
    }

    /** Ends the check in a version before {@code first}, which does not have {@code what}. */
    static void since(Session s, KmipVersion first, String what) throws Fail {
        if (s.version().compareTo(first) < 0) {
            throw new Fail(Outcome.notInVersion(what + " does not exist in KMIP " + s.version()));
        }
    }

    // ---- Every version

    /** The names of the values {@code listed} that are among {@code later}, joined by commas. */
    private static String namesAmong(int tag, List<Integer> listed, List<Integer> later) {
        List<String> names = new ArrayList<>();
        for (int value : listed) {
            if (later.contains(value)) {
                names.add(Kit.enumName(tag, value));
            }
        }
        return String.join(", ", names);
    }

    private static void queryOperations(Session s) throws Fail {
        QueryResponse answer = Operations.query(s, "Query", QueryFunction.QUERY_OPERATIONS);
        List<Integer> operations = Operations.listOf(answer.operations());
        List<Integer> later = new ArrayList<>();
        if (s.version().compareTo(KmipVersion.V2_1) < 0) {
            later.addAll(List.of(Operation.PING, Operation.PROCESS, Operation.QUERY_ASYNCHRONOUS_REQUESTS,
                Operation.SET_CONSTRAINTS, Operation.GET_CONSTRAINTS, Operation.SET_DEFAULTS));
        }
        if (s.version().compareTo(KmipVersion.V3_0) < 0) {
            later.addAll(List.of(Operation.CREATE_CREDENTIAL, Operation.CREATE_GROUP, Operation.CREATE_USER,
                Operation.DEACTIVATE, Operation.DECAPSULATE, Operation.ENCAPSULATE, Operation.OBLITERATE));
        }
        String wrong = namesAmong(Tag.OPERATION, operations, later);
        s.note(operations.size() + " operations listed");
        Session.ensure(!operations.isEmpty(), "no operations");
        Session.ensure(wrong.isEmpty(),
            () -> "lists operations KMIP " + s.version() + " does not have: " + wrong);
    }

    private static void queryObjects(Session s) throws Fail {
        QueryResponse answer = Operations.query(s, "Query", QueryFunction.QUERY_OBJECTS);
        List<Integer> types = Operations.listOf(answer.objectTypes());
        List<Integer> later = s.version().compareTo(KmipVersion.V3_0) >= 0 ? List.of()
            : List.of(ObjectType.USER, ObjectType.GROUP, ObjectType.PASSWORD_CREDENTIAL, ObjectType.DEVICE_CREDENTIAL,
                ObjectType.ONE_TIME_PASSWORD_CREDENTIAL, ObjectType.HASHED_PASSWORD_CREDENTIAL);
        String wrong = namesAmong(Tag.OBJECT_TYPE, types, later);
        s.note(types.size() + " object types listed");
        Session.ensure(!types.isEmpty(), "no object types");
        Session.ensure(wrong.isEmpty(),
            () -> "lists object types KMIP " + s.version() + " does not have: " + wrong);
    }

    /**
     * The standard way, the library refuses an answer with an attribute the
     * version does not have, or has otherwise; the flexible way, it keeps
     * those apart and the check says which they are.
     */
    private static void everyAttribute(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        GetAttributesResponse answer = s.go("Get Attributes", new GetAttributesRequest().uniqueIdentifier(id));
        if (!answer.unreadAttributes().isEmpty()) {
            List<String> unread = new ArrayList<>();
            for (Item attribute : answer.unreadAttributes()) {
                unread.add(Kit.tagLabel(attribute.tag()));
            }
            s.note("could not be read: " + String.join(", ", unread));
        }
        int read = answer.attributes() != null ? answer.attributes().size() : 0;
        s.note(read + " attributes read");
        Session.ensure(read > 0, "Get Attributes returns no attribute");
    }

    private static void linksOfAPair(Session s) throws Fail {
        Kit.Pair pair = Kit.createKeyPair(s, CryptographicAlgorithm.RSA, 2048, 0, SIGN, VERIFY);
        Operations.expectLink(s, pair.privateId(), LinkType.PUBLIC_KEY_LINK, pair.publicId());
        Operations.expectLink(s, pair.publicId(), LinkType.PRIVATE_KEY_LINK, pair.privateId());
    }

    private static void objectsOfAGroup(Session s) throws Fail {
        Item group = s.version().compareTo(KmipVersion.V3_0) >= 0
            ? Item.reference(Tag.GROUP_LINK, createGroup(s)) : Item.text(Tag.OBJECT_GROUP, s.name());
        List<String> members = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            members.add(Operations.createAes(s, 256, null, group));
        }
        String outside = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        List<String> found = new ArrayList<>();
        for (Id id : Operations.locate(s, new Attributes().addItem(group))) {
            found.add(id.text());
        }
        Session.ensure(found.size() == 2 && found.containsAll(members) && !found.contains(outside),
            () -> "Locate (the group) found " + found.size() + " objects, not the 2 in it");
    }

    private static void getByName(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Name Reference");
        String name = s.name();
        String id = Operations.createAes(s, 256, name, null);
        GetResponse got = s.go("Get", new GetRequest().uniqueIdentifier(Id.name(name)));
        String returned = Kit.text(got.uniqueIdentifier());
        Session.ensure(id.equals(returned), () -> "Get returned " + returned + " for the Name of " + id);
    }

    private static void everyVersion(Session s) {
        // [versions/query-operations-only-operations]
        // The server says only operations that exist in the version of KMIP of the request.
        // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Query"/>
        //   <RequestPayload>
        //     <QueryFunction type="Enumeration" value="QueryOperations"/>
        //   </RequestPayload>
        s.check(AREA, "Query Operations: only operations of the version", "the answer in this version",
            "Query (Query Operations)", Versions::queryOperations);
        // [versions/query-objects-only-object-types]
        // The server says only types of object that exist in the version of KMIP of the request.
        // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Query"/>
        //   <RequestPayload>
        //     <QueryFunction type="Enumeration" value="QueryObjects"/>
        //   </RequestPayload>
        s.check(AREA, "Query Objects: only object types of the version", "the answer in this version",
            "Query (Query Objects)", Versions::queryObjects);
        // [versions/get-attributes-every-attribute-as]
        // Every attribute that the server gives of a key exists in the version of KMIP of the
        // request, and has the type that KMIP says.
        // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(AREA, "Get Attributes: every attribute as the version defines it", "all those of a symmetric key",
            "Create (AES-256); Get Attributes with no Attribute Reference", Versions::everyAttribute);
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
        s.check(AREA, "Links: Link (2.0, 2.1), an attribute for each type (3.0)", "between the keys of a pair",
            "Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other)", Versions::linksOfAPair);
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
        s.check(AREA, "Groups: Object Group (2.0, 2.1), Group Link (3.0)", "Locate finds the objects of a group",
            "Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the group)",
            Versions::objectsOfAGroup);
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
        s.check(AREA, "Unique Identifier: a Name Reference (3.0)", "Get of an object by its Name",
            "Create (AES-256, Name); Get (Unique Identifier: a Name Reference)", Versions::getByName);
    }

    // ---- Since KMIP 2.1

    /** A Create the server left pending: the name of its key and its Asynchronous Correlation Value. */
    record Pending(String name, byte[] correlation) {}

    /** What a failed call made outside {@link Session#go} is; a connection that may be unusable is dropped. */
    private static Fail failed(Session s, String step, KmipException e) {
        if (e.isConnectionFailure()) {
            s.reconnect();
        }
        return Session.fail(step, e);
    }

    /** Create with the Asynchronous Indicator Mandatory. */
    private static Pending pendingCreate(Session s) throws Fail {
        String name = s.name();
        Attributes attributes = new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256).addName(name)
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, Kit.CIPHER_USAGE);
        CreateRequest request = new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes);
        CreateResponse created;
        try {
            created = s.client().send(request, new Call().asynchronous(AsynchronousIndicator.MANDATORY));
        } catch (KmipException e) {
            if (e.kind() == ErrorKind.PENDING) {
                return new Pending(name, e.correlationValue());
            }
            throw failed(s, "Create (asynchronous)", e);
        }
        s.track(created.uniqueIdentifier());
        throw Fail.wrong("the server performed the request synchronously, with no Asynchronous Correlation Value");
    }

    /**
     * Waits for a pending Create with Poll and tracks its key, found by its
     * name, whatever Poll says. The last answer must be that of the Create
     * (KMIP 2.1 §6.1.38), with the same key. Returns how many times Poll said
     * it was still pending.
     */
    static int finish(Session s, Pending create) throws Fail {
        int pending = 0;
        boolean unfinished = false;
        Fail failure = null;
        List<Item> created = List.of();
        while (true) {
            try {
                created = s.client().send(
                    new PollRequest().asynchronousCorrelationValue(create.correlation()), null).fields();
                break;
            } catch (KmipException e) {
                if (e.kind() != ErrorKind.PENDING || pending >= 20) {
                    unfinished = e.kind() == ErrorKind.PENDING;
                    failure = failed(s, "Poll", e);
                    break;
                }
            } catch (Fail f) {
                failure = f;
                break;
            }
            pending++;
            try {
                Thread.sleep(250);
            } catch (InterruptedException e) {
                throw new IllegalStateException("interrupted while waiting for a pending request", e);
            }
        }
        Item type = Kit.itemsGet(Operations.listOf(created), Tag.OBJECT_TYPE);
        Item key = Kit.itemsGet(Operations.listOf(created), Tag.UNIQUE_IDENTIFIER);
        if (failure == null && (type == null || type.enumerationValue() == null
                || key == null || key.textValue() == null)) {
            failure = new Fail(Outcome.library("Poll",
                "the response is not that of the Create: it lacks the Object Type or the Unique Identifier"));
        }
        List<Id> located = List.of();
        try {
            located = Operations.locate(s, new Attributes().addName(create.name()));
        } catch (Fail f) {
            unfinished = true;
            if (failure == null) {
                failure = f;
            }
        }
        if (unfinished) {
            // The key may be there, or be made later: it is reported as left
            // behind, by its name.
            s.leave(create.name());
        }
        List<Id> found = located;
        List<String> own = Kit.trackNamed(s, found, create.name());
        if (failure != null) {
            throw failure;
        }
        Session.ensure(found.size() == 1,
            () -> "Poll ended, and Locate finds " + found.size() + " keys with the Name");
        Session.ensure(type.enumerationValue() == ObjectType.SYMMETRIC_KEY
                && key.textValue().equals(found.get(0).text()),
            () -> "Poll answers with the " + Kit.enumName(Tag.OBJECT_TYPE, type.enumerationValue()) + " "
                + key.textValue() + ", and the key created is " + found.get(0).text());
        Session.ensure(own.contains(key.textValue()),
            "Get Attributes does not give the key that Poll answers with the Name it was created with");
        return pending;
    }

    private static void pendingCreateIsListed(Session s) throws Fail {
        since(s, KmipVersion.V2_1, "Query Asynchronous Requests");
        Pending create = pendingCreate(s);
        Item wanted = Item.structure(Tag.ASYNCHRONOUS_CORRELATION_VALUES,
            Item.bytes(Tag.ASYNCHRONOUS_CORRELATION_VALUE, create.correlation()));
        QueryAsynchronousRequestsResponse listed = null;
        Fail failure = null;
        try {
            listed = s.go("Query Asynchronous Requests",
                new QueryAsynchronousRequestsRequest().asynchronousCorrelationValues(wanted));
        } catch (Fail f) {
            failure = f;
        }
        // Whatever the answer, the key must not be left behind.
        finish(s, create);
        if (failure != null) {
            throw failure;
        }
        List<Item> requests = Operations.listOf(listed.asynchronousRequests());
        Item found = null;
        for (Item request : requests) {
            if (found == null && Arrays.equals(Kit.childBytes(request, Tag.ASYNCHRONOUS_CORRELATION_VALUE),
                    create.correlation())) {
                found = request;
            }
        }
        Session.ensure(Kit.childEnumeration(found, Tag.OPERATION) == Operation.CREATE,
            () -> requests.size() + " requests are listed, none of them the pending Create");
    }

    private static void processPendingCreate(Session s) throws Fail {
        since(s, KmipVersion.V2_1, "Process");
        Pending create = pendingCreate(s);
        Fail failure = null;
        try {
            s.go("Process", new ProcessRequest().asynchronousCorrelationValue(create.correlation()));
        } catch (Fail f) {
            failure = f;
        }
        int pending = finish(s, create);
        if (failure != null) {
            throw failure;
        }
        Session.ensure(pending == 0, "Poll answers Operation Pending after Process");
    }

    /** Whether the Defaults Information has the Cryptographic Length 256 among the attributes of Symmetric Keys. */
    private static boolean hasDefaultLength(Item information) {
        if (information == null) {
            return false;
        }
        Item length = Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256);
        Item symmetric = Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY);
        for (Item defaults : information.childrenWith(Tag.OBJECT_DEFAULTS)) {
            Item types = defaults.child(Tag.OBJECT_TYPES);
            if (!Kit.itemsContain(defaults.children(), symmetric)
                    && (types == null || !Kit.itemsContain(types.children(), symmetric))) {
                continue;
            }
            for (Item attributes : defaults.childrenWith(Tag.ATTRIBUTES)) {
                if (Kit.itemsContain(attributes.children(), length)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static void defaultsAreReturned(Session s) throws Fail {
        Item defaults = Item.structure(Tag.DEFAULTS_INFORMATION, Item.structure(Tag.OBJECT_DEFAULTS,
            Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
            Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256))));
        QueryResponse answer = s.keeping(Settings.DEFAULTS, () -> {
            s.go("Set Defaults", new SetDefaultsRequest().defaultsInformation(defaults));
            return Operations.query(s, "Query", QueryFunction.QUERY_DEFAULTS_INFORMATION);
        });
        Session.ensure(hasDefaultLength(answer.defaultsInformation()),
            "Query Defaults Information does not return the default that was set");
    }

    private static void rotateLatestOfTheReplaced(Session s) throws Fail {
        since(s, KmipVersion.V2_1, "Rotate Latest");
        String id = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        String replacement = Kit.reKey(s, id);
        Item found = Kit.attribute(s, id, Tag.ROTATE_LATEST);
        s.note(found != null ? "the replaced key has the attribute" : "the replaced key has no Rotate Latest");
        Session.ensure(found == null || !Boolean.TRUE.equals(found.booleanValue()),
            "Rotate Latest is true on a key that has a replacement");
        // A server without the attribute does not say which is the latest.
        Item latest = Kit.attribute(s, replacement, Tag.ROTATE_LATEST);
        Session.ensure(latest != null && Boolean.TRUE.equals(latest.booleanValue()),
            "Rotate Latest is not true on the replacement either");
    }

    private static void since21(Session s) {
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
        s.check(Area.OPERATION, "Query Asynchronous Requests", "a pending Create is listed",
            "Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous Correlation "
                + "Value); Poll, whose answer must be that of the Create",
            Versions::pendingCreateIsListed);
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
        s.check(Area.OPERATION, "Process", "a pending Create",
            "Create (Asynchronous Indicator Mandatory); Process; Poll, whose answer must be that of the Create, "
                + "and not Operation Pending",
            Versions::processPendingCreate);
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
        s.checkIf(Area.OPERATION, "Set Defaults", "Query Defaults Information returns them",
            "Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length "
                + "256); Query (Query Defaults Information); Set Defaults (those of before, or none); Query (Query "
                + "Defaults Information)",
            Operations.OF_THE_SERVER, Versions::defaultsAreReturned);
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
        s.check(Area.ATTRIBUTE, "Rotate Latest", "not true on the key that was replaced",
            "Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of each key",
            Versions::rotateLatestOfTheReplaced);
    }

    // ---- KMIP 3.0: Deactivate, Obliterate

    private static void queryCredentialInformation(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Query Credential Information");
        Operations.query(s, "Query", QueryFunction.QUERY_CREDENTIAL_INFORMATION);
    }

    private static void deactivateActive(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Deactivate");
        String id = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        s.go("Deactivate", new DeactivateRequest().uniqueIdentifier(id));
        Kit.expectState(s, id, State.DEACTIVATED);
    }

    private static void deactivationReason(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Deactivation Reason");
        String id = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        Item reason = Item.structure(Tag.DEACTIVATION_REASON,
            Item.enumeration(Tag.DEACTIVATION_REASON_CODE, DeactivationReasonCode.USAGE_LIMIT),
            Item.text(Tag.DEACTIVATION_MESSAGE, "kmipkit interoperability test"));
        s.go("Deactivate", new DeactivateRequest().uniqueIdentifier(id).deactivationReason(reason));
        Item found = Kit.attribute(s, id, Tag.DEACTIVATION_REASON);
        Session.ensure(
            Kit.childEnumeration(found, Tag.DEACTIVATION_REASON_CODE) == DeactivationReasonCode.USAGE_LIMIT,
            "Get Attributes does not return the Deactivation Reason that was given");
    }

    private static void obliteratePreActive(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Obliterate");
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        s.go("Obliterate", new ObliterateRequest().uniqueIdentifier(id));
        String reason;
        try {
            Kit.attribute(s, id, Tag.STATE);
            reason = null;
        } catch (Fail f) {
            reason = Operations.refusal(f);
        }
        if (reason == null) {
            throw Fail.wrong("Get Attributes still answers for the object after Obliterate");
        }
        s.note("Get Attributes after Obliterate: " + reason);
        Session.ensure(reason.equals("Object Not Found") || reason.equals("Item Not Found"),
            "the object is refused with " + reason + ", not as one that is not there");
    }

    private static void retirement(Session s) {
        // [operations/query/query-credential-information]
        // The server says which credentials it takes.
        // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0); Credential Information (7.9 in
        // 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="Query"/>
        //   <RequestPayload>
        //     <QueryFunction type="Enumeration" value="QueryCredentialInformation"/>
        //   </RequestPayload>
        s.check(Area.OPERATION, "Query", "Query Credential Information", "Query with Query Credential Information",
            Versions::queryCredentialInformation);
        // [operations/deactivate/an-active-key]
        // An Active key is Deactivated after it, with no reason given.
        // KMIP: Deactivate (6.1.14 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="Deactivate"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(Area.OPERATION, "Deactivate", "an Active key",
            "Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State)",
            Versions::deactivateActive);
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
        s.check(Area.ATTRIBUTE, "Deactivation Reason", "set by the server: the one Deactivate gave",
            "Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason)",
            Versions::deactivationReason);
        // [operations/obliterate/a-pre-active-key]
        // After it nothing is left of the key: Get Attributes does not find it, as it finds the
        // record of one that was destroyed.
        // KMIP: Obliterate (6.1.41 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="Obliterate"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(Area.OPERATION, "Obliterate", "a Pre-Active key",
            "Create; Obliterate; Get Attributes (State), which must not find the object",
            Versions::obliteratePreActive);
    }

    // ---- KMIP 3.0: credentials, users, groups

    private static Item passwordCredential(String password) {
        return Item.structure(Tag.PASSWORD_CREDENTIAL, Item.text(Tag.PASSWORD, password));
    }

    private static String createCredential(Session s, int credentialType, Item credential) throws Fail {
        String id = Kit.text(s.go("Create Credential", new CreateCredentialRequest().credentialType(credentialType)
            .attributes(new Attributes()).credential(credential)).uniqueIdentifier());
        s.trackSystem(id);
        return id;
    }

    /** Create Credential: a password nobody else has, of no use after the check. */
    private static String createPassword(Session s) throws Fail {
        return createCredential(s, CredentialType.PASSWORD, passwordCredential(s.name()));
    }

    /** Create Group, with a name. */
    private static String createGroup(Session s) throws Fail {
        String id = Kit.text(s.go("Create Group",
            new CreateGroupRequest().attributes(new Attributes().addName(s.name()))).uniqueIdentifier());
        s.trackSystem(id);
        return id;
    }

    /** Create User, with a name and this credential. */
    private static String createUser(Session s, String credential) throws Fail {
        Attributes attributes = new Attributes().addName(s.name())
            .addItem(Item.reference(Tag.CREDENTIAL_LINK, credential));
        String id = Kit.text(s.go("Create User", new CreateUserRequest().attributes(attributes)).uniqueIdentifier());
        s.trackSystem(id);
        return id;
    }

    /** Whether the attribute is there and has this enumeration value. */
    private static boolean isValue(Item attribute, int expected) {
        return attribute != null && Integer.valueOf(expected).equals(attribute.enumerationValue());
    }

    /** Whether the attribute is there and is a link to this object. */
    private static boolean linksTo(Item attribute, String id) {
        return attribute != null && id.equals(attribute.textValue());
    }

    /** Fails unless the Object Type of {@code id} is {@code expected}. */
    private static void expectType(Session s, String id, int expected) throws Fail {
        Item found = Kit.attribute(s, id, Tag.OBJECT_TYPE);
        Session.ensure(isValue(found, expected),
            () -> "the Object Type is not " + Kit.enumName(Tag.OBJECT_TYPE, expected));
    }

    /** A credential Create Credential makes: {@code row} is its object type in the report. */
    private record Credential(String row, String variant, int credentialType, int objectType, Item item) {}

    private static final List<Credential> CREDENTIALS = List.of(
        new Credential("Password Credential", "a password", CredentialType.PASSWORD, ObjectType.PASSWORD_CREDENTIAL,
            passwordCredential("kmipkit-interop-password")),
        new Credential("Device Credential", "a device", CredentialType.DEVICE, ObjectType.DEVICE_CREDENTIAL,
            Item.structure(Tag.DEVICE_CREDENTIAL,
                Item.text(Tag.DEVICE_SERIAL_NUMBER, "kmipkit-interop-serial"),
                Item.text(Tag.DEVICE_IDENTIFIER, "kmipkit-interop-device"),
                Item.text(Tag.NETWORK_IDENTIFIER, "kmipkit-interop-network"),
                Item.text(Tag.MACHINE_IDENTIFIER, "kmipkit-interop-machine"),
                Item.text(Tag.MEDIA_IDENTIFIER, "kmipkit-interop-media"))),
        new Credential("One Time Password Credential", "a one time password (TOTP)", CredentialType.ONE_TIME_PASSWORD,
            ObjectType.ONE_TIME_PASSWORD_CREDENTIAL,
            Item.structure(Tag.OTP_CREDENTIAL,
                Item.enumeration(Tag.OTP_ALGORITHM, OtpAlgorithm.TOTP),
                Item.enumeration(Tag.OTP_DIGEST, CryptographicAlgorithm.HMAC_SHA1),
                Item.text(Tag.OTP_SERIAL, "kmipkit-interop-otp"),
                Item.bytes(Tag.OTP_SEED, Kit.bytes(40, 20)),
                Item.interval(Tag.OTP_INTERVAL, 30),
                Item.integer(Tag.OTP_DIGITS, 6))),
        new Credential("Hashed Password Credential", "a hashed password", CredentialType.HASHED_PASSWORD,
            ObjectType.HASHED_PASSWORD_CREDENTIAL,
            Item.structure(Tag.HASHED_PASSWORD_CREDENTIAL,
                Item.enumeration(Tag.HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
                Item.bytes(Tag.HASHED_USERNAME_PASSWORD, Kit.bytes(41, 32)),
                Item.bytes(Tag.HASHED_PASSWORD_USERNAME, Kit.bytes(42, 32)))));

    private static void certificateCredential(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Create Credential");
        Item certificate = Item.structure(Tag.CERTIFICATE,
            Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
            Item.bytes(Tag.CERTIFICATE_VALUE, Local.certificate(Local.rsa(), "kmipkit-interop-user")));
        String id = createCredential(s, CredentialType.CERTIFICATE, certificate);
        expectType(s, id, ObjectType.CERTIFICATE);
    }

    private static void credentials(Session s) {
        for (Credential credential : CREDENTIALS) {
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
            s.check(Area.OPERATION, "Create Credential", credential.variant(),
                "Create Credential (" + credential.row() + "); Get Attributes (Object Type)", x -> {
                    since(x, KmipVersion.V3_0, "Create Credential");
                    String id = createCredential(x, credential.credentialType(), credential.item());
                    expectType(x, id, credential.objectType());
                });
            s.also(Area.OBJECT_TYPE, credential.row());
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
        s.check(Area.OPERATION, "Create Credential", "a certificate",
            "Create Credential (Certificate: X.509); Get Attributes (Object Type)", Versions::certificateCredential);
    }

    private static void userWithPassword(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Create User");
        String credential = createPassword(s);
        String user = createUser(s, credential);
        expectType(s, user, ObjectType.USER);
    }

    private static void credentialLink(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Credential Link");
        String credential = createPassword(s);
        String user = createUser(s, credential);
        Item found = Kit.attribute(s, user, Tag.CREDENTIAL_LINK);
        Session.ensure(linksTo(found, credential), "Get Attributes does not return the link to the credential");
    }

    private static void groupWithName(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Create Group");
        expectType(s, createGroup(s), ObjectType.GROUP);
    }

    private static void groupLink(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Group Link");
        String group = createGroup(s);
        String key = Operations.createAes(s, 256, null, Item.reference(Tag.GROUP_LINK, group));
        Item found = Kit.attribute(s, key, Tag.GROUP_LINK);
        Session.ensure(linksTo(found, group), "Get Attributes does not return the link to the group");
    }

    private static void usersAndGroups(Session s) {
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
        s.check(Area.OPERATION, "Create User", "with a password",
            "Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object "
                + "Type)",
            Versions::userWithPassword);
        s.also(Area.OBJECT_TYPE, "User");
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
        s.check(Area.ATTRIBUTE, "Credential Link", "set by the client when a user is created",
            "Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes "
                + "(Credential Link)",
            Versions::credentialLink);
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
        s.check(Area.OPERATION, "Create Group", "with a Name", "Create Group (Name); Get Attributes (Object Type)",
            Versions::groupWithName);
        s.also(Area.OBJECT_TYPE, "Group");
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
        s.check(Area.ATTRIBUTE, "Group Link", "set by the client when a key is created",
            "Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link)", Versions::groupLink);
    }

    // ---- KMIP 3.0: attributes

    /** Fails unless the counter {@code tag} of {@code id} is {@code expected}. */
    private static void expectCount(Session s, String id, int tag, long expected) throws Fail {
        Item found = Kit.attribute(s, id, tag);
        if (found == null || found.longValue() == null) {
            throw Fail.wrong("Get Attributes does not return the attribute, which a key always has");
        }
        long count = found.longValue();
        Session.ensure(count == expected, () -> "the count is " + count + ", expected " + expected);
    }

    private static Item pkcs1() {
        return Kit.padded(CryptographicAlgorithm.RSA, PaddingMethod.PKCS1_V1_5, HashingAlgorithm.SHA_256);
    }

    private static Kit.Pair rsaPair(Session s) throws Fail {
        return Kit.keyPair(s, CryptographicAlgorithm.RSA, 2048, 0, SIGN, VERIFY);
    }

    /** Sign: the signature. */
    private static byte[] sign(Session s, String id, byte[] data, Item parameters) throws Fail {
        byte[] signature = s.go("Sign", new SignRequest().uniqueIdentifier(id).data(data)
            .cryptographicParameters(parameters)).signatureData();
        if (signature == null) {
            throw Fail.wrong("no Signature Data");
        }
        return signature;
    }

    private static void objectClass(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Object Class");
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        Session.ensure(isValue(Kit.attribute(s, id, Tag.OBJECT_CLASS), ObjectClass.USER),
            "the Object Class is not User");
    }

    private static void encryptCounter(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Encrypt Counter");
        String id = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        expectCount(s, id, Tag.ENCRYPT_COUNTER, 0);
        for (int i = 0; i < 2; i++) {
            s.go("Encrypt", new EncryptRequest().uniqueIdentifier(id).data(Kit.bytes(43, 16))
                .cryptographicParameters(Operations.gcm()).ivCounterNonce(Kit.bytes(46 + i, 12)));
            expectCount(s, id, Tag.ENCRYPT_COUNTER, i + 1);
        }
    }

    private static void decryptCounter(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Decrypt Counter");
        expectCount(s, Kit.createAes(s, 256, Kit.CIPHER_USAGE), Tag.DECRYPT_COUNTER, 0);
    }

    private static void signCounter(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Sign Counter");
        String privateId = rsaPair(s).privateId();
        expectCount(s, privateId, Tag.SIGN_COUNTER, 0);
        s.go("Sign", new SignRequest().uniqueIdentifier(privateId).data(Kit.bytes(44, 32))
            .cryptographicParameters(pkcs1()));
        expectCount(s, privateId, Tag.SIGN_COUNTER, 1);
    }

    private static void signatureVerifyCounter(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Signature Verify Counter");
        Kit.Pair pair = rsaPair(s);
        byte[] data = Kit.bytes(44, 32);
        byte[] signature = sign(s, pair.privateId(), data, pkcs1());
        expectCount(s, pair.publicId(), Tag.SIGNATURE_VERIFY_COUNTER, 0);
        int validity = s.go("Signature Verify", new SignatureVerifyRequest().uniqueIdentifier(pair.publicId())
            .data(data).signatureData(signature).cryptographicParameters(pkcs1())).validityIndicator();
        Session.ensure(validity == ValidityIndicator.VALID,
            () -> "the signature is " + Operations.maybeEnum(Tag.VALIDITY_INDICATOR, validity));
        expectCount(s, pair.publicId(), Tag.SIGNATURE_VERIFY_COUNTER, 1);
    }

    private static void certifyCounter(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Certify Counter");
        // KMIP 3.0, 4.13.1: of a Public Key or a Certificate Request.
        Kit.Pair pair = Kit.createKeyPair(s, CryptographicAlgorithm.RSA, 2048, 0, SIGN, VERIFY);
        expectCount(s, pair.publicId(), Tag.CERTIFY_COUNTER, 0);
    }

    private static void nistSecurityCategory(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "NIST Security Category");
        // The client says it: KMIP 3.0, 4.39 lets a server that was not told
        // have none.
        CreateKeyPairResponse pair = s.go("Create Key Pair", new CreateKeyPairRequest()
            .commonAttributes(
                new Attributes().addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.ML_DSA_65))
            .privateKeyAttributes(new Attributes().addName(s.name()).addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, SIGN)
                .addInteger(Tag.NIST_SECURITY_CATEGORY, 3))
            .publicKeyAttributes(new Attributes().addName(s.name()).addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, VERIFY)));
        s.track(pair.publicKeyUniqueIdentifier());
        s.track(pair.privateKeyUniqueIdentifier());
        Item found = Kit.attribute(s, Kit.text(pair.privateKeyUniqueIdentifier()), Tag.NIST_SECURITY_CATEGORY);
        Integer category = found == null ? null : found.integerValue();
        Session.ensure(category != null && category == 3, () -> "Get Attributes returns "
            + (category == null ? "None" : "Some(NistSecurityCategory(" + category + "))") + ", not the category 3");
    }

    private static void attributes(Session s) {
        // [attributes/object-class]
        // A key made without an Object Class is of the class User.
        // KMIP: Object Class (4.40 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="ObjectClass"/>
        //   </RequestPayload>
        s.check(Area.ATTRIBUTE, "Object Class", "User, for a key created without it",
            "Create (AES-256); Get Attributes (Object Class)", Versions::objectClass);
        // [attributes/encrypt-counter]
        // The count is 0 for a new key, and goes up by one with each Encrypt.
        // KMIP: Encrypt Counter (4.13.3 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="EncryptCounter"/>
        //   </RequestPayload>
        s.check(Area.ATTRIBUTE, "Encrypt Counter", "goes up with each Encrypt",
            "Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get Attributes "
                + "(Encrypt Counter) before and after each: 0, 1, 2",
            Versions::encryptCounter);
        // [attributes/decrypt-counter]
        // The count is 0 for a key that decrypted nothing.
        // KMIP: Decrypt Counter (4.13.2 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="DecryptCounter"/>
        //   </RequestPayload>
        s.check(Area.ATTRIBUTE, "Decrypt Counter", "0 for a key never used",
            "Create (AES-256); Get Attributes (Decrypt Counter)", Versions::decryptCounter);
        // [attributes/sign-counter]
        // The count is 0 for a new key, and 1 after a Sign.
        // KMIP: Sign Counter (4.13.4 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="SignCounter"/>
        //   </RequestPayload>
        s.check(Area.ATTRIBUTE, "Sign Counter", "goes up with each Sign",
            "Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter) before and after: 0, 1",
            Versions::signCounter);
        // [attributes/signature-verify-counter]
        // The count is 0 for a new key, and 1 after a Signature Verify.
        // KMIP: Signature Verify Counter (4.13.5 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="SignatureVerifyCounter"/>
        //   </RequestPayload>
        s.check(Area.ATTRIBUTE, "Signature Verify Counter", "goes up with each Signature Verify",
            "Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once (Valid); Get Attributes (Signature "
                + "Verify Counter) before and after: 0, 1",
            Versions::signatureVerifyCounter);
        // [attributes/certify-counter]
        // The count is 0 for a key that certified nothing.
        // KMIP: Certify Counter (4.13.1 in 3.0).
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="CertifyCounter"/>
        //   </RequestPayload>
        s.check(Area.ATTRIBUTE, "Certify Counter", "0 for a key never used",
            "Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the public key",
            Versions::certifyCounter);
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
        s.check(Area.ATTRIBUTE, "NIST Security Category", "3, for ML-DSA-65",
            "Create Key Pair (ML-DSA-65, NIST Security Category 3 for the private key); Get Attributes (NIST "
                + "Security Category) of the private key",
            Versions::nistSecurityCategory);
    }

    // ---- KMIP 3.0: key encapsulation and post-quantum keys

    /**
     * A way of encapsulating a key: {@code bits} 0 leaves Cryptographic Length
     * out; {@code length} is the bytes sent to the peer, which each mechanism
     * fixes: FIPS 203, table 3, and the RSA modulus (SP 800-56B, 7.2.1.2).
     */
    private record Mechanism(String variant, int algorithm, int bits, int kem, int length) {}

    private static final List<Mechanism> MECHANISMS = List.of(
        new Mechanism("ML-KEM-768", CryptographicAlgorithm.ML_KEM_768, 0, KemAlgorithm.MLKEM, 1088),
        new Mechanism("RSA-2048, RSASVE", CryptographicAlgorithm.RSA, 2048, KemAlgorithm.RSASVE, 256));

    /**
     * What the private and the public key of an encapsulation are for. KMIP
     * has no usage of its own for it; these are those of agreeing on a key.
     */
    static final int KEM_PRIVATE_USAGE = CryptographicUsageMask.UNWRAP_KEY | CryptographicUsageMask.DECRYPT;
    static final int KEM_PUBLIC_USAGE = CryptographicUsageMask.WRAP_KEY | CryptographicUsageMask.ENCRYPT;

    /** Create Key Pair and Activate, for key encapsulation. */
    private static Kit.Pair kemPair(Session s, int algorithm, int bits) throws Fail {
        return Kit.keyPair(s, algorithm, bits, 0, KEM_PRIVATE_USAGE, KEM_PUBLIC_USAGE);
    }

    /**
     * The secret an encapsulation made: 32 bytes for ML-KEM (FIPS 203); what
     * RSASVE gives, KMIP does not say how long.
     */
    private static byte[] sharedSecret(Session s, String id, int kem) throws Fail {
        byte[] secret = Kit.bytesOf(s, id, ObjectType.SECRET_DATA);
        Session.ensure(kem == KemAlgorithm.MLKEM ? secret.length == 32 : secret.length > 0,
            () -> "a secret of " + secret.length + " bytes");
        return secret;
    }

    private static Item kemParameters(int kem) {
        return new Kit.Parameters().kem(kem).item();
    }

    /** The new secret Encapsulate made and what is sent to the peer. */
    private record Encapsulated(String secret, byte[] data) {}

    /** Encapsulate, with the public key {@code id}. */
    private static Encapsulated encapsulate(Session s, String id, int kem) throws Fail {
        EncapsulateResponse answer = s.go("Encapsulate",
            new EncapsulateRequest().uniqueIdentifier(id).cryptographicParameters(kemParameters(kem)));
        s.track(answer.uniqueIdentifier());
        byte[] data = answer.data();
        return new Encapsulated(Kit.text(answer.uniqueIdentifier()), data != null ? data : new byte[0]);
    }

    private static void encapsulateNew(Session s, Mechanism how) throws Fail {
        since(s, KmipVersion.V3_0, "Encapsulate");
        Kit.Pair pair = kemPair(s, how.algorithm(), how.bits());
        Encapsulated made = encapsulate(s, pair.publicId(), how.kem());
        s.note(made.data().length + " bytes encapsulated");
        Session.ensure(made.data().length == how.length(),
            () -> made.data().length + " bytes of Data, expected " + how.length());
        sharedSecret(s, made.secret(), how.kem());
    }

    private static void decapsulateSame(Session s, Mechanism how) throws Fail {
        since(s, KmipVersion.V3_0, "Decapsulate");
        decapsulates(s, kemPair(s, how.algorithm(), how.bits()), how.kem());
    }

    /** Encapsulate and Decapsulate with the keys of a pair: the same secret. */
    private static void decapsulates(Session s, Kit.Pair pair, int kem) throws Fail {
        Encapsulated made = encapsulate(s, pair.publicId(), kem);
        String received = Kit.text(s.go("Decapsulate", new DecapsulateRequest().uniqueIdentifier(pair.privateId())
            .data(made.data()).cryptographicParameters(kemParameters(kem))).uniqueIdentifier());
        s.track(received);
        Session.ensure(!made.secret().equals(received), "Decapsulate answers with the object Encapsulate made");
        byte[] sent = sharedSecret(s, made.secret(), kem);
        Session.ensure(Arrays.equals(sent, sharedSecret(s, received, kem)),
            "Decapsulate recovers another secret than Encapsulate made");
    }

    /**
     * A key of a post-quantum pair in a format of KMIP 3.0. {@code length} is
     * that of its public key, and {@code seed} of its seed (FIPS 203 and 204).
     */
    private record Format(String family, String name, int algorithm, int length, int seed, boolean isPrivate, int format,
                          String title) {
        /** The key of a new pair, as the server gives it. */
        void made(Session s) throws Fail {
            since(s, KmipVersion.V3_0, name);
            Kit.Pair pair = family.equals("ML-KEM") ? kemPair(s, algorithm, 0)
                : Kit.keyPair(s, algorithm, 0, 0, SIGN, VERIFY);
            Item block = Kit.getBlock(s, isPrivate ? pair.privateId() : pair.publicId(), format);
            expected(block);
            isThatKey(block);
        }

        /**
         * Whether a key block has a key of this kind: the <em>Seed</em> or the
         * <em>Key</em> of a <em>Seed Private Key</em>, a PrivateKeyInfo of the
         * algorithm, or its SubjectPublicKeyInfo.
         */
        private void isThatKey(Item block) throws Fail {
            if (format == KeyFormatType.SEED_PRIVATE_KEY) {
                Item material = Kit.keyMaterial(block);
                byte[] seedOf = Kit.childBytes(material, Tag.SEED);
                byte[] key = Kit.childBytes(material, Tag.KEY);
                Session.ensure(seedOf != null ? seedOf.length == seed : key != null && key.length > 0,
                    "the Seed Private Key has neither a Seed as long as the standard says nor a Key");
                return;
            }
            byte[] der = Kit.blockBytes(block);
            byte[] start = Algorithms.spkiStart(algorithm);
            if (!isPrivate) {
                Session.ensure(der.length == start.length + length
                    && Arrays.equals(Arrays.copyOf(der, start.length), start),
                    "it is not a SubjectPublicKeyInfo of the algorithm");
                return;
            }
            // SEQUENCE, its length, the version, and the same AlgorithmIdentifier as in the public key.
            byte[] identifier = Arrays.copyOfRange(start, 4, 17);
            boolean found = false;
            for (int at = 0; at < 16 && at + identifier.length <= der.length; at++) {
                found |= Arrays.equals(Arrays.copyOfRange(der, at, at + identifier.length), identifier);
            }
            Session.ensure(der.length > 0 && der[0] == 0x30 && found, "it is not a PrivateKeyInfo of the algorithm");
        }

        void registered(Session s) throws Fail {
            since(s, KmipVersion.V3_0, name);
            KnownKey known = KnownKey.read(name, algorithm, seed);
            String id = known.register(s, format, isPrivate);
            Item block;
            try {
                block = Kit.getBlock(s, id, format);
            } catch (Fail f) {
                // What a server may do, and says nothing of the format: that it
                // read the key is told by using it.
                if (!isPrivate || !f.refusalReason().equals("Not Extractable")) {
                    throw f;
                }
                known.used(s, id);
                s.note("the key does not leave the server: proved by its use");
                return;
            }
            expected(block);
            Session.ensure(known.is(block, isPrivate), "Get returned another key than the one registered");
        }

        /** Fails unless the key block has the format asked. */
        private void expected(Item block) throws Fail {
            int came = Kit.childEnumeration(block, Tag.KEY_FORMAT_TYPE);
            Session.ensure(came == format, () -> "the key came as " + Kit.enumName(Tag.KEY_FORMAT_TYPE, came));
        }
    }

    /**
     * A key pair that everybody has, for Register
     * (verifications/fixtures/post-quantum/README.md): the private key in PKCS#8, with
     * the seed and the key, and its SubjectPublicKeyInfo.
     */
    private record KnownKey(int algorithm, byte[] seed, byte[] key, byte[] privateDer, byte[] publicDer) {
        /** The bytes of a SubjectPublicKeyInfo of these before the key. */
        private static final int PUBLIC_HEADER = 22;

        static KnownKey read(String name, int algorithm, int seed) throws Fail {
            String file = "/" + name.toLowerCase(Locale.ROOT);
            try (InputStream ofPrivate = Versions.class.getResourceAsStream(file + ".key.der");
                    InputStream ofPublic = Versions.class.getResourceAsStream(file + ".pub.der")) {
                byte[] der = ofPrivate.readAllBytes();
                return new KnownKey(algorithm, Arrays.copyOfRange(der, 30, 30 + seed),
                    Arrays.copyOfRange(der, 30 + seed + 4, der.length), der, ofPublic.readAllBytes());
            } catch (IOException e) {
                throw Envelopes.ofTheDisk(e);
            }
        }

        /** The sizes of FIPS 203 and 204. */
        private int bits(boolean isPrivate) {
            return 8 * (isPrivate ? key.length : publicDer.length - PUBLIC_HEADER);
        }

        private Item block(int format, boolean isPrivate) {
            if (format == KeyFormatType.SEED_PRIVATE_KEY) {
                // KMIP 3.0, 3.4: with both, more servers take it.
                return Kit.makeTransparentBlock(format, Item.structure(Tag.KEY_MATERIAL, Item.bytes(Tag.SEED, seed),
                    Item.bytes(Tag.KEY, key)), algorithm, bits(isPrivate));
            }
            byte[] der = isPrivate ? privateDer : format == KeyFormatType.RAW
                ? Arrays.copyOfRange(publicDer, PUBLIC_HEADER, publicDer.length) : publicDer;
            return Kit.makeKeyBlock(format, der, algorithm, bits(isPrivate));
        }

        /**
         * Whether what came back is this key: a server may write it in another
         * of the ways its format has, with the seed, the key or both.
         */
        boolean is(Item block, boolean isPrivate) {
            Item material = Kit.keyMaterial(block);
            if (material == null) {
                return false;
            }
            if (material.type() == ItemType.BYTE_STRING) {
                byte[] der = material.bytesValue();
                return isPrivate ? has(der, seed) || has(der, key) : Arrays.equals(der, publicDer);
            }
            byte[] itsSeed = Kit.childBytes(material, Tag.SEED);
            byte[] itsKey = Kit.childBytes(material, Tag.KEY);
            return Kit.childEnumeration(block, Tag.KEY_FORMAT_TYPE) == KeyFormatType.SEED_PRIVATE_KEY
                && (itsSeed == null || Arrays.equals(itsSeed, seed)) && (itsKey == null || Arrays.equals(itsKey, key));
        }

        private boolean isKem() {
            return algorithm == CryptographicAlgorithm.ML_KEM_768;
        }

        /** Registers one key of the pair, for what it is for. */
        String register(Session s, int format, boolean isPrivate) throws Fail {
            int usage = isKem() ? isPrivate ? KEM_PRIVATE_USAGE : KEM_PUBLIC_USAGE : isPrivate ? SIGN : VERIFY;
            return Kit.register(s, Kit.makeKey(isPrivate ? Tag.PRIVATE_KEY : Tag.PUBLIC_KEY, block(format, isPrivate)),
                Kit.keyAttributes(algorithm, bits(isPrivate), usage));
        }

        /**
         * Uses a registered private key of the pair with its public key, which
         * is registered apart: only the right one fits.
         */
        void used(Session s, String privateId) throws Fail {
            String publicId;
            try {
                publicId = register(s, KeyFormatType.X_509, false);
            } catch (Fail f) {
                if (!f.wasRefused()) {
                    throw f;
                }
                publicId = register(s, KeyFormatType.RAW, false);
            }
            Kit.activate(s, privateId);
            Kit.activate(s, publicId);
            Kit.Pair pair = new Kit.Pair(privateId, publicId);
            if (isKem()) {
                decapsulates(s, pair, KemAlgorithm.MLKEM);
            } else {
                Algorithms.serverSignature(s, pair, null, false);
            }
        }
    }

    /** Whether {@code part} is somewhere in {@code bytes}. */
    private static boolean has(byte[] bytes, byte[] part) {
        for (int at = 0; at + part.length <= bytes.length; at++) {
            if (Arrays.equals(bytes, at, at + part.length, part, 0, part.length)) {
                return true;
            }
        }
        return false;
    }

    private static List<Format> formatsOf(String family, String name, int algorithm, int length, int seed) {
        return List.of(
            new Format(family, name, algorithm, length, seed, true, KeyFormatType.SEED_PRIVATE_KEY, "Seed Private Key"),
            new Format(family, name, algorithm, length, seed, true, KeyFormatType.PKCS_8, "PKCS#8"),
            new Format(family, name, algorithm, length, seed, false, KeyFormatType.X_509, "X.509"));
    }

    /**
     * The keys of a post-quantum pair in the formats of KMIP 3.0: as the server
     * gives those it made, and one it is given.
     */
    private static void postQuantumFormats(Session s) {
        List<Format> formats =
            new ArrayList<>(formatsOf("ML-KEM", "ML-KEM-768", CryptographicAlgorithm.ML_KEM_768, 1184, 64));
        formats.addAll(formatsOf("ML-DSA", "ML-DSA-65", CryptographicAlgorithm.ML_DSA_65, 1952, 32));
        for (Format format : formats) {
            String row = format.family() + (format.isPrivate() ? " Private" : " Public") + " Key: " + format.title();
            String of = format.isPrivate() ? "private" : "public";
            String otherwise = !format.isPrivate() ? "" : "; if it does not leave the server, "
                + (format.family().equals("ML-KEM") ? "Encapsulate with its public key and Decapsulate with it"
                    : "Sign with it and Signature Verify with its public key");
            // [key-formats/post-quantum/generated]
            // Get gives a key of a pair that the server made in that format, and its bytes are
            // those of a key of that algorithm.
            // It makes 6 checks: ML-KEM Private Key: Seed Private Key | ML-KEM Private Key: PKCS#8
            // | ML-KEM Public Key: X.509 | ML-DSA Private Key: Seed Private Key | and more.
            // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and
            // 2.1, 4.29 in 3.0).
            // It sends, in KMIP 3.0, for ML-DSA Private Key: Seed Private Key (in the others change
            // KeyFormatType):
            //   <Operation type="Enumeration" value="Get"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
            //     <KeyFormatType type="Enumeration" value="SeedPrivateKey"/>
            //   </RequestPayload>
            s.check(Area.KEY_FORMAT, row, "generated by the server", "Create Key Pair (" + format.name()
                + "); Get the " + of + " key (Key Format Type: " + format.title() + ")", format::made);
            // [key-formats/post-quantum/registered]
            // The server takes a key made elsewhere in that format, and gives it back the same, or
            // uses it as that key if it does not let it out.
            // It makes 6 checks: ML-KEM Private Key: Seed Private Key | ML-KEM Private Key: PKCS#8
            // | ML-KEM Public Key: X.509 | ML-DSA Private Key: Seed Private Key | and more.
            // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26
            // in 2.0 and 2.1, 4.29 in 3.0).
            // It sends, in KMIP 3.0, for ML-KEM Private Key: Seed Private Key (in the others change
            // CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, Key,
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
            s.check(Area.KEY_FORMAT, row, "registered", "Register (a " + of + " key of " + format.name() + ", "
                + format.title() + "); Get (the same)" + otherwise, format::registered);
        }
    }

    private static Item withContext(String context) {
        return new Kit.Parameters().algorithm(CryptographicAlgorithm.ML_DSA_65).contextString(Kit.text(context))
            .item();
    }

    private static void contextString(Session s) throws Fail {
        since(s, KmipVersion.V3_0, "Context String");
        Kit.Pair pair = Kit.keyPair(s, CryptographicAlgorithm.ML_DSA_65, 0, 0, SIGN, VERIFY);
        byte[] data = Kit.bytes(45, 32);
        byte[] signature = sign(s, pair.privateId(), data, withContext("kmipkit"));
        Supplier<SignatureVerifyRequest> verify = () -> new SignatureVerifyRequest()
            .uniqueIdentifier(pair.publicId()).data(data).signatureData(signature);
        int same = s.go("Signature Verify", verify.get().cryptographicParameters(withContext("kmipkit")))
            .validityIndicator();
        Session.ensure(same == ValidityIndicator.VALID,
            () -> "the signature is " + Operations.maybeEnum(Tag.VALIDITY_INDICATOR, same));
        String what = "Signature Verify (another Context String)";
        Operations.expectInvalid(s, what,
            () -> s.go(what, verify.get().cryptographicParameters(withContext("another"))).validityIndicator());
    }

    private static void encapsulation(Session s) {
        for (Mechanism how : MECHANISMS) {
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
            s.check(Area.OPERATION, "Encapsulate", how.variant(),
                "Create Key Pair (" + how.variant() + "); Activate; Encapsulate with the public key ("
                    + how.length() + " bytes of Data); Get the new Secret Data",
                x -> encapsulateNew(x, how));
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
            s.check(Area.OPERATION, "Decapsulate", how.variant(),
                "Create Key Pair (" + how.variant() + "); Activate; Encapsulate; Decapsulate with the private key; "
                    + "Get both Secret Data, which must be two objects with the same secret",
                x -> decapsulateSame(x, how));
        }
        postQuantumFormats(s);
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
        s.check(Area.SIGNATURE, "ML-DSA-65", "with a Context String",
            "Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the same Context "
                + "String (valid), then with another",
            Versions::contextString);
    }
}
