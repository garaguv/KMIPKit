package io.github.kmipkit.verify.checks;

import io.github.kmipkit.AddAttributeRequest;
import io.github.kmipkit.AdjustAttributeRequest;
import io.github.kmipkit.ArchiveRequest;
import io.github.kmipkit.Attributes;
import io.github.kmipkit.CancelRequest;
import io.github.kmipkit.CertifyRequest;
import io.github.kmipkit.CheckRequest;
import io.github.kmipkit.CheckResponse;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.CreateSplitKeyRequest;
import io.github.kmipkit.DeactivateRequest;
import io.github.kmipkit.DecryptRequest;
import io.github.kmipkit.DecryptResponse;
import io.github.kmipkit.DelegatedLoginRequest;
import io.github.kmipkit.DeleteAttributeRequest;
import io.github.kmipkit.DeriveKeyRequest;
import io.github.kmipkit.DestroyRequest;
import io.github.kmipkit.DiscoverVersionsRequest;
import io.github.kmipkit.DiscoverVersionsResponse;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.ExportRequest;
import io.github.kmipkit.ExportResponse;
import io.github.kmipkit.GetAttributeListRequest;
import io.github.kmipkit.GetAttributeListResponse;
import io.github.kmipkit.GetConstraintsRequest;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.GetUsageAllocationRequest;
import io.github.kmipkit.HashRequest;
import io.github.kmipkit.HashResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.ImportRequest;
import io.github.kmipkit.InteropRequest;
import io.github.kmipkit.Item;
import io.github.kmipkit.JoinSplitKeyRequest;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.LocateRequest;
import io.github.kmipkit.LocateResponse;
import io.github.kmipkit.LogRequest;
import io.github.kmipkit.LoginRequest;
import io.github.kmipkit.LogoutRequest;
import io.github.kmipkit.MacRequest;
import io.github.kmipkit.MacResponse;
import io.github.kmipkit.MacVerifyRequest;
import io.github.kmipkit.MacVerifyResponse;
import io.github.kmipkit.ModifyAttributeRequest;
import io.github.kmipkit.NotifyRequest;
import io.github.kmipkit.ObtainLeaseRequest;
import io.github.kmipkit.OperationData;
import io.github.kmipkit.PingRequest;
import io.github.kmipkit.Pkcs11Request;
import io.github.kmipkit.PollRequest;
import io.github.kmipkit.ProcessRequest;
import io.github.kmipkit.PutRequest;
import io.github.kmipkit.QueryAsynchronousRequestsRequest;
import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.QueryResponse;
import io.github.kmipkit.ReCertifyRequest;
import io.github.kmipkit.ReKeyKeyPairRequest;
import io.github.kmipkit.ReKeyKeyPairResponse;
import io.github.kmipkit.ReKeyRequest;
import io.github.kmipkit.RecoverRequest;
import io.github.kmipkit.RevokeRequest;
import io.github.kmipkit.RngRetrieveRequest;
import io.github.kmipkit.RngRetrieveResponse;
import io.github.kmipkit.RngSeedRequest;
import io.github.kmipkit.RngSeedResponse;
import io.github.kmipkit.SetAttributeRequest;
import io.github.kmipkit.SetConstraintsRequest;
import io.github.kmipkit.SetDefaultsRequest;
import io.github.kmipkit.SetEndpointRoleRequest;
import io.github.kmipkit.SignRequest;
import io.github.kmipkit.SignResponse;
import io.github.kmipkit.SignatureVerifyRequest;
import io.github.kmipkit.SignatureVerifyResponse;
import io.github.kmipkit.ValidateRequest;
import io.github.kmipkit.ValidateResponse;
import io.github.kmipkit.VendorAttributeName;
import io.github.kmipkit.spec.AdjustmentType;
import io.github.kmipkit.spec.AlternativeNameType;
import io.github.kmipkit.spec.CertificateRequestType;
import io.github.kmipkit.spec.CertificateType;
import io.github.kmipkit.spec.CredentialType;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.DerivationMethod;
import io.github.kmipkit.spec.EndpointRole;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.InteropFunction;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.LinkType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.PaddingMethod;
import io.github.kmipkit.spec.PutFunction;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.SecretDataType;
import io.github.kmipkit.spec.SplitKeyMethod;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.UsageLimitsUnit;
import io.github.kmipkit.spec.ValidityIndicator;
import io.github.kmipkit.vendors.Cosmian;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Ec;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Local;
import io.github.kmipkit.verify.Reach;
import io.github.kmipkit.verify.Session;
import io.github.kmipkit.verify.Settings;
import io.github.kmipkit.verify.Way;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/**
 * One or more checks for every operation of KMIP 2.0 and 2.1, the ones the
 * server says it does not support included. Those KMIP 3.0 adds are in
 * {@link Versions}.
 *
 * <p>The counterpart of verifications/rust/src/checks/operations.rs (and of
 * verifications/c/checks_operations.c, whose report text this one matches):
 * the same checks, in the same order, with the same rows, variants and texts.
 * The steps other files of checks need are here, as in Rust.
 */
public final class Operations {
    private Operations() {}

    private static final Area OP = Area.OPERATION;

    public static void run(Session s) {
        discovery(s);
        lifeCycle(s);
        storing(s);
        attributes(s);
        cryptography(s);
        keyDerivationAndRotation(s);
        certificates(s);
        splitKeys(s);
        sessions(s);
        unsupported(s);
    }

    // ---- What the checks of this file share

    /** A list of texts as Rust prints one for debugging: ["a", "b"]. */
    static String quoted(List<String> list) {
        List<String> parts = new ArrayList<>();
        for (String text : list) {
            parts.add("\"" + text + "\"");
        }
        return "[" + String.join(", ", parts) + "]";
    }

    /** The identifiers of a response as the Rust verifier prints them: [Id("a"), Id("b")]. */
    static String idsLine(List<Id> ids) {
        List<String> parts = new ArrayList<>();
        for (Id id : ids) {
            parts.add("Id(\"" + (id.text() != null ? id.text() : "") + "\")");
        }
        return "[" + String.join(", ", parts) + "]";
    }

    /** A list of a response that may be absent: empty then. */
    static <T> List<T> listOf(List<T> list) {
        return list != null ? list : List.of();
    }

    /** Whether the identifiers are this one and no other. */
    static boolean onlyId(List<Id> ids, String id) {
        return ids.size() == 1 && id.equals(ids.get(0).text());
    }

    /** An item that may be absent, as Rust prints an Option: Some(...) or None. */
    private static String maybeLine(Item item) {
        return item == null ? "None" : "Some(" + Kit.itemLine(item) + ")";
    }

    /** An enumeration value that may be absent (0), the same way. */
    static String maybeEnum(int tag, int value) {
        return value == 0 ? "None" : "Some(" + Kit.enumName(tag, value) + ")";
    }

    /** Whether the items are this one and no other. */
    private static boolean onlyItem(List<Item> items, Item item) {
        return items.size() == 1 && Kit.itemEqual(items.get(0), item);
    }

    /** Lower-case hexadecimal; nothing for absent bytes. */
    private static String hex(byte[] bytes) {
        return bytes == null ? "" : Kit.hex(bytes);
    }

    private static int length(byte[] bytes) {
        return bytes == null ? 0 : bytes.length;
    }

    /** What a refusal the check expected is: rethrown if the failure was not a refusal. */
    static String refusal(Fail f) throws Fail {
        if (!f.wasRefused()) {
            throw f;
        }
        return f.refusalReason();
    }

    /** The parameters of AES in GCM. */
    static Item gcm() {
        return Kit.mode(CryptographicAlgorithm.AES, io.github.kmipkit.spec.BlockCipherMode.GCM, 0);
    }

    /**
     * AES-GCM with an IV the server chooses: some servers refuse to choose the
     * parameters, or the IV, without being asked.
     */
    static Item gcmRandomIv() {
        return new Kit.Parameters().mode(io.github.kmipkit.spec.BlockCipherMode.GCM)
            .algorithm(CryptographicAlgorithm.AES).randomIv(true).tagLength(16).item();
    }

    /**
     * Create: an AES key that Encrypts and Decrypts, with {@code name} (null:
     * none) and one more attribute (null: none). The attributes go in the
     * order the Rust verifier sends them.
     */
    static String createAes(Session s, int bits, String name, Item extra) throws Fail {
        Attributes attributes = new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, bits);
        if (name != null) {
            attributes.addName(name);
        }
        attributes.addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, Kit.CIPHER_USAGE);
        if (extra != null) {
            attributes.addItem(extra);
        }
        Id id = s.go("Create", new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes))
            .uniqueIdentifier();
        s.track(id);
        return Kit.text(id);
    }

    /** Query with these functions. */
    static QueryResponse query(Session s, String step, Integer... functions) throws Fail {
        return s.go(step, new QueryRequest().queryFunctions(List.of(functions)));
    }

    // ---- Discover Versions, Query, Ping, Log

    private static int integerOf(Item parent, int tag) {
        Item child = parent != null ? parent.child(tag) : null;
        Integer value = child != null ? child.integerValue() : null;
        return value != null ? value : 0;
    }

    /** "2.1" for a Protocol Version structure. */
    private static String protocolVersionLabel(Item version) {
        return integerOf(version, Tag.PROTOCOL_VERSION_MAJOR) + "." + integerOf(version, Tag.PROTOCOL_VERSION_MINOR);
    }

    private static void discoverWithoutList(Session s) throws Fail {
        DiscoverVersionsResponse answer = s.go("Discover Versions", new DiscoverVersionsRequest());
        String version = s.version().toString();
        List<String> listed = new ArrayList<>();
        for (Item item : listOf(answer.protocolVersions())) {
            listed.add(protocolVersionLabel(item));
        }
        s.note("versions: " + String.join(", ", listed));
        Session.ensure(listed.contains(version), () -> version + " is not among " + quoted(listed));
    }

    /** A version as Rust prints a pair: (2, 1). */
    private static String versionPair(int major, int minor) {
        return "(" + major + ", " + minor + ")";
    }

    /** The versions of an answer to Discover Versions, as pairs. */
    private static List<String> versionPairs(DiscoverVersionsResponse answer) {
        List<String> pairs = new ArrayList<>();
        for (Item version : listOf(answer.protocolVersions())) {
            pairs.add(versionPair(integerOf(version, Tag.PROTOCOL_VERSION_MAJOR),
                integerOf(version, Tag.PROTOCOL_VERSION_MINOR)));
        }
        return pairs;
    }

    private static void discoverWithList(Session s) throws Fail {
        // Every version the library speaks, the newest first.
        KmipVersion[] all = KmipVersion.values();
        List<Item> versions = new ArrayList<>();
        for (int i = all.length - 1; i >= 0; i--) {
            versions.add(Item.structure(Tag.PROTOCOL_VERSION,
                Item.integer(Tag.PROTOCOL_VERSION_MAJOR, all[i].major()),
                Item.integer(Tag.PROTOCOL_VERSION_MINOR, all[i].minor())));
        }
        DiscoverVersionsResponse answer =
            s.go("Discover Versions", new DiscoverVersionsRequest().protocolVersions(versions));
        List<String> listed = versionPairs(answer);
        // Those of the list the server also says it has without one.
        List<String> shared = new ArrayList<>(
            versionPairs(s.go("Discover Versions", new DiscoverVersionsRequest())));
        shared.removeIf(pair -> Arrays.stream(all).noneMatch(v -> versionPair(v.major(), v.minor()).equals(pair)));
        Session.ensure(!listed.isEmpty() && listed.equals(shared),
            () -> "the server answered " + listed + ", expected the versions shared: " + shared);
    }

    private static void queryMain(Session s) throws Fail {
        QueryResponse answer = query(s, "Query", QueryFunction.QUERY_OPERATIONS, QueryFunction.QUERY_OBJECTS,
            QueryFunction.QUERY_SERVER_INFORMATION);
        List<String> names = new ArrayList<>();
        for (int operation : listOf(answer.operations())) {
            names.add(Kit.enumName(Tag.OPERATION, operation));
        }
        s.note("operations: " + String.join(", ", names));
        names.clear();
        for (int type : listOf(answer.objectTypes())) {
            names.add(Kit.enumName(Tag.OBJECT_TYPE, type));
        }
        s.note("object types: " + String.join(", ", names));
        if (answer.vendorIdentification() != null) {
            s.note("vendor: Some(\"" + answer.vendorIdentification() + "\")");
        } else {
            s.note("vendor: None");
        }
        Session.ensure(!listOf(answer.operations()).isEmpty(), "no operations");
        Session.ensure(!listOf(answer.objectTypes()).isEmpty(), "no object types");
        Session.ensure(answer.serverInformation() != null, "no Server Information");
    }

    /** One of the other things Query can be asked, and the base object its answer carries (null: none of the catalogue). */
    private record QueryAsked(int function, String label, String baseObject) {}

    private static final List<QueryAsked> OTHER_QUERIES = List.of(
        new QueryAsked(QueryFunction.QUERY_APPLICATION_NAMESPACES, "Query Application Namespaces", null),
        new QueryAsked(QueryFunction.QUERY_EXTENSION_LIST, "Query Extension List", "Extension Information"),
        new QueryAsked(QueryFunction.QUERY_EXTENSION_MAP, "Query Extension Map", "Extension Information"),
        new QueryAsked(QueryFunction.QUERY_ATTESTATION_TYPES, "Query Attestation Types", null),
        new QueryAsked(QueryFunction.QUERY_RNGS, "Query RNGs", "RNG Parameters"),
        new QueryAsked(QueryFunction.QUERY_VALIDATIONS, "Query Validations", "Validation Information"),
        new QueryAsked(QueryFunction.QUERY_PROFILES, "Query Profiles", "Profile Information"),
        new QueryAsked(QueryFunction.QUERY_CAPABILITIES, "Query Capabilities", "Capability Information"),
        new QueryAsked(QueryFunction.QUERY_CLIENT_REGISTRATION_METHODS, "Query Client Registration Methods", null),
        new QueryAsked(QueryFunction.QUERY_DEFAULTS_INFORMATION, "Query Defaults Information", null),
        new QueryAsked(QueryFunction.QUERY_STORAGE_PROTECTION_MASKS, "Query Storage Protection Masks", null));

    private static void queryBaseObject(Session s, QueryAsked asked) throws Fail {
        QueryResponse answer = query(s, "Query", asked.function());
        List<Item> carried = switch (asked.function()) {
            case QueryFunction.QUERY_EXTENSION_LIST, QueryFunction.QUERY_EXTENSION_MAP -> answer.extensionInformation();
            case QueryFunction.QUERY_RNGS -> answer.rngParameters();
            case QueryFunction.QUERY_VALIDATIONS -> answer.validationInformation();
            case QueryFunction.QUERY_PROFILES -> answer.profileInformation();
            default -> answer.capabilityInformation();
        };
        if (listOf(carried).isEmpty()) {
            // It has none to tell of, which is an answer.
            throw Fail.notRun("the server offers no " + asked.baseObject());
        }
    }

    private static void discovery(Session s) {
        s.check(OP, "Discover Versions", "without a list", "Discover Versions with no Protocol Version",
            Operations::discoverWithoutList);
        s.check(OP, "Discover Versions", "with the client's list",
            "Discover Versions with Protocol Version 3.0, 2.1, 2.0", Operations::discoverWithList);

        s.check(OP, "Query", "operations, objects, server information",
            "Query with Query Operations, Query Objects, Query Server Information", Operations::queryMain);
        s.also(Area.BASE_OBJECT, "Server Information");

        for (QueryAsked asked : OTHER_QUERIES) {
            String sent = "Query with " + asked.label();
            // The operation works when the server answers; the base object
            // counts as supported only if the answer carries it.
            s.check(OP, "Query", asked.label(), sent, x -> query(x, "Query", asked.function()));
            if (asked.baseObject() != null) {
                s.check(Area.BASE_OBJECT, asked.baseObject(), "returned by " + asked.label(), sent,
                    x -> queryBaseObject(x, asked));
            }
        }

        s.check(OP, "Ping", "plain", "Ping", x -> x.go("Ping", new PingRequest()));
        s.check(OP, "Log", "a message", "Log with a Log Message",
            x -> x.go("Log", new LogRequest().logMessage("kmipkit-interop: a line for the server's log")));
    }

    // ---- Create, Activate, Revoke, Destroy, Locate, Check

    private static void createAes256(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        byte[] key = Kit.getBytes(s, id);
        Session.ensure(key.length == 32, () -> "the key has " + key.length + " bytes");
        Kit.expectState(s, id, State.PRE_ACTIVE);
    }

    /** Get of a key that was revoked with {@code reason}. */
    private static void getRevoked(Session s, int reason, int state) throws Fail {
        String id = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        if (state == State.DEACTIVATED && s.version().compareTo(KmipVersion.V3_0) >= 0) {
            s.go("Deactivate", new DeactivateRequest().uniqueIdentifier(id));
        } else {
            Kit.revoke(s, id, reason);
        }
        Kit.expectState(s, id, state);
        byte[] key = Kit.getBytes(s, id);
        Session.ensure(key.length == 32, () -> "the key has " + key.length + " bytes");
    }

    private static void activatePreActive(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        Kit.activate(s, id);
        Kit.expectState(s, id, State.ACTIVE);
    }

    private static void revokeCessation(Session s) throws Fail {
        String id = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        Kit.revoke(s, id, RevocationReasonCode.CESSATION_OF_OPERATION);
        // KMIP 3.0 (6.1.51): Compromised, whatever the reason is.
        Kit.expectState(s, id,
            s.version().compareTo(KmipVersion.V3_0) >= 0 ? State.COMPROMISED : State.DEACTIVATED);
    }

    private static void revokeCompromiseDate(Session s) throws Fail {
        String id = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        // The reason alone, with no message.
        Item reason = Item.structure(Tag.REVOCATION_REASON,
            Item.enumeration(Tag.REVOCATION_REASON_CODE, RevocationReasonCode.KEY_COMPROMISE));
        s.go("Revoke", new RevokeRequest().uniqueIdentifier(id).revocationReason(reason)
            .compromiseOccurrenceDate(1700000000L));
        Kit.expectState(s, id, State.COMPROMISED);
    }

    private static void destroy(Session s, String id) throws Fail {
        s.go("Destroy", new DestroyRequest().uniqueIdentifier(id));
    }

    private static void destroyPreActive(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        // Without this, a server that refuses every Get would pass.
        Kit.getBytes(s, id);
        destroy(s, id);
        boolean got;
        try {
            Kit.get(s, id);
            got = true;
        } catch (Fail f) {
            s.note("Get after Destroy: " + refusal(f));
            got = false;
        }
        if (got) {
            throw Fail.wrong("Get returns the key after Destroy");
        }
        int state;
        try {
            state = Kit.state(s, id);
        } catch (Fail f) {
            // A server may forget a destroyed object altogether.
            s.note("Get Attributes after Destroy: " + refusal(f));
            return;
        }
        Session.ensure(state == State.DESTROYED,
            () -> "the State after Destroy is " + Kit.enumName(Tag.STATE, state));
    }

    private static void destroyActive(Session s) throws Fail {
        String id = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        try {
            destroy(s, id);
        } catch (Fail f) {
            s.note("refused with " + refusal(f));
            return;
        }
        throw Fail.wrong("an Active key was destroyed");
    }

    /** Locate the objects that have these attributes. */
    private static List<Id> locate(Session s, Attributes attributes, Integer maximumItems, Integer offsetItems,
            Integer[] locatedItems) throws Fail {
        LocateResponse found = s.go("Locate", new LocateRequest().maximumItems(maximumItems).offsetItems(offsetItems)
            .attributes(attributes));
        if (locatedItems != null) {
            locatedItems[0] = found.locatedItems();
        }
        return listOf(found.uniqueIdentifiers());
    }

    static List<Id> locate(Session s, Attributes attributes) throws Fail {
        return locate(s, attributes, null, null, null);
    }

    /** Whether the two lists have the same identifiers, in any order. */
    private static boolean sameIds(List<Id> found, List<String> expected) {
        List<String> texts = new ArrayList<>();
        for (Id id : found) {
            texts.add(id.text());
        }
        return texts.size() == expected.size() && texts.containsAll(expected);
    }

    /** A list of attributes that starts with this Name. */
    private static Attributes named(String name) {
        return new Attributes().addName(name);
    }

    private static void locateByName(Session s) throws Fail {
        String name = s.name();
        String id = createAes(s, 128, name, null);
        List<Id> found = locate(s, named(name));
        Session.ensure(onlyId(found, id), () -> "Locate found " + idsLine(found) + ", expected [" + id + "]");
    }

    private static void locateBySeveral(Session s) throws Fail {
        String name = s.name();
        String id = createAes(s, 192, name, null);
        Attributes all = named(name).addEnumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 192);
        List<Id> found = locate(s, all);
        Session.ensure(onlyId(found, id), () -> "Locate found " + idsLine(found) + ", expected [" + id + "]");
        for (Item other : List.of(Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SECRET_DATA),
                Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm._3DES),
                Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256))) {
            List<Id> none = locate(s, named(name).addItem(other));
            Session.ensure(none.isEmpty(),
                () -> "Locate with " + Kit.itemLine(other) + " still found " + idsLine(none));
        }
    }

    /** The Application Specific Information that marks the keys of {@link #locatePages}. */
    private static Item pagingMark(String namespace) {
        return Item.structure(Tag.APPLICATION_SPECIFIC_INFORMATION, Item.text(Tag.APPLICATION_NAMESPACE, namespace),
            Item.text(Tag.APPLICATION_DATA, "paging"));
    }

    private static void locatePages(Session s) throws Fail {
        // What marks the three keys is an attribute a client makes up and
        // every version has. An Object Group, which this used, is on some
        // servers a group somebody has to create first.
        String namespace = s.name();
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            ids.add(createAes(s, 128, null, pagingMark(namespace)));
        }
        Attributes byGroup = new Attributes().addItem(pagingMark(namespace));
        List<Id> all = locate(s, byGroup);
        Session.ensure(sameIds(all, ids),
            () -> "Locate (the attribute) found " + idsLine(all) + ", expected " + quoted(ids));
        Integer[] located = new Integer[1];
        List<Id> first = locate(s, byGroup, 2, null, located);
        Session.ensure(first.size() == 2, () -> "Maximum Items 2 returned " + first.size());
        s.note(located[0] != null ? "Located Items: Some(" + located[0] + ")" : "Located Items: None");
        List<Id> rest = locate(s, byGroup, 2, 2, null);
        Session.ensure(rest.size() == 1, () -> "Offset Items 2 returned " + rest.size());
        List<Id> pages = new ArrayList<>(first);
        pages.addAll(rest);
        Session.ensure(sameIds(pages, ids),
            () -> "the two pages are " + idsLine(pages) + ", expected " + quoted(ids));
    }

    private static void locateServerLimit(Session s) throws Fail {
        Integer[] locatedItems = new Integer[1];
        List<Id> all = locate(s, new Attributes(), null, null, locatedItems);
        int returned = all.size();
        if (locatedItems[0] == null) {
            s.note(returned + " identifiers, without Located Items: a limit of the server cannot be seen");
            return;
        }
        int located = locatedItems[0];
        Session.ensure(located >= 0, () -> "Located Items is " + located);
        Session.ensure(located >= returned,
            () -> "Located Items is " + located + ", and " + returned + " identifiers came back");
        if (located == returned) {
            s.note("every object came back: " + returned);
            return;
        }
        s.note("without Maximum Items the server returns " + returned + " of " + located + " (Located Items)");
        List<Id> next = locate(s, new Attributes(), null, returned, null);
        Session.ensure(!next.isEmpty(), () -> "Offset Items " + returned + " returned nothing, of " + located);
        java.util.Set<String> first = new java.util.HashSet<>();
        for (Id id : all) {
            if (id.text() != null) {
                first.add(id.text());
            }
        }
        boolean repeated = false;
        for (Id id : next) {
            repeated = repeated || (id.text() != null && first.contains(id.text()));
        }
        Session.ensure(!repeated, "Offset Items returned identifiers of the first answer");
    }

    private static void locateByState(Session s) throws Fail {
        String name = s.name();
        String id = createAes(s, 128, name, null);
        Kit.activate(s, id);
        List<Id> active = locate(s, named(name).addEnumeration(Tag.STATE, State.ACTIVE));
        Session.ensure(onlyId(active, id), () -> "Locate (Active) found " + idsLine(active));
        List<Id> pre = locate(s, named(name).addEnumeration(Tag.STATE, State.PRE_ACTIVE));
        Session.ensure(pre.isEmpty(), () -> "Locate (Pre-Active) found " + idsLine(pre));
    }

    private static void checkUsageMask(Session s) throws Fail {
        String id = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        CheckResponse allowed = s.go("Check",
            new CheckRequest().uniqueIdentifier(id).cryptographicUsageMask(CryptographicUsageMask.ENCRYPT));
        String answered = Kit.text(allowed.uniqueIdentifier());
        Session.ensure(id.equals(answered), () -> "Check answered for " + (answered != null ? answered : ""));
        // KMIP 2.1 §6.1.8: if the client may not use the object so, the
        // server does not return the Unique Identifier, and returns the
        // attribute that caused the denial.
        CheckResponse answer;
        try {
            answer = s.go("Check",
                new CheckRequest().uniqueIdentifier(id).cryptographicUsageMask(CryptographicUsageMask.SIGN));
        } catch (Fail f) {
            s.note("Check (Sign) refused with " + refusal(f));
            return;
        }
        Integer mask = answer.cryptographicUsageMask();
        if (mask != null) {
            String bits = Kmip.maskDescribe(Tag.CRYPTOGRAPHIC_USAGE_MASK, mask);
            s.note("Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask Some("
                + (bits != null ? bits : "") + ")");
        } else {
            s.note("Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask None");
        }
        Session.ensure(answer.uniqueIdentifier() == null && mask != null,
            "Check allows Sign on a key that cannot sign");
    }

    private static void lifeCycle(Session s) {
        s.check(OP, "Create", "AES-256 symmetric key",
            "Create (Symmetric Key, AES, 256, Encrypt|Decrypt, Name); Get; Get Attributes (State)",
            Operations::createAes256);

        s.check(OP, "Get", "a Deactivated key", "Create; Activate; Revoke (Cessation of Operation), or Deactivate in KMIP 3.0; Get",
            x -> getRevoked(x, RevocationReasonCode.CESSATION_OF_OPERATION, State.DEACTIVATED));
        s.check(OP, "Get", "a Compromised key", "Create; Activate; Revoke (Key Compromise); Get",
            x -> getRevoked(x, RevocationReasonCode.KEY_COMPROMISE, State.COMPROMISED));

        s.check(OP, "Activate", "a Pre-Active key", "Create; Activate; Get Attributes (State)",
            Operations::activatePreActive);

        s.check(OP, "Revoke", "Cessation of Operation",
            "Create; Activate; Revoke (Cessation of Operation); Get Attributes (State)", Operations::revokeCessation);
        s.check(OP, "Revoke", "Key Compromise with a Compromise Occurrence Date",
            "Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (State)",
            Operations::revokeCompromiseDate);

        s.check(OP, "Destroy", "a Pre-Active key", "Create; Get; Destroy; Get (must fail); Get Attributes (State)",
            Operations::destroyPreActive);
        s.check(OP, "Destroy", "an Active key is refused", "Create; Activate; Destroy (must fail)",
            Operations::destroyActive);

        s.check(OP, "Locate", "by Name", "Create with a Name; Locate (Name)", Operations::locateByName);
        s.check(OP, "Locate", "by several attributes",
            "Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length); Locate (Name and "
                + "another value of each of the other three in turn, which must find nothing)",
            Operations::locateBySeveral);
        s.check(OP, "Locate", "Maximum Items and Offset Items",
            "Create three keys with one Application Specific Information; Locate (the attribute) with Maximum "
                + "Items 2, then Offset Items 2",
            Operations::locatePages);
        s.check(OP, "Locate", "without Maximum Items: the server's own limit, and Offset Items past it",
            "Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate again with Offset"
                + " Items",
            Operations::locateServerLimit);
        s.check(OP, "Locate", "by State", "Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active)",
            Operations::locateByState);

        s.check(OP, "Check", "Cryptographic Usage Mask",
            "Create (Encrypt|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail, or return a mask "
                + "and no Unique Identifier)",
            Operations::checkUsageMask);
    }

    // ---- Register, Get, Export, Import

    private static void registerAes256(Session s) throws Fail {
        byte[] material = Kit.bytes(1, 32);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, material, Kit.CIPHER_USAGE);
        byte[] got = Kit.getBytes(s, id);
        Session.ensure(Arrays.equals(got, material), "Get returned other key material");
    }

    /** Export of a symmetric key with its attributes; {@code tolerant}: the response is read tolerantly. */
    private static void exportSymmetric(Session s, boolean tolerant) throws Fail {
        byte[] material = Kit.bytes(2, 32);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, material, Kit.CIPHER_USAGE);
        ExportRequest request = new ExportRequest().uniqueIdentifier(id);
        Item object;
        List<Item> attributes;
        if (tolerant) {
            Kit.Exported out = Kit.export(s, request);
            object = out.object();
            attributes = out.attributes();
        } else {
            ExportResponse answer = s.go("Export", request);
            object = answer.object();
            attributes = answer.attributes() != null ? answer.attributes().items() : List.of();
        }
        byte[] key = Kit.keyBytes(s, object);
        Session.ensure(key != null && Arrays.equals(key, material), () -> "Export returned " + Kit.describe(object));
        int[] expected = {Tag.STATE, Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.CRYPTOGRAPHIC_LENGTH,
            Tag.CRYPTOGRAPHIC_USAGE_MASK, Tag.NAME};
        List<String> missing = new ArrayList<>();
        for (int tag : expected) {
            if (Kit.itemsGet(attributes, tag) == null) {
                missing.add(Kit.tagLabel(tag));
            }
        }
        Session.ensure(missing.isEmpty(), () -> "the exported attributes lack " + String.join(", ", missing));
    }

    /** Import: stores {@code object} under the identifier {@code id}. */
    private static String importObject(Session s, String step, String id, Item object, Attributes attributes,
            Boolean replaceExisting) throws Fail {
        return Kit.text(s.go(step, new ImportRequest().uniqueIdentifier(id).objectType(Kit.objectType(object))
            .replaceExisting(replaceExisting).attributes(attributes).object(object)).uniqueIdentifier());
    }

    private static void importExported(Session s) throws Fail {
        byte[] material = Kit.bytes(3, 32);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, material, Kit.CIPHER_USAGE);
        Kit.Exported out = Kit.export(s, new ExportRequest().uniqueIdentifier(id));
        String newId = s.name();
        // The attributes that describe the object, not the ones that
        // identify the original.
        Attributes attributes = new Attributes();
        for (Item attribute : out.attributes()) {
            switch (attribute.tag()) {
                case Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.CRYPTOGRAPHIC_LENGTH, Tag.CRYPTOGRAPHIC_USAGE_MASK, Tag.STATE,
                        Tag.ACTIVATION_DATE -> attributes.addItem(attribute);
                default -> {
                    // Left out.
                }
            }
        }
        String stored = importObject(s, "Import", newId, out.object(), attributes, null);
        s.track(stored);
        Session.ensure(stored != null && stored.equals(newId),
            () -> "Import stored the object as " + (stored != null ? stored : "") + " instead of " + newId);
        byte[] got = Kit.getBytes(s, stored);
        Session.ensure(Arrays.equals(got, material), "Get returned other key material");
        Kit.expectState(s, stored, State.ACTIVE);
    }

    /** An AES-256 key whose bytes come from {@code seed}. */
    private static Item seededKey(int seed) {
        return Kit.symmetricKey(Kit.bytes(seed, 32), CryptographicAlgorithm.AES, 256);
    }

    private static Attributes aes256Attributes() {
        return Kit.keyAttributes(CryptographicAlgorithm.AES, 256, Kit.CIPHER_USAGE);
    }

    /** What marks an object as that of another server (docs/transfer.md). */
    private static Item alternativeName(String value) {
        return Item.structure(Tag.ALTERNATIVE_NAME, Item.text(Tag.ALTERNATIVE_NAME_VALUE, value),
            Item.enumeration(Tag.ALTERNATIVE_NAME_TYPE, AlternativeNameType.UNINTERPRETED_TEXT_STRING));
    }

    private static Attributes aes256With(List<Item> given) {
        Attributes attributes = aes256Attributes();
        given.forEach(attributes::addItem);
        return attributes;
    }

    /** Fails unless the object has these attributes as they were given. */
    private static void kept(Session s, String step, String id, List<Item> given) throws Fail {
        List<Item> found = Kit.attributes(s, id, given.stream().mapToInt(Item::tag).toArray());
        List<String> lost = given.stream().filter(item -> !Kit.itemsContain(found, item))
            .map(item -> Kit.tagLabel(item.tag())).toList();
        Session.ensure(lost.isEmpty(), () -> step + " did not keep " + String.join(", ", lost));
    }

    private static void importOfAnotherServer(Session s) throws Fail {
        String newId = s.name();
        List<Item> given = List.of(
            Item.enumeration(Tag.STATE, State.DEACTIVATED),
            Item.dateTime(Tag.INITIAL_DATE, 1_500_000_000L),
            Item.dateTime(Tag.ACTIVATION_DATE, 1_500_000_100L),
            Item.dateTime(Tag.DEACTIVATION_DATE, 1_600_000_000L),
            alternativeName(s.name()));
        String stored = importObject(s, "Import", newId, seededKey(6), aes256With(given), null);
        s.track(stored);
        kept(s, "Import", stored, given);
    }

    private static void registerOfAnotherServer(Session s) throws Fail {
        Item mark = alternativeName(s.name());
        List<Item> given = List.of(
            Item.dateTime(Tag.ACTIVATION_DATE, 1_500_000_100L),
            Item.dateTime(Tag.ORIGINAL_CREATION_DATE, 1_500_000_000L),
            mark);
        String id = Kit.register(s, seededKey(7), aes256With(given));
        kept(s, "Register", id, given);
        List<Id> found = locate(s, new Attributes().addItem(mark));
        // Others found with it are the fault of Locate, whose own checks say so.
        Session.ensure(found.stream().anyMatch(each -> id.equals(each.text())), () -> "Locate did not find [" + id + "]");
    }

    private static void importReplaceExisting(Session s) throws Fail {
        String newId = s.name();
        String first = importObject(s, "Import", newId, seededKey(4), aes256Attributes(), null);
        s.track(first);
        try {
            importObject(s, "Import again without Replace Existing", newId, seededKey(5), aes256Attributes(), null);
        } catch (Fail f) {
            s.note("a second Import without Replace Existing: " + refusal(f));
            importObject(s, "Import with Replace Existing", newId, seededKey(5), aes256Attributes(), true);
            byte[] got = Kit.getBytes(s, first);
            Session.ensure(Arrays.equals(got, Kit.bytes(5, 32)), "Get returned the material of the first Import");
            return;
        }
        throw Fail.wrong("Import over an existing identifier without Replace Existing succeeded");
    }

    private static void storing(Session s) {
        s.check(OP, "Register", "AES-256 symmetric key", "Register (Symmetric Key, Raw key block); Get",
            Operations::registerAes256);
        s.also(OP, "Get");
        s.also(Area.BASE_OBJECT, "Key Block");
        s.also(Area.BASE_OBJECT, "Key Value");

        // Cosmian KMS sends Short Unique Identifier as a Text String, which the
        // library rejects; the second variant reads the response accepting it,
        // to check the rest.
        s.check(OP, "Export", "a symmetric key with its attributes, as the library reads it",
            "Register (AES-256); Activate; Export", x -> exportSymmetric(x, false));
        s.check(OP, "Export",
            "a symmetric key with its attributes, accepting a Text String as Short Unique Identifier",
            "Register (AES-256); Activate; Export", x -> exportSymmetric(x, true));

        s.check(OP, "Import", "what Export returned, under a new identifier",
            "Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique "
                + "Identifier, the exported object and attributes); Get; Get Attributes",
            Operations::importExported);
        s.check(OP, "Import", "Replace Existing",
            "Import (new identifier); Import again with Replace Existing and other material; Get",
            Operations::importReplaceExisting);
        // What moving the keys of a server to another needs (docs/transfer.md).
        s.check(OP, "Import", "a Deactivated key of another server, with its dates",
            "Import (new Unique Identifier; State Deactivated; Initial, Activation and Deactivation Date; "
                + "Alternative Name); Get Attributes",
            Operations::importOfAnotherServer);
        s.check(OP, "Register", "a key of another server, with its dates and an Alternative Name",
            "Register (AES-256; Activation Date in the past, Original Creation Date, Alternative Name); "
                + "Get Attributes; Locate (Alternative Name)",
            Operations::registerOfAnotherServer);
    }

    // ---- Attribute operations

    private static void getNamedAttributes(Session s) throws Fail {
        String name = s.name();
        String id = createAes(s, 256, name, null);
        int[] wanted = {Tag.STATE, Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.CRYPTOGRAPHIC_LENGTH, Tag.CRYPTOGRAPHIC_USAGE_MASK,
            Tag.NAME, Tag.OBJECT_TYPE};
        List<Item> found = Kit.attributes(s, id, wanted);
        List<Item> expected = List.of(
            Item.enumeration(Tag.STATE, State.PRE_ACTIVE),
            Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
            Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
            Item.mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, Kit.CIPHER_USAGE),
            Kit.makeName(name),
            Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY));
        for (Item item : expected) {
            Session.ensure(Kit.itemsContain(found, item),
                () -> Kit.itemLine(item) + " is not among " + Kit.itemsLine(found));
        }
        Session.ensure(found.size() == wanted.length, () -> "asked for " + wanted.length + " attributes, received "
            + found.size() + ": " + Kit.itemsLine(found));
    }

    private static void getAllAttributes(Session s, boolean tolerant) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        List<Item> found = tolerant ? Kit.allAttributes(s, id) : Kit.attributes(s, id);
        // What is not an attribute of KMIP is, here, what has no name in the
        // specification: the ABI gives every attribute as an item, the ones the
        // Rust library keeps as Attribute::Other included.
        List<String> names = new ArrayList<>();
        List<String> others = new ArrayList<>();
        for (Item item : found) {
            names.add(Kit.tagLabel(item.tag()));
            if (Kmip.tagName(item.tag()) == null) {
                others.add(Kit.tagLabel(item.tag()));
            }
        }
        s.note("attributes: " + String.join(", ", names));
        if (!others.isEmpty()) {
            s.note("not KMIP attributes: " + String.join(", ", others));
        }
        Session.ensure(Kit.itemsGet(found, Tag.STATE) != null, () -> "no State among " + quoted(names));
    }

    private static void getAttributeList(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        GetAttributeListResponse list = s.go("Get Attribute List", new GetAttributeListRequest().uniqueIdentifier(id));
        List<Item> references = listOf(list.attributeReferences());
        // An Attribute Reference is the tag of a standard attribute, or a
        // structure naming a vendor's.
        List<String> names = new ArrayList<>();
        for (Item reference : references) {
            Integer tag = reference.enumerationValue();
            if (tag != null) {
                names.add(Kit.tagLabel(tag));
            } else {
                String vendor = Kit.childText(reference, Tag.VENDOR_IDENTIFICATION);
                String attribute = Kit.childText(reference, Tag.ATTRIBUTE_NAME);
                names.add((vendor != null ? vendor : "") + ":" + (attribute != null ? attribute : ""));
            }
        }
        s.note("attributes: " + String.join(", ", names));
        for (int expected : new int[] {Tag.STATE, Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.NAME}) {
            boolean listed = false;
            for (Item reference : references) {
                Integer tag = reference.enumerationValue();
                listed = listed || (tag != null && tag == expected);
            }
            Session.ensure(listed, () -> Kit.tagLabel(expected) + " is not in the list " + quoted(names));
        }
    }

    static void addAttribute(Session s, String id, Item attribute) throws Fail {
        s.go("Add Attribute", new AddAttributeRequest().uniqueIdentifier(id).newAttribute(attribute));
    }

    private static void setAttribute(Session s, String id, Item attribute) throws Fail {
        s.go("Set Attribute", new SetAttributeRequest().uniqueIdentifier(id).newAttribute(attribute));
    }

    /** Modify Attribute; {@code current} is null when the attribute has one value. */
    private static void modifyAttribute(Session s, String id, Item current, Item newValue) throws Fail {
        s.go("Modify Attribute",
            new ModifyAttributeRequest().uniqueIdentifier(id).currentAttribute(current).newAttribute(newValue));
    }

    /** Delete Attribute, by one of the two ways of naming it. */
    private static void deleteAttribute(Session s, String id, Item current, Item reference) throws Fail {
        s.go("Delete Attribute",
            new DeleteAttributeRequest().uniqueIdentifier(id).currentAttribute(current).attributeReference(reference));
    }

    private static void addSingleValued(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        Item comment = Item.text(Tag.COMMENT, "added by kmipkit");
        addAttribute(s, id, comment);
        Item found = Kit.attribute(s, id, Tag.COMMENT);
        Session.ensure(comment.equals(found), () -> "Get Attributes returned " + maybeLine(found));
    }

    /** A key and its two Names. */
    private record TwoNames(String id, Item first, Item second) {}

    /** Create with a Name and Add Attribute of a second one, read back. */
    private static TwoNames withTwoNames(Session s) throws Fail {
        String name = s.name();
        String id = createAes(s, 256, name, null);
        Item first = Kit.makeName(name);
        Item second = Kit.makeName(s.name());
        addAttribute(s, id, second);
        List<Item> names = Kit.attributes(s, id, Tag.NAME);
        for (Item each : List.of(first, second)) {
            Session.ensure(Kit.itemsContain(names, each),
                () -> Kit.itemLine(each) + " is not among " + Kit.itemsLine(names));
        }
        return new TwoNames(id, first, second);
    }

    private static void setAttributeTwice(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        setAttribute(s, id, Item.text(Tag.DESCRIPTION, "first"));
        Item second = Item.text(Tag.DESCRIPTION, "second");
        setAttribute(s, id, second);
        List<Item> found = Kit.attributes(s, id, Tag.DESCRIPTION);
        Session.ensure(onlyItem(found, second), () -> "Get Attributes returned " + Kit.itemsLine(found));
    }

    private static void modifySingleValued(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        addAttribute(s, id, Item.text(Tag.COMMENT, "before"));
        Item after = Item.text(Tag.COMMENT, "after");
        modifyAttribute(s, id, null, after);
        List<Item> found = Kit.attributes(s, id, Tag.COMMENT);
        Session.ensure(onlyItem(found, after), () -> "Get Attributes returned " + Kit.itemsLine(found));
    }

    private static void modifyMultiValued(Session s) throws Fail {
        TwoNames key = withTwoNames(s);
        Item third = Kit.makeName(s.name());
        modifyAttribute(s, key.id(), key.first(), third);
        List<Item> found = Kit.attributes(s, key.id(), Tag.NAME);
        Session.ensure(found.size() == 2 && Kit.itemsContain(found, key.second()) && Kit.itemsContain(found, third),
            () -> "Get Attributes returned " + Kit.itemsLine(found) + ", expected " + Kit.itemLine(key.second())
                + " and " + Kit.itemLine(third));
    }

    private static void deleteByReference(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        Item comment = Item.text(Tag.COMMENT, "to delete");
        addAttribute(s, id, comment);
        Item added = Kit.attribute(s, id, Tag.COMMENT);
        Session.ensure(comment.equals(added),
            () -> "after Add Attribute, Get Attributes returned " + maybeLine(added));
        deleteAttribute(s, id, null, Kit.makeReference(Tag.COMMENT));
        Item found = Kit.attribute(s, id, Tag.COMMENT);
        Session.ensure(found == null, () -> "the Comment is still there: " + maybeLine(found));
    }

    private static void deleteByCurrent(Session s) throws Fail {
        TwoNames key = withTwoNames(s);
        deleteAttribute(s, key.id(), key.second(), null);
        List<Item> found = Kit.attributes(s, key.id(), Tag.NAME);
        Session.ensure(onlyItem(found, key.first()), () -> "Get Attributes returned " + Kit.itemsLine(found));
    }

    private static void adjustInterval(Session s) throws Fail {
        String id = createAes(s, 256, null, Item.interval(Tag.PROTECTION_PERIOD, 100));
        s.go("Adjust Attribute", new AdjustAttributeRequest().uniqueIdentifier(id)
            .attributeReference(Kit.makeReference(Tag.PROTECTION_PERIOD)).adjustmentType(AdjustmentType.INCREMENT)
            .adjustmentValue(Item.interval(Tag.ADJUSTMENT_VALUE, 5)));
        Item found = Kit.attribute(s, id, Tag.PROTECTION_PERIOD);
        Item expected = Item.interval(Tag.PROTECTION_PERIOD, 105);
        Session.ensure(expected.equals(found), () -> "Get Attributes returned " + maybeLine(found));
    }

    private static void attributes(Session s) {
        s.check(OP, "Get Attributes", "named attributes",
            "Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, "
                + "Name, Object Type)",
            Operations::getNamedAttributes);
        s.check(OP, "Get Attributes", "all attributes, as the library reads them",
            "Create; Get Attributes with no Attribute Reference", x -> getAllAttributes(x, false));
        s.check(OP, "Get Attributes", "all attributes, accepting a Text String as Short Unique Identifier",
            "Create; Get Attributes with no Attribute Reference", x -> getAllAttributes(x, true));

        s.check(OP, "Get Attribute List", "a symmetric key", "Create; Get Attribute List", Operations::getAttributeList);

        s.check(OP, "Add Attribute", "a single-valued attribute not yet set",
            "Create; Add Attribute (Comment); Get Attributes (Comment)", Operations::addSingleValued);
        s.check(OP, "Add Attribute", "another instance of a multi-valued attribute",
            "Create with a Name; Add Attribute (a second Name); Get Attributes (Name)", Operations::withTwoNames);

        s.check(OP, "Set Attribute", "replace the value of an attribute",
            "Create; Set Attribute (Description) twice; Get Attributes (Description)", Operations::setAttributeTwice);

        s.check(OP, "Modify Attribute", "a single-valued attribute",
            "Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get Attributes",
            Operations::modifySingleValued);
        s.check(OP, "Modify Attribute", "one instance of a multi-valued attribute",
            "Create with a Name; Add Attribute (a second Name); Get Attributes; Modify Attribute (Current Attribute: "
                + "the first Name, New Attribute: a third Name); Get Attributes",
            Operations::modifyMultiValued);

        s.check(OP, "Delete Attribute", "by Attribute Reference",
            "Create; Add Attribute (Comment); Get Attributes; Delete Attribute (Attribute Reference: Comment); Get "
                + "Attributes",
            Operations::deleteByReference);
        s.check(OP, "Delete Attribute", "by Current Attribute",
            "Create with a Name; Add Attribute (a second Name); Get Attributes; Delete Attribute (Current Attribute: "
                + "the second Name); Get Attributes",
            Operations::deleteByCurrent);

        s.check(OP, "Adjust Attribute", "increment an Interval",
            "Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes",
            Operations::adjustInterval);
    }

    // ---- Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, RNG

    private static void encryptGcm(Session s) throws Fail {
        byte[] material = Kit.bytes(6, 32);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, material, Kit.CIPHER_USAGE);
        byte[] plaintext = Kit.text("a message for one reader");
        // Random IV is how a client asks the server for the IV (KMIP 2.1, section 4.16): without it a
        // server may refuse.
        EncryptResponse encrypted = s.go("Encrypt", new EncryptRequest().uniqueIdentifier(id)
            .cryptographicParameters(gcmRandomIv()).data(OperationData.of(plaintext)));
        if (encrypted.data() == null) {
            throw Fail.wrong("no Data");
        }
        if (encrypted.ivCounterNonce() == null) {
            throw Fail.wrong("no IV/Counter/Nonce in the response");
        }
        if (encrypted.authenticatedEncryptionTag() == null) {
            throw Fail.wrong("no Authenticated Encryption Tag in the response");
        }
        boolean same;
        try {
            byte[] opened = Local.open(Local.aesGcm(material), material, encrypted.ivCounterNonce(), new byte[0],
                encrypted.data(), encrypted.authenticatedEncryptionTag());
            same = Arrays.equals(opened, plaintext);
        } catch (Fail f) {
            same = false;
        }
        Session.ensure(same, "OpenSSL cannot decrypt what the server encrypted");
    }

    private static void decryptGcm(Session s) throws Fail {
        byte[] material = Kit.bytes(7, 32);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, material, Kit.CIPHER_USAGE);
        byte[] plaintext = Kit.text("a message for one reader");
        byte[] iv = Kit.bytes(8, 12);
        Local.Sealed sealed = Local.seal(Local.aesGcm(material), material, iv, new byte[0], plaintext);
        DecryptResponse decrypted = s.go("Decrypt", new DecryptRequest().uniqueIdentifier(id)
            .cryptographicParameters(gcm()).data(OperationData.of(sealed.ciphertext())).ivCounterNonce(iv)
            .authenticatedEncryptionTag(sealed.tag()));
        Session.ensure(decrypted.data() != null && Arrays.equals(decrypted.data(), plaintext),
            "Decrypt returned other data");
    }

    /** The parameters of RSASSA-PSS with SHA-256. */
    private static Item pssSha256() {
        return Kit.padded(CryptographicAlgorithm.RSA, PaddingMethod.PSS, HashingAlgorithm.SHA_256);
    }

    private static void signPss(Session s) throws Fail {
        Kit.Pair pair = Kit.keyPair(s, CryptographicAlgorithm.RSA, 2048, 0, CryptographicUsageMask.SIGN,
            CryptographicUsageMask.VERIFY);
        byte[] data = Kit.text("signed by the server");
        SignResponse signed = s.go("Sign", new SignRequest().uniqueIdentifier(pair.privateId())
            .cryptographicParameters(pssSha256()).data(OperationData.of(data)));
        if (signed.signatureData() == null) {
            throw Fail.wrong("no Signature Data");
        }
        byte[] spki = Kit.publicKeyInfo(s, pair.publicId());
        PublicKey key = Local.publicKeyFromDer(spki);
        boolean valid = Local.verify(key, HashingAlgorithm.SHA_256, Local.RsaScheme.PSS, data, signed.signatureData());
        Session.ensure(valid, "OpenSSL does not accept the server's signature");
    }

    /**
     * Settles a verification that must not say Valid: the server may answer
     * Invalid or refuse. {@code verify} is the request; its Validity
     * Indicator (0: none) is checked if it is answered.
     */
    interface Verification {
        int indicator() throws Fail;
    }

    static void expectInvalid(Session s, String what, Verification verify) throws Fail {
        int indicator;
        try {
            indicator = verify.indicator();
        } catch (Fail f) {
            s.note(what + ": refused with " + refusal(f) + " instead of answering Invalid");
            return;
        }
        Session.ensure(indicator == ValidityIndicator.INVALID,
            () -> what + " gives " + maybeEnum(Tag.VALIDITY_INDICATOR, indicator) + ", expected Invalid");
    }

    private static void signatureVerifyPss(Session s) throws Fail {
        KeyPair key = Local.rsa();
        byte[] spki = Local.publicKeyToDer(key.getPublic());
        Item object = Kit.makeKey(Tag.PUBLIC_KEY,
            Kit.makeKeyBlock(KeyFormatType.X_509, spki, CryptographicAlgorithm.RSA, 2048));
        String publicId = Kit.register(s, object,
            Kit.keyAttributes(CryptographicAlgorithm.RSA, 2048, CryptographicUsageMask.VERIFY));
        Kit.activate(s, publicId);
        byte[] data = Kit.text("signed by the client");
        byte[] signature = Local.sign(key.getPrivate(), HashingAlgorithm.SHA_256, Local.RsaScheme.PSS, data);
        SignatureVerifyResponse verified = s.go("Signature Verify", new SignatureVerifyRequest()
            .uniqueIdentifier(publicId).cryptographicParameters(pssSha256()).data(OperationData.of(data))
            .signatureData(signature));
        Session.ensure(verified.validityIndicator() == ValidityIndicator.VALID,
            () -> "a valid signature gives " + maybeEnum(Tag.VALIDITY_INDICATOR, verified.validityIndicator()));
        expectInvalid(s, "Signature Verify of altered data", () -> s.go("Signature Verify of altered data",
            new SignatureVerifyRequest().uniqueIdentifier(publicId).cryptographicParameters(pssSha256())
                .data(OperationData.of(Kit.text("signed by someone else"))).signatureData(signature))
            .validityIndicator());
    }

    /** The parameters that name HMAC-SHA256 and nothing else. */
    private static Item hmacSha256() {
        return Kit.padded(CryptographicAlgorithm.HMAC_SHA256, 0, 0);
    }

    private static void macHmac(Session s) throws Fail {
        byte[] material = Kit.bytes(9, 32);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.HMAC_SHA256, material, Kit.MAC_USAGE);
        byte[] data = Kit.text("authenticated by the server");
        MacResponse mac = s.go("MAC", new MacRequest().uniqueIdentifier(id).cryptographicParameters(hmacSha256())
            .data(OperationData.of(data)));
        // Absent on one side and present on the other is different too.
        byte[] expected = Local.hmac(HashingAlgorithm.SHA_256, material, data);
        Session.ensure(Arrays.equals(mac.macData(), expected),
            () -> "MAC Data is " + hex(mac.macData()) + ", OpenSSL computes " + hex(expected));
    }

    private static void macVerifyHmac(Session s) throws Fail {
        byte[] material = Kit.bytes(10, 32);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.HMAC_SHA256, material, Kit.MAC_USAGE);
        byte[] data = Kit.text("authenticated by the client");
        byte[] mac = Local.hmac(HashingAlgorithm.SHA_256, material, data);
        if (mac == null) {
            throw Fail.wrong("the local computation failed: HMAC-SHA256");
        }
        MacVerifyResponse verified = s.go("MAC Verify", new MacVerifyRequest().uniqueIdentifier(id)
            .cryptographicParameters(hmacSha256()).data(data).macData(mac));
        Session.ensure(verified.validityIndicator() == ValidityIndicator.VALID,
            () -> "a valid MAC gives " + maybeEnum(Tag.VALIDITY_INDICATOR, verified.validityIndicator()));
        expectInvalid(s, "MAC Verify of altered data", () -> s.go("MAC Verify of altered data",
            new MacVerifyRequest().uniqueIdentifier(id).cryptographicParameters(hmacSha256())
                .data(Kit.text("something else")).macData(mac)).validityIndicator());
    }

    private static void hashSha256(Session s) throws Fail {
        byte[] data = Kit.text("abc");
        HashResponse hashed = s.go("Hash", new HashRequest()
            .cryptographicParameters(new Kit.Parameters().hash(HashingAlgorithm.SHA_256).item())
            .data(OperationData.of(data)));
        byte[] expected = Local.hashed(HashingAlgorithm.SHA_256, data);
        if (expected == null) {
            throw Fail.wrong("the local computation failed: SHA-256");
        }
        Session.ensure(hashed.data() != null && Arrays.equals(hashed.data(), expected),
            "the digest is not SHA-256 of the data");
    }

    private static void rngRetrieveTwice(Session s) throws Fail {
        RngRetrieveRequest request = new RngRetrieveRequest().dataLength(32);
        RngRetrieveResponse first = s.go("RNG Retrieve", request);
        RngRetrieveResponse second = s.go("RNG Retrieve", request);
        Session.ensure(length(first.data()) == 32 && length(second.data()) == 32,
            () -> "the server returned " + length(first.data()) + " and " + length(second.data()) + " bytes");
        Session.ensure(!Arrays.equals(first.data(), second.data()), "two requests returned the same bytes");
    }

    private static void rngSeed32(Session s) throws Fail {
        RngSeedResponse seeded = s.go("RNG Seed", new RngSeedRequest().data(Kit.bytes(11, 32)));
        int used = seeded.dataLength();
        s.note("Data Length in the response: " + used);
        Session.ensure(used >= 0 && used <= 32, () -> "the server says it used " + used + " of 32 bytes");
    }

    private static void cryptography(Session s) {
        s.check(OP, "Encrypt", "AES-256-GCM, IV from the server",
            "Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL",
            Operations::encryptGcm);
        s.also(Area.BASE_OBJECT, "Data");
        s.also(Area.BASE_OBJECT, "Authenticated Encryption Tag");
        s.check(OP, "Decrypt", "AES-256-GCM, encrypted here",
            "Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag)", Operations::decryptGcm);

        s.check(OP, "Sign", "RSA-2048, RSASSA-PSS with SHA-256",
            "Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with "
                + "OpenSSL",
            Operations::signPss);
        s.also(Area.BASE_OBJECT, "Signature Data");
        s.check(OP, "Signature Verify", "RSA-2048, RSASSA-PSS with SHA-256, signed here",
            "Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature Verify (valid, then "
                + "altered data)",
            Operations::signatureVerifyPss);

        s.check(OP, "MAC", "HMAC-SHA256", "Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL",
            Operations::macHmac);
        s.also(Area.BASE_OBJECT, "MAC Data");
        s.check(OP, "MAC Verify", "HMAC-SHA256, computed here",
            "Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data)", Operations::macVerifyHmac);

        s.check(OP, "Hash", "SHA-256", "Hash (SHA-256); compare with OpenSSL", Operations::hashSha256);

        s.check(OP, "RNG Retrieve", "32 bytes", "RNG Retrieve (Data Length 32), twice", Operations::rngRetrieveTwice);
        s.also(Area.BASE_OBJECT, "Data Length");
        s.check(OP, "RNG Seed", "32 bytes", "RNG Seed (Data: 32 bytes)", Operations::rngSeed32);
    }

    // ---- Derive Key, Re-key, Re-key Key Pair, Create Key Pair

    private static void createKeyPairRsa(Session s) throws Fail {
        Kit.Pair pair = Kit.createKeyPair(s, CryptographicAlgorithm.RSA, 2048, 0, CryptographicUsageMask.SIGN,
            CryptographicUsageMask.VERIFY);
        Item privateObject = Kit.get(s, pair.privateId());
        Session.ensure(Kit.objectType(privateObject) == ObjectType.PRIVATE_KEY,
            () -> "the private key is a " + Kit.describe(privateObject));
        Item publicObject = Kit.get(s, pair.publicId());
        Session.ensure(Kit.objectType(publicObject) == ObjectType.PUBLIC_KEY,
            () -> "the public key is a " + Kit.describe(publicObject));
        expectLink(s, pair.privateId(), LinkType.PUBLIC_KEY_LINK, pair.publicId());
        expectLink(s, pair.publicId(), LinkType.PRIVATE_KEY_LINK, pair.privateId());
    }

    private static void deriveKeyPbkdf2(Session s) throws Fail {
        byte[] password = Kit.text("correct horse battery staple");
        String base = registerPassword(s, password);
        byte[] salt = Kit.bytes(12, 16);
        Item parameters = Item.structure(Tag.DERIVATION_PARAMETERS,
            new Kit.Parameters().hash(HashingAlgorithm.SHA_256).item(),
            Item.bytes(Tag.SALT, salt),
            Item.integer(Tag.ITERATION_COUNT, 1000));
        Id derived = s.go("Derive Key", new DeriveKeyRequest().objectType(ObjectType.SYMMETRIC_KEY)
            .uniqueIdentifiers(List.of(Id.of(base))).derivationMethod(DerivationMethod.PBKDF2)
            .derivationParameters(parameters).attributes(aes256Attributes())).uniqueIdentifier();
        s.track(derived);
        byte[] key = Kit.getBytes(s, Kit.text(derived));
        byte[] expected = Local.pbkdf2(HashingAlgorithm.SHA_256, password, salt, 1000, 32);
        Session.ensure(expected != null && Arrays.equals(key, expected),
            "the derived key is not PBKDF2-HMAC-SHA256 of the password");
    }

    private static void reKeyActive(Session s) throws Fail {
        String old = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        // Before Re-key: after it a server may have deactivated the old key,
        // and not let Get read it.
        byte[] oldKey = Kit.getBytes(s, old);
        String newId = Kit.reKey(s, old);
        byte[] newKey = Kit.getBytes(s, newId);
        int state = Kit.state(s, old);
        s.note("State of the old key: " + Kit.enumName(Tag.STATE, state));
        Session.ensure(newKey.length == 32 && !Arrays.equals(newKey, oldKey), "the new key is not a different 256-bit key");
        expectLink(s, newId, LinkType.REPLACED_OBJECT_LINK, old);
        expectLink(s, old, LinkType.REPLACEMENT_OBJECT_LINK, newId);
    }

    private static void reKeyWithOffset(Session s) throws Fail {
        String old = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        String newId = Kit.reKey(s, old, new ReKeyRequest().offset(3600));
        int state = Kit.state(s, newId);
        String stateName = Kit.enumName(Tag.STATE, state);
        s.note("State of the new key: " + stateName);
        // Activation Date = Initial Date + Offset, so the key is not
        // active yet (2.1 §6.1.40).
        Session.ensure(state == State.PRE_ACTIVE,
            () -> "the new key is " + stateName + "; with an Offset in the future it must be Pre-Active");
        List<Item> dates = Kit.attributes(s, newId, Tag.INITIAL_DATE, Tag.ACTIVATION_DATE);
        Long initial = dateOf(dates, Tag.INITIAL_DATE);
        Long activation = dateOf(dates, Tag.ACTIVATION_DATE);
        // A few seconds: the server may read its clock twice.
        Session.ensure(initial != null && activation != null && Math.abs(activation - initial - 3600) <= 5,
            () -> "Initial Date " + maybe(initial) + " and Activation Date " + maybe(activation)
                + " are not 3600 seconds apart");
    }

    private static Long dateOf(List<Item> attributes, int tag) {
        Item date = Kit.itemsGet(attributes, tag);
        return date != null ? date.dateTimeValue() : null;
    }

    private static String maybe(Long value) {
        return value == null ? "None" : "Some(" + value + ")";
    }

    private static void reKeyKeyPairRsa(Session s) throws Fail {
        Kit.Pair pair = Kit.keyPair(s, CryptographicAlgorithm.RSA, 2048, 0, CryptographicUsageMask.SIGN,
            CryptographicUsageMask.VERIFY);
        ReKeyKeyPairResponse answer = s.go("Re-key Key Pair",
            new ReKeyKeyPairRequest().privateKeyUniqueIdentifier(pair.privateId()));
        String newPrivate = Kit.text(answer.privateKeyUniqueIdentifier());
        String newPublic = Kit.text(answer.publicKeyUniqueIdentifier());
        s.track(newPublic);
        s.track(newPrivate);
        Session.ensure(!pair.privateId().equals(newPrivate), "Re-key Key Pair returned the same private key");
        Session.ensure(!pair.publicId().equals(newPublic), "Re-key Key Pair returned the same public key");
        expectLink(s, newPrivate, LinkType.PUBLIC_KEY_LINK, newPublic);
        expectLink(s, newPrivate, LinkType.REPLACED_OBJECT_LINK, pair.privateId());
        expectLink(s, pair.privateId(), LinkType.REPLACEMENT_OBJECT_LINK, newPrivate);
    }

    private static void keyDerivationAndRotation(Session s) {
        s.check(OP, "Create Key Pair", "RSA-2048",
            "Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link)", Operations::createKeyPairRsa);

        s.check(OP, "Derive Key", "PBKDF2 with HMAC-SHA256",
            "Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 "
                + "iterations, AES-256); Get; compare with OpenSSL",
            Operations::deriveKeyPbkdf2);

        s.check(OP, "Re-key", "an Active AES key",
            "Create; Activate; Get; Re-key; Get the new key; Get Attributes (Link) of both",
            Operations::reKeyActive);
        s.check(OP, "Re-key", "with an Offset",
            "Create; Activate; Re-key (Offset 3600); Get Attributes (State, Initial Date, Activation Date)",
            Operations::reKeyWithOffset);

        s.check(OP, "Re-key Key Pair", "an Active RSA-2048 pair",
            "Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old private keys",
            Operations::reKeyKeyPairRsa);
    }

    /** Registers and activates a password as Secret Data to derive keys from. Returns its identifier. */
    public static String registerPassword(Session s, byte[] password) throws Fail {
        // A Raw key block with its length and no algorithm.
        Item secret = Item.structure(Tag.SECRET_DATA, Item.enumeration(Tag.SECRET_DATA_TYPE, SecretDataType.PASSWORD),
            Kit.makeKeyBlock(KeyFormatType.RAW, password, 0, password.length * 8));
        String id = Kit.register(s, secret,
            new Attributes().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY));
        Kit.activate(s, id);
        return id;
    }

    /** Fails unless {@code from} has a Link of {@code linkType} to {@code to}. */
    public static void expectLink(Session s, String from, int linkType, String to) throws Fail {
        List<Item> links = Kit.attributes(s, from, Kit.linkTag(s, linkType));
        Item wanted = Kit.makeLinkAttribute(s, linkType, to);
        Session.ensure(Kit.itemsContain(links, wanted), () -> from + " has no " + Kit.enumName(Tag.LINK_TYPE, linkType)
            + " to " + to + "; its links: " + Kit.itemsLine(links));
    }

    // ---- Certify, Re-certify, Validate

    /** A certificate made by Certify, and its key pair. */
    public record Certified(String certificate, String privateId, String publicId) {}

    /** Adds the attributes of a certificate subject, as KMIP 2.x defines them: one attribute each. */
    private static void addSubjectAttributes(Attributes attributes, String commonName) {
        attributes.addText(Tag.CERTIFICATE_SUBJECT_CN, commonName)
            .addText(Tag.CERTIFICATE_SUBJECT_O, "KMIPKit interoperability")
            .addText(Tag.CERTIFICATE_SUBJECT_C, "ES");
    }

    /** The same subject inside the structure Cosmian KMS reads, Certificate Attributes. */
    private static Item cosmianSubject(String commonName) {
        return new Cosmian.CertificateAttributes().subjectCn(commonName).subjectO("KMIPKit interoperability")
            .subjectC("ES").item();
    }

    /** An RSA-2048 pair that can sign certificates, both keys Active. */
    private static Kit.Pair certifyingPair(Session s) throws Fail {
        return Kit.keyPair(s, CryptographicAlgorithm.RSA, 2048, 0,
            CryptographicUsageMask.SIGN | CryptographicUsageMask.CERTIFICATE_SIGN, CryptographicUsageMask.VERIFY);
    }

    /** Certify the public key {@code publicId} (null: the request says which) with these attributes. */
    static String certify(Session s, String step, String publicId, int certificateRequestType,
            byte[] certificateRequest, Attributes attributes) throws Fail {
        CertifyRequest request = new CertifyRequest().certificateRequestType(certificateRequestType)
            .certificateRequestValue(certificateRequest).attributes(attributes);
        if (publicId != null) {
            request.uniqueIdentifier(publicId);
        }
        Id certificate = certifying(s, () -> s.go(step, request).uniqueIdentifier());
        s.track(certificate);
        return Kit.text(certificate);
    }

    /**
     * What a refusal of Certify or Re-certify often means: the server signs
     * with a certificate authority of its own, and has none, or the user may
     * not use it.
     */
    private static final String CERTIFY_NEEDS = "Certify and Re-certify sign with a certificate authority of the "
        + "server: a refusal can mean it has none, or this user may not use it";

    /** A step that can fail. */
    @FunctionalInterface
    private interface Step<T> {
        T run() throws Fail;
    }

    /**
     * The result of Certify or Re-certify, with {@link #CERTIFY_NEEDS} as a
     * note if the server refused it as not allowed or not supported.
     */
    private static <T> T certifying(Session s, Step<T> step) throws Fail {
        try {
            return step.run();
        } catch (Fail f) {
            String reason = f.refusalReason();
            if (reason.equals("Permission Denied") || reason.endsWith("Not Supported")) {
                s.note(CERTIFY_NEEDS);
            }
            throw f;
        }
    }

    /**
     * Certify a new RSA public key, self-signed. The subject is given as the
     * attributes KMIP defines, or, the flexible way against Cosmian KMS, in the
     * structure it reads. Gives the certificate, the private and the public
     * key.
     */
    public static Certified selfSigned(Session s, String commonName) throws Fail {
        boolean ofVendor = s.way() == Way.FLEXIBLE && s.serverIs("cosmian");
        if (ofVendor) {
            s.note("the subject is in the structure of the vendor");
        }
        return selfSigned(s, commonName, ofVendor);
    }

    /** The same with the subject in the structure of Cosmian KMS, or as attributes. */
    private static Certified selfSigned(Session s, String commonName, boolean ofCosmian) throws Fail {
        Kit.Pair pair = certifyingPair(s);
        Attributes attributes = new Attributes().addEnumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509);
        if (ofCosmian) {
            attributes.addItem(cosmianSubject(commonName));
        } else {
            addSubjectAttributes(attributes, commonName);
        }
        String certificate = certify(s, "Certify", pair.publicId(), 0, null, attributes);
        return new Certified(certificate, pair.privateId(), pair.publicId());
    }

    /** The certificate that Certify of a new public key makes with one of Cosmian's vendor attributes. */
    private static byte[] certifiedByVendor(Session s, VendorAttributeName name, Object value) throws Fail {
        Kit.Pair pair = certifyingPair(s);
        Attributes attributes = new Attributes().addEnumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
            .addItem(cosmianSubject(s.name())).addVendorAttribute(name, value);
        return getCertificate(s, certify(s, "Certify", pair.publicId(), 0, null, attributes)).der();
    }

    private static void certifyForDays(Session s) throws Fail {
        byte[] der = certifiedByVendor(s, Cosmian.Attribute.REQUESTED_VALIDITY_DAYS, 7);
        X509Certificate certificate;
        try {
            certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(der));
        } catch (GeneralSecurityException e) {
            throw Fail.wrong("the certificate cannot be read: " + e.getMessage());
        }
        long days = Duration.between(certificate.getNotBefore().toInstant(),
            certificate.getNotAfter().toInstant()).toDays();
        Session.ensure(days == 7, () -> "the certificate lasts " + days + " days");
    }

    private static void certifyWithExtension(Session s) throws Fail {
        byte[] der = certifiedByVendor(s, Cosmian.Attribute.X509_EXTENSION,
            "[v3_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n".getBytes(StandardCharsets.US_ASCII));
        // Basic Constraints in DER: critical, an authority, with a path length of 0.
        Session.ensure(HexFormat.of().formatHex(der).contains("30120603551d130101ff040830060101ff020100"),
            "the certificate does not have the Basic Constraints asked for");
    }

    /**
     * A certificate the server issued, for a check that needs one and does
     * not care how it was asked for: {@link #selfSigned}, and if the server
     * refuses to certify a public key from attributes, a PKCS#10 request made
     * here, which the server signs with an authority of its own.
     */
    public static String issued(Session s, String commonName) throws Fail {
        try {
            return selfSigned(s, commonName).certificate();
        } catch (Fail f) {
            if (!f.wasRefused()) {
                throw f;
            }
        }
        String certificate = certifyRequest(s, commonName);
        s.note("the server did not certify a public key from attributes: the certificate "
            + "is of a PKCS#10 request, signed by an authority of the server");
        return certificate;
    }

    /**
     * Certify of a PKCS#10 request made here, with nothing else: the server
     * chooses who signs. The certificate.
     */
    private static String certifyRequest(Session s, String commonName) throws Fail {
        byte[] request = Local.certificateRequest(Local.rsa(), commonName);
        return certify(s, "Certify a certificate request", null, CertificateRequestType.PKCS_10, request, null);
    }

    /** Get of a certificate, parsed. */
    static Local.X509 getCertificate(Session s, String id) throws Fail {
        Item object = Kit.get(s, id);
        if (object == null || object.tag() != Tag.CERTIFICATE) {
            throw Fail.wrong("Get returned a " + Kit.describe(object));
        }
        byte[] der = Kit.childBytes(object, Tag.CERTIFICATE_VALUE);
        if (der == null) {
            throw Fail.wrong("the local computation failed: no Certificate Value");
        }
        return Local.x509FromDer(der);
    }

    /**
     * Get of a certificate, which must have the subject the checks ask for
     * with this common name, and this public key.
     */
    private static Local.X509 expectCertificate(Session s, String id, String commonName, PublicKey key) throws Fail {
        Local.X509 certificate = getCertificate(s, id);
        String subject = Local.subject(certificate);
        s.note("subject: " + subject);
        String[][] expected = {{"commonName", "CN", commonName},
            {"organizationName", "O", "KMIPKit interoperability"}, {"countryName", "C", "ES"}};
        for (String[] field : expected) {
            List<String> found = new ArrayList<>();
            for (String[] entry : certificate.subject()) {
                if (entry[0].equals(field[0])) {
                    found.add(entry[1]);
                }
            }
            Session.ensure(found.equals(List.of(field[2])),
                () -> "the " + field[1] + " of the subject " + subject + " is not " + field[2]);
        }
        Session.ensure(Local.publicEquals(certificate.publicKey(), key), "the certificate has another public key");
        return certificate;
    }

    /** The same, with the key of a public key of the server. */
    private static void expectCertificateOf(Session s, String id, String commonName, String publicId) throws Fail {
        expectCertificate(s, id, commonName, Objects.publicOf(s, Kit.getBlock(s, publicId, 0)));
    }

    private static void certifyKmipSubject(Session s) throws Fail {
        Kit.Pair pair = certifyingPair(s);
        String commonName = s.name();
        Attributes attributes = new Attributes().addEnumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509);
        addSubjectAttributes(attributes, commonName);
        String certificate = certify(s, "Certify", pair.publicId(), 0, null, attributes);
        expectCertificateOf(s, certificate, commonName, pair.publicId());
        expectLink(s, certificate, LinkType.PUBLIC_KEY_LINK, pair.publicId());
        expectLink(s, pair.publicId(), LinkType.CERTIFICATE_LINK, certificate);
    }

    private static void certifyCosmianSubject(Session s) throws Fail {
        String commonName = s.name();
        Certified made = selfSigned(s, commonName, true);
        expectCertificateOf(s, made.certificate(), commonName, made.publicId());
        expectLink(s, made.certificate(), LinkType.PUBLIC_KEY_LINK, made.publicId());
        expectLink(s, made.publicId(), LinkType.CERTIFICATE_LINK, made.certificate());
    }

    /** Whether {@code issued} is signed by the key of {@code issuer}: X509_verify of OpenSSL, with the JDK. */
    private static boolean signedBy(Local.X509 issued, Local.X509 issuer) throws Fail {
        try {
            X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(issued.der()));
            try {
                certificate.verify(issuer.publicKey());
                return true;
            } catch (SignatureException notTheIssuers) {
                return false;
            }
        } catch (GeneralSecurityException | RuntimeException e) {
            throw Fail.wrong("the local computation failed: " + e);
        }
    }

    private static void certifyPkcs10(Session s) throws Fail {
        String issuerName = s.name();
        Certified issuer = selfSigned(s, issuerName);
        String commonName = s.name();
        byte[] request = Local.certificateRequest(Local.rsa(), commonName);
        Attributes attributes = new Attributes().addItem(Kit.makeLinkAttribute(s, LinkType.PRIVATE_KEY_LINK, issuer.privateId()));
        String certificate = certify(s, "Certify a certificate request", null, CertificateRequestType.PKCS_10, request,
            attributes);
        Local.X509 issued = expectCertificate(s, certificate, commonName, Local.rsa().getPublic());
        Local.X509 issuerCertificate = getCertificate(s, issuer.certificate());
        Session.ensure(signedBy(issued, issuerCertificate), "the certificate is not signed by the issuer");
    }

    private static void certifyRequestAlone(Session s) throws Fail {
        String commonName = s.name();
        String certificate = certifyRequest(s, commonName);
        Local.X509 issued = expectCertificate(s, certificate, commonName, Local.rsa().getPublic());
        s.note("issuer: " + Local.issuer(issued));
    }

    /** A certificate renewed, and the public key it must have. */
    private record Renewed(Id id, PublicKey key) {}

    /** Re-certify, and if the server refuses it, again with a PKCS#10 request, whose key the new one has. */
    private static Renewed reCertify(Session s, String certificate, PublicKey key, String commonName) throws Fail {
        try {
            return new Renewed(s.go("Re-certify", new ReCertifyRequest().uniqueIdentifier(certificate))
                .uniqueIdentifier(), key);
        } catch (Fail refusal) {
            if (!refusal.wasRefused()) {
                throw refusal;
            }
            // A server that does not keep the request a certificate came
            // from has nothing to renew it with: the request goes again.
            byte[] request = Local.certificateRequest(Local.rsa(), commonName);
            Id renewed;
            try {
                renewed = s.go("Re-certify with a certificate request",
                    new ReCertifyRequest().uniqueIdentifier(certificate)
                        .certificateRequestType(CertificateRequestType.PKCS_10)
                        .certificateRequestValue(request)).uniqueIdentifier();
            } catch (Fail again) {
                throw refusal;
            }
            s.note("the server renews the certificate with its request sent again");
            return new Renewed(renewed, Local.rsa().getPublic());
        }
    }

    private static void reCertifyIssued(Session s) throws Fail {
        String commonName = s.name();
        String certificate = issued(s, commonName);
        Local.X509 original = getCertificate(s, certificate);
        // Whether the server activates certificates or not does not matter.
        try {
            Kit.activate(s, certificate);
        } catch (Fail f) {
            // Forgiven.
        }
        Renewed answer = certifying(s, () -> reCertify(s, certificate, original.publicKey(), commonName));
        s.track(answer.id());
        String renewed = Kit.text(answer.id());
        Session.ensure(!certificate.equals(renewed), "Re-certify returned the same Unique Identifier");
        Local.X509 made = expectCertificate(s, renewed, commonName, answer.key());
        Session.ensure(!Arrays.equals(made.der(), original.der()), "Re-certify returned the same certificate");
        expectLink(s, renewed, LinkType.REPLACED_OBJECT_LINK, certificate);
        expectLink(s, certificate, LinkType.REPLACEMENT_OBJECT_LINK, renewed);
    }

    /** Validate: what the server says. */
    private static int validate(Session s, String step, ValidateRequest request) throws Fail {
        int indicator = s.go(step, request).validityIndicator();
        s.note("Validity Indicator: " + Kit.enumName(Tag.VALIDITY_INDICATOR, indicator));
        return indicator;
    }

    /** Validate of one certificate of the server: what the server says of it. */
    private static int validateStored(Session s, String id) throws Fail {
        return validate(s, "Validate", new ValidateRequest().uniqueIdentifiers(List.of(Id.of(id))));
    }

    /** A Certificate object with this X.509 certificate. */
    private static Item x509Object(byte[] der) {
        return Item.structure(Tag.CERTIFICATE, Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
            Item.bytes(Tag.CERTIFICATE_VALUE, der));
    }

    /** A certificate with the last byte of its signature changed. */
    private static byte[] altered(byte[] der) {
        byte[] out = der.clone();
        out[out.length - 1] ^= 1;
        return out;
    }

    /**
     * Runs a validation that must not say Valid: the server may say anything
     * else, or refuse the certificate.
     */
    private static void expectNotValid(Session s, Verification validation) throws Fail {
        try {
            int indicator = validation.indicator();
            Session.ensure(indicator != ValidityIndicator.VALID, "a certificate with its signature altered is Valid");
        } catch (Fail f) {
            if (!f.wasRefused()) {
                throw f;
            }
            s.note("the altered certificate: " + f.outcome().step() + " refused with " + f.refusalReason());
        } finally {
            // INTEROP 2026-12-16, Cosmian KMS 5.30.0: over HTTPS it closes the
            // connection after it answers Invalid, without saying so. HTTP
            // allows it; what comes next is not what this looks at.
            s.reconnect();
        }
    }

    /** Validate of one X.509 certificate sent in the request: what the server says of it. */
    private static int validateValue(Session s, String step, byte[] der) throws Fail {
        return validate(s, step, new ValidateRequest().certificates(List.of(x509Object(der))));
    }

    private static void validateInRequest(Session s) throws Fail {
        byte[] der = Local.certificate(Local.ec(Ec.Curve.P256), "kmipkit-interop-validate");
        if (validateValue(s, "Validate", der) == ValidityIndicator.VALID) {
            expectNotValid(s, () -> validateValue(s, "Validate of an altered certificate", altered(der)));
            return;
        }
        // Whom a server trusts is its policy (6.1.57 of KMIP 2.1), and
        // nothing makes it trust a certificate no authority it knows signed:
        // one it issued, sent back by value, it has to.
        s.note("the server does not hold valid a self-signed certificate it does not know, "
            + "which KMIP leaves to its policy: the certificate sent is one the server "
            + "issued, read with Get");
        String certificate = issued(s, s.name());
        byte[] value = getCertificate(s, certificate).der();
        int indicator = validateValue(s, "Validate a certificate the server issued", value);
        Session.ensure(indicator == ValidityIndicator.VALID,
            () -> "a certificate the server issued, sent in the request, is "
                + Kit.enumName(Tag.VALIDITY_INDICATOR, indicator));
        expectNotValid(s, () -> validateValue(s, "Validate of an altered certificate", altered(value)));
    }

    private static void validateOnServer(Session s) throws Fail {
        String certificate = issued(s, s.name());
        int indicator = validateStored(s, certificate);
        Session.ensure(indicator == ValidityIndicator.VALID,
            () -> "a certificate the server issued is " + Kit.enumName(Tag.VALIDITY_INDICATOR, indicator));
        byte[] der = altered(getCertificate(s, certificate).der());
        expectNotValid(s, () -> validateStored(s, Kit.register(s, x509Object(der), null)));
    }

    private static void certificates(Session s) {
        s.check(OP, "Certify", "a public key, subject as KMIP attributes",
            "Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); "
                + "Get of the certificate and of the public key; compare the subject and the key",
            Operations::certifyKmipSubject);
        s.check(Area.VENDOR_COSMIAN, "Certify: the subject in its Certificate Attributes", "a public key",
            "Create Key Pair (RSA 2048); Certify (public key; subject inside a structure with Cosmian's extension "
                + "tag); Get of the certificate and of the public key; compare the subject and the key",
            Operations::certifyCosmianSubject);
        s.check(Area.VENDOR_COSMIAN, "Vendor Attribute: requested_validity_days", "7 days",
            "Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute); Get of the "
                + "certificate, which must last 7 days",
            Operations::certifyForDays);
        s.check(Area.VENDOR_COSMIAN, "Vendor Attribute: x509-extension", "Basic Constraints",
            "Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute, with a Basic "
                + "Constraints that is critical and has a path length of 0); Get of the certificate, "
                + "which must have it",
            Operations::certifyWithExtension);
        s.check(OP, "Certify", "a PKCS#10 certificate request, signed by an issuer on the server",
            "Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link "
                + "to the issuer's private key); Get; the subject and the public key are those of the request; verify "
                + "the signature with the issuer's certificate",
            Operations::certifyPkcs10);

        s.check(OP, "Certify", "a PKCS#10 certificate request, signed by an authority of the server",
            "Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; the subject "
                + "and the public key are those of the request",
            Operations::certifyRequestAlone);

        s.check(OP, "Re-certify", "a certificate the server issued",
            "Certify; Get; Activate; Re-certify, with a PKCS#10 request if the server refuses without one; Get "
                + "(another certificate with the same subject and public key, or the request's); Get Attributes (Link)",
            Operations::reCertifyIssued);

        s.check(OP, "Validate", "a certificate in the request",
            "Validate (Certificate: self-signed, made here, or else one the server issued); Validate of the same with "
                + "its signature altered (must not be Valid)",
            Operations::validateInRequest);
        s.check(OP, "Validate", "a certificate on the server",
            "Certify; Validate (Unique Identifier); Get; Register the certificate with its signature altered; Validate "
                + "(its Unique Identifier; must not be Valid)",
            Operations::validateOnServer);
    }

    // ---- Create Split Key, Join Split Key

    /** A way of splitting a key, and into how many parts the checks split. */
    private record SplitMethod(int method, String label, int parts, int threshold) {}

    /** XOR needs every part. */
    private static final List<SplitMethod> SPLIT_METHODS = List.of(
        new SplitMethod(SplitKeyMethod.XOR, "XOR", 3, 3),
        new SplitMethod(SplitKeyMethod.POLYNOMIAL_SHARING_GF_2_8, "Polynomial Sharing GF(2^8)", 5, 3),
        new SplitMethod(SplitKeyMethod.POLYNOMIAL_SHARING_GF_2_16, "Polynomial Sharing GF(2^16)", 5, 3),
        new SplitMethod(SplitKeyMethod.POLYNOMIAL_SHARING_PRIME_FIELD, "Polynomial Sharing Prime Field", 5, 3));

    /** Create Split Key: AES-256 parts of a new key, or of the key {@code of}. */
    private static List<Id> createSplitKey(Session s, SplitMethod how, String of) throws Fail {
        // No Name: it would be one Name on every part, which a server may
        // refuse as not unique.
        Attributes attributes = aes256Attributes();
        CreateSplitKeyRequest request = new CreateSplitKeyRequest().objectType(ObjectType.SPLIT_KEY)
            .splitKeyParts(how.parts()).splitKeyThreshold(how.threshold()).splitKeyMethod(how.method())
            .attributes(attributes);
        if (of != null) {
            request.uniqueIdentifier(of);
        }
        List<Id> ids = listOf(s.go("Create Split Key", request).uniqueIdentifiers());
        for (Id id : ids) {
            s.track(id);
        }
        Session.ensure(ids.size() == how.parts() && ids.stream().map(Id::text).distinct().count() == ids.size(),
            () -> "the server returned " + idsLine(ids) + " for " + how.parts() + " parts");
        return ids;
    }

    /** Create Split Key of a new key, or, with {@code existing}, of a key created first. */
    private static void createSplitKeyNew(Session s, SplitMethod how, boolean existing) throws Fail {
        String of = existing ? Kit.createAes(s, 256, Kit.CIPHER_USAGE) : null;
        List<Id> ids = createSplitKey(s, how, of);
        Item splitKey = Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SPLIT_KEY);
        for (int i = 0; i < ids.size(); i++) {
            Item found = Kit.attribute(s, ids.get(i).text(), Tag.OBJECT_TYPE);
            int part = i + 1;
            Session.ensure(splitKey.equals(found), () -> "the Object Type of part " + part + " is " + maybeLine(found));
        }
    }

    private static void getSplitKeyParts(Session s, SplitMethod how) throws Fail {
        String original = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        List<Id> ids = createSplitKey(s, how, original);
        List<Integer> numbers = new ArrayList<>();
        for (int i = 0; i < ids.size(); i++) {
            Item object = Kit.get(s, ids.get(i).text());
            int part = i + 1;
            if (object == null || object.tag() != Tag.SPLIT_KEY) {
                throw Fail.wrong("part " + part + " is a " + Kit.describe(object));
            }
            int parts = integerOf(object, Tag.SPLIT_KEY_PARTS);
            int threshold = integerOf(object, Tag.SPLIT_KEY_THRESHOLD);
            int method = Kit.childEnumeration(object, Tag.SPLIT_KEY_METHOD);
            Session.ensure(parts == how.parts() && threshold == how.threshold() && method == how.method(),
                () -> "part " + part + " says " + parts + " parts, threshold " + threshold + ", "
                    + Kit.enumName(Tag.SPLIT_KEY_METHOD, method));
            numbers.add(integerOf(object, Tag.KEY_PART_IDENTIFIER));
        }
        java.util.Collections.sort(numbers);
        Session.ensure(numbers.equals(List.of(1, 2, 3)), () -> "the Key Part Identifiers are " + numbers);
    }

    private static void joinSplitKey(Session s, SplitMethod how) throws Fail {
        byte[] material = Kit.bytes(13, 32);
        String original = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, material, Kit.CIPHER_USAGE);
        List<Id> ids = createSplitKey(s, how, original);
        // The last parts, the last one first: as many as the threshold.
        int count = Math.min(how.threshold(), ids.size());
        List<Id> chosen = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            chosen.add(ids.get(ids.size() - 1 - i));
        }
        Id joined = s.go("Join Split Key", new JoinSplitKeyRequest().objectType(ObjectType.SYMMETRIC_KEY)
            .uniqueIdentifiers(chosen).attributes(aes256Attributes())).uniqueIdentifier();
        s.track(joined);
        byte[] key = Kit.getBytes(s, Kit.text(joined));
        Session.ensure(Arrays.equals(key, material), "the joined key is not the key that was split");
    }

    private static void splitKeys(Session s) {
        for (SplitMethod how : SPLIT_METHODS) {
            s.check(OP, "Create Split Key", "a new key, " + how.label(),
                "Create Split Key (" + how.parts() + " parts, threshold " + how.threshold() + ", " + how.label()
                    + ", AES-256); Get Attributes (Object Type) of each part",
                x -> createSplitKeyNew(x, how, false));
            if (how.method() == SplitKeyMethod.XOR) {
                s.check(OP, "Create Split Key", "an existing key, XOR",
                    "Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, XOR); "
                        + "Get Attributes of each part (Object Type)",
                    x -> createSplitKeyNew(x, how, true));
                s.check(Area.OBJECT_TYPE, "Split Key", "Get a part that Create Split Key made",
                    "Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part",
                    x -> getSplitKeyParts(x, how));
            }
            s.check(OP, "Join Split Key", "the threshold of the parts of an existing key, " + how.label(),
                "Register (AES-256); Create Split Key (of that key, " + how.parts() + " parts, threshold "
                    + how.threshold() + ", " + how.label() + "); Join Split Key (" + how.threshold()
                    + " parts); Get; compare",
                x -> joinSplitKey(x, how));
        }
    }

    // ---- Login, Logout, constraints, defaults

    /** The Credential that is a Ticket. */
    private static Item ticketCredential(Item ticket) {
        return Item.structure(Tag.CREDENTIAL, Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.TICKET),
            Item.structure(Tag.CREDENTIAL_VALUE, ticket));
    }

    /**
     * Create on a new connection whose requests carry {@code ticket} (null:
     * none) and not the credential of the run, if it has one.
     */
    private static void createWithTicket(Session s, Item ticket) throws Fail {
        s.reach(new Reach(null, null, null, null, true, null));
        try {
            if (ticket != null) {
                s.withCredential(ticketCredential(ticket));
            }
            Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        } finally {
            s.reach(Reach.RUN);
        }
    }

    private static void logout(Session s, Item ticket) throws Fail {
        s.go("Logout", new LogoutRequest().ticket(ticket));
    }

    private static void loginTicket(Session s) throws Fail {
        boolean without;
        try {
            createWithTicket(s, null);
            without = true;
        } catch (Fail f) {
            without = false;
        }
        if (without) {
            s.note("the server also does it without a Credential (it knows the client by its TLS certificate, or "
                + "asks for none): that it reads the ticket is not proved");
        }
        Item ticket = s.go("Login", new LoginRequest().leaseTime(Item.interval(Tag.LEASE_TIME, 60)).requestCount(5))
            .ticket();
        s.note("ticket of " + length(Kit.childBytes(ticket, Tag.TICKET_VALUE)) + " bytes");
        try {
            createWithTicket(s, ticket);
        } finally {
            try {
                logout(s, ticket);
            } catch (Fail f) {
                // Whether Logout works is another check's business.
            }
        }
    }

    private static void logoutTicket(Session s) throws Fail {
        Item ticket = s.go("Login", new LoginRequest()).ticket();
        createWithTicket(s, ticket);
        logout(s, ticket);
        try {
            createWithTicket(s, ticket);
        } catch (Fail f) {
            s.note("after Logout the ticket is refused with " + refusal(f));
            return;
        }
        throw Fail.wrong("the ticket still works after Logout");
    }

    private static void delegatedLogin(Session s) throws Fail {
        // Rights: one Right, over the operation Get.
        Item rights = Item.structure(Tag.RIGHTS, Item.structure(Tag.RIGHT,
            Item.structure(Tag.OPERATIONS, Item.enumeration(Tag.OPERATION, Operation.GET))));
        s.go("Delegated Login", new DelegatedLoginRequest().rights(rights));
    }

    /**
     * What a check that changes the settings of the whole server needs: nobody
     * runs it by accident where there are other clients.
     */
    static final List<String> OF_THE_SERVER = List.of("--server-settings");

    /** Set Constraints. */
    static void setConstraints(Session s, Item constraints) throws Fail {
        s.go("Set Constraints", new SetConstraintsRequest().constraints(constraints));
    }

    private static Item getConstraints(Session s) throws Fail {
        return s.go("Get Constraints", new GetConstraintsRequest()).constraints();
    }

    private static void setConstraintsAndBack(Session s) throws Fail {
        int[] objectTypes = {ObjectType.CERTIFICATE, ObjectType.SYMMETRIC_KEY, ObjectType.PUBLIC_KEY,
            ObjectType.PRIVATE_KEY, ObjectType.SPLIT_KEY, ObjectType.SECRET_DATA, ObjectType.OPAQUE_OBJECT,
            ObjectType.PGP_KEY, ObjectType.CERTIFICATE_REQUEST};
        List<Item> types = new ArrayList<>();
        for (int type : objectTypes) {
            types.add(Item.enumeration(Tag.OBJECT_TYPE, type));
        }
        Item constraints = Item.structure(Tag.CONSTRAINTS,
            Item.structure(Tag.CONSTRAINT, Item.structure(Tag.OBJECT_TYPES, types)));

        Item got = s.keeping(Settings.CONSTRAINTS, () -> {
            setConstraints(s, constraints);
            return getConstraints(s);
        });
        Session.ensure(constraints.equals(got), () -> "Get Constraints returned " + maybeLine(got));
    }

    private static void getNoConstraints(Session s) throws Fail {
        // KMIP 3.0, 6.1.28: the constraints being applied, which may be the
        // server's own: any it says.
        Item answer = getConstraints(s);
        if (answer != null) {
            s.note(answer.count() + " constraints of the server");
        }
    }

    private static void setDefaultLength(Session s) throws Fail {
        Item defaults = Item.structure(Tag.DEFAULTS_INFORMATION, Item.structure(Tag.OBJECT_DEFAULTS,
            Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
            Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256))));
        s.keeping(Settings.DEFAULTS,
            () -> s.go("Set Defaults", new SetDefaultsRequest().defaultsInformation(defaults)));
    }

    private static void sessions(Session s) {
        s.check(OP, "Login", "a ticket that authenticates later requests",
            "Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, Request Count 5); "
                + "Create with the Ticket as the only Credential",
            Operations::loginTicket);
        s.also(Area.BASE_OBJECT, "Credential");
        s.check(OP, "Logout", "the ticket stops working",
            "Login; Create with the Ticket as the only Credential; Logout (Ticket); the same Create (must fail)",
            Operations::logoutTicket);
        s.check(OP, "Delegated Login", "rights over one operation", "Delegated Login (Rights: Operations [Get])",
            Operations::delegatedLogin);

        s.checkIf(OP, "Set Constraints", "a constraint every object of this suite satisfies, then those of before",
            "Get Constraints; Set Constraints (Object Types: the nine of KMIP 2.1); Get Constraints; Set Constraints "
                + "(those of before, none or else empty); Get Constraints",
            OF_THE_SERVER, Operations::setConstraintsAndBack);
        s.check(OP, "Get Constraints", "with no constraints set by the client", "Get Constraints",
            Operations::getNoConstraints);

        s.checkIf(OP, "Set Defaults", "a default Cryptographic Length for symmetric keys",
            "Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length "
                + "256); Set Defaults (those of before, or none); Query (Query Defaults Information)",
            OF_THE_SERVER, Operations::setDefaultLength);
    }

    // ---- Operations the server is expected to refuse

    private static void getUsageAllocation(Session s) throws Fail {
        // Usage Limits: 1000 objects in total, no count.
        Item limits = Item.structure(Tag.USAGE_LIMITS, Item.longInteger(Tag.USAGE_LIMITS_TOTAL, 1000),
            Item.enumeration(Tag.USAGE_LIMITS_UNIT, UsageLimitsUnit.OBJECT));
        String id = createAes(s, 256, null, limits);
        // An allocation is of the use of the key, and a key is used once it
        // is Active: a server may refuse it before.
        Kit.activate(s, id);
        s.go("Get Usage Allocation", new GetUsageAllocationRequest().uniqueIdentifier(id).usageLimitsCount(10));
    }

    private static void setEndpointRole(Session s) throws Fail {
        try {
            s.go("Set Endpoint Role", new SetEndpointRoleRequest().endpointRole(EndpointRole.SERVER));
        } finally {
            // If the server agreed, the connection is now the other way round.
            s.reconnect();
        }
    }

    /** A request about an asynchronous request nobody made. */
    private interface Asking {
        void ask() throws Fail;
    }

    /**
     * The answer to a request about an asynchronous request nobody made. A server that has the
     * operation either answers or says the value is not one of its own (Invalid Asynchronous
     * Correlation Value, the reason KMIP gives the operation for that): both pass. Any other refusal
     * does not.
     */
    private static void unknownValue(Session s, Asking asking) throws Fail {
        try {
            asking.ask();
        } catch (Fail f) {
            if (!f.refusalReason().equals("Invalid Asynchronous Correlation Value")) {
                throw f;
            }
            s.note("the server says the value is not one of its own, as KMIP has it say");
        }
    }

    private static void unsupported(Session s) {
        s.check(OP, "Archive", "a key", "Create; Archive",
            x -> x.go("Archive", new ArchiveRequest().uniqueIdentifier(Kit.createAes(x, 256, Kit.CIPHER_USAGE))));
        // Recover is for an object that is archived (KMIP 2.1, section 6.1.42): of one that is not, a
        // server may say it has nothing to recover.
        s.check(OP, "Recover", "a key", "Create; Archive; Recover; Get", x -> {
            String id = Kit.createAes(x, 256, Kit.CIPHER_USAGE);
            x.go("Archive", new ArchiveRequest().uniqueIdentifier(id));
            x.go("Recover", new RecoverRequest().uniqueIdentifier(id));
            Kit.get(x, id);
        });
        s.check(OP, "Obtain Lease", "a key", "Create; Obtain Lease", x -> x.go("Obtain Lease",
            new ObtainLeaseRequest().uniqueIdentifier(Kit.createAes(x, 256, Kit.CIPHER_USAGE))));
        s.check(OP, "Get Usage Allocation", "a key with Usage Limits",
            "Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10)", Operations::getUsageAllocation);
        s.check(OP, "Cancel", "an unknown Asynchronous Correlation Value",
            "Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one "
                + "of its own",
            x -> unknownValue(x,
                () -> x.go("Cancel", new CancelRequest().asynchronousCorrelationValue(Kit.bytes(14, 8)))));
        s.check(OP, "Poll", "an unknown Asynchronous Correlation Value",
            "Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one "
                + "of its own",
            x -> unknownValue(x,
                () -> x.go("Poll", new PollRequest().asynchronousCorrelationValue(Kit.bytes(14, 8)))));
        s.check(OP, "Process", "an unknown Asynchronous Correlation Value",
            "Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one "
                + "of its own",
            x -> unknownValue(x,
                () -> x.go("Process", new ProcessRequest().asynchronousCorrelationValue(Kit.bytes(14, 8)))));
        s.check(OP, "Query Asynchronous Requests", "all requests", "Query Asynchronous Requests with no filter",
            x -> x.go("Query Asynchronous Requests", new QueryAsynchronousRequestsRequest()));
        s.check(OP, "Notify", "sent by the client", "Notify (Unique Identifier, Attributes: State) as a client request",
            x -> x.go("Notify", new NotifyRequest().uniqueIdentifier("kmipkit-interop-notify")
                .attributes(new Attributes().addEnumeration(Tag.STATE, State.ACTIVE))));
        s.check(OP, "Put", "sent by the client",
            "Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request",
            x -> x.go("Put", new PutRequest().uniqueIdentifier("kmipkit-interop-put").putFunction(PutFunction.NEW)
                .object(Kit.symmetricKey(Kit.bytes(15, 16), CryptographicAlgorithm.AES, 128))));
        s.check(OP, "Set Endpoint Role", "the client asks to be the server", "Set Endpoint Role (Server)",
            Operations::setEndpointRole);
        // C_Initialize is 1: its place in CK_FUNCTION_LIST_3_0 (KMIP 2.1
        // §11.38). The input is the version of the interface: what the profile
        // sends (PKCS11-M-1).
        s.check(OP, "PKCS#11", "C_Initialize", "PKCS#11 (Function 1, C_Initialize)",
            x -> x.go("PKCS#11", new Pkcs11Request().function(io.github.kmipkit.spec.Pkcs11Function.C_INITIALIZE).inputParameters(new byte[] {1})));
        s.check(OP, "Interop", "Begin", "Interop (Begin, an identifier)", x -> x.go("Interop",
            new InteropRequest().interopFunction(InteropFunction.BEGIN).interopIdentifier("kmipkit-interop")));
        // Never sent, whatever the options: the server that does it makes invalid
        // the credential of whoever asks (KMIP 2.1, section 6.1.48; 3.0 the same).
        s.notRun(OP, "Re-Provision", "never sent", "nothing", "it would make the credential of this run invalid");
    }
}
