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
 * <p>The counterpart of verifications/runners/rust/src/checks/operations.rs (and of
 * verifications/runners/c/checks_operations.c, whose report text this one matches):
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
        // [operations/discover-versions/without-a-list]
        // The server says every version it has, and that of this connection is one of them.
        // KMIP: Discover Versions (6.1.16 in 2.0 and 2.1, 6.1.21 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="DiscoverVersions"/>
        //   <RequestPayload/>
        s.check(OP, "Discover Versions", "without a list", "Discover Versions with no Protocol Version",
            Operations::discoverWithoutList);
        // [operations/discover-versions/with-the-client-s-list]
        // Asked for three versions, the server answers with those of the three that it has, in its
        // order of preference, and no other.
        // KMIP: Discover Versions (6.1.16 in 2.0 and 2.1, 6.1.21 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="DiscoverVersions"/>
        //   <RequestPayload>
        //     <ProtocolVersion>
        //       <ProtocolVersionMajor type="Integer" value="3"/>
        //       <ProtocolVersionMinor type="Integer" value="0"/>
        //     </ProtocolVersion>
        //     <ProtocolVersion>
        //       <ProtocolVersionMajor type="Integer" value="2"/>
        //       <ProtocolVersionMinor type="Integer" value="1"/>
        //     </ProtocolVersion>
        //     <ProtocolVersion>
        //       <ProtocolVersionMajor type="Integer" value="2"/>
        //       <ProtocolVersionMinor type="Integer" value="0"/>
        //     </ProtocolVersion>
        //   </RequestPayload>
        s.check(OP, "Discover Versions", "with the client's list",
            "Discover Versions with Protocol Version 3.0, 2.1, 2.0", Operations::discoverWithList);

        // [operations/query/operations-objects-server]
        // The server says its operations, its types of object and who it is: none of the three may
        // be missing.
        // It makes 2 checks: Query | Server Information.
        // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0); Server Information (7.31 in
        // 2.0, 7.37 in 2.1, 7.38 in 3.0).
        // It sends, in KMIP 2.1, for Query:
        //   <Operation type="Enumeration" value="Query"/>
        //   <RequestPayload>
        //     <QueryFunction type="Enumeration" value="QueryOperations"/>
        //     <QueryFunction type="Enumeration" value="QueryObjects"/>
        //     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
        //   </RequestPayload>
        s.check(OP, "Query", "operations, objects, server information",
            "Query with Query Operations, Query Objects, Query Server Information", Operations::queryMain);
        s.also(Area.BASE_OBJECT, "Server Information");

        for (QueryAsked asked : OTHER_QUERIES) {
            String sent = "Query with " + asked.label();
            // The operation works when the server answers; the base object
            // counts as supported only if the answer carries it.
            // [operations/query/other-functions]
            // The server answers each of the other functions of Query. What it answers is looked at
            // in the base objects.
            // It makes 11 checks: Query Application Namespaces | Query Extension List | Query
            // Extension Map | Query Attestation Types | and more.
            // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
            // It sends, in KMIP 2.1, for Query Application Namespaces (in the others change
            // QueryFunction):
            //   <Operation type="Enumeration" value="Query"/>
            //   <RequestPayload>
            //     <QueryFunction type="Enumeration" value="QueryApplicationNamespaces"/>
            //   </RequestPayload>
            s.check(OP, "Query", asked.label(), sent, x -> query(x, "Query", asked.function()));
            if (asked.baseObject() != null) {
                // [base-objects/of-query]
                // The answer to that function has the structure it asks for. One of a server that
                // has nothing to tell of is not run, and is no failure.
                // It makes 6 checks: Extension Information: returned by Query Extension List |
                // Extension Information: returned by Query Extension Map | RNG Parameters: returned
                // by Query RNGs | Validation Information: returned by Query Validations | and more.
                // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
                // It sends, in KMIP 2.1, for RNG Parameters: returned by Query RNGs:
                //   <Operation type="Enumeration" value="Query"/>
                //   <RequestPayload>
                //     <QueryFunction type="Enumeration" value="QueryRNGs"/>
                //   </RequestPayload>
                s.check(Area.BASE_OBJECT, asked.baseObject(), "returned by " + asked.label(), sent,
                    x -> queryBaseObject(x, asked));
            }
        }

        // [operations/ping/plain]
        // The server answers a request that has nothing in it.
        // KMIP: Ping (6.1.36 in 2.1, 6.1.43 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Ping"/>
        //   <RequestPayload/>
        s.check(OP, "Ping", "plain", "Ping", x -> x.go("Ping", new PingRequest()));
        // [operations/log/a-message]
        // The server takes a line for its log.
        // KMIP: Log (6.1.28 in 2.0, 6.1.29 in 2.1, 6.1.35 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Log"/>
        //   <RequestPayload>
        //     <LogMessage type="TextString" value="kmipkit-interop: a line for the server's log"/>
        //   </RequestPayload>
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
            // A server may forget a destroyed object altogether, and says so.
            if (!Kit.isGone(f)) {
                throw f;
            }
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
        // [operations/create/aes-256-symmetric-key]
        // The server makes an AES key: Get gives 32 bytes, and its State is Pre-Active because no
        // Activation Date was asked for.
        // KMIP: Create (6.1.8); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //   </RequestPayload>
        s.check(OP, "Create", "AES-256 symmetric key",
            "Create (Symmetric Key, AES, 256, Encrypt|Decrypt, Name); Get; Get Attributes (State)",
            Operations::createAes256);

        // [operations/get/a-deactivated-key]
        // The server still gives a key that is Deactivated: somebody may have to decrypt what it
        // encrypted.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67
        // in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Get", "a Deactivated key", "Create; Activate; Revoke (Cessation of Operation), or Deactivate in KMIP 3.0; Get",
            x -> getRevoked(x, RevocationReasonCode.CESSATION_OF_OPERATION, State.DEACTIVATED));
        // [operations/get/a-compromised-key]
        // The server still gives a key that is Compromised: somebody may have to decrypt what it
        // encrypted.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67
        // in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Get", "a Compromised key", "Create; Activate; Revoke (Key Compromise); Get",
            x -> getRevoked(x, RevocationReasonCode.KEY_COMPROMISE, State.COMPROMISED));

        // [operations/activate/a-pre-active-key]
        // A key that is Pre-Active is Active after it.
        // KMIP: Activate (6.1.1); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Activate"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Activate", "a Pre-Active key", "Create; Activate; Get Attributes (State)",
            Operations::activatePreActive);

        // [operations/revoke/cessation-of-operation]
        // An Active key that is revoked because it is no longer used stops being Active: it is
        // Deactivated in KMIP 2.x, and Compromised in 3.0, which has Deactivate for the other.
        // KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Revocation Reason (4.47 in
        // 2.0 and 2.1, 4.53 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Revoke"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <RevocationReason>
        //       <RevocationReasonCode type="Enumeration" value="CessationOfOperation"/>
        //       <RevocationMessage type="TextString" value="kmipkit interoperability test"/>
        //     </RevocationReason>
        //   </RequestPayload>
        s.check(OP, "Revoke", "Cessation of Operation",
            "Create; Activate; Revoke (Cessation of Operation); Get Attributes (State)", Operations::revokeCessation);
        // [operations/revoke/key-compromise-with-a-compromise]
        // An Active key that is revoked because somebody else may have it is Compromised, and the
        // server takes the date since when.
        // KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Compromise Occurrence Date
        // (4.11); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Revoke"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <RevocationReason>
        //       <RevocationReasonCode type="Enumeration" value="KeyCompromise"/>
        //     </RevocationReason>
        //     <CompromiseOccurrenceDate type="DateTime" value="2023-11-14T22:13:20+00:00"/>
        //   </RequestPayload>
        s.check(OP, "Revoke", "Key Compromise with a Compromise Occurrence Date",
            "Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (State)",
            Operations::revokeCompromiseDate);

        // [operations/destroy/a-pre-active-key]
        // After it, Get of the key fails; if the server still has its record, the State is
        // Destroyed.
        // KMIP: Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0); State (4.50 in 2.0, 4.57 in 2.1,
        // 4.67 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Destroy"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Destroy", "a Pre-Active key", "Create; Get; Destroy; Get (must fail); Get Attributes (State)",
            Operations::destroyPreActive);
        // [operations/destroy/an-active-key-is-refused]
        // An Active key cannot be destroyed: the server refuses. That is what passes.
        // KMIP: Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Destroy"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Destroy", "an Active key is refused", "Create; Activate; Destroy (must fail)",
            Operations::destroyActive);

        // [operations/locate/by-name]
        // Locate by a Name gives the one object that has it.
        // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0); Name (4.32 in 2.0 and 2.1,
        // 4.36 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <Attributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //   </RequestPayload>
        s.check(OP, "Locate", "by Name", "Create with a Name; Locate (Name)", Operations::locateByName);
        // [operations/locate/by-several-attributes]
        // Every attribute has to match: Locate finds the key by four of them, and nothing when any
        // of the last three has another value.
        // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <Attributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <ObjectType type="Enumeration" value="SymmetricKey"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="192"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(OP, "Locate", "by several attributes",
            "Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length); Locate (Name and "
                + "another value of each of the other three in turn, which must find nothing)",
            Operations::locateBySeveral);
        // [operations/locate/maximum-items-and-offset-items]
        // Of three keys, Maximum Items 2 gives two, and Offset Items 2 the one that is left:
        // together, the three.
        // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <MaximumItems type="Integer" value="2"/>
        //     <Attributes>
        //       <ApplicationSpecificInformation>
        //         <ApplicationNamespace type="TextString" value="$NAME_0"/>
        //         <ApplicationData type="TextString" value="paging"/>
        //       </ApplicationSpecificInformation>
        //     </Attributes>
        //   </RequestPayload>
        s.check(OP, "Locate", "Maximum Items and Offset Items",
            "Create three keys with one Application Specific Information; Locate (the attribute) with Maximum "
                + "Items 2, then Offset Items 2",
            Operations::locatePages);
        // [operations/locate/without-maximum-items-the-server-s]
        // A server that gives fewer objects than it says it found gives others from the Offset
        // Items on. Located Items is never less than what it gave.
        // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <Attributes/>
        //   </RequestPayload>
        s.check(OP, "Locate", "without Maximum Items: the server's own limit, and Offset Items past it",
            "Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate again with Offset"
                + " Items",
            Operations::locateServerLimit);
        // [operations/locate/by-state]
        // An Active key is found by its Name and the State Active, and not by the State Pre-Active.
        // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0); State (4.50 in 2.0, 4.57 in
        // 2.1, 4.67 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <Attributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <State type="Enumeration" value="Active"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(OP, "Locate", "by State", "Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active)",
            Operations::locateByState);

        // [operations/check/cryptographic-usage-mask]
        // A key that may encrypt passes a Check for Encrypt. For Sign the server refuses, or gives
        // the mask that is not met and no identifier.
        // KMIP: Check (6.1.7); Cryptographic Usage Mask (4.17 in 2.0 and 2.1, 4.19 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Check"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicUsageMask type="Integer" value="Encrypt"/>
        //   </RequestPayload>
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
        // [operations/register/aes-256-symmetric-key]
        // Get gives the same bytes that were registered.
        // It makes 4 checks: Register | Get | Key Block | Key Value.
        // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0).
        // It sends, in KMIP 2.1, for Register:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <SymmetricKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //       </KeyBlock>
        //     </SymmetricKey>
        //   </RequestPayload>
        s.check(OP, "Register", "AES-256 symmetric key", "Register (Symmetric Key, Raw key block); Get",
            Operations::registerAes256);
        s.also(OP, "Get");
        s.also(Area.BASE_OBJECT, "Key Block");
        s.also(Area.BASE_OBJECT, "Key Value");

        // Cosmian KMS sends Short Unique Identifier as a Text String, which the
        // library rejects; the second variant reads the response accepting it,
        // to check the rest.
        // [operations/export/attributes]
        // Export gives the bytes of the key and its attributes. The second check takes a Short
        // Unique Identifier that comes as text, which KMIP does not say, so that the rest can be
        // read.
        // It makes 2 checks: a symmetric key with its attributes, as the library reads it | a
        // symmetric key with its attributes, accepting a Text String as Short Unique Identifier.
        // KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Short Unique Identifier (4.49 in
        // 2.0, 4.56 in 2.1, 4.62 in 3.0).
        // It sends, in KMIP 2.1, for a symmetric key with its attributes, as the library reads it:
        //   <Operation type="Enumeration" value="Export"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Export", "a symmetric key with its attributes, as the library reads it",
            "Register (AES-256); Activate; Export", x -> exportSymmetric(x, false));
        // [operations/export/attributes]
        // Export gives the bytes of the key and its attributes. The second check takes a Short
        // Unique Identifier that comes as text, which KMIP does not say, so that the rest can be
        // read.
        // It makes 2 checks: a symmetric key with its attributes, as the library reads it | a
        // symmetric key with its attributes, accepting a Text String as Short Unique Identifier.
        // KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Short Unique Identifier (4.49 in
        // 2.0, 4.56 in 2.1, 4.62 in 3.0).
        // It sends, in KMIP 2.1, for a symmetric key with its attributes, as the library reads it:
        //   <Operation type="Enumeration" value="Export"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Export",
            "a symmetric key with its attributes, accepting a Text String as Short Unique Identifier",
            "Register (AES-256); Activate; Export", x -> exportSymmetric(x, true));

        // [operations/import/what-export-returned-under-a-new]
        // What Export gave can be imported under an identifier that the client chooses: the new
        // object has the same bytes, and is Active as the first.
        // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Export (6.1.18 in 2.0 and
        // 2.1, 6.1.24 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Import"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <State type="Enumeration" value="Active"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <ActivationDate type="DateTime" value="$NOW"/>
        //     </Attributes>
        //     <SymmetricKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //       </KeyBlock>
        //     </SymmetricKey>
        //   </RequestPayload>
        s.check(OP, "Import", "what Export returned, under a new identifier",
            "Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique "
                + "Identifier, the exported object and attributes); Get; Get Attributes",
            Operations::importExported);
        // [operations/import/replace-existing]
        // A second Import over the same identifier is refused without Replace Existing, and with it
        // the object has the new bytes.
        // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Import"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <ReplaceExisting type="Boolean" value="true"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //     <SymmetricKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //       </KeyBlock>
        //     </SymmetricKey>
        //   </RequestPayload>
        s.check(OP, "Import", "Replace Existing",
            "Import (new identifier); Import again with Replace Existing and other material; Get",
            Operations::importReplaceExisting);
        // What moving the keys of a server to another needs (docs/transfer.md).
        // [operations/import/a-deactivated-key-of-another-server]
        // The server keeps the State and the dates that the key had in the server it comes from,
        // and its Alternative Name.
        // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); State (4.50 in 2.0, 4.57 in
        // 2.1, 4.67 in 3.0); Alternative Name (4.2).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Import"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <State type="Enumeration" value="Deactivated"/>
        //       <InitialDate type="DateTime" value="2017-07-14T02:40:00+00:00"/>
        //       <ActivationDate type="DateTime" value="2017-07-14T02:41:40+00:00"/>
        //       <DeactivationDate type="DateTime" value="2020-09-13T12:26:40+00:00"/>
        //       <AlternativeName>
        //         <AlternativeNameValue type="TextString" value="$NAME_1"/>
        //         <AlternativeNameType type="Enumeration" value="UninterpretedTextString"/>
        //       </AlternativeName>
        //     </Attributes>
        //     <SymmetricKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //       </KeyBlock>
        //     </SymmetricKey>
        //   </RequestPayload>
        s.check(OP, "Import", "a Deactivated key of another server, with its dates",
            "Import (new Unique Identifier; State Deactivated; Initial, Activation and Deactivation Date; "
                + "Alternative Name); Get Attributes",
            Operations::importOfAnotherServer);
        // [operations/register/a-key-of-another-server-with-its]
        // The server keeps an Activation Date in the past, the Original Creation Date and the
        // Alternative Name, and Locate finds the key by the last one.
        // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Original Creation Date
        // (4.38 in 2.0 and 2.1, 4.43 in 3.0); Alternative Name (4.2).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <ActivationDate type="DateTime" value="2017-07-14T02:41:40+00:00"/>
        //       <OriginalCreationDate type="DateTime" value="2017-07-14T02:40:00+00:00"/>
        //       <AlternativeName>
        //         <AlternativeNameValue type="TextString" value="$NAME_0"/>
        //         <AlternativeNameType type="Enumeration" value="UninterpretedTextString"/>
        //       </AlternativeName>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_1"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <SymmetricKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //       </KeyBlock>
        //     </SymmetricKey>
        //   </RequestPayload>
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
        // [operations/get-attributes/named-attributes]
        // The server gives the six attributes that were asked for, with the values of the Create,
        // and no other.
        // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="State"/>
        //     <AttributeReference type="Enumeration" value="CryptographicAlgorithm"/>
        //     <AttributeReference type="Enumeration" value="CryptographicLength"/>
        //     <AttributeReference type="Enumeration" value="CryptographicUsageMask"/>
        //     <AttributeReference type="Enumeration" value="Name"/>
        //     <AttributeReference type="Enumeration" value="ObjectType"/>
        //   </RequestPayload>
        s.check(OP, "Get Attributes", "named attributes",
            "Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, "
                + "Name, Object Type)",
            Operations::getNamedAttributes);
        // [operations/get-attributes/all]
        // Asked for no attribute in particular, the server gives them all: the State at least. The
        // second check takes a Short Unique Identifier that comes as text, which KMIP does not say,
        // so that the rest can be read.
        // It makes 2 checks: all attributes, as the library reads them | all attributes, accepting
        // a Text String as Short Unique Identifier.
        // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0); Short Unique Identifier
        // (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
        // It sends, in KMIP 2.1, for all attributes, as the library reads them:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Get Attributes", "all attributes, as the library reads them",
            "Create; Get Attributes with no Attribute Reference", x -> getAllAttributes(x, false));
        // [operations/get-attributes/all]
        // Asked for no attribute in particular, the server gives them all: the State at least. The
        // second check takes a Short Unique Identifier that comes as text, which KMIP does not say,
        // so that the rest can be read.
        // It makes 2 checks: all attributes, as the library reads them | all attributes, accepting
        // a Text String as Short Unique Identifier.
        // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0); Short Unique Identifier
        // (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
        // It sends, in KMIP 2.1, for all attributes, as the library reads them:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Get Attributes", "all attributes, accepting a Text String as Short Unique Identifier",
            "Create; Get Attributes with no Attribute Reference", x -> getAllAttributes(x, true));

        // [operations/get-attribute-list/a-symmetric-key]
        // The server says which attributes the key has: those it always has are in the list.
        // KMIP: Get Attribute List (6.1.21 in 2.0 and 2.1, 6.1.27 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributeList"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Get Attribute List", "a symmetric key", "Create; Get Attribute List", Operations::getAttributeList);

        // [operations/add-attribute/a-single-valued-attribute-not-yet]
        // A Comment that the key did not have is there afterwards.
        // KMIP: Add Attribute (6.1.2); Comment (4.9).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="AddAttribute"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <NewAttribute>
        //       <Comment type="TextString" value="added by kmipkit"/>
        //     </NewAttribute>
        //   </RequestPayload>
        s.check(OP, "Add Attribute", "a single-valued attribute not yet set",
            "Create; Add Attribute (Comment); Get Attributes (Comment)", Operations::addSingleValued);
        // [operations/add-attribute/another-instance-of-a-multi-valued]
        // A second Name is there afterwards, beside the first.
        // KMIP: Add Attribute (6.1.2); Name (4.32 in 2.0 and 2.1, 4.36 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="AddAttribute"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <NewAttribute>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </NewAttribute>
        //   </RequestPayload>
        s.check(OP, "Add Attribute", "another instance of a multi-valued attribute",
            "Create with a Name; Add Attribute (a second Name); Get Attributes (Name)", Operations::withTwoNames);

        // [operations/set-attribute/replace-the-value-of-an-attribute]
        // The second value takes the place of the first: the key has one Description.
        // KMIP: Set Attribute (6.1.47 in 2.0, 6.1.51 in 2.1, 6.1.58 in 3.0); Description (4.19 in
        // 2.0 and 2.1, 4.22 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="SetAttribute"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <NewAttribute>
        //       <Description type="TextString" value="first"/>
        //     </NewAttribute>
        //   </RequestPayload>
        s.check(OP, "Set Attribute", "replace the value of an attribute",
            "Create; Set Attribute (Description) twice; Get Attributes (Description)", Operations::setAttributeTwice);

        // [operations/modify-attribute/a-single-valued-attribute]
        // The new Comment takes the place of the one there was.
        // KMIP: Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in 3.0); Comment (4.9).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ModifyAttribute"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <NewAttribute>
        //       <Comment type="TextString" value="after"/>
        //     </NewAttribute>
        //   </RequestPayload>
        s.check(OP, "Modify Attribute", "a single-valued attribute",
            "Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get Attributes",
            Operations::modifySingleValued);
        // [operations/modify-attribute/one-instance-of-a-multi-valued]
        // Of two Names, the one given as Current Attribute changes, and the other stays.
        // KMIP: Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in 3.0); Name (4.32 in 2.0
        // and 2.1, 4.36 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ModifyAttribute"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CurrentAttribute>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </CurrentAttribute>
        //     <NewAttribute>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_1"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </NewAttribute>
        //   </RequestPayload>
        s.check(OP, "Modify Attribute", "one instance of a multi-valued attribute",
            "Create with a Name; Add Attribute (a second Name); Get Attributes; Modify Attribute (Current Attribute: "
                + "the first Name, New Attribute: a third Name); Get Attributes",
            Operations::modifyMultiValued);

        // [operations/delete-attribute/by-attribute-reference]
        // The Comment, named by its tag, is no longer there.
        // KMIP: Delete Attribute (6.1.13 in 2.0 and 2.1, 6.1.18 in 3.0); Comment (4.9).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="DeleteAttribute"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="Comment"/>
        //   </RequestPayload>
        s.check(OP, "Delete Attribute", "by Attribute Reference",
            "Create; Add Attribute (Comment); Get Attributes; Delete Attribute (Attribute Reference: Comment); Get "
                + "Attributes",
            Operations::deleteByReference);
        // [operations/delete-attribute/by-current-attribute]
        // Of two Names, the one given with its value is no longer there, and the other stays.
        // KMIP: Delete Attribute (6.1.13 in 2.0 and 2.1, 6.1.18 in 3.0); Name (4.32 in 2.0 and 2.1,
        // 4.36 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="DeleteAttribute"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CurrentAttribute>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </CurrentAttribute>
        //   </RequestPayload>
        s.check(OP, "Delete Attribute", "by Current Attribute",
            "Create with a Name; Add Attribute (a second Name); Get Attributes; Delete Attribute (Current Attribute: "
                + "the second Name); Get Attributes",
            Operations::deleteByCurrent);

        // [operations/adjust-attribute/increment-an-interval]
        // A Protection Period of 100 seconds that is incremented by 5 is of 105.
        // KMIP: Adjust Attribute (6.1.3); Protection Period (4.43 in 2.0 and 2.1, 4.49 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="AdjustAttribute"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="ProtectionPeriod"/>
        //     <AdjustmentType type="Enumeration" value="Increment"/>
        //     <AdjustmentValue type="Interval" value="5"/>
        //   </RequestPayload>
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
        Kit.isSealed(encrypted.ivCounterNonce(), encrypted.authenticatedEncryptionTag());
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
        // [operations/encrypt/aes-256-gcm-iv-from-the-server]
        // The server makes the IV, because it is asked for a Random IV, and gives it with the tag:
        // OpenSSL opens the result with the key that was registered.
        // It makes 3 checks: Encrypt | Data | Authenticated Encryption Tag.
        // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in
        // 2.0 and 2.1, 4.18 in 3.0).
        // It sends, in KMIP 2.1, for Encrypt:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <RandomIV type="Boolean" value="true"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(24 bytes)"/>
        //   </RequestPayload>
        s.check(OP, "Encrypt", "AES-256-GCM, IV from the server",
            "Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL",
            Operations::encryptGcm);
        s.also(Area.BASE_OBJECT, "Data");
        s.also(Area.BASE_OBJECT, "Authenticated Encryption Tag");
        // [operations/decrypt/aes-256-gcm-encrypted-here]
        // What OpenSSL encrypted with the key that was registered, the server decrypts, with the IV
        // and the tag it is given.
        // KMIP: Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0); Cryptographic Parameters (4.16 in
        // 2.0 and 2.1, 4.18 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Decrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(24 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="0827466584A3C2E1001F3E5D"/>
        //     <AuthenticatedEncryptionTag type="ByteString"
        //         value="BD6AFF6A56C9BBC5008A06C45B9A0E86"/>
        //   </RequestPayload>
        s.check(OP, "Decrypt", "AES-256-GCM, encrypted here",
            "Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag)", Operations::decryptGcm);

        // [operations/sign/rsa-2048-rsassa-pss-with-sha-256]
        // OpenSSL verifies the signature with the public key of the pair that the server made.
        // It makes 2 checks: Sign | Signature Data.
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Cryptographic Parameters (4.16
        // in 2.0 and 2.1, 4.18 in 3.0).
        // It sends, in KMIP 2.1, for Sign:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="PSS"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <SaltLength type="Integer" value="32"/>
        //       <MaskGenerator type="Enumeration" value="MGF1"/>
        //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(20 bytes)"/>
        //   </RequestPayload>
        s.check(OP, "Sign", "RSA-2048, RSASSA-PSS with SHA-256",
            "Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with "
                + "OpenSSL",
            Operations::signPss);
        s.also(Area.BASE_OBJECT, "Signature Data");
        // [operations/signature-verify/rsa-2048-rsassa-pss-with-sha-256]
        // A signature made by OpenSSL is Valid for its data, and is not for other data.
        // KMIP: Signature Verify (6.1.50 in 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="SignatureVerify"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="PSS"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <SaltLength type="Integer" value="32"/>
        //       <MaskGenerator type="Enumeration" value="MGF1"/>
        //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(20 bytes)"/>
        //     <SignatureData type="ByteString" value="(bytes)"/>
        //   </RequestPayload>
        s.check(OP, "Signature Verify", "RSA-2048, RSASSA-PSS with SHA-256, signed here",
            "Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature Verify (valid, then "
                + "altered data)",
            Operations::signatureVerifyPss);

        // [operations/mac/hmac-sha256]
        // The MAC is the one that OpenSSL computes with the same key.
        // It makes 2 checks: MAC | MAC Data.
        // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0).
        // It sends, in KMIP 2.1, for MAC:
        //   <Operation type="Enumeration" value="MAC"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(27 bytes)"/>
        //   </RequestPayload>
        s.check(OP, "MAC", "HMAC-SHA256", "Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL",
            Operations::macHmac);
        s.also(Area.BASE_OBJECT, "MAC Data");
        // [operations/mac-verify/hmac-sha256-computed-here]
        // A MAC computed by OpenSSL is Valid for its data, and is not for other data.
        // KMIP: MAC Verify (6.1.32 in 2.0, 6.1.33 in 2.1, 6.1.39 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="MACVerify"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(27 bytes)"/>
        //     <MACData type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
        s.check(OP, "MAC Verify", "HMAC-SHA256, computed here",
            "Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data)", Operations::macVerifyHmac);

        // [operations/hash/sha-256]
        // The hash is the one that OpenSSL computes.
        // KMIP: Hash (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Hash"/>
        //   <RequestPayload>
        //     <CryptographicParameters>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="616263"/>
        //   </RequestPayload>
        s.check(OP, "Hash", "SHA-256", "Hash (SHA-256); compare with OpenSSL", Operations::hashSha256);

        // [operations/rng-retrieve/32-bytes]
        // The server gives 32 random bytes, and others the second time.
        // It makes 2 checks: RNG Retrieve | Data Length.
        // KMIP: RNG Retrieve (6.1.45 in 2.0, 6.1.49 in 2.1, 6.1.56 in 3.0).
        // It sends, in KMIP 2.1, for RNG Retrieve:
        //   <Operation type="Enumeration" value="RNGRetrieve"/>
        //   <RequestPayload>
        //     <DataLength type="Integer" value="32"/>
        //   </RequestPayload>
        s.check(OP, "RNG Retrieve", "32 bytes", "RNG Retrieve (Data Length 32), twice", Operations::rngRetrieveTwice);
        s.also(Area.BASE_OBJECT, "Data Length");
        // [operations/rng-seed/32-bytes]
        // The server takes a seed, and says how many of its 32 bytes it used.
        // KMIP: RNG Seed (6.1.46 in 2.0, 6.1.50 in 2.1, 6.1.57 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="RNGSeed"/>
        //   <RequestPayload>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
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
        // [operations/create-key-pair/rsa-2048]
        // Get gives a private and a public key, and each has a Link to the other.
        // KMIP: Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0); Link (4.31 in 2.0 and 2.1).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="CreateKeyPair"/>
        //   <RequestPayload>
        //     <CommonAttributes>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //     </CommonAttributes>
        //     <PrivateKeyAttributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0-private"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <CryptographicUsageMask type="Integer" value="Sign"/>
        //     </PrivateKeyAttributes>
        //     <PublicKeyAttributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0-public"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <CryptographicUsageMask type="Integer" value="Verify"/>
        //     </PublicKeyAttributes>
        //   </RequestPayload>
        s.check(OP, "Create Key Pair", "RSA-2048",
            "Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link)", Operations::createKeyPairRsa);

        // [operations/derive-key/pbkdf2-with-hmac-sha256]
        // The key derived from a password is the one that OpenSSL derives with the same salt and
        // iterations.
        // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
        // 2.0, 7.12 in 2.1, 7.13 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="DeriveKey"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <DerivationMethod type="Enumeration" value="PBKDF2"/>
        //     <DerivationParameters>
        //       <CryptographicParameters>
        //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       </CryptographicParameters>
        //       <Salt type="ByteString" value="0C2B4A6988A7C6E504234261809FBEDD"/>
        //       <IterationCount type="Integer" value="1000"/>
        //     </DerivationParameters>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(OP, "Derive Key", "PBKDF2 with HMAC-SHA256",
            "Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 "
                + "iterations, AES-256); Get; compare with OpenSSL",
            Operations::deriveKeyPbkdf2);

        // [operations/re-key/an-active-aes-key]
        // The new key is another object with other bytes, and is linked to the old one, which
        // stays.
        // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Link (4.31 in 2.0 and 2.1).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReKey"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Re-key", "an Active AES key",
            "Create; Activate; Get; Re-key; Get the new key; Get Attributes (Link) of both",
            Operations::reKeyActive);
        // [operations/re-key/with-an-offset]
        // With an Offset of an hour the new key is Pre-Active, and its Activation Date is an hour
        // after its Initial Date.
        // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Activation Date (4.1);
        // Initial Date (4.25 in 2.0 and 2.1, 4.28 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReKey"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <Offset type="Interval" value="3600"/>
        //   </RequestPayload>
        s.check(OP, "Re-key", "with an Offset",
            "Create; Activate; Re-key (Offset 3600); Get Attributes (State, Initial Date, Activation Date)",
            Operations::reKeyWithOffset);

        // [operations/re-key-key-pair/an-active-rsa-2048-pair]
        // Both keys of the new pair are other objects, linked to the old ones.
        // KMIP: Re-key Key Pair (6.1.43 in 2.0, 6.1.47 in 2.1, 6.1.54 in 3.0); Link (4.31 in 2.0
        // and 2.1).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReKeyKeyPair"/>
        //   <RequestPayload>
        //     <PrivateKeyUniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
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
        // [operations/certify/a-public-key-subject-as-kmip]
        // The certificate has the subject that was asked for in the Certificate Attributes and the
        // public key of the pair, and a Link to it.
        // KMIP: Certify (6.1.6); Certificate Attributes (4.6).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Certify"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <Attributes>
        //       <CertificateType type="Enumeration" value="X_509"/>
        //       <CertificateSubjectCN type="TextString" value="$NAME_0"/>
        //       <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
        //       <CertificateSubjectC type="TextString" value="ES"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(OP, "Certify", "a public key, subject as KMIP attributes",
            "Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); "
                + "Get of the certificate and of the public key; compare the subject and the key",
            Operations::certifyKmipSubject);
        // [vendor-cosmian/certify-the-subject-in-its-certificate]
        // Cosmian KMS takes the subject of a certificate in a structure of its own: the certificate
        // has that subject and the public key of the pair.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Certify"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <Attributes>
        //       <CertificateType type="Enumeration" value="X_509"/>
        //       <TTLV tag="0x540001">
        //         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
        //         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
        //         <CertificateSubjectOU type="TextString" value=""/>
        //         <CertificateSubjectEmail type="TextString" value=""/>
        //         <CertificateSubjectC type="TextString" value="ES"/>
        //         <CertificateSubjectST type="TextString" value=""/>
        //         <CertificateSubjectL type="TextString" value=""/>
        //         <CertificateSubjectUID type="TextString" value=""/>
        //         <CertificateSubjectSerialNumber type="TextString" value=""/>
        //         <CertificateSubjectTitle type="TextString" value=""/>
        //         <CertificateSubjectDC type="TextString" value=""/>
        //         <CertificateSubjectDNQualifier type="TextString" value=""/>
        //         <CertificateIssuerCN type="TextString" value=""/>
        //         <CertificateIssuerO type="TextString" value=""/>
        //         <CertificateIssuerOU type="TextString" value=""/>
        //         <CertificateIssuerEmail type="TextString" value=""/>
        //         <CertificateIssuerC type="TextString" value=""/>
        //         <CertificateIssuerST type="TextString" value=""/>
        //         <CertificateIssuerL type="TextString" value=""/>
        //         <CertificateIssuerUID type="TextString" value=""/>
        //         <CertificateIssuerSerialNumber type="TextString" value=""/>
        //         <CertificateIssuerTitle type="TextString" value=""/>
        //         <CertificateIssuerDC type="TextString" value=""/>
        //         <CertificateIssuerDNQualifier type="TextString" value=""/>
        //       </TTLV>
        //     </Attributes>
        //   </RequestPayload>
        s.check(Area.VENDOR_COSMIAN, "Certify: the subject in its Certificate Attributes", "a public key",
            "Create Key Pair (RSA 2048); Certify (public key; subject inside a structure with Cosmian's extension "
                + "tag); Get of the certificate and of the public key; compare the subject and the key",
            Operations::certifyCosmianSubject);
        // [vendor-cosmian/vendor-attribute-requested-validity-days]
        // A Vendor Attribute of Cosmian KMS says how many days a certificate lasts: it lasts seven.
        // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Certify (6.1.6).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Certify"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <Attributes>
        //       <CertificateType type="Enumeration" value="X_509"/>
        //       <TTLV tag="0x540001">
        //         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
        //         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
        //         <CertificateSubjectOU type="TextString" value=""/>
        //         <CertificateSubjectEmail type="TextString" value=""/>
        //         <CertificateSubjectC type="TextString" value="ES"/>
        //         <CertificateSubjectST type="TextString" value=""/>
        //         <CertificateSubjectL type="TextString" value=""/>
        //         <CertificateSubjectUID type="TextString" value=""/>
        //         <CertificateSubjectSerialNumber type="TextString" value=""/>
        //         <CertificateSubjectTitle type="TextString" value=""/>
        //         <CertificateSubjectDC type="TextString" value=""/>
        //         <CertificateSubjectDNQualifier type="TextString" value=""/>
        //         <CertificateIssuerCN type="TextString" value=""/>
        //         <CertificateIssuerO type="TextString" value=""/>
        //         <CertificateIssuerOU type="TextString" value=""/>
        //         <CertificateIssuerEmail type="TextString" value=""/>
        //         <CertificateIssuerC type="TextString" value=""/>
        //         <CertificateIssuerST type="TextString" value=""/>
        //         <CertificateIssuerL type="TextString" value=""/>
        //         <CertificateIssuerUID type="TextString" value=""/>
        //         <CertificateIssuerSerialNumber type="TextString" value=""/>
        //         <CertificateIssuerTitle type="TextString" value=""/>
        //         <CertificateIssuerDC type="TextString" value=""/>
        //         <CertificateIssuerDNQualifier type="TextString" value=""/>
        //       </TTLV>
        //       <Attribute>
        //         <VendorIdentification type="TextString" value="cosmian"/>
        //         <AttributeName type="TextString" value="requested_validity_days"/>
        //         <AttributeValue type="Integer" value="7"/>
        //       </Attribute>
        //     </Attributes>
        //   </RequestPayload>
        s.check(Area.VENDOR_COSMIAN, "Vendor Attribute: requested_validity_days", "7 days",
            "Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute); Get of the "
                + "certificate, which must last 7 days",
            Operations::certifyForDays);
        // [vendor-cosmian/vendor-attribute-x509-extension]
        // A Vendor Attribute of Cosmian KMS says the extensions of a certificate: it has the Basic
        // Constraints that were asked for.
        // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Certify (6.1.6).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Certify"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <Attributes>
        //       <CertificateType type="Enumeration" value="X_509"/>
        //       <TTLV tag="0x540001">
        //         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
        //         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
        //         <CertificateSubjectOU type="TextString" value=""/>
        //         <CertificateSubjectEmail type="TextString" value=""/>
        //         <CertificateSubjectC type="TextString" value="ES"/>
        //         <CertificateSubjectST type="TextString" value=""/>
        //         <CertificateSubjectL type="TextString" value=""/>
        //         <CertificateSubjectUID type="TextString" value=""/>
        //         <CertificateSubjectSerialNumber type="TextString" value=""/>
        //         <CertificateSubjectTitle type="TextString" value=""/>
        //         <CertificateSubjectDC type="TextString" value=""/>
        //         <CertificateSubjectDNQualifier type="TextString" value=""/>
        //         <CertificateIssuerCN type="TextString" value=""/>
        //         <CertificateIssuerO type="TextString" value=""/>
        //         <CertificateIssuerOU type="TextString" value=""/>
        //         <CertificateIssuerEmail type="TextString" value=""/>
        //         <CertificateIssuerC type="TextString" value=""/>
        //         <CertificateIssuerST type="TextString" value=""/>
        //         <CertificateIssuerL type="TextString" value=""/>
        //         <CertificateIssuerUID type="TextString" value=""/>
        //         <CertificateIssuerSerialNumber type="TextString" value=""/>
        //         <CertificateIssuerTitle type="TextString" value=""/>
        //         <CertificateIssuerDC type="TextString" value=""/>
        //         <CertificateIssuerDNQualifier type="TextString" value=""/>
        //       </TTLV>
        //       <Attribute>
        //         <VendorIdentification type="TextString" value="cosmian"/>
        //         <AttributeName type="TextString" value="x509-extension"/>
        //         <AttributeValue type="ByteString" value="(52 bytes)"/>
        //       </Attribute>
        //     </Attributes>
        //   </RequestPayload>
        s.check(Area.VENDOR_COSMIAN, "Vendor Attribute: x509-extension", "Basic Constraints",
            "Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute, with a Basic "
                + "Constraints that is critical and has a path length of 0); Get of the certificate, "
                + "which must have it",
            Operations::certifyWithExtension);
        // [operations/certify/a-pkcs-10-certificate-request-signed]
        // The certificate has the subject and the public key of a request made here, and the issuer
        // named by the Link signed it.
        // KMIP: Certify (6.1.6); Link (4.31 in 2.0 and 2.1).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Certify"/>
        //   <RequestPayload>
        //     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
        //     <CertificateRequestValue type="ByteString" value="(bytes)"/>
        //     <Attributes>
        //       <Link>
        //         <LinkType type="Enumeration" value="PrivateKeyLink"/>
        //         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //       </Link>
        //     </Attributes>
        //   </RequestPayload>
        s.check(OP, "Certify", "a PKCS#10 certificate request, signed by an issuer on the server",
            "Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link "
                + "to the issuer's private key); Get; the subject and the public key are those of the request; verify "
                + "the signature with the issuer's certificate",
            Operations::certifyPkcs10);

        // [operations/certify/a-pkcs-10-certificate-request-signed-2]
        // The certificate has the subject and the public key of a request made here. The server
        // chooses the authority: one that has none refuses.
        // KMIP: Certify (6.1.6).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Certify"/>
        //   <RequestPayload>
        //     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
        //     <CertificateRequestValue type="ByteString" value="(bytes)"/>
        //   </RequestPayload>
        s.check(OP, "Certify", "a PKCS#10 certificate request, signed by an authority of the server",
            "Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; the subject "
                + "and the public key are those of the request",
            Operations::certifyRequestAlone);

        // [operations/re-certify/a-certificate-the-server-issued]
        // The new certificate is another one, of the same subject and public key, and is linked to
        // the old one. A server that refuses is asked again with a certificate request.
        // KMIP: Re-certify (6.1.41 in 2.0, 6.1.45 in 2.1, 6.1.52 in 3.0); Link (4.31 in 2.0 and
        // 2.1).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReCertify"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Re-certify", "a certificate the server issued",
            "Certify; Get; Activate; Re-certify, with a PKCS#10 request if the server refuses without one; Get "
                + "(another certificate with the same subject and public key, or the request's); Get Attributes (Link)",
            Operations::reCertifyIssued);

        // [operations/validate/a-certificate-in-the-request]
        // A good certificate is Valid. The same with its signature altered is not.
        // KMIP: Validate (6.1.51 in 2.0, 6.1.57 in 2.1, 6.1.64 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Validate"/>
        //   <RequestPayload>
        //     <Certificate>
        //       <CertificateType type="Enumeration" value="X_509"/>
        //       <CertificateValue type="ByteString" value="(bytes)"/>
        //     </Certificate>
        //   </RequestPayload>
        s.check(OP, "Validate", "a certificate in the request",
            "Validate (Certificate: self-signed, made here, or else one the server issued); Validate of the same with "
                + "its signature altered (must not be Valid)",
            Operations::validateInRequest);
        // [operations/validate/a-certificate-on-the-server]
        // A certificate that the server issued is Valid by its identifier. The same with its
        // signature altered, registered, is not.
        // KMIP: Validate (6.1.51 in 2.0, 6.1.57 in 2.1, 6.1.64 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Validate"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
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
            // [operations/create-split-key/new-key]
            // The server makes a key and gives an identifier for each part: every one is a Split
            // Key.
            // It makes 4 checks: a new key, XOR | a new key, Polynomial Sharing GF(2^8) | a new
            // key, Polynomial Sharing GF(2^16) | a new key, Polynomial Sharing Prime Field.
            // KMIP: Create Split Key (6.1.10 in 2.0 and 2.1, 6.1.12 in 3.0); Split Key (2.8 in 2.0
            // and 2.1, 2.2.8 in 3.0).
            // It sends, in KMIP 2.1, for a new key, XOR (in the others change SplitKeyMethod,
            // SplitKeyParts):
            //   <Operation type="Enumeration" value="CreateSplitKey"/>
            //   <RequestPayload>
            //     <ObjectType type="Enumeration" value="SplitKey"/>
            //     <SplitKeyParts type="Integer" value="3"/>
            //     <SplitKeyThreshold type="Integer" value="3"/>
            //     <SplitKeyMethod type="Enumeration" value="XOR"/>
            //     <Attributes>
            //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //       <CryptographicLength type="Integer" value="256"/>
            //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
            //     </Attributes>
            //   </RequestPayload>
            s.check(OP, "Create Split Key", "a new key, " + how.label(),
                "Create Split Key (" + how.parts() + " parts, threshold " + how.threshold() + ", " + how.label()
                    + ", AES-256); Get Attributes (Object Type) of each part",
                x -> createSplitKeyNew(x, how, false));
            if (how.method() == SplitKeyMethod.XOR) {
                // [operations/create-split-key/an-existing-key-xor]
                // The server splits a key that it has, and gives an identifier for each part: every
                // one is a Split Key.
                // KMIP: Create Split Key (6.1.10 in 2.0 and 2.1, 6.1.12 in 3.0); Split Key (2.8 in
                // 2.0 and 2.1, 2.2.8 in 3.0).
                // It sends, in KMIP 2.1:
                //   <Operation type="Enumeration" value="CreateSplitKey"/>
                //   <RequestPayload>
                //     <ObjectType type="Enumeration" value="SplitKey"/>
                //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
                //     <SplitKeyParts type="Integer" value="3"/>
                //     <SplitKeyThreshold type="Integer" value="3"/>
                //     <SplitKeyMethod type="Enumeration" value="XOR"/>
                //     <Attributes>
                //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
                //       <CryptographicLength type="Integer" value="256"/>
                //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
                //     </Attributes>
                //   </RequestPayload>
                s.check(OP, "Create Split Key", "an existing key, XOR",
                    "Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, XOR); "
                        + "Get Attributes of each part (Object Type)",
                    x -> createSplitKeyNew(x, how, true));
                // [managed-objects/split-key/get-a-part-that-create-split-key]
                // Get of each part gives a Split Key, and their Key Part Identifiers are 1, 2 and
                // 3.
                // KMIP: Split Key (2.8 in 2.0 and 2.1, 2.2.8 in 3.0); Get (6.1.19 in 2.0 and 2.1,
                // 6.1.25 in 3.0).
                // It sends, in KMIP 2.1:
                //   <Operation type="Enumeration" value="Get"/>
                //   <RequestPayload>
                //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
                //   </RequestPayload>
                s.check(Area.OBJECT_TYPE, "Split Key", "Get a part that Create Split Key made",
                    "Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part",
                    x -> getSplitKeyParts(x, how));
            }
            // [operations/join-split-key/threshold]
            // As many parts as the threshold says make the key that was split, with the same bytes.
            // It makes 4 checks: the threshold of the parts of an existing key, XOR | the threshold
            // of the parts of an existing key, Polynomial Sharing GF(2^8) | the threshold of the
            // parts of an existing key, Polynomial Sharing GF(2^16) | the threshold of the parts of
            // an existing key, Polynomial Sharing Prime Field.
            // KMIP: Join Split Key (6.1.26 in 2.0, 6.1.27 in 2.1, 6.1.33 in 3.0).
            // It sends, in KMIP 2.1, for the threshold of the parts of an existing key, XOR:
            //   <Operation type="Enumeration" value="JoinSplitKey"/>
            //   <RequestPayload>
            //     <ObjectType type="Enumeration" value="SymmetricKey"/>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_2"/>
            //     <Attributes>
            //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //       <CryptographicLength type="Integer" value="256"/>
            //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
            //     </Attributes>
            //   </RequestPayload>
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
        // [operations/login/a-ticket-that-authenticates-later]
        // A Create with the Ticket of the Login as its only Credential is done.
        // It makes 2 checks: Login | Credential.
        // KMIP: Login (6.1.29 in 2.0, 6.1.30 in 2.1, 6.1.36 in 3.0); Ticket (7.33 in 2.0, 7.39 in
        // 2.1, 7.40 in 3.0).
        // It sends, in KMIP 2.1, for Login:
        //   <Operation type="Enumeration" value="Login"/>
        //   <RequestPayload>
        //     <LeaseTime type="Interval" value="60"/>
        //     <RequestCount type="Integer" value="5"/>
        //   </RequestPayload>
        s.check(OP, "Login", "a ticket that authenticates later requests",
            "Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, Request Count 5); "
                + "Create with the Ticket as the only Credential",
            Operations::loginTicket);
        s.also(Area.BASE_OBJECT, "Credential");
        // [operations/logout/the-ticket-stops-working]
        // After the Logout, a Create with the same Ticket is refused.
        // KMIP: Logout (6.1.30 in 2.0, 6.1.31 in 2.1, 6.1.37 in 3.0); Ticket (7.33 in 2.0, 7.39 in
        // 2.1, 7.40 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Logout"/>
        //   <RequestPayload>
        //     <Ticket>
        //       <TicketType type="Enumeration" value="Login"/>
        //       <TicketValue type="ByteString" value="(32 bytes)"/>
        //     </Ticket>
        //   </RequestPayload>
        s.check(OP, "Logout", "the ticket stops working",
            "Login; Create with the Ticket as the only Credential; Logout (Ticket); the same Create (must fail)",
            Operations::logoutTicket);
        // [operations/delegated-login/rights-over-one-operation]
        // The server gives a Ticket for somebody else, with the right to one operation.
        // KMIP: Delegated Login (6.1.12 in 2.0 and 2.1, 6.1.17 in 3.0); Rights (7.29 in 2.0, 7.35
        // in 2.1, 7.36 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="DelegatedLogin"/>
        //   <RequestPayload>
        //     <Rights>
        //       <Right>
        //         <Operations>
        //           <Operation type="Enumeration" value="Get"/>
        //         </Operations>
        //       </Right>
        //     </Rights>
        //   </RequestPayload>
        s.check(OP, "Delegated Login", "rights over one operation", "Delegated Login (Rights: Operations [Get])",
            Operations::delegatedLogin);

        // [operations/set-constraints/a-constraint-every-object-of-this]
        // The server gives back the constraint that was set, and after the check has those of
        // before. Only with --server-settings: it changes what every client gets.
        // KMIP: Set Constraints (6.1.52 in 2.1, 6.1.59 in 3.0); Get Constraints (6.1.22 in 2.1,
        // 6.1.28 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="SetConstraints"/>
        //   <RequestPayload>
        //     <Constraints>
        //       <Constraint>
        //         <ObjectTypes>
        //           <ObjectType type="Enumeration" value="Certificate"/>
        //           <ObjectType type="Enumeration" value="SymmetricKey"/>
        //           <ObjectType type="Enumeration" value="PublicKey"/>
        //           <ObjectType type="Enumeration" value="PrivateKey"/>
        //           <ObjectType type="Enumeration" value="SplitKey"/>
        //           <ObjectType type="Enumeration" value="SecretData"/>
        //           <ObjectType type="Enumeration" value="OpaqueObject"/>
        //           <ObjectType type="Enumeration" value="PGPKey"/>
        //           <ObjectType type="Enumeration" value="CertificateRequest"/>
        //         </ObjectTypes>
        //       </Constraint>
        //     </Constraints>
        //   </RequestPayload>
        s.checkIf(OP, "Set Constraints", "a constraint every object of this suite satisfies, then those of before",
            "Get Constraints; Set Constraints (Object Types: the nine of KMIP 2.1); Get Constraints; Set Constraints "
                + "(those of before, none or else empty); Get Constraints",
            OF_THE_SERVER, Operations::setConstraintsAndBack);
        // [operations/get-constraints/with-no-constraints-set]
        // The server answers, with its constraints or with none.
        // KMIP: Get Constraints (6.1.22 in 2.1, 6.1.28 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetConstraints"/>
        //   <RequestPayload/>
        s.check(OP, "Get Constraints", "with no constraints set by the client", "Get Constraints",
            Operations::getNoConstraints);

        // [operations/set-defaults/a-default-cryptographic-length]
        // The server takes a default length for the symmetric keys, and after the check has the
        // defaults of before. Only with --server-settings: it changes what every client gets.
        // KMIP: Set Defaults (6.1.53 in 2.1, 6.1.60 in 3.0); Defaults Information (7.7 in 2.0, 7.11
        // in 2.1, 7.12 in 3.0).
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
        // [operations/archive/a-key]
        // The server takes a key to its archive.
        // KMIP: Archive (6.1.4).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Archive"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Archive", "a key", "Create; Archive",
            x -> x.go("Archive", new ArchiveRequest().uniqueIdentifier(Kit.createAes(x, 256, Kit.CIPHER_USAGE))));
        // Recover is for an object that is archived (KMIP 2.1, section 6.1.42): of one that is not, a
        // server may say it has nothing to recover.
        // [operations/recover/a-key]
        // A key that was archived can be read again after it.
        // KMIP: Recover (6.1.38 in 2.0, 6.1.42 in 2.1, 6.1.49 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Recover"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Recover", "a key", "Create; Archive; Recover; Get", x -> {
            String id = Kit.createAes(x, 256, Kit.CIPHER_USAGE);
            x.go("Archive", new ArchiveRequest().uniqueIdentifier(id));
            x.go("Recover", new RecoverRequest().uniqueIdentifier(id));
            Kit.get(x, id);
        });
        // [operations/obtain-lease/a-key]
        // The server says for how long the client may keep the key.
        // KMIP: Obtain Lease (6.1.34 in 2.0, 6.1.35 in 2.1, 6.1.42 in 3.0); Lease Time (4.30 in 2.0
        // and 2.1, 4.34 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ObtainLease"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(OP, "Obtain Lease", "a key", "Create; Obtain Lease", x -> x.go("Obtain Lease",
            new ObtainLeaseRequest().uniqueIdentifier(Kit.createAes(x, 256, Kit.CIPHER_USAGE))));
        // [operations/get-usage-allocation/a-key-with-usage-limits]
        // The server lets the client use ten of the thousand objects that the key may protect.
        // KMIP: Get Usage Allocation (6.1.22 in 2.0, 6.1.23 in 2.1, 6.1.29 in 3.0); Usage Limits
        // (4.52 in 2.0, 4.59 in 2.1, 4.69 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetUsageAllocation"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <UsageLimitsCount type="LongInteger" value="10"/>
        //   </RequestPayload>
        s.check(OP, "Get Usage Allocation", "a key with Usage Limits",
            "Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10)", Operations::getUsageAllocation);
        // [operations/cancel/an-unknown-asynchronous-correlation]
        // The server answers, or says that the value is not one of its own: both pass, because
        // nobody made that request.
        // KMIP: Cancel (6.1.5).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Cancel"/>
        //   <RequestPayload>
        //     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
        //   </RequestPayload>
        s.check(OP, "Cancel", "an unknown Asynchronous Correlation Value",
            "Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one "
                + "of its own",
            x -> unknownValue(x,
                () -> x.go("Cancel", new CancelRequest().asynchronousCorrelationValue(Kit.bytes(14, 8)))));
        // [operations/poll/an-unknown-asynchronous-correlation]
        // The server answers, or says that the value is not one of its own: both pass, because
        // nobody made that request.
        // KMIP: Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Poll"/>
        //   <RequestPayload>
        //     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
        //   </RequestPayload>
        s.check(OP, "Poll", "an unknown Asynchronous Correlation Value",
            "Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one "
                + "of its own",
            x -> unknownValue(x,
                () -> x.go("Poll", new PollRequest().asynchronousCorrelationValue(Kit.bytes(14, 8)))));
        // [operations/process/an-unknown-asynchronous-correlation]
        // The server answers, or says that the value is not one of its own: both pass, because
        // nobody made that request.
        // KMIP: Process (6.1.39 in 2.1, 6.1.46 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Process"/>
        //   <RequestPayload>
        //     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
        //   </RequestPayload>
        s.check(OP, "Process", "an unknown Asynchronous Correlation Value",
            "Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one "
                + "of its own",
            x -> unknownValue(x,
                () -> x.go("Process", new ProcessRequest().asynchronousCorrelationValue(Kit.bytes(14, 8)))));
        // [operations/query-asynchronous-requests/all-requests]
        // The server says which asynchronous requests it has, or that it has none.
        // KMIP: Query Asynchronous Requests (6.1.41 in 2.1, 6.1.48 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="QueryAsynchronousRequests"/>
        //   <RequestPayload/>
        s.check(OP, "Query Asynchronous Requests", "all requests", "Query Asynchronous Requests with no filter",
            x -> x.go("Query Asynchronous Requests", new QueryAsynchronousRequestsRequest()));
        // [operations/notify/sent-by-the-client]
        // Notify is a request of a server. The check says what this one does when a client sends
        // it.
        // KMIP: Notify (6.2.2).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Notify"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="kmipkit-interop-notify"/>
        //     <Attributes>
        //       <State type="Enumeration" value="Active"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(OP, "Notify", "sent by the client", "Notify (Unique Identifier, Attributes: State) as a client request",
            x -> x.go("Notify", new NotifyRequest().uniqueIdentifier("kmipkit-interop-notify")
                .attributes(new Attributes().addEnumeration(Tag.STATE, State.ACTIVE))));
        // [operations/put/sent-by-the-client]
        // Put is a request of a server. The check says what this one does when a client sends it.
        // KMIP: Put (6.2.3).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Put"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="kmipkit-interop-put"/>
        //     <PutFunction type="Enumeration" value="New"/>
        //     <SymmetricKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="0F2E4D6C8BAAC9E80726456483A2C1E0"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="128"/>
        //       </KeyBlock>
        //     </SymmetricKey>
        //   </RequestPayload>
        s.check(OP, "Put", "sent by the client",
            "Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request",
            x -> x.go("Put", new PutRequest().uniqueIdentifier("kmipkit-interop-put").putFunction(PutFunction.NEW)
                .object(Kit.symmetricKey(Kit.bytes(15, 16), CryptographicAlgorithm.AES, 128))));
        // [operations/set-endpoint-role/the-client-asks-to-be-the-server]
        // The server agrees to change places with the client in this connection, so that it can
        // send requests.
        // KMIP: Set Endpoint Role (6.1.48 in 2.0, 6.1.54 in 2.1, 6.1.61 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="SetEndpointRole"/>
        //   <RequestPayload>
        //     <EndpointRole type="Enumeration" value="Server"/>
        //   </RequestPayload>
        s.check(OP, "Set Endpoint Role", "the client asks to be the server", "Set Endpoint Role (Server)",
            Operations::setEndpointRole);
        // C_Initialize is 1: its place in CK_FUNCTION_LIST_3_0 (KMIP 2.1
        // §11.38). The input is the version of the interface: what the profile
        // sends (PKCS11-M-1).
        // [operations/pkcs-11/c-initialize]
        // The server does a function of PKCS#11 that it is sent, C_Initialize, and gives its return
        // code.
        // KMIP: PKCS#11 (6.1.35 in 2.0, 6.1.37 in 2.1, 6.1.44 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="PKCS_11"/>
        //   <RequestPayload>
        //     <PKCS_11Function type="Enumeration" value="0x00000001"/>
        //     <PKCS_11InputParameters type="ByteString" value="01"/>
        //   </RequestPayload>
        s.check(OP, "PKCS#11", "C_Initialize", "PKCS#11 (Function 1, C_Initialize)",
            x -> x.go("PKCS#11", new Pkcs11Request().function(io.github.kmipkit.spec.Pkcs11Function.C_INITIALIZE).inputParameters(new byte[] {1})));
        // [operations/interop/begin]
        // The server takes the mark of the beginning of an interoperability test.
        // KMIP: Interop (6.1.25 in 2.0, 6.1.26 in 2.1, 6.1.32 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Interop"/>
        //   <RequestPayload>
        //     <InteropFunction type="Enumeration" value="Begin"/>
        //     <InteropIdentifier type="TextString" value="kmipkit-interop"/>
        //   </RequestPayload>
        s.check(OP, "Interop", "Begin", "Interop (Begin, an identifier)", x -> x.go("Interop",
            new InteropRequest().interopFunction(InteropFunction.BEGIN).interopIdentifier("kmipkit-interop")));
        // Never sent, whatever the options: the server that does it makes invalid
        // the credential of whoever asks (KMIP 2.1, section 6.1.48; 3.0 the same).
        // [operations/re-provision/never-sent]
        // Never sent, with any option: a server that does it takes away the credential of whoever
        // asks.
        // KMIP: Re-Provision (6.1.44 in 2.0, 6.1.48 in 2.1, 6.1.55 in 3.0).
        // No message here: it is not sent.
        s.notRun(OP, "Re-Provision", "never sent", "nothing", "it would make the credential of this run invalid");
    }
}
