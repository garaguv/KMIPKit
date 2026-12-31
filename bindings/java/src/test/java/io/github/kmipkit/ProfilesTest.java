package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.vendors.Cosmian;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;

/**
 * Server profiles and the settings of a connection, a call and a batch: what
 * reaches the wire for each setting, in both of its forms, and which level
 * decides (a call, then the connection, then the profile, then the
 * standard). The echo server of kmipkit-test-server answers each request
 * with a failure whose message is the request as it arrived, so the error of
 * each call carries what the client wrote, through the whole path a request
 * takes (crates/kmipkit/tests/profiles.rs is the same in Rust). Detection
 * runs against the servers of {@link TestServer#IDENTITIES}, which say they
 * are a product at a version. Loading a profile is {@link ProfileLoadingTest},
 * in a JVM of its own: a loaded profile lasts as long as the process, and
 * the hints of every other test would name it.
 */
class ProfilesTest {
    /** 2001-01-01T00:00:00Z. */
    private static final long DATE = 978_307_200L;

    private static final String NUMBERS = "\"CryptographicUsageMask\",\"type\":\"Integer\",\"value\":12}";
    private static final String NAMES = "\"value\":\"Encrypt|Decrypt\"}";
    private static final String HEXADECIMAL = "\"tag\":\"ObjectType\",\"type\":\"Enumeration\",\"value\":\"0x00000002\"}";
    private static final String SYMMETRIC_KEY = "\"tag\":\"ObjectType\",\"type\":\"Enumeration\",\"value\":\"SymmetricKey\"}";

    /** A Create with a mask, an enumeration, a number and a date. */
    private static CreateRequest create() {
        return new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
            .addDateTime(Tag.ACTIVATION_DATE, DATE));
    }

    /** The document the echo server received: the message of its failure. */
    private static String echoed(Runnable call) {
        KmipException failure = assertThrows(KmipException.class, call::run);
        return echoed(failure);
    }

    private static String echoed(Throwable thrown) {
        Throwable cause = thrown instanceof CompletionException ? thrown.getCause() : thrown;
        KmipException failure = assertInstanceOf(KmipException.class, cause);
        assertEquals(ErrorKind.SERVER, failure.kind(), failure.toString());
        assertNotNull(failure.resultMessage(), failure.toString());
        return failure.resultMessage();
    }

    private static String sent(Client client, Call call) {
        return echoed(() -> client.send(create(), call));
    }

    private static void contains(String sent, String expected) {
        assertTrue(sent.contains(expected), () -> expected + " in " + sent);
    }

    /**
     * A setting, as the connection and as a call say it, and the text its
     * other form writes, then the text of the standard form, in JSON and in
     * XML.
     */
    record Case(String name, UnaryOperator<ClientOptions> connection, UnaryOperator<Call> call,
                String json, String standardJson, String xml, String standardXml) {}

    static List<Case> cases() {
        return List.of(
            new Case("maskNames",
                o -> o.maskNames(MaskNames.NUMBER), c -> c.maskNames(MaskNames.NUMBER),
                "\"tag\":\"CryptographicUsageMask\",\"type\":\"Integer\",\"value\":12}",
                "\"tag\":\"CryptographicUsageMask\",\"type\":\"Integer\",\"value\":\"Encrypt|Decrypt\"}",
                "<CryptographicUsageMask type=\"Integer\" value=\"12\"/>",
                "<CryptographicUsageMask type=\"Integer\" value=\"Encrypt Decrypt\"/>"),
            new Case("enumerationNames",
                o -> o.enumerationNames(EnumerationNames.HEXADECIMAL),
                c -> c.enumerationNames(EnumerationNames.HEXADECIMAL),
                HEXADECIMAL, SYMMETRIC_KEY,
                "<ObjectType type=\"Enumeration\" value=\"0x00000002\"/>",
                "<ObjectType type=\"Enumeration\" value=\"SymmetricKey\"/>"),
            new Case("tagNames",
                o -> o.tagNames(TagNames.HEXADECIMAL), c -> c.tagNames(TagNames.HEXADECIMAL),
                "{\"tag\":\"0x420078\",", "{\"tag\":\"RequestMessage\",",
                "<TTLV tag=\"0x420078\">", "<RequestMessage>"),
            new Case("jsonNumbers",
                o -> o.jsonNumbers(JsonNumbers.HEXADECIMAL), c -> c.jsonNumbers(JsonNumbers.HEXADECIMAL),
                "\"tag\":\"ProtocolVersionMajor\",\"type\":\"Integer\",\"value\":\"0x00000002\"}",
                "\"tag\":\"ProtocolVersionMajor\",\"type\":\"Integer\",\"value\":2}",
                // XML has one form.
                "<ProtocolVersionMajor type=\"Integer\" value=\"2\"/>",
                "<ProtocolVersionMajor type=\"Integer\" value=\"2\"/>"),
            new Case("jsonDateTimes",
                o -> o.jsonDateTimes(JsonDateTimes.HEXADECIMAL), c -> c.jsonDateTimes(JsonDateTimes.HEXADECIMAL),
                "\"tag\":\"ActivationDate\",\"type\":\"DateTime\",\"value\":\"0x000000003A4FC880\"}",
                "\"tag\":\"ActivationDate\",\"type\":\"DateTime\",\"value\":\"2001-01-01T00:00:00+00:00\"}",
                "<ActivationDate type=\"DateTime\" value=\"2001-01-01T00:00:00+00:00\"/>",
                "<ActivationDate type=\"DateTime\" value=\"2001-01-01T00:00:00+00:00\"/>"),
            new Case("structureTypes",
                o -> o.structureTypes(StructureTypes.WRITTEN), c -> c.structureTypes(StructureTypes.WRITTEN),
                "{\"tag\":\"RequestMessage\",\"type\":\"Structure\",\"value\":[",
                "{\"tag\":\"RequestMessage\",\"value\":[",
                "<RequestMessage type=\"Structure\">", "<RequestMessage>"),
            new Case("xmlNamespace",
                o -> o.xmlNamespace(XmlNamespace.WRITTEN), c -> c.xmlNamespace(XmlNamespace.WRITTEN),
                // JSON has no namespace.
                "{\"tag\":\"RequestMessage\",", "{\"tag\":\"RequestMessage\",",
                "<RequestMessage xmlns=\"urn:oasis:tc:kmip:xmlns\">", "<RequestMessage>"));
    }

    @Test
    void everyFormReachesTheWireForTheConnectionAndForACall() {
        TestServer test = TestServer.get();
        for (Encoding encoding : List.of(Encoding.JSON, Encoding.XML)) {
            try (Client standard = Client.connect(test.echoOptions(encoding))) {
                for (Case c : cases()) {
                    String other = encoding == Encoding.XML ? c.xml() : c.json();
                    String form = encoding == Encoding.XML ? c.standardXml() : c.standardJson();
                    String where = encoding + " " + c.name() + ": ";
                    // The standard, unless told.
                    contains(sent(standard, null), form);
                    // Told by the connection.
                    try (Client told = Client.connect(c.connection().apply(test.echoOptions(encoding)))) {
                        contains(sent(told, null), other);
                        // A call that says the standard's form, over the connection.
                        if (!other.equals(form)) {
                            assertFalse(sent(told, new Call()).contains(form), where + "connection");
                        }
                    }
                    // Told by one call: that call only.
                    contains(sent(standard, c.call().apply(new Call())), other);
                    contains(sent(standard, new Call()), form);
                    // A batch of that call.
                    try (Batch batch = standard.batch()) {
                        applyToBatch(c, batch);
                        Receipt<CreateResponse> receipt = batch.add(create());
                        BatchResults results = batch.send();
                        contains(echoed(() -> results.get(receipt)), other);
                    }
                }
            }
        }
    }

    /** The setting of the case on a batch, by the batch's own setter. */
    private static void applyToBatch(Case c, Batch batch) {
        switch (c.name()) {
            case "maskNames" -> batch.maskNames(MaskNames.NUMBER);
            case "enumerationNames" -> batch.enumerationNames(EnumerationNames.HEXADECIMAL);
            case "tagNames" -> batch.tagNames(TagNames.HEXADECIMAL);
            case "jsonNumbers" -> batch.jsonNumbers(JsonNumbers.HEXADECIMAL);
            case "jsonDateTimes" -> batch.jsonDateTimes(JsonDateTimes.HEXADECIMAL);
            case "structureTypes" -> batch.structureTypes(StructureTypes.WRITTEN);
            case "xmlNamespace" -> batch.xmlNamespace(XmlNamespace.WRITTEN);
            default -> throw new IllegalArgumentException(c.name());
        }
    }

    @Test
    void theItemsOfAVendorByNameOrInHexadecimal() {
        TestServer test = TestServer.get();
        Item extension = Item.structure(Cosmian.Tag.CERTIFICATE_ATTRIBUTES);
        String hexadecimal = "{\"tag\":\"0x540001\"";
        String byName = "{\"tag\":\"CertificateAttributes\"";
        // In hexadecimal unless told; by name when one call says so.
        try (Client client = Client.connect(test.echoOptions(Encoding.JSON).vendor(Vendor.of(Cosmian.PRODUCT)))) {
            contains(sent(client, new Call().extension(extension)), hexadecimal);
            contains(sent(client, new Call().extension(extension).extensionNames(ExtensionNames.BY_NAME)), byName);
        }
        // By name when the connection says so; a call goes back to hexadecimal.
        try (Client client = Client.connect(test.echoOptions(Encoding.JSON).vendor(Vendor.of(Cosmian.PRODUCT))
                .extensionNames(ExtensionNames.BY_NAME))) {
            contains(sent(client, new Call().extension(extension)), byName);
            contains(sent(client, new Call().extension(extension).extensionNames(ExtensionNames.HEXADECIMAL)),
                hexadecimal);
        }
        // The profile of Cosmian KMS declares the product and writes its items by name.
        try (Client client = Client.connect(test.echoOptions(Encoding.JSON)
                .profile(Profile.find("Cosmian KMS", "5.30.0")))) {
            contains(sent(client, new Call().extension(extension)), byName);
        }
    }

    @Test
    void aCallComesBeforeTheConnectionWhichComesBeforeTheProfile() {
        TestServer test = TestServer.get();
        Profile profile = Profile.find("Cosmian KMS", "5.30.0");

        // The profile alone: masks as numbers, enumerations in hexadecimal.
        try (Client client = Client.connect(test.echoOptions(Encoding.JSON).profile(profile))) {
            String sent = sent(client, null);
            contains(sent, NUMBERS);
            contains(sent, HEXADECIMAL);
            // A call over the profile.
            sent = sent(client, new Call().maskNames(MaskNames.BY_NAME));
            contains(sent, NAMES);
            contains(sent, HEXADECIMAL);
        }

        // The connection over the profile, whatever the order it was told in.
        for (ClientOptions options : List.of(
                test.echoOptions(Encoding.JSON).profile(profile).maskNames(MaskNames.BY_NAME),
                test.echoOptions(Encoding.JSON).maskNames(MaskNames.BY_NAME).profile(profile))) {
            try (Client client = Client.connect(options)) {
                String sent = sent(client, null);
                contains(sent, NAMES);
                contains(sent, HEXADECIMAL);
                // A call over both.
                contains(sent(client, new Call().maskNames(MaskNames.NUMBER)), NUMBERS);
                sent = sent(client, new Call().enumerationNames(EnumerationNames.BY_NAME));
                contains(sent, SYMMETRIC_KEY);
                contains(sent, NAMES);
            }
        }

        // The settings that are not about writing are taken at every level.
        try (Client client = Client.connect(test.echoOptions(Encoding.JSON).profile(profile)
                .textReading(TextReading.STRICT)
                .unreadableAttributes(UnreadableAttributes.FAIL)
                .negotiation(Negotiation.ONLY_REFUSALS))) {
            contains(sent(client, new Call().textReading(TextReading.LENIENT)
                .unreadableAttributes(UnreadableAttributes.KEEP)), NUMBERS);
        }
    }

    @Test
    void handMadeRequestsPoolsAndAsynchronousPoolsTakeTheSettingsToo() throws Exception {
        TestServer test = TestServer.get();
        Call numbers = new Call().maskNames(MaskNames.NUMBER);
        try (Client client = Client.connect(test.echoOptions(Encoding.JSON))) {
            client.validateRequest(create(), numbers);
            String preview = client.previewRequest(create(), numbers);
            assertTrue(preview.contains("Cryptographic Usage Mask") || preview.contains("CryptographicUsageMask"),
                preview);
        }

        try (Pool pool = Pool.open(test.echoOptions(Encoding.JSON).maskNames(MaskNames.NUMBER), 1);
             Client lent = pool.acquire()) {
            contains(sent(lent, null), NUMBERS);
            contains(sent(lent, new Call().maskNames(MaskNames.BY_NAME)), NAMES);
        }

        Profile profile = Profile.find("cosmian kms", "5.30.0");
        try (AsyncPool pool = AsyncPool.open(test.echoOptions(Encoding.JSON).profile(profile), 1)) {
            CompletableFuture<CreateResponse> profiled = pool.send(create());
            contains(echoed(assertThrows(CompletionException.class, profiled::join)), NUMBERS);
            CompletableFuture<CreateResponse> byName = pool.send(create(), new Call().maskNames(MaskNames.BY_NAME));
            contains(echoed(assertThrows(CompletionException.class, byName::join)), NAMES);
            pool.validateRequest(create(), numbers);
            assertNotNull(pool.previewRequest(create(), numbers));
            try (Batch batch = pool.batch().maskNames(MaskNames.BY_NAME)) {
                Receipt<CreateResponse> receipt = batch.add(create());
                BatchResults results = batch.sendAsync().get(30, TimeUnit.SECONDS);
                contains(echoed(() -> results.get(receipt)), NAMES);
            }
        }
    }

    @Test
    void aProfileKnowsOnlyTheVersionsItWasPreparedFor() {
        Profile profile = Profile.find("Cosmian KMS", "5.30.0");
        assertEquals("Cosmian KMS", profile.product());
        assertEquals("5.30.0", profile.version());
        assertEquals("Cosmian KMS 5.30.0", profile.toString());
        assertEquals(profile, Profile.find("Cosmian KMS", "5.30.0"));
        // By the name of its function in Rust, as a configuration may say it:
        // the same profile, with the product's own name.
        assertEquals(profile, Profile.find("cosmian_kms", "5.30.0"));
        assertEquals("Cosmian KMS", Profile.find("cosmian_kms", "5.30.0").product());

        KmipException newer = assertThrows(KmipException.class, () -> Profile.find("Cosmian KMS", "5.31.0"));
        assertEquals(ErrorKind.INVALID_ARGUMENT, newer.kind());
        assertTrue(newer.getMessage().contains("5.30.0"), newer.getMessage());
        assertTrue(newer.getMessage().contains("ask for the profile of 5.30.0"), newer.getMessage());
        KmipException older = assertThrows(KmipException.class, () -> Profile.find("Cosmian KMS", "5.0.0"));
        assertFalse(older.getMessage().contains("ask for"), older.getMessage());
        ErrorValues asked = older.values().orElseThrow();
        assertEquals(List.of("Cosmian KMS", "5.0.0"), List.of(asked.product(), asked.productVersion()));
        assertTrue(asked.productVersions().contains("5.30.0"), asked.toString());
        KmipException other = assertThrows(KmipException.class, () -> Profile.find("Other KMS", "1.0.0"));
        assertEquals(ErrorKind.INVALID_ARGUMENT, other.kind());
        assertTrue(other.getMessage().contains("Cosmian KMS"), other.getMessage());
        assertThrows(NullPointerException.class, () -> Profile.find(null, "5.30.0"));

        // The options show the profile and the settings, which are values.
        ClientOptions options = new ClientOptions().host("kms").profile(profile).maskNames(MaskNames.NUMBER);
        assertTrue(options.toString().contains("profile=Cosmian KMS 5.30.0"), options.toString());
        assertTrue(options.toString().contains("maskNames=NUMBER"), options.toString());
        assertTrue(new Call().maskNames(MaskNames.NUMBER).toString().contains("maskNames=NUMBER"));
        for (MaskNames names : MaskNames.values()) {
            assertEquals(names, MaskNames.of(names.number()));
        }
        assertEquals(Negotiation.ONLY_REFUSALS, Negotiation.of(Abi.NEGOTIATION_ONLY_REFUSALS));
        assertThrows(IllegalArgumentException.class, () -> TextReading.of(7));
    }

    @Test
    void commonProfileWithoutSettings() {
        for (String[] known : List.of(new String[] {"keytend-kmip-server", "0.10.0", "keytend_kmip_server"},
                new String[] {"PyKMIP", "0.11.0", "pykmip"})) {
            Profile profile = Profile.find(known[0], known[1]);
            assertEquals(profile, Profile.find(known[2], known[1]));
            assertEquals(known[2], profile.name());
            assertTrue(profile.builtIn());
            assertNull(profile.vendor());
            assertNull(profile.identifies());
            assertEquals(List.of(), profile.entries());
            assertEquals(new Settings(), profile.settings());
            assertNull(profile.negotiation());
            for (Encoding encoding : List.of(Encoding.JSON, Encoding.XML)) {
                try (Client with = Client.connect(TestServer.get().echoOptions(encoding).profile(profile));
                     Client without = Client.connect(TestServer.get().echoOptions(encoding))) {
                    assertEquals(sent(without, null), sent(with, null));
                }
            }
            String text = "format: 1\nproduct: " + known[2] + "\nversions: [" + known[1]
                + "]\nsource: mine\nsettings: []\n";
            Profile.loadText(text);
            assertFalse(Profile.find(known[0], known[1]).builtIn());
            assertEquals(1, Profile.all().stream().filter(one -> one.name().equals(known[2])).count());
            assertThrows(KmipException.class, () -> Profile.loadText(text.replace("mine", "another")));
        }
    }

    @Test
    void everyProfileWithWhatItSetsAndWhy() {
        List<Profile> all = Profile.all();
        assertFalse(all.isEmpty());
        Profile cosmian = Profile.find("Cosmian KMS", "5.30.0");
        assertTrue(all.contains(cosmian), all.toString());
        assertEquals("cosmian_kms", cosmian.name());
        assertEquals(Vendor.of(Cosmian.PRODUCT, 5, 30, 0), cosmian.vendor());
        assertEquals(Negotiation.UNREADABLE_IS_REFUSAL, cosmian.negotiation());

        List<Profile.Entry> entries = cosmian.entries();
        Profile.Entry masks = entries.stream().filter(e -> e.setting().equals("mask_names")).findFirst().orElseThrow();
        assertEquals(MaskNames.NUMBER, masks.value());
        assertEquals("5.30.0", masks.since());
        assertEquals(null, masks.until());
        assertTrue(masks.note().date().matches("\\d{4}-\\d{2}-\\d{2}"), masks.note().date());
        assertTrue(masks.note().reason().contains("K2"), masks.note().reason());
        assertNotNull(masks.note().change());
        assertNotNull(masks.note().standard());
        assertNotNull(masks.note().tested());
        assertTrue(entries.stream().anyMatch(e -> e.value() == Negotiation.UNREADABLE_IS_REFUSAL));

        Settings settings = cosmian.settings();
        assertEquals(MaskNames.NUMBER, settings.maskNames());
        assertEquals(EnumerationNames.HEXADECIMAL, settings.enumerationNames());
        assertEquals(UnreadableAttributes.KEEP, settings.unreadableAttributes());
        assertEquals(null, settings.tagNames());
    }

    private static final String COSMIAN = "cosmian|Cosmian KMS|5.30.0";
    private static final String COSMIAN_NEXT = "cosmian|Cosmian KMS|5.31.0";
    private static final String ACME = "acme|Acme KMS|1.0.0";

    private static Profile.Detected detect(TestServer test, String identity) {
        try (Client client = Client.connect(test.identityOptions(identity))) {
            Profile.Detected detected = client.detectProfile();
            // Only a suggestion: the connection goes on as it was.
            assertEquals(new Settings(), client.settings());
            return detected;
        }
    }

    @Test
    void aBuiltInProfileSaysWhereItComesFromAndHowItsServerIsRecognised() {
        Profile cosmian = Profile.find("Cosmian KMS", "5.30.0");
        assertTrue(cosmian.builtIn());
        assertNotNull(cosmian.source());
        Profile.Identifies identifies = cosmian.identifies();
        assertNotNull(identifies);
        assertEquals("cosmian", identifies.vendorIdentification());
        assertEquals("Cosmian KMS", identifies.serverName());
        assertNull(identifies.productName());
        assertEquals(Profile.VersionFrom.SERVER_VERSION, identifies.versionFrom());
        assertEquals(Abi.VERSION_FROM_SERVER_VERSION, Profile.VersionFrom.SERVER_VERSION.number());
        assertNull(Profile.VersionFrom.of(99));
    }

    @Test
    void detectionNamesTheProfileOfAKnownServerAndAppliesNothing() {
        TestServer test = TestServer.get();
        Profile cosmian = Profile.find("Cosmian KMS", "5.30.0");

        Profile.Detected known = detect(test, COSMIAN);
        assertEquals("cosmian", known.vendorIdentification());
        assertEquals("Cosmian KMS", known.serverName());
        assertNull(known.productName());
        assertEquals("5.30.0", known.serverVersion());
        assertEquals("5.30.0", known.version());
        assertEquals("Cosmian KMS", known.product());
        assertEquals(List.of(cosmian), known.profiles());
        assertEquals(cosmian, known.profile());
        assertNull(known.nearest());
        assertTrue(known.toString().contains("its profile: Cosmian KMS 5.30.0"), known.toString());

        // The same through an asynchronous pool, without waiting.
        try (AsyncPool pool = AsyncPool.open(test.identityOptions(COSMIAN), 1)) {
            Profile.Detected detected = pool.detectProfile().join();
            assertEquals(cosmian, detected.profile());
            assertEquals(known.toString(), detected.toString());
        }

        // Another version: no profile, only the nearest older one.
        Profile.Detected next = detect(test, COSMIAN_NEXT);
        assertEquals("Cosmian KMS", next.product());
        assertEquals("5.31.0", next.version());
        assertEquals(List.of(), next.profiles());
        assertNull(next.profile());
        assertEquals(cosmian, next.nearest());
        assertTrue(next.toString().contains("only the program"), next.toString());

        // A product no profile recognises: what it said, and no product.
        Profile.Detected unknown = detect(test, ACME);
        assertEquals("acme", unknown.vendorIdentification());
        assertEquals("Acme KMS", unknown.serverName());
        assertNull(unknown.product());
        assertEquals(List.of(), unknown.profiles());
        assertNull(unknown.nearest());
        assertTrue(unknown.toString().contains("no profile identifies"), unknown.toString());

        // The first server says nothing of itself.
        try (Client client = Client.connect(test.options())) {
            Profile.Detected silent = client.detectProfile();
            assertNull(silent.vendorIdentification());
            assertNull(silent.product());
            assertEquals("the server does not say which product it is", silent.toString());
        }
    }

    @Test
    void anAnswerToQueryIsIdentifiedWithoutAServer() {
        Item information = Item.structure(Tag.SERVER_INFORMATION,
            Item.text(Tag.SERVER_NAME, "Cosmian KMS"),
            Item.text(Tag.SERVER_VERSION, "5.30.0"));
        QueryResponse answer = new QueryResponse(null, null, "COSMIAN", information, null, null, null, null,
            null, null, null, null, null, null, null, null, null, null, null, null, null);
        Profile.Detected detected = Profile.identify(answer);
        assertEquals("COSMIAN", detected.vendorIdentification());
        assertEquals(Profile.find("Cosmian KMS", "5.30.0"), detected.profile());
        assertThrows(NullPointerException.class, () -> Profile.identify(null));
        // Only those two are read, nor given to the library: a value
        // elsewhere that no C structure could hold is no error of it.
        QueryResponse unread = new QueryResponse(null, null, "cosmian", information, List.of("a\0b"), null,
            null, null, null, null, null, null, null, null, null, null, null, null, null, null, null);
        assertEquals(Profile.find("Cosmian KMS", "5.30.0"), Profile.identify(unread).profile());
    }

    @Test
    void settingsAreOneValue() {
        Settings call = new Settings().maskNames(MaskNames.NUMBER);
        Settings connection = new Settings().maskNames(MaskNames.BY_NAME).tagNames(TagNames.HEXADECIMAL);
        Settings used = call.or(connection);
        assertEquals(MaskNames.NUMBER, used.maskNames());
        assertEquals(TagNames.HEXADECIMAL, used.tagNames());
        assertEquals(null, used.jsonNumbers());
        // Immutable: a wither makes a new value.
        assertEquals(null, new Settings().maskNames());
        assertEquals(new Settings().maskNames(MaskNames.NUMBER), call);
        assertEquals(new Settings().maskNames(MaskNames.NUMBER).hashCode(), call.hashCode());
        assertEquals("Settings[maskNames=NUMBER]", call.toString());
        assertEquals("Settings[]", new Settings().toString());
        // Given to options and calls, it sets what it says over what was set.
        ClientOptions options = new ClientOptions().host("kms").tagNames(TagNames.HEXADECIMAL).settings(call);
        assertTrue(options.toString().contains("maskNames=NUMBER"), options.toString());
        assertTrue(options.toString().contains("tagNames=HEXADECIMAL"), options.toString());
        String shown = new Call().jsonNumbers(JsonNumbers.HEXADECIMAL).settings(call).toString();
        assertTrue(shown.contains("maskNames=NUMBER") && shown.contains("jsonNumbers=HEXADECIMAL"), shown);
    }

    @Test
    void settingsGivenToAConnectedClientApplyToTheCallsAfter() {
        TestServer test = TestServer.get();
        try (Client client = Client.connect(test.echoOptions(Encoding.JSON))) {
            assertEquals(new Settings(), client.settings());
            client.setSettings(new Settings().maskNames(MaskNames.NUMBER));
            // A call that says nothing writes as the connection now says.
            contains(sent(client, null), NUMBERS);
            // What a setting does not say stays.
            client.setSettings(new Settings().enumerationNames(EnumerationNames.HEXADECIMAL));
            String sent = sent(client, null);
            contains(sent, NUMBERS);
            contains(sent, HEXADECIMAL);
            assertEquals(new Settings().maskNames(MaskNames.NUMBER).enumerationNames(EnumerationNames.HEXADECIMAL),
                client.settings());
            // A call still comes first.
            contains(sent(client, new Call().maskNames(MaskNames.BY_NAME)), NAMES);
        }
        // The profile's are the connection's where it was told nothing.
        try (Client client = Client.connect(test.echoOptions(Encoding.JSON)
                .profile(Profile.find("Cosmian KMS", "5.30.0")).maskNames(MaskNames.BY_NAME))) {
            Settings settings = client.settings();
            assertEquals(MaskNames.BY_NAME, settings.maskNames());
            assertEquals(EnumerationNames.HEXADECIMAL, settings.enumerationNames());
        }
        // On a client of a pool, until it goes back.
        try (Pool pool = Pool.open(test.echoOptions(Encoding.JSON), 1)) {
            try (Client lent = pool.acquire()) {
                lent.setSettings(new Settings().maskNames(MaskNames.NUMBER));
                contains(sent(lent, null), NUMBERS);
            }
            try (Client lent = pool.acquire()) {
                assertEquals(null, lent.settings().maskNames());
                contains(sent(lent, null), NAMES);
            }
        }
    }

    @Test
    void aBatchTakesSettingsAsOneValue() {
        TestServer test = TestServer.get();
        try (Client client = Client.connect(test.echoOptions(Encoding.JSON));
             Batch batch = client.batch().settings(new Settings().maskNames(MaskNames.NUMBER))) {
            Receipt<CreateResponse> receipt = batch.add(create());
            BatchResults results = batch.send();
            contains(echoed(() -> results.get(receipt)), NUMBERS);
        }
    }

    @Test
    void aRefusalThatSoundsLikeAFormNamesTheSettingAndTheProfileInJava() {
        // The echo server's message is the request: a name that says
        // "invalid" next to a mask makes it sound like a server that did not
        // read the mask, and the hint names what would avoid it.
        TestServer test = TestServer.get();
        try (Client client = Client.connect(test.echoOptions(Encoding.JSON))) {
            KmipException refused = assertThrows(KmipException.class, () -> client.create(create()
                .attributes(new Attributes()
                    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
                    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT)
                    .addName("invalid mask"))));
            String hint = refused.hint();
            assertNotNull(hint, refused.toString());
            assertTrue(hint.contains("`ClientOptions.maskNames(MaskNames.NUMBER)` or `Call.maskNames(MaskNames.NUMBER)`"),
                hint);
            assertTrue(hint.contains("`ClientOptions.profile(Profile.find(product, version))`"), hint);
            assertTrue(hint.contains("`Profile.find(\"Cosmian KMS\", \"5.30.0\")`"), hint);
            assertFalse(hint.contains("kmip_"), hint);
        }
    }

    @Test
    void aListenerWritesItsAnswersInTheFormsItIsTold() throws Exception {
        TestServer test = TestServer.get();
        ListenerOptions options = new ListenerOptions("127.0.0.1:0")
            .certificateFile(test.file("server.pem"))
            .keyFile(test.file("server.key"))
            .caFile(test.file("ca.pem"))
            .encoding(Encoding.JSON)
            .naming(new Naming().hexadecimalTags(true).hexadecimalNumbers(true));
        assertTrue(options.toString().contains("hexadecimalTags=true"), options.toString());
        try (Listener listener = Listener.bind(options)) {
            CompletableFuture<ServeEnd> served = CompletableFuture.supplyAsync(() -> {
                try (Connection connection = listener.accept()) {
                    return connection.serve(new Handler().onQuery((query, version, answer) -> answer));
                }
            });
            try (Client server = Client.connect(test.options().port(listener.port())
                    .encoding(Encoding.JSON).version(KmipVersion.V2_1))) {
                QueryResponse answer = server.query(new QueryRequest()
                    .queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION)));
                String raw = new String(answer.rawJson(), StandardCharsets.UTF_8);
                contains(raw, "{\"tag\":\"0x42007B\",");
                contains(raw, "\"type\":\"Integer\",\"value\":\"0x00000002\"}");
            }
            assertEquals(ServeEnd.CLOSED, served.get(30, TimeUnit.SECONDS));
        }
    }
}
