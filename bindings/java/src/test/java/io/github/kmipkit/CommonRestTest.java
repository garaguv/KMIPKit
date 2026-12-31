package io.github.kmipkit;

import static io.github.kmipkit.Cases.rows;
import static io.github.kmipkit.Cases.unhex;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.AsynchronousIndicator;
import io.github.kmipkit.spec.CredentialType;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.types.KeyBlock;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * More of the common tests ({@link CommonCasesTest}): the settings in each place that takes them, and what a server
 * that says what it saw is needed for. And what no other test of this package calls.
 */
class CommonRestTest {
    private static final String COSMIAN = "Cosmian KMS";

    /** The values of the lines, by the name of the setting. */
    private static final Map<String, Object> VALUES = Map.ofEntries(
        Map.entry("tag_names", TagNames.HEXADECIMAL),
        Map.entry("enumeration_names", EnumerationNames.HEXADECIMAL),
        Map.entry("mask_names", MaskNames.NUMBER),
        Map.entry("extension_names", ExtensionNames.BY_NAME),
        Map.entry("json_numbers", JsonNumbers.HEXADECIMAL),
        Map.entry("json_date_times", JsonDateTimes.HEXADECIMAL),
        Map.entry("structure_types", StructureTypes.WRITTEN),
        Map.entry("xml_namespace", XmlNamespace.WRITTEN),
        Map.entry("text_reading", TextReading.STRICT),
        Map.entry("unreadable_attributes", UnreadableAttributes.KEEP),
        Map.entry("identifier_check", IdentifierCheck.OFF),
        Map.entry("keep_unread_answer", 4096));

    private static int watch(String how) {
        return Integer.parseInt(TestServer.get().ask("watch " + how).substring("watch ".length()));
    }

    private static ClientOptions to(int port) {
        return TestServer.get().options().port(port).timeout(Duration.ofSeconds(30)).version(KmipVersion.V2_1);
    }

    private static CreateRequest create() {
        return new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .addInteger(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT));
    }

    private static Item field() {
        return Item.structure(Kmip.vendorTag(COSMIAN, "CertificateAttributes"));
    }

    private static boolean has(byte[] whole, byte[] part) {
        return HexFormat.of().formatHex(whole).contains(HexFormat.of().formatHex(part));
    }

    /** What came of a request, in the words of the lines, or what the server says. */
    private static String came(Callable<?> ask) throws Exception {
        try {
            ask.call();
            return "taken";
        } catch (CompletionException | KmipException failure) {
            KmipException error = KmipException.from(failure).orElseThrow();
            if (error.isServer()) {
                return error.resultMessage();
            }
            assertFalse(error.nothingWasSent(), error.toString());
            boolean kept = error.unreadAnswer().filter(
                answer -> answer.text().contains("hunter2")).isPresent();
            return kept ? "kept" : "refused";
        }
    }

    /** Says the setting {@code name} to an object with a method of its name; none if it is null. */
    @SuppressWarnings("unchecked")
    private static <T> T say(T to, String name) throws ReflectiveOperationException {
        if (name == null) {
            return to;
        }
        StringBuilder camel = new StringBuilder();
        for (String word : name.split("_")) {
            camel.append(camel.isEmpty() ? word : Character.toUpperCase(word.charAt(0)) + word.substring(1));
        }
        Object value = VALUES.get(name);
        for (Method method : to.getClass().getMethods()) {
            Class<?>[] takes = method.getParameterTypes();
            if (method.getName().contentEquals(camel) && takes.length == 1
                    && (takes[0].isInstance(value) || (takes[0] == int.class && value instanceof Integer))) {
                return (T) method.invoke(to, value);
            }
        }
        throw new NoSuchMethodException(to.getClass() + "." + camel);
    }

    private static <R extends Response> Receipt<R> added(Batch batch, Request<R> request, List<Item> fields) {
        Receipt<R> receipt = batch.add(request);
        batch.extensions(receipt, fields);
        return receipt;
    }

    private static Call with(List<Item> fields) {
        Call call = new Call();
        fields.forEach(call::extension);
        return call;
    }

    /** What came of {@code request} with the setting said in each place that takes it. */
    private static <R extends Response> Map<String, String> places(
            Callable<ClientOptions> options, Request<R> request, List<Item> fields, String name) throws Exception {
        Map<String, String> found = new LinkedHashMap<>();
        Settings given = say(new Settings(), name);
        for (ClientOptions told : List.of(say(options.call(), name), options.call().settings(given))) {
            try (Client client = Client.connect(told)) {
                found.put("options " + found.size(), came(() -> client.send(request, with(fields))));
            }
        }
        try (Client client = Client.connect(options.call());
             AsyncPool pool = AsyncPool.open(options.call(), 1)) {
            for (Call call : List.of(say(with(fields), name), with(fields).settings(given))) {
                found.put("call " + found.size(), came(() -> client.send(request, call)));
                found.put("pool " + found.size(), came(() -> pool.send(request, call).join()));
            }
            for (boolean whole : new boolean[] {false, true}) {
                try (Batch batch = client.batch(); Batch later = pool.batch()) {
                    for (Batch each : List.of(batch, later)) {
                        if (whole) {
                            each.settings(given);
                        } else {
                            say(each, name);
                        }
                    }
                    Receipt<R> receipt = added(batch, request, fields);
                    found.put("batch " + found.size(), came(() -> batch.send().get(receipt)));
                    Receipt<R> other = added(later, request, fields);
                    found.put("batch of the pool " + found.size(), came(() -> later.sendAsync().join().get(other)));
                }
            }
            client.setSettings(given);
            found.put("open client", came(() -> client.send(request, with(fields))));
            pool.setSettings(given);
            found.put("open pool", came(() -> pool.send(request, with(fields)).join()));
        }
        return found;
    }

    @Test
    void commonSettingsInEachPlace() throws Exception {
        CreateRequest dated = create();
        dated.attributes().addDateTime(Tag.ACTIVATION_DATE, Instant.ofEpochSecond(7));
        for (String[] row : rows("settings_in_each_place")) {
            boolean echo = row[2].equals("json") || row[2].equals("xml");
            int port = echo ? TestServer.get().echoPort : watch(row[2]);
            Callable<ClientOptions> options = () -> to(port).vendor(Vendor.of(COSMIAN))
                .encoding(row[2].equals("xml") ? Encoding.XML : Encoding.JSON);
            String wanted = echo ? new String(unhex(row[3]), StandardCharsets.UTF_8) : row[3];
            for (String name : new String[] {row[0], null}) {
                Map<String, String> places = echo ? places(options, dated, List.of(field()), name)
                    : places(options, new GetAttributesRequest().uniqueIdentifier("fake-1"), List.of(), name);
                assertEquals(12, places.size());
                places.forEach((place, answer) -> assertEquals(name != null,
                    echo ? answer.contains(wanted) : answer.equals(wanted),
                    () -> row[0] + " " + row[2] + ", " + place + ": " + answer));
            }
        }
    }

    @Test
    void commonNamingOfAnItem() {
        for (String[] row : rows("naming_of_an_item")) {
            Encoding encoding = row[1].equals("xml") ? Encoding.XML : Encoding.JSON;
            Item item = Item.decode(Encoding.TTLV, unhex(row[2]));
            byte[] text = unhex(row[3]);
            Naming naming = switch (row[0]) {
                case "mask_numbers" -> new Naming().maskNumbers(true);
                case "hexadecimal_date_times" -> new Naming().hexadecimalDateTimes(true);
                case "hexadecimal_tags" -> new Naming().hexadecimalTags(true);
                case "hexadecimal_enumerations" -> new Naming().hexadecimalEnumerations(true);
                case "hexadecimal_numbers" -> new Naming().hexadecimalNumbers(true);
                case "structure_types" -> new Naming().structureTypes(true);
                case "xml_namespace" -> new Naming().xmlNamespace(true);
                case "vendor_names" -> new Naming().vendor(COSMIAN).vendorNames(true);
                case "strict_reading" -> new Naming().strictReading(true);
                default -> throw new IllegalArgumentException(row[0]);
            };
            if (row[0].equals("strict_reading")) {
                assertThrows(KmipException.class, () -> Item.decode(encoding, text, naming));
                assertEquals(item, Item.decode(encoding, text));
                continue;
            }
            byte[] written = item.encode(encoding, naming);
            assertTrue(has(written, text), () -> row[0] + ": " + new String(written, StandardCharsets.UTF_8));
            assertEquals(item, Item.decode(encoding, written, naming));
            assertFalse(has(item.encode(encoding), text), row[0]);
            assertEquals(item.type() == Item.structure(Tag.ATTRIBUTES).type(), item.isStructure());
        }
    }

    @Test
    void commonNamesOfAnotherVersion() {
        for (String[] row : rows("names_of_another_version")) {
            Encoding encoding = row[0].equals("xml") ? Encoding.XML : Encoding.JSON;
            Item item = Item.decode(Encoding.TTLV, unhex(row[1]));
            byte[] written = item.encode(encoding);
            String text = new String(written, StandardCharsets.UTF_8);
            assertTrue(has(written, unhex(row[2])), text);
            assertFalse(has(written, unhex(row[3])), text);
            assertEquals(item, Item.decode(encoding, written));
        }
    }

    @Test
    void commonBatchThatMayBeAnsweredLater() {
        byte[] indicator = unhex(rows("batch_that_may_be_answered_later").get(0)[0]);
        List<byte[]> sent = new ArrayList<>();
        try (Client client = Client.over(request -> answered(sent, request), KmipVersion.V2_1)) {
            for (boolean later : new boolean[] {true, false}) {
                try (Batch batch = client.batch()) {
                    if (later) {
                        batch.asynchronous(AsynchronousIndicator.MANDATORY);
                    }
                    Receipt<?> receipt = batch.add(new DestroyRequest().uniqueIdentifier("key"));
                    assertEquals(Operation.DESTROY, receipt.operation());
                    assertFalse(batch.send().isEmpty());
                }
            }
        }
        assertEquals(List.of(true, false), sent.stream().map(message -> has(message, indicator)).toList());
    }

    private static byte[] answered(List<byte[]> sent, byte[] request) {
        sent.add(request.clone());
        return Kmip.respond(new Handler(), request).reply();
    }

    @Test
    void commonBatchThatNamesByIndex() {
        List<byte[]> sent = new ArrayList<>();
        try (Client client = Client.over(request -> answered(sent, request), KmipVersion.V2_1);
             Batch batch = client.batch()) {
            batch.add(new DestroyRequest().uniqueIdentifier(Id.index(2)));
            batch.add(new EncryptRequest().data(OperationData.index(1)));
            batch.send();
        }
        for (String[] row : rows("batch_that_names_by_index")) {
            assertTrue(has(sent.get(0), unhex(row[0])), row[0]);
        }
    }

    @Test
    void commonRetryAsItWasSaid() {
        for (String[] row : rows("retry_as_it_was_said")) {
            String[] parts = row[0].split(":");
            Retry given = Retry.of(Integer.parseInt(parts[0]), Duration.ofMillis(Long.parseLong(parts[1])));
            Retry retry = new Retry(given.attempts(), given.delay(),
                parts[2].equals("0") ? given.backoff() : Integer.parseInt(parts[2]),
                parts[3].equals("0") ? given.maxDelay() : Duration.ofMillis(Long.parseLong(parts[3])), List.of());
            try (Client client = Client.connect(to(watch("loses-2")).retry(retry))) {
                took(row[1], () -> client.locate().send());
            }
            ClientOptions closes = to(watch("closes-2")).connectRetry(retry);
            took(row[1], () -> Client.connect(closes).close());
        }
        Retry once = Retry.of(1, Duration.ZERO);
        try (Client client = Client.connect(to(watch("loses-1")).retry(once))) {
            KmipException lost = assertThrows(KmipException.class, () -> client.send(create()));
            assertTrue(lost.isConnectionFailure() && !lost.nothingWasSent(), lost.toString());
        }
        Retry also = new Retry(1, once.delay(), once.backoff(), once.maxDelay(), List.of(Operation.CREATE));
        try (Client client = Client.connect(to(watch("loses-1")).retry(also))) {
            assertFalse(client.send(create()).uniqueIdentifier().text().isEmpty());
        }
        Retry encrypts = new Retry(1, once.delay(), once.backoff(), once.maxDelay(), List.of(Operation.ENCRYPT));
        for (boolean part : new boolean[] {false, true}) {
            try (Client client = Client.connect(to(watch("loses-1")).retry(encrypts))) {
                EncryptRequest encrypt = new EncryptRequest().uniqueIdentifier("a-key").data(new byte[] {1})
                    .initIndicator(part ? true : null);
                KmipException error = assertThrows(KmipException.class, () -> client.send(encrypt));
                assertEquals(part, error.isConnectionFailure(), error.toString());
            }
        }
    }

    private static void took(String least, Runnable task) {
        long started = System.nanoTime();
        task.run();
        long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(took >= Long.parseLong(least) && took < 20_000, () -> took + " ms");
    }

    @Test
    void commonTransferThatCannotBegin(@TempDir Path folder) {
        TestServer server = TestServer.get();
        String[] ports = server.ask("transfer import").split(" ");
        TransferOptions options = new TransferOptions().everything(true).wrappingKey("nothing", "kek-target");
        try (Client from = Client.connect(to(Integer.parseInt(ports[1])));
             Client target = Client.connect(to(Integer.parseInt(ports[2])))) {
            KmipException error = assertThrows(KmipException.class,
                () -> Transfer.run(from, target, "old", folder.resolve("old.journal"), options));
            assertEquals(ErrorKind.CONFIGURATION, error.kind());
            assertTrue(error.getMessage().contains("`nothing`"), error.getMessage());
            assertFalse(error.nothingWasSent());
        }
        assertEquals("holds 1", server.ask("holds " + ports[2]));
    }

    @Test
    void commonTransferThatSaysNothing(@TempDir Path folder) {
        TestServer server = TestServer.get();
        String[] ports = server.ask("transfer import").split(" ");
        Path journal = folder.resolve("old.journal");
        try (Client from = Client.connect(to(Integer.parseInt(ports[1])));
             Client target = Client.connect(to(Integer.parseInt(ports[2])))) {
            for (TransferOptions wrong : List.of(new TransferOptions(),
                new TransferOptions().everything(true).only(List.of("aes")))) {
                KmipException error = assertThrows(KmipException.class,
                    () -> Transfer.run(from, target, "old", journal, wrong));
                assertEquals(ErrorKind.INVALID_ARGUMENT, error.kind());
                assertTrue(error.nothingWasSent());
            }
            TransferReport none = Transfer.run(from, target, "old", journal, new TransferOptions().only(List.of()));
            assertTrue(none.complete() && none.objects().isEmpty());
        }
        assertEquals("holds 1", server.ask("holds " + ports[2]));
    }

    @Test
    void commonTransferJournalOfAnOlderVersion(@TempDir Path folder) throws Exception {
        String[] ports = TestServer.get().ask("transfer import").split(" ");
        Path journal = folder.resolve("old.journal");
        byte[] older = java.util.HexFormat.of().parseHex(Cases.rows("transfer_journal_of_an_older_version").get(0)[0]);
        TransferOptions both = new TransferOptions().only(List.of("aes", "aes-old")).allowClearMaterial(true);
        try (Client from = Client.connect(to(Integer.parseInt(ports[1])));
             Client target = Client.connect(to(Integer.parseInt(ports[2])))) {
            for (TransferOutcome outcome : List.of(TransferOutcome.MOVED, TransferOutcome.ALREADY_THERE)) {
                TransferReport report = Transfer.run(from, target, "old", journal, both);
                assertEquals(List.of(outcome, outcome),
                    report.objects().stream().map(each -> each.outcome()).toList());
                if (outcome == TransferOutcome.MOVED) {
                    Files.write(journal, older);
                }
            }
        }
        assertArrayEquals(older, Files.readAllBytes(journal));
    }

    @Test
    void commonEnvelopeRewrappedAlone(@TempDir Path folder) throws Exception {
        Path plain = Files.writeString(folder.resolve("plain"), "what is sealed");
        Path sealed = folder.resolve("sealed");
        Path opened = folder.resolve("opened");
        byte[] context = "a file".getBytes(StandardCharsets.UTF_8);
        int port = Integer.parseInt(TestServer.get().ask("envelope").substring("envelope ".length()));
        try (Client client = Client.connect(to(port))) {
            List<Id> keys = new ArrayList<>();
            for (int made = 0; made < 2; made++) {
                Id key = client.send(create()).uniqueIdentifier();
                client.activate(key).send();
                keys.add(key);
            }
            try (Envelope envelope = new Envelope(keys.get(0)); Envelope other = new Envelope(keys.get(1))) {
                envelope.sealFile(client, plain, sealed, context);
                envelope.rewrapFile(client, sealed, folder.resolve("second"), keys.get(1));
                envelope.rewrapFile(client, sealed, sealed, keys.get(1).text());
                for (Path file : List.of(folder.resolve("second"), sealed)) {
                    assertEquals(keys.get(1).text(), Envelope.info(file).key());
                    other.openFile(client, file, opened, context);
                    assertEquals("what is sealed", Files.readString(opened));
                }
            }
        }
    }

    /** What a client and an asynchronous pool are told while they are open. */
    private record Open(Changes<Item> add, java.util.function.Predicate<Item> remove, Changes<Vendor> vendor,
            Changes<UnreadableAttributes> unreadable, Changes<Settings> set, java.util.function.Supplier<Settings> settings,
            java.util.function.BiFunction<Request<?>, Call, Object> send) {
        interface Changes<T> extends java.util.function.Consumer<T> {}

        static Open of(Client client) {
            return new Open(client::addCredential, client::removeCredential, client::addVendor,
                what -> client.setSettings(new Settings().unreadableAttributes(what)), client::setSettings, client::settings, client::send);
        }

        static Open of(AsyncPool pool) {
            return new Open(pool::addCredential, pool::removeCredential, pool::addVendor,
                what -> pool.setSettings(new Settings().unreadableAttributes(what)), pool::setSettings, pool::settings,
                (request, call) -> pool.send(request, call).join());
        }
    }

    @Test
    void commonClientChangedWhileOpen() throws Exception {
        Item device = Item.structure(Tag.CREDENTIAL, Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
            Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.DEVICE_SERIAL_NUMBER, "SN-0042")));
        Callable<ClientOptions> echo = () -> to(TestServer.get().echoPort).encoding(Encoding.JSON)
            .extensionNames(ExtensionNames.BY_NAME);
        try (Client client = Client.connect(echo.call()); AsyncPool pool = AsyncPool.open(echo.call(), 1)) {
            for (Open open : List.of(Open.of(client), Open.of(pool))) {
                Callable<String> sent = () -> came(() -> open.send().apply(create(), new Call().extension(field())));
                assertFalse(sent.call().contains("SN-0042"));
                open.add().accept(device);
                assertTrue(sent.call().contains("SN-0042"));
                assertTrue(open.remove().test(device));
                assertFalse(open.remove().test(device));
                String without = sent.call();
                assertTrue(!without.contains("SN-0042") && without.contains("0x540001"), without);
                open.vendor().accept(Vendor.of(COSMIAN));
                String named = sent.call();
                assertTrue(named.contains("CertificateAttributes") && !named.contains("0x540001"), named);
            }
        }
        int given = watch("given");
        try (Client client = Client.connect(to(given)); AsyncPool pool = AsyncPool.open(to(given), 1)) {
            for (Open open : List.of(Open.of(client), Open.of(pool))) {
                Callable<String> sent = () -> came(
                    () -> open.send().apply(new GetAttributesRequest().uniqueIdentifier("fake-1"), new Call()));
                assertEquals("refused", sent.call());
                open.unreadable().accept(UnreadableAttributes.KEEP);
                assertEquals("taken", sent.call());
                open.unreadable().accept(UnreadableAttributes.FAIL);
                assertEquals("refused", sent.call());
                open.set().accept(new Settings().maskNames(MaskNames.NUMBER));
                assertEquals(MaskNames.NUMBER, open.settings().get().maskNames());
            }
        }
    }

    /** What a parameter of a shortcut is given, by its type and the name of the shortcut. */
    private static Object argument(Class<?> type, String shortcut) {
        if (type == String.class) {
            return "key";
        } else if (type == Id.class) {
            return Id.of("key");
        } else if (type == int.class) {
            // An algorithm, a length, a type of object and a tag.
            return shortcut.equals("deleteAttribute") ? Tag.COMMENT : CryptographicAlgorithm.AES;
        } else if (type == byte[].class) {
            return new byte[] {1, 2};
        } else if (type == OperationData.class) {
            return OperationData.outputOf(1);
        } else if (type == VendorAttributeName.class) {
            return new VendorAttributeName("acme", "tier");
        }
        return switch (shortcut) {
            case "register" -> Structures.symmetricKey(new KeyBlock().keyFormatType(KeyFormatType.RAW)
                .keyMaterial(new byte[16]).cryptographicAlgorithm(CryptographicAlgorithm.AES)
                .cryptographicLength(128).item());
            case "revoke" -> Structures.revocationReason(RevocationReasonCode.SUPERSEDED);
            case "deleteAttribute" -> Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.COMMENT);
            default -> Item.text(Tag.COMMENT, "a comment");
        };
    }

    /** Sends what {@code shortcut} makes, whatever comes back. */
    private static void sent(Object from, Method shortcut, Object[] arguments) throws ReflectiveOperationException {
        Object call = shortcut.invoke(from, arguments);
        try {
            Object answer = call.getClass().getMethod("send").invoke(call);
            if (answer instanceof CompletableFuture<?> future) {
                future.handle((response, failure) -> null).join();
            }
        } catch (InvocationTargetException refused) {
            assertTrue(refused.getCause() instanceof KmipException, refused.getCause().toString());
        }
    }

    /** Each shortcut of the asynchronous pool sends what that of the client does. */
    @Test
    void theShortcutsOfTheAsynchronousPoolAreThoseOfTheClient() throws Exception {
        List<byte[]> now = new ArrayList<>();
        List<byte[]> later = new ArrayList<>();
        int shortcuts = 0;
        try (Client client = Client.over(request -> answered(now, request), KmipVersion.V2_1);
             AsyncPool pool = AsyncPool.over(
                 request -> CompletableFuture.completedFuture(answered(later, request)), KmipVersion.V2_1)) {
            for (Method method : AsyncShortcuts.class.getMethods()) {
                // Those of the interface that it extends are in OperationsTest.
                if (method.isSynthetic() || !method.isDefault()
                    || method.getDeclaringClass() != AsyncShortcuts.class
                    // Of KMIP 3.0: nothing is sent in 2.1.
                    || method.getName().endsWith("PrivateKeySeed")) {
                    continue;
                }
                Class<?>[] takes = method.getParameterTypes();
                Object[] arguments = new Object[takes.length];
                for (int i = 0; i < takes.length; i++) {
                    arguments[i] = argument(takes[i], method.getName());
                }
                arguments = ShortcutsTest.arguments(method, arguments);
                sent(pool, method, arguments);
                sent(client, Client.class.getMethod(method.getName(), takes), arguments);
                shortcuts++;
                assertEquals(shortcuts, later.size(), method.toString());
                assertArrayEquals(now.get(shortcuts - 1), later.get(shortcuts - 1), method.toString());
            }
            assertTrue(shortcuts > 50, () -> "found " + later.size());

            // To retire a key is two requests: a Revoke and a Destroy.
            Item reason = Structures.revocationReason(RevocationReasonCode.SUPERSEDED);
            assertThrows(CompletionException.class, () -> pool.retire(Id.of("key"), reason).send().join());
            assertThrows(KmipException.class, () -> client.retire(Id.of("key"), reason).send());
            assertEquals(now.size(), later.size());
            assertArrayEquals(now.get(shortcuts), later.get(shortcuts));
            assertThrows(CompletionException.class, () -> pool.retire("key", reason).send().join());
            assertArrayEquals(now.get(shortcuts), later.get(shortcuts + 1));
        }
    }

    /** Every constant with a number is the one of its number, and no other has it. */
    @Test
    void theConstantsAreFoundByTheirNumber() throws Exception {
        for (Class<?> type : List.of(ConnectionMode.class, DataKind.class, JsonDateTimes.class,
                JsonNumbers.class, StructureTypes.class, TagNames.class, TlsVersion.class, XmlNamespace.class,
                EventKind.class)) {
            Method of = type.getMethod("of", int.class);
            for (Object constant : type.getEnumConstants()) {
                int number = (int) type.getMethod("number").invoke(constant);
                assertEquals(constant, of.invoke(null, number));
            }
            Throwable none = assertThrows(InvocationTargetException.class, () -> of.invoke(null, 999)).getCause();
            assertTrue(none instanceof IllegalArgumentException, type + ": " + none);
        }
    }

    @Test
    void theValuesAProgramMakes() {
        Event event = new Event(EventKind.RETRYING, "again", null, 5, "kms", 5696, 1, 2, "lost", "wait");
        assertEquals(List.of("again", "kms", "lost", "wait"),
            List.of(event.text(), event.host(), event.error(), event.hint()));
        assertEquals(0, event.durationMicros());

        KmipLibraryException error = new KmipLibraryException(ErrorKind.TIMEOUT, "too late");
        assertEquals("TIMEOUT", error.statusName());
        assertEquals("too late", error.getMessage());
        error.setLaterRequest();
        assertFalse(error.nothingWasSent());
        assertThrows(IllegalArgumentException.class, () -> new KmipLibraryException(ErrorKind.SERVER, "no"));

        Attributes none = new Attributes();
        assertTrue(none.isEmpty());
        Attributes attributes = none.addDateTime(Tag.ACTIVATION_DATE, 7).addText(Tag.COMMENT, "a");
        assertFalse(attributes.isEmpty());
        List<Item> all = new ArrayList<>();
        attributes.iterator().forEachRemaining(all::add);
        assertEquals(List.of(Item.dateTime(Tag.ACTIVATION_DATE, 7), Item.text(Tag.COMMENT, "a")), all);
    }

    /** The fields of the header that say the time. */
    @Test
    void theTimeOfARequestIsNow() {
        List<byte[]> sent = new ArrayList<>();
        try (Client client = Client.over(request -> answered(sent, request), KmipVersion.V2_1)) {
            long before = Instant.now().getEpochSecond();
            Call now = new Call().headerFields(new HeaderFields().timeStamp(TimeStamp.NOW));
            assertThrows(KmipException.class, () -> client.send(new DestroyRequest().uniqueIdentifier("key"), now));
            Item header = Item.decode(Encoding.TTLV, sent.get(0)).child(Tag.REQUEST_HEADER);
            long said = header.child(Tag.TIME_STAMP).dateTimeValue();
            assertTrue(said >= before && said <= Instant.now().getEpochSecond(), "at " + said);
        }
    }

    /** The answer of a batch as the server wrote it, in the encoding of the client and in no other. */
    @Test
    void aBatchHasATimeOfItsOwn() {
        try (Client client = Client.connect(to(watch("silent"))); Batch batch = client.batch()) {
            batch.exchangeTimeout(Duration.ofMillis(300)).add(new LocateRequest());
            assertEquals(ErrorKind.TIMEOUT, assertThrows(KmipException.class, batch::send).kind());
        }
    }

    @Test
    void theAnswerOfABatchAsItCame() {
        for (Encoding encoding : Encoding.values()) {
            try (Client client = Client.connect(to(watch("plain")).encoding(encoding)); Batch batch = client.batch()) {
                batch.add(new LocateRequest());
                BatchResults results = batch.send();
                byte[][] raw = {results.rawTtlv(), results.rawJson(), results.rawXml()};
                for (int i = 0; i < raw.length; i++) {
                    assertEquals(i == encoding.ordinal(), raw[i] != null && raw[i].length > 0, encoding + " " + i);
                }
                Item message = Item.decode(encoding, raw[encoding.ordinal()]);
                assertEquals(Tag.RESPONSE_MESSAGE, message.tag());
            }
        }
    }

    /** What a listener does with a message over a limit of its own: the one that sent it is not answered. */
    @Test
    void aListenerHasItsLimits() throws Exception {
        TestServer test = TestServer.get();
        for (int limit = 0; limit < 3; limit++) {
            ListenerOptions options = new ListenerOptions("127.0.0.1:0").certificateFile(test.file("server.pem"))
                .keyFile(test.file("server.key")).caFile(test.file("ca.pem"));
            if (limit == 1) {
                options.maxMessageSize(16);
            } else if (limit == 2) {
                options.maxDepth(1);
            }
            try (Listener listener = Listener.bind(options)) {
                CompletableFuture<ServeEnd> served = CompletableFuture.supplyAsync(() -> {
                    try (Connection connection = listener.accept()) {
                        return connection.serve(new Handler());
                    }
                });
                try (Client client = Client.connect(
                        test.options().port(listener.port())
                            .version(KmipVersion.V2_1).retry(Retry.of(0, Duration.ZERO)))) {
                    if (limit == 0) {
                        client.query(new QueryRequest());
                    } else {
                        assertThrows(KmipException.class, () -> client.query(new QueryRequest()));
                    }
                }
                if (limit == 0) {
                    assertEquals(ServeEnd.CLOSED, served.get(30, TimeUnit.SECONDS));
                }
            }
        }
    }
}
