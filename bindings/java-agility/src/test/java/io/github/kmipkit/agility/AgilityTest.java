package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.Call;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.CreateKeyPairRequest;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.DiscoverVersionsRequest;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.GetAttributesRequest;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.RegisterRequest;
import io.github.kmipkit.Retry;
import io.github.kmipkit.TlsVersion;
import io.github.kmipkit.UnreadableAttributes;
import io.github.kmipkit.Verdict;
import io.github.kmipkit.spec.CredentialType;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.Tag;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.ref.WeakReference;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.BrokenBarrierException;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

/** The package against the fake server, as the C tests of kmipkit-agility-ffi do. */
class AgilityTest {
    static final String POLICY = """
        format: 1
        name: payments
        serial: 7
        recipes:
          payments-dek:
            object_type: Symmetric Key
            attributes:
              Cryptographic Algorithm: AES
              Cryptographic Length: 256
          payments-signing:
            object_type: Key Pair
            attributes:
              Cryptographic Algorithm: RSA
              Cryptographic Length: 3072
        rules:
          - rule: no-short-aes
            field: Cryptographic Length
            deny: [128]
        """;

    static String version(int serial, String denied) {
        return "format: 1\nname: payments\nserial: " + serial + "\n"
            + "rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n    deny: [" + denied + "]\n";
    }

    static CreateRequest aes(int length) {
        return new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, length));
    }

    @Test
    void policies() {
        try (Policy policy = Policy.fromYaml(POLICY)) {
            assertEquals("payments", policy.name());
            assertEquals(7, policy.serial());
            assertEquals(16, policy.version().length());
            assertFalse(policy.deprecated());
            assertEquals(List.of("payments-dek", "payments-signing"), policy.recipes());
        }
        AgilityException invalid = assertThrows(AgilityException.class,
            () -> Policy.fromYaml("format: 1\nname: x\nserial: 1\nrules:\n  - rule: y\n    field: Nothing\n    deny: [1]\n"));
        assertEquals(AgilityException.INVALID_POLICY, invalid.status());
        assertTrue(invalid.line() > 0, invalid.getMessage());
        assertEquals(AgilityException.IO,
            assertThrows(AgilityException.class, () -> Policy.fromFile(Path.of("/nonexistent/kmipkit.yaml"))).status());
        Policy closed = Policy.fromYaml(POLICY);
        closed.close();
        closed.close();
        assertThrows(IllegalStateException.class, () -> Guard.of(closed, Mode.ENFORCE));
        // The serial is unsigned.
        try (Policy last = Policy.fromYaml("format: 1\nname: p\nserial: 18446744073709551615\n")) {
            assertTrue(last.toString().endsWith(", serial 18446744073709551615]"), last.toString());
        }
    }

    /** What is inside a recipe. */
    @Test
    void recipes() {
        String text = POLICY
            .replace("      Cryptographic Length: 256\n",
                "      Cryptographic Length: 256\n    rotate_every: 90 days\n")
            .replace("      Cryptographic Length: 3072\n",
                "      Cryptographic Length: 3072\n"
                    + "    private_key_attributes:\n      Cryptographic Usage Mask: Sign\n"
                    + "    public_key_attributes:\n      Cryptographic Usage Mask: Verify\n");
        try (Policy policy = Policy.fromYaml(text)) {
            Recipe key = policy.recipe("payments-dek");
            assertEquals("payments-dek", key.name());
            assertEquals(Duration.ofDays(90), key.rotateEvery());
            CreateRequest create = ((KeyRequest.Key) key.makes()).create();
            assertEquals(ObjectType.SYMMETRIC_KEY, create.objectType());
            assertEquals(CryptographicAlgorithm.AES,
                create.attributes().first(Tag.CRYPTOGRAPHIC_ALGORITHM).enumerationValue());
            assertEquals(256, create.attributes().first(Tag.CRYPTOGRAPHIC_LENGTH).integerValue());

            Recipe pair = policy.recipe("payments-signing");
            assertNull(pair.rotateEvery());
            CreateKeyPairRequest made = ((KeyRequest.Pair) pair.makes()).createKeyPair();
            assertEquals(CryptographicUsageMask.SIGN,
                made.privateKeyAttributes().first(Tag.CRYPTOGRAPHIC_USAGE_MASK).integerValue());
            assertEquals(CryptographicUsageMask.VERIFY,
                made.publicKeyAttributes().first(Tag.CRYPTOGRAPHIC_USAGE_MASK).integerValue());
            assertNull(policy.recipe("other"));
        }
        // Closed, it does not say it has none.
        Policy closed = Policy.fromYaml(text);
        closed.close();
        assertThrows(IllegalStateException.class, () -> closed.recipe("other"));
    }

    /** A policy under another: its rules are applied to what is sent. */
    @Test
    void under() {
        String rsaOnly = "format: 1\nname: rsa-only\nrules:\n  - rule: rsa\n"
            + "    field: Cryptographic Algorithm\n    allow: RSA\n";
        try (Policy policy = Policy.fromYaml("format: 1\nname: open\n");
             Policy floor = Policy.fromYaml(rsaOnly);
             Policy limited = policy.under(floor);
             Guard guard = Guard.of(limited, Mode.ENFORCE);
             Client client = Client.connect(TestServer.get().options().requestHook(guard.hook()));
             Policy low = Policy.fromYaml(POLICY)) {
            assertEquals("open", limited.name());
            List<String> rules = new ArrayList<>();
            guard.onFinding(finding -> rules.add(finding.rule()));
            assertThrows(KmipException.class, () -> client.send(aes(256)));
            assertEquals(List.of("floor/rsa"), rules);
            assertEquals(AgilityException.INVALID_POLICY,
                assertThrows(AgilityException.class, () -> low.under(floor)).status());
        }
    }

    /** A check of a closed policy sends nothing; one of a policy closed meanwhile ends. */
    @Test
    void aLibraryOfAnotherAbiIsRefused() {
        assertEquals(null, Native.abiProblem(Native.ABI));
        assertTrue(Native.abiProblem(99).startsWith(
            "the library kmipkit_agility_c has ABI 99, and this jar needs ABI 1: "));
    }

    @Test
    void aPolicyIsHeldWhileItIsChecked() {
        Policy policy = Policy.fromYaml(POLICY);
        List<Item> sent = new ArrayList<>();
        try (Client client = Client.connect(TestServer.get().options())) {
            client.setRequestHook(message -> {
                sent.add(message);
                policy.close();
                return Verdict.send();
            });
            assertNotNull(policy.check(client));
            assertEquals(1, sent.size());
            assertThrows(IllegalStateException.class, () -> policy.check(client));
            assertEquals(1, sent.size());
        }
    }

    /** A server that names the key it made with no identifier. */
    @Test
    void aKeyWithoutAnIdentifierIsAnError() {
        byte[] answer = Item.structure(Tag.RESPONSE_MESSAGE,
            Item.structure(Tag.RESPONSE_HEADER,
                Item.structure(Tag.PROTOCOL_VERSION,
                    Item.integer(Tag.PROTOCOL_VERSION_MAJOR, 2), Item.integer(Tag.PROTOCOL_VERSION_MINOR, 1)),
                Item.dateTime(Tag.TIME_STAMP, java.time.Instant.ofEpochSecond(1_700_000_000)),
                Item.integer(Tag.BATCH_COUNT, 1)),
            Item.structure(Tag.BATCH_ITEM,
                Item.enumeration(Tag.OPERATION, Operation.CREATE),
                Item.enumeration(Tag.RESULT_STATUS, 0),
                Item.structure(Tag.RESPONSE_PAYLOAD,
                    Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
                    Item.enumeration(Tag.UNIQUE_IDENTIFIER, 1)))).encode(Encoding.TTLV);
        try (Policy policy = Policy.fromYaml(POLICY);
             Guard guard = Guard.of(policy, Mode.ENFORCE);
             Client client = Client.over(request -> answer, KmipVersion.V2_1)) {
            AgilityException refused = assertThrows(AgilityException.class,
                () -> guard.createKey(client, "payments-dek", "java-unnamed"));
            assertEquals(AgilityException.INTERNAL, refused.status(), refused.getMessage());
        }
    }

    /** A name, as KMIP 3.0 has, will lead to another key: data is not kept with it. */
    @Test
    void dataIsKeptWithAnIdentifierOrAReference() {
        Function<Id, Encrypted> of = id -> Encrypted.of(new EncryptResponse(id, new byte[1], null, null, null, null,
            null, null, List.of(), List.of(), List.of()), null, null);
        for (Id id : List.of(Id.of("k"), Id.reference("k"))) {
            assertEquals(id, of.apply(id).id());
        }
        for (Id id : new Id[] {null, Id.of(""), Id.reference(""), Id.name("k"), Id.placeholder(1), Id.index(0)}) {
            assertThrows(IllegalArgumentException.class, () -> of.apply(id));
        }
    }

    /** What a task is given is wiped, however the task ends. */
    @Test
    void theMemoryOfATaskIsWiped() {
        try (Arena kept = Arena.ofConfined()) {
            MemorySegment secret;
            try (Arena arena = Native.wiped(new Arena() {
                @Override
                public MemorySegment allocate(long size, long alignment) {
                    return kept.allocate(size, alignment);
                }

                @Override
                public MemorySegment.Scope scope() {
                    return kept.scope();
                }

                @Override
                public void close() {
                    // Kept, to look at it.
                }
            })) {
                secret = Native.c(arena, "secret");
                assertEquals("secret", secret.getString(0));
            }
            assertEquals("", secret.getString(0));
        }
    }

    static String pem(String kind, byte[] der) {
        return "-----BEGIN " + kind + "-----\n"
            + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der)
            + "\n-----END " + kind + "-----\n";
    }

    @Test
    void signatures() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair pair = generator.generateKeyPair();
        KeyPair other = generator.generateKeyPair();
        try (SigningKey signing = SigningKey.fromPem(
                 pem("PRIVATE KEY", pair.getPrivate().getEncoded()).getBytes(StandardCharsets.US_ASCII));
             TrustedKey trusted = TrustedKey.fromPem(
                 pem("PUBLIC KEY", pair.getPublic().getEncoded()).getBytes(StandardCharsets.US_ASCII));
             TrustedKey stranger = TrustedKey.fromPem(
                 pem("PUBLIC KEY", other.getPublic().getEncoded()).getBytes(StandardCharsets.US_ASCII))) {
            String signed = signing.sign(POLICY);
            try (Policy policy = Policy.fromSignedYaml(signed, List.of(trusted))) {
                assertEquals("payments", policy.name());
            }
            String otherDigest = signing.signWith(POLICY, "sha384");
            assertTrue(otherDigest.contains("# kmipkit-signature: sha384:"), otherDigest);
            Policy.fromSignedYaml(otherDigest, List.of(trusted)).close();
            assertEquals(AgilityException.SIGNATURE,
                assertThrows(AgilityException.class, () -> signing.signWith(POLICY, "sha1")).status());
            // A list that changes is read once: no key is used that is not held.
            TrustedKey closed = TrustedKey.fromPem(
                pem("PUBLIC KEY", other.getPublic().getEncoded()).getBytes(StandardCharsets.US_ASCII));
            closed.close();
            List<TrustedKey> changing = new java.util.AbstractList<>() {
                private int read;

                @Override
                public TrustedKey get(int index) {
                    return read++ == 0 ? trusted : closed;
                }

                @Override
                public int size() {
                    return 1;
                }
            };
            Policy.fromSignedYaml(signed, changing).close();
            AgilityException refused = assertThrows(AgilityException.class,
                () -> Policy.fromSignedYaml(signed, List.of(stranger)));
            assertEquals(AgilityException.INVALID_POLICY, refused.status(), refused.getMessage());
            assertEquals(AgilityException.INVALID_POLICY, assertThrows(AgilityException.class,
                () -> Policy.fromSignedYaml(POLICY, List.of(trusted))).status());
        }
        assertEquals(AgilityException.SIGNATURE, assertThrows(AgilityException.class,
            () -> SigningKey.fromPem("not a key".getBytes(StandardCharsets.US_ASCII))).status());
    }

    @Test
    void theGuard() {
        TestServer server = TestServer.get();
        List<Finding> findings = Collections.synchronizedList(new ArrayList<>());
        try (Policy policy = Policy.fromYaml(POLICY);
             Guard guard = Guard.of(policy, Mode.ENFORCE);
             Client client = Client.connect(server.options().requestHook(guard.hook()))) {
            guard.onFinding(findings::add);
            assertEquals(Mode.ENFORCE, guard.mode());
            assertEquals(PolicyTag.APPLICATION_SPECIFIC_INFORMATION, guard.tag());

            // Allowed, and marked.
            Id allowed = client.send(aes(256)).uniqueIdentifier();
            assertTrue(marked(client, allowed));

            // Refused by the rule: nothing is sent.
            KmipException refused = assertThrows(KmipException.class, () -> client.send(aes(128)));
            assertEquals(ErrorKind.REFUSED, refused.kind());
            assertTrue(refused.getMessage().contains("no-short-aes"), refused.getMessage());
            assertEquals(1, findings.size());
            Finding finding = findings.get(0);
            assertEquals(Finding.Kind.REFUSED, finding.kind());
            assertEquals("payments", finding.policy());
            assertEquals("no-short-aes", finding.rule());
            assertEquals(Operation.CREATE, finding.operation());
            assertTrue(finding.enforced());

            // Warn mode: sent as written, and reported.
            guard.setMode(Mode.WARN);
            client.send(aes(128));
            assertEquals(2, findings.size());
            assertFalse(findings.get(1).enforced());

            // Without a listener, nothing is told.
            guard.onFinding(null);
            client.send(aes(128));
            assertEquals(2, findings.size());
            guard.setMode(Mode.ENFORCE);

            // A key by recipe, with the recipe in its mark.
            Created created = guard.createKey(client, "payments-dek", "orders");
            assertNull(created.publicKey());
            assertTrue(marked(client, created.uniqueIdentifier()));

            // A recipe no policy has: refused before anything is sent.
            assertEquals(AgilityException.REFUSED, assertThrows(AgilityException.class,
                () -> guard.createKey(client, "nothing", "x")).status());

            // A pair, to send another way.
            KeyRequest pair = guard.keyRequest("payments-signing", "signer", KmipVersion.V2_1);
            KeyRequest.Pair asked = assertInstanceOf(KeyRequest.Pair.class, pair);
            assertNotNull(asked.createKeyPair().commonAttributes());

            // The policy in force, and another one.
            List<Policy> inForce = guard.policies();
            assertEquals(List.of("payments"), inForce.stream().map(Policy::name).toList());
            inForce.forEach(Policy::close);
            try (Policy other = Policy.fromYaml(version(1, "DES"))) {
                guard.setPolicy(other);
            }
            client.send(aes(128));

            // The mark elsewhere, or nowhere.
            guard.setTag(PolicyTag.OFF);
            assertFalse(marked(client, client.send(aes(256)).uniqueIdentifier()));
            assertEquals(PolicyTag.OFF, guard.tag());
        }
    }

    /** Whether the object {@code id} has the mark of the policies. */
    static boolean marked(Client client, Id id) {
        // The fake server writes one attribute against KMIP: kept apart.
        Attributes attributes = client.send(new GetAttributesRequest().uniqueIdentifier(id)
                .attributeReferences(List.of(
                    Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.APPLICATION_SPECIFIC_INFORMATION))),
            new Call().unreadableAttributes(UnreadableAttributes.KEEP)).attributes();
        for (Item item : attributes.all(Tag.APPLICATION_SPECIFIC_INFORMATION)) {
            if (item.toString().contains(Guard.TAG_NAMESPACE)) {
                return true;
            }
        }
        return false;
    }

    static void write(Path folder, String text) throws Exception {
        Path temporary = folder.resolve(".payments.yaml.new");
        Files.writeString(temporary, text);
        // Windows refuses to replace a file while the store reads it.
        for (int tries = 0; ; tries++) {
            try {
                Files.move(temporary, folder.resolve("payments.yaml"), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                return;
            } catch (java.nio.file.FileSystemException e) {
                if (tries == 100) {
                    throw e;
                }
                Thread.sleep(10);
            }
        }
    }

    @Test
    void theStore(@TempDir Path folder) throws Exception {
        write(folder, version(1, "DES"));
        List<Change> told = Collections.synchronizedList(new ArrayList<>());
        try (Store store = Store.of(Source.folder(folder))) {
            store.onChange(told::add);
            try (Guard guard = store.guard(Mode.ENFORCE)) {
                assertEquals(1, told.size());
                assertEquals(Change.Kind.APPLIED, told.get(0).kind());
                List<Stored> stored = store.policies();
                assertEquals("payments", stored.get(0).policy().name());
                assertEquals(64, stored.get(0).fingerprint().length());
                stored.forEach(held -> held.policy().close());

                assertEquals(List.of(), store.refresh());
                write(folder, version(2, "DES, 3DES"));
                List<Change> changes = store.refresh();
                assertEquals(1, changes.size());
                assertEquals(Change.Kind.APPLIED, changes.get(0).kind());
                assertEquals(2, serial(guard));

                write(folder, "format: 1\nname: payments\nserial: 3\nrules:\n  - rule: x\n    field: Nothing\n    deny: [1]\n");
                assertEquals(Change.Kind.INVALID, store.refresh().get(0).kind());
                assertEquals(2, serial(guard));
                store.onChange(null);
                write(folder, version(4, "DES"));
                store.refresh();
                assertEquals(3, told.size());
            }
        }

        // A folder that does not exist: the first guard says so.
        try (Store store = Store.builder(Source.folder(folder.resolve("nothing")))
                 .whenUnavailable(Store.Unavailable.REFUSE).build()) {
            assertEquals(AgilityException.UNAVAILABLE,
                assertThrows(AgilityException.class, () -> store.guard(Mode.ENFORCE)).status());
        }
        // A source given to a store cannot be used again.
        Source source = Source.folder(folder);
        Store.of(source).close();
        assertThrows(IllegalStateException.class, () -> Store.of(source));
        // A profile that does not exist.
        assertEquals(AgilityException.CONFIGURATION, assertThrows(AgilityException.class,
            () -> Source.central(new Connection("localhost").profile("Nothing", "1")
                .identityFiles(TestServer.get().file("client.pem"), TestServer.get().file("client.key")))).status());
    }

    @Test
    void aFunctionGivesEachConnection() throws Exception {
        TestServer server = TestServer.get();
        String name = "asked-each-time";
        String text = version(5, "DES").replace("name: payments", "name: " + name);
        try (Client client = Client.connect(server.options())) {
            client.send(new RegisterRequest()
                .objectType(ObjectType.OPAQUE_OBJECT)
                .attributes(new Attributes().addName(name))
                .object(Item.structure(Tag.OPAQUE_OBJECT,
                    Item.enumeration(Tag.OPAQUE_DATA_TYPE, 0x80000001),
                    Item.bytes(Tag.OPAQUE_DATA_VALUE, text.getBytes(StandardCharsets.UTF_8)))));
        }
        byte[] certificate = Files.readAllBytes(server.file("client.pem"));
        byte[] key = Files.readAllBytes(server.file("client-encrypted.key"));
        Function<String, Connection> of = passphrase -> new Connection(new ClientOptions().host("localhost")
            .port(server.port).caFile(server.file("ca.pem")).certificatePem(certificate).keyPem(key)
            .keyPassphrase(passphrase));
        AtomicReference<Store> itself = new AtomicReference<>();
        // What the program has each time: the password, the host and the certificate change.
        Map<Callable<Connection>, String> turns = new LinkedHashMap<>();
        turns.put(() -> {
            throw new IOException("the vault\0is closed");
        }, "the function that gives the connection failed: the vault is closed");
        turns.put(() -> null, "it returned null, not a Connection");
        turns.put(() -> of.apply("of yesterday"), "cannot connect");
        turns.put(() -> new Connection(new ClientOptions().host("localhost").port(server.port)
            .crlFile(Path.of("no-such.crl")).certificatePem(certificate).keyPem(key)
            .keyPassphrase("kmipkit test passphrase")), "no-such.crl");
        turns.put(() -> server.connection(1), "cannot connect");
        turns.put(() -> new Connection(new ClientOptions().host("localhost")).port(1), "takes everything from them");
        turns.put(() -> {
            // It would wait for itself.
            Store store = itself.get();
            for (Executable use : List.<Executable>of(store::refresh, () -> store.guard(Mode.ENFORCE),
                    () -> store.checkWith("x", server.connection(1)), () -> store.onChange(null))) {
                assertEquals(AgilityException.INVALID_ARGUMENT,
                    assertThrows(AgilityException.class, use).status());
            }
            assertThrows(IllegalStateException.class, store::close);
            return of.apply("kmipkit test passphrase");
        }, null);
        AtomicInteger calls = new AtomicInteger();
        List<Callable<Connection>> each = List.copyOf(turns.keySet());
        Callable<Connection> ofNow = () -> each.get(calls.getAndIncrement()).call();
        try (Store store = Store.of(Source.kmip(ofNow, List.of(name)))) {
            itself.set(store);
            assertEquals(0, calls.get());
            for (int turn = 0; turn < each.size(); turn++) {
                String why = turns.get(each.get(turn));
                if (why == null) {
                    try (Guard guard = store.guard(Mode.ENFORCE)) {
                        assertEquals(5, serial(guard));
                    }
                } else {
                    AgilityException failed = assertThrows(AgilityException.class, () -> store.guard(Mode.ENFORCE));
                    assertEquals(AgilityException.UNAVAILABLE, failed.status());
                    assertTrue(failed.getMessage().contains(why), failed.getMessage());
                }
                assertEquals(turn + 1, calls.get());
            }
        }
        // A source no store took asks nothing.
        Source.central(ofNow).close();
        assertEquals(each.size(), calls.get());
        // A library that does not ask says so.
        assertThrows(UnsupportedOperationException.class, () -> Native.requireConnecting(any -> Optional.empty()));
    }

    @Test
    void aStoreClosedWhileItAsksForAConnection(@TempDir Path folder) throws Exception {
        TestServer server = TestServer.get();
        CountDownLatch asked = new CountDownLatch(2);
        AtomicInteger ended = new AtomicInteger();
        try (CentralServer central = server.central(folder)) {
            Store store = Store.of(Source.central(() -> {
                asked.countDown();
                if (asked.getCount() == 0) { // The one on which it listens, on a thread of the library.
                    Thread.sleep(300);
                }
                ended.incrementAndGet();
                return server.connection(central.port());
            }));
            store.guard(Mode.ENFORCE).close();
            assertTrue(asked.await(10, TimeUnit.SECONDS));
            assertEquals(1, ended.get());
            store.close();
            assertEquals(2, ended.get());
            Thread.sleep(100);
            assertEquals(2, ended.get());
        }
    }

    static long serial(Guard guard) {
        List<Policy> policies = guard.policies();
        try {
            return policies.isEmpty() ? 0 : policies.get(0).serial();
        } finally {
            policies.forEach(Policy::close);
        }
    }

    /** The connection {@code which} says, once there is one: a store listens on a thread of its own. */
    private static ClientReport client(CentralServer central, Predicate<ClientReport> which)
        throws InterruptedException {
        for (int tries = 0; ; tries++) {
            Optional<ClientReport> found = central.clients().stream().filter(which).findFirst();
            if (found.isPresent()) {
                return found.get();
            }
            assertTrue(tries < 200, central::status);
            Thread.sleep(50);
        }
    }

    @Test
    void theCentralServer(@TempDir Path folder) throws Exception {
        TestServer server = TestServer.get();
        try (CentralServer central = server.central(folder);
             Store store = Store.of(Source.central(server.connection(central.port())));
             Guard guard = store.guard(Mode.ENFORCE)) {
            assertEquals(List.of(), Admin.validate(folder, null, List.of(), null));
            assertFalse(Admin.validate(folder.resolve("nothing"), null, List.of(), null).isEmpty());
            assertTrue(central.address().startsWith("127.0.0.1:"), central.address());
            assertEquals(1, serial(guard));
            ClientReport listening = client(central, ClientReport::listening);
            assertTrue(listening.identity().contains("client"), listening.identity());
            assertTrue(listening.address().startsWith("127.0.0.1:"), listening.address());
            assertTrue(listening.connected() && listening.number() > 0);
            assertEquals(List.of("payments"), listening.policies());

            // Deprecated: no longer applied.
            Path written = Admin.deprecate(folder, "payments", null);
            assertEquals("payments.yaml", written.getFileName().toString());
            assertEquals(List.of("payments"), central.refresh());
            store.refresh();
            assertEquals(0, serial(guard));

            // Restored: applied again, a later serial.
            Admin.restore(folder, "payments", null);
            assertEquals(List.of("payments"), central.refresh());
            store.refresh();
            assertEquals(3, serial(guard));
            // The answer to the version in force, which may come after the store has it.
            Delivery delivery = client(central, report -> report.deliveries().stream()
                .anyMatch(sent -> central.status().contains(sent.object()))).deliveries().get(0);
            assertEquals("payments", delivery.policy());
            assertEquals(Delivery.Answer.APPLIED, delivery.answer(), delivery.why());
            assertEquals(List.of(new PublishedPolicy("payments", delivery.object())), central.policies());

            assertEquals(AgilityException.FAILED, assertThrows(AgilityException.class,
                () -> Admin.deprecate(folder, "nothing", null)).status());
            String status = central.status();
            assertTrue(status.contains("\"payments\"") && status.contains("client"), status);
        }
    }

    /** What a listener throws is logged, and the request goes on. */
    @Test
    void whatAListenerThrowsIsLogged() throws Exception {
        java.util.logging.Logger log = java.util.logging.Logger.getLogger("io.github.kmipkit.agility");
        List<java.util.logging.LogRecord> records = Collections.synchronizedList(new ArrayList<>());
        java.util.logging.Filter before = log.getFilter();
        log.setFilter(record -> {
            records.add(record);
            throw new IllegalStateException("of the logger, which would end the JVM");
        });
        try (Policy policy = Policy.fromYaml(POLICY);
            Guard guard = Guard.of(policy, Mode.WARN);
            Client client = Client.connect(TestServer.get().options().requestHook(guard.hook()))) {
            guard.onFinding(finding -> {
                throw new IllegalStateException("of the listener");
            });
            client.send(aes(128));
        } finally {
            log.setFilter(before);
        }
        assertEquals(1, records.size());
        assertEquals("a listener of findings failed; the request goes on", records.get(0).getMessage());
        assertEquals("of the listener", records.get(0).getThrown().getMessage());
    }

    @Test
    void listenersAreReplacedAndAClosedGuardRefuses() {
        TestServer server = TestServer.get();
        List<Finding> first = Collections.synchronizedList(new ArrayList<>());
        List<Finding> second = Collections.synchronizedList(new ArrayList<>());
        Guard guard;
        try (Policy policy = Policy.fromYaml(POLICY)) {
            guard = Guard.of(policy, Mode.ENFORCE);
        }
        try (Client client = Client.connect(server.options().requestHook(guard.hook()))) {
            guard.onFinding(first::add);
            guard.onFinding(second::add);
            assertThrows(KmipException.class, () -> client.send(aes(128)));
            assertEquals(List.of(0, 1), List.of(first.size(), second.size()));

            // Closed, it refuses everything: the policies are always followed.
            guard.close();
            KmipException refused = assertThrows(KmipException.class, () -> client.send(aes(256)));
            assertEquals(ErrorKind.REFUSED, refused.kind());
            assertTrue(refused.getMessage().contains("closed"), refused.getMessage());
        }
    }

    @Test
    void aStoreReadsOnItsOwnAndItsGuardsKeepIt(@TempDir Path folder) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair pair = generator.generateKeyPair();
        Path policies = Files.createDirectory(folder.resolve("policies"));
        Path serials = folder.resolve("serials.json");
        try (SigningKey signing = SigningKey.fromPem(
                 pem("PRIVATE KEY", pair.getPrivate().getEncoded()).getBytes(StandardCharsets.US_ASCII));
             TrustedKey trusted = TrustedKey.fromPem(
                 pem("PUBLIC KEY", pair.getPublic().getEncoded()).getBytes(StandardCharsets.US_ASCII));
             Policy floor = Policy.fromYaml(version(1, "DES"))) {
            write(policies, signing.sign(version(1, "DES")));
            // Nothing but the guard holds the store: it still reads every 20 ms.
            Guard guard = Store.builder(Source.folder(policies))
                .every(Duration.ofMillis(20))
                .floor(floor)
                .signedBy(List.of(trusted))
                .reconnect(Duration.ofSeconds(1), Duration.ofSeconds(2))
                .rememberSerials(serials)
                .build()
                .guard(Mode.ENFORCE);
            System.gc();
            write(policies, signing.sign(version(2, "DES")));
            long deadline = System.nanoTime() + 10_000_000_000L;
            while (serial(guard) != 2 && System.nanoTime() < deadline) {
                Thread.sleep(20);
                System.gc();
            }
            assertEquals(2, serial(guard));
            assertTrue(Files.readString(serials).contains("payments"));
            guard.close();
        }
    }

    @Test
    void theOptionsOfACentralServerArrive(@TempDir Path folder) throws Exception {
        TestServer server = TestServer.get();
        Path policies = Files.createDirectory(folder.resolve("policies"));
        Path elsewhere = Files.createDirectory(folder.resolve("elsewhere"));
        write(policies, version(1, "DES"));
        Path clients = elsewhere.resolve("who.yaml");
        Files.writeString(clients, "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
        CentralServer closed;
        try (CentralServer central = CentralServer.builder(policies, server.file("server.pem"),
                 server.file("server.key"), server.file("ca.pem"))
                 .address("127.0.0.1:0")
                 .every(Duration.ofSeconds(30))
                 .pingEvery(Duration.ofSeconds(30))
                 .clients(clients)
                 .state(elsewhere.resolve("state"))
                 .handshakes(4, 2)
                 .handshakeTimeout(Duration.ofSeconds(2))
                 .maxConnections(8)
                 .messageTimeout(Duration.ofSeconds(-1))
                 .timeout(Duration.ofSeconds(-1))
                 .acceptTimeout(Duration.ofSeconds(-1))
                 .maxMessageSize(1 << 20)
                 .maxDepth(32)
                 .start()) {
            try (Client client = Client.connect(server.options().port(central.port()))) {
                CentralStatus status = CentralStatus.of(central.status());
                assertFalse(status.hasTrouble());
                assertEquals("payments", status.policies().get(0).name());
                assertEquals(1, status.policies().get(0).serial());
                assertFalse(status.policies().get(0).deprecated());
                assertEquals(List.of(), status.problems());
                assertNotNull(client);
            }
            closed = central;
        }
        // Of a server that is closed, those it had.
        assertEquals("127.0.0.1:" + closed.port(), closed.address());
        String written = Files.readString(elsewhere.resolve("state").resolve("status.json"));
        assertFalse(CentralStatus.of(written).hasTrouble());
        CentralStatus refused = CentralStatus.of("""
            {"policies": [], "problems": [], "clients": [{"number": 1, "identity": "CN=a", "cn": "a", "line": 3,
             "connected": true, "since": 10, "policies": [{"policy": "p", "state": "refused", "why": "old"}]}]}
            """);
        assertTrue(refused.hasTrouble());
        assertEquals(List.of(new CentralStatus.ClientStatus(1, "CN=a", "a", 3L, true, Instant.ofEpochSecond(10),
            List.of(new CentralStatus.PolicyStanding("p", CentralStatus.State.REFUSED, "old")))), refused.clients());
        assertEquals(AgilityException.INVALID_ARGUMENT,
            assertThrows(AgilityException.class, () -> CentralStatus.of("{}")).status());
        // A message too large for it: the limits are the listener's.
        try (CentralServer small = CentralServer.builder(policies, server.file("server.pem"),
                 server.file("server.key"), server.file("ca.pem"))
                 .address("127.0.0.1:0").clients(clients).maxMessageSize(32).start()) {
            assertThrows(KmipException.class, () -> Client.connect(server.options().port(small.port())));
        }
    }

    /**
     * Whether a client with {@code client} and the central server
     * {@code options} makes agree on TLS. The client agrees on a version of
     * KMIP too, which the server answers once it has accepted the connection.
     */
    private static boolean agrees(CentralServer.Builder options, ClientOptions client) {
        try (CentralServer central = options.start(); Client connected = Client.connect(client.port(central.port()))) {
            assertNotNull(connected);
            return true;
        } catch (KmipException refused) {
            assertEquals(ErrorKind.TLS, refused.kind());
            return false;
        }
    }

    @Test
    void aCentralServerTakesItsCertificateFromMemory(@TempDir Path folder) throws Exception {
        TestServer server = TestServer.get();
        write(folder, version(1, "DES"));
        Files.writeString(folder.resolve("clients.yaml"),
            "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
        String passphrase = "kmipkit test passphrase";
        byte[] archive = Files.readAllBytes(server.file("server.p12"));
        byte[] encrypted = Files.readAllBytes(server.file("server-encrypted.key"));
        byte[] certificate = Files.readAllBytes(server.file("server.pem"));
        byte[] authority = Files.readAllBytes(server.file("ca.pem"));
        Supplier<CentralServer.Builder> central =
            () -> CentralServer.builder(folder).caPem(authority).address("127.0.0.1:0");

        assertTrue(agrees(central.get().pkcs12(archive, passphrase), server.options()));
        assertTrue(agrees(central.get().certificatePem(certificate).keyPem(encrypted).keyPassphrase(passphrase),
            server.options()));
        assertTrue(agrees(CentralServer.builder(folder, server.file("server.pem"),
            server.file("server-encrypted.key"), server.file("ca.pem"))
            .keyPassphrase(passphrase).address("127.0.0.1:0"), server.options()));

        assertThrows(AgilityException.class, central.get().pkcs12(archive, "wrong")::start);
        assertThrows(AgilityException.class, central.get().certificatePem(certificate).keyPem(encrypted)::start);
        // No certificate; half of one; nobody to accept.
        assertThrows(AgilityException.class, central.get()::start);
        assertThrows(AgilityException.class, central.get().certificatePem(certificate)::start);
        assertThrows(AgilityException.class, CentralServer.builder(folder).pkcs12(archive, passphrase)::start);
    }

    /** The certificates of the tests have elliptic curve keys. */
    @Test
    void aCentralServerChoosesItsMinimumTlsVersionAndItsCiphers(@TempDir Path folder) throws Exception {
        TestServer server = TestServer.get();
        write(folder, version(1, "DES"));
        Files.writeString(folder.resolve("clients.yaml"),
            "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
        Supplier<CentralServer.Builder> central = () -> CentralServer.builder(folder, server.file("server.pem"),
            server.file("server.key"), server.file("ca.pem")).address("127.0.0.1:0");
        Supplier<ClientOptions> atMost12 = () -> server.options().maximumTlsVersion(TlsVersion.TLS_1_2);
        Supplier<ClientOptions> only13 = () -> server.options().minimumTlsVersion(TlsVersion.TLS_1_3);

        assertTrue(agrees(central.get(), atMost12.get()));
        CentralServer.Builder minimum = central.get().minimumTlsVersion(TlsVersion.TLS_1_3);
        assertFalse(agrees(minimum, atMost12.get()));
        assertTrue(agrees(minimum, server.options()));

        CentralServer.Builder oneCipher = central.get().cipherList("ECDHE-ECDSA-AES256-GCM-SHA384");
        assertFalse(agrees(oneCipher, atMost12.get().cipherList("ECDHE-ECDSA-AES128-GCM-SHA256")));
        assertTrue(agrees(oneCipher, atMost12.get().cipherList("ECDHE-ECDSA-AES256-GCM-SHA384")));

        CentralServer.Builder oneSuite = central.get().cipherSuites("TLS_AES_256_GCM_SHA384");
        assertFalse(agrees(oneSuite, only13.get().cipherSuites("TLS_AES_128_GCM_SHA256")));
        assertTrue(agrees(oneSuite, only13.get().cipherSuites("TLS_AES_256_GCM_SHA384")));

        // A list OpenSSL does not have is said when the server starts.
        assertEquals(AgilityException.CONFIGURATION, assertThrows(AgilityException.class,
            () -> central.get().cipherList("NO-SUCH-CIPHER").start()).status());
    }

    /**
     * A client whose bytes trickle is cut at the message timeout, however
     * soon after each other they come; one that is only slow is answered.
     */
    @Test
    void aCentralServerGivesAWholeMessageADeadline(@TempDir Path folder) throws Exception {
        TestServer server = TestServer.get();
        write(folder, version(1, "DES"));
        Files.writeString(folder.resolve("clients.yaml"),
            "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
        for (boolean honest : new boolean[] {false, true}) {
            try (CentralServer central = CentralServer.builder(folder, server.file("server.pem"),
                     server.file("server.key"), server.file("ca.pem")).address("127.0.0.1:0")
                     .messageTimeout(honest ? null : Duration.ofSeconds(1)).start();
                 TricklingRelay relay = new TricklingRelay(central.port());
                 Client client = Client.connect(server.options().port(relay.port())
                     .retry(Retry.of(0, Duration.ZERO)))) {
                relay.trickle(honest ? 1 : 200);
                if (honest) {
                    assertNotNull(client.discoverVersions(new DiscoverVersionsRequest()));
                } else {
                    long started = System.nanoTime();
                    assertEquals(ErrorKind.CONNECTION, assertThrows(KmipException.class,
                        () -> client.discoverVersions(new DiscoverVersionsRequest())).kind());
                    assertTrue(System.nanoTime() - started < 15_000_000_000L);
                }
            }
        }
    }

    @Test
    void whatCannotCrossIsRefused(@TempDir Path folder) {
        TestServer server = TestServer.get();
        // A zero byte, which C would cut the text short at.
        assertThrows(IllegalArgumentException.class, () -> Policy.fromYaml(POLICY + "\0# more"));
        assertThrows(IllegalArgumentException.class, () -> Policy.fromYaml(POLICY + "# \ud83d"));
        assertThrows(IllegalArgumentException.class, () -> Admin.deprecate(folder, "payments\0-staging", null));
        // Every connection is mutual TLS.
        IllegalStateException alone = assertThrows(IllegalStateException.class,
            () -> Source.central(new Connection("localhost").caFile(server.file("ca.pem"))));
        assertTrue(alone.getMessage().contains("identityFiles"), alone.getMessage());
        assertThrows(IllegalStateException.class, () -> Source.kmip(
            new Connection("localhost").identityFiles(server.file("client.pem"), null), List.of("payments")));
        // A port is a port; a duration is not negative, and under a
        // millisecond is one, not the default.
        assertThrows(IllegalArgumentException.class, () -> new Connection("localhost").port(65536));
        assertThrows(IllegalArgumentException.class, () -> new Connection("localhost").port(-1));
        new Connection("localhost").port(65535);
        assertThrows(IllegalArgumentException.class,
            () -> new Connection("localhost").timeout(Duration.ofSeconds(-1)));
        assertEquals(1, Native.millis(Duration.ofNanos(500_000), "a time"));
        assertEquals(0, Native.millis(Duration.ZERO, "a time"));
        Source source = Source.folder(folder);
        assertThrows(IllegalArgumentException.class,
            () -> Store.builder(source).every(Duration.ofMillis(-20)).build());
        // The source is taken all the same.
        assertThrows(IllegalStateException.class, () -> Store.of(source));
        // A negative cap is not a huge one.
        CentralServer.Builder central = CentralServer.builder(folder, server.file("server.pem"),
            server.file("server.key"), server.file("ca.pem"));
        assertThrows(IllegalArgumentException.class, () -> central.maxConnections(-1));
        assertThrows(IllegalArgumentException.class, () -> central.handshakes(-1, 8));
        assertThrows(IllegalArgumentException.class,
            () -> central.handshakeTimeout(Duration.ofSeconds(-5)).start());
    }

    @Test
    void whatANewerLibrarySaysIsNotLost() {
        // A verdict this package does not know refuses.
        Verdict.Refuse refused = assertInstanceOf(Verdict.Refuse.class, Guard.verdict(3, null, () -> {
            throw new AssertionError("no message to read");
        }));
        assertTrue(refused.reason().contains("(3)"), refused.reason());
        assertInstanceOf(Verdict.Send.class, Guard.verdict(0, null, () -> null));
        // The message filled in is read, and its copy wiped.
        Item secret = Item.text(Tag.APPLICATION_DATA, "a secret");
        byte[] filled = secret.encode(Encoding.TTLV);
        Verdict.Fill fill = assertInstanceOf(Verdict.Fill.class, Guard.verdict(2, null, () -> filled));
        assertArrayEquals(secret.encode(Encoding.TTLV), fill.message().encode(Encoding.TTLV));
        assertArrayEquals(new byte[filled.length], filled);
        // Neither a key nor a pair is not made as a pair.
        assertTrue(Guard.isKey(1));
        assertFalse(Guard.isKey(2));
        assertEquals(AgilityException.INTERNAL,
            assertThrows(AgilityException.class, () -> Guard.isKey(3)).status());
        // Only the fields within the size the library gave are read.
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment older = arena.allocate(Native.FINDING);
            older.set(ValueLayout.JAVA_LONG, 0, Native.offset(Native.FINDING, "kind"));
            assertTrue(Native.fits(older, Native.FINDING, "rule"));
            assertFalse(Native.fits(older, Native.FINDING, "kind"));
        }
        // A kind it does not know is OTHER, not an exception.
        assertEquals(Finding.Kind.OTHER, Finding.Kind.of(0));
        assertEquals(Finding.Kind.NOT_MARKED, Finding.Kind.of(5));
        assertEquals(Finding.Kind.OTHER, Finding.Kind.of(6));
        assertEquals(Change.Kind.KEPT, Change.Kind.of(7));
        assertEquals(Change.Kind.OTHER, Change.Kind.of(8));
        assertEquals(Mode.OTHER, Mode.of(3));
        assertEquals(PolicyTag.OTHER, PolicyTag.of(9));
        try (Policy policy = Policy.fromYaml(POLICY); Guard guard = Guard.of(policy, Mode.ENFORCE)) {
            assertEquals(AgilityException.INVALID_ARGUMENT,
                assertThrows(AgilityException.class, () -> guard.setMode(Mode.OTHER)).status());
        }
    }

    @Test
    void anObjectTheProgramMarkedItselfIsFoundNotMarked() {
        TestServer server = TestServer.get();
        List<Finding> findings = Collections.synchronizedList(new ArrayList<>());
        try (Policy policy = Policy.fromYaml(POLICY);
             Guard guard = Guard.of(policy, Mode.ENFORCE);
             Client client = Client.connect(server.options().requestHook(guard.hook()))) {
            guard.onFinding(findings::add);
            CreateRequest request = aes(256);
            request.attributes().addItem(Item.structure(Tag.APPLICATION_SPECIFIC_INFORMATION, List.of(
                Item.text(Tag.APPLICATION_NAMESPACE, "billing"),
                Item.text(Tag.APPLICATION_DATA, "acct-42"))));
            client.send(request);
            assertEquals(List.of(Finding.Kind.NOT_MARKED), findings.stream().map(Finding::kind).toList());
        }
    }

    @Test
    void listenersChangedAtOnceLeaveTheLastOneTheLibraryHas() throws Exception {
        TestServer server = TestServer.get();
        AtomicReference<Item> sent = new AtomicReference<>();
        try (Client client = Client.connect(server.options().requestHook(message -> {
            sent.set(message);
            return Verdict.send();
        }))) {
            client.send(aes(128));
        }
        int threads = 4;
        int rounds = 3000;
        List<Integer> called = Collections.synchronizedList(new ArrayList<>());
        List<Integer> calls = new ArrayList<>();
        try (Policy policy = Policy.fromYaml(POLICY); Guard guard = Guard.of(policy, Mode.WARN)) {
            // Once every thread has set its own, exactly one is told.
            CyclicBarrier start = new CyclicBarrier(threads);
            CyclicBarrier set = new CyclicBarrier(threads, () -> {
                guard.decide(sent.get());
                calls.add(called.size());
                called.clear();
            });
            List<Thread> running = new ArrayList<>();
            for (int index = 0; index < threads; index++) {
                int who = index;
                running.add(Thread.ofPlatform().start(() -> {
                    try {
                        for (int round = 0; round < rounds; round++) {
                            start.await();
                            guard.onFinding(finding -> called.add(who));
                            set.await();
                        }
                    } catch (InterruptedException | BrokenBarrierException stopped) {
                        throw new IllegalStateException(stopped);
                    }
                }));
            }
            for (Thread thread : running) {
                thread.join();
            }
        }
        assertEquals(Collections.nCopies(rounds, 1), calls);
    }

    /** One thread changes the listener, and waits for it to end; the listener asks for a change too. */
    @Test
    void aListenerThatIsBeingChangedIsStillRefused() throws Exception {
        CompletableFuture<Integer> said = new CompletableFuture<>();
        CompletableFuture<Void> entered = new CompletableFuture<>();
        Policy policy = Policy.fromYaml(POLICY);
        Guard guard = Guard.of(policy, Mode.WARN);
        Client client = Client.connect(TestServer.get().options().requestHook(guard.hook()));
        guard.onFinding(finding -> {
            entered.complete(null);
            try {
                Thread.sleep(300); // The other thread gets to wait for this one.
                guard.onFinding(null);
                said.complete(0);
            } catch (AgilityException refused) {
                said.complete(refused.status());
            } catch (InterruptedException interrupted) {
                said.completeExceptionally(interrupted);
            }
        });
        Thread sends = Thread.ofPlatform().daemon().start(() -> client.send(aes(128)));
        entered.get(10, TimeUnit.SECONDS);
        Thread changes = Thread.ofPlatform().daemon().start(() -> guard.onFinding(null));
        assertEquals(AgilityException.INVALID_ARGUMENT, said.get(10, TimeUnit.SECONDS));
        changes.join(10_000);
        sends.join(10_000);
        client.close();
        guard.close();
        policy.close();
    }

    @Test
    @SuppressWarnings("try") // The store is closed inside its own block on purpose.
    void aListenerUsesItsOwnGuardOrStoreAndOnlyTheStoreIsClosedByIt(@TempDir Path folder) throws Exception {
        TestServer server = TestServer.get();
        List<Object> said = Collections.synchronizedList(new ArrayList<>());
        try (Policy policy = Policy.fromYaml(POLICY);
             Guard guard = Guard.of(policy, Mode.WARN);
             Client client = Client.connect(server.options().requestHook(guard.hook()))) {
            guard.onFinding(finding -> {
                said.add(guard.policies().size());
                said.add(assertThrows(AgilityException.class, () -> guard.onFinding(null)).status());
                said.add(assertThrows(IllegalStateException.class, guard::close).getMessage());
            });
            client.send(aes(128));
            client.send(aes(128));
        }
        String refused = "the guard cannot be closed by its own listener";
        assertEquals(List.of(1, AgilityException.INVALID_ARGUMENT, refused,
            1, AgilityException.INVALID_ARGUMENT, refused), said);

        said.clear();
        Files.writeString(folder.resolve("payments.yaml"), POLICY);
        try (Store store = Store.builder(Source.folder(folder)).build()) {
            store.onChange(change -> {
                said.add(store.refresh().size());
                said.add(assertThrows(AgilityException.class, () -> store.onChange(null)).status());
                store.close();
                said.add(assertThrows(IllegalStateException.class, store::refresh).getMessage());
            });
            store.guard(Mode.ENFORCE).close();
        }
        assertEquals(List.of(0, AgilityException.INVALID_ARGUMENT, "Store is closed"), said);
    }

    /** On the thread of the store too, where no call of the program is under way. */
    @Test
    void aStoreIsClosedByItsOwnListener(@TempDir Path folder) throws Exception {
        Files.writeString(folder.resolve("payments.yaml"), POLICY);
        CompletableFuture<Boolean> closed = new CompletableFuture<>();
        Store store = Store.builder(Source.folder(folder)).every(Duration.ofMillis(20)).build();
        try (Guard guard = store.guard(Mode.ENFORCE)) {
            store.onChange(change -> {
                store.close();
                closed.complete(true);
            });
            Files.writeString(folder.resolve("payments.yaml"), POLICY + "# changed\n");
            assertTrue(closed.get(10, TimeUnit.SECONDS));
            assertEquals(1, guard.policies().size());
        }
    }

    /** Closed by another thread while a call with it runs, it is freed when that one ends, and takes no new one. */
    @Test
    void aGuardIsClosedWhileItsListenerRuns() throws Exception {
        Item message = Item.decode(Encoding.TTLV, sent());
        Policy policy = Policy.fromYaml(POLICY);
        Guard guard = Guard.of(policy, Mode.WARN);
        List<Object> said = Collections.synchronizedList(new ArrayList<>());
        guard.onFinding(finding -> {
            Thread other = Thread.ofPlatform().daemon().start(() -> {
                guard.close();
                policy.close();
            });
            try {
                other.join(10_000);
            } catch (InterruptedException interrupted) {
                said.add(interrupted);
            }
            said.add(other.isAlive());
            said.add(assertThrows(IllegalStateException.class, guard::policies).getMessage());
        });
        assertInstanceOf(Verdict.Send.class, guard.decide(message));
        assertEquals(List.of(false, "Guard is closed"), said);
        assertThrows(IllegalStateException.class, () -> guard.decide(message));
        assertThrows(IllegalStateException.class, () -> guard.setPolicy(policy));
        guard.close();
    }

    /** Closed once a call has it, and before that one asks for its pointer: the call goes on. */
    @Test
    void aGuardIsClosedBeforeACallThatHasItUsesIt() {
        try (Policy policy = Policy.fromYaml(POLICY)) {
            Guard guard = Guard.of(policy, Mode.WARN);
            assertEquals(Mode.WARN.number(), guard.holding(() -> {
                guard.close();
                return Native.get(Native.GUARD_MODE, guard.pointer());
            }));
            assertThrows(IllegalStateException.class, guard::mode);
        }
    }

    /** What is lost is freed, though its listener refers to it. */
    @Test
    void whatIsLostIsFreed(@TempDir Path folder) throws Exception {
        Files.writeString(folder.resolve("payments.yaml"), POLICY);
        List<WeakReference<Owned>> lost = lose(folder);
        for (int i = 0; i < 200 && lost.stream().anyMatch(one -> one.get() != null); i++) {
            System.gc();
            Thread.sleep(20);
        }
        lost.forEach(one -> assertNull(one.get(), "its own listener keeps it"));
    }

    private static List<WeakReference<Owned>> lose(Path folder) {
        Store store = Store.of(Source.folder(folder));
        store.onChange(change -> store.policies());
        Guard guard = store.guard(Mode.WARN);
        guard.onFinding(finding -> guard.mode());
        return List.of(new WeakReference<>(store), new WeakReference<>(guard));
    }

    /** A request a client sends, as its hook sees it. */
    private static byte[] sent() {
        AtomicReference<byte[]> sent = new AtomicReference<>();
        try (Client client = Client.connect(TestServer.get().options().requestHook(message -> {
            sent.set(message.encode(Encoding.TTLV));
            return Verdict.send();
        }))) {
            client.send(aes(128));
        }
        return sent.get();
    }

    /** Each call that fails for want of the library has an error of its own, with its own stack trace. */
    @Test
    void aFunctionThatIsMissingThrowsANewErrorEachTime() {
        java.lang.invoke.MethodHandle missing = Native.failing(
            java.lang.foreign.FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS), "it is not there");
        UnsatisfiedLinkError first = assertThrows(UnsatisfiedLinkError.class,
            () -> Native.get(missing, MemorySegment.NULL));
        UnsatisfiedLinkError second = assertThrows(UnsatisfiedLinkError.class,
            () -> Native.get(missing, MemorySegment.NULL));
        assertEquals("it is not there", first.getMessage());
        assertFalse(first == second);
        // An older library that is there is no error of the JVM.
        java.lang.invoke.MethodHandle older = Native.failing(
            java.lang.foreign.FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS),
            UnsupportedOperationException.class, "it is older");
        assertEquals("it is older", assertThrows(UnsupportedOperationException.class,
            () -> Native.get(older, MemorySegment.NULL)).getMessage());
    }

    @Test
    void aProfileIsLoadedIntoTheAgilityLibrary() throws Exception {
        TestServer server = TestServer.get();
        Path file = TestServer.repository().resolve("crates/kmipkit/tests/profile-files/example-kms.yaml");
        Connection connection = new Connection("localhost").profile("Example KMS", "1.2.0")
            .identityFiles(server.file("client.pem"), server.file("client.key"));
        assertEquals(AgilityException.CONFIGURATION,
            assertThrows(AgilityException.class, () -> Source.central(connection)).status());
        Profiles.load(file);
        Source.central(connection).close();
        Profiles.loadText(Files.readString(file));
        assertEquals(AgilityException.INVALID_ARGUMENT,
            assertThrows(AgilityException.class, () -> Profiles.loadText("format: 1\nnothing: here\n")).status());
    }

    @Test
    void aMistakeSaysItsWholePlace() {
        AgilityException invalid = assertThrows(AgilityException.class, () -> Policy.fromYaml(
            "format: 1\nname: x\nserial: 1\nrules:\n  - rule: y\n    field: Nothing\n    deny: [1]\n"));
        assertEquals(List.of(6L, 12L, "rules[0].field"), List.of(invalid.line(), invalid.column(), invalid.key()));
        assertTrue(invalid.getMessage().contains("Nothing"), invalid.getMessage());
        AgilityException missing = assertThrows(AgilityException.class,
            () -> Policy.fromFile(Path.of("/nonexistent/kmipkit.yaml")));
        assertEquals(List.of(0L, 0L, ""), List.of(missing.line(), missing.column(), missing.key()));
    }

    private static final String EACH = """
        format: 1
        name: each
        rules:
          - {rule: warns, field: Cryptographic Length, warn: 256}
          - {rule: fills, field: Object Group, fill: payments}
        """;

    @Test
    void eachPlaceOfTheMarkAndEachFinding() {
        List<Finding> findings = Collections.synchronizedList(new ArrayList<>());
        AtomicReference<String> written = new AtomicReference<>();
        try (Policy policy = Policy.fromYaml(EACH);
             Guard guard = Guard.of(policy, Mode.ENFORCE);
             Client client = Client.connect(TestServer.get().options().requestHook(message -> {
                 Verdict verdict = guard.decide(message);
                 written.set(verdict instanceof Verdict.Fill fill ? fill.message().toString() : "");
                 return verdict;
             }))) {
            guard.onFinding(findings::add);
            for (PolicyTag tag : List.of(PolicyTag.APPLICATION_SPECIFIC_INFORMATION, PolicyTag.VENDOR_ATTRIBUTE,
                    PolicyTag.DESCRIPTION)) {
                guard.setTag(tag);
                assertEquals(tag, guard.tag());
                client.send(aes(256));
                String text = written.get();
                assertTrue(text.contains("payments") && text.contains("each"), text);
                assertEquals(tag == PolicyTag.APPLICATION_SPECIFIC_INFORMATION, text.contains(Guard.TAG_NAMESPACE), text);
                assertEquals(tag == PolicyTag.VENDOR_ATTRIBUTE, text.contains(Guard.TAG_ATTRIBUTE), text);
            }
            assertEquals(Collections.nCopies(3, List.of(Finding.Kind.FILLED, Finding.Kind.WARNED)).stream()
                .flatMap(List::stream).toList(), findings.stream().map(Finding::kind).toList());
            assertEquals(new Finding("each", "warns", Finding.Kind.WARNED, Operation.CREATE,
                "Cryptographic Length 256 is discouraged", findings.get(1).enforced()), findings.get(1));
            assertEquals("fills", findings.get(0).rule());

            // Off: sent as written, and nothing is told.
            guard.setMode(Mode.OFF);
            assertEquals(Mode.OFF, guard.mode());
            findings.clear();
            client.send(aes(256));
            assertEquals("", written.get());
            assertEquals(List.of(), findings);
        }
    }

    @Test
    void theRequestOfEachKindOfKey() {
        String recipes = """
            format: 1
            name: kinds
            recipes:
              pair:
                object_type: Key Pair
                attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
                private_key_attributes: {Cryptographic Usage Mask: Sign}
                public_key_attributes: {Cryptographic Usage Mask: Verify}
              secret:
                object_type: Secret Data
                attributes: {Cryptographic Length: 256}
              rotates:
                object_type: Symmetric Key
                attributes: {Cryptographic Algorithm: AES, Rotate Automatic: true}
            """;
        try (Policy policy = Policy.fromYaml(recipes); Guard guard = Guard.of(policy, Mode.ENFORCE)) {
            var pair = assertInstanceOf(KeyRequest.Pair.class,
                guard.keyRequest("pair", "signer", KmipVersion.V2_1)).createKeyPair();
            Attributes own = pair.privateKeyAttributes();
            Attributes shared = pair.publicKeyAttributes();
            assertEquals(List.of("signer", "signer" + Guard.PUBLIC_SUFFIX), List.of(own.name(), shared.name()));
            assertEquals(1, own.first(Tag.CRYPTOGRAPHIC_USAGE_MASK).integerValue());
            assertEquals(2, shared.first(Tag.CRYPTOGRAPHIC_USAGE_MASK).integerValue());
            assertEquals(ObjectType.SECRET_DATA, assertInstanceOf(KeyRequest.Key.class,
                guard.keyRequest("secret", "token", KmipVersion.V2_1)).create().objectType());
            // Rotate Automatic is not in KMIP 2.0.
            AgilityException notThere = assertThrows(AgilityException.class,
                () -> guard.keyRequest("rotates", "k", KmipVersion.V2_0));
            assertEquals(AgilityException.INVALID_REQUEST, notThere.status());
            assertTrue(notThere.getMessage().contains("Rotate Automatic"), notThere.getMessage());
        }
    }

    @Test
    void aPolicyKeptInAKms() throws Exception {
        TestServer server = TestServer.get();
        String name = "kept-in-the-kms";
        byte[] text = version(5, "DES").replace("payments", name).getBytes(StandardCharsets.UTF_8);
        // Any other connection: here JSON over HTTPS, with the certificate from memory.
        Supplier<ClientOptions> https = () -> new ClientOptions().host("localhost").port(server.https).https(true)
            .encoding(Encoding.JSON).version(KmipVersion.V2_1).caFile(server.file("ca.pem"))
            .certificatePem(read(server.file("client.pem"))).keyPem(read(server.file("client.key")))
            .credential("alice", "secret").credential(Item.structure(Tag.CREDENTIAL,
                Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
                Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.DEVICE_SERIAL_NUMBER, "SN-0042"))));
        Map<ClientOptions, Connection> connections = Map.of(
            server.options(),
            server.connection(server.port).version(KmipVersion.V2_1).timeout(Duration.ofSeconds(10)),
            https.get(), new Connection(https.get()));
        connections.forEach((admin, kms) -> {
            try (Client client = Client.connect(admin)) {
                client.send(new RegisterRequest().objectType(ObjectType.OPAQUE_OBJECT)
                    .attributes(new Attributes().addName(name))
                    .object(Item.structure(Tag.OPAQUE_OBJECT,
                        Item.enumeration(Tag.OPAQUE_DATA_TYPE, 0x80000001), Item.bytes(Tag.OPAQUE_DATA_VALUE, text))));
            }
            try (Store store = Store.of(Source.kmip(kms, List.of(name))); Guard guard = store.guard(Mode.ENFORCE)) {
                List<Policy> held = guard.policies();
                assertEquals(List.of(name), held.stream().map(Policy::name).toList());
                held.forEach(Policy::close);
                assertEquals(5, serial(guard));
            }
        });
        Connection both = new Connection(https.get()).port(1);
        assertThrows(IllegalStateException.class, () -> Source.central(both));
        Connection traced = new Connection(https.get().trace(event -> {}));
        assertThrows(KmipException.class, () -> Source.central(traced));
        Connection wrong = new Connection(https.get().credential(Item.text(Tag.USERNAME, "not a credential")));
        String why = assertThrows(AgilityException.class, () -> Source.central(wrong)).getMessage();
        assertTrue(why.contains("connection.credentials"), why);
    }

    private static byte[] read(Path file) {
        try {
            return Files.readAllBytes(file);
        } catch (IOException failure) {
            throw new UncheckedIOException(failure);
        }
    }

    private static void refreshed(Store store, Change.Kind kind, String says) {
        List<Change> changes = store.refresh();
        assertEquals(List.of(kind), changes.stream().map(Change::kind).toList());
        assertTrue(changes.get(0).message().contains(says), changes.get(0).message());
    }

    @Test
    void eachChangeOfAFolderAndWhatAFloorRefuses(@TempDir Path folder) throws Exception {
        write(folder, version(1, "DES"));
        List<Finding.Kind> found = Collections.synchronizedList(new ArrayList<>());
        try (Policy floor = Policy.fromYaml("format: 1\nname: floor\nrules:\n"
                 + "  - {rule: no-rc4, field: Cryptographic Algorithm, deny: RC4}\n");
             Store store = Store.builder(Source.folder(folder)).floor(floor)
                 .whenUnavailable(Store.Unavailable.REFUSE).build();
             Guard guard = store.guard(Mode.ENFORCE);
             Client client = Client.connect(TestServer.get().options().requestHook(guard.hook()))) {
            guard.onFinding(finding -> found.add(finding.kind()));
            write(folder, "format: 1\nname: payments\nserial: 2\nrecipes:\n  old:\n    object_type: Symmetric Key\n"
                + "    attributes: {Cryptographic Algorithm: RC4}\n");
            refreshed(store, Change.Kind.INVALID, "floor/no-rc4");
            write(folder, "format: 1\nname: payments\nserial: 3\ndeprecated: true\n");
            refreshed(store, Change.Kind.DEPRECATED, "");
            try (Policy deprecated = store.policies().get(0).policy()) {
                assertTrue(deprecated.deprecated());
            }
            write(folder, version(4, "DES"));
            refreshed(store, Change.Kind.APPLIED, "");

            // Without its policy, the guard refuses every request.
            Files.delete(folder.resolve("payments.yaml"));
            refreshed(store, Change.Kind.UNAVAILABLE, "refuse every request");
            KmipException refused = assertThrows(KmipException.class, () -> client.send(aes(256)));
            assertTrue(refused.getMessage().contains("the policies cannot be had"), refused.getMessage());
            assertEquals(List.of(Finding.Kind.UNAVAILABLE), found);
            write(folder, version(4, "DES"));
            refreshed(store, Change.Kind.AVAILABLE, "");
            client.send(aes(256));
        }
    }

    private static void give(Path clients, String names) throws Exception {
        Files.writeString(clients, "format: 1\nclients:\n  - cn: client\n    policies: [" + names + "]\n");
    }

    @Test
    void signedPoliciesOfACentralServer(@TempDir Path folder) throws Exception {
        TestServer server = TestServer.get();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair pair = generator.generateKeyPair();
        Path policies = Files.createDirectory(folder.resolve("policies"));
        Path clients = folder.resolve("who.yaml");
        Path state = folder.resolve("state");
        try (SigningKey signing = SigningKey.fromPem(
                 pem("PRIVATE KEY", pair.getPrivate().getEncoded()).getBytes(StandardCharsets.US_ASCII));
             TrustedKey trusted = TrustedKey.fromPem(
                 pem("PUBLIC KEY", pair.getPublic().getEncoded()).getBytes(StandardCharsets.US_ASCII))) {
            write(policies, signing.sign(version(1, "DES")));
            Files.writeString(policies.resolve("other.yaml"), signing.sign("format: 1\nname: other\n"));
            Files.writeString(policies.resolve("unsigned.yaml"), "format: 1\nname: unsigned\n");
            give(clients, "other, payments");
            List<String> mistakes = Admin.validate(policies, clients, List.of(trusted), null);
            assertTrue(mistakes.size() == 1 && mistakes.get(0).contains("unsigned.yaml"), mistakes.toString());

            try (CentralServer central = CentralServer.builder(policies, server.file("server.pem"),
                     server.file("server.key"), server.file("ca.pem"))
                     .address("127.0.0.1:0")
                     .every(Duration.ofHours(1))
                     .signedBy(List.of(trusted))
                     .clients(clients)
                     .state(state)
                     .start()) {
                assertTrue(central.status().contains("unsigned.yaml"), central.status());
                for (boolean signed : new boolean[] {false, true}) {
                    give(clients, "other, payments");
                    central.refresh();
                    List<Change> told = Collections.synchronizedList(new ArrayList<>());
                    try (Store store = Store.builder(Source.central(server.connection(central.port())))
                             .signedBy(signed ? List.of(trusted) : List.of()).build();
                         Guard guard = store.guard(Mode.ENFORCE)) {
                        store.onChange(told::add);
                        give(clients, "payments");
                        central.refresh();
                        store.refresh(); // Told by the server, or read now: once either way.
                        assertEquals("other", told.get(0).policy());
                        assertEquals(signed ? Change.Kind.KEPT : Change.Kind.WITHDRAWN, told.get(0).kind());
                        List<Policy> held = guard.policies();
                        assertEquals(signed ? 2 : 1, held.size());
                        held.forEach(Policy::close);
                    }
                }

                // A signed file is written again with its key, not without.
                assertEquals(AgilityException.FAILED, assertThrows(AgilityException.class,
                    () -> Admin.deprecate(policies, "payments", null)).status());
                Admin.deprecate(policies, "payments", signing);
                assertEquals(List.of("payments"), central.refresh());
                Admin.restore(policies, "payments", signing);
                assertEquals(List.of("payments"), central.refresh());
            }

            // The state knows a later serial than the file.
            Files.delete(policies.resolve("unsigned.yaml"));
            write(policies, signing.sign(version(1, "DES")));
            mistakes = Admin.validate(policies, clients, List.of(trusted), state);
            assertTrue(mistakes.size() == 1 && mistakes.get(0).contains("serial 1 is not above 3"), mistakes.toString());
        }
    }

    /** What holds bytes is compared by them, and hashed alike. */
    @Test
    void aLibraryOlderThanTheTlsOfACentralServerIsRefused() {
        Native.requireCentralSettings();
        UnsupportedOperationException refused = assertThrows(UnsupportedOperationException.class,
            () -> Native.requireCentralSettings(name -> Optional.empty()));
        assertTrue(refused.getMessage().contains("minimumTlsVersion"), refused.getMessage());
        Native.requireCentralInMemory();
        refused = assertThrows(UnsupportedOperationException.class,
            () -> Native.requireCentralInMemory(name -> Optional.empty()));
        assertTrue(refused.getMessage().contains("caPem"), refused.getMessage());
    }

    @Test
    void aLibraryOlderThanTheCertificatesSaysWhichIsNeeded() {
        Native.requireCertificates();
        UnsupportedOperationException refused = assertThrows(UnsupportedOperationException.class,
            () -> Native.requireCertificates(name -> Optional.empty()));
        assertTrue(refused.getMessage().contains("kmipkit_agility_c 1.2.0 or later"), refused.getMessage());
    }

    @Test
    void whatHoldsBytesIsComparedByThem() {
        KeySignature one = new KeySignature("k", new byte[] {1}, null);
        assertEquals(one, new KeySignature("k", new byte[] {1}, null));
        assertEquals(one.hashCode(), new KeySignature("k", new byte[] {1}, null).hashCode());
        assertNotEquals(one, new KeySignature("k", new byte[] {2}, null));
        assertNotEquals(one, new KeySignature("other", new byte[] {1}, null));
        List<Encrypted> same = new ArrayList<>();
        for (byte last : new byte[] {1, 1, 2}) {
            same.add(new Encrypted("k", new byte[] {1}, null, new byte[] {last}, null, null));
        }
        assertEquals(same.get(0), same.get(1));
        assertEquals(same.get(0).hashCode(), same.get(1).hashCode());
        assertNotEquals(same.get(0), same.get(2));
    }
}
