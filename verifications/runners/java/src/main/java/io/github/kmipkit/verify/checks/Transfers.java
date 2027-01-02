package io.github.kmipkit.verify.checks;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.Byok;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.Cloud;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipKey;
import io.github.kmipkit.Pool;
import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.RegisterRequest;
import io.github.kmipkit.Transfer;
import io.github.kmipkit.TransferMaterial;
import io.github.kmipkit.TransferOptions;
import io.github.kmipkit.TransferOutcome;
import io.github.kmipkit.TransferReport;
import io.github.kmipkit.TransferredObject;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.RecommendedCurve;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Local;
import io.github.kmipkit.verify.Options;
import io.github.kmipkit.verify.Reach;
import io.github.kmipkit.verify.Session;
import io.github.kmipkit.verify.Way;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/**
 * Keys that go to another place: wrapped for a cloud (docs/byok.md), and moved
 * to a second server (docs/transfer.md). What moves is only what the check
 * made, and its copies are destroyed in both servers.
 *
 * <p>The counterpart of verifications/runners/rust/src/checks/transfer.rs.
 */
public final class Transfers {
    private Transfers() {}

    /** A key identifier as those of Azure. It is only written in the file. */
    private static final String KEK_ID =
        "https://kmipkit.vault.azure.net/keys/wrap/0123456789abcdef0123456789abcdef";
    private static final List<String> TO_ANOTHER = List.of("--to-host", "Get", "Register");
    private static final int AES = CryptographicAlgorithm.AES;

    public static void run(Session s) {
        clouds(s);
        within(s);
        toAnother(s);
    }

    // ---- A key for a cloud

    private record ForCloud(String row, Cloud cloud, String how) {}

    private record Kind(String name, int algorithm, int bits, int curve) {}

    private static void clouds(Session s) {
        for (ForCloud one : List.of(
                new ForCloud("Cloud: an AES key for AWS", Cloud.AWS, "RSA-OAEP with SHA-256"),
                new ForCloud("Cloud: an AES key for Google", Cloud.GOOGLE, "RSA-OAEP with SHA-256"))) {
            // [transfer-cloud/aes]
            // The key goes wrapped as that cloud asks for: OpenSSL opens it with the key of the
            // cloud, and has the same bytes. No cloud is called.
            // It makes 2 checks: Cloud: an AES key for AWS | Cloud: an AES key for Google.
            // It sends, in KMIP 2.1, for Cloud: an AES key for AWS:
            //   <Operation type="Enumeration" value="Get"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <KeyWrappingSpecification>
            //       <WrappingMethod type="Enumeration" value="Encrypt"/>
            //       <EncryptionKeyInformation>
            //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
            //         <CryptographicParameters>
            //           <PaddingMethod type="Enumeration" value="OAEP"/>
            //           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
            //           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
            //           <MaskGenerator type="Enumeration" value="MGF1"/>
            //           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
            //         </CryptographicParameters>
            //       </EncryptionKeyInformation>
            //       <EncodingOption type="Enumeration" value="NoEncoding"/>
            //     </KeyWrappingSpecification>
            //   </RequestPayload>
            s.checkIf(Area.CLOUD, one.row(), "AES-256, " + one.how(),
                "Register; Activate; Register the key of the cloud; Get (wrapped with it)",
                List.of("Get", "Register"), s1 -> {
                    byte[] key = random();
                    byte[] opened = wrapped(s1, Kit.registerSymmetric(s1, AES, key, Kit.CIPHER_USAGE), one.cloud(), true);
                    if (opened != null) {
                        same(opened, key);
                    }
                });
        }
        for (ForCloud one : List.of(
                new ForCloud("Cloud: a private key for AWS", Cloud.AWS, "RSA AES key wrap with SHA-256"),
                new ForCloud("Cloud: a private key for Azure", Cloud.AZURE, "RSA AES key wrap with SHA-1"),
                new ForCloud("Cloud: a private key for Google", Cloud.GOOGLE, "RSA AES key wrap with SHA-256"))) {
            for (Kind kind : List.of(new Kind("RSA-2048", CryptographicAlgorithm.RSA, 2048, 0),
                    new Kind("EC P-256", CryptographicAlgorithm.EC, 256, RecommendedCurve.P_256))) {
                // [transfer-cloud/private]
                // The private key goes wrapped by an AES key, and that one by the key of the cloud:
                // OpenSSL opens both, and has the key. No cloud is called.
                // It makes 6 checks: Cloud: a private key for AWS: RSA-2048, RSA AES key wrap with
                // SHA-256 | Cloud: a private key for AWS: EC P-256, RSA AES key wrap with SHA-256 |
                // Cloud: a private key for Azure: RSA-2048, RSA AES key wrap with SHA-1 | Cloud: a
                // private key for Azure: EC P-256, RSA AES key wrap with SHA-1 | and more.
                // It sends, in KMIP 2.1, for Cloud: a private key for AWS: RSA-2048, RSA AES key
                // wrap with SHA-256 (in the others change HashingAlgorithm,
                // MaskGeneratorHashingAlgorithm):
                //   <Operation type="Enumeration" value="Get"/>
                //   <RequestPayload>
                //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
                //     <KeyWrappingSpecification>
                //       <WrappingMethod type="Enumeration" value="Encrypt"/>
                //       <EncryptionKeyInformation>
                //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
                //         <CryptographicParameters>
                //           <PaddingMethod type="Enumeration" value="OAEP"/>
                //           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
                //           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
                //           <MaskGenerator type="Enumeration" value="MGF1"/>
                //           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
                //         </CryptographicParameters>
                //       </EncryptionKeyInformation>
                //       <EncodingOption type="Enumeration" value="NoEncoding"/>
                //     </KeyWrappingSpecification>
                //   </RequestPayload>
                s.checkIf(Area.CLOUD, one.row(), kind.name() + ", " + one.how(),
                    "Create Key Pair; Activate; Register the key of the cloud; Create an AES key; Get (the pair's private "
                        + "key wrapped with the AES key, and that one with the cloud's)",
                    List.of("Create Key Pair", "Get", "Register"), s1 -> aPrivateKey(s1, one.cloud(), kind));
            }
        }
    }

    private static void aPrivateKey(Session s, Cloud cloud, Kind kind) throws Fail {
        Kit.Pair pair = Kit.keyPair(s, kind.algorithm(), kind.bits(), kind.curve(), CryptographicUsageMask.SIGN,
            CryptographicUsageMask.VERIFY);
        PublicKey known;
        try (Pool pool = s.step("Make a pool", () -> Pool.open(s.options(), 1))) {
            known = s.step("Read the public key",
                () -> KmipKey.read(pool, pair.privateId(), pair.publicId())).publicKey();
        }
        byte[] opened = wrapped(s, pair.privateId(), cloud, false);
        if (opened == null) {
            return;
        }
        PrivateKey key;
        try {
            key = Local.privateKeyFromDer(opened, KeyFormatType.PKCS_8);
        } catch (Fail unread) {
            throw Fail.wrong("what was wrapped is not a key in PKCS#8");
        }
        Session.ensure(Local.publicEquals(key, Local.publicKeyFromDer(known.getEncoded())),
            "what was wrapped is not the private key of the pair");
    }

    /**
     * Has the server wrap a key for a cloud, and opens it as that cloud does;
     * null with the key of a real one ({@code --cloud-key}), that nobody here
     * opens.
     */
    private static byte[] wrapped(Session s, String id, Cloud cloud, boolean direct) throws Fail {
        String theirs = Options.option("cloud-key");
        PublicKey key = theirs == null ? Local.cloud().getPublic() : theirKey(Path.of(theirs));
        if (!(key instanceof RSAPublicKey rsa)) {
            throw Fail.wrong("the key of --cloud-key is not an RSA key");
        }
        int bits = rsa.getModulus().bitLength();
        if (theirs != null && cloud == Cloud.GOOGLE && bits < 3072) {
            throw Fail.notRun("Google wraps with an RSA key of 3072 or 4096 bits, and that of --cloud-key has fewer");
        }
        boolean azure = cloud == Cloud.AZURE;
        byte[] file = Envelopes.step(s, "Wrap the key for the cloud", c -> azure
            ? Byok.wrap(c, id, cloud, key.getEncoded(), KEK_ID) : Byok.wrap(c, id, cloud, key.getEncoded()));
        byte[] wrapped = azure ? ciphertext(file) : file;
        int first = (bits + 7) / 8;
        Session.ensure(direct ? wrapped.length == first : wrapped.length > first,
            () -> wrapped.length + " bytes, with a wrapping key of " + first + ": not that form");
        if (theirs != null) {
            s.note("wrapped with the key of --cloud-key: only its form was looked at");
            return null;
        }
        byte[] opened;
        try {
            opened = Local.rsaDecrypt(Local.cloud().getPrivate(),
                azure ? HashingAlgorithm.SHA_1 : HashingAlgorithm.SHA_256, Arrays.copyOf(wrapped, first));
        } catch (Fail shut) {
            throw Fail.wrong("the private key of the cloud does not open it");
        }
        if (direct) {
            return opened;
        }
        Session.ensure(opened.length == 32, () -> "the key in the middle has " + opened.length + " bytes, not 32");
        try {
            return Local.aesUnwrap(opened, Arrays.copyOfRange(wrapped, first, wrapped.length), true);
        } catch (Fail shut) {
            throw Fail.wrong("the key in the middle does not open the private key");
        }
    }

    /** The public key of a real cloud, in PEM or DER. */
    private static PublicKey theirKey(Path file) throws Fail {
        try {
            byte[] bytes = Files.readAllBytes(file);
            String text = new String(bytes, StandardCharsets.ISO_8859_1);
            int begins = text.indexOf("-----BEGIN PUBLIC KEY-----");
            int ends = text.indexOf("-----END PUBLIC KEY-----");
            return Local.publicKeyFromDer(begins < 0 || ends < begins ? bytes
                : Base64.getMimeDecoder().decode(text.substring(begins + "-----BEGIN PUBLIC KEY-----".length(), ends)));
        } catch (IOException e) {
            throw Envelopes.ofTheDisk(e);
        }
    }

    /** What the file of Azure has wrapped. */
    private static byte[] ciphertext(byte[] file) throws Fail {
        String text = new String(file, StandardCharsets.UTF_8);
        String start = "\"ciphertext\": \"";
        int from = text.indexOf(start);
        int to = from < 0 ? -1 : text.indexOf('"', from + start.length());
        if (to < 0) {
            throw Fail.wrong("the file for Azure has no ciphertext");
        }
        try {
            return Base64.getUrlDecoder().decode(text.substring(from + start.length(), to));
        } catch (IllegalArgumentException e) {
            throw Fail.wrong("the ciphertext of the file for Azure is not base64url");
        }
    }

    private static byte[] random() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    private static void same(byte[] got, byte[] expected) throws Fail {
        Session.ensure(Arrays.equals(got, expected), "it is not the same key");
    }

    // ---- Moving

    private static String words(Object value) {
        return value.toString().toLowerCase(Locale.ROOT).replace('_', ' ');
    }

    /**
     * Moves {@code ids} from the server of the run to {@code target}, and notes
     * in {@code made} what that one has of them, whatever happens after.
     */
    private static TransferReport moved(Session s, Client target, List<String> made, Path folder, List<String> ids,
            TransferOptions options) throws Fail {
        // As docs/transfer.md says: with a Digest that is not of the key, only
        // its use says that it is the same.
        options.checkUse(encrypts(s.client()) && encrypts(target)).only(ids);
        // A target may remember what other runs had, by the name of the source.
        TransferReport report = Envelopes.step(s, "Move the objects", c ->
            Transfer.run(c, target, folder.getFileName().toString(), folder.resolve("journal"), options));
        for (TransferredObject object : report.objects()) {
            if (object.outcome() != TransferOutcome.ALREADY_THERE && object.targetId() != null) {
                made.add(object.targetId());
            }
        }
        report.objects().stream().flatMap(object -> object.notCompared().stream())
            .filter(what -> what.startsWith("Digest: it is another")).forEach(s::note);
        Session.ensure(report.stopped() == null, () -> "the transfer stopped: " + report.stopped());
        for (TransferredObject object : report.objects()) {
            Session.ensure(object.outcome() != TransferOutcome.NOT_MOVED && object.outcome() != TransferOutcome.DIFFERS,
                () -> "the " + (object.objectType() == null ? "object" : object.objectType()) + " is "
                    + words(object.outcome()) + ": "
                    + (object.reason() == null ? "it does not say why" : object.reason()));
        }
        Session.ensure(report.objects().size() == ids.size(),
            () -> report.objects().size() + " objects, of " + ids.size());
        return report;
    }

    /**
     * Whether the server encrypts and decrypts, for its keys to be used; if it
     * does not say what it does, it is tried.
     */
    private static boolean encrypts(Client client) {
        try {
            List<Integer> operations = Operations.listOf(client.send(
                new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS))).operations());
            return operations.contains(Operation.ENCRYPT) && operations.contains(Operation.DECRYPT);
        } catch (KmipException e) {
            return true;
        }
    }

    /** The identifier in the target of what was moved, by that of the source. */
    private static String inTarget(TransferReport report, String id) throws Fail {
        for (TransferredObject object : report.objects()) {
            if (id.equals(object.sourceId()) && object.targetId() != null) {
                return object.targetId();
            }
        }
        throw Fail.wrong("the report does not say where the key is");
    }

    // ---- Within the server

    private static void within(Session s) {
        // [transfer-servers/a-key-within-the-server]
        // A key is copied in the same server, and the copy has the same bytes.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.checkIf(Area.SERVERS, "Transfer: a key, within the server", "AES-256, in clear, with Register",
            "Create; Activate; Get; Register; Get of the copy", List.of("Get", "Register"),
            s1 -> Envelopes.inAFolder(s1, Transfers::keyWithin));
        // [transfer-servers/a-rehearsal-writes-nothing]
        // A rehearsal says that the key would be moved, and writes nothing in the server or on the
        // disk.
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
        s.checkIf(Area.SERVERS, "Transfer: a rehearsal writes nothing", "AES-256, within the server",
            "Create; Activate; Locate by its name; the rehearsal; Locate again",
            List.of("Get", "Locate", "Register"), s1 -> Envelopes.inAFolder(s1, Transfers::rehearsal));
    }

    /** An Active AES-256 key with these attributes besides. */
    private static String activeKey(Session s, Attributes attributes) throws Fail {
        String key = Kit.text(s.go("Create",
            new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes)).uniqueIdentifier());
        s.track(key);
        Kit.activate(s, key);
        return key;
    }

    /** The same moved within the server, through another connection to it. */
    private static TransferReport movedWithin(Session s, List<String> made, Path folder, String key,
            TransferOptions options) throws Fail {
        try (Client target = s.step("Connect again", () -> s.config().connect(s.way(), Reach.RUN))) {
            return moved(s, target, made, folder, List.of(key), options.allowClearMaterial(true));
        } finally {
            made.forEach(s::track);
        }
    }

    private static void keyWithin(Session s, Path folder) throws Fail {
        // Without a name: the copy would have it too, and in a server no two
        // objects have the same one.
        String key = activeKey(s, Kit.keyAttributes(AES, 256, Kit.CIPHER_USAGE));
        TransferReport report =
            movedWithin(s, new ArrayList<>(), folder, key, new TransferOptions().registerOnly(true));
        String copy = inTarget(report, key);
        byte[] bytes = Kit.getBytes(s, key);
        same(Kit.getBytes(s, copy), bytes);
    }

    private static List<String> named(Session s, String name) throws Fail {
        return Operations.locate(s, new Attributes().addName(name)).stream().map(Id::text).toList();
    }

    private static void rehearsal(Session s, Path folder) throws Fail {
        String name = s.name();
        String key = activeKey(s, Kit.keyAttributes(AES, 256, Kit.CIPHER_USAGE).addName(name));
        List<String> before = named(s, name);
        List<String> made = new ArrayList<>();
        TransferReport report = movedWithin(s, made, folder, key, new TransferOptions().dryRun(true));
        TransferOutcome outcome = report.objects().get(0).outcome();
        Session.ensure(outcome == TransferOutcome.WOULD_MOVE && made.isEmpty(), () -> "the key is " + words(outcome));
        Session.ensure(!Files.exists(folder.resolve("journal")), "the rehearsal wrote the journal");
        List<String> after = named(s, name);
        Session.ensure(before.equals(List.of(key)) && after.equals(before), () -> before.size()
            + " objects with that name before the rehearsal, and " + after.size() + " after it");
    }

    // ---- To another server

    /** What a check does with the second server, and the list of what it makes there. */
    @FunctionalInterface
    private interface WithSecond {
        void run(Session s, Client second, List<String> made, Path folder) throws Fail;
    }

    /** Does {@code check} with the server of --to-host, and destroys there what was made, also after a failure. */
    private static Session.Body withSecond(WithSecond check) {
        return s -> Envelopes.inAFolder(s, (s1, folder) -> {
            List<String> made = new ArrayList<>();
            try (Client second = s.step("Connect to --to-host", () -> second(s.way()))) {
                try {
                    check.run(s, second, made, folder);
                } finally {
                    Session.Destroyed done = Session.destroyAll(second, made);
                    s.leftIn("--to-host", done.lost() ? onceMore(s, made, done.left()) : done.left());
                }
            }
        });
    }

    /** The connection was lost: once more, on a new one. */
    private static List<String> onceMore(Session s, List<String> made, List<String> left) {
        try (Client again = second(s.way())) {
            return Session.destroyAll(again, made).left();
        } catch (KmipException e) {
            return left;
        }
    }

    /** Connects to the second server, in the newest version it speaks. */
    private static Client second(Way way) {
        ClientOptions options = new ClientOptions().host(Options.option("to-host"));
        if (Options.option("to-port") != null) {
            options.port(Integer.parseInt(Options.option("to-port")));
        }
        if (Options.option("to-ca") != null) {
            options.caFile(Path.of(Options.option("to-ca")));
        }
        if (Options.option("to-cert") != null && Options.option("to-key") != null) {
            options.certificateFile(Path.of(Options.option("to-cert"))).keyFile(Path.of(Options.option("to-key")));
        }
        if (way == Way.FLEXIBLE && Options.toProfile() != null) {
            options.profile(Options.toProfile());
        }
        return Client.connect(options);
    }

    /** The flexible way, with Register: for an Import that is not that of KMIP. */
    private static TransferOptions inClear(Session s) {
        return new TransferOptions().allowClearMaterial(true).registerOnly(s.way() == Way.FLEXIBLE);
    }

    private static void toAnother(Session s) {
        // [transfer-servers/a-key-a-pair-and-a-secret]
        // In the other server the key decrypts what it encrypted here, the pair signs what is
        // verified here, and the secret is the same.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Export"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.checkIf(Area.SERVERS, "Transfer: a key, a pair and a secret to another server",
            "AES-256, a pair of P-256 and a password, in clear, and used in both",
            "Create; Create Key Pair; Register; Get; in the other: Import or Register, Encrypt, Sign; here: Decrypt, "
                + "Signature Verify",
            List.of("--to-host", "Create Key Pair", "Get", "Register"), withSecond(Transfers::several));
        // [transfer-servers/a-second-run-makes-nothing-again]
        // A second run, with the journal of the first, makes no object again.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Export"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.checkIf(Area.SERVERS, "Transfer: a second run makes nothing again", "AES-256, in clear, with the same journal",
            "Create; Activate; Get; in the other: Import or Register; and all of it again", TO_ANOTHER,
            withSecond(Transfers::twice));
        // [transfer-servers/a-key-that-goes-wrapped]
        // The key leaves this server wrapped with a key that both have, and never in clear.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Export"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         </CryptographicParameters>
        //       </EncryptionKeyInformation>
        //       <EncodingOption type="Enumeration" value="NoEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.checkIf(Area.SERVERS, "Transfer: a key that goes wrapped",
            "AES-256, with an AES-256 key that both servers have",
            "Register the wrapping key in both; Create; Activate; Get (wrapped); in the other: Import or Register "
                + "(wrapped)", TO_ANOTHER, withSecond(Transfers::goesWrapped));
    }

    private static void several(Session s, Client second, List<String> made, Path folder) throws Fail {
        String key = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        Kit.Pair pair = Kit.keyPair(s, CryptographicAlgorithm.EC, 256, RecommendedCurve.P_256,
            CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY);
        String secret = Kit.register(s,
            Objects.passwordObject(KeyFormatType.RAW, Kit.text("a secret that is not a key")),
            new Attributes().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY));
        TransferReport report = moved(s, second, made, folder,
            List.of(key, pair.privateId(), pair.publicId(), secret), inClear(s));
        byte[] bytes = Kit.bytesOf(s, key, ObjectType.SYMMETRIC_KEY);
        same(bytesThere(second, inTarget(report, key)), bytes);
        bytes = Kit.bytesOf(s, secret, ObjectType.SECRET_DATA);
        same(bytesThere(second, inTarget(report, secret)), bytes);
    }

    private static void twice(Session s, Client second, List<String> made, Path folder) throws Fail {
        String key = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        TransferReport first = moved(s, second, made, folder, List.of(key), inClear(s));
        TransferReport again = moved(s, second, made, folder, List.of(key), inClear(s));
        TransferOutcome outcome = again.objects().get(0).outcome();
        Session.ensure(outcome == TransferOutcome.ALREADY_THERE && inTarget(again, key).equals(inTarget(first, key)),
            () -> "the second time the key is " + words(outcome));
    }

    private static Attributes wrappingAttributes() {
        return Kit.keyAttributes(AES, 256, Kit.WRAP_USAGE)
            .addItem(Kit.mode(AES, BlockCipherMode.AESKEYWRAPPADDING, 0));
    }

    private static void goesWrapped(Session s, Client second, List<String> made, Path folder) throws Fail {
        Item wrapping = Kit.symmetricKey(random(), AES, 256);
        String here = Kit.register(s, wrapping, wrappingAttributes());
        Kit.activate(s, here);
        String there;
        try {
            there = Kit.text(second.send(new RegisterRequest().objectType(ObjectType.SYMMETRIC_KEY)
                .attributes(wrappingAttributes().addName(s.name())).object(wrapping)).uniqueIdentifier());
        } catch (KmipException e) {
            throw Session.fail("Register in --to-host", e);
        }
        made.add(there);
        try {
            second.activate(there).send();
        } catch (KmipException e) {
            throw Session.fail("Activate in --to-host", e);
        }
        String key = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        TransferReport report = moved(s, second, made, folder, List.of(key),
            new TransferOptions().wrappingKey(here, there).registerOnly(s.way() == Way.FLEXIBLE));
        TransferredObject went = report.objects().get(0);
        Session.ensure(went.material() == TransferMaterial.WRAPPED, () -> "the key went "
            + (went.material() == null ? "not told" : words(went.material())) + ", not wrapped");
        // Not with Get: a server may keep it wrapped, and give it so.
        Session.ensure(went.compared().contains("Digest") || went.compared().contains("Use"),
            "nothing says that it is the same key");
    }

    /** The bytes of a key of the second server. */
    private static byte[] bytesThere(Client client, String id) throws Fail {
        Item object;
        try {
            object = client.get(id).send().object();
        } catch (KmipException e) {
            throw Session.fail("Get in --to-host", e);
        }
        Item block = Kit.keyBlock(object);
        Session.ensure(block != null && block.child(Tag.KEY_WRAPPING_DATA) == null,
            () -> "Get in --to-host returned " + Kit.describe(object));
        return Kit.blockBytes(block);
    }
}
