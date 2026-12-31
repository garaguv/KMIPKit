# Keys, certificates and attributes

Part of the [Java guide](../java.md). The programs named here are in
[`bindings/java/examples/`](../../bindings/java/examples/README.md), which
says how to run them.

A key on a KMIP server is an *object* with an identifier the server chose,
a set of *attributes* (its name, algorithm, length, what it may be used
for) and a *state*. [kmip.md](../kmip.md) explains the model; this page is
how to work with it from Java. The requests are started with the
[shortcuts](shortcuts.md), named as the Rust client's calls; the operations
that have none are written in the [request form](requests.md).

## The life of a key

Program: [`KeyLifecycle.java`](../../bindings/java/examples/KeyLifecycle.java).

A key is created *Pre-Active* (nobody can use it yet), becomes *Active*,
and is revoked (*Deactivated* or *Compromised*) when it is retired. KMIP
destroys an object only in the *Pre-Active* or *Deactivated* state (KMIP
2.1 §6.1.15), and a *Compromised* one becomes *Destroyed Compromised* (the
state model, §4.57), so an Active key is taken out of use first
(*Revoke*, or *Deactivate* in KMIP 3.0): that works with every server. The library does not check the state; the
server does. A server may not enforce the rule; Eviden KMS (formerly Cosmian KMS) 5.30.0 does (it
refuses with *Wrong Key Lifecycle State*, in the [verification](../interop/README.md)). KMIP does
not say that *Re-key* changes the state of the old key: some servers leave it Deactivated after
the Re-key (Eviden KMS 5.30.0 does), and it can then be destroyed without
revoking it. Eviden KMS 5.30.0 also refuses to revoke a key that is still
Pre-Active, unless the reason is a compromise. `client.retire(id, reason)`
does the right thing in every state (below).

**In KMIP 3.0, *Revoke* always makes the object Compromised**, whatever the
reason (§6.1.51). To end the use of a key that is not compromised there is
*Deactivate* (`client.deactivate(...)`), which 2.0 and 2.1 do not have. `client.retire(...)`
sends the one that is due in the version of the connection.

Eviden KMS 5.30.0 refuses a *Get* of a Deactivated key, so of the old key
after every Re-key: *Permission Denied*, `DENIED`. It is the server's
policy, not the client's identity, and the error's hint says both;
`client.export(new ExportRequest().uniqueIdentifier(id))` gives the key
([D17](../interop/cosmian-kms-5.31.0.md#d17-get-of-a-deactivated-key-is-denied)).

```java
// 1. Create. The server makes the key; it never has to leave it. The usage
//    mask says what the key may do, and the server refuses the rest.
Id created = client.createAesKey(256, KeyPurpose.ENCRYPT)
    .name("backups-2026")
    .send()
    .uniqueIdentifier();

// 2. Activate: from now on the key can be used.
client.activate(created).send();

// 3. Rotate: a new key with the same attributes replaces this one. The
//    server links the two, so the old one can still decrypt old data.
Id rotated = client.reKey(created).send().uniqueIdentifier();

// 4. Retire. Revoking says why, and makes the key one KMIP lets be
//    destroyed.
client.revoke(created, Structures.revocationReason(
    RevocationReasonCode.CESSATION_OF_OPERATION, "replaced by " + rotated.text())).send();
client.destroy(created).send();
```

- **Revoking** with the reason `KEY_COMPROMISE` (or `CA_COMPROMISE`) leaves
  the key *Compromised*; any other reason leaves it *Deactivated*, but in
  KMIP 3.0 *Compromised* too (above).
  `.compromisedAt(seconds)` (or an `Instant`) says when.
- **Destroying** erases the key material; a server may keep the attributes.
  KMIP 3.0 adds `client.deactivate(...)` and `client.obliterate(...)`, which
  an older connection refuses before sending
  ([versioning.md](../versioning.md)).
- **Archive and recover** (`client.archive`, `client.recover`) move an
  object to and from offline storage, where the server has it.

**Retire, whatever the state.** `client.retire(id, reason)` is a
convenience of this library over standard operations, not an operation of
KMIP. `send()` sends, each in a message of its own: *Get Attributes* of
the object's *State* (only the state is read: an attribute of the answer
the library cannot read is set aside, whatever the options say); *Revoke*
with the reason, only if the state is *Active* (in KMIP 3.0, *Deactivate*
instead, unless the reason is a compromise); and *Destroy*, whose
response it returns. An object whose state the server does not give is
destroyed without revoking it. `.state(State.DEACTIVATED)` gives the state the
program knows and saves the *Get Attributes*. The first request that fails
throws, and what was done stays done
([retiring an object](../shortcuts.md#retiring-an-object)).

```java
Item reason = Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION);
client.retire(key, reason).send();                                  // Get Attributes, Revoke (3.0: Deactivate) if Active, Destroy
client.retire(certificate, reason).state(State.DEACTIVATED).send();  // a state the program knows: Destroy only
```

The program leaves nothing behind when a step fails: it retires what it
created in a `finally`. A program of yours that creates keys in a test
should do the same.

## Other key types

A key pair is two objects. Each gets its own usage mask and its own name (in
KMIP a name is of one object only); what both share goes in the common attributes:

```java
// The algorithm and the length go in the common attributes; name and usage
// give the private key's, then the public key's.
CreateKeyPairResponse pair = client.createKeyPair(CryptographicAlgorithm.RSA, 2048, KeyPurpose.SIGN)
    .name("signing-2026", "signing-2026-public")
    .send();
Id signingKey = pair.privateKeyUniqueIdentifier();
Id verifyingKey = pair.publicKeyUniqueIdentifier();
```

An elliptic curve pair says its curve in the common attributes, with
*Cryptographic Domain Parameters*:

```java
CreateKeyPairResponse ec = client.createKeyPair(CryptographicAlgorithm.EC, 256, KeyPurpose.SIGN)
    .attribute(Structures.cryptographicDomainParameters(RecommendedCurve.P_256, 0))
    .send();
System.out.println("private key " + ec.privateKeyUniqueIdentifier());
```

`.privateKeyAttribute(item)` and `.publicKeyAttribute(item)` add an
attribute for one key only.

A key derived from another, here with PBKDF2 from a secret the server
holds (*Derive Key*, in the request form):

```java
// Keep it: the same key needs the same salt.
byte[] salt = new byte[16];
new java.security.SecureRandom().nextBytes(salt);
Item derivation = Item.structure(Tag.DERIVATION_PARAMETERS,
    new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256).item(),
    Item.bytes(Tag.SALT, salt),
    Item.integer(Tag.ITERATION_COUNT, 600_000));
Id derived = client.deriveKey(new DeriveKeyRequest()
    .objectType(ObjectType.SYMMETRIC_KEY)
    .uniqueIdentifiers(List.of(Id.of(key)))
    .derivationMethod(DerivationMethod.PBKDF2)
    .derivationParameters(derivation)
    .attributes(new Attributes()
        .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256))).uniqueIdentifier();
```

A secret that is not a key (a password, a seed) is a *Secret Data* object,
stored with [*Register*](#importing-and-exporting-keys). Split keys are
`client.createSplitKey` and `client.joinSplitKey`. Which algorithms,
lengths and curves a server has is the server's to say:
[what was tested](../interop.md) lists them for the servers this project
tests against.

## Keys made for one thing

One call makes a key, or a pair, of one kind, with the usage that its purpose
needs and nothing else: a key that encrypts does not wrap, and the public key
of a pair that signs only verifies. The purpose is `KeyPurpose.ENCRYPT`,
`KeyPurpose.WRAP`, `KeyPurpose.SIGN` or `KeyPurpose.KEY_AGREEMENT`.

```java
CreateResponse made = client.createAesKey(256, KeyPurpose.ENCRYPT)
    .name("payments")
    .active()
    .send();
CreateKeyPairResponse signer = client.createEcKeyPair(RecommendedCurve.P_256, KeyPurpose.SIGN)
    .name("signer", "signer-public")
    .active()
    .send();
// KMIP 3.0.
CreateKeyPairResponse ofTomorrow = client.createKeyPairOf(CryptographicAlgorithm.ML_DSA_65).active().send();
```

| | |
|---|---|
| `createAesKey(length, purpose)` | An AES key of 128, 192 or 256 bits, to encrypt or to wrap |
| `createHmacKey(hashingAlgorithm, length)` | A key of 112 bits or more, to make and verify HMAC codes |
| `createRsaKeyPair(length, purpose)` | An RSA pair of 2048 bits or more, to sign, to encrypt or to wrap |
| `createEcKeyPair(curve, purpose)` | A pair of a curve of 224 bits or more, with its length, to sign or to agree on a secret |
| `createKeyPairOf(algorithm)` | A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign; X25519 and X448, to agree on a secret; ML-KEM and its hybrids, to encapsulate one |
| `createSymmetricKey(algorithm, length, purpose)` | A key of any other symmetric algorithm, to encrypt or to wrap |
| `createKeyPair(algorithm, length, purpose)` | A pair of any other algorithm, each key with its part of the purpose |

X25519, X448, ML-DSA, SLH-DSA, ML-KEM and its hybrids need KMIP 3.0. In 2.0
and 2.1 a pair of Curve25519 is a `createKeyPair` of *ECDH* and 256 bits, with
the *Recommended Curve* CURVE25519 in the *Cryptographic Domain Parameters*.

`.usage` and an *Activation Date* said after replace what is there.

What is not of the table is a `KmipException` of the kind `INVALID_REQUEST`,
and nothing is sent: an RSA pair of 1024 bits, an AES key to sign, a curve
whose name does not say its length. The two general ones check neither the
length nor the algorithm: the server says it.

`.active()` makes the new object *Active*, ready to use, in the same request,
so that no program finds it half made; it is of *Create*, *Create Key Pair*
and *Register*. It is an *Activation Date* that has passed, one hour ago (KMIP
2.1 §4.57). **The answer does not have the state.** If a server does not take
the date as one that has passed, because its clock is more than an hour behind
for example, the object is there and is *Pre-Active*, and using it fails with
*Wrong Key Lifecycle State*. `client.getAttributes(id).attribute(Tag.STATE)`
says its state, and `client.activate(id)` activates it. In the request form,
`Attributes.addActive()` adds it. A server may refuse the date instead, with
*Invalid Field*, as PyKMIP 0.11.0 does: nothing is made then, and the program
asks again without `.active()` and sends an *Activate*.

- **X25519, X448 and the curves for a secret** have *Key Agreement* and *Derive
  Key*, the operation of KMIP that agrees on it.
- **ML-KEM and its hybrids** have *Key Agreement* in both keys: KMIP has no
  usage for encapsulating. They go without a length, as ML-DSA and SLH-DSA do.

## Attributes

How `Attributes` and `Item` are built and read is in
[requests, responses, attributes and items](requests.md#attributes). This
section is the operations on an object's attributes.

**Reading them.**

```java
// Only the ones asked for, by tag. Without any, the server returns all.
Attributes read = client.getAttributes(key)
    .attribute(Tag.STATE)
    .attribute(Tag.NAME)
    .send().attributes();
Item state = read.first(Tag.STATE);
if (state != null) {
    System.out.println("state: " + Kmip.valueName(Tag.STATE, state.enumerationValue()));
}
System.out.println("name: " + read.name());
for (Item attribute : read) {
    System.out.println(attribute.describe());
}

// Which attributes the object has, without their values (in
// the request form).
List<Item> has = client.getAttributeList(new GetAttributeListRequest()
    .uniqueIdentifier(key)).attributeReferences();
System.out.println(has.size() + " attributes");
```

**Links.** A link to another object is a *Link* in KMIP 2.0 and 2.1, with a
*Link Type*, and in 3.0 an attribute for each kind of link (*Replacement
Object Link*...). `Item.linkTag(linkType, version)` is the tag of the link
in a version, `Item.link(linkType, id, version)` makes the attribute, and
`item.asLink()` reads one in either form, as an `Item.Link`:

```java
int replacementTag = Item.linkTag(LinkType.REPLACEMENT_OBJECT_LINK, client.version());
Attributes links = client.getAttributes(key).attribute(replacementTag).send().attributes();
for (Item attribute : links) {
    // In 2.x every link is a Link: keep the one of the type wanted.
    attribute.asLink()
        .filter(link -> link.linkType() == LinkType.REPLACEMENT_OBJECT_LINK)
        .ifPresent(link -> System.out.println("replaced by " + link.linkedObject()));
}
```

In KMIP 3.0 a link may say the *Name* of the object instead of its identifier: `Item.link` takes an `Id` too
(`Id.name("new-key")`), and `item.linkedId()` gives the `Id`, with its kind. From 1.6.0 on.

`item.objectType()` says the *Object Type* of a managed object built as an item (a *Symmetric Key*, a *Certificate*...),
from its tag. From 1.6.0 on.

**Changing them.** The attribute is an item with the attribute's own tag:

```java
// One more value of an attribute that can have several.
client.addAttribute(key, Item.text(Tag.OBJECT_GROUP, "finance")).send();
// This value, whether the attribute had one or not.
client.setAttribute(key, Item.text(Tag.DESCRIPTION, "nightly backups")).send();
// A Name: a structure in KMIP 2.x and a Text String in 3.0, which
// Structures.name writes in the form of the connection's version.
client.addAttribute(key, Structures.name("nightly-backups")).send();
// Another value for an attribute the object has; replacing says which
// value, for an attribute that has several.
client.modifyAttribute(key, Item.text(Tag.CONTACT_INFORMATION, "sec@example.com")).send();
client.modifyAttribute(key, Item.text(Tag.OBJECT_GROUP, "accounting"))
    .replacing(Item.text(Tag.OBJECT_GROUP, "finance"))
    .send();
// The attribute, with all its values: its Attribute Reference is made
// from its tag.
client.deleteAttribute(key, Tag.CONTACT_INFORMATION).send();
```

What may be changed, and when, is the server's to decide: most attributes
that describe the key itself (algorithm, length) are read-only, and a
server answers *Attribute Read Only* or *Permission Denied*
(`error.resultReason()`).

**An attribute the library cannot read.** An attribute of a newer KMIP
version or a vendor's own is kept whole, as the item it is. One that is not
encoded as KMIP says makes the response fail, unless the client was made
with `.unreadableAttributes(UnreadableAttributes.KEEP)`; then the response
is read without it and `response.unreadAttributes()` has it as it arrived
([interop.md](../interop.md#standard-first-flexible-on-request)).

## Finding objects: Locate

A program usually keeps the name it gave a key, not the identifier the
server chose. *Locate* returns the identifiers of the objects that have
every attribute given:

```java
// An empty list if the server found none.
List<Id> found = client.locate().name("backups-2026").send().uniqueIdentifiers();
found.forEach(id -> System.out.println(id.text()));

// By any attributes; a page at a time.
LocateResponse page = client.locate()
    .attribute(Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY))
    .attribute(Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES))
    .attribute(Item.enumeration(Tag.STATE, State.ACTIVE))
    .maximumItems(50)
    .offsetItems(100)
    .send();
System.out.println(page.uniqueIdentifiers().size() + " of " + page.locatedItems());
```

Without attributes, *Locate* returns every object the client may see.
`locatedItems()`, when the server sends it, is how many objects match in
all; it is null when it does not.

## Importing and exporting keys

Program: [`WrapExport.java`](../../bindings/java/examples/WrapExport.java).

**Out, in the clear.** *Get* returns the object. A server lets a key out
only if it is extractable and not sensitive; many keys should never be let out.

```java
GetResponse got = client.get(key).send();
byte[] bytes = client.keyBytes(got.object());
System.out.println(bytes.length + " bytes");
Arrays.fill(bytes, (byte) 0);      // the array is the program's to erase
```

`got.object()` is the managed object as an `Item`: a *Symmetric Key* with a
*Key Block* inside, which has the format, the algorithm and the length.
`client.keyBytes(object)` gives the key when it came as bytes (the Raw,
PKCS#1, PKCS#8, X.509 formats...), and throws a `KmipException` when the
object has none, as a wrapped key has not. `.keyFormat(KeyFormatType.PKCS_8)`
asks for a format.

The response holds the key too, in Java's memory, until the garbage
collector frees it; Java cannot erase it for you
([secrets](safety.md#secrets)).

**Out, wrapped.** The server encrypts the key with another key before
returning it, so it never travels or rests in the clear. *Key Wrapping
Specification* is a structure with a [class of its
own](requests.md#every-structure-as-a-class):

```java
KeyWrappingSpecification specification = new KeyWrappingSpecification()
    .wrappingMethod(WrappingMethod.ENCRYPT)
    .encryptionKeyInformation(new KeyInformation()
        .uniqueIdentifier(wrappingKey)
        .cryptographicParameters(new CryptographicParameters()
            .blockCipherMode(BlockCipherMode.NISTKEYWRAP)      // RFC 3394
            .cryptographicAlgorithm(CryptographicAlgorithm.AES)))
    // The key bytes alone, not a TTLV structure around them: what any
    // other implementation of RFC 3394 unwraps.
    .encodingOption(EncodingOption.NO_ENCODING);
Item object = client.get(key).wrappedWith(specification.item()).send().object();
KeyBlock wrapped = SymmetricKey.of(object).keyBlock();
System.out.println(wrapped.wrappedKeyValue().length + " bytes, wrapped");
```

The wrapping key needs `CryptographicUsageMask.WRAP_KEY`, and must be
active. Its own
*Cryptographic Parameters* have to be those that the request says, or the server refuses (KMIP
2.1, *Key Wrapping Specification*): make it with them, as
[`WrapExport.java`](../../bindings/java/examples/WrapExport.java) does.

**In.** *Register* stores an object the program has. `Structures` builds
the objects most programs register around a *Key Block* in the clear, and
`register` reads the *Object Type* from the object:

```java
byte[] material = Files.readAllBytes(Path.of("aes.key")); // the key the program has: 32 bytes
Item object = Structures.symmetricKey(Structures.keyBlock(
    KeyFormatType.RAW, material, CryptographicAlgorithm.AES, 256));
Id registered = client.register(object)
    .name("imported")
    .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
    .send().uniqueIdentifier();
Arrays.fill(material, (byte) 0);
```

The item copied the bytes: erasing `material` does not erase the item's
copy, which lives until the garbage collector frees it.
`Structures.privateKey(keyBlock)` and `Structures.publicKey(keyBlock)` are
the keys of a pair (in `PKCS_8`, `PKCS_1` or `X_509`),
`Structures.secretData(SecretDataType.PASSWORD, Structures.keyBlock(KeyFormatType.OPAQUE, bytes))`
a secret, and `Structures.certificate(CertificateType.X_509, der)` a
certificate. The other kinds of object (opaque objects, split keys, PGP
keys) are built as the structure the specification gives each, with
`Item.structure`.

**From one server to another.** *Export* returns an object with all its
attributes, and *Import* stores it elsewhere under the identifier it had
(neither has a shortcut: the request form):

```java
static void copy(Client from, Client to, String key) {
    ExportResponse exported = from.export(new ExportRequest().uniqueIdentifier(key));
    to.import_(new ImportRequest()
        .uniqueIdentifier(exported.uniqueIdentifier())
        .objectType(exported.objectType())
        .object(exported.object())
        .attributes(exported.attributes()));
}
```

## Keys and certificates of a file

One call registers a key or a certificate as a file has it, in PEM or in DER,
with the attributes that KMIP requires of a *Register*, and one more writes in
PEM or DER what a server gives.

```java
byte[] keyFile = Files.readAllBytes(Path.of("signer.pem"));
RegisterResponse storedKey = client.registerPrivateKey(keyFile, CryptographicUsageMask.SIGN, null)
    .name("signer")
    .active()
    .send();
byte[] certificateFile = Files.readAllBytes(Path.of("signer-certificate.pem"));
RegisterResponse storedCertificate =
    client.registerCertificate(certificateFile, CryptographicUsageMask.VERIFY).send();

Item given = client.get(storedCertificate.uniqueIdentifier()).send().object();
Files.writeString(Path.of("copy.pem"), given.toPem());
```

| | |
|---|---|
| `registerSymmetricKey(algorithm, key, usage)` | The bytes of a key of AES, Triple DES, Camellia, ARIA, SM4, ChaCha20, ChaCha20-Poly1305 or HMAC, whose length they are: 192 bits for the 24 bytes of a Triple DES key. One of 168 bits is registered as an object, whose *Key Block* says it |
| `registerPrivateKey(key, usage, passphrase)` | A private key: PKCS#8, encrypted or not, PKCS#1 or SEC 1 |
| `registerPublicKey(key, usage)` | A public key: a SubjectPublicKeyInfo, or an RSA one of PKCS#1 |
| `registerCertificate(certificate, usage)` | An X.509 certificate, whose key is for the usage given |
| `object.toDer()`, `object.toPem()` | What a server gave: an X.509 certificate, a PKCS#10 request, a public key as a SubjectPublicKeyInfo or a private one in PKCS#8, not encrypted. A private key is read in PKCS#8, PKCS#1, *ECPrivateKey* or *Transparent EC Private Key* |

What cannot be read is a `KmipException` of the kind `CONFIGURATION`, a
missing usage one of the kind `INVALID_REQUEST`, and nothing is sent. No error
says what the file has.

- **The usage** is always said, because KMIP requires it and a server may not
  change it later: *Sign* for a key that signs, *Verify* for its public key
  and its certificate.
- **An encrypted key** needs its passphrase, which is null for one that is
  not. Without it, or with an empty one, the call fails: nothing is asked for
  on the terminal. The key is sent without that encryption, inside TLS.
- **The algorithm** is read in the key: RSA, elliptic curves (*EC*), DSA, DH,
  Ed25519, Ed448 and, in KMIP 3.0, X25519, X448 and ML-DSA. One that is not
  known is refused, and never sent as another.
- **One of each.** A PEM with two keys, or with a chain of certificates, is
  refused: each is registered on its own. A certificate goes with its
  *Certificate Type* and *Certificate Length*, and the algorithm and the
  length of its key. A server that refuses one of them takes the certificate
  as an object.
- **Anything else** is an object: `client.register(object)` takes a *Secret
  Data*, an *Opaque Object*, a key wrapped by another or one of another
  algorithm. The key and the certificate of a PKCS#12 file are taken out of it
  first (`openssl pkcs12 -in FILE -nodes`), and a certificate request goes to
  *Certify*.
- **A private key that comes in another format**, RSA or DSA as numbers for
  example, has no DER here: `.keyFormatType(KeyFormatType.PKCS_8)` of the
  *Get* asks for one that has.

## A secret for the program's settings

A password or a token that lives in the KMS, read when the program starts:
the configuration has its name (`name=database-password`) or its Unique
Identifier. The rules it follows, and how to change a secret, are in
[secrets in a program's configuration](../config-secrets.md). With Spring Boot
there is nothing to write: [its starter](spring-boot.md#secrets-from-the-kms)
reads `${kmip@name=...}` in any setting. For another program, this function takes
a *Secret Data*, and no other object of that page, and it accepts one whose
*State* the KMS does not give. Copy the method `secret` of this program:

<!-- java-example: bindings/java/examples/ConfigSecret.java -->
```java
import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.LocateResponse;
import io.github.kmipkit.Structures;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.SecretDataType;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * A setting of a program that comes from the KMS: the configuration has the
 * name of the secret ({@code name=database-password}) and the program reads its
 * value once, when it starts. If it cannot be read, the program does not start.
 *
 * <p>Copy {@code secret}. The rest registers a secret to read, and destroys it at
 * the end. docs/config-secrets.md says what to look after.
 */
public final class ConfigSecret {
    private ConfigSecret() {}

    /**
     * The text of the secret that {@code reference} names: {@code name=NAME}, or a
     * Unique Identifier. It fails if there is not exactly one, if it was revoked, if
     * its state cannot be read, if it is empty or if it is not text; no error has the
     * value.
     */
    static String secret(Client client, String reference) {
        byte[] value;
        try {
            Id id = Id.of(reference);
            if (reference.startsWith("name=")) {
                LocateResponse located = client.locate().name(reference.substring("name=".length())).send();
                List<Id> found = located.uniqueIdentifiers();
                int count = found == null ? 0 : found.size();
                // A server may give the first alone, and say how many there are.
                if (count == 1 && located.locatedItems() != null) {
                    count = Math.max(count, located.locatedItems());
                }
                if (count != 1) {
                    throw new IllegalStateException(reference + ": the KMS has " + count + " objects with that name");
                }
                id = found.get(0);
            }
            var read = client.getAttributes(id).attribute(Tag.STATE).send();
            // Set apart, and not an error, with UnreadableAttributes.KEEP or a profile that has it.
            if (read.unreadAttributes().stream().anyMatch(item -> item.tag() == Tag.STATE)) {
                throw new IllegalStateException(reference + ": its state cannot be read");
            }
            Attributes attributes = read.attributes();
            Item said = attributes == null ? null : attributes.first(Tag.STATE);
            Integer state = said == null ? null : said.enumerationValue();
            if (state != null && state != State.PRE_ACTIVE && state != State.ACTIVE) {
                throw new IllegalStateException(reference + ": it was revoked or destroyed");
            }
            Item object = client.get(id).send().object();
            if (object.tag() != Tag.SECRET_DATA) {
                throw new IllegalStateException(reference + ": it is not a Secret Data");
            }
            value = client.keyBytes(object);
        } catch (KmipException failure) {
            throw new IllegalStateException(reference + ": " + failure.getMessage(), failure);
        }
        if (value.length == 0) {
            throw new IllegalStateException(reference + ": it is empty");
        }
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(value)).toString();
        } catch (CharacterCodingException failure) {
            throw new IllegalStateException(reference + ": it is not text in UTF-8", failure);
        } finally {
            Arrays.fill(value, (byte) 0);
        }
    }

    private static void example(Client client) {
        String name = Common.uniqueName("database-password");
        byte[] password = "correct horse".getBytes(StandardCharsets.UTF_8);
        Id registered = client.register(Structures.secretData(SecretDataType.PASSWORD,
            Structures.keyBlock(KeyFormatType.OPAQUE, password))).name(name).send().uniqueIdentifier();
        try {
            System.out.println("a password of " + secret(client, "name=" + name).length() + " characters");
            String missing = "name=" + name + "-of-another-program";
            try {
                secret(client, missing);
            } catch (IllegalStateException failure) {
                System.out.println("without the secret, the program would not start");
                return;
            }
            throw new AssertionError("a secret that is not there was read");
        } finally {
            Common.retire(client, registered);
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(ConfigSecret::example));
    }
}
```

It gives a `String`, which any library of settings takes: `setPassword` of
HikariCP, a `Properties`, or a field of your own class. Leave that field out of
its `toString`: a record shows all of them. If the secret cannot be read it is an
error, and the program should end there: do not go on with an empty password. For
a new value, restart the program.

## Certificates

Program: [`Certificate.java`](../../bindings/java/examples/Certificate.java).

A certificate is a managed object like a key. *Certify* has the server
issue one for a public key it holds (or for a certificate request);
*Get* returns it in DER.

```java
// The subject is one attribute per field.
Id issued = client.certify(publicKey)
    .attribute(Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509))
    .attribute(Item.text(Tag.CERTIFICATE_SUBJECT_CN, "service.example.com"))
    .attribute(Item.text(Tag.CERTIFICATE_SUBJECT_O, "Example"))
    .send().uniqueIdentifier();

GetResponse fetched = client.get(issued).send();
if (fetched.objectType() == ObjectType.CERTIFICATE) {
    byte[] der = fetched.object().child(Tag.CERTIFICATE_VALUE).bytesValue();
    System.out.println(der.length + " bytes of DER");
}
```

The DER bytes are what `java.security.cert.CertificateFactory` reads, for a
program that wants an `X509Certificate`.

The request names no authority, and KMIP leaves to the server which one
signs then. Eviden KMS 5.30.0 signs with the private key of the same pair
(self-signed), which is why the program makes that key with *Certificate
Sign*.

- `client.reCertify(...)` renews one. `client.validate(...)` asks the server
  to validate a chain, given as certificates or as identifiers.
- A certificate you already have is stored with
  `client.register(Structures.certificate(CertificateType.X_509, der))`.
- How a server reads the subject varies. Eviden KMS 5.30.0 refuses the
  standard attributes above and reads the subject only from a structure of
  its own, which `Cosmian.CertificateAttributes` builds; the program shows
  that form too (`KMIP_PROFILE="Cosmian KMS 5.30.0"`), and
  [vendor extensions](vendors.md#cosmian-kms-certificate-attributes)
  explains it.
