#nullable enable

using System.Threading.Tasks;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>
/// What a new key is for, which decides its Cryptographic Usage Mask: what that needs, and nothing else.
/// </summary>
public enum KeyPurpose : uint
{
    /// <summary>
    /// To encrypt and decrypt data. Of a pair, the public key encrypts and the private one decrypts.
    /// </summary>
    Encrypt = Abi.KeyPurposeEncrypt,

    /// <summary>
    /// To wrap and unwrap other keys. Of a pair, the public key wraps and the private one unwraps.
    /// </summary>
    Wrap = Abi.KeyPurposeWrap,

    /// <summary>
    /// To sign, with the private key, and to verify, with the public one.
    /// </summary>
    Sign = Abi.KeyPurposeSign,

    /// <summary>
    /// To agree on a secret with the key of another: Key Agreement, and Derive Key, the operation of KMIP that does
    /// it.
    /// </summary>
    KeyAgreement = Abi.KeyPurposeKeyAgreement,
}

/// <summary>How a key is wrapped with an AES one (<see cref="Client.GetWrappedKey"/>). From 2.0.0 on.</summary>
public enum WrapMode : uint
{
    /// <summary>
    /// AES Key Wrap with padding (RFC 5649), which takes a key of any size, and is what <c>CreateAesKey</c> gives a key to
    /// wrap.
    /// </summary>
    Padded = Abi.WrapModePadded,

    /// <summary>AES Key Wrap (RFC 3394), which takes a key of 16 bytes or more, in eights.</summary>
    Unpadded = Abi.WrapModeUnpadded,

    /// <summary>
    /// It is not said, and the server takes what the wrapping key says: for a key that is not of AES, or a server that refuses
    /// the other two.
    /// </summary>
    OfTheKey = Abi.WrapModeOfTheKey,
}

// The shortcuts that make a key, or a pair, of one kind, with the least it needs to be used for what it is for. What is
// refused is a KmipException of the kind InvalidRequest, and nothing is sent:
// client.CreateAesKey(256, KeyPurpose.Encrypt).WithName("payments").WithActive().Send();
public sealed partial class Client
{
    /// <summary>
    /// An AES key of 128, 192 or 256 bits that can only do what the purpose needs: to encrypt and decrypt, or to
    /// wrap and unwrap other keys. Another purpose or length is refused. Rust: <c>client.create_aes_key</c>.
    /// The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public CreateCall<CreateResponse> CreateAesKey(int length, KeyPurpose purpose) =>
        new(KeyStarts.CreateAesKey(length, purpose), SyncVia<CreateRequest, CreateResponse, CreateCall<CreateResponse>>());

    /// <summary>
    /// A key of any symmetric algorithm, to encrypt or to wrap, for what has no method of its own, as Camellia. The
    /// server says whether there is one. Rust: <c>client.create_symmetric_key</c>.
    /// </summary>
    public CreateCall<CreateResponse> CreateSymmetricKey(uint algorithm, int length, KeyPurpose purpose) =>
        new(KeyStarts.CreateSymmetricKey(algorithm, length, purpose), SyncVia<CreateRequest, CreateResponse, CreateCall<CreateResponse>>());

    /// <summary>
    /// A key of 112 bits or more, in whole bytes, to make and verify HMAC codes with a hash. Another length, or a
    /// hash that KMIP has no HMAC for, is refused. Rust: <c>client.create_hmac_key</c>.
    /// The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public CreateCall<CreateResponse> CreateHmacKey(uint hashingAlgorithm, int length) =>
        new(KeyStarts.CreateHmacKey(hashingAlgorithm, length), SyncVia<CreateRequest, CreateResponse, CreateCall<CreateResponse>>());

    /// <summary>
    /// An RSA pair of 2048 to 16384 bits, in whole bytes, each of whose keys can only do its part of the purpose:
    /// to sign, to encrypt or to wrap. Another purpose or length is refused. Rust:
    /// <c>client.create_rsa_key_pair</c>.
    /// The server decides whether the private key may be taken
    /// out of it: <c>.WithPrivateKeyAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public CreateKeyPairCall<CreateKeyPairResponse> CreateRsaKeyPair(int length, KeyPurpose purpose) =>
        new(KeyStarts.CreateRsaKeyPair(length, purpose), SyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<CreateKeyPairResponse>>());

    /// <summary>
    /// A pair of an elliptic curve of 224 bits or more, with its length, to sign or to agree on a secret. Another
    /// purpose, or a curve whose name does not say its length, is refused.
    /// KMIP 2.x has no pair by the name Curve25519 alone: it is one of ECDH and 256 bits, with the curve. Rust:
    /// <c>client.create_ec_key_pair</c>.
    /// The server decides whether the private key may be taken
    /// out of it: <c>.WithPrivateKeyAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public CreateKeyPairCall<CreateKeyPairResponse> CreateEcKeyPair(uint curve, KeyPurpose purpose) =>
        new(KeyStarts.CreateEcKeyPair(curve, purpose), SyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<CreateKeyPairResponse>>());

    /// <summary>
    /// A pair of any algorithm, each of whose keys can only do its part of the purpose, for what has no method of
    /// its own, as DSA. The server says whether there is one. Rust: <c>client.create_key_pair</c>.
    /// </summary>
    public CreateKeyPairCall<CreateKeyPairResponse> CreateKeyPair(uint algorithm, int length, KeyPurpose purpose) =>
        new(KeyStarts.CreateKeyPair(algorithm, length, purpose), SyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<CreateKeyPairResponse>>());

    /// <summary>
    /// A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign; X25519 and X448, to
    /// agree on a secret; ML-KEM and its hybrids, to encapsulate one. Any other is refused. Rust:
    /// <c>client.create_key_pair_of</c>.
    /// The server decides whether the private key may be taken
    /// out of it: <c>.WithPrivateKeyAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public CreateKeyPairCall<CreateKeyPairResponse> CreateKeyPairOf(uint algorithm) =>
        new(KeyStarts.CreateKeyPairOf(algorithm), SyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<CreateKeyPairResponse>>());
}

public partial class AsyncPool
{
    /// <summary>
    /// An AES key of 128, 192 or 256 bits that can only do what the purpose needs: to encrypt and decrypt, or to
    /// wrap and unwrap other keys. Another purpose or length is refused. Rust: <c>client.create_aes_key</c>.
    /// The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public CreateCall<Task<CreateResponse>> CreateAesKey(int length, KeyPurpose purpose) =>
        new(KeyStarts.CreateAesKey(length, purpose), AsyncVia<CreateRequest, CreateResponse, CreateCall<Task<CreateResponse>>>());

    /// <summary>
    /// A key of any symmetric algorithm, to encrypt or to wrap, for what has no method of its own, as Camellia. The
    /// server says whether there is one. Rust: <c>client.create_symmetric_key</c>.
    /// </summary>
    public CreateCall<Task<CreateResponse>> CreateSymmetricKey(uint algorithm, int length, KeyPurpose purpose) =>
        new(KeyStarts.CreateSymmetricKey(algorithm, length, purpose), AsyncVia<CreateRequest, CreateResponse, CreateCall<Task<CreateResponse>>>());

    /// <summary>
    /// A key of 112 bits or more, in whole bytes, to make and verify HMAC codes with a hash. Another length, or a
    /// hash that KMIP has no HMAC for, is refused. Rust: <c>client.create_hmac_key</c>.
    /// The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public CreateCall<Task<CreateResponse>> CreateHmacKey(uint hashingAlgorithm, int length) =>
        new(KeyStarts.CreateHmacKey(hashingAlgorithm, length), AsyncVia<CreateRequest, CreateResponse, CreateCall<Task<CreateResponse>>>());

    /// <summary>
    /// An RSA pair of 2048 to 16384 bits, in whole bytes, each of whose keys can only do its part of the purpose:
    /// to sign, to encrypt or to wrap. Another purpose or length is refused. Rust:
    /// <c>client.create_rsa_key_pair</c>.
    /// The server decides whether the private key may be taken
    /// out of it: <c>.WithPrivateKeyAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public CreateKeyPairCall<Task<CreateKeyPairResponse>> CreateRsaKeyPair(int length, KeyPurpose purpose) =>
        new(KeyStarts.CreateRsaKeyPair(length, purpose), AsyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<Task<CreateKeyPairResponse>>>());

    /// <summary>
    /// A pair of an elliptic curve of 224 bits or more, with its length, to sign or to agree on a secret. Another
    /// purpose, or a curve whose name does not say its length, is refused.
    /// KMIP 2.x has no pair by the name Curve25519 alone: it is one of ECDH and 256 bits, with the curve. Rust:
    /// <c>client.create_ec_key_pair</c>.
    /// The server decides whether the private key may be taken
    /// out of it: <c>.WithPrivateKeyAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public CreateKeyPairCall<Task<CreateKeyPairResponse>> CreateEcKeyPair(uint curve, KeyPurpose purpose) =>
        new(KeyStarts.CreateEcKeyPair(curve, purpose), AsyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<Task<CreateKeyPairResponse>>>());

    /// <summary>
    /// A pair of any algorithm, each of whose keys can only do its part of the purpose, for what has no method of
    /// its own, as DSA. The server says whether there is one. Rust: <c>client.create_key_pair</c>.
    /// </summary>
    public CreateKeyPairCall<Task<CreateKeyPairResponse>> CreateKeyPair(uint algorithm, int length, KeyPurpose purpose) =>
        new(KeyStarts.CreateKeyPair(algorithm, length, purpose), AsyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<Task<CreateKeyPairResponse>>>());

    /// <summary>
    /// A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign; X25519 and X448, to
    /// agree on a secret; ML-KEM and its hybrids, to encapsulate one. Any other is refused. Rust:
    /// <c>client.create_key_pair_of</c>.
    /// The server decides whether the private key may be taken
    /// out of it: <c>.WithPrivateKeyAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public CreateKeyPairCall<Task<CreateKeyPairResponse>> CreateKeyPairOf(uint algorithm) =>
        new(KeyStarts.CreateKeyPairOf(algorithm), AsyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<Task<CreateKeyPairResponse>>>());
}

/// <summary>The requests, whose lists of attributes the library fills.</summary>
internal static class KeyStarts
{
    private delegate uint Fill(nint[] lists, nint error);

    internal static CreateRequest CreateAesKey(int length, KeyPurpose purpose) =>
        Key((lists, error) => Native.kmip_create_request_set_aes_key(0, lists[0], length, (uint)purpose, error));

    internal static CreateRequest CreateSymmetricKey(uint algorithm, int length, KeyPurpose purpose) =>
        Key((lists, error) => Native.kmip_create_request_set_symmetric_key(0, lists[0], algorithm, length, (uint)purpose, error));

    internal static CreateRequest CreateHmacKey(uint hashingAlgorithm, int length) =>
        Key((lists, error) => Native.kmip_create_request_set_hmac_key(0, lists[0], hashingAlgorithm, length, error));

    internal static CreateKeyPairRequest CreateRsaKeyPair(int length, KeyPurpose purpose) =>
        Pair((lists, error) => Native.kmip_create_key_pair_request_set_rsa(0, lists[0], lists[1], lists[2], length, (uint)purpose, error));

    internal static CreateKeyPairRequest CreateEcKeyPair(uint curve, KeyPurpose purpose) =>
        Pair((lists, error) => Native.kmip_create_key_pair_request_set_ec(0, lists[0], lists[1], lists[2], curve, (uint)purpose, error));

    internal static CreateKeyPairRequest CreateKeyPair(uint algorithm, int length, KeyPurpose purpose) =>
        Pair((lists, error) => Native.kmip_create_key_pair_request_set_algorithm(
            0, lists[0], lists[1], lists[2], algorithm, length, (uint)purpose, error));

    internal static CreateKeyPairRequest CreateKeyPairOf(uint algorithm) =>
        Pair((lists, error) => Native.kmip_create_key_pair_request_set_algorithm_of(0, lists[0], lists[1], lists[2], algorithm, error));

    private static CreateRequest Key(Fill fill) =>
        new CreateRequest().WithObjectType(ObjectType.SymmetricKey).WithAttributes(Lists(1, fill)[0]);

    private static CreateKeyPairRequest Pair(Fill fill)
    {
        Attributes[] made = Lists(3, fill);
        return new CreateKeyPairRequest
        {
            CommonAttributes = made[0],
            PrivateKeyAttributes = made[1],
            PublicKeyAttributes = made[2],
        };
    }

    private static Attributes[] Lists(int count, Fill fill)
    {
        using var arena = new MarshalArena();
        var lists = new nint[count];
        for (int i = 0; i < count; i++)
        {
            lists[i] = arena.WriteAttributes(new Attributes());
        }
        nint error = arena.AllocPointer();
        KmipException.Check(fill(lists, error), error);
        return System.Array.ConvertAll(lists, Attributes.FromNative);
    }
}
