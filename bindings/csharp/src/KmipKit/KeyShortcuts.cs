#nullable enable

using System.Threading.Tasks;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>How a key is wrapped with an AES one (<see cref="Client.GetWrappedKey"/>). From 2.0.0 on.</summary>
public enum WrapMode : uint
{
    /// <summary>
    /// AES Key Wrap with padding (RFC 5649), which takes a key of any size, and is what <c>CreateAesKeyFor</c> gives a key to
    /// wrap.
    /// </summary>
    Padded = Abi.WrapModePadded,

    /// <summary>AES Key Wrap (RFC 3394), which takes a key of 16 bytes or more, in eights.</summary>
    Unpadded = Abi.WrapModeUnpadded,

    /// <summary>
    /// It is not said, and the server takes what the wrapping key says: for one that was made with others, or that is not of
    /// AES.
    /// </summary>
    OfTheKey = Abi.WrapModeOfTheKey,
}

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

/// <summary>
/// The shortcuts that make a key, or a pair, of one kind, with the least it needs to be used for what it is for, on
/// a <see cref="Client"/> and on an <see cref="AsyncPool"/>. What is refused is a <see cref="KmipException"/> of
/// the kind <see cref="ErrorKind.InvalidRequest"/>, and nothing is sent.
/// </summary>
/// <example><code>
/// client.CreateAesKeyFor(256, KeyPurpose.Encrypt).WithName("payments").WithActive().Send();
/// </code></example>
public static class KeyShortcuts
{
    /// <summary>
    /// An AES key of 128, 192 or 256 bits that can only do what the purpose needs: to encrypt and decrypt, or to
    /// wrap and unwrap other keys. Another purpose or length is refused. Rust: <c>client.create_aes_key_for</c>.
    /// The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public static CreateCall<CreateResponse> CreateAesKeyFor(this Client client, int length, KeyPurpose purpose) =>
        new(Starts.CreateAesKeyFor(length, purpose), client.SyncVia<CreateRequest, CreateResponse, CreateCall<CreateResponse>>());

    /// <summary>
    /// An AES key of 128, 192 or 256 bits that can only do what the purpose needs: to encrypt and decrypt, or to
    /// wrap and unwrap other keys. Another purpose or length is refused. Rust: <c>client.create_aes_key_for</c>.
    /// The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public static CreateCall<Task<CreateResponse>> CreateAesKeyFor(this AsyncPool pool, int length, KeyPurpose purpose) =>
        new(Starts.CreateAesKeyFor(length, purpose), pool.AsyncVia<CreateRequest, CreateResponse, CreateCall<Task<CreateResponse>>>());

    /// <summary>
    /// A key of 112 bits or more, in whole bytes, to make and verify HMAC codes with a hash. Another length, or a
    /// hash that KMIP has no HMAC for, is refused. Rust: <c>client.create_hmac_key</c>.
    /// The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public static CreateCall<CreateResponse> CreateHmacKey(this Client client, uint hashingAlgorithm, int length) =>
        new(Starts.CreateHmacKey(hashingAlgorithm, length), client.SyncVia<CreateRequest, CreateResponse, CreateCall<CreateResponse>>());

    /// <summary>
    /// A key of 112 bits or more, in whole bytes, to make and verify HMAC codes with a hash. Another length, or a
    /// hash that KMIP has no HMAC for, is refused. Rust: <c>client.create_hmac_key</c>.
    /// The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public static CreateCall<Task<CreateResponse>> CreateHmacKey(this AsyncPool pool, uint hashingAlgorithm, int length) =>
        new(Starts.CreateHmacKey(hashingAlgorithm, length), pool.AsyncVia<CreateRequest, CreateResponse, CreateCall<Task<CreateResponse>>>());

    /// <summary>
    /// An RSA pair of 2048 to 16384 bits, in whole bytes, each of whose keys can only do its part of the purpose:
    /// to sign, to encrypt or to wrap. Another purpose or length is refused. Rust:
    /// <c>client.create_rsa_key_pair</c>.
    /// The server decides whether the private key may be taken
    /// out of it: <c>.WithPrivateKeyAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public static CreateKeyPairCall<CreateKeyPairResponse> CreateRsaKeyPair(this Client client, int length, KeyPurpose purpose) =>
        new(Starts.CreateRsaKeyPair(length, purpose), client.SyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<CreateKeyPairResponse>>());

    /// <summary>
    /// An RSA pair of 2048 to 16384 bits, in whole bytes, each of whose keys can only do its part of the purpose:
    /// to sign, to encrypt or to wrap. Another purpose or length is refused. Rust:
    /// <c>client.create_rsa_key_pair</c>.
    /// The server decides whether the private key may be taken
    /// out of it: <c>.WithPrivateKeyAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public static CreateKeyPairCall<Task<CreateKeyPairResponse>> CreateRsaKeyPair(this AsyncPool pool, int length, KeyPurpose purpose) =>
        new(Starts.CreateRsaKeyPair(length, purpose), pool.AsyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<Task<CreateKeyPairResponse>>>());

    /// <summary>
    /// A pair of an elliptic curve of 224 bits or more, with its length, to sign or to agree on a secret. Another
    /// purpose, or a curve whose name does not say its length, is refused.
    /// KMIP 2.x has no pair by the name Curve25519 alone: it is one of ECDH and 256 bits, with the curve. Rust:
    /// <c>client.create_ec_key_pair</c>.
    /// The server decides whether the private key may be taken
    /// out of it: <c>.WithPrivateKeyAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public static CreateKeyPairCall<CreateKeyPairResponse> CreateEcKeyPair(this Client client, uint curve, KeyPurpose purpose) =>
        new(Starts.CreateEcKeyPair(curve, purpose), client.SyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<CreateKeyPairResponse>>());

    /// <summary>
    /// A pair of an elliptic curve of 224 bits or more, with its length, to sign or to agree on a secret. Another
    /// purpose, or a curve whose name does not say its length, is refused.
    /// KMIP 2.x has no pair by the name Curve25519 alone: it is one of ECDH and 256 bits, with the curve. Rust:
    /// <c>client.create_ec_key_pair</c>.
    /// The server decides whether the private key may be taken
    /// out of it: <c>.WithPrivateKeyAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public static CreateKeyPairCall<Task<CreateKeyPairResponse>> CreateEcKeyPair(this AsyncPool pool, uint curve, KeyPurpose purpose) =>
        new(Starts.CreateEcKeyPair(curve, purpose), pool.AsyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<Task<CreateKeyPairResponse>>>());

    /// <summary>
    /// A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign; X25519 and X448, to
    /// agree on a secret; ML-KEM and its hybrids, to encapsulate one. Any other is refused. Rust:
    /// <c>client.create_key_pair_of</c>.
    /// The server decides whether the private key may be taken
    /// out of it: <c>.WithPrivateKeyAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public static CreateKeyPairCall<CreateKeyPairResponse> CreateKeyPairOf(this Client client, uint algorithm) =>
        new(Starts.CreateKeyPairOf(algorithm), client.SyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<CreateKeyPairResponse>>());

    /// <summary>
    /// A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign; X25519 and X448, to
    /// agree on a secret; ML-KEM and its hybrids, to encapsulate one. Any other is refused. Rust:
    /// <c>client.create_key_pair_of</c>.
    /// The server decides whether the private key may be taken
    /// out of it: <c>.WithPrivateKeyAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public static CreateKeyPairCall<Task<CreateKeyPairResponse>> CreateKeyPairOf(this AsyncPool pool, uint algorithm) =>
        new(Starts.CreateKeyPairOf(algorithm), pool.AsyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<Task<CreateKeyPairResponse>>>());

    /// <summary>The requests, whose lists of attributes the library fills.</summary>
    private static class Starts
    {
        private delegate uint Fill(nint[] lists, nint error);

        internal static CreateRequest CreateAesKeyFor(int length, KeyPurpose purpose) =>
            Key((lists, error) => Native.kmip_create_request_set_aes_key_for(0, lists[0], length, (uint)purpose, error));

        internal static CreateRequest CreateHmacKey(uint hashingAlgorithm, int length) =>
            Key((lists, error) => Native.kmip_create_request_set_hmac_key(0, lists[0], hashingAlgorithm, length, error));

        internal static CreateKeyPairRequest CreateRsaKeyPair(int length, KeyPurpose purpose) =>
            Pair((lists, error) => Native.kmip_create_key_pair_request_set_rsa(0, lists[0], lists[1], lists[2], length, (uint)purpose, error));

        internal static CreateKeyPairRequest CreateEcKeyPair(uint curve, KeyPurpose purpose) =>
            Pair((lists, error) => Native.kmip_create_key_pair_request_set_ec(0, lists[0], lists[1], lists[2], curve, (uint)purpose, error));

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
}
