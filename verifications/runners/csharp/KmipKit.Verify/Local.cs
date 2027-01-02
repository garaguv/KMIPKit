#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using KmipKit.Spec;

namespace KmipKit.Verify;

/// <summary>
/// Cryptography done on this side, to compare with what the server computes: a
/// round trip through the server alone does not show that both ends mean the
/// same algorithm. The counterpart of verifications/runners/rust/src/local.rs and
/// verifications/runners/java/.../Local.java, using System.Security.Cryptography
/// and small self-contained primitives with zero external dependencies.
/// </summary>
public static class Local
{
    private static Fail Failed(Exception e) =>
        Fail.Wrong($"the local computation failed: {(string.IsNullOrEmpty(e.Message) ? e.GetType().Name : e.Message)}");

    private static Fail Failed(string what) =>
        Fail.Wrong($"the local computation failed: {what}");

    // ---- Key types

    public abstract class LocalKey
    {
        public abstract string Algorithm { get; }
    }

    public abstract class LocalPublicKey : LocalKey
    {
        public abstract byte[] GetEncoded();
    }

    public abstract class LocalPrivateKey : LocalKey
    {
        public abstract byte[] GetEncoded();
    }

    public sealed record LocalKeyPair(LocalPublicKey Public, LocalPrivateKey Private);

    public sealed class RsaPublicKey : LocalPublicKey
    {
        public BigInteger Modulus { get; }
        public BigInteger PublicExponent { get; }

        public RsaPublicKey(BigInteger modulus, BigInteger publicExponent)
        {
            Modulus = modulus;
            PublicExponent = publicExponent;
        }

        public override string Algorithm => "RSA";

        public byte[] ToPkcs1() => Der.Sequence(Der.Integer(Modulus), Der.Integer(PublicExponent));

        public override byte[] GetEncoded() =>
            Der.Sequence(Der.Sequence(Der.Oid(RsaEncryptionOid), Der.NullValue()), Der.BitString(ToPkcs1()));

        public RSAParameters ToParameters() => new()
        {
            Modulus = Unsigned(Modulus),
            Exponent = Unsigned(PublicExponent),
        };
    }

    public sealed class RsaPrivateKey : LocalPrivateKey
    {
        public BigInteger Modulus { get; }
        public BigInteger PublicExponent { get; }
        public BigInteger PrivateExponent { get; }
        public BigInteger PrimeP { get; }
        public BigInteger PrimeQ { get; }
        public BigInteger PrimeExponentP { get; }
        public BigInteger PrimeExponentQ { get; }
        public BigInteger CrtCoefficient { get; }
        public RsaPublicKey PublicKey { get; }

        public RsaPrivateKey(BigInteger n, BigInteger e, BigInteger d, BigInteger p, BigInteger q,
            BigInteger dp, BigInteger dq, BigInteger qi)
        {
            Modulus = n;
            PublicExponent = e;
            PrivateExponent = d;
            PrimeP = p;
            PrimeQ = q;
            PrimeExponentP = dp;
            PrimeExponentQ = dq;
            CrtCoefficient = qi;
            PublicKey = new RsaPublicKey(n, e);
        }

        public override string Algorithm => "RSA";

        public byte[] ToPkcs1() => Der.Sequence(
            Der.Integer(0), Der.Integer(Modulus), Der.Integer(PublicExponent), Der.Integer(PrivateExponent),
            Der.Integer(PrimeP), Der.Integer(PrimeQ), Der.Integer(PrimeExponentP), Der.Integer(PrimeExponentQ),
            Der.Integer(CrtCoefficient));

        public override byte[] GetEncoded() =>
            Der.Sequence(Der.Integer(0), Der.Sequence(Der.Oid(RsaEncryptionOid), Der.NullValue()),
                Der.OctetString(ToPkcs1()));

        public RSAParameters ToParameters()
        {
            int modLen = (int)((Modulus.GetBitLength() + 7) / 8);
            int halfLen = (modLen + 1) / 2;
            return new RSAParameters
            {
                Modulus = Ec.Fixed(Modulus, modLen),
                Exponent = Unsigned(PublicExponent),
                D = Ec.Fixed(PrivateExponent, modLen),
                P = Ec.Fixed(PrimeP, halfLen),
                Q = Ec.Fixed(PrimeQ, halfLen),
                DP = Ec.Fixed(PrimeExponentP, halfLen),
                DQ = Ec.Fixed(PrimeExponentQ, halfLen),
                InverseQ = Ec.Fixed(CrtCoefficient, halfLen),
            };
        }
    }

    public sealed class DsaPublicKey : LocalPublicKey
    {
        public BigInteger P { get; }
        public BigInteger Q { get; }
        public BigInteger G { get; }
        public BigInteger Y { get; }

        public DsaPublicKey(BigInteger p, BigInteger q, BigInteger g, BigInteger y)
        {
            P = p;
            Q = q;
            G = g;
            Y = y;
        }

        public override string Algorithm => "DSA";

        public override byte[] GetEncoded() =>
            Der.Sequence(
                Der.Sequence(Der.Oid(DsaOid), Der.Sequence(Der.Integer(P), Der.Integer(Q), Der.Integer(G))),
                Der.BitString(Der.Integer(Y)));
    }

    public sealed class DsaPrivateKey : LocalPrivateKey
    {
        public BigInteger P { get; }
        public BigInteger Q { get; }
        public BigInteger G { get; }
        public BigInteger X { get; }
        public DsaPublicKey PublicKey { get; }

        public DsaPrivateKey(BigInteger p, BigInteger q, BigInteger g, BigInteger x)
        {
            P = p;
            Q = q;
            G = g;
            X = x;
            PublicKey = new DsaPublicKey(p, q, g, BigInteger.ModPow(g, x, p));
        }

        public override string Algorithm => "DSA";

        public byte[] ToTraditionalDer() =>
            Der.Sequence(Der.Integer(0), Der.Integer(P), Der.Integer(Q), Der.Integer(G),
                Der.Integer(PublicKey.Y), Der.Integer(X));

        public override byte[] GetEncoded() =>
            Der.Sequence(Der.Integer(0),
                Der.Sequence(Der.Oid(DsaOid), Der.Sequence(Der.Integer(P), Der.Integer(Q), Der.Integer(G))),
                Der.OctetString(Der.Integer(X)));
    }

    public sealed class EncodedPublicKey : LocalPublicKey
    {
        private readonly string _algorithm;
        private readonly byte[] _raw;
        private readonly byte[] _spki;

        public EncodedPublicKey(string algorithm, byte[] raw, byte[] spki)
        {
            _algorithm = algorithm;
            _raw = (byte[])raw.Clone();
            _spki = (byte[])spki.Clone();
        }

        public override string Algorithm => _algorithm;
        public byte[] RawBytes => (byte[])_raw.Clone();
        public override byte[] GetEncoded() => (byte[])_spki.Clone();
    }

    public sealed class EncodedPrivateKey : LocalPrivateKey
    {
        private readonly string _algorithm;
        private readonly byte[] _pkcs8;

        public EncodedPrivateKey(string algorithm, byte[] pkcs8)
        {
            _algorithm = algorithm;
            _pkcs8 = (byte[])pkcs8.Clone();
        }

        public override string Algorithm => _algorithm;
        public override byte[] GetEncoded() => (byte[])_pkcs8.Clone();
    }

    // ---- Digests and MACs

    private static int HashBlockSize(uint hashingAlgorithm) => hashingAlgorithm switch
    {
        HashingAlgorithm.Md5 or HashingAlgorithm.Sha1 or HashingAlgorithm.Sha224 or HashingAlgorithm.Sha256 => 64,
        HashingAlgorithm.Sha384 or HashingAlgorithm.Sha512 or HashingAlgorithm.Sha512_224 or HashingAlgorithm.Sha512_256 => 128,
        HashingAlgorithm.Sha3_224 => 144,
        HashingAlgorithm.Sha3_256 => 136,
        HashingAlgorithm.Sha3_384 => 104,
        HashingAlgorithm.Sha3_512 => 72,
        _ => 0,
    };

    /// <summary>The digest of <paramref name="data"/>, or null if unsupported (RIPEMD-160).</summary>
    public static byte[]? Hashed(uint hashingAlgorithm, byte[] data) => hashingAlgorithm switch
    {
        HashingAlgorithm.Md5 => MD5.HashData(data),
        HashingAlgorithm.Sha1 => SHA1.HashData(data),
        HashingAlgorithm.Sha224 => Sha224(data),
        HashingAlgorithm.Sha256 => SHA256.HashData(data),
        HashingAlgorithm.Sha384 => SHA384.HashData(data),
        HashingAlgorithm.Sha512 => SHA512.HashData(data),
        HashingAlgorithm.Sha512_224 => Sha512Truncated(data, Sha512_224Iv, 28),
        HashingAlgorithm.Sha512_256 => Sha512Truncated(data, Sha512_256Iv, 32),
        HashingAlgorithm.Sha3_224 => KeccakSponge(data, 144, 0x06, 28),
        HashingAlgorithm.Sha3_256 => KeccakSponge(data, 136, 0x06, 32),
        HashingAlgorithm.Sha3_384 => KeccakSponge(data, 104, 0x06, 48),
        HashingAlgorithm.Sha3_512 => KeccakSponge(data, 72, 0x06, 64),
        _ => null,
    };

    /// <summary>HMAC of <paramref name="data"/> (RFC 2104), or null if hash is unsupported.</summary>
    public static byte[]? Hmac(uint hashingAlgorithm, byte[] key, byte[] data)
    {
        int blockSize = HashBlockSize(hashingAlgorithm);
        if (blockSize == 0)
        {
            return null;
        }
        byte[] k = key.Length > blockSize ? Hashed(hashingAlgorithm, key)! : key;
        byte[] ipad = new byte[blockSize + data.Length];
        byte[] opad = new byte[blockSize];
        for (int i = 0; i < blockSize; i++)
        {
            byte kb = i < k.Length ? k[i] : (byte)0;
            ipad[i] = (byte)(kb ^ 0x36);
            opad[i] = (byte)(kb ^ 0x5C);
        }
        Buffer.BlockCopy(data, 0, ipad, blockSize, data.Length);
        byte[] inner = Hashed(hashingAlgorithm, ipad)!;
        byte[] outer = new byte[blockSize + inner.Length];
        Buffer.BlockCopy(opad, 0, outer, 0, blockSize);
        Buffer.BlockCopy(inner, 0, outer, blockSize, inner.Length);
        return Hashed(hashingAlgorithm, outer);
    }

    // ---- SHA-224 (FIPS 180-4)

    private static readonly uint[] Sha256K = [
        0x428A2F98u, 0x71374491u, 0xB5C0FBCFu, 0xE9B5DBA5u, 0x3956C25Bu, 0x59F111F1u, 0x923F82A4u, 0xAB1C5ED5u,
        0xD807AA98u, 0x12835B01u, 0x243185BEu, 0x550C7DC3u, 0x72BE5D74u, 0x80DEB1FEu, 0x9BDC06A7u, 0xC19BF174u,
        0xE49B69C1u, 0xEFBE4786u, 0x0FC19DC6u, 0x240CA1CCu, 0x2DE92C6Fu, 0x4A7484AAu, 0x5CB0A9DCu, 0x76F988DAu,
        0x983E5152u, 0xA831C66Du, 0xB00327C8u, 0xBF597FC7u, 0xC6E00BF3u, 0xD5A79147u, 0x06CA6351u, 0x14292967u,
        0x27B70A85u, 0x2E1B2138u, 0x4D2C6DFCu, 0x53380D13u, 0x650A7354u, 0x766A0ABBu, 0x81C2C92Eu, 0x92722C85u,
        0xA2BFE8A1u, 0xA81A664Bu, 0xC24B8B70u, 0xC76C51A3u, 0xD192E819u, 0xD6990624u, 0xF40E3585u, 0x106AA070u,
        0x19A4C116u, 0x1E376C08u, 0x2748774Cu, 0x34B0BCB5u, 0x391C0CB3u, 0x4ED8AA4Au, 0x5B9CCA4Fu, 0x682E6FF3u,
        0x748F82EEu, 0x78A5636Fu, 0x84C87814u, 0x8CC70208u, 0x90BEFFFAu, 0xA4506CEBu, 0xBEF9A3F7u, 0xC67178F2u,
    ];

    private static byte[] Sha224(byte[] data)
    {
        uint h0 = 0xC1059ED8u, h1 = 0x367CD507u, h2 = 0x3070DD17u, h3 = 0xF70E5939u;
        uint h4 = 0xFFC00B31u, h5 = 0x68581511u, h6 = 0x64F98FA7u, h7 = 0xBEFA4FA4u;
        int paddedLen = ((data.Length + 9 + 63) / 64) * 64;
        byte[] padded = new byte[paddedLen];
        Buffer.BlockCopy(data, 0, padded, 0, data.Length);
        padded[data.Length] = 0x80;
        BinaryPrimitives.WriteUInt64BigEndian(padded.AsSpan(paddedLen - 8), (ulong)data.Length * 8);
        uint[] w = new uint[64];
        for (int off = 0; off < paddedLen; off += 64)
        {
            for (int i = 0; i < 16; i++)
            {
                w[i] = BinaryPrimitives.ReadUInt32BigEndian(padded.AsSpan(off + i * 4));
            }
            for (int i = 16; i < 64; i++)
            {
                uint s0 = BitOperations.RotateRight(w[i - 15], 7) ^ BitOperations.RotateRight(w[i - 15], 18) ^ (w[i - 15] >> 3);
                uint s1 = BitOperations.RotateRight(w[i - 2], 17) ^ BitOperations.RotateRight(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }
            uint a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
            for (int i = 0; i < 64; i++)
            {
                uint s1 = BitOperations.RotateRight(e, 6) ^ BitOperations.RotateRight(e, 11) ^ BitOperations.RotateRight(e, 25);
                uint ch = (e & f) ^ (~e & g);
                uint temp1 = h + s1 + ch + Sha256K[i] + w[i];
                uint s0 = BitOperations.RotateRight(a, 2) ^ BitOperations.RotateRight(a, 13) ^ BitOperations.RotateRight(a, 22);
                uint maj = (a & b) ^ (a & c) ^ (b & c);
                uint temp2 = s0 + maj;
                h = g; g = f; f = e; e = d + temp1;
                d = c; c = b; b = a; a = temp1 + temp2;
            }
            h0 += a; h1 += b; h2 += c; h3 += d; h4 += e; h5 += f; h6 += g; h7 += h;
        }
        byte[] output = new byte[28];
        BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(0), h0);
        BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(4), h1);
        BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(8), h2);
        BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(12), h3);
        BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(16), h4);
        BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(20), h5);
        BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(24), h6);
        return output;
    }

    // ---- SHA-512/224 and SHA-512/256 (FIPS 180-4)

    private static readonly ulong[] Sha512_224Iv = [
        0x8C3D37C819544DA2ul, 0x73E1996689DCD4D6ul, 0x1DFAB7AE32FF9C82ul, 0x679DD514582F9FCFul,
        0x0F6D2B697BD44DA8ul, 0x77E36F7304C48942ul, 0x3F9D85A86A1D36C8ul, 0x1112E6AD91D692A1ul,
    ];

    private static readonly ulong[] Sha512_256Iv = [
        0x22312194FC2BF72Cul, 0x9F555FA3C84C64C2ul, 0x2393B86B6F53B151ul, 0x963877195940EABDul,
        0x96283EE2A88EFFE3ul, 0xBE5E1E2553863992ul, 0x2B0199FC2C85B8AAul, 0x0EB72DDC81C52CA2ul,
    ];

    private static readonly ulong[] Sha512K = [
        0x428A2F98D728AE22ul, 0x7137449123EF65CDul, 0xB5C0FBCFEC4D3B2Ful, 0xE9B5DBA58189DBBCul,
        0x3956C25BF348B538ul, 0x59F111F1B605D019ul, 0x923F82A4AF194F9Bul, 0xAB1C5ED5DA6D8118ul,
        0xD807AA98A3030242ul, 0x12835B0145706FBEul, 0x243185BE4EE4B28Cul, 0x550C7DC3D5FFB4E2ul,
        0x72BE5D74F27B896Ful, 0x80DEB1FE3B1696B1ul, 0x9BDC06A725C71235ul, 0xC19BF174CF692694ul,
        0xE49B69C19EF14AD2ul, 0xEFBE4786384F25E3ul, 0x0FC19DC68B8CD5B5ul, 0x240CA1CC77AC9C65ul,
        0x2DE92C6F592B0275ul, 0x4A7484AA6EA6E483ul, 0x5CB0A9DCBD41FBD4ul, 0x76F988DA831153B5ul,
        0x983E5152EE66DFABul, 0xA831C66D2DB43210ul, 0xB00327C898FB213Ful, 0xBF597FC7BEEF0EE4ul,
        0xC6E00BF33DA88FC2ul, 0xD5A79147930AA725ul, 0x06CA6351E003826Ful, 0x142929670A0E6E70ul,
        0x27B70A8546D22FFCul, 0x2E1B21385C26C926ul, 0x4D2C6DFC5AC42AEDul, 0x53380D139D95B3DFul,
        0x650A73548BAF63DEul, 0x766A0ABB3C77B2A8ul, 0x81C2C92E47EDAEE6ul, 0x92722C851482353Bul,
        0xA2BFE8A14CF10364ul, 0xA81A664BBC423001ul, 0xC24B8B70D0F89791ul, 0xC76C51A30654BE30ul,
        0xD192E819D6EF5218ul, 0xD69906245565A910ul, 0xF40E35855771202Aul, 0x106AA07032BBD1B8ul,
        0x19A4C116B8D2D0C8ul, 0x1E376C085141AB53ul, 0x2748774CDF8EEB99ul, 0x34B0BCB5E19B48A8ul,
        0x391C0CB3C5C95A63ul, 0x4ED8AA4AE3418ACBul, 0x5B9CCA4F7763E373ul, 0x682E6FF3D6B2B8A3ul,
        0x748F82EE5DEFB2FCul, 0x78A5636F43172F60ul, 0x84C87814A1F0AB72ul, 0x8CC702081A6439ECul,
        0x90BEFFFA23631E28ul, 0xA4506CEBDE82BDE9ul, 0xBEF9A3F7B2C67915ul, 0xC67178F2E372532Bul,
        0xCA273ECEEA26619Cul, 0xD186B8C721C0C207ul, 0xEADA7DD6CDE0EB1Eul, 0xF57D4F7FEE6ED178ul,
        0x06F067AA72176FBAul, 0x0A637DC5A2C898A6ul, 0x113F9804BEF90DAEul, 0x1B710B35131C471Bul,
        0x28DB77F523047D84ul, 0x32CAAB7B40C72493ul, 0x3C9EBE0A15C9BEBCul, 0x431D67C49C100D4Cul,
        0x4CC5D4BECB3E42B6ul, 0x597F299CFC657E2Aul, 0x5FCB6FAB3AD6FAECul, 0x6C44198C4A475817ul,
    ];

    private static byte[] Sha512Truncated(byte[] data, ulong[] iv, int outputLength)
    {
        ulong h0 = iv[0], h1 = iv[1], h2 = iv[2], h3 = iv[3], h4 = iv[4], h5 = iv[5], h6 = iv[6], h7 = iv[7];
        int paddedLen = ((data.Length + 17 + 127) / 128) * 128;
        byte[] padded = new byte[paddedLen];
        Buffer.BlockCopy(data, 0, padded, 0, data.Length);
        padded[data.Length] = 0x80;
        BinaryPrimitives.WriteUInt64BigEndian(padded.AsSpan(paddedLen - 8), (ulong)data.Length * 8);
        ulong[] w = new ulong[80];
        for (int off = 0; off < paddedLen; off += 128)
        {
            for (int i = 0; i < 16; i++)
            {
                w[i] = BinaryPrimitives.ReadUInt64BigEndian(padded.AsSpan(off + i * 8));
            }
            for (int i = 16; i < 80; i++)
            {
                ulong s0 = BitOperations.RotateRight(w[i - 15], 1) ^ BitOperations.RotateRight(w[i - 15], 8) ^ (w[i - 15] >> 7);
                ulong s1 = BitOperations.RotateRight(w[i - 2], 19) ^ BitOperations.RotateRight(w[i - 2], 61) ^ (w[i - 2] >> 6);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }
            ulong a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
            for (int i = 0; i < 80; i++)
            {
                ulong s1 = BitOperations.RotateRight(e, 14) ^ BitOperations.RotateRight(e, 18) ^ BitOperations.RotateRight(e, 41);
                ulong ch = (e & f) ^ (~e & g);
                ulong temp1 = h + s1 + ch + Sha512K[i] + w[i];
                ulong s0 = BitOperations.RotateRight(a, 28) ^ BitOperations.RotateRight(a, 34) ^ BitOperations.RotateRight(a, 39);
                ulong maj = (a & b) ^ (a & c) ^ (b & c);
                ulong temp2 = s0 + maj;
                h = g; g = f; f = e; e = d + temp1;
                d = c; c = b; b = a; a = temp1 + temp2;
            }
            h0 += a; h1 += b; h2 += c; h3 += d; h4 += e; h5 += f; h6 += g; h7 += h;
        }
        byte[] full = new byte[64];
        BinaryPrimitives.WriteUInt64BigEndian(full.AsSpan(0), h0);
        BinaryPrimitives.WriteUInt64BigEndian(full.AsSpan(8), h1);
        BinaryPrimitives.WriteUInt64BigEndian(full.AsSpan(16), h2);
        BinaryPrimitives.WriteUInt64BigEndian(full.AsSpan(24), h3);
        BinaryPrimitives.WriteUInt64BigEndian(full.AsSpan(32), h4);
        BinaryPrimitives.WriteUInt64BigEndian(full.AsSpan(40), h5);
        BinaryPrimitives.WriteUInt64BigEndian(full.AsSpan(48), h6);
        BinaryPrimitives.WriteUInt64BigEndian(full.AsSpan(56), h7);
        return full[..outputLength];
    }

    // ---- SHA-3 and SHAKE256 (FIPS 202 Keccak-f[1600])

    private static readonly ulong[] KeccakRc = [
        0x0000000000000001ul, 0x0000000000008082ul, 0x800000000000808Aul, 0x8000000080008000ul,
        0x000000000000808Bul, 0x0000000080000001ul, 0x8000000080008081ul, 0x8000000000008009ul,
        0x000000000000008Aul, 0x0000000000000088ul, 0x0000000080008009ul, 0x000000008000000Aul,
        0x000000008000808Bul, 0x800000000000008Bul, 0x8000000000008089ul, 0x8000000000008003ul,
        0x8000000000008002ul, 0x8000000000000080ul, 0x000000000000800Aul, 0x800000008000000Aul,
        0x8000000080008081ul, 0x8000000000008080ul, 0x0000000080000001ul, 0x8000000080008008ul,
    ];

    private static readonly int[] KeccakRot = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];

    private static readonly int[] KeccakPi = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];

    private static void KeccakF1600(ulong[] st)
    {
        Span<ulong> bc = stackalloc ulong[5];
        for (int round = 0; round < 24; round++)
        {
            for (int i = 0; i < 5; i++)
            {
                bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
            }
            for (int i = 0; i < 5; i++)
            {
                ulong t = bc[(i + 4) % 5] ^ BitOperations.RotateLeft(bc[(i + 1) % 5], 1);
                for (int j = 0; j < 25; j += 5)
                {
                    st[j + i] ^= t;
                }
            }
            ulong cur = st[1];
            for (int i = 0; i < 24; i++)
            {
                int j = KeccakPi[i];
                ulong next = st[j];
                st[j] = BitOperations.RotateLeft(cur, KeccakRot[i]);
                cur = next;
            }
            for (int j = 0; j < 25; j += 5)
            {
                for (int i = 0; i < 5; i++)
                {
                    bc[i] = st[j + i];
                }
                for (int i = 0; i < 5; i++)
                {
                    st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
                }
            }
            st[0] ^= KeccakRc[round];
        }
    }

    private static byte[] KeccakSponge(byte[] input, int rate, byte domain, int outputLength)
    {
        ulong[] state = new ulong[25];
        byte[] block = new byte[rate];
        int pos = 0;
        foreach (byte b in input)
        {
            block[pos++] = b;
            if (pos == rate)
            {
                XorBlock(state, block, rate);
                KeccakF1600(state);
                Array.Clear(block);
                pos = 0;
            }
        }
        block[pos] ^= domain;
        block[rate - 1] ^= 0x80;
        XorBlock(state, block, rate);
        KeccakF1600(state);

        byte[] output = new byte[outputLength];
        int written = 0;
        while (written < outputLength)
        {
            int take = Math.Min(rate, outputLength - written);
            for (int i = 0; i < take; i++)
            {
                output[written + i] = (byte)(state[i / 8] >> (8 * (i % 8)));
            }
            written += take;
            if (written < outputLength)
            {
                KeccakF1600(state);
            }
        }
        return output;
    }

    private static void XorBlock(ulong[] state, byte[] block, int rate)
    {
        for (int i = 0; i < rate / 8; i++)
        {
            state[i] ^= BinaryPrimitives.ReadUInt64LittleEndian(block.AsSpan(i * 8));
        }
    }

    // ---- AES single block and CMAC

    private sealed class AesBlock : IDisposable
    {
        private readonly Aes _aes;
        private readonly ICryptoTransform _transform;

        public AesBlock(byte[] key, bool encrypt)
        {
            _aes = Aes.Create();
            _aes.Key = key;
            _aes.Mode = CipherMode.ECB;
            _aes.Padding = PaddingMode.None;
            _transform = encrypt ? _aes.CreateEncryptor() : _aes.CreateDecryptor();
        }

        public byte[] Process(byte[] block)
        {
            byte[] output = new byte[16];
            _transform.TransformBlock(block, 0, 16, output, 0);
            return output;
        }

        public void Dispose()
        {
            _transform.Dispose();
            _aes.Dispose();
        }
    }

    private static byte[] Doubled(byte[] block)
    {
        byte[] output = new byte[16];
        int carry = 0;
        for (int i = 15; i >= 0; i--)
        {
            int b = block[i];
            output[i] = (byte)((b << 1) | carry);
            carry = b >> 7;
        }
        if ((block[0] & 0x80) != 0)
        {
            output[15] ^= 0x87;
        }
        return output;
    }

    /// <summary>AES-CMAC of <paramref name="data"/> (NIST SP 800-38B).</summary>
    public static byte[] Cmac(byte[] key, byte[] data)
    {
        try
        {
            using var aes = new AesBlock(key, true);
            byte[] l = aes.Process(new byte[16]);
            byte[] k1 = Doubled(l);
            byte[] k2 = Doubled(k1);
            int blocks = Math.Max(1, (data.Length + 15) / 16);
            bool complete = data.Length > 0 && data.Length % 16 == 0;
            byte[] x = new byte[16];
            for (int i = 0; i < blocks; i++)
            {
                byte[] block = new byte[16];
                int from = i * 16;
                int length = Math.Min(16, data.Length - from);
                if (length > 0)
                {
                    Buffer.BlockCopy(data, from, block, 0, length);
                }
                if (i == blocks - 1)
                {
                    if (complete)
                    {
                        Xor(block, k1);
                    }
                    else
                    {
                        block[Math.Max(length, 0)] = 0x80;
                        Xor(block, k2);
                    }
                }
                Xor(x, block);
                x = aes.Process(x);
            }
            return x;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw Failed(e);
        }
    }

    private static void Xor(byte[] into, byte[] with)
    {
        int len = Math.Min(into.Length, with.Length);
        for (int i = 0; i < len; i++)
        {
            into[i] ^= with[i];
        }
    }

    // ---- Ciphers

    public enum Ciphers
    {
        Aes128Cbc, Aes192Cbc, Aes256Cbc,
        Aes128Ecb, Aes192Ecb, Aes256Ecb,
        Aes128Ctr, Aes256Ctr,
        Aes128Cfb128, Aes256Cfb128,
        Aes128Ofb, Aes256Ofb,
        Aes128Xts, Aes256Xts,
        ChaCha20,
        DesEde3Cbc,
        Aes128Gcm, Aes192Gcm, Aes256Gcm,
        Aes128Ccm, Aes192Ccm, Aes256Ccm,
        ChaCha20Poly1305,
    }

    public enum Mode
    {
        Encrypt,
        Decrypt,
    }

    /// <summary>The AES-GCM cipher for a key of this length.</summary>
    public static Ciphers AesGcmFor(byte[] key) => key.Length switch
    {
        16 => Ciphers.Aes128Gcm,
        24 => Ciphers.Aes192Gcm,
        _ => Ciphers.Aes256Gcm,
    };

    /// <summary>Encrypts or decrypts with a cipher that has no tag.</summary>
    public static byte[] Crypt(Ciphers cipher, Mode mode, byte[] key, byte[]? iv, byte[] data, bool padding)
    {
        bool encrypt = mode == Mode.Encrypt;
        try
        {
            switch (cipher)
            {
                case Ciphers.Aes128Xts:
                case Ciphers.Aes256Xts:
                    return Xts(encrypt, key, iv, data);
                case Ciphers.ChaCha20:
                    if (iv is null || iv.Length != 16)
                    {
                        throw Failed("ChaCha20 takes a 16-byte IV");
                    }
                    uint counter = BinaryPrimitives.ReadUInt32LittleEndian(iv.AsSpan(0, 4));
                    return ChaCha20Crypt(key, iv[4..16], counter, data);
                case Ciphers.Aes128Ctr:
                case Ciphers.Aes256Ctr:
                    return AesCtr(key, iv, data);
                case Ciphers.Aes128Cfb128:
                case Ciphers.Aes256Cfb128:
                    return AesCfb128(encrypt, key, iv, data);
                case Ciphers.Aes128Ofb:
                case Ciphers.Aes256Ofb:
                    return AesOfb(key, iv, data);
                case Ciphers.Aes128Cbc:
                case Ciphers.Aes192Cbc:
                case Ciphers.Aes256Cbc:
                    return AesCbcOrEcb(encrypt, CipherMode.CBC, key, iv, data, padding);
                case Ciphers.Aes128Ecb:
                case Ciphers.Aes192Ecb:
                case Ciphers.Aes256Ecb:
                    return AesCbcOrEcb(encrypt, CipherMode.ECB, key, null, data, padding);
                case Ciphers.DesEde3Cbc:
                    return DesEde3Cbc(encrypt, key, iv, data, padding);
                default:
                    throw Failed($"{cipher} has a tag: Open() and Seal() are for it");
            }
        }
        catch (Fail)
        {
            throw;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw Failed(e);
        }
    }

    private static byte[] AesCbcOrEcb(bool encrypt, CipherMode mode, byte[] key, byte[]? iv, byte[] data, bool padding)
    {
        using Aes aes = Aes.Create();
        aes.Key = key;
        aes.Mode = mode;
        aes.Padding = padding ? PaddingMode.PKCS7 : PaddingMode.None;
        if (iv is not null)
        {
            aes.IV = iv;
        }
        using ICryptoTransform transform = encrypt ? aes.CreateEncryptor() : aes.CreateDecryptor();
        return transform.TransformFinalBlock(data, 0, data.Length);
    }

    private static byte[] DesEde3Cbc(bool encrypt, byte[] key, byte[]? iv, byte[] data, bool padding)
    {
        using TripleDES tdes = TripleDES.Create();
        tdes.Key = key;
        tdes.Mode = CipherMode.CBC;
        tdes.Padding = padding ? PaddingMode.PKCS7 : PaddingMode.None;
        if (iv is not null)
        {
            tdes.IV = iv;
        }
        using ICryptoTransform transform = encrypt ? tdes.CreateEncryptor() : tdes.CreateDecryptor();
        return transform.TransformFinalBlock(data, 0, data.Length);
    }

    private static byte[] AesCtr(byte[] key, byte[]? iv, byte[] data)
    {
        if (iv is null || iv.Length != 16)
        {
            throw Failed("AES-CTR takes a 16-byte IV");
        }
        using var aes = new AesBlock(key, true);
        byte[] counter = (byte[])iv.Clone();
        byte[] output = new byte[data.Length];
        for (int off = 0; off < data.Length; off += 16)
        {
            byte[] stream = aes.Process(counter);
            int take = Math.Min(16, data.Length - off);
            for (int i = 0; i < take; i++)
            {
                output[off + i] = (byte)(data[off + i] ^ stream[i]);
            }
            for (int i = 15; i >= 0; i--)
            {
                if (++counter[i] != 0)
                {
                    break;
                }
            }
        }
        return output;
    }

    private static byte[] AesCfb128(bool encrypt, byte[] key, byte[]? iv, byte[] data)
    {
        if (iv is null || iv.Length != 16)
        {
            throw Failed("AES-CFB takes a 16-byte IV");
        }
        using var aes = new AesBlock(key, true);
        byte[] feedback = (byte[])iv.Clone();
        byte[] output = new byte[data.Length];
        for (int off = 0; off < data.Length; off += 16)
        {
            byte[] stream = aes.Process(feedback);
            int take = Math.Min(16, data.Length - off);
            for (int i = 0; i < take; i++)
            {
                byte c = encrypt ? (byte)(data[off + i] ^ stream[i]) : data[off + i];
                output[off + i] = (byte)(data[off + i] ^ stream[i]);
                feedback[i] = c;
            }
        }
        return output;
    }

    private static byte[] AesOfb(byte[] key, byte[]? iv, byte[] data)
    {
        if (iv is null || iv.Length != 16)
        {
            throw Failed("AES-OFB takes a 16-byte IV");
        }
        using var aes = new AesBlock(key, true);
        byte[] feedback = (byte[])iv.Clone();
        byte[] output = new byte[data.Length];
        for (int off = 0; off < data.Length; off += 16)
        {
            feedback = aes.Process(feedback);
            int take = Math.Min(16, data.Length - off);
            for (int i = 0; i < take; i++)
            {
                output[off + i] = (byte)(data[off + i] ^ feedback[i]);
            }
        }
        return output;
    }

    private static void NextTweak(byte[] t)
    {
        int carry = 0;
        for (int i = 0; i < 16; i++)
        {
            int b = t[i];
            t[i] = (byte)((b << 1) | carry);
            carry = b >> 7;
        }
        if (carry != 0)
        {
            t[0] ^= 0x87;
        }
    }

    private static byte[] Xts(bool encrypt, byte[] key, byte[]? iv, byte[] data)
    {
        if (iv is null || iv.Length != 16 || data.Length < 16)
        {
            throw Failed("XTS takes a 16-byte tweak and at least 16 bytes of data");
        }
        int half = key.Length / 2;
        using var k1 = new AesBlock(key[..half], encrypt);
        using var k2 = new AesBlock(key[half..], true);
        byte[] t = k2.Process(iv);
        int full = data.Length / 16;
        int rest = data.Length % 16;
        byte[] output = new byte[data.Length];
        int plain = rest == 0 ? full : full - 1;
        for (int i = 0; i < plain; i++)
        {
            byte[] block = data[(i * 16)..(i * 16 + 16)];
            Xor(block, t);
            block = k1.Process(block);
            Xor(block, t);
            Buffer.BlockCopy(block, 0, output, i * 16, 16);
            NextTweak(t);
        }
        if (rest != 0)
        {
            byte[] tLast = (byte[])t.Clone();
            byte[] tNext = (byte[])t.Clone();
            NextTweak(tNext);
            byte[] first = encrypt ? tLast : tNext;
            byte[] second = encrypt ? tNext : tLast;
            int at = plain * 16;
            byte[] block = data[at..(at + 16)];
            Xor(block, first);
            block = k1.Process(block);
            Xor(block, first);
            byte[] tail = new byte[16];
            Buffer.BlockCopy(data, at + 16, tail, 0, rest);
            Buffer.BlockCopy(block, rest, tail, rest, 16 - rest);
            Buffer.BlockCopy(block, 0, output, at + 16, rest);
            Xor(tail, second);
            tail = k1.Process(tail);
            Xor(tail, second);
            Buffer.BlockCopy(tail, 0, output, at, 16);
        }
        return output;
    }

    private static byte[] Ccm(bool encrypt, byte[] key, byte[] nonce, byte[] aad, byte[] input, int tagLength)
    {
        if (nonce.Length < 7 || nonce.Length > 13 || tagLength < 4 || tagLength > 16 || tagLength % 2 != 0)
        {
            throw Failed("CCM takes a nonce of 7 to 13 bytes and an even tag of 4 to 16 bytes");
        }
        using var aes = new AesBlock(key, true);
        int q = 15 - nonce.Length;
        byte[] payload = input;
        byte[]? receivedTag = null;
        if (!encrypt)
        {
            if (input.Length < tagLength)
            {
                throw Failed("CCM ciphertext shorter than tag");
            }
            payload = input[..^tagLength];
            receivedTag = input[^tagLength..];
        }
        byte[] counter = new byte[16];
        counter[0] = (byte)(q - 1);
        Buffer.BlockCopy(nonce, 0, counter, 1, nonce.Length);
        byte[] s0 = aes.Process(counter);
        byte[] text = new byte[payload.Length];
        for (int i = 0; i * 16 < payload.Length; i++)
        {
            ulong n = (ulong)(i + 1);
            for (int j = 0; j < q; j++)
            {
                counter[15 - j] = (byte)(n >> (8 * j));
            }
            byte[] stream = aes.Process(counter);
            for (int j = 0; j < 16 && i * 16 + j < payload.Length; j++)
            {
                text[i * 16 + j] = (byte)(payload[i * 16 + j] ^ stream[j]);
            }
        }
        byte[] plaintext = encrypt ? payload : text;
        using var b = new MemoryStream();
        byte[] b0 = new byte[16];
        b0[0] = (byte)((aad.Length > 0 ? 0x40 : 0) | (((tagLength - 2) / 2) << 3) | (q - 1));
        Buffer.BlockCopy(nonce, 0, b0, 1, nonce.Length);
        for (int j = 0; j < q; j++)
        {
            b0[15 - j] = (byte)((ulong)plaintext.Length >> (8 * j));
        }
        b.Write(b0);
        if (aad.Length > 0)
        {
            using var a = new MemoryStream();
            if (aad.Length < 0xFF00)
            {
                a.WriteByte((byte)(aad.Length >> 8));
                a.WriteByte((byte)aad.Length);
            }
            else
            {
                a.WriteByte(0xFF);
                a.WriteByte(0xFE);
                Span<byte> lenBytes = stackalloc byte[4];
                BinaryPrimitives.WriteInt32BigEndian(lenBytes, aad.Length);
                a.Write(lenBytes);
            }
            a.Write(aad);
            b.Write(Padded16(a.ToArray()));
        }
        b.Write(Padded16(plaintext));
        byte[] blocks = b.ToArray();
        byte[] mac = new byte[16];
        for (int i = 0; i < blocks.Length; i += 16)
        {
            Xor(mac, blocks[i..(i + 16)]);
            mac = aes.Process(mac);
        }
        byte[] tag = mac[..tagLength];
        Xor(tag, s0);
        if (encrypt)
        {
            byte[] output = new byte[text.Length + tagLength];
            Buffer.BlockCopy(text, 0, output, 0, text.Length);
            Buffer.BlockCopy(tag, 0, output, text.Length, tagLength);
            return output;
        }
        if (!CryptographicOperations.FixedTimeEquals(tag, receivedTag))
        {
            throw Failed("the CCM tag does not match");
        }
        return text;
    }

    private static byte[] Padded16(byte[] data)
    {
        int paddedLen = (data.Length + 15) / 16 * 16;
        byte[] output = new byte[paddedLen];
        Buffer.BlockCopy(data, 0, output, 0, data.Length);
        return output;
    }

    // ---- ChaCha20 & Poly1305 (RFC 8439)

    private static void QuarterRound(Span<uint> s, int a, int b, int c, int d)
    {
        s[a] += s[b]; s[d] = BitOperations.RotateLeft(s[d] ^ s[a], 16);
        s[c] += s[d]; s[b] = BitOperations.RotateLeft(s[b] ^ s[c], 12);
        s[a] += s[b]; s[d] = BitOperations.RotateLeft(s[d] ^ s[a], 8);
        s[c] += s[d]; s[b] = BitOperations.RotateLeft(s[b] ^ s[c], 7);
    }

    private static void ChaCha20Block(byte[] key, byte[] nonce12, uint counter, Span<byte> output)
    {
        Span<uint> state = stackalloc uint[16];
        state[0] = 0x61707865u;
        state[1] = 0x3320646Eu;
        state[2] = 0x79622D32u;
        state[3] = 0x6B206574u;
        for (int i = 0; i < 8; i++)
        {
            state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(i * 4));
        }
        state[12] = counter;
        for (int i = 0; i < 3; i++)
        {
            state[13 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce12.AsSpan(i * 4));
        }
        Span<uint> work = stackalloc uint[16];
        state.CopyTo(work);
        for (int i = 0; i < 10; i++)
        {
            QuarterRound(work, 0, 4, 8, 12);
            QuarterRound(work, 1, 5, 9, 13);
            QuarterRound(work, 2, 6, 10, 14);
            QuarterRound(work, 3, 7, 11, 15);
            QuarterRound(work, 0, 5, 10, 15);
            QuarterRound(work, 1, 6, 11, 12);
            QuarterRound(work, 2, 7, 8, 13);
            QuarterRound(work, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(i * 4, 4), work[i] + state[i]);
        }
    }

    private static byte[] ChaCha20Crypt(byte[] key, byte[] nonce12, uint counter, byte[] input)
    {
        if (key.Length != 32 || nonce12.Length != 12)
        {
            throw Failed("ChaCha20 takes a 32-byte key and a 12-byte nonce");
        }
        byte[] output = new byte[input.Length];
        Span<byte> block = stackalloc byte[64];
        for (int off = 0; off < input.Length; off += 64)
        {
            ChaCha20Block(key, nonce12, counter++, block);
            int take = Math.Min(64, input.Length - off);
            for (int i = 0; i < take; i++)
            {
                output[off + i] = (byte)(input[off + i] ^ block[i]);
            }
        }
        return output;
    }

    private static byte[] Poly1305Mac(ReadOnlySpan<byte> otk32, byte[] data)
    {
        byte[] rBytes = otk32[..16].ToArray();
        rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
        rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;
        var r = new BigInteger(rBytes, isUnsigned: true, isBigEndian: false);
        var s = new BigInteger(otk32[16..32], isUnsigned: true, isBigEndian: false);
        BigInteger p = (BigInteger.One << 130) - 5;
        BigInteger acc = BigInteger.Zero;
        for (int off = 0; off < data.Length; off += 16)
        {
            int len = Math.Min(16, data.Length - off);
            byte[] chunk = new byte[len + 1];
            Buffer.BlockCopy(data, off, chunk, 0, len);
            chunk[len] = 1;
            var n = new BigInteger(chunk, isUnsigned: true, isBigEndian: false);
            acc = ((acc + n) * r) % p;
        }
        acc += s;
        byte[] tag = new byte[16];
        byte[] raw = acc.ToByteArray(isUnsigned: true, isBigEndian: false);
        Buffer.BlockCopy(raw, 0, tag, 0, Math.Min(16, raw.Length));
        return tag;
    }

    private static byte[] Poly1305AeadTag(byte[] key, byte[] nonce12, byte[] aad, byte[] ciphertext)
    {
        Span<byte> otkBlock = stackalloc byte[64];
        ChaCha20Block(key, nonce12, 0, otkBlock);
        int aadPad = (16 - (aad.Length % 16)) % 16;
        int ctPad = (16 - (ciphertext.Length % 16)) % 16;
        byte[] macInput = new byte[aad.Length + aadPad + ciphertext.Length + ctPad + 16];
        int at = 0;
        Buffer.BlockCopy(aad, 0, macInput, at, aad.Length);
        at += aad.Length + aadPad;
        Buffer.BlockCopy(ciphertext, 0, macInput, at, ciphertext.Length);
        at += ciphertext.Length + ctPad;
        BinaryPrimitives.WriteUInt64LittleEndian(macInput.AsSpan(at), (ulong)aad.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(macInput.AsSpan(at + 8), (ulong)ciphertext.Length);
        return Poly1305Mac(otkBlock[..32], macInput);
    }

    // ---- AEAD Open / Seal

    /// <summary>What <see cref="Seal"/> gives: the ciphertext and a 16-byte tag.</summary>
    public sealed record Sealed(byte[] Ciphertext, byte[] Tag);

    /// <summary>GCM with an IV of any length (NIST SP 800-38D, 7.2).</summary>
    private static byte[] GcmOpen(byte[] key, byte[] iv, byte[] aad, byte[] ciphertext, byte[] tag)
    {
        if (iv.Length == 0)
        {
            throw Failed("GCM needs an IV");
        }
        using var aes = new AesBlock(key, true);
        UInt128 h = BinaryPrimitives.ReadUInt128BigEndian(aes.Process(new byte[16]));
        UInt128 counter = Ghash(h, [], iv);
        UInt128 Stream()
        {
            byte[] block = new byte[16];
            BinaryPrimitives.WriteUInt128BigEndian(block, counter);
            return BinaryPrimitives.ReadUInt128BigEndian(aes.Process(block));
        }
        byte[] expected = new byte[16];
        BinaryPrimitives.WriteUInt128BigEndian(expected, Ghash(h, aad, ciphertext) ^ Stream());
        if (tag.Length != 16 || !CryptographicOperations.FixedTimeEquals(expected.AsSpan(0, tag.Length), tag))
        {
            throw Failed("GCM tag mismatch");
        }
        byte[] plaintext = new byte[ciphertext.Length];
        byte[] stream = new byte[16];
        for (int i = 0; i < ciphertext.Length; i++)
        {
            if (i % 16 == 0)
            {
                // Only the last 32 bits count.
                counter = (counter & ~(UInt128)uint.MaxValue) | unchecked((uint)counter + 1);
                BinaryPrimitives.WriteUInt128BigEndian(stream, Stream());
            }
            plaintext[i] = (byte)(ciphertext[i] ^ stream[i % 16]);
        }
        return plaintext;
    }

    private static UInt128 Ghash(UInt128 h, byte[] aad, byte[] data)
    {
        var reduction = new UInt128(0xE100_0000_0000_0000, 0);
        UInt128 y = 0;
        void Add(UInt128 block)
        {
            UInt128 x = y ^ block;
            UInt128 v = h;
            y = 0;
            for (int bit = 127; bit >= 0; bit--)
            {
                y ^= ((x >> bit) & 1) == 1 ? v : 0;
                v = (v & 1) == 1 ? (v >> 1) ^ reduction : v >> 1;
            }
        }
        foreach (byte[] part in new[] { aad, data })
        {
            for (int off = 0; off < part.Length; off += 16)
            {
                byte[] block = new byte[16];
                part.AsSpan(off, Math.Min(16, part.Length - off)).CopyTo(block);
                Add(BinaryPrimitives.ReadUInt128BigEndian(block));
            }
        }
        Add(new UInt128((ulong)aad.Length * 8, (ulong)data.Length * 8));
        return y;
    }

    /// <summary>Decrypts with an AEAD cipher; fails if the tag does not match.</summary>
    public static byte[] Open(Ciphers cipher, byte[] key, byte[] iv, byte[] aad, byte[] ciphertext, byte[] tag)
    {
        try
        {
            if (cipher is Ciphers.Aes128Ccm or Ciphers.Aes192Ccm or Ciphers.Aes256Ccm)
            {
                byte[] joined = new byte[ciphertext.Length + tag.Length];
                Buffer.BlockCopy(ciphertext, 0, joined, 0, ciphertext.Length);
                Buffer.BlockCopy(tag, 0, joined, ciphertext.Length, tag.Length);
                return Ccm(false, key, iv, aad, joined, tag.Length);
            }
            if (cipher == Ciphers.ChaCha20Poly1305)
            {
                if (tag.Length != 16)
                {
                    throw Failed("ChaCha20-Poly1305 tag must be 16 bytes");
                }
                byte[] expectedTag = Poly1305AeadTag(key, iv, aad, ciphertext);
                if (!CryptographicOperations.FixedTimeEquals(expectedTag, tag))
                {
                    throw Failed("ChaCha20-Poly1305 tag mismatch");
                }
                return ChaCha20Crypt(key, iv, 1, ciphertext);
            }
            if (cipher is Ciphers.Aes128Gcm or Ciphers.Aes192Gcm or Ciphers.Aes256Gcm)
            {
                // AesGcm of .NET takes an IV of 12 bytes only; KMIP and GCM, of any length.
                if (iv.Length != 12)
                {
                    return GcmOpen(key, iv, aad, ciphertext, tag);
                }
                using var gcm = new AesGcm(key, tag.Length);
                byte[] plaintext = new byte[ciphertext.Length];
                gcm.Decrypt(iv, ciphertext, tag, plaintext, aad);
                return plaintext;
            }
            throw Failed($"{cipher} has no tag: Crypt() is for it");
        }
        catch (Fail)
        {
            throw;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw Failed(e);
        }
    }

    /// <summary>Encrypts with an AEAD cipher; gives the ciphertext and a 16-byte tag.</summary>
    public static Sealed Seal(Ciphers cipher, byte[] key, byte[] iv, byte[] aad, byte[] plaintext)
    {
        try
        {
            if (cipher is Ciphers.Aes128Ccm or Ciphers.Aes192Ccm or Ciphers.Aes256Ccm)
            {
                byte[] output = Ccm(true, key, iv, aad, plaintext, 16);
                return new Sealed(output[..^16], output[^16..]);
            }
            if (cipher == Ciphers.ChaCha20Poly1305)
            {
                byte[] ct = ChaCha20Crypt(key, iv, 1, plaintext);
                byte[] tag = Poly1305AeadTag(key, iv, aad, ct);
                return new Sealed(ct, tag);
            }
            if (cipher is Ciphers.Aes128Gcm or Ciphers.Aes192Gcm or Ciphers.Aes256Gcm)
            {
                using var gcm = new AesGcm(key, 16);
                byte[] ct = new byte[plaintext.Length];
                byte[] tag = new byte[16];
                gcm.Encrypt(iv, plaintext, ct, tag, aad);
                return new Sealed(ct, tag);
            }
            throw Failed($"{cipher} has no tag: Crypt() is for it");
        }
        catch (Fail)
        {
            throw;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw Failed(e);
        }
    }

    // ---- AES Key Wrap (RFC 3394) and AES Key Wrap with Padding (RFC 5649)

    private static byte[] AesKwWrapCore(AesBlock aes, byte[] iv8, byte[] paddedPlain)
    {
        int n = paddedPlain.Length / 8;
        byte[] a = (byte[])iv8.Clone();
        byte[][] r = new byte[n][];
        for (int i = 0; i < n; i++)
        {
            r[i] = paddedPlain[(i * 8)..(i * 8 + 8)];
        }
        byte[] block = new byte[16];
        for (int j = 0; j < 6; j++)
        {
            for (int i = 0; i < n; i++)
            {
                Buffer.BlockCopy(a, 0, block, 0, 8);
                Buffer.BlockCopy(r[i], 0, block, 8, 8);
                byte[] b = aes.Process(block);
                ulong t = (ulong)(n * j + i + 1);
                ulong msb = BinaryPrimitives.ReadUInt64BigEndian(b.AsSpan(0, 8)) ^ t;
                BinaryPrimitives.WriteUInt64BigEndian(a, msb);
                Buffer.BlockCopy(b, 8, r[i], 0, 8);
            }
        }
        byte[] output = new byte[(n + 1) * 8];
        Buffer.BlockCopy(a, 0, output, 0, 8);
        for (int i = 0; i < n; i++)
        {
            Buffer.BlockCopy(r[i], 0, output, (i + 1) * 8, 8);
        }
        return output;
    }

    private static (byte[] A, byte[] Plain) AesKwUnwrapCore(AesBlock aes, byte[] wrapped)
    {
        int n = wrapped.Length / 8 - 1;
        byte[] a = wrapped[..8];
        byte[][] r = new byte[n][];
        for (int i = 0; i < n; i++)
        {
            r[i] = wrapped[((i + 1) * 8)..((i + 2) * 8)];
        }
        byte[] block = new byte[16];
        for (int j = 5; j >= 0; j--)
        {
            for (int i = n - 1; i >= 0; i--)
            {
                ulong t = (ulong)(n * j + i + 1);
                ulong msb = BinaryPrimitives.ReadUInt64BigEndian(a) ^ t;
                BinaryPrimitives.WriteUInt64BigEndian(block.AsSpan(0, 8), msb);
                Buffer.BlockCopy(r[i], 0, block, 8, 8);
                byte[] b = aes.Process(block);
                Buffer.BlockCopy(b, 0, a, 0, 8);
                Buffer.BlockCopy(b, 8, r[i], 0, 8);
            }
        }
        byte[] plain = new byte[n * 8];
        for (int i = 0; i < n; i++)
        {
            Buffer.BlockCopy(r[i], 0, plain, i * 8, 8);
        }
        return (a, plain);
    }

    /// <summary>Wraps with AES Key Wrap (RFC 3394), or with padding (RFC 5649).</summary>
    public static byte[] AesWrap(byte[] kek, byte[] key, bool padded)
    {
        try
        {
            using var aes = new AesBlock(kek, true);
            if (!padded)
            {
                if (key.Length < 16 || key.Length % 8 != 0)
                {
                    throw Failed("AES Key Wrap (RFC 3394) requires a multiple of 8 bytes (>= 16)");
                }
                return AesKwWrapCore(aes, [0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6], key);
            }
            if (key.Length == 0)
            {
                throw Failed("AES Key Wrap with Padding requires non-empty input");
            }
            byte[] aiv = [0xA6, 0x59, 0x59, 0xA6, 0, 0, 0, 0];
            BinaryPrimitives.WriteUInt32BigEndian(aiv.AsSpan(4), (uint)key.Length);
            int padLen = (8 - (key.Length % 8)) % 8;
            byte[] p = new byte[key.Length + padLen];
            Buffer.BlockCopy(key, 0, p, 0, key.Length);
            if (p.Length == 8)
            {
                byte[] block = new byte[16];
                Buffer.BlockCopy(aiv, 0, block, 0, 8);
                Buffer.BlockCopy(p, 0, block, 8, 8);
                return aes.Process(block);
            }
            return AesKwWrapCore(aes, aiv, p);
        }
        catch (Fail)
        {
            throw;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw Failed(e);
        }
    }

    /// <summary>Unwraps with AES Key Wrap (RFC 3394), or with padding (RFC 5649).</summary>
    public static byte[] AesUnwrap(byte[] kek, byte[] wrapped, bool padded)
    {
        try
        {
            using var aes = new AesBlock(kek, false);
            if (!padded)
            {
                if (wrapped.Length < 24 || wrapped.Length % 8 != 0)
                {
                    throw Failed("invalid RFC 3394 wrapped key length");
                }
                var (a, plain) = AesKwUnwrapCore(aes, wrapped);
                byte[] expectedIv = [0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6];
                if (!CryptographicOperations.FixedTimeEquals(a, expectedIv))
                {
                    throw Failed("AES Key Wrap integrity check failed");
                }
                return plain;
            }
            if (wrapped.Length < 16 || wrapped.Length % 8 != 0)
            {
                throw Failed("invalid RFC 5649 wrapped key length");
            }
            byte[] aiv;
            byte[] raw;
            if (wrapped.Length == 16)
            {
                byte[] dec = aes.Process(wrapped);
                aiv = dec[..8];
                raw = dec[8..16];
            }
            else
            {
                (aiv, raw) = AesKwUnwrapCore(aes, wrapped);
            }
            if (aiv[0] != 0xA6 || aiv[1] != 0x59 || aiv[2] != 0x59 || aiv[3] != 0xA6)
            {
                throw Failed("AES Key Wrap with Padding integrity check failed");
            }
            uint mli = BinaryPrimitives.ReadUInt32BigEndian(aiv.AsSpan(4));
            int n = raw.Length / 8;
            if (mli == 0 || mli > (uint)raw.Length || mli <= (uint)(8 * (n - 1)))
            {
                throw Failed("invalid RFC 5649 length");
            }
            for (int i = (int)mli; i < raw.Length; i++)
            {
                if (raw[i] != 0)
                {
                    throw Failed("invalid RFC 5649 padding");
                }
            }
            return raw[..(int)mli];
        }
        catch (Fail)
        {
            throw;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw Failed(e);
        }
    }

    // ---- Key derivation

    /// <summary>PBKDF2 with HMAC (RFC 8018), or null.</summary>
    public static byte[]? Pbkdf2(uint hashingAlgorithm, byte[] password, byte[] salt, int iterations, int length)
    {
        if (HashBlockSize(hashingAlgorithm) == 0 || iterations < 1)
        {
            return null;
        }
        byte[] output = new byte[length];
        int done = 0;
        byte[] saltAndBlock = new byte[salt.Length + 4];
        Buffer.BlockCopy(salt, 0, saltAndBlock, 0, salt.Length);
        for (int block = 1; done < length; block++)
        {
            BinaryPrimitives.WriteInt32BigEndian(saltAndBlock.AsSpan(salt.Length), block);
            byte[] u = Hmac(hashingAlgorithm, password, saltAndBlock)!;
            byte[] t = (byte[])u.Clone();
            for (int i = 1; i < iterations; i++)
            {
                u = Hmac(hashingAlgorithm, password, u)!;
                Xor(t, u);
            }
            int take = Math.Min(t.Length, length - done);
            Buffer.BlockCopy(t, 0, output, done, take);
            done += take;
        }
        return output;
    }

    /// <summary>HKDF, extract and expand (RFC 5869).</summary>
    public static byte[] Hkdf(uint hashingAlgorithm, byte[] key, byte[] salt, byte[] info, int length)
    {
        uint alg = hashingAlgorithm switch
        {
            HashingAlgorithm.Sha1 => HashingAlgorithm.Sha1,
            HashingAlgorithm.Sha384 => HashingAlgorithm.Sha384,
            HashingAlgorithm.Sha512 => HashingAlgorithm.Sha512,
            _ => HashingAlgorithm.Sha256,
        };
        int size = Hashed(alg, Array.Empty<byte>())!.Length;
        byte[] effectiveSalt = salt.Length > 0 ? salt : new byte[size];
        byte[] prk = Hmac(alg, effectiveSalt, key)!;
        if (length > 255 * size)
        {
            throw Failed($"HKDF cannot give {length} bytes");
        }
        byte[] output = new byte[length];
        byte[] t = Array.Empty<byte>();
        for (int i = 1, done = 0; done < length; i++)
        {
            byte[] input = new byte[t.Length + info.Length + 1];
            Buffer.BlockCopy(t, 0, input, 0, t.Length);
            Buffer.BlockCopy(info, 0, input, t.Length, info.Length);
            input[^1] = (byte)i;
            t = Hmac(alg, prk, input)!;
            int take = Math.Min(t.Length, length - done);
            Buffer.BlockCopy(t, 0, output, done, take);
            done += take;
        }
        return output;
    }

    // ---- Key pairs made once for the whole run

    private static readonly object KeyLock = new();
    private static LocalKeyPair? _rsa;
    private static LocalKeyPair? _dsa;
    private static readonly Dictionary<Ec.Curve, LocalKeyPair> EcKeys = new();

    /// <summary>An RSA key pair (2048 bits) made once for the whole run.</summary>
    public static LocalKeyPair Rsa()
    {
        lock (KeyLock)
        {
            if (_rsa is null)
            {
                using RSA rsa = RSA.Create(2048);
                RSAParameters p = rsa.ExportParameters(true);
                var priv = new RsaPrivateKey(
                    Big(p.Modulus!), Big(p.Exponent!), Big(p.D!),
                    Big(p.P!), Big(p.Q!), Big(p.DP!), Big(p.DQ!), Big(p.InverseQ!));
                _rsa = new LocalKeyPair(priv.PublicKey, priv);
            }
            return _rsa;
        }
    }

    /// <summary>An elliptic curve key pair made once for the whole run.</summary>
    public static LocalKeyPair EcPair(Ec.Curve curve)
    {
        lock (KeyLock)
        {
            if (!EcKeys.TryGetValue(curve, out LocalKeyPair? pair))
            {
                Ec.Private key = Ec.Generate(curve);
                pair = new LocalKeyPair(key.PublicKey, key);
                EcKeys[curve] = pair;
            }
            return pair;
        }
    }

    /// <summary>A DSA key pair (2048 bits) made once for the whole run.</summary>
    public static LocalKeyPair Dsa()
    {
        lock (KeyLock)
        {
            if (_dsa is null)
            {
                using DSA dsa = DSA.Create(2048);
                DSAParameters p = dsa.ExportParameters(true);
                var priv = new DsaPrivateKey(Big(p.P!), Big(p.Q!), Big(p.G!), Big(p.X!));
                _dsa = new LocalKeyPair(priv.PublicKey, priv);
            }
            return _dsa;
        }
    }

    /// <summary>The uncompressed point of an EC public key.</summary>
    public static byte[] EcPoint(LocalPublicKey key)
    {
        if (key is Ec.Public ec)
        {
            return ec.Point();
        }
        throw Failed($"not an EC key: {key.Algorithm}");
    }

    /// <summary>An EC public key from its curve and point.</summary>
    public static LocalPublicKey EcPublic(Ec.Curve curve, byte[] point)
    {
        try
        {
            return Ec.PublicKeyFromPoint(curve, point);
        }
        catch (ArgumentException e)
        {
            throw Failed(e);
        }
    }

    /// <summary>An EC private key from its curve and private number.</summary>
    public static Ec.Private EcPrivate(Ec.Curve curve, byte[] d)
    {
        try
        {
            return new Ec.Private(curve, Big(d));
        }
        catch (ArgumentException e)
        {
            throw Failed(e);
        }
    }

    /// <summary>An RSA public key from its modulus and exponent.</summary>
    public static LocalPublicKey RsaPublic(byte[] modulus, byte[] exponent) =>
        new RsaPublicKey(Big(modulus), Big(exponent));

    /// <summary>An RSA private key from all its numbers.</summary>
    public static LocalPrivateKey RsaPrivate(byte[] n, byte[] e, byte[] d, byte[] p, byte[] q, byte[] dp, byte[] dq,
        byte[] qi) =>
        new RsaPrivateKey(Big(n), Big(e), Big(d), Big(p), Big(q), Big(dp), Big(dq), Big(qi));

    /// <summary>An RSA private key from its modulus and exponents only (NIST SP 800-56B, appendix C).</summary>
    public static LocalPrivateKey RsaPrivate(byte[] n, byte[] e, byte[] d)
    {
        BigInteger modulus = Big(n);
        BigInteger publicExponent = Big(e);
        BigInteger privateExponent = Big(d);
        BigInteger k = privateExponent * publicExponent - BigInteger.One;
        int t = 0;
        while ((k & BigInteger.One).IsZero && !k.IsZero)
        {
            k >>= 1;
            t++;
        }
        BigInteger r = k;
        BigInteger minusOne = modulus - BigInteger.One;
        for (int g = 2; g < 200; g++)
        {
            BigInteger y = BigInteger.ModPow(g, r, modulus);
            if (y == BigInteger.One || y == minusOne)
            {
                continue;
            }
            for (int i = 0; i < t; i++)
            {
                BigInteger x = BigInteger.ModPow(y, 2, modulus);
                if (x == BigInteger.One)
                {
                    BigInteger p = BigInteger.GreatestCommonDivisor(y - BigInteger.One, modulus);
                    BigInteger q = modulus / p;
                    try
                    {
                        return new RsaPrivateKey(modulus, publicExponent, privateExponent, p, q,
                            privateExponent % (p - BigInteger.One),
                            privateExponent % (q - BigInteger.One),
                            Ec.ModInverse(q, p));
                    }
                    catch (ArithmeticException ex)
                    {
                        throw Failed(ex);
                    }
                }
                if (x == minusOne)
                {
                    break;
                }
                y = x;
            }
        }
        throw Fail.Wrong("the private key does not belong to its public key");
    }

    /// <summary>
    /// Whether the private part of an RSA or EC key is the one of its public
    /// part, which is all that comparing public keys looks at: what
    /// RSA_check_key and EC_KEY_check_key of OpenSSL say.
    /// </summary>
    public static bool Works(LocalPrivateKey key)
    {
        if (key is Ec.Private ec)
        {
            return new Ec.Private(ec.Curve, ec.D).PublicKey.Equals(ec.PublicKey);
        }
        if (key is RsaPrivateKey k)
        {
            BigInteger p = k.PrimeP;
            BigInteger q = k.PrimeQ;
            BigInteger d = k.PrivateExponent;
            if (!IsProbablePrime(p) || !IsProbablePrime(q) || p == q || p * q != k.Modulus)
            {
                return false;
            }
            BigInteger p1 = p - BigInteger.One;
            BigInteger q1 = q - BigInteger.One;
            BigInteger product = d * k.PublicExponent;
            return (product % p1).IsOne && (product % q1).IsOne && k.PrimeExponentP == d % p1
                && k.PrimeExponentQ == d % q1 && k.CrtCoefficient == Ec.ModInverse(q, p);
        }
        return true;
    }

    /// <summary>The test of Fermat, which a number that is wrong by mistake does not pass.</summary>
    private static bool IsProbablePrime(BigInteger number) =>
        number > 7 && new[] { 2, 3, 5, 7 }.All(b => BigInteger.ModPow(b, number - BigInteger.One, number).IsOne);

    private static BigInteger Big(byte[] unsigned) =>
        new(unsigned, isUnsigned: true, isBigEndian: true);

    /// <summary>A number of a key as OpenSSL gives it: big endian, with no sign byte.</summary>
    public static byte[] Unsigned(BigInteger value) =>
        value.ToByteArray(isUnsigned: true, isBigEndian: true);

    // ---- Encodings of keys

    private const string RsaEncryptionOid = "1.2.840.113549.1.1.1";
    private const string RsaPssOid = "1.2.840.113549.1.1.10";
    private const string DsaOid = "1.2.840.10040.4.1";
    private const string X25519Oid = "1.3.101.110";
    private const string X448Oid = "1.3.101.111";
    private const string Ed25519Oid = "1.3.101.112";
    private const string Ed448Oid = "1.3.101.113";

    private static string? AlgorithmOf(string oid) => oid switch
    {
        RsaEncryptionOid => "RSA",
        RsaPssOid => "RSASSA-PSS",
        DsaOid => "DSA",
        X25519Oid => "X25519",
        X448Oid => "X448",
        Ed25519Oid => "Ed25519",
        Ed448Oid => "Ed448",
        _ => null,
    };

    /// <summary>An RSA public key from the RSAPublicKey of PKCS#1 in DER.</summary>
    public static LocalPublicKey RsaPublicFromPkcs1(byte[] der)
    {
        try
        {
            Der.Node top = Der.Parse(der);
            List<Der.Node> parts = top.Children();
            if (top.Tag != Der.SequenceTag || parts.Count != 2)
            {
                throw Failed("not an RSAPublicKey");
            }
            return new RsaPublicKey(parts[0].AsInteger(), parts[1].AsInteger());
        }
        catch (ArgumentException e)
        {
            throw Failed(e);
        }
    }

    /// <summary>A public key from its SubjectPublicKeyInfo in DER.</summary>
    public static LocalPublicKey PublicKeyFromDer(byte[] der)
    {
        try
        {
            Der.Node spki = Der.Parse(der);
            List<Der.Node> parts = spki.Children();
            if (parts.Count == 2 && parts[0].Tag == Der.SequenceTag)
            {
                List<Der.Node> algorithm = parts[0].Children();
                string oid = algorithm[0].AsOid();
                if (oid == Ec.EcPublicKeyOid)
                {
                    Ec.Curve? curve = algorithm.Count > 1 && algorithm[1].Tag == Der.OidTag
                        ? Ec.Curve.OfOid(algorithm[1].AsOid()) : null;
                    if (curve is null)
                    {
                        throw Failed("an EC key on a curve this suite does not know");
                    }
                    return Ec.PublicKeyFromPoint(curve, parts[1].Bits());
                }
                if (oid is RsaEncryptionOid or RsaPssOid)
                {
                    List<Der.Node> rsaParts = parts[1].Inner().Children();
                    return new RsaPublicKey(rsaParts[0].AsInteger(), rsaParts[1].AsInteger());
                }
                if (oid == DsaOid)
                {
                    List<Der.Node> p = algorithm[1].Children();
                    BigInteger y = parts[1].Inner().AsInteger();
                    return new DsaPublicKey(p[0].AsInteger(), p[1].AsInteger(), p[2].AsInteger(), y);
                }
                string? name = AlgorithmOf(oid);
                if (name is null)
                {
                    throw Failed($"a public key of the algorithm {oid}");
                }
                return new EncodedPublicKey(name, parts[1].Bits(), der);
            }
            throw Failed("not a SubjectPublicKeyInfo");
        }
        catch (Fail)
        {
            throw;
        }
        catch (Exception e) when (e is ArgumentException or ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
            throw Failed(e);
        }
    }

    /// <summary>
    /// A private key from DER, read as its Key Format Type says: PKCS#8,
    /// PKCS#1 or ECPrivateKey (SEC 1). With any other format, whichever of
    /// those it is, or the form OpenSSL has for DSA.
    /// </summary>
    public static LocalPrivateKey PrivateKeyFromDer(byte[] der, uint format)
    {
        bool any = format != KeyFormatType.Pkcs8 && format != KeyFormatType.Pkcs1
            && format != KeyFormatType.ECPrivateKey;
        try
        {
            Der.Node top = Der.Parse(der);
            List<Der.Node> parts = top.Children();
            if ((any || format == KeyFormatType.Pkcs8) && parts.Count >= 3 && parts[1].Tag == Der.SequenceTag
                && parts[2].Tag == Der.OctetStringTag)
            {
                List<Der.Node> algorithm = parts[1].Children();
                string oid = algorithm[0].AsOid();
                if (oid == Ec.EcPublicKeyOid)
                {
                    Ec.Curve? curve = algorithm.Count > 1 && algorithm[1].Tag == Der.OidTag
                        ? Ec.Curve.OfOid(algorithm[1].AsOid()) : null;
                    return Sec1(parts[2].Inner(), curve);
                }
                if (oid is RsaEncryptionOid or RsaPssOid)
                {
                    return ReadRsaPkcs1(parts[2].Inner().Children());
                }
                if (oid == DsaOid)
                {
                    List<Der.Node> p = algorithm[1].Children();
                    BigInteger x = parts[2].Inner().AsInteger();
                    return new DsaPrivateKey(p[0].AsInteger(), p[1].AsInteger(), p[2].AsInteger(), x);
                }
                string? name = AlgorithmOf(oid);
                if (name is null)
                {
                    throw Failed($"a private key of the algorithm {oid}");
                }
                return new EncodedPrivateKey(name, der);
            }
            if ((any || format == KeyFormatType.Pkcs1) && parts.Count == 9 && parts[0].Tag == Der.IntegerTag)
            {
                return ReadRsaPkcs1(parts);
            }
            if (any && parts.Count == 6 && parts[0].Tag == Der.IntegerTag)
            {
                return new DsaPrivateKey(parts[1].AsInteger(), parts[2].AsInteger(), parts[3].AsInteger(),
                    parts[5].AsInteger());
            }
            if ((any || format == KeyFormatType.ECPrivateKey) && parts.Count >= 2
                && parts[1].Tag == Der.OctetStringTag)
            {
                return Sec1(top, null);
            }
            throw Failed("not a private key DER this suite reads");
        }
        catch (Fail)
        {
            throw;
        }
        catch (Exception e) when (e is ArgumentException or ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
            throw Failed(e);
        }
    }

    private static RsaPrivateKey ReadRsaPkcs1(List<Der.Node> parts)
    {
        if (parts.Count != 9)
        {
            throw Failed("RSA PKCS#1 private key must have 9 integers");
        }
        return new RsaPrivateKey(
            parts[1].AsInteger(), parts[2].AsInteger(), parts[3].AsInteger(),
            parts[4].AsInteger(), parts[5].AsInteger(), parts[6].AsInteger(),
            parts[7].AsInteger(), parts[8].AsInteger());
    }

    private static Ec.Private Sec1(Der.Node key, Ec.Curve? curve)
    {
        List<Der.Node> parts = key.Children();
        Ec.Curve? named = curve;
        foreach (Der.Node part in parts)
        {
            if (part.Tag == 0xA0)
            {
                named = Ec.Curve.OfOid(part.Inner().AsOid());
            }
        }
        if (named is null)
        {
            throw Failed("an EC key on a curve this suite does not know");
        }
        Der.Node? point = parts.Find(part => part.Tag == 0xA1);
        return new Ec.Private(named, Big(parts[1].Octets()),
            point is null ? null : Ec.PublicKeyFromPoint(named, point.Inner().Bits()));
    }

    public static byte[] PublicKeyToDer(LocalPublicKey key) => key.GetEncoded();

    public static byte[] PrivateKeyToPkcs8(LocalPrivateKey key) => key.GetEncoded();

    public static byte[] PrivateKeyToDer(LocalPrivateKey key) => key switch
    {
        RsaPrivateKey k => k.ToPkcs1(),
        Ec.Private k => k.Sec1(true),
        DsaPrivateKey k => k.ToTraditionalDer(),
        _ => key.GetEncoded(),
    };

    public static byte[] RsaPublicToPkcs1(LocalPublicKey key)
    {
        if (key is RsaPublicKey k)
        {
            return k.ToPkcs1();
        }
        throw Failed($"not an RSA key: {key.Algorithm}");
    }

    public static LocalPublicKey PublicOf(LocalKey key) => key switch
    {
        LocalPublicKey p => p,
        Ec.Private k => k.PublicKey,
        RsaPrivateKey k => k.PublicKey,
        DsaPrivateKey k => k.PublicKey,
        _ => throw Failed($"the public key of a {key.Algorithm} key"),
    };

    public static bool PublicEquals(LocalKey a, LocalKey b) =>
        PublicOf(a).GetEncoded().AsSpan().SequenceEqual(PublicOf(b).GetEncoded());

    // ---- Signatures and RSA encryption

    public enum RsaScheme
    {
        Pkcs1,
        Pss,
    }

    private static HashAlgorithmName HashNameOf(uint hashingAlgorithm) => hashingAlgorithm switch
    {
        HashingAlgorithm.Md5 => HashAlgorithmName.MD5,
        HashingAlgorithm.Sha1 => HashAlgorithmName.SHA1,
        HashingAlgorithm.Sha256 => HashAlgorithmName.SHA256,
        HashingAlgorithm.Sha384 => HashAlgorithmName.SHA384,
        HashingAlgorithm.Sha512 => HashAlgorithmName.SHA512,
        _ => throw Failed($"no built-in HashAlgorithmName for {hashingAlgorithm}"),
    };

    private static byte[] DigestOf(uint hashingAlgorithm, byte[] data)
    {
        if (hashingAlgorithm == 0)
        {
            return data;
        }
        byte[]? digest = Hashed(hashingAlgorithm, data);
        if (digest is null)
        {
            throw Failed($"no digest {hashingAlgorithm}");
        }
        return digest;
    }

    /// <summary>
    /// Verifies a signature over <paramref name="data"/> hashed with
    /// <paramref name="hashingAlgorithm"/> (0: none, as EdDSA wants). For ECDSA the
    /// signature is DER; RSA-PSS takes any salt length.
    /// </summary>
    /// <param name="mask">The hash of the mask of RSA-PSS (0: that of the data).</param>
    public static bool Verify(LocalPublicKey key, uint hashingAlgorithm, RsaScheme? scheme, byte[] data, byte[] signature,
        uint mask = 0)
    {
        try
        {
            if (key is Ec.Public ec)
            {
                return Ec.Verify(ec, DigestOf(hashingAlgorithm, data), signature);
            }
            if (key is RsaPublicKey rsaKey)
            {
                if (scheme == RsaScheme.Pss)
                {
                    return PssVerify(rsaKey, hashingAlgorithm, mask == 0 ? hashingAlgorithm : mask, data, signature);
                }
                using RSA rsa = RSA.Create();
                rsa.ImportParameters(rsaKey.ToParameters());
                return rsa.VerifyData(data, signature, HashNameOf(hashingAlgorithm), RSASignaturePadding.Pkcs1);
            }
            if (key is DsaPublicKey dsaKey)
            {
                using DSA dsa = DSA.Create();
                dsa.ImportParameters(new DSAParameters
                {
                    P = Unsigned(dsaKey.P),
                    Q = Unsigned(dsaKey.Q),
                    G = Unsigned(dsaKey.G),
                    Y = Unsigned(dsaKey.Y),
                });
                return dsa.VerifyData(data, signature, HashNameOf(hashingAlgorithm), DSASignatureFormat.Rfc3279DerSequence);
            }
            if (key is EncodedPublicKey enc)
            {
                if (enc.Algorithm == "Ed25519")
                {
                    return Ed25519Verify(enc.RawBytes, data, signature);
                }
                if (enc.Algorithm == "Ed448")
                {
                    return Ed448Verify(enc.RawBytes, data, signature);
                }
            }
            throw Failed($"a signature with a {key.Algorithm} key");
        }
        catch (Fail)
        {
            throw;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool PssVerify(RsaPublicKey key, uint hashingAlgorithm, uint maskHash, byte[] data, byte[] signature)
    {
        byte[]? mHash = Hashed(hashingAlgorithm, data);
        if (mHash is null)
        {
            throw Failed("an RSA-PSS signature needs a known digest");
        }
        int hLen = mHash.Length;
        BigInteger s = Big(signature);
        // As many bytes as the modulus has, zeros in front included.
        if (signature.Length != (key.Modulus.GetBitLength() + 7) / 8 || s >= key.Modulus)
        {
            return false;
        }
        int modBits = (int)key.Modulus.GetBitLength();
        int emBits = modBits - 1;
        int emLen = (emBits + 7) / 8;
        byte[] em = Ec.Fixed(BigInteger.ModPow(s, key.PublicExponent, key.Modulus), emLen);
        if (emLen < hLen + 2 || em[emLen - 1] != 0xBC)
        {
            return false;
        }
        byte[] maskedDb = em[..(emLen - hLen - 1)];
        byte[] h = em[(emLen - hLen - 1)..(emLen - 1)];
        int topBits = 8 * emLen - emBits;
        if ((maskedDb[0] & (0xFF << (8 - topBits)) & 0xFF) != 0)
        {
            return false;
        }
        byte[] mask = Mgf1(maskHash, h, maskedDb.Length);
        byte[] db = (byte[])maskedDb.Clone();
        Xor(db, mask);
        db[0] &= (byte)(0xFF >> topBits);
        int i = 0;
        while (i < db.Length && db[i] == 0)
        {
            i++;
        }
        if (i == db.Length || db[i] != 1)
        {
            return false;
        }
        byte[] salt = db[(i + 1)..];
        byte[] mPrime = new byte[8 + mHash.Length + salt.Length];
        Buffer.BlockCopy(mHash, 0, mPrime, 8, mHash.Length);
        Buffer.BlockCopy(salt, 0, mPrime, 8 + mHash.Length, salt.Length);
        byte[] hPrime = Hashed(hashingAlgorithm, mPrime)!;
        return CryptographicOperations.FixedTimeEquals(hPrime, h);
    }

    private static byte[] Mgf1(uint hashingAlgorithm, byte[] seed, int length)
    {
        byte[] output = new byte[length];
        byte[] buf = new byte[seed.Length + 4];
        Buffer.BlockCopy(seed, 0, buf, 0, seed.Length);
        int done = 0;
        for (int counter = 0; done < length; counter++)
        {
            BinaryPrimitives.WriteInt32BigEndian(buf.AsSpan(seed.Length), counter);
            byte[] block = Hashed(hashingAlgorithm, buf)!;
            int take = Math.Min(block.Length, length - done);
            Buffer.BlockCopy(block, 0, output, done, take);
            done += take;
        }
        return output;
    }

    // .NET has OAEP and PSS only with the hash of the data in the mask too: with another they are
    // made here, with the numbers of the key. For the keys of a run, which are thrown away:
    // BigInteger.ModPow takes a time that depends on the key.

    /// <summary>EMSA-PSS-ENCODE of RFC 8017, 9.1.1, with a salt as long as the digest, and RSASP1.</summary>
    private static byte[] PssSign(RsaPrivateKey key, uint hashingAlgorithm, uint maskHash, byte[] data)
    {
        byte[] digest = DigestOf(hashingAlgorithm, data);
        byte[] salt = RandomNumberGenerator.GetBytes(digest.Length);
        byte[] h = DigestOf(hashingAlgorithm, [.. new byte[8], .. digest, .. salt]);
        int bits = (int)key.Modulus.GetBitLength() - 1;
        byte[] db = new byte[(bits + 7) / 8 - h.Length - 1];
        db[^(salt.Length + 1)] = 1;
        salt.CopyTo(db, db.Length - salt.Length);
        Xor(db, Mgf1(maskHash, h, db.Length));
        db[0] &= (byte)(0xFF >> (8 * ((bits + 7) / 8) - bits));
        return RsaPower([.. db, .. h, 0xBC], key.PrivateExponent, key.Modulus);
    }

    /// <summary>RSAES-OAEP-ENCRYPT of RFC 8017, 7.1.1, without a label.</summary>
    private static byte[] OaepEncrypt(RsaPublicKey key, uint hashingAlgorithm, uint maskHash, byte[] data)
    {
        byte[] label = DigestOf(hashingAlgorithm, []);
        byte[] db = new byte[ModulusBytes(key.Modulus) - label.Length - 1];
        label.CopyTo(db, 0);
        db[^(data.Length + 1)] = 1;
        data.CopyTo(db, db.Length - data.Length);
        byte[] seed = RandomNumberGenerator.GetBytes(label.Length);
        Xor(db, Mgf1(maskHash, seed, db.Length));
        Xor(seed, Mgf1(maskHash, db, seed.Length));
        return RsaPower([0, .. seed, .. db], key.PublicExponent, key.Modulus);
    }

    /// <summary>RSAES-OAEP-DECRYPT of RFC 8017, 7.1.2, without a label.</summary>
    private static byte[] OaepDecrypt(RsaPrivateKey key, uint hashingAlgorithm, uint maskHash, byte[] ciphertext)
    {
        byte[] label = DigestOf(hashingAlgorithm, []);
        byte[] message = RsaPower(ciphertext, key.PrivateExponent, key.Modulus);
        byte[] seed = message[1..(1 + label.Length)];
        byte[] db = message[(1 + label.Length)..];
        Xor(seed, Mgf1(maskHash, db, seed.Length));
        Xor(db, Mgf1(maskHash, seed, db.Length));
        int start = Array.FindIndex(db, label.Length, one => one != 0);
        if (message[0] != 0 || !db.AsSpan().StartsWith(label) || start < 0 || db[start] != 1)
        {
            throw Failed("the OAEP padding is not right");
        }
        return db[(start + 1)..];
    }

    private static int ModulusBytes(BigInteger modulus) => (int)((modulus.GetBitLength() + 7) / 8);

    private static byte[] RsaPower(byte[] number, BigInteger exponent, BigInteger modulus) =>
        Ec.Fixed(BigInteger.ModPow(Big(number), exponent, modulus), ModulusBytes(modulus));

    // ---- Ed25519 and Ed448 verification (RFC 8032)

    private static readonly BigInteger Ed25519P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger Ed25519L = (BigInteger.One << 252)
        + BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);
    private static readonly BigInteger Ed25519D = Ec.Mod(-121665 * Ec.ModInverse(121666, Ed25519P), Ed25519P);
    private static readonly BigInteger Ed25519By = Ec.Mod(4 * Ec.ModInverse(5, Ed25519P), Ed25519P);
    private static readonly BigInteger Ed25519Bx = Ed25519RecoverX(Ed25519By, false)!.Value;

    private static BigInteger? Ed25519RecoverX(BigInteger y, bool sign)
    {
        if (y >= Ed25519P)
        {
            return null;
        }
        BigInteger y2 = Ec.Mod(y * y, Ed25519P);
        BigInteger x2 = Ec.Mod((y2 - 1) * Ec.ModInverse(Ec.Mod(Ed25519D * y2 + 1, Ed25519P), Ed25519P), Ed25519P);
        if (x2.IsZero)
        {
            return sign ? null : BigInteger.Zero;
        }
        BigInteger x = BigInteger.ModPow(x2, (Ed25519P + 3) >> 3, Ed25519P);
        if (Ec.Mod(x * x - x2, Ed25519P) != BigInteger.Zero)
        {
            x = Ec.Mod(x * BigInteger.ModPow(2, (Ed25519P - 1) >> 2, Ed25519P), Ed25519P);
        }
        if (Ec.Mod(x * x - x2, Ed25519P) != BigInteger.Zero)
        {
            return null;
        }
        if ((x.IsEven ? 0 : 1) != (sign ? 1 : 0))
        {
            x = Ed25519P - x;
        }
        return x;
    }

    private static (BigInteger X, BigInteger Y)? Ed25519Decode(byte[] bytes)
    {
        if (bytes.Length != 32)
        {
            return null;
        }
        byte[] copy = (byte[])bytes.Clone();
        bool sign = (copy[31] & 0x80) != 0;
        copy[31] &= 0x7F;
        var y = new BigInteger(copy, isUnsigned: true, isBigEndian: false);
        BigInteger? x = Ed25519RecoverX(y, sign);
        return x is null ? null : (x.Value, y);
    }

    private static (BigInteger X, BigInteger Y) Ed25519Add((BigInteger X, BigInteger Y) p1, (BigInteger X, BigInteger Y) p2)
    {
        BigInteger dxy = Ec.Mod(Ed25519D * p1.X * p2.X * p1.Y * p2.Y, Ed25519P);
        BigInteger x3 = Ec.Mod((p1.X * p2.Y + p2.X * p1.Y) * Ec.ModInverse(Ec.Mod(1 + dxy, Ed25519P), Ed25519P), Ed25519P);
        BigInteger y3 = Ec.Mod((p1.Y * p2.Y + p1.X * p2.X) * Ec.ModInverse(Ec.Mod(1 - dxy, Ed25519P), Ed25519P), Ed25519P);
        return (x3, y3);
    }

    private static (BigInteger X, BigInteger Y) Ed25519Mul(BigInteger k, (BigInteger X, BigInteger Y) p)
    {
        var acc = (BigInteger.Zero, BigInteger.One);
        var cur = p;
        while (k.Sign > 0)
        {
            if (!k.IsEven)
            {
                acc = Ed25519Add(acc, cur);
            }
            cur = Ed25519Add(cur, cur);
            k >>= 1;
        }
        return acc;
    }

    private static bool Ed25519Verify(byte[] publicKey, byte[] message, byte[] signature)
    {
        if (publicKey.Length != 32 || signature.Length != 64)
        {
            return false;
        }
        var aPoint = Ed25519Decode(publicKey);
        var rPoint = Ed25519Decode(signature[..32]);
        if (aPoint is null || rPoint is null)
        {
            return false;
        }
        var s = new BigInteger(signature[32..64], isUnsigned: true, isBigEndian: false);
        if (s >= Ed25519L)
        {
            return false;
        }
        byte[] hashInput = new byte[64 + message.Length];
        Buffer.BlockCopy(signature, 0, hashInput, 0, 32);
        Buffer.BlockCopy(publicKey, 0, hashInput, 32, 32);
        Buffer.BlockCopy(message, 0, hashInput, 64, message.Length);
        var h = Ec.Mod(new BigInteger(SHA512.HashData(hashInput), isUnsigned: true, isBigEndian: false), Ed25519L);
        var left = Ed25519Mul(s, (Ed25519Bx, Ed25519By));
        var right = Ed25519Add(rPoint.Value, Ed25519Mul(h, aPoint.Value));
        return left == right;
    }

    private static readonly BigInteger Ed448P = (BigInteger.One << 448) - (BigInteger.One << 224) - 1;
    private static readonly BigInteger Ed448L = (BigInteger.One << 446)
        - BigInteger.Parse("08335DC163BB124B65129C96FDE933D8D723A70AADC873D6D54A7BB0D", NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
    private static readonly BigInteger Ed448D = Ed448P - 39081;
    private static readonly BigInteger Ed448Bx = BigInteger.Parse(
        "04F1970C66BED0DED221D15A622BF36DA9E146570470F1767EA6DE324A3D3A46412AE1AF72AB66511433B80E18B00938E2626A82BC70CC05E",
        NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
    private static readonly BigInteger Ed448By = BigInteger.Parse(
        "0693F46716EB6BC248876203756C9C7624BEA73736CA3984087789C1E05A0C2D73AD3FF1CE67C39C4FDBD132C4ED7C8AD9808795BF230FA14",
        NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);

    private static (BigInteger X, BigInteger Y)? Ed448Decode(byte[] bytes)
    {
        if (bytes.Length != 57)
        {
            return null;
        }
        byte[] copy = (byte[])bytes.Clone();
        bool sign = (copy[56] & 0x80) != 0;
        if ((copy[56] & 0x7F) != 0)
        {
            return null;
        }
        copy[56] = 0;
        var y = new BigInteger(copy, isUnsigned: true, isBigEndian: false);
        if (y >= Ed448P)
        {
            return null;
        }
        BigInteger y2 = Ec.Mod(y * y, Ed448P);
        BigInteger num = Ec.Mod(y2 - 1, Ed448P);
        BigInteger den = Ec.Mod(Ed448D * y2 - 1, Ed448P);
        BigInteger x2 = Ec.Mod(num * Ec.ModInverse(den, Ed448P), Ed448P);
        if (x2.IsZero)
        {
            return sign ? null : (BigInteger.Zero, y);
        }
        BigInteger x = BigInteger.ModPow(x2, (Ed448P + 1) >> 2, Ed448P);
        if (Ec.Mod(x * x - x2, Ed448P) != BigInteger.Zero)
        {
            return null;
        }
        if ((x.IsEven ? 0 : 1) != (sign ? 1 : 0))
        {
            x = Ed448P - x;
        }
        return (x, y);
    }

    private static (BigInteger X, BigInteger Y) Ed448Add((BigInteger X, BigInteger Y) p1, (BigInteger X, BigInteger Y) p2)
    {
        BigInteger dxy = Ec.Mod(Ed448D * p1.X * p2.X * p1.Y * p2.Y, Ed448P);
        BigInteger x3 = Ec.Mod((p1.X * p2.Y + p2.X * p1.Y) * Ec.ModInverse(Ec.Mod(1 + dxy, Ed448P), Ed448P), Ed448P);
        BigInteger y3 = Ec.Mod((p1.Y * p2.Y - p1.X * p2.X) * Ec.ModInverse(Ec.Mod(1 - dxy, Ed448P), Ed448P), Ed448P);
        return (x3, y3);
    }

    private static (BigInteger X, BigInteger Y) Ed448Mul(BigInteger k, (BigInteger X, BigInteger Y) p)
    {
        var acc = (BigInteger.Zero, BigInteger.One);
        var cur = p;
        while (k.Sign > 0)
        {
            if (!k.IsEven)
            {
                acc = Ed448Add(acc, cur);
            }
            cur = Ed448Add(cur, cur);
            k >>= 1;
        }
        return acc;
    }

    private static bool Ed448Verify(byte[] publicKey, byte[] message, byte[] signature)
    {
        if (publicKey.Length != 57 || signature.Length != 114)
        {
            return false;
        }
        var aPoint = Ed448Decode(publicKey);
        var rPoint = Ed448Decode(signature[..57]);
        if (aPoint is null || rPoint is null)
        {
            return false;
        }
        var s = new BigInteger(signature[57..114], isUnsigned: true, isBigEndian: false);
        if (s >= Ed448L)
        {
            return false;
        }
        byte[] dom4 = "SigEd448\0\0"u8.ToArray();
        byte[] hashInput = new byte[dom4.Length + 114 + message.Length];
        Buffer.BlockCopy(dom4, 0, hashInput, 0, dom4.Length);
        Buffer.BlockCopy(signature, 0, hashInput, dom4.Length, 57);
        Buffer.BlockCopy(publicKey, 0, hashInput, dom4.Length + 57, 57);
        Buffer.BlockCopy(message, 0, hashInput, dom4.Length + 114, message.Length);
        byte[] digest = KeccakSponge(hashInput, 136, 0x1F, 114);
        var h = Ec.Mod(new BigInteger(digest, isUnsigned: true, isBigEndian: false), Ed448L);
        var left = Ed448Mul(s, (Ed448Bx, Ed448By));
        var right = Ed448Add(rPoint.Value, Ed448Mul(h, aPoint.Value));
        return left == right;
    }

    /// <summary>Signs <paramref name="data"/> hashed with <paramref name="hashingAlgorithm"/> (0: none).</summary>
    /// <param name="mask">The hash of the mask of RSA-PSS (0: that of the data).</param>
    public static byte[] Sign(LocalPrivateKey key, uint hashingAlgorithm, RsaScheme? scheme, byte[] data, uint mask = 0)
    {
        try
        {
            if (key is Ec.Private ec)
            {
                return Ec.Sign(ec, DigestOf(hashingAlgorithm, data));
            }
            if (key is RsaPrivateKey rsaKey)
            {
                if (mask != 0 && mask != hashingAlgorithm)
                {
                    return PssSign(rsaKey, hashingAlgorithm, mask, data);
                }
                using RSA rsa = RSA.Create();
                rsa.ImportParameters(rsaKey.ToParameters());
                RSASignaturePadding pad = scheme == RsaScheme.Pss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
                return rsa.SignData(data, HashNameOf(hashingAlgorithm), pad);
            }
            if (key is DsaPrivateKey dsaKey)
            {
                using DSA dsa = DSA.Create();
                dsa.ImportParameters(new DSAParameters
                {
                    P = Unsigned(dsaKey.P),
                    Q = Unsigned(dsaKey.Q),
                    G = Unsigned(dsaKey.G),
                    Y = Unsigned(dsaKey.PublicKey.Y),
                    X = Unsigned(dsaKey.X),
                });
                return dsa.SignData(data, HashNameOf(hashingAlgorithm), DSASignatureFormat.Rfc3279DerSequence);
            }
            throw Failed($"a signature with a {key.Algorithm} key");
        }
        catch (Fail)
        {
            throw;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw Failed(e);
        }
    }

    private static RSAEncryptionPadding RsaEncryptionPaddingOf(uint hashingAlgorithm) => hashingAlgorithm switch
    {
        0 => RSAEncryptionPadding.Pkcs1,
        HashingAlgorithm.Sha1 => RSAEncryptionPadding.OaepSHA1,
        HashingAlgorithm.Sha256 => RSAEncryptionPadding.OaepSHA256,
        HashingAlgorithm.Sha384 => RSAEncryptionPadding.OaepSHA384,
        HashingAlgorithm.Sha512 => RSAEncryptionPadding.OaepSHA512,
        _ => throw Failed("OAEP with a digest this runtime does not have"),
    };

    /// <summary>RSA encryption with OAEP or, with <paramref name="hashingAlgorithm"/> 0, PKCS#1 v1.5.</summary>
    /// <param name="mask">The hash of the mask of OAEP (0: that of the data).</param>
    public static byte[] RsaEncrypt(LocalPublicKey key, uint hashingAlgorithm, byte[] data, uint mask = 0)
    {
        if (key is not RsaPublicKey rsaKey)
        {
            throw Failed($"not an RSA key: {key.Algorithm}");
        }
        try
        {
            if (mask != 0 && mask != hashingAlgorithm)
            {
                return OaepEncrypt(rsaKey, hashingAlgorithm, mask, data);
            }
            using RSA rsa = RSA.Create();
            rsa.ImportParameters(rsaKey.ToParameters());
            return rsa.Encrypt(data, RsaEncryptionPaddingOf(hashingAlgorithm));
        }
        catch (CryptographicException e)
        {
            throw Failed(e);
        }
    }

    /// <summary>What <see cref="RsaEncrypt"/> encrypted.</summary>
    public static byte[] RsaDecrypt(LocalPrivateKey key, uint hashingAlgorithm, byte[] data, uint mask = 0)
    {
        if (key is not RsaPrivateKey rsaKey)
        {
            throw Failed($"not an RSA key: {key.Algorithm}");
        }
        try
        {
            if (mask != 0 && mask != hashingAlgorithm)
            {
                return OaepDecrypt(rsaKey, hashingAlgorithm, mask, data);
            }
            using RSA rsa = RSA.Create();
            rsa.ImportParameters(rsaKey.ToParameters());
            return rsa.Decrypt(data, RsaEncryptionPaddingOf(hashingAlgorithm));
        }
        catch (CryptographicException e)
        {
            throw Failed(e);
        }
    }

    // ---- Certificates

    internal static byte[] SubjectDer(string commonName) => Der.Sequence(
        Der.Set(Der.Sequence(Der.Oid("2.5.4.6"), Der.Printable("ES"))),
        Der.Set(Der.Sequence(Der.Oid("2.5.4.10"), Der.Utf8("KMIPKit interoperability"))),
        Der.Set(Der.Sequence(Der.Oid("2.5.4.3"), Der.Utf8(commonName))));

    private static (byte[] Algorithm, byte[] Signature) SignSha256(LocalPrivateKey key, byte[] tbs)
    {
        byte[] algorithm;
        if (key is Ec.Private)
        {
            algorithm = Der.Sequence(Der.Oid("1.2.840.10045.4.3.2"));
        }
        else if (key is RsaPrivateKey)
        {
            algorithm = Der.Sequence(Der.Oid("1.2.840.113549.1.1.11"), Der.NullValue());
        }
        else if (key is DsaPrivateKey)
        {
            algorithm = Der.Sequence(Der.Oid("2.16.840.1.101.3.4.3.2"));
        }
        else
        {
            throw Failed($"a certificate signed with a {key.Algorithm} key and SHA-256");
        }
        return (algorithm, Sign(key, HashingAlgorithm.Sha256, RsaScheme.Pkcs1, tbs));
    }

    /// <summary>A self-signed X.509 v3 certificate for <paramref name="key"/>, DER encoded.</summary>
    public static byte[] Certificate(LocalKeyPair key, string commonName)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        byte[] name = SubjectDer(commonName);
        var (alg, _) = SignSha256(key.Private, Array.Empty<byte>());
        byte[] tbs = Der.Sequence(Der.Explicit(0, Der.Integer(2)), Der.Integer(0x12345678), alg, name,
            Der.Sequence(Der.UtcTime(now), Der.UtcTime(now.AddDays(30))), name, key.Public.GetEncoded());
        var (signedAlg, sig) = SignSha256(key.Private, tbs);
        return Der.Sequence(tbs, signedAlg, Der.BitString(sig));
    }

    /// <summary>
    /// A certificate of this machine alone (127.0.0.1) and its key, in PEM: its own
    /// authority, for a server and a client that this program starts.
    /// </summary>
    public static (string Certificate, string Key) OfThisMachine()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(new X500DistinguishedName(SubjectDer("127.0.0.1")), key,
            HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        var address = new SubjectAlternativeNameBuilder();
        address.AddIpAddress(System.Net.IPAddress.Loopback);
        request.CertificateExtensions.Add(address.Build());
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 made = request.CreateSelfSigned(now, now.AddDays(1));
        return (made.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());
    }

    /// <summary>A new key that signs, and its public key, in PEM. .NET has no Ed25519: it is ECDSA.</summary>
    public static (string Private, string Public) SigningPem()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (key.ExportPkcs8PrivateKeyPem(), key.ExportSubjectPublicKeyInfoPem());
    }

    /// <summary>A PKCS#10 certificate request for <paramref name="key"/>, DER encoded.</summary>
    public static byte[] CertificateRequest(LocalKeyPair key, string commonName)
    {
        byte[] info = Der.Sequence(Der.Integer(0), SubjectDer(commonName), key.Public.GetEncoded(),
            Der.Tlv(0xA0));
        var (signedAlg, sig) = SignSha256(key.Private, info);
        return Der.Sequence(info, signedAlg, Der.BitString(sig));
    }

    /// <summary>A PKCS#12 archive with <paramref name="key"/> and a self-signed certificate for it.</summary>
    public static byte[] Pkcs12(LocalKeyPair key, string password)
    {
        try
        {
            byte[] certDer = Certificate(key, "kmipkit-interop-pkcs12");
            using var cert = X509CertificateLoader.LoadCertificate(certDer);
            if (key.Private is Ec.Private ec)
            {
                ECCurve namedCurve = ReferenceEquals(ec.Curve, Ec.Curve.P256) ? ECCurve.NamedCurves.nistP256
                    : ReferenceEquals(ec.Curve, Ec.Curve.P384) ? ECCurve.NamedCurves.nistP384
                    : ReferenceEquals(ec.Curve, Ec.Curve.P521) ? ECCurve.NamedCurves.nistP521
                    : throw Failed($"PKCS#12 not supported for curve {ec.Curve}");
                int len = ec.Curve.FieldBytes;
                using ECDsa ecdsa = ECDsa.Create(new ECParameters
                {
                    Curve = namedCurve,
                    D = Ec.Fixed(ec.D, len),
                    Q = new ECPoint
                    {
                        X = Ec.Fixed(ec.PublicKey.X, len),
                        Y = Ec.Fixed(ec.PublicKey.Y, len),
                    },
                });
                using X509Certificate2 withKey = cert.CopyWithPrivateKey(ecdsa);
                return withKey.Export(X509ContentType.Pkcs12, password);
            }
            if (key.Private is RsaPrivateKey rsaKey)
            {
                using RSA rsa = RSA.Create();
                rsa.ImportParameters(rsaKey.ToParameters());
                using X509Certificate2 withKey = cert.CopyWithPrivateKey(rsa);
                return withKey.Export(X509ContentType.Pkcs12, password);
            }
            throw Failed($"PKCS#12 not supported for {key.Private.Algorithm}");
        }
        catch (Fail)
        {
            throw;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw Failed(e);
        }
    }

    /// <summary>The certificate of an archive <see cref="Pkcs12"/> made, in DER.</summary>
    public static byte[] Pkcs12Certificate(byte[] archive, string password)
    {
        try
        {
            using var certificate = X509CertificateLoader.LoadPkcs12(archive, password);
            return certificate.RawData;
        }
        catch (CryptographicException e)
        {
            throw Failed(e);
        }
    }

    /// <summary>A certificate read from DER: what the checks look at.</summary>
    public sealed record X509(byte[] Der, List<(string Name, string Value)> SubjectEntries,
        List<(string Name, string Value)> IssuerEntries, LocalPublicKey PublicKey);

    private static string AttributeName(string oid) => oid switch
    {
        "2.5.4.3" => "commonName",
        "2.5.4.4" => "surname",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "countryName",
        "2.5.4.7" => "localityName",
        "2.5.4.8" => "stateOrProvinceName",
        "2.5.4.9" => "streetAddress",
        "2.5.4.10" => "organizationName",
        "2.5.4.11" => "organizationalUnitName",
        "2.5.4.12" => "title",
        "2.5.4.42" => "givenName",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "0.9.2342.19200300.100.1.25" => "domainComponent",
        "0.9.2342.19200300.100.1.1" => "userId",
        _ => oid,
    };

    /// <summary>A certificate from DER; fails if it is not one.</summary>
    public static X509 X509FromDer(byte[] der)
    {
        try
        {
            List<Der.Node> tbs = Der.Parse(der).Children()[0].Children();
            int at = tbs[0].Tag == 0xA0 ? 1 : 0;
            return new X509((byte[])der.Clone(), EntriesOf(tbs[at + 4]), EntriesOf(tbs[at + 2]),
                PublicKeyFromDer(tbs[at + 5].Encoded));
        }
        catch (Fail)
        {
            throw;
        }
        catch (Exception e) when (e is ArgumentException or ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
            throw Failed(e);
        }
    }

    /// <summary>Whether <paramref name="issued"/> is signed by the key of <paramref name="issuer"/>.</summary>
    public static bool VerifyCertificateSignature(X509 issued, X509 issuer)
    {
        try
        {
            List<Der.Node> parts = Der.Parse(issued.Der).Children();
            byte[] tbs = parts[0].Encoded;
            string algOid = parts[1].Children()[0].AsOid();
            byte[] sig = parts[2].Bits();
            (uint hash, RsaScheme? scheme) = algOid switch
            {
                "1.2.840.113549.1.1.5" => (HashingAlgorithm.Sha1, (RsaScheme?)RsaScheme.Pkcs1),
                "1.2.840.113549.1.1.11" => (HashingAlgorithm.Sha256, (RsaScheme?)RsaScheme.Pkcs1),
                "1.2.840.113549.1.1.12" => (HashingAlgorithm.Sha384, (RsaScheme?)RsaScheme.Pkcs1),
                "1.2.840.113549.1.1.13" => (HashingAlgorithm.Sha512, (RsaScheme?)RsaScheme.Pkcs1),
                "1.2.840.113549.1.1.10" => (HashingAlgorithm.Sha256, (RsaScheme?)RsaScheme.Pss),
                "1.2.840.10045.4.1" => (HashingAlgorithm.Sha1, null),
                "1.2.840.10045.4.3.2" => (HashingAlgorithm.Sha256, null),
                "1.2.840.10045.4.3.3" => (HashingAlgorithm.Sha384, null),
                "1.2.840.10045.4.3.4" => (HashingAlgorithm.Sha512, null),
                "1.2.840.10040.4.3" => (HashingAlgorithm.Sha1, null),
                "2.16.840.1.101.3.4.3.2" => (HashingAlgorithm.Sha256, null),
                Ed25519Oid or Ed448Oid => (0u, null),
                _ => throw Failed($"unknown certificate signature algorithm {algOid}"),
            };
            return Verify(issuer.PublicKey, hash, scheme, tbs, sig);
        }
        catch (Fail)
        {
            throw;
        }
        catch (Exception e)
        {
            throw Failed(e);
        }
    }

    private static List<(string Name, string Value)> EntriesOf(Der.Node name)
    {
        var entries = new List<(string Name, string Value)>();
        foreach (Der.Node rdn in name.Children())
        {
            foreach (Der.Node attribute in rdn.Children())
            {
                List<Der.Node> pair = attribute.Children();
                entries.Add((AttributeName(pair[0].AsOid()), pair[1].Text()));
            }
        }
        return entries;
    }

    public static string Subject(X509 certificate) => Printed(certificate.SubjectEntries);

    public static string Issuer(X509 certificate) => Printed(certificate.IssuerEntries);

    private static string Printed(List<(string Name, string Value)> name)
    {
        var parts = new List<string>(name.Count);
        foreach (var (k, v) in name)
        {
            parts.Add($"{k} = \"{v}\"");
        }
        return "[" + string.Join(", ", parts) + "]";
    }
}
