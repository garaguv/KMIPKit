// *Cryptographic Parameters* that are right as they come, and the post-quantum algorithms by
// their security category.
//
// Each says every field that KMIP asks of its algorithm, and those whose default in KMIP is not
// what a program expects (SHA-1 in the mask of OAEP and PSS). Any field can be changed after.
// They need no client and send nothing.

import type { CryptographicAlgorithm, HashingAlgorithm } from './constants.ts';
import { type Keep, keepingNow } from './convert.ts';
import { attempt } from './errors.ts';
import * as ffi from './ffi.ts';
import { Item } from './item.ts';
import type { Pointer } from './native.ts';
import { lib } from './native.ts';
import type { CryptographicParametersFields } from './structures.ts';
import * as types from './types.ts';
import { bytes, fields, flag, long, number } from './values.ts';

const SLH_DSA: ReadonlySet<string> = new Set(['shake', 'fast', 'preHash']);

type Made = (keep: Keep, out: Pointer, error: Pointer) => number;

/** What a function of the library gives, with the fields it says and no others. */
function made(call: Made): CryptographicParametersFields {
  return keepingNow((keep) => {
    const out = keep.cell('p');
    attempt(keep, (error) => call(keep, out.address, error));
    const all = types.cryptographicParameters.fromItem(Item.own(out.get('value')));
    return Object.fromEntries(Object.entries(all).filter(([, value]) => value !== null));
  });
}

function algorithmOf(call: Made): CryptographicAlgorithm {
  return keepingNow((keep) => {
    const out = keep.cell('u');
    attempt(keep, (error) => call(keep, out.address, error));
    return out.get('value');
  });
}

function given(keep: Keep, value: unknown, what: string): Pointer {
  const data = bytes(value, what);
  return keep.struct(ffi.kmip_bytes).set('data', keep.bytes(data)).set('len', data.length).address;
}

/** AES-GCM with an IV of 96 bits and a tag of 16 bytes. `randomIv` asks the server to make the
 * IV, which it returns with the data: true to encrypt, false to decrypt or if the program
 * gives the IV, which must never be the same twice with a key. */
export function aesGcm(randomIv: boolean): CryptographicParametersFields {
  return made((_, out, error) =>
    lib().kmip_parameters_aes_gcm(flag(randomIv, 'randomIv'), out, error),
  );
}

/** AES-CCM (NIST SP 800-38C) for data of `dataLength` bytes, with a nonce of `ivLength` bits
 * (56 to 104, in whole bytes) and a tag of `tagLength` bytes (4 to 16, even). `randomIv` as in
 * `aesGcm`. An `InvalidRequest` if a length is another, or if the data are too long for the
 * nonce: with one of 104 bits CCM takes less than 64 KiB, and with one of 96 bits, less than
 * 16 MiB. */
export function aesCcm(
  dataLength: number | bigint,
  ivLength: number,
  tagLength: number,
  randomIv: boolean,
): CryptographicParametersFields {
  return made((_, out, error) =>
    lib().kmip_parameters_aes_ccm(
      long(dataLength, 'uint64_t', 'dataLength'),
      number(ivLength, 'int32_t', 'ivLength'),
      number(tagLength, 'int32_t', 'tagLength'),
      flag(randomIv, 'randomIv'),
      out,
      error,
    ),
  );
}

/** AES-CBC with the padding of PKCS#5. `randomIv` as in `aesGcm`. CBC does not notice data that
 * somebody changed: for new data, use `aesGcm`. */
export function aesCbcPkcs5(randomIv: boolean): CryptographicParametersFields {
  return made((_, out, error) =>
    lib().kmip_parameters_aes_cbc_pkcs5(flag(randomIv, 'randomIv'), out, error),
  );
}

/** AES-CTR with a counter block of 128 bits (the *IV Length*, which KMIP requires for this
 * mode), whose last `counterLength` bits are the counter. `initialCounterValue` is where it
 * starts, or null if the IV says it: 1, with a counter of 32 bits, is RFC 3686. `randomIv` as
 * in `aesGcm`. CTR does not notice data that somebody changed, and a counter block used twice
 * with a key gives the data away. An `InvalidRequest` if the counter is not of 1 to 128 bits,
 * or cannot start there, or if the server is to make the IV and a counter of 128 bits that
 * starts at a given value leaves it nothing to choose. */
export function aesCtr(
  counterLength: number,
  initialCounterValue: number | null,
  randomIv: boolean,
): CryptographicParametersFields {
  const start = (keep: Keep) =>
    initialCounterValue === null
      ? null
      : keep.cell('i').set('value', number(initialCounterValue, 'int32_t', 'initialCounterValue'))
          .address;
  return made((keep, out, error) =>
    lib().kmip_parameters_aes_ctr(
      number(counterLength, 'int32_t', 'counterLength'),
      start(keep),
      flag(randomIv, 'randomIv'),
      out,
      error,
    ),
  );
}

/** AES Key Wrap: that of RFC 3394 (*NISTKeyWrap*), or with `withPadding` that of RFC 5649
 * (*AESKeyWrapPadding*), which takes a key of any number of bytes. For the *Key Information*
 * of a key that wraps another. */
export function aesKeyWrap(withPadding: boolean): CryptographicParametersFields {
  return made((_, out, error) =>
    lib().kmip_parameters_aes_key_wrap(flag(withPadding, 'withPadding'), out, error),
  );
}

/** ChaCha20-Poly1305 (RFC 8439) with a nonce of 96 bits and a tag of 16 bytes. `randomIv` asks
 * the server to make the nonce: only of a server that never repeats one, since 96 bits at
 * random are too few for many messages with a key. If that is not known, the program gives one
 * of its own each time, a counter for example. */
export function chacha20Poly1305(randomIv: boolean): CryptographicParametersFields {
  return made((_, out, error) =>
    lib().kmip_parameters_chacha20_poly1305(flag(randomIv, 'randomIv'), out, error),
  );
}

/** RSA-OAEP with the hash `hashingAlgorithm`, and `maskHashingAlgorithm` in its mask (MGF1).
 * Both are said, since other programs do not agree on the second: KMIP takes SHA-1 if it is
 * left out. `pSource` is the label, empty in almost every program, and then left out. An
 * `InvalidRequest` if a hash is not SHA-1 or one of SHA-2 and SHA-3, and an `InvalidArgument` if
 * it is not one of KMIP. */
export function rsaOaep(
  hashingAlgorithm: HashingAlgorithm,
  maskHashingAlgorithm: HashingAlgorithm,
  pSource: Uint8Array = new Uint8Array(),
): CryptographicParametersFields {
  return made((keep, out, error) =>
    lib().kmip_parameters_rsa_oaep(
      number(hashingAlgorithm, 'uint32_t', 'hashingAlgorithm'),
      number(maskHashingAlgorithm, 'uint32_t', 'maskHashingAlgorithm'),
      given(keep, pSource, 'pSource'),
      out,
      error,
    ),
  );
}

/** RSA-PSS with the hash `hashingAlgorithm`, the same in its mask (MGF1), and a salt of
 * `saltLength` bytes: the size of the hash (32 for SHA-256) is what most programs use. An
 * `InvalidRequest` if it is negative, or if the hash is not SHA-1 or one of SHA-2 and SHA-3, and
 * an `InvalidArgument` if the hash is not one of KMIP. */
export function rsaPss(
  hashingAlgorithm: HashingAlgorithm,
  saltLength: number,
): CryptographicParametersFields {
  return made((_, out, error) =>
    lib().kmip_parameters_rsa_pss(
      number(hashingAlgorithm, 'uint32_t', 'hashingAlgorithm'),
      number(saltLength, 'int32_t', 'saltLength'),
      out,
      error,
    ),
  );
}

/** RSA with the padding of PKCS#1 v1.5, to sign and to verify, never to encrypt. An
 * `InvalidRequest` if the hash is not SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384
 * or SHA3-512. */
export function rsaPkcs1V15(hashingAlgorithm: HashingAlgorithm): CryptographicParametersFields {
  return made((_, out, error) =>
    lib().kmip_parameters_rsa_pkcs1_v15(
      number(hashingAlgorithm, 'uint32_t', 'hashingAlgorithm'),
      out,
      error,
    ),
  );
}

/** ECDSA with the hash `hashingAlgorithm`. An `InvalidRequest` if it is not SHA-224, SHA-256,
 * SHA-384 or SHA-512, the ones this takes. */
export function ecdsa(hashingAlgorithm: HashingAlgorithm): CryptographicParametersFields {
  return made((_, out, error) =>
    lib().kmip_parameters_ecdsa(
      number(hashingAlgorithm, 'uint32_t', 'hashingAlgorithm'),
      out,
      error,
    ),
  );
}

/** HMAC with the hash `hashingAlgorithm`, for *MAC* and *MAC Verify*. An `InvalidRequest` if it
 * is not SHA-1 or one of SHA-2 and SHA-3 that KMIP has an HMAC for (224, 256, 384 and 512
 * bits). */
export function hmac(hashingAlgorithm: HashingAlgorithm): CryptographicParametersFields {
  return made((_, out, error) =>
    lib().kmip_parameters_hmac(
      number(hashingAlgorithm, 'uint32_t', 'hashingAlgorithm'),
      out,
      error,
    ),
  );
}

/** CMAC (NIST SP 800-38B) with the block cipher `algorithm`, AES or Triple DES, for *MAC* and
 * *MAC Verify*. An `InvalidRequest` if it is another. */
export function cmac(algorithm: CryptographicAlgorithm): CryptographicParametersFields {
  return made((_, out, error) =>
    lib().kmip_parameters_cmac(number(algorithm, 'uint32_t', 'algorithm'), out, error),
  );
}

/** ML-DSA (FIPS 204) of the whole message, with `algorithm` ML-DSA-44, ML-DSA-65 or ML-DSA-87
 * (`mlDsaAlgorithm` gives it by its category). `context` is a text of the program that whoever
 * verifies has to give too, of 255 bytes at most; empty is none. `deterministic` makes the
 * same signature each time for the same message; false is what FIPS 204 prefers. An
 * `InvalidRequest` if the algorithm is another, or the context is longer. KMIP 3.0. */
export function mlDsa(
  algorithm: CryptographicAlgorithm,
  context: Uint8Array = new Uint8Array(),
  deterministic = false,
): CryptographicParametersFields {
  return made((keep, out, error) =>
    lib().kmip_parameters_ml_dsa(
      number(algorithm, 'uint32_t', 'algorithm'),
      given(keep, context, 'context'),
      flag(deterministic, 'deterministic'),
      out,
      error,
    ),
  );
}

/** HashML-DSA (FIPS 204, section 5.4), which signs the hash of the message: `algorithm` is
 * Hash-ML-DSA-44-with-SHA512 or that of 65 or 87. The rest is as in `mlDsa`. A signature of
 * the one is not valid for the other. KMIP 3.0. */
export function hashMlDsa(
  algorithm: CryptographicAlgorithm,
  context: Uint8Array = new Uint8Array(),
  deterministic = false,
): CryptographicParametersFields {
  return made((keep, out, error) =>
    lib().kmip_parameters_hash_ml_dsa(
      number(algorithm, 'uint32_t', 'algorithm'),
      given(keep, context, 'context'),
      flag(deterministic, 'deterministic'),
      out,
      error,
    ),
  );
}

/** SLH-DSA (FIPS 205), of the message or of its hash as `algorithm` says, one of the 24 of KMIP
 * (`slhDsaAlgorithm` gives it by its category). The rest is as in `mlDsa`. KMIP 3.0. */
export function slhDsa(
  algorithm: CryptographicAlgorithm,
  context: Uint8Array = new Uint8Array(),
  deterministic = false,
): CryptographicParametersFields {
  return made((keep, out, error) =>
    lib().kmip_parameters_slh_dsa(
      number(algorithm, 'uint32_t', 'algorithm'),
      given(keep, context, 'context'),
      flag(deterministic, 'deterministic'),
      out,
      error,
    ),
  );
}

/** The ML-KEM (FIPS 203) of a security category of NIST: 1 is ML-KEM-512, 3 ML-KEM-768 and 5
 * ML-KEM-1024. It has no other: they are an `InvalidRequest`. KMIP 3.0. */
export function mlKemAlgorithm(category: number): CryptographicAlgorithm {
  return algorithmOf((_, out, error) =>
    lib().kmip_algorithm_ml_kem(number(category, 'int32_t', 'category'), out, error),
  );
}

/** The ML-DSA (FIPS 204) of a security category: 2 is ML-DSA-44, 3 ML-DSA-65 and 5 ML-DSA-87.
 * It has no other: they are an `InvalidRequest`. With `preHash`, the one that signs the hash
 * of the message (Hash-ML-DSA-65-with-SHA512). KMIP 3.0. */
export function mlDsaAlgorithm(category: number, preHash = false): CryptographicAlgorithm {
  return algorithmOf((_, out, error) =>
    lib().kmip_algorithm_ml_dsa(
      number(category, 'int32_t', 'category'),
      flag(preHash, 'preHash'),
      out,
      error,
    ),
  );
}

/** The SLH-DSA (FIPS 205) of a security category (1, 3 or 5: any other is an `InvalidRequest`),
 * made of SHA-2 or, with `shake`, of SHAKE. With `fast` it signs sooner and its signatures are
 * longer (SLH-DSA-SHA2-128f, and not -128s). With `preHash`, the one that signs the hash of
 * the message. KMIP 3.0. */
export function slhDsaAlgorithm(
  category: number,
  options: { shake?: boolean; fast?: boolean; preHash?: boolean } = {},
): CryptographicAlgorithm {
  const { shake, fast, preHash } = fields(options, SLH_DSA, 'options');
  return algorithmOf((_, out, error) =>
    lib().kmip_algorithm_slh_dsa(
      number(category, 'int32_t', 'category'),
      flag(shake ?? false, 'shake'),
      flag(fast ?? false, 'fast'),
      flag(preHash ?? false, 'preHash'),
      out,
      error,
    ),
  );
}
