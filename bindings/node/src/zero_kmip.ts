// Level-1 Zero-KMIP cryptographic presets and PQC selectors backed by the C ABI core.

import {
  CryptographicAlgorithm,
  HashingAlgorithm,
  KemAlgorithm,
} from './constants.ts';
import { keepingNow } from './convert.ts';
import { attempt } from './errors.ts';
import { Item } from './item.ts';
import { lib } from './native.ts';

function takeParams(call: (out: ReturnType<typeof Object>, err: ReturnType<typeof Object>) => number): Item {
  return keepingNow((keep) => {
    const out = keep.cell('p');
    attempt(keep, (error) => call(out.address, error));
    return Item.own(out.get('value')!);
  });
}

/** Level-1 cryptographic parameter presets (Roadmap section 1.1). */
export const CryptoPresets = {
  aesGcm(): Item {
    return takeParams((out, err) => lib().kmip_params_aes_gcm(out, err));
  },
  aesGcmForDecrypt(): Item {
    return takeParams((out, err) => lib().kmip_params_aes_gcm_for_decrypt(out, err));
  },
  aesCcm(ivBits: number, tagBytes: number): Item {
    return takeParams((out, err) => lib().kmip_params_aes_ccm(ivBits, tagBytes, out, err));
  },
  aesCbcPkcs5(forEncrypt = true): Item {
    return takeParams((out, err) => lib().kmip_params_aes_cbc_pkcs5(forEncrypt, out, err));
  },
  aesCtr(counterLength: number, initialCounterValue: number): Item {
    return takeParams((out, err) =>
      lib().kmip_params_aes_ctr(counterLength, initialCounterValue, out, err),
    );
  },
  aesXts(): Item {
    return takeParams((out, err) => lib().kmip_params_aes_xts(out, err));
  },
  aesKw(padded = false): Item {
    return takeParams((out, err) => lib().kmip_params_aes_kw(padded, out, err));
  },
  chacha20Poly1305(randomIv = true): Item {
    return takeParams((out, err) => lib().kmip_params_chacha20_poly1305(randomIv, out, err));
  },
  rsaOaep(hashingAlgorithm: number = HashingAlgorithm.SHA_256): Item {
    return takeParams((out, err) => lib().kmip_params_rsa_oaep(hashingAlgorithm, out, err));
  },
  rsaPss(hashingAlgorithm: number = HashingAlgorithm.SHA_256, saltLength = 32): Item {
    return takeParams((out, err) =>
      lib().kmip_params_rsa_pss(hashingAlgorithm, saltLength, out, err),
    );
  },
  rsaPkcs1V15(hashingAlgorithm: number = HashingAlgorithm.SHA_256): Item {
    return takeParams((out, err) => lib().kmip_params_rsa_pkcs1_v15(hashingAlgorithm, out, err));
  },
  ecdsa(hashingAlgorithm: number = HashingAlgorithm.SHA_256): Item {
    return takeParams((out, err) => lib().kmip_params_ecdsa(hashingAlgorithm, out, err));
  },
  ed25519(): Item {
    return takeParams((out, err) => lib().kmip_params_eddsa(false, out, err));
  },
  ed448(): Item {
    return takeParams((out, err) => lib().kmip_params_eddsa(true, out, err));
  },
  hmac(hashingAlgorithm: number = HashingAlgorithm.SHA_256): Item {
    return takeParams((out, err) => lib().kmip_params_hmac(hashingAlgorithm, out, err));
  },
  cmac(cipher: number = CryptographicAlgorithm.AES): Item {
    return takeParams((out, err) => lib().kmip_params_cmac(cipher, out, err));
  },
  mlKem(): Item {
    return takeParams((out, err) => lib().kmip_params_kem(KemAlgorithm.MLKEM, out, err));
  },
  dhKem(): Item {
    return takeParams((out, err) => lib().kmip_params_kem(KemAlgorithm.DHKEM, out, err));
  },
  rsaSve(): Item {
    return takeParams((out, err) => lib().kmip_params_kem(KemAlgorithm.RSASVE, out, err));
  },
} as const;

/** Resolves any of the 24 FIPS 205 SLH-DSA parameter sets in KMIP 3.0. */
export function slhDsaAlgorithm(options: {
  shake?: boolean;
  category?: 1 | 3 | 5;
  fast?: boolean;
  prehash?: boolean;
} = {}): number {
  return keepingNow((keep) => {
    const out = keep.cell('u');
    attempt(keep, (error) =>
      lib().kmip_slh_dsa_algorithm(
        options.shake ?? false,
        options.category ?? 3,
        options.fast ?? true,
        options.prehash ?? false,
        out.address,
        error,
      ),
    );
    return out.get('value')!;
  });
}

/** Maps NIST security category 1, 3, or 5 to ML-KEM-512, 768, or 1024. */
export function mlKemForNistCategory(category: 1 | 3 | 5): number {
  return keepingNow((keep) => {
    const out = keep.cell('u');
    attempt(keep, (error) => lib().kmip_ml_kem_for_nist_category(category, out.address, error));
    return out.get('value')!;
  });
}

/** Maps NIST security category 2, 3, or 5 to ML-DSA-44, 65, or 87. */
export function mlDsaForNistCategory(category: 2 | 3 | 5): number {
  return keepingNow((keep) => {
    const out = keep.cell('u');
    attempt(keep, (error) => lib().kmip_ml_dsa_for_nist_category(category, out.address, error));
    return out.get('value')!;
  });
}
