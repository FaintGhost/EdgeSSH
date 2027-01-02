import { concat, toBufferSource, toSSHMPInt } from './utils.ts';

export const MLDSA_ED25519 = 'ssh-mldsa44-ed25519';
export const MLDSA_P384 = 'ssh-mldsa87-p384';
export type CompositeKeyType = typeof MLDSA_ED25519 | typeof MLDSA_P384;

const encoder = new TextEncoder();
const prefix = encoder.encode('CompositeAlgorithmSignatures2025');
export const compositeAlgorithms = {
  [MLDSA_ED25519]: {
    name: 'ML-DSA-44', context: encoder.encode('COMPSIG-MLDSA44-Ed25519-SHA512'),
    publicBytes: 1312, signatureBytes: 2420,
  },
  [MLDSA_P384]: {
    name: 'ML-DSA-87', context: encoder.encode('COMPSIG-MLDSA87-ECDSA-P384-SHA512'),
    publicBytes: 2592, signatureBytes: 4627,
  },
} as const;

// Workers exposes these Web Crypto operations with webcrypto_modern_algorithms.
interface ModernCrypto {
  importKey(format: 'raw-seed', seed: BufferSource, algorithm: string, extractable: boolean, usage: KeyUsage[]): Promise<CryptoKey>;
  getPublicKey(key: CryptoKey, usage: KeyUsage[]): Promise<CryptoKey>;
  exportKey(format: 'raw-public', key: CryptoKey): Promise<ArrayBuffer>;
}

export async function mlDsaFromSeed(type: CompositeKeyType, seed: Uint8Array) {
  const subtle = crypto.subtle as unknown as ModernCrypto;
  const { name } = compositeAlgorithms[type];
  if (!subtle.getPublicKey) throw new Error(`${name} is unavailable in this runtime`);
  const key = await subtle.importKey('raw-seed', toBufferSource(seed), name, false, ['sign']);
  const publicKey = await subtle.getPublicKey(key, ['verify']);
  const raw = new Uint8Array(await subtle.exportKey('raw-public', publicKey));
  return { key, raw };
}

// SSH uses an empty application context and the composite label as the ML-DSA context.
export async function compositeMessage(type: CompositeKeyType, data: Uint8Array) {
  const digest = await crypto.subtle.digest('SHA-512', toBufferSource(data));
  return toBufferSource(concat(prefix, compositeAlgorithms[type].context, Uint8Array.of(0), new Uint8Array(digest)));
}

export async function signComposite(type: CompositeKeyType, mlKey: CryptoKey, signingKey: CryptoKey, data: Uint8Array) {
  const message = await compositeMessage(type, data);
  const { name, context, signatureBytes } = compositeAlgorithms[type];
  const algorithm = type === MLDSA_ED25519 ? 'Ed25519' : { name: 'ECDSA', hash: 'SHA-384' };
  const mlAlgorithm = { name, context };
  const [ml, classical] = await Promise.all([
    crypto.subtle.sign(mlAlgorithm, mlKey, message),
    crypto.subtle.sign(algorithm, signingKey, message),
  ]);
  if (ml.byteLength !== signatureBytes || classical.byteLength !== (type === MLDSA_ED25519 ? 64 : 96)) {
    throw new Error('Invalid composite signature length');
  }
  if (type === MLDSA_ED25519) return concat(new Uint8Array(ml), new Uint8Array(classical));
  // OpenSSH encodes P-384 r and s as two SSH mpints, unlike the fixed-width Ed25519 signature.
  return concat(new Uint8Array(ml), toSSHMPInt(new Uint8Array(classical, 0, 48)), toSSHMPInt(new Uint8Array(classical, 48)));
}
