import { readUint32, toBufferSource } from './utils.ts';
import { MLDSA_ED25519, compositeAlgorithms, compositeMessage } from './mldsa.ts';

export const COMPOSITE_HOST_KEY = MLDSA_ED25519;
const { name: ML_DSA, context: label, publicBytes: ML_DSA_KEY_BYTES, signatureBytes: ML_DSA_SIGNATURE_BYTES } =
  compositeAlgorithms[COMPOSITE_HOST_KEY];

export function supportsCompositeHostKey(): boolean {
  const subtle = globalThis.SubtleCrypto as (typeof SubtleCrypto & {
    supports?: (operation: string, algorithm: string) => boolean;
  }) | undefined;
  return typeof subtle?.supports === 'function' && subtle.supports('verify', ML_DSA)
    && subtle.supports('importKey', ML_DSA) && subtle.supports('verify', 'Ed25519');
}

export async function verifyCompositeHostSignature(
  hostKey: Uint8Array, offset: number, signature: Uint8Array, exchangeHash: Uint8Array,
): Promise<boolean> {
  const keyBytes = ML_DSA_KEY_BYTES + 32;
  if (hostKey.length - offset !== 4 + keyBytes || readUint32(hostKey, offset) !== keyBytes
    || signature.length !== ML_DSA_SIGNATURE_BYTES + 64) {
    throw new Error('Malformed composite SSH host key or signature');
  }
  const key = hostKey.subarray(offset + 4);
  const message = await compositeMessage(COMPOSITE_HOST_KEY, exchangeHash);
  const subtle = crypto.subtle;
  const importPublic = subtle.importKey as unknown as (
    format: 'raw-public', data: BufferSource, algorithm: string, extractable: boolean, usages: KeyUsage[],
  ) => Promise<CryptoKey>;
  const mlKey = await importPublic.call(subtle, 'raw-public', toBufferSource(key.subarray(0, ML_DSA_KEY_BYTES)), ML_DSA, false, ['verify']);
  const edKey = await subtle.importKey('raw', toBufferSource(key.subarray(ML_DSA_KEY_BYTES)), 'Ed25519', false, ['verify']);
  const mlAlgorithm = { name: ML_DSA, context: toBufferSource(label) };
  const [mlValid, edValid] = await Promise.all([
    subtle.verify(mlAlgorithm, mlKey, toBufferSource(signature.subarray(0, ML_DSA_SIGNATURE_BYTES)), message),
    subtle.verify('Ed25519', edKey, toBufferSource(signature.subarray(ML_DSA_SIGNATURE_BYTES)), message),
  ]);
  return mlValid && edValid;
}
