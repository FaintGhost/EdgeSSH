import { compositeMessage } from './host-key-composite.ts';
import { concat, encodeString, toBufferSource, toSSHMPInt } from './utils.ts';

export const MLDSA_P384 = 'ssh-mldsa87-p384';
export const MLDSA_PUBLIC_BYTES = 2592;
const label = new TextEncoder().encode('COMPSIG-MLDSA87-ECDSA-P384-SHA512');

// Workers exposes these Web Crypto operations with webcrypto_modern_algorithms.
interface ModernCrypto {
  importKey(format: 'raw-seed', seed: BufferSource, algorithm: string, extractable: boolean, usage: KeyUsage[]): Promise<CryptoKey>;
  getPublicKey(key: CryptoKey, usage: KeyUsage[]): Promise<CryptoKey>;
  exportKey(format: 'raw-public', key: CryptoKey): Promise<ArrayBuffer>;
}

export async function mlDsa87FromSeed(seed: Uint8Array) {
  const subtle = crypto.subtle as unknown as ModernCrypto;
  if (!subtle.getPublicKey) throw new Error('ML-DSA-87 is unavailable in this runtime');
  const key = await subtle.importKey('raw-seed', toBufferSource(seed), 'ML-DSA-87', false, ['sign']);
  const publicKey = await subtle.getPublicKey(key, ['verify']);
  const raw = new Uint8Array(await subtle.exportKey('raw-public', publicKey));
  return { key, raw };
}

// draft-ietf-sshm-composite-sigs-04, sections 4.1.2 and 4.2.2.2.
export async function signCompositeP384(mlKey: CryptoKey, ecKey: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  const message = await compositeMessage(label, data);
  const mlAlgorithm = { name: 'ML-DSA-87', context: label };
  const [ml, ec] = await Promise.all([
    crypto.subtle.sign(mlAlgorithm, mlKey, message),
    crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, ecKey, message),
  ]);
  if (ml.byteLength !== 4627 || ec.byteLength !== 96) throw new Error('Invalid composite signature length');
  const raw = concat(new Uint8Array(ml), toSSHMPInt(new Uint8Array(ec, 0, 48)), toSSHMPInt(new Uint8Array(ec, 48)));
  return concat(encodeString(MLDSA_P384), encodeString(raw));
}
