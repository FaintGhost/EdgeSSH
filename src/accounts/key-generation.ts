import { MLDSA_P384, mlDsa87FromSeed } from '../ssh/mldsa-p384.ts';
import { concat, encodeString, encodeUint32, toSSHMPInt } from '../ssh/utils.ts';

function openSSHKey(type: string, publicKey: Uint8Array, privateKey: Uint8Array): string {
  const blob = concat(encodeString(type), encodeString(publicKey));
  const check = crypto.getRandomValues(new Uint8Array(4));
  const body = concat(check, check, blob, encodeString(privateKey), encodeString('EdgeSSH'));
  const padding = Uint8Array.from({ length: 8 - body.length % 8 }, (_, index) => index + 1);
  const raw = concat(new TextEncoder().encode('openssh-key-v1\0'), encodeString('none'), encodeString('none'),
    encodeString(''), encodeUint32(1), encodeString(blob), encodeString(concat(body, padding)));
  const base64 = btoa(String.fromCharCode(...raw));
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${base64.match(/.{1,70}/g)!.join('\n')}\n-----END OPENSSH PRIVATE KEY-----`;
}

export async function generatePrivateKey(type: 'ssh-ed25519' | typeof MLDSA_P384 = 'ssh-ed25519'): Promise<string> {
  const composite = type === MLDSA_P384;
  const algorithm = composite ? { name: 'ECDSA', namedCurve: 'P-384' } : 'Ed25519';
  const pair = await crypto.subtle.generateKey(algorithm, true, ['sign', 'verify']) as CryptoKeyPair;
  const publicKey = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const secret = Uint8Array.from(atob(jwk.d!.replace(/-/g, '+').replace(/_/g, '/')), char => char.charCodeAt(0));
  try {
    if (!composite) return openSSHKey(type, publicKey, concat(secret, publicKey));
    const seed = crypto.getRandomValues(new Uint8Array(32));
    try {
      const ml = await mlDsa87FromSeed(seed);
      return openSSHKey(type, concat(ml.raw, encodeString(publicKey)), concat(seed, toSSHMPInt(secret)));
    } finally { seed.fill(0); }
  } finally { secret.fill(0); }
}
