import assert from 'node:assert/strict';
import { generateKeyPairSync, verify } from 'node:crypto';
import { test } from 'node:test';
import { build } from 'esbuild';
import { Miniflare } from 'miniflare';
import { SSHAuth } from '../src/ssh/auth.ts';
import { parseConnectMessage } from '../src/types.ts';

const sessionId = new Uint8Array(32);
const rsa = generateKeyPairSync('rsa', { modulusLength: 3072 });
const pkcs1 = rsa.privateKey.export({ format: 'pem', type: 'pkcs1' });
const pkcs8 = rsa.privateKey.export({ format: 'pem', type: 'pkcs8' });

test('RSA PEM and PKCS#8 yield the same SSH key and valid SHA-256/512 authentication signatures', async () => {
  const info = await SSHAuth.publicKeyInfo(pkcs1);
  assert.match(info.publicKey, /^ssh-rsa /);
  assert.deepEqual(await SSHAuth.publicKeyInfo(pkcs8.replaceAll('\n', '\r\n')), info);
  for (const privateKey of [pkcs1, pkcs8]) {
    const config = parseConnectMessage({ type: 'connect', host: 'example.org', port: 22, username: 'test', authMethod: 'publickey', privateKey });
    assert.equal(config.privateKey === privateKey, true);
    for (const bits of [256, 512]) {
      const algo = `rsa-sha2-${bits}`;
      const packet = await SSHAuth.buildPublicKeyAuthRequest('test', privateKey, sessionId, [algo]);
      const unsigned = packet.subarray(0, -(12 + algo.length + 384));
      const data = Buffer.concat([Buffer.from([0, 0, 0, 32]), sessionId, unsigned]);
      assert.ok(verify(`sha${bits}`, data, rsa.publicKey, packet.subarray(-384)));
    }
  }
});

test('mislabeled, encrypted, concatenated, truncated and unsupported private keys are rejected', async () => {
  const encrypted = rsa.privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'test' });
  const unsupported = generateKeyPairSync('x25519').privateKey.export({ format: 'pem', type: 'pkcs8' });
  for (const key of [pkcs1.replaceAll('RSA PRIVATE KEY', 'PRIVATE KEY'), pkcs8.replace('END PRIVATE', 'END RSA PRIVATE'),
    pkcs1 + pkcs1, pkcs1.replace(/\n.{64}\n/, '\n'), encrypted, unsupported]) {
    await assert.rejects(SSHAuth.publicKeyInfo(key));
  }
});

test('workerd imports PEM, generates composite OpenSSH keys and verifies both halves of the SSH authentication signature', async (t) => {
  const result = await build({ stdin: { contents: `
    import { SSHAuth } from './src/ssh/auth.ts';
    import { generatePrivateKey } from './src/accounts/key-generation.ts';
    import { concat, encodeString, readUint32 } from './src/ssh/utils.ts';
    const utf8 = new TextEncoder();
    async function checkComposite(packet, pub, type) {
      const ed = type === 'ssh-mldsa44-ed25519';
      const label = utf8.encode(ed ? 'COMPSIG-MLDSA44-Ed25519-SHA512' : 'COMPSIG-MLDSA87-ECDSA-P384-SHA512');
      const key = pub.subarray(8 + type.length);
      const start = 2 + 5 * 4 + 'testssh-connectionpublickey'.length + type.length + pub.length;
      const msg = concat(encodeString(new Uint8Array(32)), packet.subarray(0, start));
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-512', msg));
      const input = concat(utf8.encode('CompositeAlgorithmSignatures2025'), label, Uint8Array.of(0), digest);
      const sig = packet.subarray(start + 12 + type.length);
      if (ed) {
        const ml = await crypto.subtle.importKey('raw-public', key.slice(0, 1312), 'ML-DSA-44', false, ['verify']);
        const edKey = await crypto.subtle.importKey('raw', key.slice(1312), 'Ed25519', false, ['verify']);
        return sig.length === 2484 && await crypto.subtle.verify({ name:'ML-DSA-44', context: label }, ml, sig.slice(0, 2420), input)
          && await crypto.subtle.verify('Ed25519', edKey, sig.slice(2420), input);
      }
      const ml = await crypto.subtle.importKey('raw-public', key.slice(0, 2592), 'ML-DSA-87', false, ['verify']);
      const ec = await crypto.subtle.importKey('raw', key.slice(2596), { name: 'ECDSA', namedCurve: 'P-384' }, false, ['verify']);
      let pos = 4627;
      const rs = new Uint8Array(96);
      for (let i = 0; i < 2; i++) {
        const len = readUint32(sig, pos);
        pos += 4;
        const width = Math.min(len, 48);
        rs.set(sig.slice(pos + len - width, pos + len), 48 * (i + 1) - width);
        pos += len;
      }
      return pos === sig.length && await crypto.subtle.verify({ name:'ML-DSA-87', context: label }, ml, sig.slice(0, 4627), input)
        && await crypto.subtle.verify({ name:'ECDSA', hash:'SHA-384' }, ec, rs, input);
    }
    export default { async fetch(request) {
      const type = new URL(request.url).pathname.slice(1);
      const pem = await request.text() || await generatePrivateKey(type);
      const info = await SSHAuth.publicKeyInfo(pem);
      const packet = await SSHAuth.buildPublicKeyAuthRequest('test', pem, new Uint8Array(32));
      if (type) {
        const pub = Uint8Array.from(atob(info.publicKey.split(' ')[1]), c => c.charCodeAt(0));
        if (!await checkComposite(packet, pub, type)) throw Error('Composite signature failed');
      }
      return Response.json(info);
    } };`, resolveDir: process.cwd(), loader: 'ts' }, bundle: true, format: 'esm', platform: 'neutral', write: false });
  const mf = new Miniflare({ workers: [{ config: {
    name: 'key-formats', compatibilityDate: '2026-07-01', compatibilityFlags: ['webcrypto_modern_algorithms'],
    manifest: { mainModule: 'worker.js', modulesRoot: process.cwd(), modules: { 'worker.js': { type: 'esm', contents: result.outputFiles[0].text } } },
  } }] });
  t.after(() => mf.dispose());
  const check = async (body: string, type = '') => {
    const response = await mf.dispatchFetch('https://test.example/' + type, { method: 'POST', body });
    assert.equal(response.status, 200);
    return await response.json() as { publicKey: string; fingerprint: string };
  };
  for (const type of ['ssh-mldsa44-ed25519', 'ssh-mldsa87-p384']) {
    assert.equal((await check('', type)).publicKey.split(' ')[0], type);
  }
  const ed = generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' });
  for (const pem of [pkcs1, pkcs8, ed]) assert.deepEqual(await check(pem), await SSHAuth.publicKeyInfo(pem));
  for (const namedCurve of ['P-256', 'P-384', 'P-521']) {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve });
    const info = await SSHAuth.publicKeyInfo(privateKey.export({ format: 'pem', type: 'pkcs8' }));
    assert.ok(info.publicKey.startsWith(`ecdsa-sha2-nistp${namedCurve.slice(2)} `));
    for (const type of ['sec1', 'pkcs8'] as const) assert.deepEqual(await check(privateKey.export({ format: 'pem', type })), info);
  }
});
