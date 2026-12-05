import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify, webcrypto } from 'node:crypto';
import { generateCredential, unlockCredential, validateCredential, signRequest, signedFetch,
  signEnrollment, keyIdFromPublicKey } from '../src/browser.js';
import { createKeyprove, createVerifier, createMemoryStorage, verifyEnrollmentProof,
  keyIdFromPublicKey as serverKeyId } from '../src/node.js';
import { signatureProfile, parseSignatureHeader, parseSignatureInput, signatureBase,
  algorithmPolicy, jwkThumbprintSource } from '../src/signatures.js';

if (!globalThis.crypto) globalThis.crypto = webcrypto;
const origin = 'http://localhost:3130';
const email = 'alice@example.com';
const password = 'a long random example password 2026';
const adminToken = 'test-only-admin-secret-1234567890';
const algorithms = ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'];
const legacy = 'ecdsa-p256-sha256';
const supported = {};
for (const algorithm of algorithms) {
  try {
    createVerifier({ algorithm, resolveKey: async () => null });
    await crypto.subtle.generateKey(signatureProfile(algorithm).webName, false, ['sign', 'verify']);
    supported[algorithm] = true;
  } catch { supported[algorithm] = false; }
}
// test:pq is intended for a modern runtime. Set KEYPROVE_REQUIRE_PQ=1 to make
// missing capabilities fatal in CI instead of skipping on legacy Node versions.
if (process.env.KEYPROVE_REQUIRE_PQ === '1' || process.env.npm_lifecycle_event === 'test:pq') {
  test('all required ML-DSA capabilities are available', () => {
    for (const algorithm of algorithms) assert.equal(supported[algorithm], true, algorithm);
  });
}
const appFor = options => createKeyprove({ adminToken, expectedOrigin: origin, ...options });
async function startFor(app) {
  const invite = await app.issueRegistrationToken({ email, adminToken });
  return app.startRegistration({ email, invitationToken: invite.token, origin });
}
async function proofFor(start, credential) {
  const args = { email, origin, token: start.token, challenge: start.challenge, publicKey: credential.publicKey };
  return { ...args, signature: await signEnrollment({ ...args, privateKey: credential.privateKey }) };
}
const errCode = code => e => e.code === code;

test('algorithm policy is explicit, validated, immutable and classical by default', () => {
  assert.deepEqual(algorithmPolicy(), [legacy]);
  assert.throws(() => algorithmPolicy({ algorithm: 'unknown' }));
  assert.throws(() => algorithmPolicy({ allowedAlgorithms: [] }));
  assert.throws(() => algorithmPolicy({ allowedAlgorithms: null }));
  assert.throws(() => algorithmPolicy({ algorithm: null }));
  assert.throws(() => algorithmPolicy({ allowedAlgorithms: [legacy, legacy] }));
  assert.throws(() => algorithmPolicy({ algorithm: legacy, allowedAlgorithms: [legacy] }));
  const input = [legacy]; const policy = algorithmPolicy({ allowedAlgorithms: input });
  input.push('ml-dsa-44'); assert.deepEqual(policy, [legacy]); assert(Object.isFrozen(policy));
});

for (const algorithm of algorithms) {
  const profile = signatureProfile(algorithm);
  test(`${algorithm}: strict signature parsing and AKP thumbprints`, () => {
    const raw = Buffer.alloc(profile.signatureBytes, 42).toString('base64');
    assert.equal(parseSignatureHeader(`sig1=:${raw}:`, algorithm), raw);
    assert.throws(() => parseSignatureHeader(`sig1=:${raw}:`, legacy));
    assert.throws(() => parseSignatureHeader(`sig1=:${raw.slice(0,-4)}:`, algorithm));
    assert.throws(() => parseSignatureHeader(`sig1=:${raw}:,sig2=:${raw}:`, algorithm));
    const pub = Buffer.alloc(profile.publicBytes, 42).toString('base64url');
    assert.equal(jwkThumbprintSource({ pub, kty: 'AKP', alg: profile.webName }),
      JSON.stringify({ alg: profile.webName, kty: 'AKP', pub }));
    assert.throws(() => jwkThumbprintSource({ pub, kty: 'AKP', alg: profile.webName, priv: 'secret' }));
    assert.throws(() => jwkThumbprintSource({ pub: pub.slice(1), kty: 'AKP', alg: profile.webName }));
  });
  test(`${algorithm}: native keys, encrypted backup, enrollment, GET/POST, policy and replay`,
    { skip: !supported[algorithm] && 'native ML-DSA not available in this runtime' }, async () => {
    const storage = createMemoryStorage();
    const app = appFor({ storage, algorithm });
    const credential = await generateCredential({ email, password, algorithm });
    const { bundle, publicKey, privateKey } = credential;
    assert.equal(bundle.version, 2);
    assert.equal(bundle.algorithm, algorithm);
    assert.equal(bundle.encryption.cipher, 'AES-256-GCM');
    assert.equal(bundle.encryption.iterations, 600000);
    assert.equal(publicKey.kty, 'AKP');
    assert.equal(publicKey.alg, profile.webName);
    assert.equal(Buffer.from(publicKey.pub, 'base64url').length, profile.publicBytes);
    assert.equal(privateKey.extractable, false);
    await assert.rejects(crypto.subtle.exportKey('pkcs8', privateKey));
    const restored = JSON.parse(JSON.stringify(bundle));
    assert.equal(validateCredential(restored), restored);
    const unlocked = await unlockCredential(restored, password);
    assert.equal(unlocked.extractable, false);
    await assert.rejects(unlockCredential(restored, 'wrong password'));
    await assert.rejects(unlockCredential({ ...restored, email: 'bob@example.com' }, password));
    assert.throws(() => validateCredential({ ...restored, version: 1 }));
    assert.throws(() => validateCredential({ ...restored, algorithm: legacy }));
    const ciphertext = Buffer.from(restored.encryption.wrappedPrivateKey, 'base64url'); ciphertext[0] ^= 1;
    await assert.rejects(unlockCredential({ ...restored, encryption: { ...restored.encryption,
      wrappedPrivateKey: ciphertext.toString('base64url') } }, password));
    const keyId = await keyIdFromPublicKey(publicKey);
    assert.match(keyId, /^jwk-sha512-[A-Za-z0-9_-]{86}$/);
    assert.equal(serverKeyId(publicKey), keyId);
    const start = await startFor(app);
    assert.deepEqual(start.allowedAlgorithms, [algorithm]);
    const proof = await proofFor(start, credential);
    assert.equal(verifyEnrollmentProof(proof), true);
    assert.equal(verifyEnrollmentProof({ ...proof, email: 'bob@example.com' }), false);
    await assert.rejects(app.finishRegistration({ ...proof, signature: proof.signature.slice(1) }), errCode('INVALID_ENROLLMENT_PROOF'));
    // A valid ECDSA enrollment must not bypass a PQ-only policy or burn the invitation.
    const classical = await generateCredential({ email, password });
    await assert.rejects(app.finishRegistration(await proofFor(start, classical)), errCode('INVALID_ENROLLMENT_PROOF'));
    assert.equal((await app.finishRegistration(proof)).keyId, keyId);
    const stored = await storage.get('publicKey', keyId);
    assert.deepEqual(stored.publicKey, publicKey);
    assert.equal(Object.hasOwn(stored.publicKey, 'priv'), false);
    assert.equal(Object.hasOwn(stored, 'privateKey'), false);
    await assert.rejects(app.finishRegistration(proof), errCode('INVALID_ENROLLMENT'));
    const defaultVerifier = createVerifier({ resolveKey: async () => stored });
    await assert.rejects(defaultVerifier.issueChallenge(keyId), errCode('BAD_POLICY'));
    const url = origin + '/protected?limit=1';
    const { nonce } = await app.issueChallenge(keyId);
    const signed = await signRequest({ url, nonce, publicKey, privateKey: unlocked });
    const parsed = parseSignatureInput(signed.headers['Signature-Input']);
    assert.equal(parsed.metadata.alg, algorithm);
    assert.equal(parsed.metadata.tag, 'keyprove-v2');
    const sig = Buffer.from(parseSignatureHeader(signed.headers.Signature, algorithm), 'base64');
    assert.equal(sig.length, profile.signatureBytes);
    // Independently verify the generated RFC 9421 signature base with native Node crypto.
    const key = createPublicKey({ key: publicKey, format: 'jwk' });
    const base = signatureBase({ ...parsed, method: 'GET', targetUri: url });
    assert(verify(null, Buffer.from(base), key, sig));
    const request = { method: 'GET', targetUri: url, headers: signed.headers };
    const tamperedSig = Buffer.from(sig); tamperedSig[0] ^= 1;
    await assert.rejects(app.verifyRequest({ ...request, headers: { ...signed.headers,
      Signature: `sig1=:${tamperedSig.toString('base64')}:` } }), errCode('BAD_SIGNATURE'));
    await assert.rejects(app.verifyRequest({ ...request, targetUri: origin + '/protected?limit=2' }), errCode('BAD_SIGNATURE'));
    await assert.rejects(app.verifyRequest({ ...request, headers: { ...signed.headers,
      'Signature-Input': signed.headers['Signature-Input'].replace('keyprove-v2','keyprove-v1') } }), errCode('BAD_POLICY'));
    const concurrent = await Promise.allSettled([app.verifyRequest(request), app.verifyRequest(request)]);
    assert.equal(concurrent.filter(result => result.status === 'fulfilled').length, 1);
    assert.equal(concurrent.filter(result => result.status === 'rejected' && result.reason.code === 'CHALLENGE_USED').length, 1);
    const body = '{"amount":100}';
    const challenge = await app.issueChallenge(keyId);
    const post = await signRequest({ url, method: 'POST', body, nonce: challenge.nonce, publicKey, privateKey: unlocked });
    assert.match(post.headers['Content-Digest'], /^sha-512=:/);
    const req = { method: 'POST', targetUri: url, headers: post.headers, rawBody: body };
    await assert.rejects(app.verifyRequest({ ...req, rawBody: '{"amount":1000}' }), errCode('BAD_DIGEST'));
    await assert.rejects(app.verifyRequest({ ...req, headers: { ...req.headers,
      'Content-Digest': 'sha-256=:' + Buffer.alloc(32).toString('base64') + ':' } }), errCode('BAD_DIGEST'));
    assert.equal((await app.verifyRequest(req)).subject, email);
    await assert.rejects(app.verifyRequest(req), errCode('CHALLENGE_USED'));
    const response = await signedFetch({ url, challengeUrl: origin + '/challenge', publicKey, privateKey: unlocked,
      fetchImpl: async (target, options) => target.endsWith('/challenge')
        ? { ok: true, json: () => app.issueChallenge(JSON.parse(options.body).keyId) }
        : app.verifyRequest({ method: options.method, targetUri: target, headers: options.headers }) });
    assert.equal(response.subject, email);
  });
}

test('mixed policy supports migration but binds every signature to the registered key algorithm',
  { skip: !supported['ml-dsa-44'] && 'native ML-DSA not available' }, async () => {
  const storage = createMemoryStorage();
  const app = appFor({ storage, allowedAlgorithms: ['ml-dsa-44', legacy] });
  const keys = {};
  for (const algorithm of ['ml-dsa-44', legacy]) {
    const credential = await generateCredential({ email, password, algorithm });
    const start = await startFor(app);
    assert.deepEqual(start.allowedAlgorithms, ['ml-dsa-44', legacy]);
    const { keyId } = await app.finishRegistration(await proofFor(start, credential));
    keys[algorithm] = { ...credential, keyId };
    const { nonce } = await app.issueChallenge(keyId);
    const url = origin + '/protected';
    const signed = await signRequest({ url, nonce, ...credential });
    assert.equal((await app.verifyRequest({ method: 'GET', targetUri: url, headers: signed.headers })).subject, email);
  }
  const pqOnly = appFor({ storage, algorithm: 'ml-dsa-44' });
  await assert.rejects(pqOnly.issueChallenge(keys[legacy].keyId), errCode('BAD_POLICY'));
  const url = origin + '/protected';
  const { nonce } = await app.issueChallenge(keys['ml-dsa-44'].keyId);
  const signed = await signRequest({ url, nonce, ...keys['ml-dsa-44'] });
  // Signatures cannot be reinterpreted as an allowed algorithm for a different key.
  const fake = { ...signed.headers, 'Signature-Input': signed.headers['Signature-Input'].replace(keys['ml-dsa-44'].keyId, keys[legacy].keyId) };
  await assert.rejects(app.verifyRequest({ method: 'GET', targetUri: url, headers: fake }), errCode('BAD_POLICY'));
  assert.equal((await app.verifyRequest({ method: 'GET', targetUri: url, headers: signed.headers })).subject, email);
});

test('PQ configuration fails closed on an older server runtime', { skip: supported['ml-dsa-44'] }, () => {
  assert.throws(() => appFor({ algorithm: 'ml-dsa-44' }), /Native ml-dsa-44 verification is unavailable/);
});


test('verifier rejects expired challenges even when external storage returns them', async () => {
  const credential = await generateCredential({ email, password });
  const keyId = serverKeyId(credential.publicKey);
  let entry;
  const verifier = createVerifier({
    resolveKey: async () => ({ publicKey: credential.publicKey, subject: email }),
    challengeStore: {
      async save(nonce, record) { entry = { ...record, expiresAt: Date.now() - 1 }; },
      async consume() { return entry; }
    }
  });
  const { nonce } = await verifier.issueChallenge(keyId);
  const url = origin + '/protected';
  const signed = await signRequest({ url, nonce, ...credential });
  await assert.rejects(verifier.verifyRequest({ method: 'GET', targetUri: url, headers: signed.headers }), errCode('CHALLENGE_USED'));
});
