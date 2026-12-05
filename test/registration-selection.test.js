import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { generateCredential, generateRegistrationCredential, signEnrollment, signRequest } from '../src/browser.js';
import { createKeyprove } from '../src/node.js';
import { algorithmForPublicKey } from '../src/signatures.js';

if (!globalThis.crypto) globalThis.crypto = webcrypto;
const classical = 'ecdsa-p256-sha256';
const pq65 = 'ml-dsa-65';
const pq44 = 'ml-dsa-44';
const options = { email: 'fallback@example.com', password: 'a strong example password 2026' };
const adminToken = 'test-only-admin-secret-1234567890';
const origin = 'http://localhost:3130';
const subtle = crypto.subtle;
const realGenerate = subtle.generateKey.bind(subtle);
const nameOf = algorithm => typeof algorithm === 'string' ? algorithm : algorithm.name;
const unsupported = () => new DOMException('Unsupported by this test runtime', 'NotSupportedError');
let pq44Available = false;
try { await realGenerate({ name: 'ML-DSA-44' }, true, ['sign', 'verify']); pq44Available = true; } catch {}
let pq65Available = false;
try { await realGenerate({ name: 'ML-DSA-65' }, true, ['sign', 'verify']); pq65Available = true; } catch {}

function simulateUnsupported(t, names) {
  const attempts = [];
  t.mock.method(subtle, 'generateKey', async (algorithm, ...args) => {
    const name = nameOf(algorithm);
    attempts.push(name);
    if (names.includes(name)) throw unsupported();
    return realGenerate(algorithm, ...args);
  });
  return attempts;
}

test('registration tries server preference order and returns explicit classical fallback metadata', async t => {
  const attempts = simulateUnsupported(t, ['ML-DSA-65', 'ML-DSA-44']);
  const result = await generateRegistrationCredential({ ...options, allowedAlgorithms: [pq65, pq44, classical] });
  assert.deepEqual(attempts, ['ML-DSA-65', 'ML-DSA-44', 'ECDSA']);
  assert.equal(result.algorithm, classical);
  assert.deepEqual(result.unsupportedAlgorithms, [pq65, pq44]);
  assert.equal(algorithmForPublicKey(result.publicKey), classical);
  assert.equal(result.bundle.version, 1);
  assert.equal(result.privateKey.extractable, false);
});

test('a supported second PQ preference is selected before classical', { skip: !pq44Available }, async t => {
  const attempts = simulateUnsupported(t, ['ML-DSA-65']);
  const result = await generateRegistrationCredential({ ...options, allowedAlgorithms: [pq65, pq44, classical] });
  assert.deepEqual(attempts, ['ML-DSA-65', 'ML-DSA-44']);
  assert.equal(result.algorithm, pq44);
  assert.deepEqual(result.unsupportedAlgorithms, [pq65]);
  assert.equal(result.bundle.algorithm, pq44);
});

test('supported first PQ preference is selected without trying lower preferences', { skip: !pq65Available }, async t => {
  const attempts = simulateUnsupported(t, []);
  const result = await generateRegistrationCredential({ ...options, allowedAlgorithms: [pq65, classical] });
  assert.deepEqual(attempts, ['ML-DSA-65']);
  assert.equal(result.algorithm, pq65);
  assert.deepEqual(result.unsupportedAlgorithms, []);
});

test('classical-first order and legacy default are respected', async t => {
  const attempts = simulateUnsupported(t, []);
  for (const policy of [[classical, pq65], undefined]) {
    const result = await generateRegistrationCredential({ ...options, allowedAlgorithms: policy });
    assert.equal(result.algorithm, classical);
    assert.deepEqual(result.unsupportedAlgorithms, []);
  }
  assert.deepEqual(attempts, ['ECDSA', 'ECDSA']);
});

test('strict PQ policy or explicit PQ override cannot fall back; malformed policy fails closed', async t => {
  const attempts = simulateUnsupported(t, ['ML-DSA-65', 'ML-DSA-44']);
  await assert.rejects(generateRegistrationCredential({ ...options, allowedAlgorithms: [pq65, pq44] }), /does not support the required registration algorithms/);
  await assert.rejects(generateRegistrationCredential({ ...options, allowedAlgorithms: [pq65, classical], algorithm: pq65 }), /does not support the required registration algorithms/);
  await assert.rejects(generateRegistrationCredential({ ...options, allowedAlgorithms: [pq65], algorithm: classical }), /not allowed/);
  for (const invalid of [null, [], [pq65, 'unknown'], [classical, classical]]) {
    await assert.rejects(generateRegistrationCredential({ ...options, allowedAlgorithms: invalid }), /Invalid signature algorithm policy/);
  }
  assert.deepEqual(attempts, ['ML-DSA-65', 'ML-DSA-44', 'ML-DSA-65']);
});

test('unexpected crypto errors and invalid passwords never trigger fallback', async t => {
  let attempts = 0;
  t.mock.method(subtle, 'generateKey', async () => { attempts++; throw new DOMException('failure', 'OperationError'); });
  await assert.rejects(generateRegistrationCredential({ ...options, allowedAlgorithms: [pq65, classical] }), { name: 'OperationError' });
  await assert.rejects(generateRegistrationCredential({ ...options, password: 'short', allowedAlgorithms: [pq65, classical] }), /at least 12/);
  assert.equal(attempts, 1);
});

test('partial native PQ support (public-key export unsupported) permits the next allowed algorithm', { skip: !pq65Available }, async t => {
  const realExport = subtle.exportKey.bind(subtle);
  t.mock.method(subtle, 'exportKey', async (format, key) => {
    if (key.algorithm.name === 'ML-DSA-65') throw unsupported();
    return realExport(format, key);
  });
  const result = await generateRegistrationCredential({ ...options, allowedAlgorithms: [pq65, classical] });
  assert.equal(result.algorithm, classical);
  assert.deepEqual(result.unsupportedAlgorithms, [pq65]);
});

test('mixed server accepts fallback enrollment but a registered key cannot change its algorithm', { skip: !pq65Available }, async t => {
  const app = createKeyprove({ adminToken, expectedOrigin: origin, allowedAlgorithms: [pq65, classical] });
  const invite = await app.issueRegistrationToken({ adminToken, email: options.email });
  const start = await app.startRegistration({ email: options.email, invitationToken: invite.token, origin });
  const attempts = simulateUnsupported(t, ['ML-DSA-65']);
  const credential = await generateRegistrationCredential({ ...options, allowedAlgorithms: start.allowedAlgorithms });
  assert.deepEqual(attempts, ['ML-DSA-65', 'ECDSA']);
  const proof = { email: options.email, origin, token: start.token, challenge: start.challenge, publicKey: credential.publicKey };
  const { keyId } = await app.finishRegistration({ ...proof, signature: await signEnrollment({ ...proof, privateKey: credential.privateKey }) });
  const { nonce } = await app.issueChallenge(keyId);
  const url = origin + '/private/me';
  const signed = await signRequest({ url, nonce, ...credential });
  const request = { method: 'GET', targetUri: url, headers: signed.headers };
  await assert.rejects(app.verifyRequest({ ...request, headers: { ...signed.headers,
    'Signature-Input': signed.headers['Signature-Input'].replace(classical, pq65) } }));
  assert.equal((await app.verifyRequest(request)).subject, options.email);
  await assert.rejects(app.verifyRequest(request), e => e.code === 'CHALLENGE_USED');
});

test('existing low-level generateCredential remains strict', async t => {
  const attempts = simulateUnsupported(t, ['ML-DSA-65']);
  await assert.rejects(generateCredential({ ...options, algorithm: pq65 }), /not supported/);
  assert.deepEqual(attempts, ['ML-DSA-65']);
});
