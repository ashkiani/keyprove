import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { mountRegistration } from '../src/ui.js';
import { createKeyprove } from '../src/node.js';
import { algorithmForPublicKey } from '../src/signatures.js';

if (!globalThis.crypto) globalThis.crypto = webcrypto;
const classical = 'ecdsa-p256-sha256';
const pq = 'ml-dsa-65';
const email = 'ui@example.com';
const password = 'long example password 2026';
const origin = 'http://localhost:3130';
const adminToken = 'test-only-admin-secret-1234567890';
let nativePQ = false;
try { createKeyprove({ adminToken, algorithm: pq }); nativePQ = true; } catch {}

// Minimal DOM/IndexedDB adapters to test the actual UI event handler under Node.
// No external libraries; browser rendering and platform compatibility are separate tests.
class FakeElement {
  constructor(tag) {
    this.tag = tag; this.children = []; this.attrs = {}; this.handlers = {}; this.value = '';
    this.classList = { toggle() {} };
  }
  setAttribute(k, v) { this.attrs[k] = v; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  addEventListener(name, handler) { this.handlers[name] = handler; }
  all(tag) { return [...(this.tag === tag ? [this] : []), ...this.children.flatMap(c => c.all(tag))]; }
}
function mockStorage(records) {
  return { open() {
    const request = { result: { close() {}, transaction() {
      const transaction = { objectStore() { return {
        get(key) { return { result: records.get(key) }; },
        put(bundle) { records.set(bundle.email, bundle); return { result: bundle.email }; }
      }; } };
      queueMicrotask(() => transaction.oncomplete());
      return transaction;
    } } };
    queueMicrotask(() => request.onsuccess());
    return request;
  } };
}
async function runRegistration(t, { policy, accept, failFinish = false, simulateMissingPQ = true }) {
  const app = createKeyprove({ adminToken, expectedOrigin: origin, allowedAlgorithms: policy });
  const invitation = await app.issueRegistrationToken({ email, adminToken });
  const records = new Map(), warnings = [], requests = [], attempts = [];
  const globals = { Element: FakeElement, document: { createElement: tag => new FakeElement(tag) },
    location: { href: origin + '/register' }, indexedDB: mockStorage(records),
    window: { confirm(message) { warnings.push(message); return accept; } } };
  for (const [name, value] of Object.entries(globals)) {
    const previous = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
    t.after(() => previous ? Object.defineProperty(globalThis, name, previous) : delete globalThis[name]);
  }
  const realGenerate = crypto.subtle.generateKey.bind(crypto.subtle);
  t.mock.method(crypto.subtle, 'generateKey', async (algorithm, ...args) => {
    attempts.push(algorithm.name);
    if (simulateMissingPQ && algorithm.name.startsWith('ML-DSA-')) throw new DOMException('unsupported', 'NotSupportedError');
    return realGenerate(algorithm, ...args);
  });
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    requests.push(url);
    const body = JSON.parse(options.body);
    if (url === '/start') return { ok: true, json: () => app.startRegistration({ ...body, origin }) };
    if (url === '/finish') {
      if (failFinish) return { ok: false, status: 400, json: async () => ({ error: 'INVALID_ENROLLMENT_PROOF' }) };
      return { ok: true, json: () => app.finishRegistration(body) };
    }
    throw new Error('Unexpected URL');
  });
  const container = new FakeElement('div');
  let registered;
  mountRegistration({ container, startUrl: '/start', finishUrl: '/finish', onRegistered: result => { registered = result; } });
  const form = container.all('form')[0];
  const [emailInput, inviteInput, passwordInput, confirmInput] = form.all('input');
  emailInput.value = email; inviteInput.value = invitation.token; passwordInput.value = confirmInput.value = password;
  await form.handlers.submit({ preventDefault() {} });
  return { app, invitation, records, warnings, requests, attempts, registered, status: container.all('p')[0].textContent };
}

test('registration UI warns and cancellation does not submit enrollment or consume invitation', { skip: !nativePQ }, async t => {
  const result = await runRegistration(t, { policy: [pq, classical], accept: false });
  assert.equal(result.warnings.length, 1);
  assert.match(result.warnings[0], /does not support ml-dsa-65/);
  assert.match(result.warnings[0], /NOT be post-quantum resistant/);
  assert.match(result.warnings[0], /use a browser/i);
  assert.deepEqual(result.requests, ['/start']);
  assert.equal(result.records.size, 0);
  assert.equal(result.registered, undefined);
  assert.match(result.status, /Registration cancelled/);
  assert.deepEqual((await result.app.startRegistration({ email, invitationToken: result.invitation.token, origin })).allowedAlgorithms, [pq, classical]);
});

test('registration UI submits and stores the fallback credential only after confirmation', { skip: !nativePQ }, async t => {
  const result = await runRegistration(t, { policy: [pq, classical], accept: true });
  assert.equal(result.warnings.length, 1);
  assert.deepEqual(result.requests, ['/start', '/finish']);
  assert.equal(algorithmForPublicKey(result.records.get(email).publicKey), classical);
  assert.equal(result.registered.email, email);
  assert.match(result.status, /ecdsa-p256-sha256 \(classical; not post-quantum resistant\)/);
  await assert.rejects(result.app.startRegistration({ email, invitationToken: result.invitation.token, origin }), e => e.code === 'INVALID_INVITATION');
});

test('registration UI fails closed on PQ-only policy, without asking for classical fallback', { skip: !nativePQ }, async t => {
  const result = await runRegistration(t, { policy: [pq], accept: true });
  assert.deepEqual(result.warnings, []);
  assert.deepEqual(result.requests, ['/start']);
  assert.equal(result.records.size, 0);
  assert.match(result.status, /does not support the required registration algorithms/);
});

test('registration UI does not fall back or retry on enrollment rejection', { skip: !nativePQ }, async t => {
  const result = await runRegistration(t, { policy: [pq, classical], accept: true, failFinish: true, simulateMissingPQ: false });
  assert.deepEqual(result.attempts, ['ML-DSA-65']);
  assert.deepEqual(result.warnings, []);
  assert.deepEqual(result.requests, ['/start', '/finish']);
  assert.equal(result.records.size, 0);
  assert.match(result.status, /INVALID_ENROLLMENT_PROOF/);
});


test('registration UI selects a supported preferred PQ algorithm without a classical warning', { skip: !nativePQ }, async t => {
  const result = await runRegistration(t, { policy: [pq, classical], accept: false, simulateMissingPQ: false });
  assert.deepEqual(result.attempts, ['ML-DSA-65']);
  assert.deepEqual(result.warnings, []);
  assert.deepEqual(result.requests, ['/start', '/finish']);
  assert.equal(algorithmForPublicKey(result.records.get(email).publicKey), pq);
  assert.match(result.status, /ml-dsa-65 \(post-quantum resistant signature algorithm\)/);
});
