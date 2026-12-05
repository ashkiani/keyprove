/** KeyProve browser client. No framework, bundler, or third-party packages required. */
import {
  COVERED_GET, COVERED_POST, SIGNATURE_ALGORITHM,
  signatureBase, signatureHeader, signatureInput, contentDigest, jwkThumbprintSource,
  signatureProfile, algorithmForPublicKey, canonicalPublicJwk, enrollmentMessage, algorithmPolicy
} from './signatures.js';

const encoder = new TextEncoder();
const BACKUP_TYPE = 'browser-key-auth-backup'; // Compatible with KeyProve Lab v1 backup exports.
const MIN_ITERATIONS = 600_000;
const MAX_ITERATIONS = 2_000_000;

function enc(s) { return encoder.encode(s); }
function b64url(bytes) {
  let raw = '';
  for (const x of new Uint8Array(bytes)) raw += String.fromCharCode(x);
  return btoa(raw).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/g, '');
}
function b64(bytes) {
  let raw = '';
  for (const x of new Uint8Array(bytes)) raw += String.fromCharCode(x);
  return btoa(raw);
}
function unb64url(value, max = 8192) {
  if (typeof value !== 'string' || !value || value.length > max || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error('Invalid base64url value');
  }
  const data = atob(value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4));
  return Uint8Array.from(data, c => c.charCodeAt(0));
}
function emailOf(value) {
  if (typeof value !== 'string') throw new TypeError('Email must be a string');
  const email = value.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) throw new Error('Invalid email');
  return email;
}
const publicJwk = canonicalPublicJwk;
function keyAlgorithm(algorithm) {
  const profile = signatureProfile(algorithm);
  return algorithm === SIGNATURE_ALGORITHM ? { name: 'ECDSA', namedCurve: 'P-256' } : { name: profile.webName };
}
function signingAlgorithm(algorithm) {
  return algorithm === SIGNATURE_ALGORITHM ? { name: 'ECDSA', hash: 'SHA-256' } : { name: signatureProfile(algorithm).webName };
}
async function exportPublicKey(key, algorithm) {
  if (algorithm === SIGNATURE_ALGORITHM) return publicJwk(await crypto.subtle.exportKey('jwk', key));
  // Raw public keys are portable even on runtimes that do not implement AKP JWK import/export.
  const raw = await crypto.subtle.exportKey('raw-public', key);
  return publicJwk({ kty: 'AKP', alg: signatureProfile(algorithm).webName, pub: b64url(raw) });
}
async function importPublicKey(jwk, algorithm) {
  jwk = publicJwk(jwk);
  return algorithm === SIGNATURE_ALGORITHM
    ? crypto.subtle.importKey('jwk', jwk, keyAlgorithm(algorithm), false, ['verify'])
    : crypto.subtle.importKey('raw-public', unb64url(jwk.pub), keyAlgorithm(algorithm), false, ['verify']);
}
function aad(bundle) {
  if (bundle.version === 1) return enc(JSON.stringify([BACKUP_TYPE, 1, bundle.email, bundle.publicKey.x, bundle.publicKey.y]));
  return enc(JSON.stringify([BACKUP_TYPE, 2, bundle.email, bundle.algorithm, jwkThumbprintSource(bundle.publicKey)]));
}
export function validateCredential(bundle) {
  if (!bundle || bundle.type !== BACKUP_TYPE || ![1, 2].includes(bundle.version) || emailOf(bundle.email) !== bundle.email) {
    throw new Error('Unsupported encrypted credential');
  }
  const algorithm = algorithmForPublicKey(publicJwk(bundle.publicKey));
  if (bundle.version === 1 ? algorithm !== SIGNATURE_ALGORITHM :
      algorithm === SIGNATURE_ALGORITHM || bundle.algorithm !== algorithm) throw new Error('Invalid credential algorithm');
  const e = bundle.encryption;
  if (!e || e.kdf !== 'PBKDF2-SHA256' || e.cipher !== 'AES-256-GCM'
      || !Number.isInteger(e.iterations) || e.iterations < MIN_ITERATIONS || e.iterations > MAX_ITERATIONS
      || unb64url(e.salt, 100).length !== 16 || unb64url(e.iv, 100).length !== 12
      || unb64url(e.wrappedPrivateKey, 32768).length < (bundle.version === 1 ? 80 : 48)) {
    throw new Error('Invalid encrypted credential parameters');
  }
  return bundle;
}
async function wrappingKey(password, salt, iterations) {
  if (typeof password !== 'string') throw new TypeError('Password must be a string');
  const base = await crypto.subtle.importKey('raw', enc(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base,
    { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
}
export async function generateCredential({ email, password, iterations = MIN_ITERATIONS, algorithm = SIGNATURE_ALGORITHM }) {
  email = emailOf(email);
  if (typeof password !== 'string' || password.length < 12) throw new Error('Password must have at least 12 characters');
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
    throw new Error('Unsupported PBKDF2 iteration count');
  }
  // Web Crypto requires an extractable private key briefly in order to wrap it.
  const params = keyAlgorithm(algorithm);
  let pair;
  try { pair = await crypto.subtle.generateKey(params, true, ['sign', 'verify']); }
  catch (error) { if (error.name === 'NotSupportedError') throw new Error(`Native ${algorithm} is not supported by this runtime`, { cause: error }); throw error; }
  const publicKey = await exportPublicKey(pair.publicKey, algorithm);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const bundle = {
    type: BACKUP_TYPE, version: algorithm === SIGNATURE_ALGORITHM ? 1 : 2, email, publicKey,
    ...(algorithm === SIGNATURE_ALGORITHM ? {} : { algorithm }),
    encryption: { kdf: 'PBKDF2-SHA256', iterations, salt: b64url(salt),
      cipher: 'AES-256-GCM', iv: b64url(iv), wrappedPrivateKey: '' }
  };
  const wrap = await wrappingKey(password, salt, iterations);
  const ciphertext = await crypto.subtle.wrapKey('pkcs8', pair.privateKey, wrap,
    { name: 'AES-GCM', iv, additionalData: aad(bundle), tagLength: 128 });
  bundle.encryption.wrappedPrivateKey = b64url(ciphertext);
  // Only return a non-extractable signing key, never the original extractable handle.
  const privateKey = await unlockCredential(bundle, password);
  return { bundle, privateKey, publicKey };
}
/**
 * New enrollment only: try the server's algorithms in preference order.
 * Explicit algorithm selection is strict. Only a native NotSupportedError during
 * local credential creation permits trying the next allowed algorithm; never
 * retry on password, crypto integrity, storage, enrollment or verification errors.
 * No network calls or persistence. The caller must disclose classical fallback
 * and obtain consent before submitting an enrollment proof.
 */
export async function generateRegistrationCredential({ allowedAlgorithms, algorithm, ...options } = {}) {
  const policy = algorithmPolicy({ allowedAlgorithms });
  if (algorithm !== undefined && !policy.includes(algorithm)) {
    throw new Error('Selected algorithm is not allowed by the server');
  }
  const candidates = algorithm === undefined ? policy : [algorithm];
  const unsupportedAlgorithms = [];
  for (const candidate of candidates) {
    try {
      const credential = await generateCredential({ ...options, algorithm: candidate });
      return { ...credential, algorithm: candidate, unsupportedAlgorithms };
    } catch (error) {
      // generateCredential wraps a NotSupportedError from generateKey with a
      // readable message. Later Web Crypto operations can throw it directly.
      if (error.name !== 'NotSupportedError' && error.cause?.name !== 'NotSupportedError') throw error;
      unsupportedAlgorithms.push(candidate);
    }
  }
  throw new Error(`This browser does not support the required registration algorithms (${candidates.join(', ')}). Use a browser that supports one of these algorithms.`);
}
export async function unlockCredential(bundle, password) {
  validateCredential(bundle);
  const algorithm = algorithmForPublicKey(bundle.publicKey);
  const wrap = await wrappingKey(password, unb64url(bundle.encryption.salt), bundle.encryption.iterations);
  const privateKey = await crypto.subtle.unwrapKey('pkcs8', unb64url(bundle.encryption.wrappedPrivateKey, 32768),
    wrap, { name: 'AES-GCM', iv: unb64url(bundle.encryption.iv),
      additionalData: aad(bundle), tagLength: 128 },
    keyAlgorithm(algorithm), false, ['sign']);
  const pub = await importPublicKey(bundle.publicKey, algorithm);
  const test = enc('BROWSER-KEY-AUTH-LOCAL-PAIR-CHECK-V1');
  const proof = await crypto.subtle.sign(signingAlgorithm(algorithm), privateKey, test);
  if (!await crypto.subtle.verify(signingAlgorithm(algorithm), pub, proof, test)) {
    throw new Error('Private key does not match public key');
  }
  return privateKey;
}
export async function keyIdFromPublicKey(publicKey) {
  const source = jwkThumbprintSource(publicJwk(publicKey));
  const { hash, digest } = signatureProfile(algorithmForPublicKey(publicKey));
  return `jwk-${digest.replace('-', '')}-` + b64url(await crypto.subtle.digest(hash, enc(source)));
}
/** An enrollment authorization token/challenge is issued by the host app, not KeyProve. */
export async function signEnrollment({ email, origin, token, challenge, publicKey, privateKey }) {
  email = emailOf(email);
  const jwk = publicJwk(publicKey);
  if (typeof token !== 'string' || typeof challenge !== 'string') throw new Error('Invalid enrollment challenge');
  const algorithm = algorithmForPublicKey(jwk);
  const msg = enrollmentMessage({ email, origin, token, challenge, publicKey: jwk });
  return b64url(await crypto.subtle.sign(signingAlgorithm(algorithm), privateKey, enc(msg)));
}
/** Sign the *exact* request body string that fetch will transmit. */
export async function signRequest({ url, method = 'GET', body, contentType = 'application/json', nonce,
  privateKey, publicKey, created = Math.floor(Date.now() / 1000) }) {
  const target = new URL(url);
  if (!/^https?:$/.test(target.protocol) || target.hash) throw new Error('Expected a fragment-free HTTP(S) URL');
  method = String(method).toUpperCase();
  if (!/^[A-Z]+$/.test(method)) throw new Error('Invalid HTTP method');
  if (!/^[A-Za-z0-9_-]{43}$/.test(nonce)) throw new Error('Expected a server-issued 32-byte nonce');
  if (body !== undefined && typeof body !== 'string') throw new Error('Request body must be the exact string sent on the wire');
  if ((method === 'GET' || method === 'HEAD') && body !== undefined) throw new Error('GET/HEAD cannot include a body');
  const hasBody = method !== 'GET' && method !== 'HEAD';
  const bodyText = hasBody ? (body ?? '') : undefined;
  const covered = hasBody ? COVERED_POST : COVERED_GET;
  const algorithm = algorithmForPublicKey(publicJwk(publicKey));
  const profile = signatureProfile(algorithm);
  const parameters = [['created', created], ['nonce', nonce],
    ['keyid', await keyIdFromPublicKey(publicKey)], ['alg', algorithm], ['tag', profile.tag]];
  const fields = {};
  const headers = {};
  if (hasBody) {
    const digest = contentDigest(b64(await crypto.subtle.digest(profile.hash, enc(bodyText))), algorithm);
    fields['content-type'] = contentType;
    fields['content-digest'] = digest;
    headers['Content-Type'] = contentType;
    headers['Content-Digest'] = digest;
  }
  const base = signatureBase({ components: covered, parameters, method, targetUri: target.href, fields });
  const sig = await crypto.subtle.sign(signingAlgorithm(algorithm), privateKey, enc(base));
  headers['Signature-Input'] = signatureInput(covered, parameters);
  headers.Signature = signatureHeader(b64(sig));
  return { headers, body: bodyText };
}
/**
 * Two-round-trip API: obtain challenge, then submit signed request.
 * Challenge endpoint request/response: POST JSON {keyId} -> {nonce}.
 * Caller supplies a credential unlocked in memory, not a password.
 */
export async function signedFetch({ url, method = 'GET', body, challengeUrl, privateKey, publicKey,
  fetchImpl = fetch, contentType = 'application/json' }) {
  const uri = new URL(url);
  if (new URL(challengeUrl).origin !== uri.origin) throw new Error('Challenge and request must share an origin');
  const keyId = await keyIdFromPublicKey(publicKey);
  const challengeResponse = await fetchImpl(challengeUrl, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    cache: 'no-store', credentials: 'omit', body: JSON.stringify({ keyId })
  });
  if (!challengeResponse.ok) throw new Error(`Challenge request failed: HTTP ${challengeResponse.status}`);
  const challenge = await challengeResponse.json();
  const signed = await signRequest({ url: uri.href, method, body, contentType,
    nonce: challenge.nonce, privateKey, publicKey });
  return fetchImpl(uri.href, {
    method, headers: signed.headers, cache: 'no-store', credentials: 'omit',
    ...(signed.body === undefined ? {} : { body: signed.body })
  });
}

/** Optional IndexedDB helper. Only encrypted bundles are persisted. */
const DB_NAME = 'keyprove-credentials-v1';
const STORE = 'encryptedKeys';
async function withStore(mode, operation) {
  const db = await new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE, { keyPath: 'email' });
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  try {
    return await new Promise((resolve, reject) => {
      const transaction = db.transaction(STORE, mode);
      const request = operation(transaction.objectStore(STORE));
      transaction.oncomplete = () => resolve(request.result);
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () => reject(transaction.error);
    });
  } finally { db.close(); }
}
export async function saveCredential(bundle) {
  validateCredential(bundle);
  return withStore('readwrite', store => store.put(bundle));
}
export async function getCredential(email) {
  return (await withStore('readonly', store => store.get(emailOf(email)))) || null;
}
export async function listCredentials() {
  return withStore('readonly', store => store.getAll());
}
export async function deleteCredential(email) {
  return withStore('readwrite', store => store.delete(emailOf(email)));
}
