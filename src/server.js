/** KeyProve Node verification. Storage and application policy are provided by the caller. */
import { randomBytes, createHash, createPublicKey, timingSafeEqual, verify as verifySignature } from 'node:crypto';
import {
  COVERED_GET, COVERED_POST, SIGNATURE_ALGORITHM,
  parseSignatureInput, parseSignatureHeader, parseContentDigest, signatureBase, jwkThumbprintSource,
  signatureProfile, algorithmForPublicKey, canonicalPublicJwk, enrollmentMessage, algorithmPolicy
} from './signatures.js';

export class KeyproveError extends Error {
  constructor(code, message = code) { super(message); this.name = 'KeyproveError'; this.code = code; }
}
const fail = (code) => { throw new KeyproveError(code); };
function validNonce(n) { return typeof n === 'string' && /^[A-Za-z0-9_-]{43}$/.test(n); }
function canonicalJwk(publicKey) {
  try {
    const jwk = canonicalPublicJwk(publicKey);
    const algorithm = algorithmForPublicKey(jwk);
    const key = createPublicKey({ key: jwk, format: 'jwk' });
    if (algorithm === SIGNATURE_ALGORITHM
      ? key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1'
      : key.asymmetricKeyType !== algorithm) fail('BAD_PUBLIC_KEY');
    return { jwk, key, algorithm };
  } catch { fail('BAD_PUBLIC_KEY'); }
}
function verifyBytes(algorithm, key, text, signature) {
  if (signature.length !== signatureProfile(algorithm).signatureBytes) return false;
  return algorithm === SIGNATURE_ALGORITHM
    ? verifySignature('sha256', Buffer.from(text, 'utf8'), { key, dsaEncoding: 'ieee-p1363' }, signature)
    : verifySignature(null, Buffer.from(text, 'utf8'), key, signature);
}
export function keyIdFromPublicKey(publicKey) {
  const { jwk, algorithm } = canonicalJwk(publicKey);
  const digest = signatureProfile(algorithm).digest.replace('-', '');
  return `jwk-${digest}-` + createHash(digest).update(jwkThumbprintSource(jwk)).digest('base64url');
}
function header(headers, rawHeaders, lowerName) {
  if (rawHeaders) {
    let matches = 0;
    let value;
    for (let i = 0; i < rawHeaders.length; i += 2) {
      if (String(rawHeaders[i]).toLowerCase() === lowerName) {
        matches++;
        value = rawHeaders[i+1];
      }
    }
    if (matches !== 1 || typeof value !== 'string') fail('BAD_HEADERS');
    return value;
  }
  const candidates = Object.entries(headers || {}).filter(([key]) => key.toLowerCase() === lowerName);
  if (candidates.length !== 1 || typeof candidates[0][1] !== 'string') fail('BAD_HEADERS');
  return candidates[0][1];
}
function optionalHeader(headers, rawHeaders, lowerName) {
  if (rawHeaders) {
    const values = [];
    for (let i = 0; i < rawHeaders.length; i += 2) {
      if (String(rawHeaders[i]).toLowerCase() === lowerName) values.push(rawHeaders[i+1]);
    }
    if (values.length > 1) fail('BAD_HEADERS');
    return values[0];
  }
  const candidates = Object.entries(headers || {}).filter(([key]) => key.toLowerCase() === lowerName);
  if (candidates.length > 1) fail('BAD_HEADERS');
  return candidates[0]?.[1];
}

/** Volatile replay state for one Node process; use a shared atomic store for multiple instances. */
export function createMemoryChallengeStore({ limit = 10_000 } = {}) {
  const items = new Map();
  return {
    async save(nonce, data) {
      const now = Date.now();
      for (const [id, entry] of items) if (entry.expiresAt <= now) items.delete(id);
      if (items.size >= limit) throw new KeyproveError('CHALLENGE_CAPACITY');
      if (items.has(nonce)) throw new KeyproveError('CHALLENGE_COLLISION');
      items.set(nonce, { ...data });
    },
    async consume(nonce) {
      const entry = items.get(nonce);
      items.delete(nonce); // Atomic within a single JavaScript event loop.
      return entry && entry.expiresAt > Date.now() ? entry : null;
    }
  };
}

/**
 * Supply resolveKey(keyId) -> { publicKey: JWK, subject: your-user-id, ... } | null.
 * Supply challengeStore.save(nonce,{keyId,expiresAt}) and .consume(nonce) -> saved | null.
 * The consume operation MUST be atomic across processes when using persistent storage.
 */
export function createVerifier({ resolveKey, expectedOrigin, challengeStore = createMemoryChallengeStore(),
  challengeTtlMs = 60_000, maxClockSkewSeconds = 90, algorithm, allowedAlgorithms } = {}) {
  const policy = algorithmPolicy({ algorithm, allowedAlgorithms });
  // Fail during configuration, not at the first registration or request. The
  // zero-filled value is only a public-key import capability probe, not a credential.
  for (const name of policy) {
    if (name === SIGNATURE_ALGORITHM) continue;
    const profile = signatureProfile(name);
    try {
      canonicalJwk({ kty: 'AKP', alg: profile.webName,
        pub: Buffer.alloc(profile.publicBytes).toString('base64url') });
    } catch (cause) {
      throw new Error(`Native ${name} verification is unavailable; use a supported Node.js runtime`, { cause });
    }
  }
  if (typeof resolveKey !== 'function') throw new TypeError('resolveKey(keyId) callback required');
  if (!challengeStore || typeof challengeStore.save !== 'function' || typeof challengeStore.consume !== 'function') {
    throw new TypeError('An atomic challengeStore with save() and consume() is required');
  }
  const originUrl = expectedOrigin === undefined ? null : new URL(expectedOrigin);
  if (originUrl && (originUrl.origin !== expectedOrigin || !/^https?:$/.test(originUrl.protocol))) {
    throw new Error('expectedOrigin must be a bare HTTP(S) origin');
  }
  if (originUrl && originUrl.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(originUrl.hostname)) {
    throw new Error('HTTPS required outside localhost');
  }
  if (!Number.isSafeInteger(challengeTtlMs) || challengeTtlMs < 1000 || challengeTtlMs > 300000) throw new Error('Invalid TTL');
  async function resolvedKey(keyId) {
    if (!/^jwk-(?:sha256-[A-Za-z0-9_-]{43}|sha512-[A-Za-z0-9_-]{86})$/.test(keyId || '')) fail('UNKNOWN_KEY');
    const record = await resolveKey(keyId);
    if (!record || !record.publicKey || record.revoked === true) fail('UNKNOWN_KEY');
    const { algorithm: actual } = canonicalJwk(record.publicKey);
    if (!policy.includes(actual)) fail('BAD_POLICY');
    if (keyIdFromPublicKey(record.publicKey) !== keyId) fail('UNKNOWN_KEY');
    return record;
  }
  return {
    async issueChallenge(keyId) {
      await resolvedKey(keyId);
      const nonce = randomBytes(32).toString('base64url');
      await challengeStore.save(nonce, { keyId, expiresAt: Date.now() + challengeTtlMs });
      return { nonce, expiresInSeconds: Math.ceil(challengeTtlMs / 1000) };
    },
    async verifyRequest({ method, targetUri, headers, rawHeaders, rawBody = Buffer.alloc(0) }) {
      let url;
      try { url = new URL(targetUri); } catch { fail('BAD_TARGET'); }
      if (!/^https?:$/.test(url.protocol) || url.hash || (originUrl && url.origin !== expectedOrigin)) fail('BAD_TARGET');
      if (url.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) fail('BAD_TARGET');
      if (typeof method !== 'string' || !/^[A-Z]+$/.test(method)) fail('BAD_METHOD');
      if (!(typeof rawBody === 'string' || Buffer.isBuffer(rawBody) || rawBody instanceof Uint8Array)) fail('BAD_BODY');
      const bytes = Buffer.from(rawBody);
      const hasBody = method !== 'GET' && method !== 'HEAD';
      if (!hasBody && bytes.length) fail('BAD_BODY');
      let input, rawSignature;
      try {
        input = parseSignatureInput(header(headers, rawHeaders, 'signature-input'));
        rawSignature = parseSignatureHeader(header(headers, rawHeaders, 'signature'), input.metadata.alg);
      } catch { fail('BAD_SIGNATURE'); }
      const { components, parameters, metadata } = input;
      const expectedComponents = hasBody ? COVERED_POST : COVERED_GET;
      if (components.length !== expectedComponents.length ||
          expectedComponents.some((name, i) => components[i] !== name) ||
          !policy.includes(metadata.alg) || metadata.tag !== signatureProfile(metadata.alg).tag ||
          !validNonce(metadata.nonce) || !Number.isSafeInteger(metadata.created) ||
          Math.abs(Date.now()/1000 - metadata.created) > maxClockSkewSeconds) fail('BAD_POLICY');
      const record = await resolvedKey(metadata.keyid);
      if (algorithmForPublicKey(record.publicKey) !== metadata.alg) fail('BAD_POLICY');
      const profile = signatureProfile(metadata.alg);
      const fields = {};
      if (hasBody) {
        let declared;
        try {
          fields['content-type'] = header(headers, rawHeaders, 'content-type').trim();
          fields['content-digest'] = header(headers, rawHeaders, 'content-digest').trim();
          declared = Buffer.from(parseContentDigest(fields['content-digest'], metadata.alg), 'base64');
        } catch { fail('BAD_DIGEST'); }
        if (declared.length !== (profile.digest === 'sha-256' ? 32 : 64) || !timingSafeEqual(declared, createHash(profile.digest.replace('-', '')).update(bytes).digest())) fail('BAD_DIGEST');
      } else if (optionalHeader(headers, rawHeaders, 'content-digest')) {
        fail('UNSIGNED_DIGEST');
      }
      const base = signatureBase({ components, parameters, method, targetUri: url.href, fields });
      const sig = Buffer.from(rawSignature, 'base64');
      const { key } = canonicalJwk(record.publicKey);
      if (!verifyBytes(metadata.alg, key, base, sig)) fail('BAD_SIGNATURE');
      // Never consume a challenge before checking the signature (prevents unauthenticated burn).
      const challenge = await challengeStore.consume(metadata.nonce);
      if (!challenge || challenge.keyId !== metadata.keyid ||
          !Number.isFinite(challenge.expiresAt) || challenge.expiresAt <= Date.now()) fail('CHALLENGE_USED');
      return { subject: record.subject, keyId: metadata.keyid, record };
    },
    async verifyNodeRequest(req, rawBody = Buffer.alloc(0), { targetUri } = {}) {
      // Caller-supplied targetUri must be reconstructed from trusted routing/proxy configuration.
      // Never use unvalidated Host / X-Forwarded-* headers to invent an absolute URI.
      if (typeof req.url !== 'string' || !req.url.startsWith('/') || req.url.startsWith('//') || req.url.includes('#')) fail('BAD_TARGET');
      if (targetUri === undefined) {
        if (!originUrl) fail('TRUSTED_TARGET_REQUIRED');
        if (req.headers.host !== originUrl.host) fail('BAD_HOST');
        targetUri = new URL(req.url, expectedOrigin).href;
      } else if (typeof targetUri !== 'string' || new URL(targetUri).pathname + new URL(targetUri).search !== req.url) {
        fail('BAD_TARGET');
      }
      return this.verifyRequest({ method: req.method, targetUri,
        headers: req.headers, rawHeaders: req.rawHeaders, rawBody });
    }
  };
}

/** Check signed proof of possession during caller-authorized enrollment. */
export function verifyEnrollmentProof({ email, origin, token, challenge, publicKey, signature }) {
  const { jwk, key, algorithm } = canonicalJwk(publicKey);
  const size = signatureProfile(algorithm).signatureBytes;
  if (typeof email !== 'string' || typeof token !== 'string' || typeof challenge !== 'string'
      || typeof signature !== 'string' || signature.length !== Math.ceil(size * 8 / 6) || !/^[A-Za-z0-9_-]+$/.test(signature)) return false;
  const bytes = Buffer.from(signature, 'base64url');
  if (bytes.toString('base64url') !== signature) return false;
  const text = enrollmentMessage({ email: email.trim().toLowerCase(), origin, token, challenge, publicKey: jwk });
  return verifyBytes(algorithm, key, text, bytes);
}
