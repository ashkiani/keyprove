/**
 * KeyProve's intentionally narrow RFC 9421 HTTP Message Signatures profile.
 * No third-party dependencies. The same signature-base/Structured Field logic
 * is used by browser and Node; independent RFC 9421 vectors are in tests.
 *
 * Supported signing profile: one `sig1` request signature, ECDSA P-256/SHA-256 or ML-DSA,
 * @method + @target-uri, additionally content-type + content-digest for POST.
 * Metadata: created, nonce, keyid, alg, tag. No response signatures or
 * general-purpose RFC 8941 parser are claimed. Other conformant signatures
 * may be rejected as outside this application's verification policy.
 */
export const SIGNATURE_LABEL = 'sig1';
export const SIGNATURE_TAG = 'keyprove-v1';
export const SIGNATURE_ALGORITHM = 'ecdsa-p256-sha256';
export const SIGNATURE_ALGORITHMS = Object.freeze([
  SIGNATURE_ALGORITHM, 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'
]);
const profiles = Object.freeze(Object.fromEntries([
  [SIGNATURE_ALGORITHM, { signatureBytes: 64, publicBytes: 32, webName: 'ECDSA', hash: 'SHA-256', digest: 'sha-256', tag: SIGNATURE_TAG }],
  ...[[44, 1312, 2420], [65, 1952, 3309], [87, 2592, 4627]].map(([n, publicBytes, signatureBytes]) =>
    [`ml-dsa-${n}`, { publicBytes, signatureBytes, webName: `ML-DSA-${n}`, hash: 'SHA-512', digest: 'sha-512', tag: 'keyprove-v2' }])
].map(([name, profile]) => [name, Object.freeze(profile)])));
export function signatureProfile(algorithm = SIGNATURE_ALGORITHM) {
  if (typeof algorithm !== 'string' || !Object.hasOwn(profiles, algorithm)) throw new Error('Unsupported signature algorithm');
  return profiles[algorithm];
}
export function algorithmPolicy({ algorithm, allowedAlgorithms } = {}) {
  if (algorithm !== undefined && allowedAlgorithms !== undefined) throw new TypeError('Specify algorithm or allowedAlgorithms, not both');
  const values = allowedAlgorithms !== undefined ? allowedAlgorithms : [algorithm === undefined ? SIGNATURE_ALGORITHM : algorithm];
  if (!Array.isArray(values) || !values.length || new Set(values).size !== values.length ||
      values.some(value => !SIGNATURE_ALGORITHMS.includes(value))) throw new TypeError('Invalid signature algorithm policy');
  return Object.freeze([...values]);
}
export function algorithmForPublicKey(jwk) {
  if (jwk?.kty === 'EC' && jwk.crv === 'P-256') return SIGNATURE_ALGORITHM;
  if (jwk?.kty === 'AKP' && typeof jwk.alg === 'string') {
    const algorithm = jwk.alg.toLowerCase();
    if (algorithm !== SIGNATURE_ALGORITHM && SIGNATURE_ALGORITHMS.includes(algorithm) &&
        jwk.alg === signatureProfile(algorithm).webName) return algorithm;
  }
  throw new Error('Unsupported public key');
}
// Canonical unpadded base64url, including the unused trailing bits.
function validPublicBytes(value, bytes) {
  if (typeof value !== 'string' || value.length !== Math.ceil(bytes * 8 / 6) || !/^[A-Za-z0-9_-]+$/.test(value)) return false;
  const spare = value.length * 6 - bytes * 8;
  const last = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'.indexOf(value.at(-1));
  return (last & ((1 << spare) - 1)) === 0;
}
export function canonicalPublicJwk(jwk) {
  const algorithm = algorithmForPublicKey(jwk);
  if ('d' in jwk || 'priv' in jwk || 'k' in jwk) throw new Error('Private key material is not accepted');
  if (algorithm === SIGNATURE_ALGORITHM) {
    if (!validPublicBytes(jwk.x, 32) || !validPublicBytes(jwk.y, 32)) throw new Error('Invalid P-256 public key');
    return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
  }
  if (!validPublicBytes(jwk.pub, signatureProfile(algorithm).publicBytes)) throw new Error('Invalid ML-DSA public key');
  return { kty: 'AKP', alg: jwk.alg, pub: jwk.pub };
}
export function enrollmentMessage({ email, origin, token, challenge, publicKey }) {
  const jwk = canonicalPublicJwk(publicKey);
  const algorithm = algorithmForPublicKey(jwk);
  return (algorithm === SIGNATURE_ALGORITHM
    ? ['ENROLL-V1', new URL(origin).origin, email, token, challenge, jwk.x, jwk.y]
    : ['ENROLL-V2', new URL(origin).origin, email, token, challenge, algorithm, jwkThumbprintSource(jwk)]).join('\n');
}

export const COVERED_GET = Object.freeze(['@method', '@target-uri']);
export const COVERED_POST = Object.freeze(['@method', '@target-uri', 'content-type', 'content-digest']);
const ALLOWED_PARAMS = new Set(['created', 'nonce', 'keyid', 'alg', 'tag']);
const OWS = /^[ \t]+|[ \t]+$/g;

function fail(detail) { throw new Error(`Invalid HTTP signature: ${detail}`); }
function sfString(value) {
  if (typeof value !== 'string' || !/^[\x20-\x7e]*$/.test(value)) fail('non-ASCII Structured Field string');
  return `"${value.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`;
}
function sfInteger(value) {
  if (!Number.isSafeInteger(value) || Math.abs(value) > 999999999999999) fail('invalid Structured Field integer');
  return String(value);
}
export function serializeInnerList(components, parameters) {
  if (!Array.isArray(components) || !components.length || new Set(components).size !== components.length) {
    fail('duplicate or empty covered components');
  }
  const members = components.map(sfString).join(' ');
  const seen = new Set();
  let output = `(${members})`;
  for (const [key, value] of parameters) {
    if (!ALLOWED_PARAMS.has(key) || seen.has(key)) fail('unknown or duplicate signature parameter');
    seen.add(key);
    output += `;${key}=${key === 'created' ? sfInteger(value) : sfString(value)}`;
  }
  return output;
}
export function signatureInput(components, parameters) {
  return `${SIGNATURE_LABEL}=${serializeInnerList(components, parameters)}`;
}
export function signatureBase({ components, parameters, method, targetUri, fields = {}, status }) {
  const lines = [];
  if (!Array.isArray(components) || new Set(components).size !== components.length) fail('duplicate components');
  for (const name of components) {
    let value;
    switch (name) {
      case '@method': value = method; break;
      case '@target-uri': value = targetUri; break;
      // @status included for verification of the official RFC ECDSA test vector;
      // the KeyProve application itself only signs HTTP requests.
      case '@status': value = status === undefined ? undefined : String(status); break;
      default:
        if (!/^[a-z][a-z0-9-]*$/.test(name)) fail('unsupported component');
        value = fields[name];
        if (typeof value === 'string') value = value.replace(OWS, '');
    }
    if (typeof value !== 'string' || !/^[\x20-\x7e]*$/.test(value)) fail(`missing or invalid ${name}`);
    lines.push(`${sfString(name)}: ${value}`);
  }
  lines.push(`"@signature-params": ${serializeInnerList(components, parameters)}`);
  return lines.join('\n'); // RFC 9421 §2.5: no newline after final line.
}

// Purpose-built RFC 8941 parser for a single Dictionary member whose value is
// an Inner List of String Items and the five typed metadata parameters above.
// It parses typed Structured Fields, not a regex extracted from the header.
export function parseSignatureInput(header) {
  if (typeof header !== 'string' || header.length > 2048) fail('missing or oversized Signature-Input');
  let i = 0;
  const skipOWS = () => { while (header[i] === ' ' || header[i] === '\t') i++; };
  const readString = () => {
    if (header[i++] !== '"') fail('expected string');
    let result = '';
    while (i < header.length) {
      let c = header[i++];
      if (c === '"') return result;
      if (c === '\\') {
        c = header[i++];
        if (c !== '"' && c !== '\\') fail('invalid string escape');
      }
      if (!c || !/^[\x20-\x7e]$/.test(c)) fail('invalid string character');
      result += c;
    }
    fail('unterminated string');
  };
  const readKey = () => {
    const m = /^[a-z*][a-z0-9_.*-]*/.exec(header.slice(i));
    if (!m) fail('invalid dictionary/parameter key');
    i += m[0].length;
    return m[0];
  };
  skipOWS();
  if (readKey() !== SIGNATURE_LABEL || header[i++] !== '=' || header[i++] !== '(') {
    fail('expected sig1 Inner List');
  }
  const components = [];
  while (header[i] !== ')') {
    if (components.length >= 12) fail('too many components');
    components.push(readString());
    if (header[i] === ')') break;
    if (header[i] !== ' ') fail('expected Inner List separator');
    while (header[i] === ' ') i++;
    if (header[i] === ')') fail('trailing Inner List space');
  }
  if (header[i++] !== ')' || components.length === 0 || new Set(components).size !== components.length) {
    fail('invalid covered component list');
  }
  const parameters = [];
  const parsed = Object.create(null);
  while (header[i] === ';') {
    i++;
    const key = readKey();
    if (!ALLOWED_PARAMS.has(key) || Object.hasOwn(parsed, key)) fail('duplicate or unsupported parameter');
    if (header[i++] !== '=') fail('missing parameter value');
    let value;
    if (key === 'created') {
      const match = /^-?(?:0|[1-9][0-9]{0,14})/.exec(header.slice(i));
      if (!match) fail('invalid timestamp');
      i += match[0].length;
      value = Number(match[0]);
      sfInteger(value);
    } else value = readString();
    parameters.push([key, value]);
    parsed[key] = value;
  }
  skipOWS();
  if (i !== header.length) fail('unexpected header suffix or multiple signatures');
  if (parameters.length !== 5 || ![...ALLOWED_PARAMS].every(k => Object.hasOwn(parsed, k))) {
    fail('missing required metadata');
  }
  return { components, parameters, metadata: parsed };
}
export function signatureHeader(signatureBytesBase64) {
  if (typeof signatureBytesBase64 !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(signatureBytesBase64)) {
    fail('bad signature bytes');
  }
  return `${SIGNATURE_LABEL}=:${signatureBytesBase64}:`;
}
export function parseSignatureHeader(header, algorithm = SIGNATURE_ALGORITHM) {
  const { signatureBytes } = signatureProfile(algorithm);
  const length = 4 * Math.ceil(signatureBytes / 3);
  if (typeof header !== 'string' || header.length > length + 32) fail('missing or oversized Signature');
  const m = /^[ \t]*sig1=:([A-Za-z0-9+/]+={0,2}):[ \t]*$/.exec(header);
  if (!m || m[1].length !== length || !validBase64(m[1], signatureBytes)) fail('incorrect signature length or encoding');
  return m[1];
}
function validBase64(value, bytes) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(value) ||
      value.length !== 4 * Math.ceil(bytes / 3)) return false;
  const padding = (3 - bytes % 3) % 3;
  if (padding && !value.endsWith('='.repeat(padding))) return false;
  const raw = padding ? value.slice(0, -padding) : value;
  return validPublicBytes(raw.replaceAll('+', '-').replaceAll('/', '_'), bytes);
}
export function contentDigest(base64, algorithm = SIGNATURE_ALGORITHM) {
  const { digest } = signatureProfile(algorithm);
  if (!validBase64(base64, digest === 'sha-256' ? 32 : 64)) fail('invalid content digest');
  return `${digest}=:${base64}:`;
}
export function parseContentDigest(header, algorithm = SIGNATURE_ALGORITHM) {
  if (typeof header !== 'string' || header.length > 160) fail('missing Content-Digest');
  const { digest } = signatureProfile(algorithm);
  const m = /^[ \t]*(sha-256|sha-512)=:([A-Za-z0-9+/]+={0,2}):[ \t]*$/.exec(header);
  if (!m || m[1] !== digest || !validBase64(m[2], digest === 'sha-256' ? 32 : 64)) fail('invalid Content-Digest dictionary');
  return m[2];
}
// RFC 7638 JWK thumbprint JSON: deterministic keyid, compatible with existing
// v1 encrypted backups and existing database user public-key records.
export function jwkThumbprintSource(jwk) {
  if (jwk?.kty === 'AKP') {
    const key = canonicalPublicJwk(jwk);
    return JSON.stringify({ alg: key.alg, kty: key.kty, pub: key.pub });
  }
  if (jwk?.kty !== 'EC' || jwk?.crv !== 'P-256'
      || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') fail('invalid JWK');
  return JSON.stringify({ crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y });
}
