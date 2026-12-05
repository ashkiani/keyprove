# KeyProve

KeyProve is a framework-independent proof-of-possession authentication library for Node.js and browsers. It uses [RFC 9421 HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html): the client signs each protected request with a private key and the server verifies it using a registered public key. Single-use challenges prevent replay of previously accepted requests.

KeyProve also supplies optional end-to-end enrollment: administrator-issued invitations, browser-generated and password-encrypted private keys, public-key registration, and minimal registration, invitation, and unlock interfaces. The host application decides which routes to expose and what authenticated users are authorized to do.

**No database, HTTP framework, or frontend framework is required.** Persistence and HTTP communication are provided through callbacks. The package has no third-party runtime dependencies.

> **Security:** KeyProve implements a constrained RFC 9421 signing profile, not every optional RFC feature. It has not undergone an independent security audit. Use HTTPS outside localhost, rate-limit public endpoints, and review the [security considerations](#security-considerations) before production use.

## Requirements

- Node.js 20 or newer for the original ECDSA mode. For ML-DSA use an up-to-date Node.js 24 LTS or newer with native ML-DSA and AKP JWK support (tested on Node.js 24.11.1).
- Modern browsers with Web Crypto, IndexedDB, and ES modules for browser credentials and optional UI. ML-DSA additionally requires native Web Crypto key generation, raw-public import/export, PKCS#8 wrapping/unwrapping and signing; availability varies by browser/version. The built-in registration UI tries the server's permitted algorithms in order and requires confirmation before selecting ECDSA when ML-DSA is also offered. A PQ-only policy fails on an unsupported browser. Existing credentials never fall back.
- A trustworthy browser origin and HTTPS for deployment. Localhost HTTP is suitable for local development.

## Install

```sh
npm install @ashkiani/keyprove
```

```js
import { createKeyprove, createMemoryStorage } from '@ashkiani/keyprove/server';
```

The browser module is available as `@ashkiani/keyprove/browser`, and the optional browser UI as `@ashkiani/keyprove/ui`. They can be bundled or served on the application's origin as described below.

## Complete flow

1. **Invitation:** An administrator authorizes an email address. KeyProve generates a random invitation token, stores **only its SHA-256 hash** through the host's storage callback, and returns the plaintext token once for the administrator to deliver.
2. **Enrollment:** The user enters the email and token. KeyProve checks the saved invitation and issues a short-lived enrollment token and challenge.
3. **Browser keys:** KeyProve's browser code creates an ECDSA P-256 or ML-DSA key pair according to the selected algorithm, encrypts the private key with a password-derived AES-256-GCM key, and signs the enrollment data. The private key and password are not sent to the server.
4. **Registration:** KeyProve verifies the proof, atomically consumes the invitation and enrollment token, and saves the registered public key through a callback.
5. **Unlock:** The browser unlocks its encrypted private key into a non-extractable Web Crypto `CryptoKey` in memory.
6. **Protected request:** The browser requests a one-time challenge and signs the actual HTTP request. KeyProve verifies the signature and atomically consumes the challenge; the host application then applies its authorization policy.

The encrypted credential can be exported and imported on another browser or device. Deleting a local credential does **not** revoke its registered public key on the server.

## Server configuration

```js
const keyprove = createKeyprove({
  adminToken: process.env.KEYPROVE_ADMIN_TOKEN,
  // expectedOrigin: 'https://api.example.com', // optional
  storage: {
    async save(type, id, record) { /* insert record; reject duplicate ID */ },
    async get(type, id) { /* return record or null */ },
    async consume(type, id) { /* atomically return-and-delete, or null */ }
  }
});
```

The storage callbacks are **application-supplied**, so they can use MongoDB, SQL, files, or another system. KeyProve defines its records and controls expiration and single use. Supported record types are `invitation`, `enrollment`, `publicKey`, and `challenge`.

| Callback | Required behavior |
|---|---|
| `save(type, id, record)` | **Create-only:** do not overwrite existing records with the same `(type, id)`. Reject duplicates. |
| `get(type, id)` | Return the stored record or `null`, without mutating it. |
| `consume(type, id)` | **Atomically** remove and return the record once, or return `null`. This must be atomic across all server processes sharing the same storage. |

KeyProve stores a hash of the plaintext invitation token. Your database does not need to store recoverable invitation codes. The administrator must copy or deliver the code when issued. Record expiry is enforced by KeyProve even if the storage layer has no TTL mechanism.

`createMemoryStorage()` is included for single-process demonstrations and testing. It loses registrations on restart and must **not** be used as a persistent or multi-instance authentication store.

### Classical and post-quantum authentication (v1.1)

ECDSA remains the default for backward compatibility. Choose a single algorithm on the server to enforce it for new registrations, challenge issuance and protected requests:

```js
const keyprove = createKeyprove({
  adminToken: process.env.KEYPROVE_ADMIN_TOKEN,
  storage,
  algorithm: 'ml-dsa-65' // or ml-dsa-44, ml-dsa-87, ecdsa-p256-sha256
});
```

The same options are available on `createVerifier()`. To allow an explicit migration period, use `allowedAlgorithms` **instead of** `algorithm`:

```js
const keyprove = createKeyprove({
  adminToken: process.env.KEYPROVE_ADMIN_TOKEN,
  storage,
  allowedAlgorithms: ['ml-dsa-65', 'ecdsa-p256-sha256']
});
```

`allowedAlgorithms` is an ordered list: the first entry is the server's highest preference for new registration. The built-in registration UI tries each permitted algorithm in order using native Web Crypto, continuing only when local credential generation reports `NotSupportedError`. For example, with `['ml-dsa-65', 'ml-dsa-44', 'ecdsa-p256-sha256']`, a browser that supports ML-DSA-44 but not ML-DSA-65 registers with ML-DSA-44. If neither is supported, the UI warns that ECDSA is not post-quantum resistant, recommends using a browser with the required ML-DSA support, and asks the user to confirm before submitting enrollment. Cancelling leaves the invitation available for another registration attempt. If no allowed algorithm is supported, registration fails. Other cryptographic, enrollment, storage and authentication errors do not trigger fallback.

An explicit `algorithm` passed to `mountRegistration()` is a strict override within the server's permitted list; it does not fall back. Put ML-DSA before ECDSA if you want to prefer post-quantum authentication. An ECDSA-first list intentionally prefers classical authentication even on a PQ-capable browser. The server exposes its policy in `startRegistration().allowedAlgorithms` and independently enforces membership, not the client's claimed capabilities or preference. A custom client can deliberately select any allowed algorithm. A mixed policy permits classical authentication, so it is **not** a PQ-only policy and is not a hybrid dual-signature mode. Unsupported server configurations fail at startup. Algorithm selection applies only to new enrollment; an existing credential remains bound to its registered algorithm.

For a custom client:

```js
import { generateCredential } from '@ashkiani/keyprove/browser';

const credential = await generateCredential({
  email: 'alice@example.com',
  password, // strong, user-supplied passphrase
  algorithm: 'ml-dsa-65'
});
// signEnrollment(), unlockCredential(), signRequest() and signedFetch()
// infer the algorithm from the public key or encrypted credential.
```

For a custom registration UI that follows the server's preference order, use `generateRegistrationCredential({ email, password, allowedAlgorithms: start.allowedAlgorithms })` from `@ashkiani/keyprove/browser` instead. It returns the same credential fields plus `algorithm` and `unsupportedAlgorithms` (the higher-preference algorithms that were tried but unavailable). It only creates a credential locally; your UI must disclose classical fallback and obtain user consent before sending the enrollment proof. `generateCredential()` remains a strict single-algorithm API.

| HTTP signature algorithm | Raw public key | Raw signature | Base64 signature | Body digest |
|---|---:|---:|---:|---|
| `ecdsa-p256-sha256` | 64 bytes (x + y) | 64 | 88 | SHA-256 |
| `ml-dsa-44` | 1,312 bytes | 2,420 | 3,228 | SHA-512 |
| `ml-dsa-65` | 1,952 bytes | 3,309 | 4,412 | SHA-512 |
| `ml-dsa-87` | 2,592 bytes | 4,627 | 6,172 | SHA-512 |

ML-DSA uses the IANA registered RFC 9421 algorithm identifiers and pure ML-DSA with the empty context (not HashML-DSA). The PQ profiles use `tag="keyprove-v2"`, SHA-512 body digests and SHA-512 JWK thumbprints (`jwk-sha512-` prefix). Public JWKs follow RFC 9964 (`kty: 'AKP'`, `alg: 'ML-DSA-65'`, `pub: '...'`); the original EC JWKs, SHA-256 identifiers, enrollment messages and `keyprove-v1` signatures remain unchanged. SHA-512 strengthens the digest and identifier collision margin without changing the ML-DSA signing algorithm.

ML-DSA encrypted backups use version 2, binding the algorithm and public key to the encrypted PKCS#8 private key through AES-GCM additional authenticated data. The password-based PBKDF2-SHA256 parameters, AES-256-GCM and IndexedDB database are retained. The existing 600,000–2,000,000 iteration range is configurable at credential generation; a high-entropy password is essential. A 256-bit cipher key does not imply a 256-bit password. Invitation tokens (192 random bits), challenges (256 random bits) and admin-token handling retain the existing workflow; the update does not claim that every surrounding mechanism provides the same security category as ML-DSA.

**Migration:** Existing v1 encrypted backups and server-side EC records continue to work with ECDSA enabled. To migrate, export the old backup, enable the desired ML-DSA algorithm alongside ECDSA temporarily, issue a new invitation and generate/register a new key. Verify a signed request with the new credential, revoke the old public key through the host application, and remove ECDSA from the server policy when ready. The UI retains its one-local-credential-per-email behavior and warns before replacement. No automatic conversion, silent fallback or server-side revocation is performed. Update any host schemas that assume fixed EC coordinates, SHA-256 key IDs (new IDs are 97 characters), small signature fields or fixed credential versions. Serve updated browser assets together with the updated server package.

**Deployment:** Check HTTP header limits end to end: ML-DSA-87 alone uses 6,179 characters in the Signature value including the RFC field wrapper. Allow enough space for other headers and enrollment JSON. HTTPS remains mandatory outside localhost; TLS configuration and post-quantum server certificates are outside KeyProve. Benchmark on your target infrastructure before selecting a production algorithm.

### Operations

```js
// Must be called only after the host authorizes an admin request.
const invitation = await keyprove.issueRegistrationToken({
  email: 'alice@example.com',
  adminToken: process.env.KEYPROVE_ADMIN_TOKEN
});
// { email, token, expiresAt } — show the token to the administrator only.

const start = await keyprove.startRegistration({
  email, invitationToken, origin: 'https://api.example.com'
});
// { token, challenge, origin, allowedAlgorithms, expiresInSeconds }

const registration = await keyprove.finishRegistration({
  email, token: start.token, challenge: start.challenge, publicKey, signature
});
// { email, keyId }; KeyProve calls storage.save('publicKey', keyId, record).

const challenge = await keyprove.issueChallenge(keyId);
const identity = await keyprove.verifyRequest({
  method, targetUri, headers, rawHeaders, rawBody
});
// identity.subject, identity.keyId, identity.record
```

The registration signature is created by `signEnrollment()` in the browser. Applications should never use the invitation code as an authentication credential for protected requests.

### No hardcoded routes or response format dependencies

The host can invoke KeyProve operations directly or use `handle()`, which accepts generic request and response callbacks:

```js
// Your application's route handler determines when this is called.
await keyprove.handle('registration-start', {
  readRequest: async () => ({
    method: req.method,
    headers: req.headers,
    body: req.body,                        // Parsed JSON or JSON text
    origin: 'https://api.example.com'      // Trusted backend origin
  }),
  sendResponse: ({ status, headers, body }) => {
    res.status(status).set(headers).send(body);  // Express example only
  }
});
```

Supported `handle()` actions are `admin-invite`, `registration-start`, `registration-finish`, `challenge`, `registration-page`, `login-page`, `admin-page`, and `asset`. The administrator invitation action expects `Authorization: Bearer <admin token>`; the token must be provided by the host from an appropriate secret source such as an environment variable. Do not accept an admin token in a URL query string.

`handle()` returns `{ status, headers, body }` if no `sendResponse` callback is supplied. It neither defines routes nor creates an HTTP server. For a runnable example using only Node.js built-ins, see [examples/server.js](examples/server.js).

### Per-request verification without a fixed expected origin

`expectedOrigin` is optional. KeyProve **always** requires the RFC 9421 signature to cover `@method` and `@target-uri` and always enforces one-time challenges. If configured, `expectedOrigin` additionally restricts signed requests to that backend origin.

When omitted, the application must provide the **trusted absolute target URI**:

```js
const identity = await keyprove.verifyNodeRequest(req, rawBody, {
  targetUri: `https://api.example.com${req.url}` // Based on trusted server configuration
});
```

Do not construct that URI by blindly trusting `Host`, `Origin`, `Forwarded`, or `X-Forwarded-*` headers. `rawBody` must be the **exact received bytes**. KeyProve does not decide whether a route requires authentication, and it does not enforce application-specific user permissions.

## Ready-to-use pages and browser code

Optional pages include:

- **Invitation page:** Administrator enters their authorization token and the email address; the newly issued invitation is displayed once.
- **Registration page:** User enters email, invitation, and a password. Browser generates and encrypts keys; server verifies enrollment and stores the public key.
- **Unlock page:** User selects a credential stored in IndexedDB and enters its password. Local encrypted key export, import, and deletion are also available.

The host chooses the routes. To serve a registration page through the response callback:

```js
await keyprove.handle('registration-page', {
  pageOptions: {
    assetsBase: '/auth/assets',
    registrationStart: '/auth/register/start',
    registrationFinish: '/auth/register/finish'
  },
  sendResponse: ({ status, headers, body }) => res.status(status).set(headers).send(body)
});
```

Serve the JavaScript and stylesheet through the same callback interface:

```js
await keyprove.handle('asset', {
  asset: 'ui.js', // Also browser.js, signatures.js, ui.css
  sendResponse: ({ status, headers, body }) => res.status(status).set(headers).send(body)
});
```

The HTML page imports `ui.js`, which imports `browser.js` and `signatures.js`. Serve all these assets at the configured `assetsBase` **on the same origin as the page**. Do not expose all of `node_modules` as a web-accessible directory.

### Embed the UI in an existing frontend

The optional browser UI is also available as plain ES modules (no React or bundler required):

```js
import { mountLogin, mountRegistration } from '/auth/assets/ui.js';

mountLogin({
  container: document.getElementById('login'),
  onUnlock: ({ email, privateKey, publicKey }) => {
    // Keep privateKey in page memory and pass it to signedFetch().
  },
  onLock: () => {
    // Clear the host application's reference to the unlocked key.
  }
});

mountRegistration({
  container: document.getElementById('register'),
  startUrl: '/auth/register/start',
  finishUrl: '/auth/register/finish'
});
```

`mountAdmin()` is also available. For custom interfaces, import `generateCredential()`, `unlockCredential()`, `saveCredential()`, `signEnrollment()`, and `signedFetch()` from `@ashkiani/keyprove/browser` instead.

The browser generates the key pair; **the Node server never receives the plaintext private key or the unlock password**. The optional unlock page keeps its key available in that page's memory. For an existing single-page frontend, use the embedded `onUnlock` callback so the host app can use the key for future signed requests without navigating away. Encrypted IndexedDB storage is origin-specific.

## Runnable local example

The repository includes a small HTTP application under `examples/server.js` that uses the public package API and in-memory storage for testing:

```sh
npm run demo
```

Visit `http://localhost:3130/auth/admin`, enter the administrator token printed in the terminal, issue an invitation, then open `/auth/register` to register and `/auth/login` to unlock and test a signed request. Restarting this example clears all registrations.

Select a post-quantum algorithm for the local demo (PowerShell):

```powershell
$env:KEYPROVE_ALGORITHM = 'ml-dsa-65'
npm run demo
```

On Bash: `KEYPROVE_ALGORITHM=ml-dsa-65 npm run demo`.

To test ordered preferences and browser fallback in the demo (PowerShell):

```powershell
Remove-Item Env:KEYPROVE_ALGORITHM -ErrorAction SilentlyContinue
$env:KEYPROVE_ALLOWED_ALGORITHMS = 'ml-dsa-65,ml-dsa-44,ecdsa-p256-sha256'
npm run demo
```

On Bash: `KEYPROVE_ALLOWED_ALGORITHMS=ml-dsa-65,ml-dsa-44,ecdsa-p256-sha256 npm run demo` (unset `KEYPROVE_ALGORITHM` first). Do not set both environment variables. A browser without the offered ML-DSA capabilities should display the warning before classical enrollment; a capable browser should register using the highest supported preference. Use separate test accounts or export existing local credentials before replacement.

Run automated tests with `npm test`. The suite runs the classical regression tests on older Node releases and skips native PQ cases when unavailable. On an ML-DSA-capable runtime, `npm run test:pq` requires the native PQ cases to run. The tests exercise the browser module through Node Web Crypto; test the actual target browser and deployment separately.

## Existing lower-level API

The v0.1.0 API remains exported:

- `@ashkiani/keyprove/server`: `createVerifier()`, `createMemoryChallengeStore()`, `verifyEnrollmentProof()`, `keyIdFromPublicKey()` and `KeyproveError`.
- `@ashkiani/keyprove/browser`: `generateCredential()`, `generateRegistrationCredential()`, `unlockCredential()`, `saveCredential()`, `getCredential()`, `listCredentials()`, `deleteCredential()`, `validateCredential()`, `signEnrollment()`, `signRequest()`, `signedFetch()`, `keyIdFromPublicKey()`.
- `@ashkiani/keyprove/signatures`: the existing RFC 9421 signature helpers.

The original encrypted credential backup format and existing ECDSA RFC 9421 signing profile are unchanged. Version 2 backups and the ML-DSA signing profiles are additive.

## Security considerations

- **Invitation authentication:** Admin-token checks do not replace network protections and rate limiting. Use a long randomly generated admin token from a protected server-side secret, transmit it over HTTPS, and do not expose it to non-admin users. Protect administrative and registration endpoints against abuse.
- **Enrollment is not email ownership verification:** Possession of an invitation token authorizes enrollment for the associated email; KeyProve does not deliver an email or verify that its recipient owns that mailbox. Choose a trusted delivery method.
- **Persistent atomic operations:** `consume()` must be atomic across instances. `save()` must enforce uniqueness; database outages or failures between consuming an invitation and storing a key can require the administrator to issue another invitation. Multi-record transactions are not provided by this generic callback interface.
- **Password-protected browser keys:** Encrypted credential backups are vulnerable to offline password guessing if passwords are weak. `extractable: false` prevents ordinary Web Crypto export but does not stop malicious same-origin code from using an unlocked key.
- **HTTPS and JavaScript integrity:** Use HTTPS in deployed environments. Signed requests do not protect against compromised frontend JavaScript, a compromised server, or an attacker controlling the user's device.
- **Signed target integrity:** Preserve the exact request content bytes and supply a trusted absolute target URI when `expectedOrigin` is omitted. Do not confuse the backend's intended destination with browser `Origin`/CORS policy.
- **Replay and concurrency:** One challenge per protected request; a valid signature is verified before consuming its nonce. External storage must enforce atomic consumption.
- **Authorization and revocation:** Successful cryptographic authentication does not imply permission to perform an operation. The host application decides access policy and how keys are revoked. Local deletion does not revoke server-side keys.
- **Deployment:** The packaged pages are optional and minimal. Applications are responsible for secure hosting, CSRF considerations for any cookie-authenticated administrative features, input/body limits, rate limiting, monitoring, and origin policy.

## Standards

- [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html): HTTP Message Signatures. KeyProve supports one `sig1` request signature with ECDSA P-256/SHA-256 or ML-DSA and mandatory metadata (`created`, `nonce`, `keyid`, `alg`, `tag`).
- [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html): signed `Content-Digest` for request bodies.
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final): ML-DSA digital signatures.
- [IANA HTTP Signature Algorithms](https://www.iana.org/assignments/http-message-signature): registered ML-DSA HTTP signature identifiers.
- [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html): ML-DSA AKP JWK representation and thumbprint members.
- [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html): JWK thumbprints used for key IDs.

KeyProve enforces a stricter request-signing profile than the general-purpose RFC, and does not implement all possible algorithms, HTTP components, or response signatures. It is not an independently audited authentication product.

## License

MIT. See [LICENSE](LICENSE).
