/**
 * Git Sync Encrypted — crypto module.
 *
 * Standalone: WebCrypto only (globalThis.crypto.subtle). No import of
 * "obsidian" and no import of any other plugin file, so it can be tested
 * directly with Node (v19+ exposes WebCrypto globally).
 *
 * File format (encryptFile):
 *   ASCII "GSENC1" (6 bytes) || nonce (12 bytes, random) || ciphertext+tag
 *   AES-256-GCM, tag 16 bytes appended by AES-GCM, AAD = UTF-8(aadPath).
 *
 * DEK wrapping (wrapDEK): base64url(iv(12) || ciphertext+tag), AES-256-GCM,
 * no AAD.
 *
 * Device wrapping (wrapDEKForDevice): ephemeral ECDH P-256 + HKDF-SHA-256
 * (info "git-sync-encrypted-dek-v1") -> AES-256-GCM key -> wrap DEK.
 * Encoding: base64url(ephPub SPKI DER || iv(12) || ciphertext+tag).
 */

export const ENC_MAGIC = "GSENC1";

const MAGIC_BYTES = new TextEncoder().encode(ENC_MAGIC);
const NONCE_LEN = 12;
const TAG_LEN = 16;
const DEK_LEN = 32;
const PBKDF2_ITERATIONS = 600000;
const HKDF_INFO = "git-sync-encrypted-dek-v1";

/* ------------------------------------------------------------------ */
/* base64url helpers (pure JS: no Buffer, no btoa — works in Node,     */
/* desktop Obsidian and mobile Obsidian alike)                         */
/* ------------------------------------------------------------------ */

const B64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL_RE = /^[A-Za-z0-9_-]*$/;

export function encodeB64Url(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error("encodeB64Url: input must be a Uint8Array");
  }
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += B64_ALPHABET[b0 >> 2];
    out += B64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
    if (i + 1 < bytes.length) out += B64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)];
    if (i + 2 < bytes.length) out += B64_ALPHABET[b2 & 0x3f];
  }
  // base64url: no padding, "+" -> "-", "/" -> "_"
  return out.replace(/\+/g, "-").replace(/\//g, "_");
}

export function decodeB64Url(str: string): Uint8Array<ArrayBuffer> {
  if (typeof str !== "string" || str.length === 0) {
    throw new Error("decodeB64Url: input must be a non-empty base64url string");
  }
  if (!B64URL_RE.test(str)) {
    throw new Error(
      "decodeB64Url: invalid base64url string (allowed: A-Z a-z 0-9 - _)"
    );
  }
  if (str.length % 4 === 1) {
    throw new Error("decodeB64Url: invalid base64url length");
  }
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const out = new Uint8Array(Math.floor((padded.length * 3) / 4) - (padded.endsWith("==") ? 2 : padded.endsWith("=") ? 1 : 0));
  let o = 0;
  for (let i = 0; i < padded.length; i += 4) {
    const c = (ch: string): number => {
      if (ch === "=") return 0;
      const v = B64_ALPHABET.indexOf(ch);
      if (v < 0) throw new Error("decodeB64Url: invalid base64 character");
      return v;
    };
    const n =
      (c(padded[i]) << 18) |
      (c(padded[i + 1]) << 12) |
      (c(padded[i + 2]) << 6) |
      c(padded[i + 3]);
    out[o++] = (n >> 16) & 0xff;
    if (padded[i + 2] !== "=") out[o++] = (n >> 8) & 0xff;
    if (padded[i + 3] !== "=") out[o++] = n & 0xff;
  }
  return out.slice(0, o);
}

/* ------------------------------------------------------------------ */
/* internals                                                           */
/* ------------------------------------------------------------------ */

function subtle(): SubtleCrypto {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new Error("WebCrypto (crypto.subtle) is not available in this environment");
  }
  return c.subtle;
}

function randomBytes(len: number): Uint8Array<ArrayBuffer> {
  const buf = new Uint8Array(len);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

function assertKey(key: unknown, name: string): asserts key is CryptoKey {
  if (!key || typeof key !== "object" || (key as CryptoKey).type === undefined) {
    throw new Error(name + ": expected a CryptoKey");
  }
}

function assertBytes(value: unknown, name: string): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new Error(name + ": expected a Uint8Array");
  }
}

function assertNonEmptyString(value: unknown, name: string): asserts value is string {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(name + ": expected a non-empty string");
  }
}

function concat(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** Total byte length of a DER-encoded value starting at offset 0. */
function derTotalLength(der: Uint8Array): number {
  if (der.length < 2 || der[0] !== 0x30) {
    throw new Error("Invalid DER: expected a SEQUENCE (0x30) at the start");
  }
  let off = 1;
  let lenByte = der[off++];
  let len: number;
  if (lenByte < 0x80) {
    len = lenByte;
  } else {
    const nBytes = lenByte & 0x7f;
    if (nBytes === 0 || nBytes > 4 || off + nBytes > der.length) {
      throw new Error("Invalid DER: bad length encoding");
    }
    len = 0;
    for (let i = 0; i < nBytes; i++) len = (len << 8) | der[off++];
  }
  const total = off + len;
  if (total > der.length) {
    throw new Error("Invalid DER: declared length exceeds input");
  }
  return total;
}

/* ------------------------------------------------------------------ */
/* DEK                                                                 */
/* ------------------------------------------------------------------ */

export async function generateDEK(): Promise<CryptoKey> {
  return subtle().generateKey(
    { name: "AES-GCM", length: 256 },
    true, // extractable: the DEK must be exportable for wrapping / recovery key
    ["encrypt", "decrypt"]
  );
}

export async function exportDEK(dek: CryptoKey): Promise<string> {
  assertKey(dek, "exportDEK");
  let raw: ArrayBuffer;
  try {
    raw = await subtle().exportKey("raw", dek);
  } catch (e) {
    throw new Error("exportDEK: cannot export DEK (" + (e as Error).message + ")");
  }
  return encodeB64Url(new Uint8Array(raw));
}

export async function importDEK(b64: string): Promise<CryptoKey> {
  assertNonEmptyString(b64, "importDEK");
  const raw = decodeB64Url(b64);
  if (raw.length !== DEK_LEN) {
    throw new Error(
      "importDEK: DEK must be 32 bytes, got " + raw.length + " bytes"
    );
  }
  return subtle().importKey("raw", raw, { name: "AES-GCM", length: 256 }, true, [
    "encrypt",
    "decrypt",
  ]);
}

/* ------------------------------------------------------------------ */
/* file encryption                                                     */
/* ------------------------------------------------------------------ */

export async function encryptFile(
  dek: CryptoKey,
  plaintext: Uint8Array,
  aadPath: string
): Promise<Uint8Array> {
  assertKey(dek, "encryptFile");
  assertBytes(plaintext, "encryptFile: plaintext");
  if (typeof aadPath !== "string") {
    throw new Error("encryptFile: aadPath must be a string");
  }
  const nonce = randomBytes(NONCE_LEN);
  const aad = new TextEncoder().encode(aadPath);
  let ct: ArrayBuffer;
  try {
    ct = await subtle().encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad },
      dek,
      plaintext as BufferSource
    );
  } catch (e) {
    throw new Error("encryptFile: encryption failed (" + (e as Error).message + ")");
  }
  return concat(MAGIC_BYTES, nonce, new Uint8Array(ct));
}

export async function decryptFile(
  dek: CryptoKey,
  data: Uint8Array,
  aadPath: string
): Promise<Uint8Array> {
  assertKey(dek, "decryptFile");
  assertBytes(data, "decryptFile: data");
  if (typeof aadPath !== "string") {
    throw new Error("decryptFile: aadPath must be a string");
  }
  const minLen = MAGIC_BYTES.length + NONCE_LEN + TAG_LEN;
  if (data.length < minLen) {
    throw new Error(
      "decryptFile: data too short (" +
        data.length +
        " bytes, minimum " +
        minLen +
        ")"
    );
  }
  for (let i = 0; i < MAGIC_BYTES.length; i++) {
    if (data[i] !== MAGIC_BYTES[i]) {
      throw new Error(
        'decryptFile: bad magic — expected "' +
          ENC_MAGIC +
          '", file is not a Git Sync Encrypted file'
      );
    }
  }
  const nonce = data.slice(MAGIC_BYTES.length, MAGIC_BYTES.length + NONCE_LEN);
  const ct = data.slice(MAGIC_BYTES.length + NONCE_LEN);
  const aad = new TextEncoder().encode(aadPath);
  let pt: ArrayBuffer;
  try {
    pt = await subtle().decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad },
      dek,
      ct
    );
  } catch (e) {
    throw new Error(
      "decryptFile: authentication failed — wrong key, tampered data, or wrong path/AAD (" +
        (e as Error).message +
        ")"
    );
  }
  return new Uint8Array(pt);
}

/* ------------------------------------------------------------------ */
/* passphrase -> wrapping key, wrap/unwrap DEK                         */
/* ------------------------------------------------------------------ */

export async function deriveKeyFromPassphrase(
  passphrase: string,
  salt: Uint8Array
): Promise<CryptoKey> {
  assertNonEmptyString(passphrase, "deriveKeyFromPassphrase: passphrase");
  assertBytes(salt, "deriveKeyFromPassphrase: salt");
  if (salt.length === 0) {
    throw new Error("deriveKeyFromPassphrase: salt must not be empty");
  }
  const base = await subtle().importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );
  return subtle().deriveKey(
    {
      name: "PBKDF2",
      salt: salt as BufferSource,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    base,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
}

export async function wrapDEK(
  dek: CryptoKey,
  wrappingKey: CryptoKey
): Promise<string> {
  assertKey(dek, "wrapDEK: dek");
  assertKey(wrappingKey, "wrapDEK: wrappingKey");
  let raw: ArrayBuffer;
  try {
    raw = await subtle().exportKey("raw", dek);
  } catch (e) {
    throw new Error("wrapDEK: cannot export DEK (" + (e as Error).message + ")");
  }
  const iv = randomBytes(NONCE_LEN);
  let ct: ArrayBuffer;
  try {
    ct = await subtle().encrypt({ name: "AES-GCM", iv }, wrappingKey, raw);
  } catch (e) {
    throw new Error("wrapDEK: wrapping failed (" + (e as Error).message + ")");
  }
  return encodeB64Url(concat(iv, new Uint8Array(ct)));
}

export async function unwrapDEK(
  wrappedB64: string,
  wrappingKey: CryptoKey
): Promise<CryptoKey> {
  assertNonEmptyString(wrappedB64, "unwrapDEK: wrappedB64");
  assertKey(wrappingKey, "unwrapDEK: wrappingKey");
  const blob = decodeB64Url(wrappedB64);
  const minLen = NONCE_LEN + TAG_LEN + DEK_LEN;
  if (blob.length < minLen) {
    throw new Error(
      "unwrapDEK: wrapped data too short (" +
        blob.length +
        " bytes, minimum " +
        minLen +
        ")"
    );
  }
  const iv = blob.slice(0, NONCE_LEN);
  const ct = blob.slice(NONCE_LEN);
  let raw: ArrayBuffer;
  try {
    raw = await subtle().decrypt({ name: "AES-GCM", iv }, wrappingKey, ct);
  } catch (e) {
    throw new Error(
      "unwrapDEK: failed to unwrap DEK — wrong passphrase/key or tampered data (" +
        (e as Error).message +
        ")"
    );
  }
  if (raw.byteLength !== DEK_LEN) {
    throw new Error(
      "unwrapDEK: unwrapped DEK has wrong length (" + raw.byteLength + " bytes)"
    );
  }
  return subtle().importKey(
    "raw",
    raw,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
}

/* ------------------------------------------------------------------ */
/* device keys (ECDH P-256)                                            */
/* ------------------------------------------------------------------ */

export async function generateDeviceKeyPair(): Promise<CryptoKeyPair> {
  return subtle().generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true, // extractable: private key must be exportable (JWK) for backup
    ["deriveKey", "deriveBits"]
  );
}

export async function exportDevicePublicKey(pair: CryptoKeyPair): Promise<string> {
  if (!pair || !pair.publicKey) {
    throw new Error("exportDevicePublicKey: expected a CryptoKeyPair");
  }
  const spki = await subtle().exportKey("spki", pair.publicKey);
  return encodeB64Url(new Uint8Array(spki));
}

export async function importDevicePublicKey(b64: string): Promise<CryptoKey> {
  assertNonEmptyString(b64, "importDevicePublicKey");
  const spki = decodeB64Url(b64);
  try {
    return await subtle().importKey(
      "spki",
      spki,
      { name: "ECDH", namedCurve: "P-256" },
      true,
      []
    );
  } catch (e) {
    throw new Error(
      "importDevicePublicKey: invalid SPKI public key (" + (e as Error).message + ")"
    );
  }
}

export async function exportDevicePrivateKey(pair: CryptoKeyPair): Promise<string> {
  if (!pair || !pair.privateKey) {
    throw new Error("exportDevicePrivateKey: expected a CryptoKeyPair");
  }
  const jwk = await subtle().exportKey("jwk", pair.privateKey);
  return JSON.stringify(jwk);
}

export async function importDevicePrivateKey(jwkJson: string): Promise<CryptoKey> {
  assertNonEmptyString(jwkJson, "importDevicePrivateKey");
  let jwk: JsonWebKey;
  try {
    jwk = JSON.parse(jwkJson) as JsonWebKey;
  } catch (e) {
    throw new Error(
      "importDevicePrivateKey: invalid JWK JSON (" + (e as Error).message + ")"
    );
  }
  if (!jwk || jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.d !== "string") {
    throw new Error(
      "importDevicePrivateKey: JWK must be an EC P-256 private key (kty=EC, crv=P-256, with d)"
    );
  }
  try {
    return await subtle().importKey(
      "jwk",
      jwk,
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveKey", "deriveBits"]
    );
  } catch (e) {
    throw new Error(
      "importDevicePrivateKey: invalid JWK private key (" + (e as Error).message + ")"
    );
  }
}

/** ECDH shared secret -> HKDF-SHA-256 -> AES-256-GCM key. Same on both sides. */
async function deriveDeviceWrapKey(
  ownPrivateKey: CryptoKey,
  peerPublicKey: CryptoKey
): Promise<CryptoKey> {
  const shared = await subtle().deriveBits(
    { name: "ECDH", public: peerPublicKey },
    ownPrivateKey,
    256
  );
  const hkdfKey = await subtle().importKey("raw", shared, { name: "HKDF" }, false, [
    "deriveKey",
  ]);
  return subtle().deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: new TextEncoder().encode(HKDF_INFO),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function wrapDEKForDevice(
  dek: CryptoKey,
  devicePublicKey: CryptoKey
): Promise<string> {
  assertKey(dek, "wrapDEKForDevice: dek");
  assertKey(devicePublicKey, "wrapDEKForDevice: devicePublicKey");
  const eph = await generateDeviceKeyPair();
  const wrapKey = await deriveDeviceWrapKey(eph.privateKey, devicePublicKey);
  let raw: ArrayBuffer;
  try {
    raw = await subtle().exportKey("raw", dek);
  } catch (e) {
    throw new Error(
      "wrapDEKForDevice: cannot export DEK (" + (e as Error).message + ")"
    );
  }
  const ephPub = new Uint8Array(await subtle().exportKey("spki", eph.publicKey));
  const iv = randomBytes(NONCE_LEN);
  let ct: ArrayBuffer;
  try {
    ct = await subtle().encrypt({ name: "AES-GCM", iv }, wrapKey, raw);
  } catch (e) {
    throw new Error(
      "wrapDEKForDevice: wrapping failed (" + (e as Error).message + ")"
    );
  }
  return encodeB64Url(concat(ephPub, iv, new Uint8Array(ct)));
}

export async function unwrapDEKFromDevice(
  wrappedB64: string,
  devicePrivateKey: CryptoKey
): Promise<CryptoKey> {
  assertNonEmptyString(wrappedB64, "unwrapDEKFromDevice: wrappedB64");
  assertKey(devicePrivateKey, "unwrapDEKFromDevice: devicePrivateKey");
  const blob = decodeB64Url(wrappedB64);
  const spkiLen = derTotalLength(blob); // throws on malformed DER
  const minLen = spkiLen + NONCE_LEN + TAG_LEN + DEK_LEN;
  if (blob.length < minLen) {
    throw new Error(
      "unwrapDEKFromDevice: wrapped data too short (" +
        blob.length +
        " bytes, minimum " +
        minLen +
        ")"
    );
  }
  const ephPubBytes = blob.slice(0, spkiLen);
  const iv = blob.slice(spkiLen, spkiLen + NONCE_LEN);
  const ct = blob.slice(spkiLen + NONCE_LEN);
  let ephPub: CryptoKey;
  try {
    ephPub = await subtle().importKey(
      "spki",
      ephPubBytes,
      { name: "ECDH", namedCurve: "P-256" },
      true,
      []
    );
  } catch (e) {
    throw new Error(
      "unwrapDEKFromDevice: invalid ephemeral public key (" +
        (e as Error).message +
        ")"
    );
  }
  const wrapKey = await deriveDeviceWrapKey(devicePrivateKey, ephPub);
  let raw: ArrayBuffer;
  try {
    raw = await subtle().decrypt({ name: "AES-GCM", iv }, wrapKey, ct);
  } catch (e) {
    throw new Error(
      "unwrapDEKFromDevice: failed to unwrap DEK — wrong device key or tampered data (" +
        (e as Error).message +
        ")"
    );
  }
  if (raw.byteLength !== DEK_LEN) {
    throw new Error(
      "unwrapDEKFromDevice: unwrapped DEK has wrong length (" +
        raw.byteLength +
        " bytes)"
    );
  }
  return subtle().importKey(
    "raw",
    raw,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
}

/* ------------------------------------------------------------------ */
/* recovery key / device id                                            */
/* ------------------------------------------------------------------ */

export function formatRecoveryKey(dekB64: string): string {
  assertNonEmptyString(dekB64, "formatRecoveryKey");
  // Only whitespace is stripped: "-" is a VALID base64url character and
  // must be kept (a previous version stripped all "-" here, corrupting
  // every DEK whose base64url happened to contain one).
  const clean = dekB64.replace(/\s/g, "");
  if (!B64URL_RE.test(clean) || clean.length !== 43) {
    throw new Error(
      "formatRecoveryKey: invalid base64url DEK (expected 43 chars)"
    );
  }
  const raw = decodeB64Url(clean);
  if (raw.length !== DEK_LEN) {
    throw new Error(
      "formatRecoveryKey: DEK must be 32 bytes, got " + raw.length + " bytes"
    );
  }
  const groups: string[] = [];
  for (let i = 0; i < clean.length; i += 4) groups.push(clean.slice(i, i + 4));
  return groups.join("-");
}

export function parseRecoveryKey(formatted: string): string {
  if (typeof formatted !== "string" || formatted.length === 0) {
    throw new Error("parseRecoveryKey: expected a non-empty recovery key string");
  }
  // Whitespace is never a base64url character, so stripping it is safe
  // (it only ever appears as a group separator typed by the user).
  const s = formatted.replace(/\s/g, "");
  if (s.length === 0) {
    throw new Error("parseRecoveryKey: recovery key is empty");
  }
  let clean: string;
  if (s.length === 43) {
    // Raw base64url, no separators (may itself contain "-").
    clean = s;
  } else if (s.length === 53) {
    // Grouped format: 43 data chars + 10 "-" separators, one after every
    // 4 data chars. Separators sit at fixed positions (4, 9, 14, ...),
    // so remove exactly those — never strip all "-" (data may contain "-").
    const chars = s.split("");
    const dataChars: string[] = [];
    for (let i = 0; i < chars.length; i++) {
      if ((i + 1) % 5 === 0) {
        if (chars[i] !== "-") {
          throw new Error(
            "parseRecoveryKey: invalid recovery key format (expected '-' separators after every 4 characters)"
          );
        }
        continue;
      }
      dataChars.push(chars[i]);
    }
    clean = dataChars.join("");
  } else {
    throw new Error(
      "parseRecoveryKey: invalid recovery key length (expected 43 chars raw or 53 chars grouped, got " +
        s.length +
        ")"
    );
  }
  if (!B64URL_RE.test(clean)) {
    throw new Error(
      "parseRecoveryKey: invalid recovery key format (expected base64url groups separated by '-')"
    );
  }
  const raw = decodeB64Url(clean);
  if (raw.length !== DEK_LEN) {
    throw new Error(
      "parseRecoveryKey: recovery key must encode a 32-byte DEK, got " +
        raw.byteLength +
        " bytes"
    );
  }
  return clean;
}

export function randomDeviceId(): string {
  // 9 random bytes -> exactly 12 base64url chars, no padding.
  return "dev-" + encodeB64Url(randomBytes(9));
}
