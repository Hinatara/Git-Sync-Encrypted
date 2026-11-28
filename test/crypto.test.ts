// Crypto module tests — runs with plain Node, no Obsidian.
// Built by esbuild (see "test:crypto" in package.json) and executed by node.
import {
  ENC_MAGIC,
  generateDEK,
  exportDEK,
  importDEK,
  encryptFile,
  decryptFile,
  deriveKeyFromPassphrase,
  wrapDEK,
  unwrapDEK,
  generateDeviceKeyPair,
  exportDevicePublicKey,
  importDevicePublicKey,
  exportDevicePrivateKey,
  importDevicePrivateKey,
  wrapDEKForDevice,
  unwrapDEKFromDevice,
  formatRecoveryKey,
  parseRecoveryKey,
  randomDeviceId,
  encodeB64Url,
  decodeB64Url,
} from "../src/crypto/index";

const enc = new TextEncoder();
const dec = new TextDecoder();
let passed = 0;
let failed = 0;
const failures: string[] = [];

function eq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

async function test(name: string, fn: () => Promise<void> | void): Promise<void> {
  try {
    await fn();
    passed++;
    console.log("PASS  " + name);
  } catch (e) {
    failed++;
    failures.push(name + ": " + (e as Error).message);
    console.log("FAIL  " + name + " — " + (e as Error).message);
  }
}

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error("assert failed: " + msg);
}

async function expectThrow(name: string, fn: () => Promise<unknown>): Promise<void> {
  let threw = false;
  try {
    await fn();
  } catch {
    threw = true;
  }
  assert(threw, name + " should have thrown but did not");
}

const SALT = enc.encode("git-sync-encrypted-test-salt");

await test("(1) encrypt -> decrypt round-trip with AAD, magic header present", async () => {
  const dek = await generateDEK();
  const plain = enc.encode("Hello, Obsidian vault! Xin chào 👋");
  const data = await encryptFile(dek, plain, "notes/todo.md");
  assert(data.length >= 6 + 12 + 16 + plain.length, "output length");
  assert(dec.decode(data.slice(0, 6)) === ENC_MAGIC, "magic must be " + ENC_MAGIC);
  const back = await decryptFile(dek, data, "notes/todo.md");
  assert(eq(back, plain), "decrypted bytes must equal plaintext");
  // empty plaintext also round-trips
  const empty = await encryptFile(dek, new Uint8Array(0), "empty.md");
  assert(eq(await decryptFile(dek, empty, "empty.md"), new Uint8Array(0)), "empty round-trip");
});

await test("(2) flipping 1 ciphertext byte makes decrypt throw", async () => {
  const dek = await generateDEK();
  const data = await encryptFile(dek, enc.encode("tamper me"), "a.md");
  const bad = new Uint8Array(data);
  bad[bad.length - 1] ^= 0x01; // last byte: inside tag/ciphertext
  await expectThrow("tampered ciphertext", () => decryptFile(dek, bad, "a.md"));
  const bad2 = new Uint8Array(data);
  bad2[6 + 12] ^= 0xff; // first ciphertext byte
  await expectThrow("tampered ciphertext #2", () => decryptFile(dek, bad2, "a.md"));
});

await test("(3) wrong AAD (path) makes decrypt throw", async () => {
  const dek = await generateDEK();
  const data = await encryptFile(dek, enc.encode("secret"), "notes/a.md");
  await expectThrow("wrong AAD", () => decryptFile(dek, data, "notes/b.md"));
  await expectThrow("wrong AAD (empty)", () => decryptFile(dek, data, ""));
});

await test("(4) two encryptions of the same content differ (fresh nonce) but both decrypt", async () => {
  const dek = await generateDEK();
  const plain = enc.encode("same content");
  const d1 = await encryptFile(dek, plain, "x.md");
  const d2 = await encryptFile(dek, plain, "x.md");
  assert(!eq(d1, d2), "two encryptions must differ");
  assert(!eq(d1.slice(6, 18), d2.slice(6, 18)), "nonces must differ");
  assert(eq(await decryptFile(dek, d1, "x.md"), plain), "first decrypts");
  assert(eq(await decryptFile(dek, d2, "x.md"), plain), "second decrypts");
});

await test("(5) passphrase wrap/unwrap DEK; wrong passphrase throws", async () => {
  const dek = await generateDEK();
  const key = await deriveKeyFromPassphrase("correct horse battery staple", SALT);
  const wrapped = await wrapDEK(dek, key);
  assert(!wrapped.includes("+") && !wrapped.includes("/") && !wrapped.includes("="), "wrapped must be base64url");
  const back = await unwrapDEK(wrapped, key);
  assert((await exportDEK(back)) === (await exportDEK(dek)), "unwrapped DEK must match");
  // same passphrase + same salt derives the same wrapping key
  const key2 = await deriveKeyFromPassphrase("correct horse battery staple", SALT);
  assert((await exportDEK(await unwrapDEK(wrapped, key2))) === (await exportDEK(dek)), "re-derived key unwraps");
  const wrong = await deriveKeyFromPassphrase("wrong passphrase", SALT);
  await expectThrow("wrong passphrase", () => unwrapDEK(wrapped, wrong));
  // different salt -> different key -> also throws
  const otherSalt = await deriveKeyFromPassphrase("correct horse battery staple", enc.encode("other-salt-12345678"));
  await expectThrow("wrong salt", () => unwrapDEK(wrapped, otherSalt));
});

await test("(6) device wrap/unwrap DEK; wrong private key throws", async () => {
  const dek = await generateDEK();
  const pair = await generateDeviceKeyPair();
  const pub = await importDevicePublicKey(await exportDevicePublicKey(pair));
  const wrapped = await wrapDEKForDevice(dek, pub);
  assert(!wrapped.includes("+") && !wrapped.includes("/") && !wrapped.includes("="), "wrapped must be base64url");
  const back = await unwrapDEKFromDevice(wrapped, pair.privateKey);
  assert((await exportDEK(back)) === (await exportDEK(dek)), "unwrapped DEK must match");
  // private key survives JWK export/import round-trip and still unwraps
  const priv2 = await importDevicePrivateKey(await exportDevicePrivateKey(pair));
  const back2 = await unwrapDEKFromDevice(wrapped, priv2);
  assert((await exportDEK(back2)) === (await exportDEK(dek)), "JWK-restored key unwraps");
  // a different device cannot unwrap
  const other = await generateDeviceKeyPair();
  await expectThrow("wrong device key", () => unwrapDEKFromDevice(wrapped, other.privateKey));
});

await test("(7) recovery key format -> parse round-trip", async () => {
  const dek = await generateDEK();
  const b64 = await exportDEK(dek);
  const formatted = formatRecoveryKey(b64);
  assert(formatted.includes("-"), "formatted key must contain '-' separators");
  assert(formatted.length === 53, "grouped key must be 53 chars, got " + formatted.length);
  // Separators sit at fixed positions (after every 4 data chars); the data
  // itself may contain "-", so never split on "-" to check the groups.
  for (let i = 4; i < formatted.length; i += 5) {
    assert(formatted[i] === "-", "separator expected at position " + i);
  }
  assert(!/[+/=]/.test(formatted), "formatted key must be base64url only");
  assert(parseRecoveryKey(formatted) === b64, "parse must return original base64url");
  // Spaces in place of the separators (only the separator positions) parse too.
  const spaced = formatted
    .split("")
    .map((ch, i) => ((i + 1) % 5 === 0 ? " " : ch))
    .join("");
  assert(parseRecoveryKey(spaced) === b64, "spaces accepted too");
  assert((await exportDEK(await importDEK(parseRecoveryKey(formatted)))) === b64, "recovery key restores the DEK");
  let threw = false;
  try {
    parseRecoveryKey("not!!valid");
  } catch {
    threw = true;
  }
  assert(threw, "garbage recovery key must throw");
  threw = false;
  try {
    parseRecoveryKey("abcd");
  } catch {
    threw = true;
  }
  assert(threw, "too-short recovery key must throw");
});

await test("(8) export/import DEK round-trip", async () => {
  const dek = await generateDEK();
  const b64 = await exportDEK(dek);
  assert(b64.length === 43, "32-byte DEK -> 43 base64url chars, got " + b64.length);
  assert(!/[+/=]/.test(b64), "DEK export must be base64url");
  const back = await importDEK(b64);
  const plain = enc.encode("round-trip check");
  const data = await encryptFile(back, plain, "r.md");
  assert(eq(await decryptFile(dek, data, "r.md"), plain), "imported DEK must decrypt what the original encrypted");
  let threw = false;
  try {
    await importDEK(encodeB64Url(new Uint8Array(16)));
  } catch {
    threw = true;
  }
  assert(threw, "16-byte DEK import must throw");
});

await test("extra: bad magic / too-short data throw, no data returned", async () => {
  const dek = await generateDEK();
  const data = await encryptFile(dek, enc.encode("x"), "m.md");
  const badMagic = new Uint8Array(data);
  badMagic[0] = 0x58; // 'X'
  await expectThrow("bad magic", () => decryptFile(dek, badMagic, "m.md"));
  await expectThrow("too short", () => decryptFile(dek, new Uint8Array(10), "m.md"));
  await expectThrow("empty", () => decryptFile(dek, new Uint8Array(0), "m.md"));
});

await test("extra: encodeB64Url/decodeB64Url round-trip, randomDeviceId format", async () => {
  const bytes = new Uint8Array([0, 1, 2, 250, 255, 128, 64]);
  assert(eq(decodeB64Url(encodeB64Url(bytes)), bytes), "b64url round-trip");
  assert(encodeB64Url(new Uint8Array(32)).length === 43, "32 bytes -> 43 chars");
  const id1 = randomDeviceId();
  const id2 = randomDeviceId();
  assert(/^dev-[A-Za-z0-9_-]{12}$/.test(id1), "device id format: " + id1);
  assert(id1 !== id2, "device ids must differ");
});

await test("extra: recovery key round-trip when the DEK base64url contains '-'", async () => {
  // Regression test (found by the integration test, 2026-11-28): "-" is a
  // valid base64url character, so format/parse must never strip all "-".
  // 0xFB as first byte forces the first base64url char to be "-".
  const raw = new Uint8Array(32);
  raw[0] = 0xfb;
  for (let i = 1; i < 32; i++) raw[i] = i * 7 + 1;
  const b64 = encodeB64Url(raw);
  assert(b64.includes("-"), "test fixture must contain '-': " + b64);
  const formatted = formatRecoveryKey(b64);
  assert(formatted.length === 53, "grouped key must be 53 chars, got " + formatted.length);
  assert(parseRecoveryKey(formatted) === b64, "parse must return the original DEK incl. '-'");
  // Spaces in place of the separators (only the separator positions) parse too.
  const spaced = formatted
    .split("")
    .map((ch, i) => ((i + 1) % 5 === 0 ? " " : ch))
    .join("");
  assert(parseRecoveryKey(spaced) === b64, "spaces as separators must also work");
  assert((await exportDEK(await importDEK(parseRecoveryKey(formatted)))) === b64, "recovery key must restore the DEK");
});

console.log("\n" + passed + " passed, " + failed + " failed");
if (failed > 0) {
  console.log("Failures:\n" + failures.map((f) => " - " + f).join("\n"));
  process.exit(1);
}
