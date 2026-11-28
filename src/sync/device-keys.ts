/**
 * Per-device keys, approval, revocation and DEK rotation (Git Sync Encrypted).
 *
 * Only uses src/crypto + WebCrypto + the abstract MirrorFs from mirror.ts,
 * so it runs in Obsidian and in plain Node tests alike.
 *
 * Layout inside the shadow tree (all plaintext JSON — public keys and wrapped
 * DEKs are safe to publish; only the matching private key opens an envelope):
 *   .enc/devices/<device-id>.json          — one envelope per approved device
 *   .enc/devices/pending/<device-id>.json  — devices waiting for approval
 *   .enc/devices/passphrase.json           — optional passphrase envelope
 *
 * Known limit (design §5.4, stated explicitly): a revoked device keeps
 * whatever plaintext + old DEK it already pulled. Rotation only blocks it
 * from reading files encrypted AFTER the rotation.
 *
 * Passphrase-envelope limit: rotating the DEK cannot re-wrap the passphrase
 * envelope without the passphrase itself, so `rotateDEK` drops that envelope
 * unless the passphrase is supplied at rotation time (and reports it).
 */
import {
  generateDEK,
  exportDEK,
  importDEK,
  generateDeviceKeyPair,
  exportDevicePublicKey,
  importDevicePublicKey,
  exportDevicePrivateKey,
  importDevicePrivateKey,
  wrapDEK,
  unwrapDEK,
  wrapDEKForDevice,
  unwrapDEKFromDevice,
  deriveKeyFromPassphrase,
  formatRecoveryKey,
  parseRecoveryKey,
  randomDeviceId,
  encodeB64Url,
  decodeB64Url,
} from "../crypto/index";
import {
  ENC_DEVICES_DIR,
  ENC_PENDING_DIR,
  ENC_PASSPHRASE_FILE,
} from "../constants";
import type {
  EncryptedDevice,
  PendingDevice,
  PassphraseEnvelope,
} from "../types";
import {
  mirrorEncryptChanged,
  isGitInternalPath,
  type MirrorFs,
} from "./mirror";

const enc = new TextEncoder();
const dec = new TextDecoder();

/* ------------------------------------------------------------------ */
/* JSON helpers on a MirrorFs (shadow tree)                            */
/* ------------------------------------------------------------------ */

async function readJson<T>(fs: MirrorFs, path: string): Promise<T | null> {
  const bytes = await fs.readFile(path);
  if (bytes === null) return null;
  try {
    return JSON.parse(dec.decode(bytes)) as T;
  } catch {
    throw new Error(`device-keys: corrupt JSON at ${path}`);
  }
}

async function writeJson(fs: MirrorFs, path: string, value: unknown): Promise<void> {
  await fs.writeFile(path, enc.encode(JSON.stringify(value, null, 2)));
}

/* ------------------------------------------------------------------ */
/* Device identity                                                     */
/* ------------------------------------------------------------------ */

export interface DeviceIdentity {
  deviceId: string;
  deviceName: string;
  /** JWK JSON of the ECDH P-256 private key (stored in data.json only). */
  devicePrivateKeyJwk: string;
  /** SPKI DER base64url of the public key (goes into the repo). */
  devicePublicKeyB64: string;
}

/** Generate a fresh device identity (id + ECDH P-256 key pair). */
export async function generateDeviceIdentity(
  deviceName: string
): Promise<DeviceIdentity> {
  const pair = await generateDeviceKeyPair();
  return {
    deviceId: randomDeviceId(),
    deviceName,
    devicePrivateKeyJwk: await exportDevicePrivateKey(pair),
    devicePublicKeyB64: await exportDevicePublicKey(pair),
  };
}

/**
 * Rebuild this device's public key from its stored private JWK (the JWK
 * carries x/y as well as d). Needed to wrap a DEK for our own device when
 * only the private key survived (recovery / rotation).
 */
export async function publicKeyFromPrivateJwk(
  privateKeyJwk: string
): Promise<CryptoKey> {
  let jwk: JsonWebKey;
  try {
    jwk = JSON.parse(privateKeyJwk) as JsonWebKey;
  } catch (e) {
    throw new Error(
      "publicKeyFromPrivateJwk: invalid JWK JSON (" + (e as Error).message + ")"
    );
  }
  if (!jwk || jwk.kty !== "EC" || jwk.crv !== "P-256" ||
      typeof jwk.x !== "string" || typeof jwk.y !== "string") {
    throw new Error(
      "publicKeyFromPrivateJwk: JWK must be an EC P-256 key with x/y"
    );
  }
  const pubJwk: JsonWebKey = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
  return globalThis.crypto.subtle.importKey(
    "jwk",
    pubJwk,
    { name: "ECDH", namedCurve: "P-256" },
    true,
    []
  );
}

/** Wrap a DEK for the device that owns `privateKeyJwk`. */
export async function wrapDEKForOwnDevice(
  dek: CryptoKey,
  privateKeyJwk: string
): Promise<string> {
  const pub = await publicKeyFromPrivateJwk(privateKeyJwk);
  return wrapDEKForDevice(dek, pub);
}

/** Export a bare public CryptoKey as base64url SPKI (like exportDevicePublicKey). */
export async function exportPublicKeyB64(publicKey: CryptoKey): Promise<string> {
  const spki = await globalThis.crypto.subtle.exportKey("spki", publicKey);
  return encodeB64Url(new Uint8Array(spki));
}

/** Unwrap this device's envelope with its private key. */
export async function unwrapOwnWrappedDEK(
  wrappedDEK: string,
  privateKeyJwk: string
): Promise<CryptoKey> {
  const priv = await importDevicePrivateKey(privateKeyJwk);
  return unwrapDEKFromDevice(wrappedDEK, priv);
}

/* ------------------------------------------------------------------ */
/* First-time setup / recovery                                         */
/* ------------------------------------------------------------------ */

export interface FirstDeviceSetup {
  dek: CryptoKey;
  identity: DeviceIdentity;
  /** Envelope for this device (store in settings.wrappedDEK). */
  wrappedDEK: string;
  /** Show ONCE in the UI; never store it. Format: XXXX-XXXX-... */
  recoveryKey: string;
}

/** First setup: fresh DEK + fresh device identity + recovery key. */
export async function setupFirstDevice(
  deviceName: string
): Promise<FirstDeviceSetup> {
  const dek = await generateDEK();
  const identity = await generateDeviceIdentity(deviceName);
  const pair = {
    publicKey: await importDevicePublicKey(identity.devicePublicKeyB64),
    privateKey: await importDevicePrivateKey(identity.devicePrivateKeyJwk),
  };
  const wrappedDEK = await wrapDEKForDevice(dek, pair.publicKey);
  const recoveryKey = formatRecoveryKey(await exportDEK(dek));
  return { dek, identity, wrappedDEK, recoveryKey };
}

/** Build the repo envelope for an identity + its wrapped DEK. */
export function envelopeForIdentity(
  identity: DeviceIdentity,
  wrappedDEK: string
): EncryptedDevice {
  return {
    version: 1,
    deviceId: identity.deviceId,
    deviceName: identity.deviceName,
    createdAt: Date.now(),
    publicKeyB64: identity.devicePublicKeyB64,
    wrappedDEK,
  };
}

/** Recovery key (typed/pasted by the user) -> DEK. Throws on bad input. */
export async function recoverDEKFromRecoveryKey(
  recoveryKey: string
): Promise<CryptoKey> {
  return importDEK(parseRecoveryKey(recoveryKey));
}

/* ------------------------------------------------------------------ */
/* Passphrase envelope                                                 */
/* ------------------------------------------------------------------ */

export async function createPassphraseEnvelope(
  dek: CryptoKey,
  passphrase: string
): Promise<PassphraseEnvelope> {
  if (!passphrase) throw new Error("createPassphraseEnvelope: passphrase is empty");
  const salt = new Uint8Array(16);
  globalThis.crypto.getRandomValues(salt);
  const key = await deriveKeyFromPassphrase(passphrase, salt);
  return {
    version: 1,
    saltB64: encodeB64Url(salt),
    wrappedDEK: await wrapDEK(dek, key),
    createdAt: Date.now(),
  };
}

export async function unlockWithPassphraseEnvelope(
  envelope: PassphraseEnvelope,
  passphrase: string
): Promise<CryptoKey> {
  if (!passphrase) throw new Error("unlockWithPassphraseEnvelope: passphrase is empty");
  const salt = decodeB64Url(envelope.saltB64);
  const key = await deriveKeyFromPassphrase(passphrase, salt);
  return unwrapDEK(envelope.wrappedDEK, key);
}

export async function readPassphraseEnvelope(
  shadowFs: MirrorFs
): Promise<PassphraseEnvelope | null> {
  return readJson<PassphraseEnvelope>(shadowFs, ENC_PASSPHRASE_FILE);
}

export async function writePassphraseEnvelope(
  shadowFs: MirrorFs,
  envelope: PassphraseEnvelope
): Promise<void> {
  await writeJson(shadowFs, ENC_PASSPHRASE_FILE, envelope);
}

export async function deletePassphraseEnvelope(shadowFs: MirrorFs): Promise<void> {
  await shadowFs.unlink(ENC_PASSPHRASE_FILE);
}

/* ------------------------------------------------------------------ */
/* Device envelopes + pending approvals (shadow tree)                  */
/* ------------------------------------------------------------------ */

export function deviceEnvelopePath(deviceId: string): string {
  return `${ENC_DEVICES_DIR}/${deviceId}.json`;
}

export function pendingDevicePath(deviceId: string): string {
  return `${ENC_PENDING_DIR}/${deviceId}.json`;
}

export async function listDevices(shadowFs: MirrorFs): Promise<EncryptedDevice[]> {
  const files = await shadowFs.listFiles();
  const out: EncryptedDevice[] = [];
  for (const f of files) {
    if (!f.startsWith(ENC_DEVICES_DIR + "/") || !f.endsWith(".json")) continue;
    if (f.startsWith(ENC_PENDING_DIR + "/")) continue;
    if (f === ENC_PASSPHRASE_FILE) continue;
    const dev = await readJson<EncryptedDevice>(shadowFs, f);
    if (dev) out.push(dev);
  }
  out.sort((a, b) => a.createdAt - b.createdAt);
  return out;
}

export async function readDeviceEnvelope(
  shadowFs: MirrorFs,
  deviceId: string
): Promise<EncryptedDevice | null> {
  return readJson<EncryptedDevice>(shadowFs, deviceEnvelopePath(deviceId));
}

export async function writeDeviceEnvelope(
  shadowFs: MirrorFs,
  device: EncryptedDevice
): Promise<void> {
  await writeJson(shadowFs, deviceEnvelopePath(device.deviceId), device);
}

export async function deleteDeviceEnvelope(
  shadowFs: MirrorFs,
  deviceId: string
): Promise<void> {
  await shadowFs.unlink(deviceEnvelopePath(deviceId));
}

export async function listPendingDevices(
  shadowFs: MirrorFs
): Promise<PendingDevice[]> {
  const files = await shadowFs.listFiles();
  const out: PendingDevice[] = [];
  for (const f of files) {
    if (!f.startsWith(ENC_PENDING_DIR + "/") || !f.endsWith(".json")) continue;
    const dev = await readJson<PendingDevice>(shadowFs, f);
    if (dev) out.push(dev);
  }
  out.sort((a, b) => a.createdAt - b.createdAt);
  return out;
}

export async function writePendingDevice(
  shadowFs: MirrorFs,
  pending: PendingDevice
): Promise<void> {
  await writeJson(shadowFs, pendingDevicePath(pending.deviceId), pending);
}

export async function deletePendingDevice(
  shadowFs: MirrorFs,
  deviceId: string
): Promise<void> {
  await shadowFs.unlink(pendingDevicePath(deviceId));
}

/** Build the pending record for a new device from its identity. */
export function pendingRecordForIdentity(identity: DeviceIdentity): PendingDevice {
  return {
    version: 1,
    deviceId: identity.deviceId,
    deviceName: identity.deviceName,
    createdAt: Date.now(),
    publicKeyB64: identity.devicePublicKeyB64,
  };
}

/**
 * Approve a pending device: wrap the DEK with its public key, write its
 * envelope, delete the pending file. Returns the envelope written.
 */
export async function approvePendingDevice(
  shadowFs: MirrorFs,
  dek: CryptoKey,
  deviceId: string
): Promise<EncryptedDevice> {
  const pending = await readJson<PendingDevice>(
    shadowFs,
    pendingDevicePath(deviceId)
  );
  if (!pending) throw new Error(`approvePendingDevice: no pending device ${deviceId}`);
  const pub = await importDevicePublicKey(pending.publicKeyB64);
  const device: EncryptedDevice = {
    version: 1,
    deviceId: pending.deviceId,
    deviceName: pending.deviceName,
    createdAt: Date.now(),
    publicKeyB64: pending.publicKeyB64,
    wrappedDEK: await wrapDEKForDevice(dek, pub),
  };
  await writeDeviceEnvelope(shadowFs, device);
  await deletePendingDevice(shadowFs, deviceId);
  return device;
}

/* ------------------------------------------------------------------ */
/* DEK rotation (revocation)                                           */
/* ------------------------------------------------------------------ */

export interface RotateResult {
  newDek: CryptoKey;
  /** New envelope for THIS device (store in settings.wrappedDEK). */
  newWrappedDEKForOwnDevice: string;
  /** New recovery key — show ONCE, the old one no longer works. */
  newRecoveryKey: string;
  /** Envelopes re-written for the remaining devices. */
  rewrappedDevices: EncryptedDevice[];
  /** True when a passphrase envelope existed but could not be re-wrapped
   * (no passphrase supplied) and was therefore deleted. */
  passphraseEnvelopeDropped: boolean;
  /** Shadow files re-encrypted. */
  reencryptedFiles: string[];
}

/**
 * Rotate the DEK: fresh DEK, re-encrypt the whole vault into the shadow
 * tree, re-wrap for every device in `remainingDevices` (+ this device).
 *
 * The caller must already have deleted the revoked device's envelope and
 * must pass the remaining envelopes (from listDevices AFTER the deletion).
 * `state` is updated in place to the new blobs.
 *
 * Passphrase: only re-wrapped when `passphrase` is supplied; otherwise the
 * passphrase envelope is deleted and `passphraseEnvelopeDropped` is true —
 * the user must set a new passphrase afterwards.
 */
export async function rotateDEK(
  vaultFs: MirrorFs,
  shadowFs: MirrorFs,
  state: Record<string, { blobSha: string; plainSha: string }>,
  opts: {
    remainingDevices: EncryptedDevice[];
    ownDeviceId: string;
    ownPrivateKeyJwk: string;
    passphrase?: string;
  }
): Promise<RotateResult> {
  const newDek = await generateDEK();
  const vaultFiles = (await vaultFs.listFiles()).filter(
    (p) => !p.startsWith(".enc/") && !isGitInternalPath(p)
  );
  const { changed } = await mirrorEncryptChanged(vaultFs, shadowFs, vaultFiles, newDek, state, {
    force: true,
  });

  const rewrappedDevices: EncryptedDevice[] = [];
  for (const dev of opts.remainingDevices) {
    if (dev.deviceId === opts.ownDeviceId) continue; // handled below
    const pub = await importDevicePublicKey(dev.publicKeyB64);
    const rewrapped: EncryptedDevice = {
      ...dev,
      wrappedDEK: await wrapDEKForDevice(newDek, pub),
    };
    await writeDeviceEnvelope(shadowFs, rewrapped);
    rewrappedDevices.push(rewrapped);
  }

  const newWrappedDEKForOwnDevice = await wrapDEKForOwnDevice(
    newDek,
    opts.ownPrivateKeyJwk
  );
  // Keep this device's own envelope in the repo in sync as well.
  const own = opts.remainingDevices.find((d) => d.deviceId === opts.ownDeviceId);
  if (own) {
    await writeDeviceEnvelope(shadowFs, {
      ...own,
      wrappedDEK: newWrappedDEKForOwnDevice,
    });
  }

  let passphraseEnvelopeDropped = false;
  const oldPassphrase = await readPassphraseEnvelope(shadowFs);
  if (oldPassphrase) {
    if (opts.passphrase) {
      const replacement = await createPassphraseEnvelope(newDek, opts.passphrase);
      await writePassphraseEnvelope(shadowFs, replacement);
    } else {
      await deletePassphraseEnvelope(shadowFs);
      passphraseEnvelopeDropped = true;
    }
  }

  return {
    newDek,
    newWrappedDEKForOwnDevice,
    newRecoveryKey: formatRecoveryKey(await exportDEK(newDek)),
    rewrappedDevices,
    passphraseEnvelopeDropped,
    reencryptedFiles: changed,
  };
}
