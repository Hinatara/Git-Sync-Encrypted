export interface PluginSettings {
  githubToken: string;           // OAuth access token (stored locally)
  githubUsername: string;        // Authenticated GitHub username
  repoName: string;              // e.g. "obsidian-my-vault"
  autoSync: boolean;             // auto-sync on file changes
  syncIntervalMs: number;        // debounce window
  excludePatterns: string[];     // glob patterns to ignore (e.g. ".obsidian/workspace")
  lastSyncTime: number;          // unix timestamp of last successful sync
  commitMessageTemplate: string; // e.g. "sync: {{datetime}}"

  // ── Encryption (Git Sync Encrypted fork) ──────────────────────────────
  // All optional / default-off so a vault without encryption behaves
  // exactly like the original plugin. Nothing in this block is ever
  // synced: data.json is excluded from the repo (see defaultExcludePatterns).
  encryptionEnabled: boolean;    // master switch for the shadow-tree flow
  deviceId: string;              // this device's id, e.g. "dev-xxxxxxxxxxxx"
  deviceName: string;            // human-readable name shown to other devices
  devicePrivateKeyJwk: string;   // ECDH P-256 private key (JWK JSON) of this device
  wrappedDEK: string;            // DEK wrapped for this device (wrapDEKForDevice output)
  passphraseSaltB64: string;     // salt of the passphrase envelope (mirrors the envelope file; "" when none)
  encryptionState: EncryptionState; // path -> { blobSha, plainSha } for incremental mirror
}

export const DEFAULT_SETTINGS: PluginSettings = {
  githubToken: "",
  githubUsername: "",
  repoName: "",
  autoSync: true,
  syncIntervalMs: 3000,
  excludePatterns: [], // filled from defaultExcludePatterns(configDir) in loadSettings
  lastSyncTime: 0,
  commitMessageTemplate: "sync: {{datetime}}",
  encryptionEnabled: false,
  deviceId: "",
  deviceName: "",
  devicePrivateKeyJwk: "",
  wrappedDEK: "",
  passphraseSaltB64: "",
  encryptionState: {},
};

/**
 * Default exclusions. The config folder is user-configurable in Obsidian, so it is
 * passed in (Vault#configDir) rather than hard-coded. The data.json pattern keeps
 * the stored GitHub token out of the repo — do not remove it.
 *
 * ".enc-shadow*" keeps the encrypted shadow tree (which lives inside the vault
 * so isomorphic-git can use it as its working tree) out of Obsidian's own
 * file list and out of the plaintext sync path: shadow files are only ever
 * handled by the mirror, never staged as vault files.
 */
export function defaultExcludePatterns(configDir: string): string[] {
  return [
    `${configDir}/workspace`,
    `${configDir}/workspace.json`,
    `${configDir}/plugins/*/data.json`,
    `.enc-shadow*`,
  ];
}

/** Per-file incremental-sync state, kept in data.json (never synced). */
export interface EncryptionState {
  [path: string]: { blobSha: string; plainSha: string };
}

/** Context the plugin hands to GitSync so it can encrypt/decrypt. */
export interface EncryptionContext {
  enabled: boolean;
  /** This device's id ("" when the device has not been set up yet). */
  deviceId: string;
  /** JWK JSON of this device's ECDH private key ("" when none yet). */
  devicePrivateKeyJwk: string;
  /** The in-memory DEK, or null while the vault is locked / not yet approved. */
  getDEK(): CryptoKey | null;
  /** Live state table (mirror functions mutate it in place). */
  state: EncryptionState;
  /** Persist the (mutated) state table, e.g. into settings + saveSettings(). */
  saveState(state: EncryptionState): Promise<void> | void;
  /** Called when a DEK is newly obtained (e.g. an approval envelope for this
   * device arrived from the remote): the plugin stores it (wrapped) + reboots
   * the sync engine if needed. */
  onDEKLoaded?(dek: CryptoKey, wrappedDEK: string): Promise<void> | void;
}

/**
 * One registered device's envelope, stored as plaintext JSON at
 * `.enc/devices/<device-id>.json` INSIDE the shadow tree (public keys and
 * wrapped DEKs are safe to publish — only the matching private key opens them).
 */
export interface EncryptedDevice {
  version: 1;
  deviceId: string;
  deviceName: string;
  createdAt: number; // unix ms
  publicKeyB64: string; // SPKI DER, base64url (exportDevicePublicKey)
  wrappedDEK: string; // wrapDEKForDevice output, base64url
}

/** A device waiting for approval, at `.enc/devices/pending/<device-id>.json`. */
export interface PendingDevice {
  version: 1;
  deviceId: string;
  deviceName: string;
  createdAt: number; // unix ms
  publicKeyB64: string; // SPKI DER, base64url
}

/** Passphrase envelope, at `.enc/devices/passphrase.json` in the shadow tree. */
export interface PassphraseEnvelope {
  version: 1;
  saltB64: string; // base64url, 16 random bytes
  wrappedDEK: string; // wrapDEK output (PBKDF2-derived key), base64url
  createdAt: number; // unix ms
}

export interface DeviceFlowResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  expires_in: number;
  interval: number;
}

export interface GitHubUser {
  login: string;
  id: number;
  name: string;
  email: string;
}

export interface GitHubRepo {
  name: string;
  full_name: string;
  private: boolean;
  clone_url: string;
  html_url: string;
}

export type SyncStatus =
  | "idle"
  | "pulling"
  | "pushing"
  | "conflict"
  | "error"
  | "connecting";

export interface ConflictFile {
  path: string;
  ours: string;   // local file content
  theirs: string; // remote file content
  /** True when ours/theirs were decrypted in memory from encrypted blobs.
   * The losing side's changes are LOST for that file — the modal must say so. */
  encrypted?: boolean;
}

export interface SyncResult {
  success: boolean;
  conflictFiles: ConflictFile[];
  error?: string;
}
