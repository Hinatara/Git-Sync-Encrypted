/**
 * Mirror shadow-tree (Git Sync Encrypted).
 *
 * The vault keeps plaintext; the shadow tree (`.enc-shadow/` inside the
 * vault) keeps ciphertext at the same relative paths, and is the working
 * tree git operates on. This module knows nothing about Obsidian or git:
 * it only talks to two abstract file stores (see MirrorFs) and to
 * src/crypto. That keeps it unit-testable with plain Node.
 *
 * Device files under `.enc/` live INSIDE the shadow tree as plaintext JSON
 * (public keys + wrapped DEKs are safe to publish) and are never encrypted
 * as vault content — the mirror skips them in both directions.
 *
 * Incremental rule (design §6): a per-file state table
 * `path -> { blobSha, plainSha }` (kept in data.json, never synced) decides
 * what to (re)do. A file is only encrypted when its plaintext SHA changed,
 * and only decrypted when its blob SHA changed.
 */
import { decryptFile, encryptFile } from "../crypto/index";
import { ENC_DIR } from "../constants";
import type { EncryptionState } from "../types";

/** Minimal file-store interface. Paths are relative, forward slashes. */
export interface MirrorFs {
  /** File bytes, or null when the file does not exist. */
  readFile(path: string): Promise<Uint8Array | null>;
  /** Write bytes, creating parent folders as needed. */
  writeFile(path: string, data: Uint8Array): Promise<void>;
  /** Delete a file; must not throw when it does not exist. */
  unlink(path: string): Promise<void>;
  /** All files under this store, recursively, relative paths. */
  listFiles(): Promise<string[]>;
}

export interface MirrorChange {
  changed: string[];
  deleted: string[];
}

export interface MirrorDecryptResult extends MirrorChange {
  /** Files whose blob changed but failed authentication (wrong/old DEK,
   * tampered data). They are left untouched in the vault and NOT marked
   * in the state table, so a later sync retries them. */
  failed: { path: string; error: string }[];
}

/** True for `.enc/...` meta files, which are mirrored straight, never encrypted. */
export function isEncMetaPath(path: string): boolean {
  return path === ENC_DIR || path.startsWith(ENC_DIR + "/");
}

/** True for git-internal paths (`.git/...`), which are never vault content. */
export function isGitInternalPath(path: string): boolean {
  return path === ".git" || path.startsWith(".git/");
}

function subtle(): SubtleCrypto {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new Error("WebCrypto (crypto.subtle) is not available in this environment");
  }
  return c.subtle;
}

/** Lowercase hex SHA-256 of the given bytes. */
export async function sha256Hex(data: Uint8Array): Promise<string> {
  const digest = await subtle().digest("SHA-256", data as BufferSource);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export interface MirrorEncryptOptions {
  /** Re-encrypt every file even when the state table says it is unchanged
   * (used by DEK rotation). */
  force?: boolean;
}

/**
 * Vault -> shadow: encrypt only files whose plaintext SHA differs from the
 * state table (or every file when `force` is set). A vault file that
 * disappeared (readFile returns null) has its ciphertext + state entry
 * removed, so deletions propagate to git.
 *
 * `vaultFiles` is the caller's list of current vault files (it drives the
 * deletion check for the listed paths only — files absent from the list are
 * left alone). Returns the shadow paths that changed / were deleted.
 */
export async function mirrorEncryptChanged(
  vaultFs: MirrorFs,
  shadowFs: MirrorFs,
  vaultFiles: string[],
  dek: CryptoKey,
  state: EncryptionState,
  opts?: MirrorEncryptOptions
): Promise<MirrorChange> {
  const force = opts?.force === true;
  const changed: string[] = [];
  const deleted: string[] = [];

  for (const path of vaultFiles) {
    if (isEncMetaPath(path)) continue; // never a vault file; defensive only
    if (isGitInternalPath(path)) continue; // never vault content either
    const plain = await vaultFs.readFile(path);
    if (plain === null) {
      // Deleted from the vault: drop the ciphertext + state entry.
      if (state[path] !== undefined) {
        delete state[path];
        await shadowFs.unlink(path);
        deleted.push(path);
      }
      continue;
    }
    const plainSha = await sha256Hex(plain);
    if (!force && state[path]?.plainSha === plainSha) continue; // unchanged
    const blob = await encryptFile(dek, plain, path); // AAD = relative path
    await shadowFs.writeFile(path, blob);
    state[path] = { blobSha: await sha256Hex(blob), plainSha };
    changed.push(path);
  }

  return { changed, deleted };
}

/**
 * Shadow -> vault: decrypt only files whose blob SHA differs from the state
 * table. Files that fail authentication are reported in `failed` and left
 * untouched (never write unauthenticated bytes into the vault).
 *
 * `shadowFiles` should be the FULL shadow listing when deletion detection
 * is wanted (a state entry missing from the list means "deleted on the
 * remote" and its vault file is removed); pass null to skip deletion
 * detection (e.g. when the caller only has a partial list).
 */
export async function mirrorDecryptChanged(
  shadowFs: MirrorFs,
  vaultFs: MirrorFs,
  shadowFiles: string[] | null,
  dek: CryptoKey,
  state: EncryptionState
): Promise<MirrorDecryptResult> {
  const changed: string[] = [];
  const deleted: string[] = [];
  const failed: { path: string; error: string }[] = [];

  if (shadowFiles) {
    for (const path of shadowFiles) {
      if (isEncMetaPath(path)) continue; // device files: not vault content
      if (isGitInternalPath(path)) continue; // never vault content
      const blob = await shadowFs.readFile(path);
      if (blob === null) continue; // vanished between list and read; next sync retries
      const blobSha = await sha256Hex(blob);
      if (state[path]?.blobSha === blobSha) continue; // unchanged
      let plain: Uint8Array;
      try {
        plain = await decryptFile(dek, blob, path); // AAD = relative path
      } catch (err) {
        failed.push({
          path,
          error: err instanceof Error ? err.message : String(err),
        });
        continue;
      }
      await vaultFs.writeFile(path, plain);
      state[path] = { blobSha, plainSha: await sha256Hex(plain) };
      changed.push(path);
    }

    // Deletions: in the state table but no longer in the shadow tree.
    const shadowSet = new Set(shadowFiles);
    for (const path of Object.keys(state)) {
      if (isEncMetaPath(path)) continue;
      if (!shadowSet.has(path)) {
        await vaultFs.unlink(path);
        delete state[path];
        deleted.push(path);
      }
    }
  }

  return { changed, deleted, failed };
}
