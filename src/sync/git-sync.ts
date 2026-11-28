import * as git from "isomorphic-git";
import { requestUrl, DataAdapter } from "obsidian";
import { createFsAdapter } from "./fs-adapter";
import {
  GIT_AUTHOR_NAME,
  GIT_AUTHOR_EMAIL,
  GIT_DIR,
  DEFAULT_BRANCH,
  SHADOW_DIR,
} from "../constants";
import { ConflictFile, SyncResult, EncryptionContext } from "../types";
import {
  decryptFile,
  encryptFile,
  importDEK,
  parseRecoveryKey,
  wrapDEKForDevice,
} from "../crypto/index";
import {
  mirrorEncryptChanged,
  mirrorDecryptChanged,
  isEncMetaPath,
  sha256Hex,
  type MirrorFs,
  type MirrorDecryptResult,
} from "./mirror";
import {
  listDevices,
  listPendingDevices,
  readDeviceEnvelope,
  writeDeviceEnvelope,
  writePendingDevice,
  pendingRecordForIdentity,
  approvePendingDevice,
  deletePendingDevice,
  deleteDeviceEnvelope,
  createPassphraseEnvelope,
  readPassphraseEnvelope,
  writePassphraseEnvelope,
  unlockWithPassphraseEnvelope,
  unwrapOwnWrappedDEK,
  publicKeyFromPrivateJwk,
  rotateDEK,
  type DeviceIdentity,
  type RotateResult,
} from "./device-keys";
import type { EncryptedDevice, PendingDevice } from "../types";

/** Persisted while a merge has conflicts that the user has not resolved yet. */
interface MergeState {
  /** Remote commit being merged in (second parent of the eventual merge commit). */
  theirs: string;
  /** Files that still need a decision. */
  paths: string[];
}

/** Shape of GetRemoteInfoResult.refs (typed as `any` by isomorphic-git). */
interface RemoteRefs {
  heads?: Record<string, string>;
}

export interface GitSyncOptions {
  /** Override the remote URL (tests point at a local git server; the plugin
   * itself always uses github.com). */
  remoteUrl?: string;
  /** When present and enabled, git runs on the encrypted shadow tree. */
  encryption?: EncryptionContext | null;
}

function errCode(err: unknown): string | undefined {
  return (err as { code?: string } | null)?.code;
}

// Custom HTTP client that uses Obsidian's requestUrl (mobile-safe, bypasses CORS)
const gitHttp = {
  async request({ url, method, headers, body }: {
    url: string;
    method: string;
    headers: Record<string, string>;
    body?: AsyncIterableIterator<Uint8Array>;
  }) {
    let bodyBuffer: ArrayBuffer | undefined;
    if (body) {
      const chunks: Uint8Array[] = [];
      for await (const chunk of body) chunks.push(chunk);
      const total = chunks.reduce((n, c) => n + c.length, 0);
      const merged = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) { merged.set(chunk, offset); offset += chunk.length; }
      bodyBuffer = merged.buffer;
    }

    const response = await requestUrl({
      url,
      method,
      headers,
      body: bodyBuffer,
      throw: false,
    });

    const arrayBuffer = response.arrayBuffer;
    async function* responseBody() {
      yield new Uint8Array(arrayBuffer);
    }

    return {
      url,
      method,
      statusCode: response.status,
      statusMessage: "OK",
      body: responseBody(),
      headers: response.headers,
    };
  },
};

export class GitSync {
  private fs: ReturnType<typeof createFsAdapter>;
  private adapter: DataAdapter;
  private dir: string;
  private token: string;
  private username: string;
  private remoteUrl: string;
  private encryption: EncryptionContext | null;

  /** True when the last safeFetch skipped the network fetch (HEAD check). */
  lastFetchSkipped = false;
  /** Shadow paths encrypted on the last sync (encrypted mode only). */
  lastEncryptChanged: string[] = [];
  /** Vault paths decrypted on the last pull/sync (encrypted mode only). */
  lastDecryptChanged: string[] = [];
  /** Files that changed remotely but failed authentication on decrypt. */
  lastDecryptFailed: { path: string; error: string }[] = [];

  constructor(
    adapter: DataAdapter,
    vaultPath: string,
    token: string,
    username: string,
    repoName: string,
    options?: GitSyncOptions
  ) {
    this.adapter = adapter;
    this.fs = createFsAdapter(adapter, vaultPath);
    this.encryption = options?.encryption ?? null;
    // Encrypted mode: git's working tree is the shadow tree inside the vault
    // (`.enc-shadow/`); the vault itself keeps plaintext for Obsidian.
    // Unencrypted mode: dir is the vault, exactly like the original plugin.
    this.dir = this.encryptedMode
      ? vaultPath
        ? `${vaultPath}/${SHADOW_DIR}`
        : SHADOW_DIR
      : vaultPath;
    this.token = token;
    this.username = username;
    this.remoteUrl =
      options?.remoteUrl ?? `https://github.com/${username}/${repoName}.git`;
  }

  /** True when the encryption switch is on (regardless of lock state). */
  get encryptedMode(): boolean {
    return this.encryption?.enabled === true;
  }

  /** True when encrypted mode is on AND the DEK is loaded (vault unlocked). */
  get encryptionUnlocked(): boolean {
    return this.encryptedMode && this.encryption!.getDEK() !== null;
  }

  private getDEK(): CryptoKey | null {
    return this.encryption?.getDEK() ?? null;
  }

  /** Base options shared by ALL git operations (local and network) */
  private gitOpts() {
    return {
      fs: this.fs,
      http: gitHttp,
      dir: this.dir,
      author: { name: GIT_AUTHOR_NAME, email: GIT_AUTHOR_EMAIL },
    };
  }

  /**
   * Extra options for NETWORK operations (push / fetch / clone).
   *
   * isomorphic-git strips credentials from remote URLs before sending requests.
   * We must supply them via `onAuth` so every push/fetch is authenticated.
   * We also pass `url` directly so the library does not have to read `.git/config`.
   */
  private netOpts() {
    const token = this.token;
    const username = this.username;
    return {
      ...this.gitOpts(),
      url: this.remoteUrl,
      onAuth: () => ({ username, password: token }),
      onAuthFailure: () => {
        throw new Error("GitHub authentication failed. Please reconnect your account in Git Sync settings.");
      },
    };
  }

  /** Returns true if .git exists and HEAD resolves (repo is initialised) */
  async isInitialized(): Promise<boolean> {
    try {
      await git.resolveRef({ fs: this.fs, dir: this.dir, ref: "HEAD" });
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Returns true if refs/heads/main exists (at least one commit has been made).
   * Returns false on a fresh git.init with no commits (unborn branch).
   */
  async hasLocalBranch(): Promise<boolean> {
    try {
      await git.resolveRef({ fs: this.fs, dir: this.dir, ref: DEFAULT_BRANCH });
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Fetch from origin. Returns the remote branch tip oid, or null ONLY when the
   * remote has no commits yet. Real failures (network, auth, server errors) are
   * thrown so they surface to the user instead of being mistaken for "nothing to
   * pull" — which previously let sync fall through to a push that GitHub then
   * rejected as a non-fast-forward (issue #4).
   *
   * HEAD check (smart sync, design §6): getRemoteInfo already gives us the
   * remote HEAD. When it equals the local HEAD there is nothing new to fetch,
   * so we return the oid WITHOUT fetching — this is what makes the second
   * load download nothing. `lastFetchSkipped` records the decision. The
   * no-local-branch and empty-remote cases keep the original behaviour.
   */
  private async safeFetch(): Promise<string | null> {
    const info = await git.getRemoteInfo({
      http: gitHttp,
      url: this.remoteUrl,
      onAuth: () => ({ username: this.username, password: this.token }),
    });
    // isomorphic-git types `refs` as any; narrow it to the shape it actually returns.
    const heads = (info.refs as RemoteRefs | undefined)?.heads;
    if (!heads?.[DEFAULT_BRANCH]) {
      this.lastFetchSkipped = false;
      return null;
    }

    const remoteHead = heads[DEFAULT_BRANCH];
    try {
      const localHead = await git.resolveRef({
        fs: this.fs,
        dir: this.dir,
        ref: DEFAULT_BRANCH,
      });
      if (localHead === remoteHead) {
        this.lastFetchSkipped = true;
        return remoteHead;
      }
    } catch {
      // No local branch yet (unborn) — fall through and fetch.
    }

    this.lastFetchSkipped = false;
    const res = await git.fetch({
      ...this.netOpts(),
      ref: DEFAULT_BRANCH,
      singleBranch: true,
    });
    return (
      res.fetchHead ??
      (await git.resolveRef({
        fs: this.fs,
        dir: this.dir,
        ref: `refs/remotes/origin/${DEFAULT_BRANCH}`,
      }))
    );
  }

  /** True if a path exists in the vault (file or folder). */
  private async pathExists(relPath: string): Promise<boolean> {
    try {
      await this.fs.promises.stat(`${this.dir}/${relPath}`);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Stage local changes, including DELETIONS (issue #5).
   *
   * Callers pass the files that currently exist (manual sync) or the paths that
   * just changed (auto sync). A manual sync never passes deleted files, so we
   * also reconcile against the git index: any tracked file that no longer exists
   * on disk is removed from the index.
   */
  private async stageChanges(changedFiles: string[]): Promise<void> {
    for (const file of changedFiles) {
      if (await this.pathExists(file)) {
        try {
          await git.add({ fs: this.fs, dir: this.dir, filepath: file });
        } catch { /* skip un-stageable files */ }
      } else {
        try {
          await git.remove({ fs: this.fs, dir: this.dir, filepath: file });
        } catch { /* not tracked — nothing to remove */ }
      }
    }

    let tracked: string[] = [];
    try {
      tracked = await git.listFiles({ fs: this.fs, dir: this.dir });
    } catch { /* unborn branch / empty index */ }
    for (const file of tracked) {
      if (!(await this.pathExists(file))) {
        try {
          await git.remove({ fs: this.fs, dir: this.dir, filepath: file });
        } catch { /* ignore */ }
      }
    }
  }

  // ── Pending-merge state (survives restarts) ──────────────────────────────

  private get mergeStatePath(): string {
    return `${this.dir}/${GIT_DIR}/MULTISYNC_MERGE.json`;
  }

  private async readMergeState(): Promise<MergeState | null> {
    try {
      const raw = (await this.fs.promises.readFile(this.mergeStatePath, {
        encoding: "utf8",
      })) as string;
      return JSON.parse(raw) as MergeState;
    } catch {
      return null;
    }
  }

  private async writeMergeState(state: MergeState | null): Promise<void> {
    if (state) {
      await this.fs.promises.writeFile(this.mergeStatePath, JSON.stringify(state));
    } else {
      await this.fs.promises.unlink(this.mergeStatePath);
    }
  }

  private async buildConflicts(state: MergeState): Promise<ConflictFile[]> {
    const ours = await git.resolveRef({ fs: this.fs, dir: this.dir, ref: DEFAULT_BRANCH });
    const dek = this.encryptedMode ? this.getDEK() : null;
    if (this.encryptedMode && !dek) {
      throw new Error(
        "Encryption is locked — unlock the vault (passphrase or recovery key) before resolving conflicts."
      );
    }
    const out: ConflictFile[] = [];
    for (const path of state.paths) {
      out.push({
        path,
        ours: await this.readBlobText(ours, path, dek),
        theirs: await this.readBlobText(state.theirs, path, dek),
        encrypted: this.encryptedMode ? true : undefined,
      });
    }
    return out;
  }

  /**
   * Read one blob as text. In encrypted mode the blob is ciphertext: it is
   * decrypted IN MEMORY ONLY (never written to git or to the vault) so the
   * conflict modal can show both plaintext versions to the user.
   */
  private async readBlobText(
    oid: string,
    filepath: string,
    dek: CryptoKey | null
  ): Promise<string> {
    try {
      const { blob } = await git.readBlob({ fs: this.fs, dir: this.dir, oid, filepath });
      if (dek) {
        const plain = await decryptFile(dek, blob, filepath);
        return new TextDecoder().decode(plain);
      }
      return new TextDecoder().decode(blob);
    } catch {
      return "";
    }
  }

  /**
   * Merge the fetched remote tip into the local branch AND apply the result to
   * the vault. isomorphic-git's merge() only moves refs / creates the merge
   * commit; it never touches the working tree (except to write conflict
   * markers), so without the checkout below remote changes — including remote
   * deletions — were never written into the vault.
   *
   * Returns the list of conflicts (empty when the merge is clean).
   */
  private async integrateRemote(remoteOid: string): Promise<ConflictFile[]> {
    const localHead = await git.resolveRef({ fs: this.fs, dir: this.dir, ref: DEFAULT_BRANCH });
    if (remoteOid === localHead) return [];

    const mergeOpts = {
      fs: this.fs,
      dir: this.dir,
      ours: DEFAULT_BRANCH,
      theirs: remoteOid,
      author: { name: GIT_AUTHOR_NAME, email: GIT_AUTHOR_EMAIL },
      message: "sync: merge remote changes",
      fastForwardOnly: false,
    };

    let result: { alreadyMerged?: boolean };
    try {
      try {
        result = await git.merge(mergeOpts);
      } catch (err) {
        // Shallow clones (made by older versions with depth:1) lack the history
        // needed to find a merge base. Deepen once, then retry.
        if (
          errCode(err) === "MergeNotSupportedError" &&
          (await this.pathExists(`${GIT_DIR}/shallow`))
        ) {
          await git.fetch({
            ...this.netOpts(),
            ref: DEFAULT_BRANCH,
            singleBranch: true,
            depth: 2147483647,
          });
          result = await git.merge(mergeOpts);
        } else {
          throw err;
        }
      }
    } catch (err) {
      if (errCode(err) !== "MergeConflictError") throw err;
      return this.beginConflictedMerge(remoteOid, mergeOpts);
    }

    if (!result.alreadyMerged) {
      // Non-force: refuses (rather than overwrites) if an unsaved local edit
      // collides with an incoming change.
      await git.checkout({ fs: this.fs, dir: this.dir, ref: DEFAULT_BRANCH });
    }
    return [];
  }

  /**
   * Re-run the merge so non-conflicting remote changes plus conflict markers
   * land in the vault, and record which files still need a decision.
   */
  private async beginConflictedMerge(
    remoteOid: string,
    mergeOpts: Parameters<typeof git.merge>[0]
  ): Promise<ConflictFile[]> {
    let paths: string[] = [];
    try {
      await git.merge({ ...mergeOpts, abortOnConflict: false });
    } catch (err) {
      if (errCode(err) !== "MergeConflictError") throw err;
      paths = (err as { data: { filepaths: string[] } }).data.filepaths;
    }
    const state: MergeState = { theirs: remoteOid, paths };
    await this.writeMergeState(state);
    return this.buildConflicts(state);
  }

  /** Commit the resolved merge with both parents so the push is a fast-forward. */
  private async finalizeMerge(state: MergeState): Promise<void> {
    const ours = await git.resolveRef({ fs: this.fs, dir: this.dir, ref: DEFAULT_BRANCH });
    const known = new Set<string>([
      ...(await git.listFiles({ fs: this.fs, dir: this.dir, ref: ours })),
      ...(await git.listFiles({ fs: this.fs, dir: this.dir, ref: state.theirs })),
    ]);
    for (const file of known) {
      if (await this.pathExists(file)) {
        await git.add({ fs: this.fs, dir: this.dir, filepath: file });
      } else {
        try {
          await git.remove({ fs: this.fs, dir: this.dir, filepath: file });
        } catch { /* ignore */ }
      }
    }
    await git.commit({
      ...this.gitOpts(),
      message: "sync: merge remote changes",
      parent: [ours, state.theirs],
    });
    await this.writeMergeState(null);
  }

  private async push(): Promise<void> {
    try {
      await git.push({ ...this.netOpts(), ref: DEFAULT_BRANCH });
    } catch (err) {
      if (errCode(err) === "PushRejectedError") {
        throw new Error(
          "Another device pushed while syncing. Run sync again to merge its changes."
        );
      }
      throw err;
    }
  }

  /**
   * Clone the remote into the vault directory.
   * Returns true if the clone produced a usable local branch (non-empty remote).
   *
   * Full history (no `depth`): a shallow clone has no merge base, which made
   * every later merge fail and left sync stuck (issue #4).
   */
  async clone(): Promise<boolean> {
    await this.ensureWorkingDir();
    await git.clone({
      ...this.netOpts(),
      singleBranch: true,
    });
    return this.hasLocalBranch();
  }

  /**
   * First encrypted sync on a vault whose git repo (if any) lives at the
   * vault root — e.g. it was synced by the original plugin before encryption
   * was turned on. The shadow tree (`.enc-shadow/`) has no repo of its own
   * yet, so a plain sync() would die inside isomorphic-git reading a
   * missing HEAD (`Cannot read properties of null (reading 'startsWith')`,
   * seen on a real phone 2026-11-28).
   *
   * Clone the remote into the shadow dir first so the new repo shares
   * history with it (the push stays fast-forward), then mirror-encrypt the
   * whole vault over the checked-out plaintext and push the encrypted
   * snapshot. Safe to retry after a partial failure. No-op when the shadow
   * repo already exists.
   *
   * Note: old commits still hold the earlier plaintext (the repo is
   * private, so that history is contained, not public). Wiping it needs a
   * fresh repo — a separate, explicit step, never done here.
   */
  async initEncryptedShadow(vaultFiles: string[]): Promise<void> {
    if (!this.encryptedMode) return;
    if (await this.isInitialized()) return;
    await this.ensureWorkingDir();
    // Clear any half-mirrored shadow files (e.g. ciphertext left by a
    // failed first sync) so the clone checkout does not refuse to overwrite
    // them. .enc meta files are kept; the vault plaintext is the source of
    // truth and the mirror re-encrypts it below.
    for (const p of await this.listShadowFiles()) {
      if (isEncMetaPath(p)) continue;
      await this.shadowFs().unlink(p);
    }
    // Clone first (no-op-ish when the remote is empty). The checkout lands
    // remote plaintext in the shadow tree; the mirror overwrites it below.
    await this.clone();
    // The shadow tree was just rebuilt from the remote checkout, so any
    // state recorded by an earlier (failed) attempt refers to blobs that no
    // longer exist on disk — drop it, or the mirror would skip files as
    // "unchanged" and leave checkout plaintext in place of ciphertext.
    if (this.encryption) this.encryption.state = {};
    await this.encryptVaultToShadow(vaultFiles, true);
    // Drop shadow files the vault no longer has (except .enc meta files),
    // so no stale plaintext survives into the encrypted snapshot.
    const vaultSet = new Set(vaultFiles);
    for (const p of await this.listShadowFiles()) {
      if (isEncMetaPath(p)) continue;
      if (!vaultSet.has(p)) await this.shadowFs().unlink(p);
    }
    await this.initAndPush(await this.listShadowFiles());
  }

  /**
   * First-time setup: init locally (if needed), commit everything, push.
   * Safe to call on a partially-initialised repo (retry after failure).
   */
  async initAndPush(vaultFiles: string[]): Promise<void> {
    await this.ensureWorkingDir();
    const alreadyInited = await this.isInitialized();
    if (!alreadyInited) {
      await git.init({ fs: this.fs, dir: this.dir, defaultBranch: DEFAULT_BRANCH });
    }

    // Stage all vault files (skip any that fail)
    for (const file of vaultFiles) {
      try {
        await git.add({ fs: this.fs, dir: this.dir, filepath: file });
      } catch {
        // Skip un-stageable files (binary, permission issues, etc.)
      }
    }

    const localBranchExists = await this.hasLocalBranch();
    if (!localBranchExists) {
      // First-ever commit — create it unconditionally so refs/heads/main is written
      // even when the vault is empty.
      await git.commit({
        ...this.gitOpts(),
        message: "sync: initial vault snapshot",
      });
    } else {
      // Subsequent call (retry) — only commit if something changed
      const status = await git.statusMatrix({ fs: this.fs, dir: this.dir });
      const dirty = status.some(([, h, w, s]) => h !== 1 || w !== 1 || s !== 1);
      if (dirty) {
        await git.commit({
          ...this.gitOpts(),
          message: "sync: initial vault snapshot",
        });
      }
    }

    // Set up remote (delete+re-add to ensure correct fetch refspec)
    try {
      await git.deleteRemote({ fs: this.fs, dir: this.dir, remote: "origin" });
    } catch { /* didn't exist yet */ }
    await git.addRemote({
      fs: this.fs,
      dir: this.dir,
      remote: "origin",
      url: this.remoteUrl,
    });

    await git.push({
      ...this.netOpts(),
      ref: DEFAULT_BRANCH,
      force: false,
    });
  }

  // ── Encryption: mirror plumbing ──────────────────────────────────────────

  /** Make sure the working dir exists (the shadow dir on first encrypted use). */
  private async ensureWorkingDir(): Promise<void> {
    try {
      await this.fs.promises.mkdir(this.dir);
    } catch { /* already exists */ }
  }

  /**
   * A MirrorFs over the Obsidian DataAdapter. `prefix` is "" for the vault
   * itself or ".enc-shadow" for the shadow tree; returned paths are relative
   * to that root (so vault and shadow paths line up 1:1).
   */
  private mirrorFs(prefix: string): MirrorFs {
    const adapter = this.adapter;
    const full = (p: string): string => (prefix ? `${prefix}/${p}` : p);
    return {
      async readFile(path: string): Promise<Uint8Array | null> {
        try {
          const buf = await adapter.readBinary(full(path));
          return new Uint8Array(buf);
        } catch {
          return null;
        }
      },
      async writeFile(path: string, data: Uint8Array): Promise<void> {
        const rel = full(path);
        const parts = rel.split("/");
        if (parts.length > 1) {
          try {
            await adapter.mkdir(parts.slice(0, -1).join("/"));
          } catch { /* already exists */ }
        }
        // Copy into a fresh ArrayBuffer: the source may be a view into a larger buffer.
        const exact = new ArrayBuffer(data.byteLength);
        new Uint8Array(exact).set(data);
        await adapter.writeBinary(rel, exact);
      },
      async unlink(path: string): Promise<void> {
        try {
          await adapter.remove(full(path));
        } catch { /* already gone */ }
      },
      async listFiles(): Promise<string[]> {
        const out: string[] = [];
        const walk = async (dir: string): Promise<void> => {
          let listing: { files: string[]; folders: string[] };
          try {
            listing = await adapter.list(dir);
          } catch {
            return;
          }
          for (const f of listing.files) {
            out.push(prefix ? f.slice(prefix.length + 1) : f);
          }
          for (const d of listing.folders) {
            // Never walk into git internals, and a vault walk must not
            // descend into the shadow tree (it is not vault content).
            if (d.split("/").pop() === ".git") continue;
            if (prefix === "" && d === SHADOW_DIR) continue;
            await walk(d);
          }
        };
        await walk(prefix);
        return out;
      },
    };
  }

  private vaultFs(): MirrorFs {
    return this.mirrorFs("");
  }

  private shadowFs(): MirrorFs {
    return this.mirrorFs(SHADOW_DIR);
  }

  private async saveEncryptionState(): Promise<void> {
    if (this.encryption) await this.encryption.saveState(this.encryption.state);
  }

  /** All files currently in the shadow tree (ciphertext + .enc files). */
  async listShadowFiles(): Promise<string[]> {
    return this.shadowFs().listFiles();
  }

  /**
   * Vault -> shadow for the given vault files. When `fullList` is true the
   * list is the whole vault, so shadow files missing from it are treated as
   * deletions. Returns the shadow paths that changed / were deleted.
   * Throws when encrypted mode is on but the vault is locked (no DEK).
   */
  async encryptVaultToShadow(
    vaultFiles: string[],
    fullList = false
  ): Promise<{ changed: string[]; deleted: string[] }> {
    if (!this.encryptedMode) return { changed: [], deleted: [] };
    const dek = this.getDEK();
    if (!dek) {
      throw new Error(
        "Encryption is enabled but the vault is locked — unlock it (passphrase or recovery key) before syncing."
      );
    }
    await this.ensureWorkingDir();
    const ctx = this.encryption!;
    const res = await mirrorEncryptChanged(
      this.vaultFs(),
      this.shadowFs(),
      vaultFiles,
      dek,
      ctx.state
    );
    if (fullList) {
      const vaultSet = new Set(vaultFiles);
      for (const path of Object.keys(ctx.state)) {
        if (isEncMetaPath(path)) continue;
        if (!vaultSet.has(path)) {
          await this.shadowFs().unlink(path);
          delete ctx.state[path];
          res.deleted.push(path);
        }
      }
    }
    this.lastEncryptChanged = res.changed;
    await this.saveEncryptionState();
    return res;
  }

  /**
   * Shadow -> vault for every shadow file whose blob changed. Files that fail
   * authentication are left untouched and reported in `failed` (e.g. after a
   * DEK rotation on another device revoked this one). No-op while locked.
   */
  async decryptShadowToVault(): Promise<MirrorDecryptResult> {
    const empty: MirrorDecryptResult = { changed: [], deleted: [], failed: [] };
    if (!this.encryptedMode) return empty;
    const dek = this.getDEK();
    if (!dek) return empty; // locked: leave the vault alone, retry after unlock
    const ctx = this.encryption!;
    const shadowFiles = await this.shadowFs().listFiles();
    const res = await mirrorDecryptChanged(
      this.shadowFs(),
      this.vaultFs(),
      shadowFiles,
      dek,
      ctx.state
    );
    this.lastDecryptChanged = res.changed;
    this.lastDecryptFailed = res.failed;
    await this.saveEncryptionState();
    return res;
  }

  /**
   * If this device was just approved, its envelope arrived in the shadow
   * tree with the last fetch/merge. Unwrap it and hand the DEK to the plugin
   * (via onDEKLoaded) so the vault unlocks without the user doing anything.
   */
  async tryLoadOwnEnvelope(): Promise<boolean> {
    if (!this.encryptedMode || this.getDEK()) return false;
    const ctx = this.encryption!;
    if (!ctx.deviceId || !ctx.devicePrivateKeyJwk || !ctx.onDEKLoaded) return false;
    let envelope: EncryptedDevice | null = null;
    try {
      envelope = await readDeviceEnvelope(this.shadowFs(), ctx.deviceId);
    } catch {
      return false;
    }
    if (!envelope) return false;
    try {
      const dek = await unwrapOwnWrappedDEK(
        envelope.wrappedDEK,
        ctx.devicePrivateKeyJwk
      );
      await ctx.onDEKLoaded(dek, envelope.wrappedDEK);
      return true;
    } catch {
      return false; // not for us / tampered — stay locked
    }
  }

  /** `.enc/**` files currently in the shadow tree (device envelopes etc.). */
  private async shadowEncFiles(): Promise<string[]> {
    if (!this.encryptedMode) return [];
    return (await this.shadowFs().listFiles()).filter((p) => isEncMetaPath(p));
  }

  // ── Encryption: device management (used by main.ts + settings UI) ───────

  async listRegisteredDevices(): Promise<EncryptedDevice[]> {
    if (!this.encryptedMode) return [];
    return listDevices(this.shadowFs());
  }

  async listPendingDevices(): Promise<PendingDevice[]> {
    if (!this.encryptedMode) return [];
    return listPendingDevices(this.shadowFs());
  }

  async registerPendingDevice(identity: DeviceIdentity): Promise<void> {
    await this.ensureWorkingDir();
    await writePendingDevice(
      this.shadowFs(),
      pendingRecordForIdentity(identity)
    );
  }

  /** Write (or overwrite) a device envelope in the shadow tree. */
  async saveDeviceEnvelope(device: EncryptedDevice): Promise<void> {
    await this.ensureWorkingDir();
    await writeDeviceEnvelope(this.shadowFs(), device);
  }

  async approveDevice(deviceId: string): Promise<EncryptedDevice> {
    const dek = this.getDEK();
    if (!dek) throw new Error("Unlock the vault before approving a device.");
    return approvePendingDevice(this.shadowFs(), dek, deviceId);
  }

  async rejectDevice(deviceId: string): Promise<void> {
    await deletePendingDevice(this.shadowFs(), deviceId);
  }

  async createPassphraseEnvelope(passphrase: string) {
    const dek = this.getDEK();
    if (!dek) throw new Error("Unlock the vault before setting a passphrase.");
    const envelope = await createPassphraseEnvelope(dek, passphrase);
    await writePassphraseEnvelope(this.shadowFs(), envelope);
    return envelope;
  }

  async readPassphraseEnvelope() {
    return readPassphraseEnvelope(this.shadowFs());
  }

  /**
   * Unlock with the passphrase envelope from the shadow tree. Returns the
   * DEK + the envelope re-wrapped for this device (the plugin stores the
   * wrapped DEK in settings and keeps the DEK in memory).
   */
  async unlockWithPassphrase(
    passphrase: string
  ): Promise<{ dek: CryptoKey; wrappedDEK: string }> {
    const ctx = this.encryption;
    if (!ctx || !ctx.devicePrivateKeyJwk) {
      throw new Error("This device has no device key yet — register it first.");
    }
    const envelope = await this.readPassphraseEnvelope();
    if (!envelope) {
      throw new Error("No passphrase envelope found in the repo yet.");
    }
    const dek = await unlockWithPassphraseEnvelope(envelope, passphrase);
    const pub = await publicKeyFromPrivateJwk(ctx.devicePrivateKeyJwk);
    const wrappedDEK = await wrapDEKForDevice(dek, pub);
    return { dek, wrappedDEK };
  }

  /** Same as unlockWithPassphrase, but from a typed/pasted recovery key. */
  async unlockWithRecoveryKey(
    recoveryKey: string
  ): Promise<{ dek: CryptoKey; wrappedDEK: string }> {
    const ctx = this.encryption;
    if (!ctx || !ctx.devicePrivateKeyJwk) {
      throw new Error("This device has no device key yet — register it first.");
    }
    const dek = await importDEK(parseRecoveryKey(recoveryKey));
    const pub = await publicKeyFromPrivateJwk(ctx.devicePrivateKeyJwk);
    const wrappedDEK = await wrapDEKForDevice(dek, pub);
    return { dek, wrappedDEK };
  }

  /**
   * Revoke a device: delete its envelope, then rotate the DEK so files
   * encrypted afterwards cannot be read by the revoked device. Returns the
   * rotation result (new recovery key included — show it ONCE in the UI).
   * The caller must sync afterwards to push the new ciphertext + envelopes.
   */
  async revokeDevice(
    deviceId: string,
    passphrase?: string
  ): Promise<RotateResult> {
    const ctx = this.encryption;
    const dek = this.getDEK();
    if (!ctx || !dek) throw new Error("Unlock the vault before revoking a device.");
    if (deviceId === ctx.deviceId) {
      throw new Error("Cannot revoke this device itself.");
    }
    await deleteDeviceEnvelope(this.shadowFs(), deviceId);
    const remaining = await listDevices(this.shadowFs());
    const result = await rotateDEK(this.vaultFs(), this.shadowFs(), ctx.state, {
      remainingDevices: remaining,
      ownDeviceId: ctx.deviceId,
      ownPrivateKeyJwk: ctx.devicePrivateKeyJwk,
      passphrase,
    });
    this.lastEncryptChanged = result.reencryptedFiles;
    await this.saveEncryptionState();
    return result;
  }

  /** Rotate the DEK without revoking anyone (manual key rotation). */
  async rotateDEK(passphrase?: string): Promise<RotateResult> {
    const ctx = this.encryption;
    const dek = this.getDEK();
    if (!ctx || !dek) throw new Error("Unlock the vault before rotating the key.");
    const remaining = await listDevices(this.shadowFs());
    const result = await rotateDEK(this.vaultFs(), this.shadowFs(), ctx.state, {
      remainingDevices: remaining,
      ownDeviceId: ctx.deviceId,
      ownPrivateKeyJwk: ctx.devicePrivateKeyJwk,
      passphrase,
    });
    this.lastEncryptChanged = result.reencryptedFiles;
    await this.saveEncryptionState();
    return result;
  }

  /**
   * Full sync cycle — runs on every file change and manual sync trigger.
   *
   * Steps:
   *   0. If an earlier merge still has unresolved conflicts, stop and report
   *      them again (never stage/push conflict markers)
   *   0b. [encrypted] Mirror changed vault files into the shadow tree
   *   1. Stage all changes, including deletions
   *   2. Commit if dirty  (creates refs/heads/main on first run)
   *   3. Fetch from remote (skipped when remote HEAD == local HEAD)
   *   4. Merge remote into local branch and apply it to the vault
   *   4b. [encrypted] Pick up an approval envelope for this device, then
   *       decrypt changed shadow files back into the vault
   *   5. Push  (skipped if conflicts or no local branch yet)
   */
  async sync(changedFiles: string[], fullList = false): Promise<SyncResult> {
    try {
      // ── 0a. [encrypted] First sync after encryption was turned on: the
      // shadow repo may not exist yet (see initEncryptedShadow). A manual
      // sync carries the full vault list, so it can initialise it on the
      // spot; an auto-sync only has the changed paths, so it must fail with
      // a clear message instead of the cryptic null.startsWith crash.
      if (this.encryptedMode && !(await this.isInitialized())) {
        if (!fullList) {
          throw new Error(
            "Encrypted sync is not set up yet (no repo in .enc-shadow). Run a manual Sync Now once."
          );
        }
        await this.initEncryptedShadow(changedFiles);
      }

      // ── 0. Unresolved conflicts from a previous sync ───────────────────────
      const pending = await this.readMergeState();
      if (pending) {
        return { success: false, conflictFiles: await this.buildConflicts(pending) };
      }

      // ── 0b. [encrypted] Vault -> shadow ───────────────────────────────────
      let stageFiles = changedFiles;
      if (this.encryptedMode) {
        if (this.getDEK()) {
          await this.encryptVaultToShadow(changedFiles, fullList);
        }
        // Device envelopes / pending files live in the shadow tree already;
        // stage them too so approvals and registrations get pushed.
        const encFiles = await this.shadowEncFiles();
        stageFiles = [...new Set([...changedFiles, ...encFiles])];
      }

      // ── 1. Stage ─────────────────────────────────────────────────────────
      await this.stageChanges(stageFiles);

      // ── 2. Commit if dirty ───────────────────────────────────────────────
      // Wrap statusMatrix: some isomorphic-git versions throw on an unborn branch.
      let hasDirty: boolean;
      try {
        const matrix = await git.statusMatrix({ fs: this.fs, dir: this.dir });
        hasDirty = matrix.some(([, h, w, s]) => h !== 1 || w !== 1 || s !== 1);
      } catch {
        // Fall back: assume dirty when files were changed
        hasDirty = changedFiles.length > 0;
      }

      if (hasDirty) {
        const now = new Date().toISOString().replace("T", " ").slice(0, 19);
        await git.commit({
          ...this.gitOpts(),
          message: `sync: ${now}`,
        });
        // refs/heads/main is now guaranteed to exist
      }

      // ── 3. Fetch ─────────────────────────────────────────────────────────
      const remoteOid = await this.safeFetch();

      // ── 4. Merge ─────────────────────────────────────────────────────────
      if (remoteOid && (await this.hasLocalBranch())) {
        const conflicts = await this.integrateRemote(remoteOid);
        if (conflicts.length > 0) {
          return { success: false, conflictFiles: conflicts };
        }
      }

      // ── 4b. [encrypted] Shadow -> vault ──────────────────────────────────
      if (this.encryptedMode) {
        await this.tryLoadOwnEnvelope();
        await this.decryptShadowToVault();
      }

      // ── 5. Push ──────────────────────────────────────────────────────────
      if (await this.hasLocalBranch()) {
        await this.push();
      }

      return { success: true, conflictFiles: [] };
    } catch (error: unknown) {
      const msg = error instanceof Error ? error.message : String(error);
      return { success: false, conflictFiles: [], error: msg };
    }
  }

  /**
   * Record the user's decision for one conflicted file. When the last file is
   * resolved the merge is committed (with both parents) and pushed.
   * Returns how many conflicts are still outstanding.
   *
   * In encrypted mode the resolved PLAINTEXT is re-encrypted into the shadow
   * tree — plaintext is never written to git. The losing side's changes in
   * this file are gone for good (the modal warns about this).
   */
  async resolveConflict(filepath: string, resolvedContent: string): Promise<number> {
    const state = await this.readMergeState();
    if (!state) return 0;

    if (this.encryptedMode) {
      const dek = this.getDEK();
      if (!dek) {
        throw new Error("Encryption is locked — unlock before resolving conflicts.");
      }
      const blob = await encryptFile(
        dek,
        new TextEncoder().encode(resolvedContent),
        filepath
      );
      await this.fs.promises.writeFile(`${this.dir}/${filepath}`, blob);
      // Keep the state table in sync so the next decrypt does not clobber it.
      if (this.encryption) {
        const plainBytes = new TextEncoder().encode(resolvedContent);
        this.encryption.state[filepath] = {
          blobSha: await sha256Hex(blob),
          plainSha: await sha256Hex(plainBytes),
        };
        await this.saveEncryptionState();
      }
    } else {
      await this.fs.promises.writeFile(`${this.dir}/${filepath}`, resolvedContent);
    }
    await git.add({ fs: this.fs, dir: this.dir, filepath });

    state.paths = state.paths.filter((p) => p !== filepath);
    if (state.paths.length > 0) {
      await this.writeMergeState(state);
      return state.paths.length;
    }

    await this.finalizeMerge(state);
    await this.push();
    return 0;
  }

  /**
   * Pull-only — used on vault open to get latest without pushing.
   * Uses explicit fetch + merge (not git.pull) for consistent error handling.
   * Returns conflicts, if any (the caller decides how to surface them).
   */
  async pull(): Promise<ConflictFile[]> {
    if (!(await this.hasLocalBranch())) return [];

    const pending = await this.readMergeState();
    if (pending) return this.buildConflicts(pending);

    const remoteOid = await this.safeFetch();
    if (!remoteOid) return [];

    const conflicts = await this.integrateRemote(remoteOid);
    if (this.encryptedMode && conflicts.length === 0) {
      await this.tryLoadOwnEnvelope();
      await this.decryptShadowToVault();
    }
    return conflicts;
  }
}
