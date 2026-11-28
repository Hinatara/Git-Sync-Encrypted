// MUST stay first: defines the global Buffer on mobile before anything else loads.
import "./buffer-shim";
import { Plugin, Notice, TFile, TFolder, TAbstractFile, FileSystemAdapter } from "obsidian";
import { PluginSettings, DEFAULT_SETTINGS, defaultExcludePatterns, SyncStatus, ConflictFile, EncryptionContext, EncryptedDevice } from "./types";
import { MultiSyncSettingsTab } from "./ui/settings-tab";
import { StatusBarItem } from "./ui/status-bar";
import { ConflictModal } from "./ui/conflict-modal";
import { GitSync } from "./sync/git-sync";
import { SyncQueue } from "./sync/queue";
import { repoExists, createRepo, vaultNameToRepoName } from "./github/api";
import {
  setupFirstDevice,
  generateDeviceIdentity,
  publicKeyFromPrivateJwk,
  exportPublicKeyB64,
  unwrapOwnWrappedDEK,
  type DeviceIdentity,
  type RotateResult,
} from "./sync/device-keys";
import { exportDEK, formatRecoveryKey } from "./crypto/index";

export default class MultiSyncPlugin extends Plugin {
  settings!: PluginSettings;
  private statusBar!: StatusBarItem;
  private gitSync: GitSync | null = null;
  private syncQueue: SyncQueue | null = null;
  /** In-memory DEK. Never written to disk except wrapped (settings.wrappedDEK). */
  private dek: CryptoKey | null = null;

  async onload(): Promise<void> {
    await this.loadSettings();
    await this.tryLoadDEK();

    this.statusBar = new StatusBarItem(this);
    this.statusBar.onClick(() => void this.triggerManualSync());

    this.addSettingTab(new MultiSyncSettingsTab(this.app, this));

    // Keyboard command
    this.addCommand({
      id: "sync-now",
      name: "Sync vault now",
      callback: () => void this.triggerManualSync(),
    });

    // Boot sync engine if already connected
    if (
      this.settings.githubToken &&
      this.settings.githubUsername &&
      this.settings.repoName
    ) {
      await this.bootSyncEngine();
    }

    // Pull on open — wait for workspace to be ready
    this.app.workspace.onLayoutReady(() => {
      void this.pullOnOpen();
    });

    // Watch file changes for auto-sync
    this.registerEvent(
      this.app.vault.on("modify", (file: TAbstractFile) => {
        if (!(file instanceof TFile)) return;
        if (!this.syncQueue || !this.settings.autoSync) return;
        if (this.isExcluded(file.path)) return;
        this.syncQueue.enqueue(file.path);
      })
    );

    this.registerEvent(
      this.app.vault.on("create", (file: TAbstractFile) => {
        if (!(file instanceof TFile)) return;
        if (!this.syncQueue || !this.settings.autoSync) return;
        if (this.isExcluded(file.path)) return;
        this.syncQueue.enqueue(file.path);
      })
    );

    this.registerEvent(
      this.app.vault.on("delete", (file: TAbstractFile) => {
        // Folders too: deleting a folder must trigger a sync so every file
        // under it is removed from the repo (sync reconciles against the index).
        if (!this.syncQueue || !this.settings.autoSync) return;
        this.syncQueue.enqueue(file.path);
      })
    );

    this.registerEvent(
      this.app.vault.on("rename", (file: TAbstractFile, oldPath: string) => {
        if (!this.syncQueue || !this.settings.autoSync) return;
        // Old path disappeared (stages as a deletion) ...
        this.syncQueue.enqueue(oldPath);
        // ... and the new path(s) must be added, or the rename only deletes.
        if (file instanceof TFile) {
          if (!this.isExcluded(file.path)) this.syncQueue.enqueue(file.path);
        } else if (file instanceof TFolder) {
          const prefix = file.path + "/";
          for (const f of this.app.vault.getFiles()) {
            if (f.path.startsWith(prefix) && !this.isExcluded(f.path)) {
              this.syncQueue.enqueue(f.path);
            }
          }
        }
      })
    );
  }

  private async pullOnOpen(): Promise<void> {
    if (!this.gitSync) return;
    this.setStatus("pulling");
    try {
      const conflicts = await this.gitSync.pull();
      if (conflicts.length > 0) {
        this.setStatus("conflict");
        this.showConflictModal(conflicts);
      } else {
        this.setStatus("idle");
      }
    } catch (err) {
      // Pull errors on open are non-fatal (e.g. offline) — just show error state
      const msg = err instanceof Error ? err.message : String(err);
      this.setStatus("error", "Pull failed on open");
      console.error("Git Sync: pull on open failed:", msg);
    }
  }

  onunload(): void {
    // Flush pending changes on close (Obsidian does not await onunload)
    if (this.syncQueue) {
      void this.syncQueue.flushNow();
    }
  }

  /** Vault root on desktop; empty string on mobile, where the adapter has no filesystem path. */
  private getVaultPath(): string {
    const adapter = this.app.vault.adapter;
    return adapter instanceof FileSystemAdapter ? adapter.getBasePath() : "";
  }

  async loadSettings(): Promise<void> {
    const saved = ((await this.loadData()) ?? {}) as Partial<PluginSettings>;
    this.settings = Object.assign(
      {},
      DEFAULT_SETTINGS,
      { excludePatterns: defaultExcludePatterns(this.app.vault.configDir) },
      saved
    );
  }

  async saveSettings(): Promise<void> {
    await this.saveData(this.settings);
  }

  setStatus(status: SyncStatus, detail?: string): void {
    this.statusBar.set(status, detail);
  }

  // ── Encryption (Git Sync Encrypted) ───────────────────────────────────────

  /** True when encryption is on and the DEK is in memory (vault unlocked). */
  get encryptionUnlocked(): boolean {
    return this.settings.encryptionEnabled && this.dek !== null;
  }

  /** Build the context GitSync needs (null when encryption is off). */
  getEncryptionContext(): EncryptionContext | null {
    if (!this.settings.encryptionEnabled) return null;
    return {
      enabled: true,
      deviceId: this.settings.deviceId,
      devicePrivateKeyJwk: this.settings.devicePrivateKeyJwk,
      getDEK: () => this.dek,
      state: this.settings.encryptionState ?? {},
      saveState: async (state) => {
        this.settings.encryptionState = state;
        await this.saveSettings();
      },
      onDEKLoaded: async (dek, wrappedDEK) => {
        this.dek = dek;
        this.settings.wrappedDEK = wrappedDEK;
        await this.saveSettings();
      },
    };
  }

  /** Unwrap the stored DEK with this device's private key (runs at startup). */
  private async tryLoadDEK(): Promise<void> {
    this.dek = null;
    if (
      !this.settings.encryptionEnabled ||
      !this.settings.wrappedDEK ||
      !this.settings.devicePrivateKeyJwk
    ) {
      return;
    }
    try {
      this.dek = await unwrapOwnWrappedDEK(
        this.settings.wrappedDEK,
        this.settings.devicePrivateKeyJwk
      );
    } catch (err) {
      console.error("Git Sync: could not unwrap DEK:", err);
      this.dek = null;
    }
  }

  /**
   * First-time setup: fresh DEK + device keys. Returns the recovery key —
   * the settings tab shows it ONCE for the user to write down.
   * Only call when encryption is not already enabled.
   */
  async setupEncryption(deviceName: string): Promise<string> {
    const name = deviceName.trim() || "My device";
    const setup = await setupFirstDevice(name);
    this.settings.encryptionEnabled = true;
    this.settings.deviceId = setup.identity.deviceId;
    this.settings.deviceName = setup.identity.deviceName;
    this.settings.devicePrivateKeyJwk = setup.identity.devicePrivateKeyJwk;
    this.settings.wrappedDEK = setup.wrappedDEK;
    this.settings.passphraseSaltB64 = "";
    this.settings.encryptionState = {};
    this.dek = setup.dek;
    await this.saveSettings();
    await this.bootSyncEngine();
    // Publish this device's envelope so other devices can see it and later
    // rotations can re-wrap it. Best effort when already connected.
    if (this.gitSync) {
      try {
        const envelope = await this.ownEnvelope();
        if (envelope) {
          await this.gitSync.saveDeviceEnvelope(envelope);
          await this.triggerManualSync();
        }
      } catch (err) {
        console.error("Git Sync: could not publish own device envelope:", err);
      }
    }
    return setup.recoveryKey;
  }

  /** This device's repo envelope, built from settings (null when not set up). */
  private async ownEnvelope(): Promise<EncryptedDevice | null> {
    if (
      !this.settings.deviceId ||
      !this.settings.devicePrivateKeyJwk ||
      !this.settings.wrappedDEK
    ) {
      return null;
    }
    const pub = await publicKeyFromPrivateJwk(this.settings.devicePrivateKeyJwk);
    return {
      version: 1,
      deviceId: this.settings.deviceId,
      deviceName: this.settings.deviceName || "My device",
      createdAt: Date.now(),
      publicKeyB64: await exportPublicKeyB64(pub),
      wrappedDEK: this.settings.wrappedDEK,
    };
  }

  /** This device's identity, generating one first if it has none yet. */
  private async ensureOwnIdentity(deviceName?: string): Promise<DeviceIdentity> {
    if (this.settings.devicePrivateKeyJwk && this.settings.deviceId) {
      const pub = await publicKeyFromPrivateJwk(this.settings.devicePrivateKeyJwk);
      return {
        deviceId: this.settings.deviceId,
        deviceName: this.settings.deviceName || "My device",
        devicePrivateKeyJwk: this.settings.devicePrivateKeyJwk,
        devicePublicKeyB64: await exportPublicKeyB64(pub),
      };
    }
    const identity = await generateDeviceIdentity(
      deviceName || this.settings.deviceName || "My device"
    );
    this.settings.deviceId = identity.deviceId;
    this.settings.deviceName = identity.deviceName;
    this.settings.devicePrivateKeyJwk = identity.devicePrivateKeyJwk;
    await this.saveSettings();
    return identity;
  }

  /** Register this device: write its pending file, then sync to push it. */
  async registerThisDevice(deviceName?: string): Promise<void> {
    if (!this.gitSync) throw new Error("Connect GitHub first.");
    const identity = await this.ensureOwnIdentity(deviceName);
    await this.gitSync.registerPendingDevice(identity);
    await this.bootSyncEngine(); // refresh the context with the new identity
    await this.triggerManualSync();
  }

  async listRegisteredDevices() {
    return this.gitSync ? this.gitSync.listRegisteredDevices() : [];
  }

  async listPendingDevices() {
    return this.gitSync ? this.gitSync.listPendingDevices() : [];
  }

  async approveDevice(deviceId: string): Promise<void> {
    if (!this.gitSync) throw new Error("Connect GitHub first.");
    await this.gitSync.approveDevice(deviceId);
    await this.triggerManualSync();
  }

  async rejectDevice(deviceId: string): Promise<void> {
    if (!this.gitSync) throw new Error("Connect GitHub first.");
    await this.gitSync.rejectDevice(deviceId);
    await this.triggerManualSync();
  }

  /** Set a passphrase envelope (second recovery path). Returns the salt. */
  async setPassphrase(passphrase: string): Promise<void> {
    if (!this.gitSync) throw new Error("Connect GitHub first.");
    const envelope = await this.gitSync.createPassphraseEnvelope(passphrase);
    this.settings.passphraseSaltB64 = envelope.saltB64;
    await this.saveSettings();
    await this.triggerManualSync();
  }

  async unlockWithPassphrase(passphrase: string): Promise<void> {
    if (!this.gitSync) throw new Error("Connect GitHub first.");
    await this.ensureOwnIdentity();
    await this.bootSyncEngine();
    const { dek, wrappedDEK } = await this.gitSync.unlockWithPassphrase(passphrase);
    this.dek = dek;
    this.settings.wrappedDEK = wrappedDEK;
    await this.saveSettings();
  }

  async unlockWithRecoveryKey(recoveryKey: string): Promise<void> {
    if (!this.gitSync) throw new Error("Connect GitHub first.");
    await this.ensureOwnIdentity();
    await this.bootSyncEngine();
    const { dek, wrappedDEK } = await this.gitSync.unlockWithRecoveryKey(recoveryKey);
    this.dek = dek;
    this.settings.wrappedDEK = wrappedDEK;
    await this.saveSettings();
  }

  /** Current recovery key (only while unlocked). Returns null when locked. */
  async getRecoveryKey(): Promise<string | null> {
    if (!this.dek) return null;
    return formatRecoveryKey(await exportDEK(this.dek));
  }

  /**
   * Revoke a device + rotate the DEK. Returns the rotation result — the
   * caller must show the NEW recovery key once (the old one stops working).
   */
  async revokeDevice(deviceId: string, passphrase?: string): Promise<RotateResult> {
    if (!this.gitSync) throw new Error("Connect GitHub first.");
    const result = await this.gitSync.revokeDevice(deviceId, passphrase);
    this.dek = result.newDek;
    this.settings.wrappedDEK = result.newWrappedDEKForOwnDevice;
    await this.saveSettings();
    await this.triggerManualSync();
    return result;
  }

  /** Rotate the DEK without revoking anyone. Returns the rotation result. */
  async rotateDEK(passphrase?: string): Promise<RotateResult> {
    if (!this.gitSync) throw new Error("Connect GitHub first.");
    const result = await this.gitSync.rotateDEK(passphrase);
    this.dek = result.newDek;
    this.settings.wrappedDEK = result.newWrappedDEKForOwnDevice;
    await this.saveSettings();
    await this.triggerManualSync();
    return result;
  }

  /**
   * Called after the user connects their GitHub account.
   * Determines whether to clone (existing repo) or init+push (new repo).
   */
  async initializeRepo(token: string, username: string): Promise<void> {
    this.setStatus("connecting");

    const vaultName = this.app.vault.getName();
    const repoName  = vaultNameToRepoName(vaultName);
    this.settings.repoName = repoName;

    const adapter = this.app.vault.adapter;
    const vaultPath = this.getVaultPath();

    const sync = new GitSync(adapter, vaultPath, token, username, repoName, {
      encryption: this.getEncryptionContext(),
    });

    const exists      = await repoExists(token, username, repoName);
    const alreadyInit = await sync.isInitialized();

    const allFiles = () =>
      this.app.vault
        .getFiles()
        .map((f) => f.path)
        .filter((p) => !this.isExcluded(p));

    // Encrypted mode: git works on the shadow tree, so push the shadow files
    // (ciphertext) — never the vault's plaintext files.
    const initAndPushEncrypted = async (): Promise<void> => {
      if (!this.encryptionUnlocked) {
        throw new Error(
          "Encryption is enabled but the vault is locked — unlock it (passphrase or recovery key) before connecting."
        );
      }
      // Publish this device's envelope first so rotations can re-wrap it.
      const envelope = await this.ownEnvelope();
      if (envelope) await sync.saveDeviceEnvelope(envelope);
      await sync.encryptVaultToShadow(allFiles(), true);
      await sync.initAndPush(await sync.listShadowFiles());
    };
    const initAndPushPlain = async (): Promise<void> => {
      await sync.initAndPush(allFiles());
    };
    const initAndPush = this.settings.encryptionEnabled
      ? initAndPushEncrypted
      : initAndPushPlain;

    if (!exists) {
      // Brand-new vault — create repo and push everything
      await createRepo(token, repoName, `Obsidian vault: ${vaultName}`);
      await initAndPush();
      new Notice(`Created private repo: ${username}/${repoName}`);
    } else if (!alreadyInit) {
      // Repo exists remotely, this is a new device — clone it.
      // clone() returns false when the remote is empty (a previous initAndPush
      // created the repo but never pushed any commits). In that case fall back
      // to initAndPush so we establish the local branch and push.
      const cloneHadCommits = await sync.clone();
      if (!cloneHadCommits) {
        await initAndPush();
        new Notice(`Initialised repo: ${username}/${repoName}`);
      } else {
        if (this.settings.encryptionEnabled) {
          // Shadow tree now holds the ciphertext — decrypt into the vault
          // (and pick up this device's approval envelope if it arrived).
          await sync.tryLoadOwnEnvelope();
          await sync.decryptShadowToVault();
        }
        new Notice(`Cloned repo: ${username}/${repoName}`);
      }
    } else {
      // Already initialised locally — ensure remote URL is current, then reconnect.
      // Also handles the case where a previous push was interrupted (local branch
      // exists but remote is empty): ensureLocalBranch will push on next sync.
      new Notice(`Reconnected to: ${username}/${repoName}`);
    }

    this.settings.lastSyncTime = Date.now();
    await this.saveSettings();
    await this.bootSyncEngine();
    this.setStatus("idle");
  }

  async bootSyncEngine(): Promise<void> {
    const { githubToken, githubUsername, repoName } = this.settings;
    if (!githubToken || !githubUsername || !repoName) return;

    const adapter = this.app.vault.adapter;
    const vaultPath = this.getVaultPath();

    this.gitSync = new GitSync(
      adapter,
      vaultPath,
      githubToken,
      githubUsername,
      repoName,
      { encryption: this.getEncryptionContext() }
    );

    this.syncQueue = new SyncQueue(this.gitSync, (status, detail) => {
      this.setStatus(status, detail);
      if (status === "idle") {
        this.settings.lastSyncTime = Date.now();
        void this.saveSettings();
      }
    });
  }

  async triggerManualSync(): Promise<void> {
    if (!this.gitSync) {
      new Notice(
        "MultiSync: not connected. Please connect your GitHub account in settings."
      );
      return;
    }

    this.setStatus("pulling");
    try {
      const allFiles = this.app.vault
        .getFiles()
        .map((f) => f.path)
        .filter((p) => !this.isExcluded(p));

      const result = await this.gitSync.sync(allFiles, true);

      if (result.conflictFiles.length > 0) {
        this.setStatus("conflict");
        this.showConflictModal(result.conflictFiles);
      } else if (result.success) {
        this.settings.lastSyncTime = Date.now();
        await this.saveSettings();
        this.setStatus("idle");
        new Notice("Vault synced successfully.");
      } else {
        this.setStatus("error", result.error);
        new Notice(`Sync error: ${result.error}`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.setStatus("error", msg);
      new Notice(`Sync failed: ${msg}`);
    }
  }

  private showConflictModal(conflicts: ConflictFile[]): void {
    new ConflictModal(
      this.app,
      conflicts,
      async (filepath, resolved) => {
        try {
          const remaining = await this.gitSync!.resolveConflict(filepath, resolved);
          if (remaining === 0) {
            this.settings.lastSyncTime = Date.now();
            await this.saveSettings();
            this.setStatus("idle");
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          this.setStatus("error", msg);
          new Notice(`Could not resolve conflict: ${msg}`);
        }
      }
    ).open();
  }

  private isExcluded(filepath: string): boolean {
    return this.settings.excludePatterns.some((pattern) => {
      // Convert simple glob pattern (supports *) to regex
      const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&");
      const regexStr = escaped.replace(/\*/g, ".*");
      return new RegExp(`^${regexStr}$`).test(filepath);
    });
  }
}
