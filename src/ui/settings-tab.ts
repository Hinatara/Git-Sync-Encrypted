import { App, PluginSettingTab, Setting, Notice, ButtonComponent } from "obsidian";
import type MultiSyncPlugin from "../main";
import { requestDeviceCode, pollForToken } from "../auth/github-device";
import { getAuthenticatedUser } from "../github/api";

export class MultiSyncSettingsTab extends PluginSettingTab {
  plugin: MultiSyncPlugin;

  constructor(app: App, plugin: MultiSyncPlugin) {
    super(app, plugin);
    this.plugin = plugin;
  }

  display(): void {
    const { containerEl } = this;
    containerEl.empty();
    const settings = this.plugin.settings;

    // ── Account section ──────────────────────────────────────────────────────
    new Setting(containerEl).setName("GitHub account").setHeading();

    if (settings.githubToken && settings.githubUsername) {
      // Connected state
      new Setting(containerEl)
        .setName("Connected account")
        .setDesc(`Signed in as @${settings.githubUsername}`)
        .addButton((btn) =>
          btn
            .setButtonText("Disconnect")
            .setWarning()
            .onClick(async () => {
              settings.githubToken = "";
              settings.githubUsername = "";
              settings.repoName = "";
              await this.plugin.saveSettings();
              this.display();
              new Notice("Disconnected from GitHub.");
            })
        );

      new Setting(containerEl)
        .setName("Vault repo")
        .setDesc(`github.com/${settings.githubUsername}/${settings.repoName}`);
    } else {
      // Disconnected state
      new Setting(containerEl)
        .setName("Connect GitHub account")
        .setDesc(
          "Authorise MultiSync to access your private repos. Opens a browser window."
        )
        .addButton((btn) => {
          btn
            .setButtonText("Connect GitHub")
            .setCta()
            .onClick(async () => {
              await this.startDeviceFlow(btn);
            });
        });
    }

    // ── Sync options ──────────────────────────────────────────────────────────
    new Setting(containerEl).setName("Automatic sync").setHeading();

    new Setting(containerEl)
      .setName("Auto-sync")
      .setDesc("Automatically sync when files are modified.")
      .addToggle((toggle) =>
        toggle.setValue(settings.autoSync).onChange(async (val) => {
          settings.autoSync = val;
          await this.plugin.saveSettings();
        })
      );

    new Setting(containerEl)
      .setName("Sync debounce (ms)")
      .setDesc("Wait this many milliseconds after the last edit before syncing.")
      .addSlider((slider) =>
        slider
          .setLimits(1000, 10000, 500)
          .setValue(settings.syncIntervalMs)
          .setDynamicTooltip()
          .onChange(async (val) => {
            settings.syncIntervalMs = val;
            await this.plugin.saveSettings();
          })
      );

    new Setting(containerEl)
      .setName("Excluded patterns")
      .setDesc("One pattern per line. These files will never be synced.")
      .addTextArea((ta) =>
        ta
          .setValue(settings.excludePatterns.join("\n"))
          .onChange(async (val) => {
            settings.excludePatterns = val
              .split("\n")
              .map((s) => s.trim())
              .filter(Boolean);
            await this.plugin.saveSettings();
          })
      );

    // ── Encryption (Git Sync Encrypted fork) ───────────────────────────────
    this.addEncryptionSection(containerEl);

    // ── Manual sync ───────────────────────────────────────────────────────────
    new Setting(containerEl).setName("Manual sync").setHeading();

    new Setting(containerEl)
      .setName("Sync now")
      .setDesc("Immediately push all local changes and pull remote changes.")
      .addButton((btn) =>
        btn.setButtonText("Sync Now").onClick(async () => {
          await this.plugin.triggerManualSync();
        })
      );

    // ── Last sync time ────────────────────────────────────────────────────────
    if (settings.lastSyncTime > 0) {
      const lastSync = new Date(settings.lastSyncTime).toLocaleString();
      containerEl.createEl("p", {
        text: `Last synced: ${lastSync}`,
        cls: "setting-item-description",
      });
    }
  }

  // ── Encryption section ────────────────────────────────────────────────────

  /**
   * Two-click confirm for dangerous actions: the first click arms the button
   * ("Bấm lại để xác nhận"), the second click within 6s runs the action.
   */
  private confirmable(
    btn: ButtonComponent,
    label: string,
    action: () => Promise<void>
  ): void {
    let armed = false;
    let timer: number | undefined;
    btn.setButtonText(label).onClick(async () => {
      if (!armed) {
        armed = true;
        btn.setButtonText("Bấm lại để xác nhận");
        timer = window.setTimeout(() => {
          armed = false;
          btn.setButtonText(label);
        }, 6000);
        return;
      }
      window.clearTimeout(timer);
      armed = false;
      btn.setButtonText(label);
      btn.buttonEl.disabled = true;
      try {
        await action();
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        new Notice(`Failed: ${msg}`);
      } finally {
        btn.buttonEl.disabled = false;
        this.display();
      }
    });
  }

  /** Show a recovery key once, with a copy button. Never stored anywhere. */
  private showRecoveryKeyPanel(containerEl: HTMLElement, key: string): void {
    const panel = containerEl.createDiv({ cls: "git-sync-recovery-panel" });
    panel.createEl("p", {
      text: "⚠ RECOVERY KEY — write it down on paper / offline USB NOW. It is shown only once. If you lose it AND the passphrase AND all devices, the vault is unrecoverable.",
    });
    const code = panel.createDiv({ text: key, cls: "git-sync-user-code" });
    void code;
    new Setting(panel)
      .setName("Copy recovery key")
      .addButton((btn) =>
        btn.setButtonText("Copy").onClick(async () => {
          try {
            await navigator.clipboard.writeText(key);
            new Notice("Recovery key copied.");
          } catch {
            new Notice("Copy failed — select the key above and copy it manually.");
          }
        })
      );
  }

  private addEncryptionSection(containerEl: HTMLElement): void {
    const settings = this.plugin.settings;
    new Setting(containerEl).setName("Encryption").setHeading();

    const status = !settings.encryptionEnabled
      ? "Off — syncing plaintext, like the original plugin."
      : this.plugin.encryptionUnlocked
        ? "On — unlocked (this device can read/write the vault)."
        : "On — LOCKED (this device cannot read the vault yet).";
    new Setting(containerEl).setName("Status").setDesc(status);

    // ── Not enabled yet: first-time setup ──
    if (!settings.encryptionEnabled) {
      new Setting(containerEl)
        .setName("Enable end-to-end encryption")
        .setDesc(
          "AES-256-GCM per file, per-device keys. BACK UP your vault first, and use a NEW empty repo for the encrypted vault — the old repo keeps plaintext history. A recovery key will be shown ONCE: write it down before syncing."
        )
        .addText((ta) =>
          ta
            .setPlaceholder("Device name, e.g. Phone")
            .setValue(settings.deviceName || "")
            .onChange(async (val) => {
              settings.deviceName = val;
              await this.plugin.saveSettings();
            })
        )
        .addButton((btn) =>
          btn
            .setButtonText("Enable encryption")
            .setCta()
            .onClick(async () => {
              btn.buttonEl.disabled = true;
              try {
                const key = await this.plugin.setupEncryption(
                  settings.deviceName || "My device"
                );
                new Notice("Encryption enabled. Save your recovery key!");
                this.display();
                this.showRecoveryKeyPanel(containerEl, key);
              } catch (err) {
                const msg = err instanceof Error ? err.message : String(err);
                new Notice(`Could not enable encryption: ${msg}`);
                btn.buttonEl.disabled = false;
              }
            })
        );
      return;
    }

    // ── Enabled: device name + on/off ──
    new Setting(containerEl)
      .setName("This device")
      .setDesc(`ID: ${settings.deviceId || "(not set up yet)"}`)
      .addText((ta) =>
        ta
          .setPlaceholder("Device name")
          .setValue(settings.deviceName || "")
          .onChange(async (val) => {
            settings.deviceName = val;
            await this.plugin.saveSettings();
          })
      );

    new Setting(containerEl)
      .setName("Turn encryption off")
      .setDesc(
        "Stops encrypting. The remote keeps its old encrypted commits; new syncs will push plaintext. Only do this if you are moving back to the original plugin deliberately."
      )
      .addButton((btn) =>
        this.confirmable(btn, "Turn off", async () => {
          settings.encryptionEnabled = false;
          await this.plugin.saveSettings();
          await this.plugin.bootSyncEngine();
          new Notice("Encryption turned off.");
        })
      );

    // ── Locked: unlock paths ──
    if (!this.plugin.encryptionUnlocked) {
      let passphrase = "";
      new Setting(containerEl)
        .setName("Unlock with passphrase")
        .setDesc("Uses the passphrase envelope from the repo.")
        .addText((ta) =>
          ta.setPlaceholder("Passphrase").onChange((val) => {
            passphrase = val;
          })
        )
        .addButton((btn) =>
          btn.setButtonText("Unlock").onClick(async () => {
            try {
              await this.plugin.unlockWithPassphrase(passphrase);
              new Notice("Vault unlocked.");
              this.display();
            } catch (err) {
              const msg = err instanceof Error ? err.message : String(err);
              new Notice(`Unlock failed: ${msg}`);
            }
          })
        );

      let recoveryKey = "";
      new Setting(containerEl)
        .setName("Unlock with recovery key")
        .setDesc("Paste the recovery key shown at setup / rotation time.")
        .addText((ta) =>
          ta.setPlaceholder("XXXX-XXXX-…").onChange((val) => {
            recoveryKey = val;
          })
        )
        .addButton((btn) =>
          btn.setButtonText("Unlock").onClick(async () => {
            try {
              await this.plugin.unlockWithRecoveryKey(recoveryKey);
              new Notice("Vault unlocked.");
              this.display();
            } catch (err) {
              const msg = err instanceof Error ? err.message : String(err);
              new Notice(`Unlock failed: ${msg}`);
            }
          })
        );

      new Setting(containerEl)
        .setName("Register this device")
        .setDesc(
          "No key yet on this device? Create a device key and send an approval request to the repo. An already-approved device must approve it (below)."
        )
        .addButton((btn) =>
          btn.setButtonText("Send approval request").onClick(async () => {
            try {
              await this.plugin.registerThisDevice();
              new Notice("Approval request sent. Ask an approved device to approve it.");
              this.display();
            } catch (err) {
              const msg = err instanceof Error ? err.message : String(err);
              new Notice(`Failed: ${msg}`);
            }
          })
        );
      return;
    }

    // ── Unlocked: recovery key, passphrase, devices, rotation ──
    new Setting(containerEl)
      .setName("Recovery key")
      .setDesc("Shown once per key. Anyone with it can read the whole vault.")
      .addButton((btn) =>
        this.confirmable(btn, "Show recovery key", async () => {
          const key = await this.plugin.getRecoveryKey();
          if (key) this.showRecoveryKeyPanel(containerEl, key);
          else new Notice("No recovery key available (vault locked?).");
        })
      );

    let newPassphrase = "";
    new Setting(containerEl)
      .setName("Recovery passphrase")
      .setDesc(
        settings.passphraseSaltB64
          ? "A passphrase envelope is set. Setting a new one replaces it."
          : "Optional second recovery path: the DEK wrapped with a passphrase, stored in the repo. Anyone with the passphrase + repo access can read the vault."
      )
      .addText((ta) =>
        ta.setPlaceholder("New passphrase").onChange((val) => {
          newPassphrase = val;
        })
      )
      .addButton((btn) =>
        btn.setButtonText("Set passphrase").onClick(async () => {
          if (!newPassphrase) {
            new Notice("Enter a passphrase first.");
            return;
          }
          try {
            await this.plugin.setPassphrase(newPassphrase);
            new Notice("Passphrase envelope saved and synced.");
            this.display();
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            new Notice(`Failed: ${msg}`);
          }
        })
      );

    // Registered devices (loaded async — the shadow tree is the source).
    const devicesHeading = containerEl.createDiv();
    devicesHeading.createEl("h3", { text: "Registered devices" });
    const devicesEl = containerEl.createDiv();
    void this.plugin.listRegisteredDevices().then((devices) => {
      if (!devicesEl.isConnected) return;
      if (devices.length === 0) {
        devicesEl.createEl("p", {
          text: "No devices found in the repo yet (sync once to load them).",
          cls: "setting-item-description",
        });
        return;
      }
      for (const d of devices) {
        const isOwn = d.deviceId === settings.deviceId;
        new Setting(devicesEl)
          .setName(`${d.deviceName || d.deviceId}${isOwn ? " (this device)" : ""}`)
          .setDesc(
            `ID: ${d.deviceId} · added ${new Date(d.createdAt).toLocaleString()}`
          )
          .addButton((btn) => {
            btn.setButtonText("Revoke");
            btn.setWarning();
            if (isOwn) btn.buttonEl.disabled = true;
            else {
              this.confirmable(btn, "Revoke", async () => {
                const result = await this.plugin.revokeDevice(d.deviceId);
                new Notice(
                  `Revoked ${d.deviceName || d.deviceId}. DEK rotated — save the NEW recovery key!` +
                    (result.passphraseEnvelopeDropped
                      ? " Passphrase envelope was dropped; set a new passphrase."
                      : "")
                );
                this.display();
                this.showRecoveryKeyPanel(containerEl, result.newRecoveryKey);
              });
            }
          });
      }
    });

    // Pending approvals.
    const pendingHeading = containerEl.createDiv();
    pendingHeading.createEl("h3", { text: "Devices waiting for approval" });
    const pendingEl = containerEl.createDiv();
    void this.plugin.listPendingDevices().then((pending) => {
      if (!pendingEl.isConnected) return;
      if (pending.length === 0) {
        pendingEl.createEl("p", {
          text: "None.",
          cls: "setting-item-description",
        });
        return;
      }
      for (const p of pending) {
        new Setting(pendingEl)
          .setName(p.deviceName || p.deviceId)
          .setDesc(
            `ID: ${p.deviceId} · requested ${new Date(p.createdAt).toLocaleString()}`
          )
          .addButton((btn) =>
            btn.setButtonText("Approve").setCta().onClick(async () => {
              try {
                await this.plugin.approveDevice(p.deviceId);
                new Notice(`Approved ${p.deviceName || p.deviceId}.`);
                this.display();
              } catch (err) {
                const msg = err instanceof Error ? err.message : String(err);
                new Notice(`Failed: ${msg}`);
              }
            })
          )
          .addButton((btn) =>
            btn.setButtonText("Reject").onClick(async () => {
              try {
                await this.plugin.rejectDevice(p.deviceId);
                new Notice("Rejected.");
                this.display();
              } catch (err) {
                const msg = err instanceof Error ? err.message : String(err);
                new Notice(`Failed: ${msg}`);
              }
            })
          );
      }
    });

    new Setting(containerEl)
      .setName("Rotate DEK")
      .setDesc(
        "Generate a new DEK and re-encrypt the whole vault. Old recovery key stops working — a NEW one is shown once. If a passphrase envelope exists it is DROPPED (it cannot be re-wrapped without the passphrase) — set a new passphrase afterwards. The revoked-device limit still applies: files a revoked device already pulled stay readable to it."
      )
      .addButton((btn) =>
        this.confirmable(btn, "Rotate DEK", async () => {
          const result = await this.plugin.rotateDEK();
          new Notice(
            "DEK rotated. Save the NEW recovery key!" +
              (result.passphraseEnvelopeDropped
                ? " Passphrase envelope was dropped; set a new passphrase."
                : "")
          );
          this.display();
          this.showRecoveryKeyPanel(containerEl, result.newRecoveryKey);
        })
      );
  }

  private async startDeviceFlow(btn: ButtonComponent): Promise<void> {
    // buttonEl.disabled works on every Obsidian version (ButtonComponent.setDisabled needs 1.2.3+)
    btn.setButtonText("Connecting…");
    btn.buttonEl.disabled = true;

    try {
      const deviceFlow = await requestDeviceCode();

      // Show the user their one-time code
      const modal = this.containerEl.createDiv({ cls: "git-sync-device-panel" });
      modal.createEl("p", {
        text: "Open this URL in your browser and enter the code below:",
      });
      modal.createEl("a", {
        text: deviceFlow.verification_uri,
        href: deviceFlow.verification_uri,
        cls: "git-sync-device-link",
      });
      modal.createDiv({
        text: deviceFlow.user_code,
        cls: "git-sync-user-code",
      });
      modal.createEl("p", {
        text: "Waiting for you to approve in the browser…",
        cls: "setting-item-description",
      });

      // Restore button so the user can cancel / retry while waiting
      btn.setButtonText("Cancel");
      btn.buttonEl.disabled = false;

      // Open browser automatically
      window.open(deviceFlow.verification_uri, "_blank");

      // Poll until approved
      const token = await pollForToken(
        deviceFlow.device_code,
        deviceFlow.interval,
        deviceFlow.expires_in
      );

      modal.remove();

      // Get user info
      const user = await getAuthenticatedUser(token);
      this.plugin.settings.githubToken    = token;
      this.plugin.settings.githubUsername = user.login;

      // Initialise the repo
      await this.plugin.initializeRepo(token, user.login);

      await this.plugin.saveSettings();
      new Notice(`Connected as @${user.login}. Vault syncing started!`);
      this.display();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      // Remove the code panel if it's still visible
      this.containerEl.querySelector(".git-sync-device-panel")?.remove();
      new Notice(`Connection failed: ${msg}`);
      btn.setButtonText("Connect GitHub");
      btn.buttonEl.disabled = false;
    }
  }
}
