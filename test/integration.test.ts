// Integration test — Git Sync Encrypted, no Obsidian, no GitHub.
//
// Simulates the real plugin flow with the REAL GitSync class:
//   machine 1 encrypts a fake vault -> pushes to a local bare repo served
//   by `git http-backend` -> machine 2 clones, registers, gets approved,
//   decrypts -> edit 1 file -> HEAD-check (2nd sync fetches nothing) ->
//   revoke machine 2 + rotate DEK -> machine 2 locked out of new files ->
//   machine 3 recovers with the recovery key, machine 4 with a passphrase.
//
// All data is fake and lives under one mkdtemp dir; nothing touches the
// real vault or GitHub. Run with `npm run test:integration`.
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { execFileSync } from "node:child_process";
import { GitSync } from "../src/sync/git-sync";
import { NodeDataAdapter } from "./node-adapter";
import { startGitServer } from "./git-http-server";
import {
  setupFirstDevice,
  generateDeviceIdentity,
  envelopeForIdentity,
} from "../src/sync/device-keys";
import { decryptFile } from "../src/crypto/index";
import type { EncryptionContext, EncryptionState } from "../src/types";

let passed = 0;
let failed = 0;
const failures: string[] = [];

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

function eq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Fake vault files, relative paths. */
function walkVaultFiles(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string, rel: string) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (e.name === ".enc-shadow" || e.name === ".git") continue;
      const p = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) walk(path.join(dir, e.name), p);
      else if (e.isFile()) out.push(p);
    }
  };
  walk(root, "");
  return out.sort();
}

function writeVaultFile(root: string, rel: string, content: string): void {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, "utf8");
}

function readVaultFile(root: string, rel: string): string {
  return fs.readFileSync(path.join(root, rel), "utf8");
}

function gitIn(dir: string, args: string[], encoding: "utf8" | "buffer" = "utf8"): string | Buffer {
  return execFileSync("git", args, { cwd: dir, encoding }) as string | Buffer;
}

/** Per-machine encryption context (stands in for the plugin's settings). */
class TestCtx {
  dek: CryptoKey | null = null;
  wrappedDEK = "";
  state: EncryptionState = {};
  constructor(
    public deviceId: string,
    public devicePrivateKeyJwk: string
  ) {}

  context(): EncryptionContext {
    return {
      enabled: true,
      deviceId: this.deviceId,
      devicePrivateKeyJwk: this.devicePrivateKeyJwk,
      getDEK: () => this.dek,
      state: this.state,
      saveState: async (s) => {
        this.state = s;
      },
      onDEKLoaded: async (dek, wrappedDEK) => {
        this.dek = dek;
        this.wrappedDEK = wrappedDEK;
      },
    };
  }
}

function makeSync(vaultRoot: string, ctx: TestCtx, serverUrl: string): GitSync {
  return new GitSync(
    new NodeDataAdapter(vaultRoot) as never,
    vaultRoot,
    "dummy-token",
    "dummy-user",
    "dummy-repo",
    { remoteUrl: `${serverUrl}/remote.git`, encryption: ctx.context() }
  );
}

async function main(): Promise<void> {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "gsenc-int-"));
  const remoteGit = path.join(base, "remote.git");
  const vault1 = path.join(base, "vault1");
  const vault2 = path.join(base, "vault2");
  const vault3 = path.join(base, "vault3");
  const vault4 = path.join(base, "vault4");
  for (const d of [vault1, vault2, vault3, vault4]) fs.mkdirSync(d, { recursive: true });
  gitIn(base, ["init", "--bare", "-b", "main", "remote.git"]);

  const server = await startGitServer(base);
  console.log("test git server at " + server.url + ", workdir " + base);

  const ORIGINAL = {
    "notes/a.md": "# Ghi chú A\nNội dung thử nghiệm số một.\n",
    "notes/b.md": "# Ghi chú B\nNội dung thử nghiệm số hai.\n",
    "diary/2026-11-28.md": "# Nhật ký\nHôm nay trời mưa.\n",
  };
  for (const [p, c] of Object.entries(ORIGINAL)) writeVaultFile(vault1, p, c);

  let setup: Awaited<ReturnType<typeof setupFirstDevice>>;
  let ctx1: TestCtx, ctx2: TestCtx, ctx3: TestCtx, ctx4: TestCtx;
  let gs1: GitSync, gs2: GitSync, gs3: GitSync, gs4: GitSync;
  let identity2: Awaited<ReturnType<typeof generateDeviceIdentity>>;
  let newRecoveryKey = "";
  let oldDekMachine2: CryptoKey | null = null;

  try {
    await test("(a) máy 1: mã hóa vault thử -> commit -> push lên remote local", async () => {
      setup = await setupFirstDevice("Máy 1");
      ctx1 = new TestCtx(setup.identity.deviceId, setup.identity.devicePrivateKeyJwk);
      ctx1.dek = setup.dek;
      ctx1.wrappedDEK = setup.wrappedDEK;
      gs1 = makeSync(vault1, ctx1, server.url);

      await gs1.saveDeviceEnvelope(envelopeForIdentity(setup.identity, setup.wrappedDEK));
      const enc = await gs1.encryptVaultToShadow(walkVaultFiles(vault1), true);
      assert(enc.changed.length === 3, "3 files should be encrypted, got " + enc.changed.length);
      await gs1.initAndPush(await gs1.listShadowFiles());

      // Remote really has a commit, and the blob is ciphertext (GSENC1 magic).
      const log = gitIn(base, ["--git-dir", "remote.git", "log", "--oneline"], "utf8") as string;
      assert(log.trim().length > 0, "remote must have at least one commit");
      const blob = gitIn(base, ["--git-dir", "remote.git", "show", "main:notes/a.md"], "buffer") as Buffer;
      assert(blob.slice(0, 6).toString("utf8") === "GSENC1", "remote blob must start with GSENC1 magic");
      // Plaintext in vault 1 is untouched; shadow bytes differ from plaintext.
      assert(readVaultFile(vault1, "notes/a.md") === ORIGINAL["notes/a.md"], "vault plaintext must be untouched");
      const shadowBytes = fs.readFileSync(path.join(vault1, ".enc-shadow", "notes", "a.md"));
      assert(!eq(shadowBytes, Buffer.from(ORIGINAL["notes/a.md"], "utf8")), "shadow bytes must differ from plaintext");
      // Own envelope is in the repo as readable JSON.
      const envBlob = gitIn(base, ["--git-dir", "remote.git", "show", `main:.enc/devices/${setup.identity.deviceId}.json`], "utf8") as string;
      assert(JSON.parse(envBlob).deviceId === setup.identity.deviceId, "own envelope must be in the repo");
      // Machine 1 sees itself registered.
      const devices = await gs1.listRegisteredDevices();
      assert(devices.some((d) => d.deviceId === setup.identity.deviceId), "machine 1 must list itself");
    });

    await test("(b) máy 2: clone -> đăng ký chờ duyệt -> máy 1 duyệt -> máy 2 giải mã khớp bản gốc", async () => {
      identity2 = await generateDeviceIdentity("Máy 2");
      ctx2 = new TestCtx(identity2.deviceId, identity2.devicePrivateKeyJwk);
      gs2 = makeSync(vault2, ctx2, server.url);

      const cloned = await gs2.clone();
      assert(cloned, "clone must produce a local branch");
      assert(ctx2.dek === null, "machine 2 starts locked (no DEK)");
      assert((await gs2.tryLoadOwnEnvelope()) === false, "no envelope for machine 2 yet");

      // Register: pending file goes to the repo.
      await gs2.registerPendingDevice(identity2);
      const r1 = await gs2.sync([], false);
      assert(r1.success, "machine 2 sync (push pending) must succeed: " + r1.error);

      // Machine 1 pulls, sees the pending device, approves, pushes.
      const r2 = await gs1.sync(walkVaultFiles(vault1), true);
      assert(r2.success, "machine 1 sync must succeed: " + r2.error);
      const pending = await gs1.listPendingDevices();
      assert(pending.some((p) => p.deviceId === identity2.deviceId), "machine 1 must see the pending device");
      await gs1.approveDevice(identity2.deviceId);
      const r3 = await gs1.sync(walkVaultFiles(vault1), true);
      assert(r3.success, "machine 1 sync (push approval) must succeed: " + r3.error);

      // Machine 2 syncs: envelope arrives, DEK auto-loads, vault decrypts.
      const r4 = await gs2.sync([], false);
      assert(r4.success, "machine 2 sync must succeed: " + r4.error);
      assert(ctx2.dek !== null, "machine 2 DEK must auto-load from its approval envelope");
      for (const [p, c] of Object.entries(ORIGINAL)) {
        assert(readVaultFile(vault2, p) === c, `machine 2 file ${p} must match the original`);
      }
      oldDekMachine2 = ctx2.dek;
    });

    await test("(c) sửa 1 file trên máy 1 -> sync -> máy 2 chỉ giải mã đúng file đó", async () => {
      const edited = "# Ghi chú A\nNội dung thử nghiệm số một — ĐÃ SỬA.\n";
      writeVaultFile(vault1, "notes/a.md", edited);
      const r1 = await gs1.sync(["notes/a.md"]);
      assert(r1.success, "machine 1 sync must succeed: " + r1.error);
      assert(gs1.lastEncryptChanged.length === 1 && gs1.lastEncryptChanged[0] === "notes/a.md",
        "only notes/a.md should be re-encrypted, got " + JSON.stringify(gs1.lastEncryptChanged));
      const r2 = await gs2.sync([], false);
      assert(r2.success, "machine 2 sync must succeed: " + r2.error);
      assert(gs2.lastDecryptChanged.length === 1 && gs2.lastDecryptChanged[0] === "notes/a.md",
        "only notes/a.md should be decrypted on machine 2, got " + JSON.stringify(gs2.lastDecryptChanged));
      assert(readVaultFile(vault2, "notes/a.md") === edited, "machine 2 a.md must have the edit");
      assert(readVaultFile(vault2, "notes/b.md") === ORIGINAL["notes/b.md"], "machine 2 b.md must be untouched");
      ORIGINAL["notes/a.md"] = edited; // keep the reference contents current
    });

    await test("(d) HEAD check: sync lần 2 không có gì đổi thì không fetch", async () => {
      // Cách kiểm chứng: đếm request HTTP tới git server. getRemoteInfo vẫn
      // gọi 1 GET info/refs, nhưng KHÔNG được có thêm POST git-upload-pack
      // (fetch). Đồng thời flag lastFetchSkipped phải true và HEAD không đổi.
      const headBefore = (gitIn(base, ["--git-dir", path.join(vault1, ".enc-shadow", ".git"), "rev-parse", "main"], "utf8") as string).trim();
      const mark = server.requests.length;
      const uploadsBefore = server.requests.filter((r) => r.method === "POST" && r.path.endsWith("/git-upload-pack")).length;
      const r = await gs1.sync(walkVaultFiles(vault1), true);
      assert(r.success, "sync must succeed: " + r.error);
      assert(gs1.lastFetchSkipped === true, "lastFetchSkipped must be true on a no-change sync");
      const newReqs = server.requests.slice(mark);
      const newUploads = server.requests.filter((rq) => rq.method === "POST" && rq.path.endsWith("/git-upload-pack")).length - uploadsBefore;
      assert(newUploads === 0, `no git-upload-pack (fetch) request allowed, got ${newUploads} in ${JSON.stringify(newReqs)}`);
      const headAfter = (gitIn(base, ["--git-dir", path.join(vault1, ".enc-shadow", ".git"), "rev-parse", "main"], "utf8") as string).trim();
      assert(headBefore === headAfter, "local HEAD must be unchanged");
    });

    await test("(e) thu hồi máy 2 + xoay DEK -> máy 2 không mở được file mới", async () => {
      // Machine 1 also sets a passphrase envelope first (used by test (g)).
      await gs1.createPassphraseEnvelope("mat-khau-thu-nghiem");
      const r0 = await gs1.sync(walkVaultFiles(vault1), true);
      assert(r0.success, "passphrase envelope sync must succeed: " + r0.error);

      const result = await gs1.revokeDevice(identity2.deviceId);
      newRecoveryKey = result.newRecoveryKey;
      assert(result.reencryptedFiles.length === 3, "rotation must re-encrypt all 3 files, got " + result.reencryptedFiles.length);
      assert(result.passphraseEnvelopeDropped === true, "passphrase envelope must be dropped on rotation without a passphrase (it cannot be re-wrapped)");
      assert(result.newWrappedDEKForOwnDevice !== setup.wrappedDEK, "own wrapped DEK must change after rotation");
      ctx1.dek = result.newDek;
      ctx1.wrappedDEK = result.newWrappedDEKForOwnDevice;
      const r1 = await gs1.sync(walkVaultFiles(vault1), true);
      assert(r1.success, "machine 1 sync after rotation must succeed: " + r1.error);

      // New content under the new DEK.
      const editedB = "# Ghi chú B\nNội dung thử nghiệm số hai — ĐÃ SỬA SAU KHI XOAY KHÓA.\n";
      writeVaultFile(vault1, "notes/b.md", editedB);
      const r2 = await gs1.sync(["notes/b.md"]);
      assert(r2.success, "machine 1 sync of edited b.md must succeed: " + r2.error);
      ORIGINAL["notes/b.md"] = editedB;

      // Machine 2 syncs: pulls the new blobs but its OLD DEK cannot open them.
      const r3 = await gs2.sync([], false);
      assert(r3.success, "machine 2 sync itself must still succeed (decrypt failures are reported, not fatal): " + r3.error);
      assert(gs2.lastDecryptFailed.some((f) => f.path === "notes/b.md"),
        "machine 2 must report notes/b.md as undecryptable, got " + JSON.stringify(gs2.lastDecryptFailed));
      assert(readVaultFile(vault2, "notes/b.md") === "# Ghi chú B\nNội dung thử nghiệm số hai.\n",
        "machine 2 b.md must keep its OLD content, never overwritten with garbage");
      // Direct proof: the new blob does not open with the old DEK.
      const newBlob = new Uint8Array(fs.readFileSync(path.join(vault2, ".enc-shadow", "notes", "b.md")));
      let threw = false;
      try {
        await decryptFile(oldDekMachine2!, newBlob, "notes/b.md");
      } catch {
        threw = true;
      }
      assert(threw, "decrypting the post-rotation blob with the revoked DEK must throw");
      // ...but the NEW DEK (machine 1) opens it.
      const plain = await decryptFile(ctx1.dek!, newBlob, "notes/b.md");
      assert(new TextDecoder().decode(plain) === editedB, "new DEK must open the new blob");
    });

    await test("(f) máy 3: clone -> khôi phục bằng recovery key mới -> đọc đủ vault", async () => {
      const identity3 = await generateDeviceIdentity("Máy 3");
      ctx3 = new TestCtx(identity3.deviceId, identity3.devicePrivateKeyJwk);
      gs3 = makeSync(vault3, ctx3, server.url);
      const cloned = await gs3.clone();
      assert(cloned, "machine 3 clone must succeed");
      const { dek, wrappedDEK } = await gs3.unlockWithRecoveryKey(newRecoveryKey);
      ctx3.dek = dek;
      ctx3.wrappedDEK = wrappedDEK;
      const res = await gs3.decryptShadowToVault();
      assert(res.failed.length === 0, "machine 3 decrypt must have no failures: " + JSON.stringify(res.failed));
      for (const [p, c] of Object.entries(ORIGINAL)) {
        assert(readVaultFile(vault3, p) === c, `machine 3 file ${p} must match the latest content`);
      }
      // The recovered DEK is the current one: it opens a fresh blob from machine 1.
      const blob = new Uint8Array(fs.readFileSync(path.join(vault1, ".enc-shadow", "notes", "a.md")));
      const plain = await decryptFile(ctx3.dek!, blob, "notes/a.md");
      assert(new TextDecoder().decode(plain) === ORIGINAL["notes/a.md"], "recovered DEK must decrypt current blobs");
    });

    await test("(g) máy 4: mở khóa bằng passphrase (phong bì đặt trước khi xoay khóa đã bị drop -> dùng phong bì mới)", async () => {
      // After rotation the old passphrase envelope was dropped (see (e)), so
      // machine 1 sets a fresh one under the new DEK, then machine 4 unlocks.
      await gs1.createPassphraseEnvelope("mat-khau-moi-sau-xoay");
      const r0 = await gs1.sync(walkVaultFiles(vault1), true);
      assert(r0.success, "fresh passphrase envelope sync must succeed: " + r0.error);
      const identity4 = await generateDeviceIdentity("Máy 4");
      ctx4 = new TestCtx(identity4.deviceId, identity4.devicePrivateKeyJwk);
      gs4 = makeSync(vault4, ctx4, server.url);
      const cloned = await gs4.clone();
      assert(cloned, "machine 4 clone must succeed");
      const { dek, wrappedDEK } = await gs4.unlockWithPassphrase("mat-khau-moi-sau-xoay");
      ctx4.dek = dek;
      ctx4.wrappedDEK = wrappedDEK;
      const res = await gs4.decryptShadowToVault();
      assert(res.failed.length === 0, "machine 4 decrypt must have no failures: " + JSON.stringify(res.failed));
      for (const [p, c] of Object.entries(ORIGINAL)) {
        assert(readVaultFile(vault4, p) === c, `machine 4 file ${p} must match the latest content`);
      }
      // Wrong passphrase must throw.
      let threw = false;
      try {
        await gs4.unlockWithPassphrase("sai-mat-khau");
      } catch {
        threw = true;
      }
      assert(threw, "wrong passphrase must throw");
    });

    await test("(h) chế độ KHÔNG mã hóa: sync đúng như bản gốc (plaintext lên remote, HEAD check vẫn chạy)", async () => {
      // No encryption context at all: dir = vault, files go up as plaintext.
      const vault5 = path.join(base, "vault5");
      const vault6 = path.join(base, "vault6");
      for (const d of [vault5, vault6]) fs.mkdirSync(d, { recursive: true });
      writeVaultFile(vault5, "plain.md", "# Plain\nKhông mã hóa gì cả.\n");
      const gs5 = new GitSync(
        new NodeDataAdapter(vault5) as never,
        vault5,
        "dummy-token",
        "dummy-user",
        "dummy-repo",
        { remoteUrl: `${server.url}/remote2.git` }
      );
      // Second bare repo for the plaintext run (remote2).
      gitIn(base, ["init", "--bare", "-b", "main", "remote2.git"]);
      await gs5.initAndPush(["plain.md"]);
      const blob = gitIn(base, ["--git-dir", "remote2.git", "show", "main:plain.md"], "utf8") as string;
      assert(blob === "# Plain\nKhông mã hóa gì cả.\n", "plaintext mode must push readable plaintext, got: " + JSON.stringify(blob));
      assert(!fs.existsSync(path.join(vault5, ".enc-shadow")), "plaintext mode must not create a shadow tree");

      const gs6 = new GitSync(
        new NodeDataAdapter(vault6) as never,
        vault6,
        "dummy-token",
        "dummy-user",
        "dummy-repo",
        { remoteUrl: `${server.url}/remote2.git` }
      );
      const cloned = await gs6.clone();
      assert(cloned, "plaintext clone must succeed");
      assert(readVaultFile(vault6, "plain.md") === "# Plain\nKhông mã hóa gì cả.\n", "plaintext clone must land readable files in the vault");
      // HEAD check also applies in plaintext mode: a no-change sync fetches nothing.
      const uploadsBefore = server.requests.filter((r) => r.method === "POST" && r.path.endsWith("/git-upload-pack")).length;
      const r = await gs6.sync(["plain.md"]);
      assert(r.success, "plaintext sync must succeed: " + r.error);
      assert(gs6.lastFetchSkipped === true, "plaintext no-change sync must skip the fetch");
      const uploadsAfter = server.requests.filter((rq) => rq.method === "POST" && rq.path.endsWith("/git-upload-pack")).length;
      assert(uploadsAfter === uploadsBefore, "plaintext no-change sync must add no fetch request");
    });
    await test("(i) HỒI QUY 28/11: bật mã hóa trên vault đã có repo plaintext ở gốc (như bản gốc) -> sync đầu tiên phải thành công", async () => {
      // Trạng thái y hệt điện thoại của Lê tối 28/11: vault đã được bản gốc
      // đồng bộ (repo .git ở gốc vault, remote toàn plaintext), rồi bật mã
      // hóa lên. Trước bản sửa, sync đầu tiên chết với:
      // "Cannot read properties of null (reading 'startsWith')" vì
      // .enc-shadow/.git chưa từng được init — isomorphic-git đọc HEAD -> null.
      const vault0 = path.join(base, "vault0");
      fs.mkdirSync(vault0, { recursive: true });
      gitIn(base, ["init", "--bare", "-b", "main", "remote3.git"]);
      writeVaultFile(vault0, "notes/x.md", "# Ghi chú X\nVault đã có sẵn từ trước.\n");
      writeVaultFile(vault0, "notes/y.md", "# Ghi chú Y\nCũng đã có sẵn.\n");
      const gsPlain = new GitSync(
        new NodeDataAdapter(vault0) as never,
        vault0,
        "dummy-token",
        "dummy-user",
        "dummy-repo",
        { remoteUrl: `${server.url}/remote3.git` }
      );
      await gsPlain.initAndPush(["notes/x.md", "notes/y.md"]);
      assert(fs.existsSync(path.join(vault0, ".git")), "vault 0 must have a root .git from the plaintext run");
      const plainBlob = gitIn(base, ["--git-dir", "remote3.git", "show", "main:notes/x.md"], "utf8") as string;
      assert(plainBlob.startsWith("# Ghi chú X"), "remote3 must hold plaintext before encryption");

      // Bật mã hóa (y hệt setupEncryption trên điện thoại): envelope trước, rồi sync.
      const setup0 = await setupFirstDevice("Máy 0");
      const ctx0 = new TestCtx(setup0.identity.deviceId, setup0.identity.devicePrivateKeyJwk);
      ctx0.dek = setup0.dek;
      ctx0.wrappedDEK = setup0.wrappedDEK;
      const gs0 = new GitSync(
        new NodeDataAdapter(vault0) as never,
        vault0,
        "dummy-token",
        "dummy-user",
        "dummy-repo",
        { remoteUrl: `${server.url}/remote3.git`, encryption: ctx0.context() }
      );
      await gs0.saveDeviceEnvelope(envelopeForIdentity(setup0.identity, setup0.wrappedDEK));
      // Đây chính là cú sync đầu tiên chết trên điện thoại.
      const r = await gs0.sync(walkVaultFiles(vault0), true);
      assert(r.success, "first encrypted sync on a pre-existing plaintext vault must succeed: " + r.error);
      const blob = gitIn(base, ["--git-dir", "remote3.git", "show", "main:notes/x.md"], "buffer") as Buffer;
      assert(blob.slice(0, 6).toString("utf8") === "GSENC1", "remote3 blob must be ciphertext after the encrypted sync");
      assert(readVaultFile(vault0, "notes/x.md") === "# Ghi chú X\nVault đã có sẵn từ trước.\n", "vault plaintext must be untouched");
      // Sync lần 2 (chỉ sửa 1 file) cũng phải chạy bình thường.
      writeVaultFile(vault0, "notes/y.md", "# Ghi chú Y\nĐã sửa sau khi bật mã hóa.\n");
      const r2 = await gs0.sync(["notes/y.md"]);
      assert(r2.success, "second sync must succeed: " + r2.error);
      const blob2 = gitIn(base, ["--git-dir", "remote3.git", "show", "main:notes/y.md"], "buffer") as Buffer;
      assert(blob2.slice(0, 6).toString("utf8") === "GSENC1", "edited file must also be ciphertext on the remote");
    });
    await test("(j) HỒI QUY 28/11 (phần 2): sync lại sau lần sync lỗi — state cũ không được để sót plaintext", async () => {
      // Y hệt điện thoại của Lê: lần sync đầu đã chạy xong bước mirror
      // (state đã lưu, shadow đã có ciphertext) rồi mới chết ở bước commit
      // vì .enc-shadow/.git chưa tồn tại. Lần sync sau clone remote về sẽ
      // ghi đè shadow bằng plaintext — nếu không reset state, mirror sẽ
      // tưởng file "không đổi" và bỏ qua, đẩy plaintext lên remote.
      const vault0b = path.join(base, "vault0b");
      fs.mkdirSync(vault0b, { recursive: true });
      gitIn(base, ["init", "--bare", "-b", "main", "remote4.git"]);
      writeVaultFile(vault0b, "notes/z.md", "# Ghi chú Z\nNội dung gốc.\n");
      const gsPlainB = new GitSync(
        new NodeDataAdapter(vault0b) as never,
        vault0b,
        "dummy-token",
        "dummy-user",
        "dummy-repo",
        { remoteUrl: `${server.url}/remote4.git` }
      );
      await gsPlainB.initAndPush(["notes/z.md"]);
      const setup0b = await setupFirstDevice("Máy 0b");
      const ctx0b = new TestCtx(setup0b.identity.deviceId, setup0b.identity.devicePrivateKeyJwk);
      ctx0b.dek = setup0b.dek;
      ctx0b.wrappedDEK = setup0b.wrappedDEK;
      const gs0b = new GitSync(
        new NodeDataAdapter(vault0b) as never,
        vault0b,
        "dummy-token",
        "dummy-user",
        "dummy-repo",
        { remoteUrl: `${server.url}/remote4.git`, encryption: ctx0b.context() }
      );
      await gs0b.saveDeviceEnvelope(envelopeForIdentity(setup0b.identity, setup0b.wrappedDEK));
      // Mô phỏng lần sync đầu chết giữa chừng: mirror đã chạy (state + shadow
      // ciphertext đã có) nhưng chưa có .git trong shadow.
      const enc = await gs0b.encryptVaultToShadow(walkVaultFiles(vault0b), true);
      assert(enc.changed.length === 1, "mirror must encrypt the file, got " + enc.changed.length);
      assert(!fs.existsSync(path.join(vault0b, ".enc-shadow", ".git")), "no shadow repo yet (simulated crash point)");
      // Sync lại: phải thành công và remote phải là ciphertext, không phải plaintext.
      const r = await gs0b.sync(walkVaultFiles(vault0b), true);
      assert(r.success, "retry sync after a failed first sync must succeed: " + r.error);
      const blob = gitIn(base, ["--git-dir", "remote4.git", "show", "main:notes/z.md"], "buffer") as Buffer;
      assert(blob.slice(0, 6).toString("utf8") === "GSENC1", "remote4 blob must be ciphertext after retry, got: " + JSON.stringify(blob.slice(0, 20).toString("utf8")));
      assert(readVaultFile(vault0b, "notes/z.md") === "# Ghi chú Z\nNội dung gốc.\n", "vault plaintext must be untouched");
    });
  } finally {
    await server.close();
    fs.rmSync(base, { recursive: true, force: true });
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) {
    for (const f of failures) console.log("  FAILED: " + f);
    process.exit(1);
  }
}

void main();
