# Git Sync Encrypted

![Git Sync Encrypted logo](Logo.png)

[English](#english) | [Tiếng Việt](#tiếng-việt)

---

<a name="english"></a>
## English

> Sync your Obsidian vault through **your own private** GitHub repo — with every file's contents **end-to-end encrypted** before it leaves your device.
> Fork of [Git Sync](https://github.com/livan116/github-valut-sync) (Livan Kumar, MIT) — keeps all the original sync features, adds an encryption layer on top.

### How it differs from the original

| | Git Sync (original) | Git Sync Encrypted (this fork) |
|---|---|---|
| File contents on GitHub | Plain text, anyone with repo access can read them | AES-256-GCM encrypted; the repo only holds blobs starting with `GSENC1` |
| Who can read the vault | Anyone with repo access | Only approved devices (each with its own key) can decrypt |
| Adding a new device | Sign in to GitHub and done | A new device must be **approved on an existing device** before it can decrypt |
| Lost / compromised device | Revoke the GitHub token | Revoke the device + **rotate the encryption key** (DEK) — new files are encrypted with the new key |
| Forgotten password | Sign in to GitHub again | Lose everything if you lose the **recovery key** too — nobody can help, not even the author |

### How encryption works (summary)

- Each vault has one master key, the **DEK** (random AES-256). Every file is encrypted with the DEK before it goes to GitHub.
- **AES-256-GCM**: each file gets its own random 96-bit nonce, never reused with the same key; changing a single byte is detected and decryption is refused. The file path is bound into the AAD, so a renamed file cannot have its contents swapped.
- **Per-device keys**: every device generates its own ECDH P-256 keypair. The private key lives only in that device's `data.json` (never synced). The DEK is wrapped separately for each device and stored in the repo at `.enc/devices/<device-id>.json`.
- **New device**: registers as pending (`.enc/devices/pending/<device-id>.json`); an existing device approves it in Settings, and only then can the new device unwrap its DEK.
- **Recovery key**: the DEK itself, shown **exactly once** when encryption is turned on. Write it on paper or keep it on a USB stick — never store it inside the vault. Losing the recovery key + forgetting the passphrase = permanent data loss.
- **Passphrase (optional)**: wraps the DEK with a password (PBKDF2) so you can unlock a new device when no old device is around.
- **Smart sync**: before fetching, the plugin compares the remote HEAD with the local HEAD — if they match, nothing is downloaded. Only files whose blob SHA changed are decrypted; only files whose content changed are encrypted and staged.
- **Conflicts**: encrypted files cannot be merged line by line. When two devices edit the same file, a modal shows both decrypted versions and you pick one side — the other side is **lost for good**.

### Limitations to know before using

- **File names and folder structure are NOT encrypted** — only file contents are. Anyone who can see the repo still sees which files you have, just not what's inside them.
- Large binary files (images, videos) are encrypted in full as well; performance with large files has not been measured yet.
- Turning encryption on for the first time re-encrypts the whole vault — **back up the plaintext vault to a zip file first**, and use a **new repo** for the encrypted vault; don't push into the old repo that still holds plaintext.

---

## Installation

Install on **every device** you want to sync.

### Option A — BRAT (recommended)

1. Install [BRAT](https://github.com/TfTHacker/obsidian42-brat) from Community Plugins.
2. Open BRAT settings → **Add Beta Plugin**, paste: `https://github.com/Hinatara/Git-Sync-Encrypted`
3. Enable **Git Sync Encrypted** in Settings → Community plugins.

### Option B — Manual install

1. Download `main.js`, `manifest.json`, `styles.css` from [this repo](https://github.com/Hinatara/Git-Sync-Encrypted) (they live in the repo root).
2. Create the folder `YourVault/.obsidian/plugins/git-sync-encrypted/` and copy the 3 files into it.
3. In Obsidian → Settings → Community plugins → turn off Restricted Mode if needed, then enable the plugin.

> The plugin id is `git-sync-encrypted`, different from the original (`git-obsi-sync`), so both can be installed side by side. Don't enable both on the same vault.

---

## Getting started — Connect GitHub

Do this on **every device**, using the **same GitHub account**.

1. Open **Settings → Git Sync Encrypted**.
2. Click **Connect GitHub**; the browser opens, enter the 8-character code shown in Obsidian, then click **Authorize**.
3. **First device**: the plugin creates a private repo `obsidian-<vault-name>` and pushes all files to it.
4. **Other devices**: create an **empty vault with the same name** as on the first device, then repeat the steps above — the plugin will clone the repo.

## Enable encryption (once, on the first device)

1. **Back up the plaintext vault to a zip file first.** There is no easy way back if you lose the key.
2. Settings → Git Sync Encrypted → **Encryption** section → turn on **Enable encryption**.
3. The plugin shows the **recovery key — write it down right away**, it only appears once. Set a passphrase too if you want (recommended).
4. From now on, everything pushed to GitHub is encrypted. On GitHub you will see files starting with `GSENC1`.

## Add a new device (once encryption is on)

1. The new device connects to GitHub and clones the repo as usual — at this point it only sees ciphertext and cannot read anything yet.
2. On the new device, Settings → Encryption → **Register this device**: the device writes a pending-approval file to the repo.
3. On an **old device**, Settings → Encryption → **Pending devices** list → click **Approve**. The new device downloads the DEK wrapped just for it and decrypts the vault.
4. The new device can also unlock with the **passphrase** or **recovery key** if you set/saved them earlier.

## Revoke a device / rotate keys

- **Lost device or suspected leak**: Settings → Encryption → device list → **Revoke** that device, then click **Rotate DEK**. From then on, new files are encrypted with the new key and the revoked device cannot open them. Note: files the device already downloaded before revocation remain readable to it — there is no way to take them back.
- **Rotating the key without entering the passphrase**: the old passphrase envelope is dropped (the new DEK cannot be re-wrapped without the password), and you must set a new passphrase. The UI warns about this during rotation.

---

## Daily sync

| Event | What happens |
|---|---|
| Save / edit a file | Commit + push 3 seconds after you stop typing |
| Open Obsidian | Pull the latest changes (fetches only if the remote HEAD changed) |
| Close Obsidian | Push any remaining pending changes |
| Two devices edit the same file | Conflict modal appears, pick one side to keep |

Status bar, bottom right: `✓ MultiSync` means fully synced, `⚠ Conflict` means a conflict needs your decision, `✗ Sync Error` means a network or sign-in problem.

---

## Other settings

| Setting | Default | Description |
|---|---|---|
| Auto-sync | On | Sync automatically when files change |
| Sync debounce | 3000 ms | How long to wait after the last keystroke before pushing |
| Excluded patterns | see below | Files/folders that are never synced |

Never synced by default: `.obsidian/workspace`, `.obsidian/workspace.json`, `.obsidian/plugins/*/data.json`, `.enc-shadow` (the internal encrypted tree). Add one pattern per line, `*` supported.

---

## v1.0.2 status

- TypeScript: 0 errors. Build: `main.js` ~278 KB.
- Crypto tests: **11/11 pass** (encrypt→decrypt round-trip, 1-byte tampering refused, wrong path refused, fresh nonce every time, DEK wrap/unwrap with passphrase and device keys, recovery key round-trip).
- End-to-end sync tests on a test vault + local git remote: **9/9 pass** (device 1 encrypts → pushes; device 2 approves → decrypts to a match; editing one file decrypts only that file; equal HEADs mean 0 fetch requests; revoke + key rotation blocks the old device; recovery with the recovery key; unlock with passphrase; unencrypted mode still behaves like the original; **regression 28/11: enabling encryption on a vault that already has a plaintext repo at its root — first encrypted sync succeeds and the remote ends up GSENC1**).
- **Tested inside real Obsidian on Android 28/11**: installs, connects to GitHub, encryption turns on — but the first encrypted sync failed with `Cannot read properties of null (reading 'startsWith')` because `.enc-shadow/.git` was never initialised (fixed in 1.0.2: the first sync now clones the remote into the shadow tree, encrypts the whole vault over it and pushes). No real-vault migration test yet. Try it on a test vault first, back up the plaintext, then apply it to your main vault. Do **not** enable the original Git Sync and this fork on the same vault at the same time — they share one remote and will fight over it.
- **Own OAuth App**: the releases are built with this project's own GitHub OAuth App (Device Flow). To build from source with your own app, see [Build from source](#build-from-source).

## Troubleshooting

- **"Device code expired"**: the 8-character code expires after 15 minutes, click Connect GitHub again.
- **"Access denied"**: you clicked Cancel on the GitHub page, connect again.
- **Sync shows `✗ Sync Error`**: check the network, open Settings to see if you are still signed in; if the token expired, reconnect.
- **New device sees no files**: check that you signed in with the same GitHub account, that the vault name on the new device matches, and (if encryption is on) that the new device has been approved.
- **Forgot the passphrase + lost the recovery key**: there is no recovery. The data on GitHub is still there but undecryptable. That is the price of end-to-end encryption — save the recovery key on paper from the start.
- **You see a `.git` folder in the vault**: Obsidian hides it by default. If it still shows, go to Settings → Files & Links → Excluded files and add `.git`.
- **"Failed to load plugin" on mobile**: download the 3 files of the latest release again, delete the old plugin folder and copy them in again.

## FAQ

**Is my data private?**
Yes, in two layers: the GitHub repo is private, and the file contents are also encrypted — even GitHub cannot read the contents (only the file names).

**Can the plugin author read my notes?**
No. The plugin runs entirely on your device, talks straight to your GitHub account, and goes through no middleman server. The encryption keys never leave your devices either (except in per-device-wrapped form).

**What if two devices edit the same file while offline?**
When both come online, the plugin shows a conflict modal with both decrypted versions and you pick one side to keep.

**Can I use it together with Obsidian Sync?**
Better not — two sync mechanisms at once will fight each other.

**How much can a GitHub repo hold?**
GitHub's soft limit is 1 GB per repo. Markdown vaults are usually under 100 MB, even encrypted (encryption only adds a little overhead).

**Can I read my notes directly on GitHub?**
Yes with the original. With an encrypted vault, GitHub only shows ciphertext — to read it you need Obsidian on an approved device.

---

## Build from source

Only needed if you want to change the code or build it yourself.

```bash
git clone https://github.com/Hinatara/Git-Sync-Encrypted.git
cd Git-Sync-Encrypted
npm install
```

### Your own OAuth App (recommended when publishing)

1. Go to [github.com/settings/developers](https://github.com/settings/developers) → **OAuth Apps** → **New OAuth App**.
2. Application name: `Git Sync Encrypted`, Homepage URL: `https://github.com/Hinatara/Git-Sync-Encrypted`, Authorization callback URL: `https://obsidian.md` (Device Flow does not use the callback, fill it in to complete the form).
3. Copy the **Client ID**, create a `.env` file from `.env.example` and set `CLIENT_ID=Ov23li...`.
4. The build embeds the Client ID into `main.js`. Without it, the build warns and falls back to the original author's Client ID.
5. **Don't** create a Client Secret — Device Flow doesn't need one, and a secret must never be embedded in plugin code.

### Build and test

```bash
npm run build            # production build -> main.js
npm run dev              # watch mode, rebuilds on every save
npx tsc --noEmit         # type check
npm run test:crypto      # crypto tests (11 tests)
npm run test:integration # end-to-end sync tests, local git remote (8 tests)
```

Code added on top of the original: `src/crypto/` (AES-256-GCM, DEK, passphrase, ECDH device keys, recovery key — WebCrypto only, no `obsidian` import), `src/sync/mirror.ts` (SHA-based encrypt/decrypt mirror), `src/sync/device-keys.ts` (first-device setup, approve/revoke, DEK rotation).

### Notes for contributors

- Don't use `require('fs')` — always go through the fs-adapter so it runs on mobile.
- Always pull before pushing.
- Don't rely on Node globals (`Buffer`, `process`) at runtime — mobile doesn't have them. `Buffer` is polyfilled from `src/buffer-shim.ts`.
- Always use Obsidian's `requestUrl` for HTTP, never `fetch`/`axios`.
- Don't store the GitHub token anywhere except `this.saveData()`.
- The DEK only lives in memory while running; never write it in plaintext to disk or to the repo.
- Release: tag exactly the version in `manifest.json` (no `v` prefix) and add it to `versions.json`.

---

## Privacy & network

The plugin only talks to GitHub, only to do what you asked:

| Destination | Purpose |
|---|---|
| `github.com/login/device/code`, `github.com/login/oauth/access_token` | Device Flow sign-in |
| `api.github.com` | Get username, check/create the private repo |
| `github.com/<you>/<repo>.git` (HTTPS) | Git fetch / push / clone the vault |

No analytics, no telemetry, no third-party servers. The GitHub token only lives in the plugin's `data.json` on each device. To revoke it: GitHub → Settings → Applications → Authorized OAuth Apps → **Revoke**.

---

## License

MIT — see [LICENSE](LICENSE). Forked from [Git Sync](https://github.com/livan116/github-valut-sync) by Livan Kumar (MIT, Copyright 2026 Livan Kumar); the original copyright and license are kept intact.

---

<a name="tiếng-việt"></a>
## Tiếng Việt

> Đồng bộ vault Obsidian qua repo GitHub **riêng của bạn**, nhưng toàn bộ nội dung file được **mã hóa đầu-cuối** trước khi rời máy.
> Fork của [Git Sync](https://github.com/livan116/github-valut-sync) (Livan Kumar, MIT) — giữ nguyên toàn bộ tính năng đồng bộ gốc, thêm lớp mã hóa lên trên.

### Khác gì bản gốc?

| | Git Sync (gốc) | Git Sync Encrypted (bản này) |
|---|---|---|
| Nội dung file trên GitHub | Chữ rõ, ai vào repo cũng đọc được | Mã hóa AES-256-GCM, trên repo chỉ thấy đống mã bắt đầu bằng `GSENC1` |
| Ai đọc được vault | Bất kỳ ai có quyền xem repo | Chỉ máy đã được duyệt (có key riêng) mới giải mã được |
| Thêm máy mới | Đăng nhập GitHub là xong | Máy mới phải **được duyệt trên một máy cũ** rồi mới giải mã được |
| Mất máy / bị lộ máy | Thu hồi token GitHub | Thu hồi máy + **xoay khóa mã hóa** (DEK) — file mới mã bằng khóa mới |
| Quên mật khẩu | Đăng nhập lại GitHub | Mất luôn dữ liệu nếu mất cả **recovery key** — không ai cứu được, kể cả tác giả |

### Cách mã hóa hoạt động (tóm tắt)

- Mỗi vault có một khóa chính **DEK** (AES-256, sinh ngẫu nhiên). Mọi file trong vault được mã hóa bằng DEK trước khi đưa lên GitHub.
- Thuật toán **AES-256-GCM**: mỗi file dùng nonce 96-bit ngẫu nhiên riêng, không bao giờ dùng lại nonce với cùng một khóa; dữ liệu bị sửa 1 byte cũng bị phát hiện và từ chối giải mã. Đường dẫn file được đưa vào AAD nên file đổi tên không thể tráo nội dung.
- **Key riêng từng máy**: mỗi máy tự sinh cặp khóa ECDH P-256. Khóa riêng chỉ nằm trong `data.json` của máy đó (không đồng bộ). DEK được bọc riêng cho từng máy, đặt trong repo tại `.enc/devices/<device-id>.json`.
- **Máy mới**: đăng ký chờ duyệt (file `.enc/devices/pending/<device-id>.json`), một máy cũ duyệt trong Settings thì máy mới mới bọc được DEK về.
- **Recovery key**: chính là DEK, hiển thị **một lần duy nhất** lúc bật mã hóa. Ghi ra giấy hoặc cất USB, đừng lưu trong vault. Mất recovery key + quên passphrase = mất dữ liệu vĩnh viễn.
- **Passphrase (tùy chọn)**: bọc thêm DEK bằng mật khẩu (PBKDF2) để mở khóa trên máy mới khi không có máy cũ bên cạnh.
- **Sync thông minh**: trước khi fetch, plugin so remote HEAD với local HEAD — bằng nhau thì không tải gì. Chỉ giải mã file nào có blob SHA đổi, chỉ mã hóa + stage file nào đổi nội dung.
- **Xung đột**: file mã hóa không merge từng dòng được. Khi 2 máy sửa cùng 1 file, modal hiện cả 2 bản đã giải mã để bạn chọn giữ một bên — bên còn lại **mất hẳn**.

### Giới hạn cần biết trước khi dùng

- **Tên file và cấu trúc thư mục KHÔNG mã hóa** — chỉ nội dung file được mã hóa. Ai xem repo vẫn thấy bạn có file nào, chỉ không đọc được bên trong.
- File nhị phân lớn (ảnh, video) cũng bị mã hóa toàn bộ; chưa đo hiệu năng với file lớn.
- Bật mã hóa lần đầu sẽ mã hóa lại toàn bộ vault — **backup vault bản rõ ra file zip trước**, và dùng **repo mới** cho vault đã mã hóa, đừng đẩy chung repo cũ đang chứa bản rõ.

---

## Cài đặt

Cài trên **mọi máy** muốn đồng bộ.

### Cách A — BRAT (khuyên dùng)

1. Cài [BRAT](https://github.com/TfTHacker/obsidian42-brat) từ Community Plugins.
2. Mở BRAT settings → **Add Beta Plugin**, dán: `https://github.com/Hinatara/Git-Sync-Encrypted`
3. Bật plugin **Git Sync Encrypted** trong Settings → Community plugins.

### Cách B — Cài tay

1. Tải `main.js`, `manifest.json`, `styles.css` từ [repo này](https://github.com/Hinatara/Git-Sync-Encrypted) (nằm ở thư mục gốc của repo).
2. Tạo thư mục `YourVault/.obsidian/plugins/git-sync-encrypted/` và copy 3 file vào.
3. Obsidian → Settings → Community plugins → tắt Restricted Mode nếu cần, bật plugin lên.

> Plugin id là `git-sync-encrypted`, khác với bản gốc (`git-obsi-sync`) nên cài song song được. Đừng bật cả hai trên cùng một vault.

---

## Bắt đầu — Kết nối GitHub

Làm trên **mọi máy**, dùng **cùng một tài khoản GitHub**.

1. Mở **Settings → Git Sync Encrypted**.
2. Bấm **Connect GitHub**, trình duyệt mở ra, nhập mã 8 ký tự hiện trong Obsidian rồi bấm **Authorize**.
3. **Máy đầu tiên**: plugin tạo repo riêng tư `obsidian-<tên-vault>` và đẩy toàn bộ file lên.
4. **Máy khác**: tạo vault **trống, trùng tên** với máy đầu rồi làm lại các bước trên, plugin sẽ clone repo về.

## Bật mã hóa (chỉ làm 1 lần, trên máy đầu tiên)

1. **Backup vault bản rõ ra file zip trước đã.** Không có bước quay lại dễ dàng nếu mất key.
2. Settings → Git Sync Encrypted → mục **Encryption** → bật **Enable encryption**.
3. Plugin hiện **recovery key — ghi lại ngay**, nó chỉ hiện một lần. Đặt thêm passphrase nếu muốn (khuyên đặt).
4. Từ lúc này, mọi file đẩy lên GitHub đều ở dạng mã hóa. Trên GitHub bạn sẽ thấy file bắt đầu bằng `GSENC1`.

## Thêm máy mới (khi đã bật mã hóa)

1. Máy mới kết nối GitHub và clone repo như bình thường — lúc này nó chỉ thấy file mã, chưa đọc được.
2. Trên máy mới, Settings → Encryption → **Register this device**: máy mới ghi file chờ duyệt lên repo.
3. Trên **máy cũ**, Settings → Encryption → danh sách **Pending devices** → bấm **Approve**. Máy mới tải được DEK bọc riêng cho nó và giải mã vault.
4. Máy mới cũng có thể mở khóa bằng **passphrase** hoặc **recovery key** nếu bạn đã đặt/lưu chúng từ trước.

## Thu hồi máy / xoay khóa

- **Mất máy hoặc nghi lộ máy**: Settings → Encryption → danh sách thiết bị → **Revoke** máy đó, rồi bấm **Rotate DEK**. Từ đó mọi file mới mã bằng khóa mới, máy bị thu hồi không mở được file mới. Lưu ý: file nào máy đó đã tải về trước khi thu hồi thì nó vẫn đọc được — không có cách nào thu lại được.
- **Xoay khóa mà không nhập passphrase**: phong bì passphrase cũ bị xóa (không thể bọc lại DEK mới nếu không có mật khẩu), bạn phải đặt lại passphrase mới. UI sẽ cảnh báo rõ lúc xoay.

---

## Đồng bộ hằng ngày

| Sự kiện | Chuyện gì xảy ra |
|---|---|
| Lưu / sửa file | Commit + push sau 3 giây không gõ nữa |
| Mở Obsidian | Kéo thay đổi mới nhất về (nếu remote HEAD đổi mới fetch) |
| Đóng Obsidian | Đẩy nốt thay đổi còn pending |
| 2 máy sửa cùng 1 file | Hiện modal xung đột, chọn giữ một bên |

Thanh trạng thái góc phải dưới: `✓ MultiSync` là đã đồng bộ xong, `⚠ Conflict` là có xung đột cần xử lý, `✗ Sync Error` là lỗi mạng hoặc đăng nhập.

---

## Cài đặt khác

| Cài đặt | Mặc định | Mô tả |
|---|---|---|
| Auto-sync | Bật | Tự đồng bộ khi file đổi |
| Sync debounce | 3000 ms | Chờ bao lâu sau lần gõ cuối mới đẩy |
| Excluded patterns | xem dưới | File/thư mục không bao giờ đồng bộ |

Mặc định không đồng bộ: `.obsidian/workspace`, `.obsidian/workspace.json`, `.obsidian/plugins/*/data.json`, `.enc-shadow` (cây mã hóa nội bộ). Thêm pattern mỗi dòng một cái, hỗ trợ `*`.

---

## Trạng thái v1.0.0

- TypeScript: 0 lỗi. Build: `main.js` 277.9 KB.
- Test mã hóa: **11/11 pass** (mã→giải đúng, sửa 1 byte bị từ chối, sai đường dẫn bị từ chối, nonce khác nhau mỗi lần, wrap/unwrap DEK bằng passphrase và device key, recovery key tròn).
- Test đồng bộ end-to-end trên vault thử + remote git local: **8/8 pass** (máy 1 mã hóa → push; máy 2 duyệt → giải mã khớp; sửa 1 file chỉ giải mã đúng file đó; HEAD bằng nhau thì 0 request fetch; thu hồi + xoay khóa chặn được máy cũ; khôi phục bằng recovery key; mở bằng passphrase; chế độ không mã hóa vẫn chạy như bản gốc).
- **Chưa test trong Obsidian thật** (DataAdapter thật, WebCrypto trên WebView Android, UI thật) và chưa test di chuyển vault thật sang mã hóa. Hãy thử trên vault thử trước, backup bản rõ rồi mới áp dụng cho vault chính.
- **OAuth App riêng**: bản release v1.0.0 được build với GitHub OAuth App riêng của dự án (Device Flow). Muốn tự build với app của mình, xem [Build từ source](#build-từ-source).

## Xử lý sự cố

- **"Device code expired"**: mã 8 ký tự hết hạn sau 15 phút, bấm Connect GitHub lại.
- **"Access denied"**: bạn đã bấm Cancel ở trang GitHub, kết nối lại.
- **Sync báo `✗ Sync Error`**: kiểm tra mạng, mở Settings xem còn đăng nhập không, token hết hạn thì kết nối lại.
- **Máy mới không thấy file**: kiểm tra đã đăng nhập cùng tài khoản GitHub chưa, vault trên máy mới có trùng tên không, và (nếu đã bật mã hóa) máy mới đã được duyệt chưa.
- **Quên passphrase + mất recovery key**: không có cách khôi phục. Dữ liệu trên GitHub vẫn còn nhưng không giải mã được. Đây là cái giá của mã hóa đầu-cuối — hãy lưu recovery key ra giấy ngay từ đầu.
- **Thấy thư mục `.git` trong vault**: Obsidian mặc định ẩn nó. Nếu vẫn thấy, vào Settings → Files & Links → Excluded files, thêm `.git`.
- **"Failed to load plugin" trên điện thoại**: tải lại đúng 3 file của bản mới nhất, xóa thư mục plugin cũ rồi copy lại.

## Câu hỏi thường gặp

**Dữ liệu của tôi có riêng tư không?**
Có, ở hai lớp: repo GitHub là riêng tư, và nội dung file còn được mã hóa — kể cả GitHub cũng không đọc được nội dung (chỉ thấy tên file).

**Tác giả plugin có đọc được ghi chú của tôi không?**
Không. Plugin chạy hoàn toàn trên máy bạn, nối thẳng tới tài khoản GitHub của bạn, không qua máy chủ trung gian. Khóa mã hóa cũng không rời khỏi máy bạn (trừ dạng đã bọc cho từng máy).

**Sửa cùng 1 file trên 2 máy offline thì sao?**
Khi cả hai lên mạng, plugin hiện modal xung đột với cả 2 bản đã giải mã, bạn chọn giữ một bên.

**Dùng chung với Obsidian Sync được không?**
Không nên — hai cơ chế đồng bộ cùng lúc sẽ đánh nhau.

**Repo GitHub chứa được bao nhiêu?**
GitHub giới hạn mềm 1 GB/repo. Vault markdown thường dưới 100 MB, kể cả đã mã hóa (mã hóa chỉ tăng kích thước một chút).

**Xem ghi chú trực tiếp trên GitHub được không?**
Được với bản gốc. Với bản đã mã hóa thì trên GitHub chỉ thấy nội dung mã — muốn đọc phải mở bằng Obsidian trên máy đã duyệt.

---

## Build từ source

Chỉ cần khi bạn muốn sửa code hoặc tự build.

```bash
git clone https://github.com/Hinatara/Git-Sync-Encrypted.git
cd Git-Sync-Encrypted
npm install
```

### OAuth App riêng (nên làm khi phát hành)

1. Vào [github.com/settings/developers](https://github.com/settings/developers) → **OAuth Apps** → **New OAuth App**.
2. Application name: `Git Sync Encrypted`, Homepage URL: `https://github.com/Hinatara/Git-Sync-Encrypted`, Authorization callback URL: `https://obsidian.md` (Device Flow không dùng callback, điền cho đủ form).
3. Copy **Client ID**, tạo file `.env` từ `.env.example` rồi điền `CLIENT_ID=Ov23li...`.
4. Build sẽ nhúng Client ID vào `main.js`. Không có nó, build cảnh báo và dùng tạm Client ID của tác giả gốc.
5. **Đừng** tạo Client Secret — Device Flow không cần, và secret không bao giờ được nhúng vào code plugin.

### Build và test

```bash
npm run build            # build production -> main.js
npm run dev              # watch mode, build lại mỗi lần lưu
npx tsc --noEmit         # kiểm tra kiểu
npm run test:crypto      # test mã hóa (11 test)
npm run test:integration # test đồng bộ end-to-end, remote git local (8 test)
```

Cấu trúc code thêm so với bản gốc: `src/crypto/` (AES-256-GCM, DEK, passphrase, ECDH device key, recovery key — chỉ WebCrypto, không import `obsidian`), `src/sync/mirror.ts` (mirror mã hóa/giải mã theo SHA), `src/sync/device-keys.ts` (setup máy đầu, duyệt/thu hồi, xoay DEK).

### Ghi chú cho người đóng góp

- Không dùng `require('fs')` — luôn qua fs-adapter để chạy được trên mobile.
- Luôn pull trước khi push.
- Không dựa vào global của Node (`Buffer`, `process`) lúc chạy — mobile không có. `Buffer` được polyfill từ `src/buffer-shim.ts`.
- Luôn dùng `requestUrl` của Obsidian cho HTTP, không dùng `fetch`/`axios`.
- Không lưu token GitHub ở đâu khác ngoài `this.saveData()`.
- DEK chỉ nằm trong bộ nhớ lúc chạy, không bao giờ ghi bản rõ ra đĩa hay lên repo.
- Release: tag đúng version trong `manifest.json` (không có tiền tố `v`) và thêm vào `versions.json`.

---

## Quyền riêng tư & mạng

Plugin chỉ nối tới GitHub, chỉ để làm việc bạn yêu cầu:

| Đích đến | Mục đích |
|---|---|
| `github.com/login/device/code`, `github.com/login/oauth/access_token` | Đăng nhập Device Flow |
| `api.github.com` | Lấy username, kiểm tra/tạo repo riêng tư |
| `github.com/<bạn>/<repo>.git` (HTTPS) | Git fetch / push / clone vault |

Không analytics, không telemetry, không máy chủ thứ ba. Token GitHub chỉ nằm trong `data.json` của plugin trên từng máy. Muốn thu hồi: GitHub → Settings → Applications → Authorized OAuth Apps → **Revoke**.

---

## Giấy phép

MIT — xem [LICENSE](LICENSE). Fork từ [Git Sync](https://github.com/livan116/github-valut-sync) của Livan Kumar (MIT, Copyright 2026 Livan Kumar); copyright và giấy phép gốc được giữ nguyên.
