# Folder Lock for Obsidian (v0.1.0)

Encrypts the folders you choose. Notes in a locked folder are stored on disk only as ciphertext and are
decrypted in memory when you open them, after you unlock with your password (or recovery key, Touch ID on a
Mac where available, or a passkey where the platform allows it).

## Install

### With BRAT (recommended, works on desktop and mobile)

BRAT installs plugins straight from GitHub releases and keeps them updated.

1. Obsidian → Settings → Community plugins → turn on community plugins if asked → Browse → search for
   **BRAT** → Install → Enable.
2. Settings → BRAT → **Add beta plugin**.
3. Paste `https://github.com/ardaayna/folder-lock`, pick the latest version, and click **Add plugin**.
4. Settings → Community plugins → turn on **Folder Lock**.

Do this on each device. BRAT checks for new releases and updates the plugin for you.

### Manually

1. Open the [latest release](https://github.com/ardaayna/folder-lock/releases/latest) and download
   `main.js`, `manifest.json` and `styles.css`.
2. In your vault folder, create `.obsidian/plugins/folder-lock/` and put the three files in it.
   On iPhone or iPad use the Files app; on Android use a file manager.
3. Obsidian → Settings → Community plugins → turn on community plugins if asked → click the reload icon →
   turn on **Folder Lock**.

Fit doesn't sync the `.obsidian` folder by default, so install the plugin on each device.
To update manually, download the three files from the newest release and replace the old ones.

## Use

- Right-click a folder → **Lock folder**. The first time, you set a password and get a recovery key
  (write it down; it's the only way back in if you forget the password).
- Click a note in a locked folder: if locked, a password box appears (already focused, press Enter);
  after that, notes open instantly until it locks again.
- Lock: ribbon lock icon, the lock in the status bar, or the command **Folder Lock: Lock now**.
  It also locks after 30 minutes of inactivity (change in settings).
- Right-click a locked folder → **Remove folder lock (decrypt)** to turn it back into normal files.
- New notes, pasted images and files written by other plugins inside a locked folder are encrypted as they
  are written.

## Touch ID (Mac)

Settings → Folder Lock → **Touch ID on this Mac**. It's off by default, and nothing extra is installed
until you turn it on.

- Turning it on asks for your password once, then builds a small helper program on this Mac with Apple's
  Xcode Command Line Tools (if you don't have them, run `xcode-select --install` in Terminal first). The
  helper lives in `~/Library/Application Support/Obsidian Folder Lock/`, outside your vault, so it is never
  synced. A window lists each step as it happens (building usually takes 10 to 60 seconds the first time)
  and stays open until setup finishes or fails.
- Your folders' key is wrapped with a key held by the Mac's Secure Enclave, which only works after a
  fingerprint check. Adding or removing a fingerprint in System Settings retires it; turn Touch ID off and on
  again after that.
- Turning it off deletes the helper and the stored key from this Mac, and shows a window while it does. Your password and recovery key keep
  working on every device either way.

## Syncing with Fit

The keystore is `folder-lock-keystore.json` at the vault root. It's a normal (not hidden) file, so Fit
syncs it. It only contains wrapped (encrypted) keys and salts; it's useless without your password.

1. Set up locking on ONE device first and sync.
2. Then install the plugin on the other devices and sync. Your locked folders and password work there.

**Important for GitHub-based sync:** if a folder was already synced as plain text before you locked it,
the old plain versions are still in the repository's git history. Lock folders before their first sync,
or start a fresh repository after locking.

## What it protects against, and what it doesn't

- Protected: anything reading files on disk or in your sync repo (other apps, crawlers, indexers,
  backups, GitHub). Locked notes never hit the disk in plain text while you edit them.
- Not protected: software running with admin rights or debugger access that reads Obsidian's memory,
  screen recorders/accessibility tools while a note is on screen, other Obsidian plugins while unlocked,
  and copies of plain files made before locking (old backups, SSD remnants, git history).
- Visible to anyone with disk access: file and folder names, sizes, and modification times.

## Build from source

```
npm install
npm run build   # main.js
npm test        # 18 tests: crypto + plugin logic against a simulated Obsidian API
```
