# Folder Lock for Obsidian (v0.1.0)

Encrypts the folders you choose. Notes in a locked folder are stored on disk only as ciphertext and are
decrypted in memory when you open them, after you unlock with your password (or recovery key, Touch ID on a
Mac where available, or a passkey where the platform allows it).

## Install (desktop)

1. Close Obsidian or keep it open, either works.
2. In your vault folder, create `.obsidian/plugins/folder-lock/`.
3. Copy `main.js`, `manifest.json` and `styles.css` into it (build them with the steps under
   **Build from source**).
4. Obsidian → Settings → Community plugins → turn on community plugins if asked → click the reload icon →
   turn on **Folder Lock**.

## Install (iPhone / iPad / Android)

Fit doesn't sync the `.obsidian` folder by default, so copy the same three files into
`<vault>/.obsidian/plugins/folder-lock/` on the phone (Files app on iOS), then enable the plugin as above.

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
