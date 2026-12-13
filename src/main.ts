import type { Bytes } from "./crypto";
import {
	MarkdownRenderChild, MarkdownRenderer, MarkdownView, Menu, Notice, Platform, Plugin, TAbstractFile, TFile, TFolder,
	normalizePath, setIcon,
} from "obsidian";
import {
	DEFAULT_AUTO_LOCK_MINUTES, DEFAULT_EXCLUDED_EXTENSIONS, DEFAULT_KEYSTORE_PATH, MAGIC, TOUCH_ID_STORAGE_KEY,
} from "./constants";
import {
	b64ToBytes, bytesToB64, bytesToText, decryptBytes, decryptText, encryptBytes, encryptText, importFileKey,
	isCipherBytes, isCipherText, looksLikeRecoveryKey, parseRecoveryKey, textToBytes,
} from "./crypto";
import {
	Keystore, createKeystore, parseKeystore, serializeKeystore, unlockWithPassword, unlockWithPasskeyOutput,
	unlockWithRecovery,
} from "./keystore";
import { ImageDecryptor, openAttachment } from "./attachments";
import { askNewPassword, askPassword, confirm, showRecoveryKey, UnlockModal } from "./modals";
import { FolderLockSettingTab } from "./settings";
import { TouchIdHelper, enrollTouchId, isTouchIdRecord, touchIdSupported, unlockWithTouchId } from "./touchid";
import { getPasskeySecret, hasPasskeysForThisDevice } from "./webauthn";

export interface FolderLockSettings {
	/** Vault-relative path of the synced keystore. Must be the same on every device. */
	keystorePath: string;
	/** Minutes of inactivity before locking; 0 = never auto-lock. */
	autoLockMinutes: number;
	/** Lock as soon as Obsidian is hidden (app switched away / minimized). */
	lockWhenHidden: boolean;
	/** Encrypt non-markdown files (images, PDFs, ...) in locked folders too. */
	encryptAttachments: boolean;
	/** Extensions never encrypted. */
	excludedExtensions: string[];
	/** On unlock, scan locked folders for files that arrived unencrypted (e.g. from sync) and encrypt them. */
	sweepOnUnlock: boolean;
	/** Ask for Touch ID immediately when the unlock box opens (if set up on this Mac). */
	autoTouchId: boolean;
}

export const DEFAULT_SETTINGS: FolderLockSettings = {
	keystorePath: DEFAULT_KEYSTORE_PATH,
	autoLockMinutes: DEFAULT_AUTO_LOCK_MINUTES,
	lockWhenHidden: false,
	encryptAttachments: true,
	excludedExtensions: [...DEFAULT_EXCLUDED_EXTENSIONS],
	sweepOnUnlock: true,
	autoTouchId: true,
};

interface ViewState {
	/** True once the decrypted text is in the editor; saving is refused until then. */
	ready: boolean;
	/** Last plaintext known to be on disk (encrypted). */
	last: string;
}

type Around = (orig: any) => any;

export default class FolderLockPlugin extends Plugin {
	settings!: FolderLockSettings;
	ks: Keystore | null = null;
	/** The vault key, in memory only while unlocked. Non-extractable. */
	key: CryptoKey | null = null;

	views = new WeakMap<MarkdownView, ViewState>();
	/** ciphertext -> plaintext, filled just before Obsidian loads an encrypted note into an editor. */
	private stash = new Map<string, string>();
	/** The last envelope this plugin wrote for each locked note, so our own saves aren't mistaken for outside changes. */
	private ownWrites = new Map<string, string>();
	private origSetViewData: any = null;
	private cancelledLoads = new WeakSet<MarkdownView>();
	/** Paths we deliberately write in plaintext (removing a lock). */
	private bypass = new Set<string>();
	/** Plaintext files seen in locked folders while locked; encrypted on next unlock. */
	private pending = new Set<string>();
	private unlockPromise: Promise<boolean> | null = null;
	private restorers: (() => void)[] = [];
	private lastActivity = Date.now();
	private ribbonEl: HTMLElement | null = null;
	private statusEl: HTMLElement | null = null;
	private styleEl: HTMLStyleElement | null = null;
	images!: ImageDecryptor;

	// ---------- lifecycle ----------

	async onload() {
		await this.loadSettings();
		this.dropOldTouchIdRecord();
		this.images = new ImageDecryptor(this);
		this.addSettingTab(new FolderLockSettingTab(this.app, this));
		await this.loadKeystore();

		this.patchAdapter();
		this.patchMarkdownView();

		this.ribbonEl = this.addRibbonIcon("lock", "Folder Lock", () => (this.key ? this.lock() : this.requestUnlock()));
		if (!Platform.isMobile) {
			this.statusEl = this.addStatusBarItem();
			this.statusEl.addClass("mod-clickable");
			this.statusEl.onclick = () => (this.key ? this.lock() : this.requestUnlock());
		}
		this.styleEl = document.head.createEl("style", { attr: { id: "folder-lock-dynamic" } });
		this.register(() => this.styleEl?.remove());

		this.addCommand({ id: "lock", name: "Lock now", callback: () => this.lock() });
		this.addCommand({ id: "unlock", name: "Unlock", callback: () => this.requestUnlock() });
		this.addCommand({
			id: "lock-current-folder", name: "Lock the current note's folder",
			checkCallback: (checking) => {
				const parent = this.app.workspace.getActiveFile()?.parent;
				if (!parent || parent.isRoot() || this.isProtectedPath(parent.path)) return false;
				if (!checking) this.lockFolder(parent);
				return true;
			},
		});

		this.registerEvent(this.app.workspace.on("file-menu", (menu, file) => this.onFileMenu(menu, file)));
		this.registerMarkdownPostProcessor((el, ctx) => this.renderEmbeddedCipher(el, ctx.sourcePath, ctx));

		// Inactivity tracking + auto-lock.
		const touch = () => (this.lastActivity = Date.now());
		const watchWindow = (win: Window) => {
			for (const ev of ["keydown", "pointerdown", "wheel", "touchstart"]) this.registerDomEvent(win.document, ev as any, touch, { passive: true } as any);
			this.registerDomEvent(win.document, "visibilitychange", () => {
				if (win.document.visibilityState === "hidden" && this.settings.lockWhenHidden && this.key) this.lock();
			});
			this.images.observe(win.document);
		};
		watchWindow(window);
		this.registerEvent(this.app.workspace.on("window-open", (_w, win) => watchWindow(win)));
		this.registerInterval(window.setInterval(() => {
			const m = this.settings.autoLockMinutes;
			if (this.key && m > 0 && Date.now() - this.lastActivity > m * 60_000) this.lock();
		}, 15_000));

		this.app.workspace.onLayoutReady(() => {
			const v = this.app.vault;
			this.registerEvent(v.on("modify", (f) => { if (f.path === this.ksPath()) this.loadKeystore(); }));
			this.registerEvent(v.on("create", (f) => this.onCreateOrMove(f)));
			this.registerEvent(v.on("rename", (f, oldPath) => this.onRename(f, oldPath)));
			this.registerEvent(v.on("delete", () => this.images.invalidate()));
			this.refreshUi();
		});
	}

	onunload() {
		for (const r of this.restorers.reverse()) r();
		this.restorers = [];
		this.images.clear();
		this.key = null;
		this.stash.clear();
		this.ownWrites.clear();
	}

	async loadSettings() {
		this.settings = Object.assign({}, DEFAULT_SETTINGS, await this.loadData());
	}
	async saveSettings() {
		await this.saveData(this.settings);
	}

	// ---------- paths ----------

	ksPath(): string {
		return normalizePath(this.settings.keystorePath || DEFAULT_KEYSTORE_PATH);
	}

	isExcluded(path: string): boolean {
		const name = path.split("/").pop() ?? "";
		const dot = name.lastIndexOf(".");
		const ext = dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
		if (this.settings.excludedExtensions.includes(ext)) return true;
		if (!this.settings.encryptAttachments && ext !== "md") return true;
		return false;
	}

	/** Is this path inside a locked folder (and a type of file we encrypt)? */
	isProtectedPath(path: string): boolean {
		if (!this.ks || !path) return false;
		const p = normalizePath(path);
		if (p === this.ksPath()) return false;
		if (!this.ks.folders.some((f) => p === f || p.startsWith(f + "/"))) return false;
		return !this.isExcluded(p);
	}

	isLockedFolder(path: string): boolean {
		return !!this.ks?.folders.some((f) => path === f || path.startsWith(f + "/"));
	}

	// ---------- keystore ----------

	async loadKeystore() {
		const path = this.ksPath();
		try {
			if (!(await this.app.vault.adapter.exists(path))) {
				this.ks = null;
			} else {
				const ks = parseKeystore(await this.app.vault.adapter.read(path));
				if (this.ks && this.key && ks.keyId !== this.ks.keyId) {
					new Notice("Folder Lock: the keystore changed (probably from sync). Locking.");
					await this.lock();
				}
				this.ks = ks;
			}
		} catch (e) {
			console.error("Folder Lock: could not read keystore", e);
			new Notice(`Folder Lock: couldn't read ${path}. ${(e as Error).message}`);
		}
		this.refreshUi();
	}

	async saveKeystore() {
		if (!this.ks) return;
		await this.app.vault.adapter.write(this.ksPath(), serializeKeystore(this.ks));
		this.refreshUi();
	}

	// ---------- lock / unlock ----------

	async setRawKey(raw: Bytes) {
		this.key = await importFileKey(raw);
		raw.fill(0);
		this.lastActivity = Date.now();
		this.refreshUi();
		this.images.invalidate();
		this.images.scanAll();
		this.rerenderPreviews();
		if (this.settings.sweepOnUnlock || this.pending.size) this.sweep();
	}

	/** Shows the unlock box (once, even if several things ask at the same time). */
	requestUnlock(reason?: string): Promise<boolean> {
		if (this.key) return Promise.resolve(true);
		if (!this.ks) {
			new Notice("Folder Lock: nothing is locked yet. Right-click a folder and choose \"Lock folder\".");
			return Promise.resolve(false);
		}
		if (this.unlockPromise) return this.unlockPromise;
		const ks = this.ks;
		const touch = this.touchIdAvailable() ? this.touchIdUnlock.bind(this) : undefined;
		const passkey = hasPasskeysForThisDevice(ks) ? this.passkeyUnlock.bind(this) : undefined;
		this.unlockPromise = new Promise<boolean>((resolve) => {
			new UnlockModal(this.app, {
				reason,
				tryPassword: (pw) => this.passwordUnlock(pw),
				passkey, touchId: touch, autoTouchId: this.settings.autoTouchId,
				onDone: (ok) => { this.unlockPromise = null; resolve(ok); },
			}).open();
		});
		return this.unlockPromise;
	}

	async passwordUnlock(pw: string): Promise<boolean> {
		if (!this.ks) return false;
		let raw: Bytes | null;
		if (looksLikeRecoveryKey(pw)) {
			const secret = parseRecoveryKey(pw);
			raw = secret ? await unlockWithRecovery(this.ks, secret) : null;
		} else {
			raw = await unlockWithPassword(this.ks, pw);
		}
		if (!raw) return false;
		await this.setRawKey(raw);
		return true;
	}

	/** Recover the raw key from a password, for actions that add new ways to unlock. Caller must wipe it. */
	async rawKeyFromPassword(pw: string): Promise<Bytes | null> {
		if (!this.ks) return null;
		if (looksLikeRecoveryKey(pw)) {
			const s = parseRecoveryKey(pw);
			return s ? unlockWithRecovery(this.ks, s) : null;
		}
		return unlockWithPassword(this.ks, pw);
	}

	async passkeyUnlock(): Promise<boolean> {
		if (!this.ks) return false;
		const { slot, prfOutput } = await getPasskeySecret(this.ks);
		const raw = await unlockWithPasskeyOutput(this.ks, slot, prfOutput);
		if (!raw) throw new Error("That passkey couldn't open the keystore.");
		await this.setRawKey(raw);
		return true;
	}

	/** The helper for this vault on this Mac. Only touched when Touch ID is turned on, used or turned off. */
	touchHelper(): TouchIdHelper {
		const adapter = this.app.vault.adapter as any;
		const tag = (typeof adapter.getBasePath === "function" ? adapter.getBasePath() : "") || this.app.vault.getName();
		return new TouchIdHelper(tag);
	}

	private touchRecord() {
		const rec = this.app.loadLocalStorage(TOUCH_ID_STORAGE_KEY);
		return isTouchIdRecord(rec) && rec.keyId === this.ks?.keyId ? rec : null;
	}

	touchIdAvailable(): boolean {
		return touchIdSupported() && !!this.touchRecord() && this.touchHelper().exists();
	}

	async touchIdUnlock(): Promise<boolean> {
		const rec = this.touchRecord();
		if (!touchIdSupported() || !rec) throw new Error("Touch ID isn't set up on this Mac.");
		const raw = await unlockWithTouchId(this.touchHelper(), rec, "unlock your private folders");
		if (!raw) return false; // cancelled: leave the password box open
		await this.setRawKey(raw);
		return true;
	}

	/** Builds the helper and stores the key behind Touch ID. On any failure nothing is left on this Mac. */
	async enableTouchId(raw: Bytes, onStep?: (id: string) => void) {
		if (!touchIdSupported()) throw new Error("Touch ID only works in Obsidian for Mac.");
		if (!this.ks) throw new Error("Lock a folder first.");
		const rec = await enrollTouchId(this.touchHelper(), this.ks.keyId, raw, onStep);
		onStep?.("save");
		this.app.saveLocalStorage(TOUCH_ID_STORAGE_KEY, rec);
	}

	/** Forgets the Touch ID key and deletes the helper from this Mac. */
	async disableTouchId(onStep?: (id: string) => void) {
		onStep?.("forget");
		this.app.saveLocalStorage(TOUCH_ID_STORAGE_KEY, null);
		onStep?.("remove");
		if (touchIdSupported()) await this.touchHelper().remove();
	}

	/** Version 0.1.0 kept a Touch ID copy protected only by Obsidian's keychain entry. Drop it. */
	private dropOldTouchIdRecord() {
		const rec = this.app.loadLocalStorage(TOUCH_ID_STORAGE_KEY);
		if (rec && !isTouchIdRecord(rec)) {
			this.app.saveLocalStorage(TOUCH_ID_STORAGE_KEY, null);
			new Notice("Folder Lock: Touch ID now uses a safer method. Turn it on again in Folder Lock settings.", 10000);
		}
	}

	/** Saves open locked notes, forgets the key, closes everything that showed decrypted content. */
	async lock() {
		if (!this.key) return;
		const leaves: MarkdownView[] = [];
		this.app.workspace.iterateAllLeaves((leaf) => {
			const v = leaf.view;
			if (v instanceof MarkdownView && this.views.has(v)) leaves.push(v);
		});
		for (const v of leaves) {
			try { await v.save(); } catch (e) { console.error("Folder Lock: save before lock failed", e); }
		}
		this.key = null;
		this.stash.clear();
		this.images.clear();
		for (const v of leaves) v.leaf.detach();
		this.rerenderPreviews();
		this.refreshUi();
	}

	private rerenderPreviews() {
		this.app.workspace.iterateAllLeaves((leaf) => {
			const v = leaf.view as any;
			if (v instanceof MarkdownView && !this.views.has(v)) {
				try { v.previewMode?.rerender?.(true); } catch { /* ignore */ }
			}
		});
	}

	refreshUi() {
		const locked = !this.key;
		const label = !this.ks ? "Folder Lock: no locked folders" : locked ? "Locked: click to unlock" : "Unlocked: click to lock";
		if (this.ribbonEl) {
			setIcon(this.ribbonEl, locked ? "lock" : "unlock");
			this.ribbonEl.setAttr("aria-label", label);
		}
		if (this.statusEl) {
			this.statusEl.empty();
			if (this.ks) {
				setIcon(this.statusEl.createSpan(), locked ? "lock" : "unlock");
				this.statusEl.setAttr("aria-label", label);
			}
		}
		if (this.styleEl) {
			this.styleEl.textContent = (this.ks?.folders ?? [])
				.map((f) => `.nav-folder-title[data-path="${CSS.escape(f)}"] .nav-folder-title-content::after{content:" \\1F512";font-size:.75em;opacity:.6}`)
				.join("\n");
		}
	}

	// ---------- encrypting folders ----------

	async ensureUnlockedOrSetup(): Promise<boolean> {
		if (this.ks) return this.requestUnlock();
		if (await this.app.vault.adapter.exists(this.ksPath())) {
			await this.loadKeystore();
			return this.requestUnlock();
		}
		const pw = await askNewPassword(this.app, "Set a password for locked folders",
			"This password opens every locked folder on every device. If you forget it, only the recovery key can get your notes back.");
		if (!pw) return false;
		const notice = new Notice("Setting up…", 0);
		try {
			const { ks, raw, recoveryKey } = await createKeystore(pw);
			this.ks = ks;
			await this.saveKeystore();
			await this.setRawKey(raw);
			notice.hide();
			await showRecoveryKey(this.app, recoveryKey);
			return true;
		} catch (e) {
			notice.hide();
			new Notice(`Folder Lock: setup failed. ${(e as Error).message}`);
			return false;
		}
	}

	async lockFolder(folder: TFolder) {
		if (!(await this.ensureUnlockedOrSetup()) || !this.ks) return;
		const path = normalizePath(folder.path);
		if (this.ksPath() === path || this.ksPath().startsWith(path + "/")) {
			new Notice("Folder Lock: this folder holds the keystore, so it can't be locked. Move the keystore in settings first.");
			return;
		}
		if (!this.isLockedFolder(path)) {
			// A parent lock covers sub-folders, so drop any listed sub-folders.
			this.ks.folders = [...this.ks.folders.filter((f) => !f.startsWith(path + "/")), path].sort();
			await this.saveKeystore();
		}
		const n = await this.encryptAllIn(path);
		new Notice(`Locked "${folder.name}" (${n} file${n === 1 ? "" : "s"} encrypted).`);
	}

	async removeLock(folderPath: string) {
		if (!this.ks || !this.ks.folders.includes(folderPath)) return;
		const ok = await confirm(this.app, "Remove this lock?",
			`Every file in "${folderPath}" will be decrypted and saved as normal, readable files on disk.`, "Decrypt and remove lock");
		if (!ok || !(await this.requestUnlock()) || !this.key) return;
		const key = this.key, keyId = this.ks.keyId;
		const files = this.app.vault.getFiles().filter((f) => f.path.startsWith(folderPath + "/"));
		this.ks.folders = this.ks.folders.filter((f) => f !== folderPath);
		await this.saveKeystore();
		let n = 0;
		for (const f of files) {
			if (this.isProtectedPath(f.path)) continue; // still covered by another locked folder
			const bytes = new Uint8Array(await this.app.vault.adapter.readBinary(f.path));
			if (!isCipherBytes(bytes)) continue;
			try {
				const plain = await decryptBytes(key, keyId, bytesToText(bytes));
				this.bypass.add(f.path);
				const view = this.openViewsOf(f);
				await this.app.vault.modifyBinary(f, plain.buffer.slice(plain.byteOffset, plain.byteOffset + plain.byteLength) as ArrayBuffer);
				for (const v of view) this.views.delete(v);
				n++;
			} catch (e) {
				console.error("Folder Lock: could not decrypt", f.path, e);
			} finally {
				this.bypass.delete(f.path);
			}
		}
		this.images.invalidate();
		new Notice(`Removed the lock from "${folderPath}" (${n} file${n === 1 ? "" : "s"} decrypted).`);
	}

	private openViewsOf(file: TFile): MarkdownView[] {
		const out: MarkdownView[] = [];
		this.app.workspace.iterateAllLeaves((l) => { if (l.view instanceof MarkdownView && l.view.file === file) out.push(l.view); });
		return out;
	}

	/** Encrypt one file if it is plaintext. Returns true if it was encrypted. */
	async encryptFileIfPlain(file: TFile): Promise<boolean> {
		if (!this.key || !this.ks || !this.isProtectedPath(file.path)) return false;
		const bytes = new Uint8Array(await this.app.vault.adapter.readBinary(file.path));
		if (bytes.length === 0 || isCipherBytes(bytes)) return false;
		const envelope = await encryptBytes(this.key, this.ks.keyId, bytes);
		// Open editors on this file now save encrypted; their unsaved edits are kept.
		const diskText = file.extension === "md" ? bytesToText(bytes) : "";
		for (const v of this.openViewsOf(file)) this.views.set(v, { ready: true, last: diskText });
		await this.app.vault.modify(file, envelope);
		this.pending.delete(file.path);
		return true;
	}

	async encryptAllIn(folderPath: string): Promise<number> {
		let n = 0;
		for (const f of this.app.vault.getFiles()) {
			if (!f.path.startsWith(folderPath + "/")) continue;
			try { if (await this.encryptFileIfPlain(f)) n++; } catch (e) { console.error("Folder Lock: encrypt failed", f.path, e); }
		}
		this.images.invalidate();
		return n;
	}

	/** After unlock: encrypt anything that arrived in a locked folder as plain text (e.g. via sync). */
	private async sweep() {
		if (!this.ks) return;
		let n = 0;
		const targets = this.settings.sweepOnUnlock
			? this.app.vault.getFiles().filter((f) => this.isProtectedPath(f.path))
			: [...this.pending].map((p) => this.app.vault.getAbstractFileByPath(p)).filter((f): f is TFile => f instanceof TFile);
		for (const f of targets) {
			if (!this.key) return;
			try { if (await this.encryptFileIfPlain(f)) n++; } catch (e) { console.error("Folder Lock: sweep failed", f.path, e); }
		}
		this.pending.clear();
		if (n) new Notice(`Folder Lock: encrypted ${n} file${n === 1 ? "" : "s"} that had arrived unencrypted.`);
	}

	private onCreateOrMove(f: TAbstractFile) {
		this.images.invalidate();
		if (!(f instanceof TFile) || !this.isProtectedPath(f.path)) return;
		if (this.key) {
			// Give the writer a moment to finish, then make sure it's encrypted.
			window.setTimeout(() => this.encryptFileIfPlain(f).catch((e) => console.error(e)), 300);
		} else {
			this.pending.add(f.path);
		}
	}

	private async onRename(f: TAbstractFile, oldPath: string) {
		this.images.invalidate();
		if (f instanceof TFolder && this.ks) {
			let changed = false;
			this.ks.folders = this.ks.folders.map((p) => {
				if (p === oldPath || p.startsWith(oldPath + "/")) { changed = true; return f.path + p.slice(oldPath.length); }
				return p;
			});
			if (changed) await this.saveKeystore();
			return;
		}
		if (f.path === this.ksPath()) return;
		this.onCreateOrMove(f);
	}

	// ---------- menus ----------

	private onFileMenu(menu: Menu, file: TAbstractFile) {
		if (file instanceof TFolder && !file.isRoot()) {
			if (this.ks?.folders.includes(file.path)) {
				menu.addItem((i) => i.setTitle("Remove folder lock (decrypt)").setIcon("unlock").onClick(() => this.removeLock(file.path)));
			} else if (!this.isLockedFolder(file.path)) {
				menu.addItem((i) => i.setTitle("Lock folder").setIcon("lock").onClick(() => this.lockFolder(file)));
			}
		}
		if (file instanceof TFile && file.extension !== "md" && this.isProtectedPath(file.path)) {
			menu.addItem((i) => i.setTitle("Open decrypted (in memory)").setIcon("lock-open").onClick(() => openAttachment(this, file)));
		}
	}

	// ---------- embeds / hover previews of encrypted notes ----------

	private async renderEmbeddedCipher(el: HTMLElement, sourcePath: string, ctx: any) {
		const text = el.textContent?.trim() ?? "";
		if (!isCipherText(text)) return;
		el.empty();
		if (!this.key || !this.ks) {
			el.createDiv({ cls: "folder-lock-embed", text: "🔒 Encrypted note. Unlock to view it." });
			return;
		}
		try {
			const plain = await decryptText(this.key, this.ks.keyId, text);
			const child = new MarkdownRenderChild(el);
			ctx.addChild(child);
			await MarkdownRenderer.render(this.app, plain, el, sourcePath, child);
		} catch {
			el.createDiv({ cls: "folder-lock-embed", text: "🔒 Encrypted note (couldn't decrypt it with this keystore)." });
		}
	}

	// ---------- write guard on the vault adapter ----------

	private wrap(obj: any, method: string, make: Around) {
		const orig = obj[method];
		if (typeof orig !== "function") return;
		const bound = orig.bind(obj);
		obj[method] = make(bound);
		this.restorers.push(() => { obj[method] = orig; });
	}

	/** Make sure nothing writes plain text into a locked folder while unlocked. */
	async sealText(path: string, data: string): Promise<string> {
		const p = normalizePath(path);
		if (typeof data !== "string" || this.bypass.has(p) || !this.isProtectedPath(p)) return data;
		if (data.length === 0 || isCipherText(data)) return data;
		if (data.includes(MAGIC)) {
			throw new Error("Folder Lock blocked a change that would mix plain text into an encrypted note (likely another plugin editing a locked note).");
		}
		if (this.key && this.ks) return encryptText(this.key, this.ks.keyId, data);
		this.pending.add(p);
		return data;
	}

	async sealBinary(path: string, data: ArrayBuffer): Promise<ArrayBuffer> {
		const p = normalizePath(path);
		if (this.bypass.has(p) || !this.isProtectedPath(p)) return data;
		const bytes = new Uint8Array(data);
		if (bytes.length === 0 || isCipherBytes(bytes)) return data;
		if (this.key && this.ks) {
			const t = textToBytes(await encryptBytes(this.key, this.ks.keyId, bytes));
			return t.buffer.slice(t.byteOffset, t.byteOffset + t.byteLength) as ArrayBuffer;
		}
		this.pending.add(p);
		return data;
	}

	private patchAdapter() {
		const a: any = this.app.vault.adapter;
		this.wrap(a, "write", (orig) => async (path: string, data: string, opts?: any) => orig(path, await this.sealText(path, data), opts));
		this.wrap(a, "writeBinary", (orig) => async (path: string, data: ArrayBuffer, opts?: any) => orig(path, await this.sealBinary(path, data), opts));
		this.wrap(a, "append", (orig) => async (path: string, data: string, opts?: any) => {
			if (this.isProtectedPath(path) && !this.bypass.has(normalizePath(path)) && data) {
				const cur = await a.read(path);
				if (isCipherText(cur)) throw new Error("Folder Lock: can't append to an encrypted note.");
			}
			return orig(path, data, opts);
		});
		this.wrap(a, "process", (orig) => async (path: string, fn: (d: string) => string, opts?: any) => {
			if (!this.isProtectedPath(path)) return orig(path, fn, opts);
			const next = fn(await a.read(path));
			await a.write(path, next, opts); // goes through the sealed write above
			return next;
		});
	}

	// ---------- markdown editor integration ----------

	private patchMarkdownView() {
		const proto: any = MarkdownView.prototype;
		const plugin = this;
		const patch = (name: string, make: Around) => {
			const own = Object.prototype.hasOwnProperty.call(proto, name);
			const orig = proto[name];
			proto[name] = make(orig);
			this.restorers.push(() => { if (own) proto[name] = orig; else delete proto[name]; });
		};

		// Before Obsidian loads a note into an editor: unlock if needed and decrypt ahead of time,
		// so the editor gets plaintext straight away (no flash of ciphertext).
		patch("onLoadFile", (orig: any) => async function (this: MarkdownView, file: TFile) {
			try {
				await plugin.prepareLoad(this, file);
			} catch (e) {
				console.error("Folder Lock: prepare failed", e);
			}
			if (plugin.cancelledLoads.has(this)) {
				plugin.cancelledLoads.delete(this);
				const leaf = this.leaf;
				window.setTimeout(() => leaf.detach(), 0);
				return;
			}
			return orig.call(this, file);
		});

		// Obsidian calls onModify when an open note changes on disk. Our own encrypted save looks like an outside
		// change to it (ciphertext on disk, plaintext in the editor), so while you keep typing it would try to
		// merge the two and show "modified externally, merging changes automatically". Handle locked notes here.
		if (typeof proto.onModify === "function") {
			patch("onModify", (orig: any) => function (this: MarkdownView, file: TFile) {
				return plugin.onModify(this, orig, file);
			});
		}

		patch("setViewData", (orig: any) => function (this: MarkdownView, data: string, clear: boolean) {
			plugin.origSetViewData = orig;
			return plugin.onSetViewData(this, orig, data, clear);
		});

		patch("save", (orig: any) => async function (this: MarkdownView, clear?: boolean) {
			return plugin.onSave(this, orig, clear);
		});
	}

	async prepareLoad(view: MarkdownView, file: TFile) {
		if (file.extension !== "md") return;
		const raw = await this.app.vault.cachedRead(file);
		const encrypted = isCipherText(raw);
		if (!encrypted && !(raw === "" && this.isProtectedPath(file.path))) return;
		if (!this.key) {
			const ok = await this.requestUnlock(`"${file.basename}" is in a locked folder.`);
			if (!ok) { this.cancelledLoads.add(view); return; }
		}
		if (encrypted && this.key && this.ks) {
			try {
				this.stash.set(raw.trim(), await decryptText(this.key, this.ks.keyId, raw));
			} catch (e) {
				new Notice(`Folder Lock: couldn't decrypt "${file.basename}". It may belong to a different keystore.`);
				this.cancelledLoads.add(view);
			}
		}
	}

	onSetViewData(view: MarkdownView, orig: any, data: string, clear: boolean) {
		const file = view.file;
		if (typeof data === "string" && isCipherText(data)) {
			const plain = this.stash.get(data.trim());
			if (plain !== undefined) {
				this.stash.delete(data.trim());
				this.views.set(view, { ready: true, last: plain });
				const r = orig.call(view, plain, clear);
				view.data = plain;
				return r;
			}
			// Not pre-decrypted: the file changed on disk (our own save, or sync). Never show ciphertext.
			const st = this.views.get(view);
			if (clear || !st) {
				this.views.set(view, { ready: false, last: "" });
				orig.call(view, "", clear);
				view.data = "";
			}
			this.decryptIntoView(view, file, data, orig);
			return;
		}
		if (file && this.isProtectedPath(file.path) && this.key) {
			// Empty new note, or a plain file that hasn't been encrypted yet: from now on it saves encrypted.
			this.views.set(view, { ready: true, last: data === "" ? "" : "\u0000unsaved" });
			if (data !== "") this.encryptFileIfPlain(file).catch((e) => console.error(e));
		} else if (file && this.isProtectedPath(file.path) && data === "") {
			this.views.set(view, { ready: false, last: "" });
		} else {
			this.views.delete(view);
		}
		return orig.call(view, data, clear);
	}

	private async decryptIntoView(view: MarkdownView, file: TFile | null, data: string, orig: any) {
		if (!this.key || !this.ks) {
			const ok = await this.requestUnlock(file ? `"${file.basename}" is in a locked folder.` : undefined);
			if (!ok) { view.leaf.detach(); return; }
		}
		try {
			const plain = await decryptText(this.key!, this.ks!.keyId, data);
			if (view.file !== file) return;
			const st = this.views.get(view);
			if (st?.ready && st.last === plain) { view.data = plain; return; }
			if (st?.ready && view.getViewData() !== st.last) {
				// Local unsaved edits and a remote change at the same time: keep the local text, it saves next.
				new Notice(`Folder Lock: "${file?.basename}" changed on disk while you were editing. Keeping your version.`);
				return;
			}
			this.views.set(view, { ready: true, last: plain });
			orig.call(view, plain, false);
			view.data = plain;
		} catch (e) {
			console.error("Folder Lock: decrypt failed", e);
			new Notice(`Folder Lock: couldn't decrypt "${file?.basename}".`);
		}
	}

	async onModify(view: MarkdownView, orig: any, file: TFile) {
		const st = this.views.get(view);
		if (!st || !file || file !== view.file || !this.isProtectedPath(file.path)) return orig.call(view, file);
		const disk = await this.app.vault.read(file);
		if (this.ownWrites.get(file.path) === disk) return; // our own save; the editor already has this text
		if (!isCipherText(disk) || !this.origSetViewData) return orig.call(view, file);
		// A real outside change (e.g. sync). Decrypt it ourselves rather than let Obsidian merge ciphertext.
		await this.decryptIntoView(view, file, disk, this.origSetViewData);
	}

	async onSave(view: MarkdownView, orig: any, clear?: boolean) {
		const st = this.views.get(view);
		if (!st) return orig.call(view, clear);
		const file = view.file;
		if (!st.ready || !file || !this.key || !this.ks) return; // never write plaintext or a placeholder
		const text = view.getViewData();
		if (text !== st.last) {
			const envelope = await encryptText(this.key, this.ks.keyId, text);
			st.last = text;
			view.data = text;
			this.ownWrites.set(file.path, envelope);
			await this.app.vault.modify(file, envelope);
		}
		if (clear) view.clear();
	}
}
