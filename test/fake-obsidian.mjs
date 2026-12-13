// Minimal stand-in for the parts of the Obsidian API the plugin uses, so its logic can be exercised in Node.
// TextFileView behavior is emulated from the public docs: onLoadFile reads the file and calls setViewData;
// save writes getViewData() with vault.modify when it changed; external modifications re-read and call setViewData.
export const state = { notices: [], modals: [], app: null };

const enc = new TextEncoder(), dec = new TextDecoder();

export function normalizePath(p) { return p.replace(/\\/g, "/").replace(/\/+/g, "/").replace(/^\/|\/$/g, ""); }
export function setIcon() {}
export const Platform = { isMobile: false, isDesktopApp: true, isMacOS: false };

export class Notice { constructor(msg) { this.msg = msg; state.notices.push(String(msg)); } hide() {} }

class Events {
	constructor() { this._h = {}; }
	on(name, cb) { (this._h[name] ??= []).push(cb); return { name, cb }; }
	trigger(name, ...a) { for (const cb of this._h[name] ?? []) cb(...a); }
}

export class TAbstractFile {}
export class TFolder extends TAbstractFile {
	constructor(path) { super(); this.path = path; this.name = path.split("/").pop(); }
	isRoot() { return this.path === "" || this.path === "/"; }
}
export class TFile extends TAbstractFile {
	constructor(path, size) {
		super(); this.setPath(path); this.stat = { mtime: Date.now(), size };
	}
	setPath(path) {
		this.path = path; this.name = path.split("/").pop();
		const dot = this.name.lastIndexOf(".");
		this.extension = dot > 0 ? this.name.slice(dot + 1) : "";
		this.basename = dot > 0 ? this.name.slice(0, dot) : this.name;
		this.parent = new TFolder(path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "");
	}
}

class Adapter {
	constructor(vault) { this.vault = vault; this.store = vault.store; }
	async exists(p) { return this.store.has(normalizePath(p)); }
	async read(p) { const b = this.store.get(normalizePath(p)); if (!b) throw new Error("ENOENT " + p); return dec.decode(b); }
	async readBinary(p) { const b = this.store.get(normalizePath(p)); if (!b) throw new Error("ENOENT " + p); return b.slice().buffer; }
	async write(p, data) { this.vault._put(normalizePath(p), enc.encode(data)); }
	async writeBinary(p, data) { this.vault._put(normalizePath(p), new Uint8Array(data.slice(0))); }
	async append(p, data) { const cur = this.store.get(normalizePath(p)) ?? new Uint8Array(); await this.write(p, dec.decode(cur) + data); }
	async process(p, fn) { const n = fn(await this.read(p)); await this.write(p, n); return n; }
}

export class Vault extends Events {
	constructor(store) {
		super(); this.store = store; this.files = new Map(); this.adapter = new Adapter(this);
		for (const p of store.keys()) this.files.set(p, new TFile(p, store.get(p).length));
	}
	_put(path, bytes) {
		this.store.set(path, bytes);
		const existing = this.files.get(path);
		if (existing) { existing.stat.mtime++; this.trigger("modify", existing); }
		else { const f = new TFile(path, bytes.length); this.files.set(path, f); this.trigger("create", f); }
	}
	getFiles() { return [...this.files.values()].filter((f) => !f.path.endsWith(".json")); }
	getAbstractFileByPath(p) { return this.files.get(normalizePath(p)) ?? null; }
	async read(f) { return this.adapter.read(f.path); }
	async cachedRead(f) { return this.adapter.read(f.path); }
	async modify(f, data) { await this.adapter.write(f.path, data); }
	async modifyBinary(f, data) { await this.adapter.writeBinary(f.path, data); }
	async create(p, data) { await this.adapter.write(p, data); return this.files.get(normalizePath(p)); }
	async createBinary(p, data) { await this.adapter.writeBinary(p, data); return this.files.get(normalizePath(p)); }
	getResourcePath(f) { return `app://local/vault/${f.path}?${f.stat.mtime}`; }
	async renameFolder(oldPath, newPath) {
		for (const [p, b] of [...this.store]) {
			if (p.startsWith(oldPath + "/")) {
				const np = newPath + p.slice(oldPath.length);
				this.store.delete(p); this.store.set(np, b);
				const f = this.files.get(p); this.files.delete(p); f.setPath(np); this.files.set(np, f);
			}
		}
		this.trigger("rename", new TFolder(newPath), oldPath);
	}
}

export class WorkspaceLeaf {
	constructor(ws) { this.ws = ws; this.view = null; this.detached = false; }
	detach() { this.detached = true; this.ws.leaves = this.ws.leaves.filter((l) => l !== this); }
}

class Workspace extends Events {
	constructor() { super(); this.leaves = []; }
	iterateAllLeaves(cb) { for (const l of [...this.leaves]) cb(l); }
	onLayoutReady(cb) { cb(); }
	getActiveFile() { return null; }
}

export class App {
	constructor(store) { this.vault = new Vault(store); this.workspace = new Workspace(); this.ls = {}; state.app = this; }
	loadLocalStorage(k) { return this.ls[k] ?? null; }
	saveLocalStorage(k, v) { this.ls[k] = v; }
}

export class Component { addChild(c) { return c; } register() {} }
export class MarkdownRenderChild extends Component { constructor(el) { super(); this.containerEl = el; } }
export class MarkdownRenderer { static async render(app, md, el) { el.textContent = "RENDERED:" + md; } }

export class MarkdownView {
	constructor(leaf) { this.leaf = leaf; this.app = state.app; this.file = null; this.data = ""; this.editorText = ""; this.previewMode = { rerender() {} }; }
	async onLoadFile(file) { const d = await this.app.vault.read(file); this.data = d; this.setViewData(d, true); }
	setViewData(d) { this.editorText = d; }
	getViewData() { return this.editorText; }
	clear() {}
	async save() { const d = this.getViewData(); if (d !== this.data) { this.data = d; await this.app.vault.modify(this.file, d); } }
	// helpers for tests
	async openFile(file) { this.file = file; await this.onLoadFile(file); }
	async externalModify() { const d = await this.app.vault.read(this.file); if (d !== this.data) { this.data = d; this.setViewData(d, false); } }
	type(text) { this.editorText = text; }
	// Like Obsidian: when the file changes on disk, replace the text, or merge (with a notice) if there are unsaved edits.
	async onModify(file) {
		if (file !== this.file) return;
		const d = await this.app.vault.read(file);
		if (d === this.data) return;
		if (this.getViewData() !== this.data) { new Notice(`"${file.path}" has been modified externally, merging changes automatically.`); this.editorText = "MERGED"; this.data = d; return; }
		this.data = d; this.setViewData(d, false);
	}
}

export function openView(app, path) {
	const leaf = new WorkspaceLeaf(app.workspace);
	app.workspace.leaves.push(leaf);
	const v = new MarkdownView(leaf);
	leaf.view = v;
	return v.openFile(app.vault.getAbstractFileByPath(path)).then(() => v);
}

export class Modal {
	constructor(app) { this.app = app; this.contentEl = document.createElement("div"); this.modalEl = document.createElement("div"); this.titleEl = document.createElement("div"); }
	setTitle(t) { this.title = t; return this; }
	open() { state.modals.push(this); this.onOpen(); }
	close() { state.modals = state.modals.filter((m) => m !== this); this.onClose(); }
	onOpen() {} onClose() {}
}

class Btn {
	constructor(el) { this.el = el; }
	setButtonText(t) { this.el.textContent = t; return this; }
	setCta() { return this; } setWarning() { return this; } setDisabled() { return this; }
	onClick(fn) { this.el.onclick = fn; return this; }
}
export class Setting {
	constructor(el) { this.el = el.createDiv(); }
	setName() { return this; } setDesc() { return this; } setHeading() { return this; }
	addButton(cb) { cb(new Btn(this.el.createEl("button"))); return this; }
	addToggle() { return this; } addText() { return this; }
}
export class PluginSettingTab { constructor(app, plugin) { this.app = app; this.plugin = plugin; this.containerEl = document.createElement("div"); } }
export class Menu {}

export class Plugin {
	constructor(app) { this.app = app; this._data = null; this.commands = []; this.postProcessors = []; this._unload = []; }
	async loadData() { return this._data; } async saveData(d) { this._data = d; }
	addSettingTab() {} addRibbonIcon() { return document.createElement("div"); } addStatusBarItem() { return document.createElement("div"); }
	addCommand(c) { this.commands.push(c); }
	registerEvent() {} registerDomEvent() {} registerInterval(i) { clearInterval(i); return i; }
	register(cb) { this._unload.push(cb); }
	registerMarkdownPostProcessor(p) { this.postProcessors.push(p); }
}
