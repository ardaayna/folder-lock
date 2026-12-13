import "./setup-dom.mjs";
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { build } from "esbuild";
import path from "node:path";

const fakePath = path.resolve("test/fake-obsidian.mjs");
const out = await build({
	entryPoints: ["src/main.ts"], bundle: true, format: "esm", write: false, platform: "node", loader: { ".swift": "text" },
	plugins: [{ name: "fake-obsidian", setup(b) { b.onResolve({ filter: /^obsidian$/ }, () => ({ path: "file://" + fakePath, external: true })); } }],
});
const fake = await import("file://" + fakePath);
const { default: FolderLockPlugin } = await import("data:text/javascript;base64," + Buffer.from(out.outputFiles[0].text).toString("base64"));
const { App, TFolder, openView, state } = fake;

const enc = new TextEncoder(), dec = new TextDecoder();
const SECRET = "TOP-SECRET-DIARY";
const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));

async function waitModal(pred = () => true, ms = 3000) {
	const end = Date.now() + ms;
	while (Date.now() < end) {
		const m = state.modals.findLast(pred);
		if (m) return m;
		await tick(5);
	}
	throw new Error("no modal appeared");
}
function fillAndSubmit(modal, values) {
	const inputs = [...modal.contentEl.querySelectorAll("input")];
	values.forEach((v, i) => (inputs[i].value = v));
	modal.contentEl.querySelector("form").dispatchEvent(new window.Event("submit", { cancelable: true }));
}
function clickButton(modal, text) {
	const b = [...modal.contentEl.querySelectorAll("button")].find((x) => x.textContent === text);
	b.onclick();
}
function plaintextLeaks(store) {
	return [...store].filter(([p, b]) => p.startsWith("Private/") && dec.decode(b).includes(SECRET)).map(([p]) => p);
}

function freshStore() {
	return new Map([
		["Private/diary.md", enc.encode(`# Day 1\n${SECRET} entry\n![[pic.png]]`)],
		["Private/sub/deep.md", enc.encode(`${SECRET} nested`)],
		["Private/pic.png", new Uint8Array([137, 80, 78, 71, 1, 2, 3])],
		["Private/board.canvas", enc.encode('{"nodes":[]}')],
		["Public/hello.md", enc.encode("public note")],
	]);
}

let current = null;
async function startPlugin(store) {
	if (current) current.onunload(); // each test gets a clean, un-stacked set of patches
	state.modals = []; state.notices = [];
	const app = new App(store);
	const p = new FolderLockPlugin(app);
	await p.onload();
	current = p;
	return { app, p };
}

async function setupLocked() {
	const store = freshStore();
	const { app, p } = await startPlugin(store);
	const locking = p.lockFolder(new TFolder("Private"));
	fillAndSubmit(await waitModal((m) => m.title === "Set a password for locked folders"), ["hunter2hunter2", "hunter2hunter2"]);
	const rec = await waitModal((m) => m.title === "Your recovery key");
	const recoveryKey = rec.contentEl.querySelector("pre").textContent;
	clickButton(rec, "Continue");
	fillAndSubmit(await waitModal((m) => m.title === "Confirm your recovery key"), [recoveryKey]);
	await locking;
	return { store, app, p, recoveryKey };
}

test("locking a folder encrypts its files, leaves others alone, keystore has no secrets", async () => {
	const { store, p } = await setupLocked();
	assert.deepEqual(plaintextLeaks(store), []);
	for (const f of ["Private/diary.md", "Private/sub/deep.md", "Private/pic.png"]) assert.ok(dec.decode(store.get(f)).startsWith("OFLK1:"), f);
	assert.equal(dec.decode(store.get("Private/board.canvas")), '{"nodes":[]}', "canvas excluded");
	assert.equal(dec.decode(store.get("Public/hello.md")), "public note");
	const ks = JSON.parse(dec.decode(store.get("folder-lock-keystore.json")));
	assert.deepEqual(ks.folders, ["Private"]);
	assert.ok(p.key, "unlocked after setup");
	assert.equal(ks.slots[0].kdf.iterations, 600000);
});

test("open, edit and save a locked note: editor sees plaintext, disk only ciphertext", async () => {
	const { store, app, p } = await setupLocked();
	const v = await openView(app, "Private/diary.md");
	assert.ok(v.getViewData().includes(SECRET), "editor shows decrypted text");
	v.type(v.getViewData() + `\n${SECRET} more`);
	await v.save();
	assert.deepEqual(plaintextLeaks(store), []);
	// Obsidian re-reads after the write: editor must not get ciphertext.
	await v.externalModify();
	await tick(20);
	assert.ok(v.getViewData().endsWith(`${SECRET} more`));
	assert.ok(!v.getViewData().startsWith("OFLK1:"));
	// What's on disk decrypts to what was typed.
	const view2 = await openView(app, "Private/diary.md");
	assert.equal(view2.getViewData(), v.getViewData());
});

test("a sync update to an open locked note shows the new text, decrypted", async () => {
	const { store, app, p } = await setupLocked();
	const v = await openView(app, "Private/diary.md");
	// Another device wrote a new version (ciphertext arrives via sync).
	const other = await openView(app, "Private/sub/deep.md");
	other.type("from other device");
	await other.save();
	store.set("Private/diary.md", store.get("Private/sub/deep.md"));
	await v.externalModify();
	await tick(20);
	assert.equal(v.getViewData(), "from other device");
});

test("lock closes decrypted views; opening while locked asks for the password", async () => {
	const { store, app, p } = await setupLocked();
	const v = await openView(app, "Private/diary.md");
	v.type(`${SECRET} unsaved edit`);
	await p.lock();
	assert.equal(p.key, null);
	assert.ok(v.leaf.detached, "view closed");
	assert.deepEqual(plaintextLeaks(store), [], "unsaved edit was saved encrypted before locking");

	const opening = openView(app, "Private/diary.md");
	const m = await waitModal((x) => x.title === "Unlock private folders");
	fillAndSubmit(m, ["wrong password"]);
	await tick(300);
	assert.equal(m.contentEl.querySelector(".folder-lock-error").textContent, "Wrong password or recovery key.");
	fillAndSubmit(m, ["hunter2hunter2"]);
	const v2 = await opening;
	assert.equal(v2.getViewData(), `${SECRET} unsaved edit`);
});

test("cancelling the unlock closes the note without ever showing ciphertext", async () => {
	const { app, p } = await setupLocked();
	await p.lock();
	const opening = openView(app, "Private/diary.md");
	const m = await waitModal((x) => x.title === "Unlock private folders");
	m.close();
	const v = await opening;
	await tick(10);
	assert.equal(v.getViewData(), "");
	assert.ok(v.leaf.detached);
});

test("other plugins' writes into a locked folder are encrypted; mixed writes are refused", async () => {
	const { store, app, p } = await setupLocked();
	await app.vault.create("Private/new.md", `${SECRET} from template`);
	await app.vault.createBinary("Private/photo.jpg", new Uint8Array([255, 216, 255, 1]).buffer);
	assert.deepEqual(plaintextLeaks(store), []);
	assert.ok(dec.decode(store.get("Private/photo.jpg")).startsWith("OFLK1:"));
	await assert.rejects(app.vault.adapter.process("Private/diary.md", (d) => "---\nupdated: now\n---\n" + d), /mix plain text/);
	await assert.rejects(app.vault.adapter.append("Private/diary.md", "appended"), /append/);
	// New empty note then typed into
	const created = await app.vault.create("Private/blank.md", "");
	const v = await openView(app, "Private/blank.md");
	v.type(`${SECRET} typed`);
	await v.save();
	assert.deepEqual(plaintextLeaks(store), []);
});

test("plain files arriving while locked get encrypted on unlock", async () => {
	const { store, app, p } = await setupLocked();
	await p.lock();
	await app.vault.adapter.write("Private/synced.md", `${SECRET} via sync`);
	assert.deepEqual(plaintextLeaks(store), ["Private/synced.md"]);
	const unlocking = p.requestUnlock();
	fillAndSubmit(await waitModal(), ["hunter2hunter2"]);
	await unlocking;
	await tick(300);
	assert.deepEqual(plaintextLeaks(store), []);
});

test("second device: same synced keystore unlocks with password and with recovery key", async () => {
	const { store, recoveryKey } = await setupLocked();
	const copy = new Map([...store].map(([k, v]) => [k, v.slice()]));
	const { app, p } = await startPlugin(copy);
	assert.equal(p.key, null);
	const opening = openView(app, "Private/sub/deep.md");
	fillAndSubmit(await waitModal(), [recoveryKey]);
	const v = await opening;
	assert.equal(v.getViewData(), `${SECRET} nested`);
});

test("embedded locked note renders decrypted only while unlocked", async () => {
	const { store, p } = await setupLocked();
	const el = document.createElement("div");
	el.textContent = dec.decode(store.get("Private/sub/deep.md"));
	await p.postProcessors[0](el, { sourcePath: "Public/hello.md", addChild() {} });
	assert.equal(el.textContent, `RENDERED:${SECRET} nested`);
	await p.lock();
	const el2 = document.createElement("div");
	el2.textContent = dec.decode(store.get("Private/sub/deep.md"));
	await p.postProcessors[0](el2, { sourcePath: "Public/hello.md", addChild() {} });
	assert.match(el2.textContent, /Encrypted note/);
});

test("renaming a locked folder keeps it locked; removing the lock decrypts", async () => {
	const { store, app, p } = await setupLocked();
	await app.vault.renameFolder("Private", "Vault2");
	await tick(10);
	assert.deepEqual(JSON.parse(dec.decode(store.get("folder-lock-keystore.json"))).folders, ["Vault2"]);
	const removing = p.removeLock("Vault2");
	const m = await waitModal((x) => x.title === "Remove this lock?");
	clickButton(m, "Decrypt and remove lock");
	await removing;
	assert.equal(dec.decode(store.get("Vault2/sub/deep.md")), `${SECRET} nested`);
	assert.deepEqual([...store.get("Vault2/pic.png")], [137, 80, 78, 71, 1, 2, 3]);
	assert.deepEqual(JSON.parse(dec.decode(store.get("folder-lock-keystore.json"))).folders, []);
});

test("unloading the plugin restores Obsidian's original methods", async () => {
	const { app, p } = await setupLocked();
	const patchedSave = fake.MarkdownView.prototype.save;
	p.onunload();
	current = null;
	assert.notEqual(fake.MarkdownView.prototype.save, patchedSave);
	assert.match(fake.MarkdownView.prototype.save.toString(), /vault\.modify\(this\.file, d\)/);
	assert.equal(app.vault.adapter.write, Object.getPrototypeOf(app.vault.adapter).write);
});

test("encrypted images are decrypted in memory inside notes, and blanked on lock", async () => {
	const { app, p } = await setupLocked();
	const img = document.createElement("img");
	img.setAttribute("src", app.vault.getResourcePath(app.vault.getAbstractFileByPath("Private/pic.png")));
	document.body.appendChild(img);
	await tick(100);
	assert.match(img.getAttribute("src"), /^blob:/);
	const bytes = new Uint8Array(await (await fetch(img.getAttribute("src"))).arrayBuffer());
	assert.deepEqual([...bytes], [137, 80, 78, 71, 1, 2, 3]);
	await p.lock();
	assert.equal(img.getAttribute("src"), null);
	img.remove();
});

after(() => { current?.onunload(); window.close(); });

test("old 0.1.0 Touch ID data is dropped on load", async () => {
	if (current) current.onunload();
	state.modals = []; state.notices = [];
	const app = new App(freshStore());
	app.saveLocalStorage("folder-lock-touch-id", { keyId: "x", blob: "old" });
	const p = new FolderLockPlugin(app);
	await p.onload();
	current = p;
	assert.equal(app.loadLocalStorage("folder-lock-touch-id"), null);
	assert.ok(state.notices.some((n) => n.includes("Touch ID")));
	assert.equal(p.touchIdAvailable(), false);
});

test("typing while a locked note saves doesn't trigger Obsidian's 'modified externally' merge", async () => {
	const { store, app } = await setupLocked();
	const v = await openView(app, "Private/diary.md");
	v.type("first draft");
	await v.save();
	v.type("first draft, still typing"); // more typing before Obsidian notices the write
	fake.state.notices.length = 0;
	await v.onModify(v.file);
	await tick(20);
	assert.equal(v.getViewData(), "first draft, still typing");
	assert.ok(!fake.state.notices.some((n) => /modified externally/.test(n)), "no merge notice for our own save");
	await v.save();
	const v2 = await openView(app, "Private/diary.md");
	assert.equal(v2.getViewData(), "first draft, still typing");
	assert.deepEqual(plaintextLeaks(store), []);
});

test("a sync update arriving through onModify is decrypted, not merged as ciphertext", async () => {
	const { store, app } = await setupLocked();
	const v = await openView(app, "Private/diary.md");
	const other = await openView(app, "Private/sub/deep.md");
	other.type("from other device");
	await other.save();
	store.set("Private/diary.md", store.get("Private/sub/deep.md"));
	fake.state.notices.length = 0;
	await v.onModify(v.file);
	await tick(20);
	assert.equal(v.getViewData(), "from other device");
	assert.ok(!fake.state.notices.some((n) => /modified externally/.test(n)));
});

test("recovery key: Copy puts it on the clipboard, and it must be typed back correctly", async () => {
	const clip = { text: "" };
	const had = Object.getOwnPropertyDescriptor(globalThis, "navigator");
	Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: {
		async writeText(t) { clip.text = t; }, async readText() { return clip.text; },
	} } });
	try {
		const store = freshStore();
		const { p } = await startPlugin(store);
		const locking = p.lockFolder(new TFolder("Private"));
		fillAndSubmit(await waitModal((m) => m.title === "Set a password for locked folders"), ["hunter2hunter2", "hunter2hunter2"]);
		let rec = await waitModal((m) => m.title === "Your recovery key");
		const key = rec.contentEl.querySelector("pre").textContent;
		clickButton(rec, "Copy");
		await tick(5);
		assert.equal(clip.text, key);
		clickButton(rec, "Continue");
		let conf = await waitModal((m) => m.title === "Confirm your recovery key");
		fillAndSubmit(conf, ["RK-0000-0000"]);
		assert.match(conf.contentEl.querySelector(".folder-lock-error").textContent, /doesn't match/);
		clickButton(conf, "Show it again");
		rec = await waitModal((m) => m.title === "Your recovery key");
		assert.equal(rec.contentEl.querySelector("pre").textContent, key, "same key shown again");
		clickButton(rec, "Continue");
		conf = await waitModal((m) => m.title === "Confirm your recovery key");
		fillAndSubmit(conf, ["  " + key.toLowerCase() + " "]); // forgiving about case and spaces
		await locking;
		assert.equal(clip.text, "", "clipboard cleared once confirmed");
		assert.ok(state.notices.includes("Recovery key confirmed."));
	} finally {
		if (had) Object.defineProperty(globalThis, "navigator", had); else delete globalThis.navigator;
	}
});
