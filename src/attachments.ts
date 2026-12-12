import type { Bytes } from "./crypto";
// Encrypted attachments: images are decrypted in memory and swapped into <img> tags (works in live preview,
// reading view and Obsidian's image viewer). Other files open in a small in-memory viewer.
import { Modal, Notice, TFile } from "obsidian";
import { IMAGE_EXTENSIONS } from "./constants";
import { decryptBytes, isCipherBytes, bytesToText } from "./crypto";
import type FolderLockPlugin from "./main";

const MIME: Record<string, string> = {
	png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", bmp: "image/bmp",
	svg: "image/svg+xml", avif: "image/avif", pdf: "application/pdf", mp3: "audio/mpeg", m4a: "audio/mp4",
	wav: "audio/wav", ogg: "audio/ogg", flac: "audio/flac", mp4: "video/mp4", webm: "video/webm", mov: "video/quicktime",
	txt: "text/plain", json: "application/json", csv: "text/csv",
};

const stripQuery = (u: string) => u.split("?")[0];

async function decryptFile(plugin: FolderLockPlugin, file: TFile): Promise<Bytes | null> {
	if (!plugin.key || !plugin.ks) return null;
	const bytes = new Uint8Array(await plugin.app.vault.adapter.readBinary(file.path));
	if (!isCipherBytes(bytes)) return null;
	return decryptBytes(plugin.key, plugin.ks.keyId, bytesToText(bytes));
}

export class ImageDecryptor {
	private map: Map<string, TFile> | null = null;
	private blobs = new Map<string, string>(); // path@mtime -> blob url
	private docs = new Set<Document>();

	constructor(private plugin: FolderLockPlugin) {}

	invalidate() {
		this.map = null;
	}

	private getMap(): Map<string, TFile> {
		if (this.map) return this.map;
		const m = new Map<string, TFile>();
		const vault = this.plugin.app.vault;
		for (const f of vault.getFiles()) {
			if (IMAGE_EXTENSIONS.includes(f.extension.toLowerCase()) && this.plugin.isProtectedPath(f.path)) {
				m.set(stripQuery(vault.getResourcePath(f)), f);
			}
		}
		this.map = m;
		return m;
	}

	observe(doc: Document) {
		if (this.docs.has(doc)) return;
		this.docs.add(doc);
		const obs = new MutationObserver((records) => {
			if (!this.plugin.key) return;
			for (const r of records) {
				if (r.type === "attributes" && r.target instanceof HTMLImageElement) this.handle(r.target);
				for (const n of Array.from(r.addedNodes)) {
					if (n instanceof HTMLImageElement) this.handle(n);
					else if (n instanceof HTMLElement && n.firstElementChild) n.querySelectorAll("img").forEach((i) => this.handle(i));
				}
			}
		});
		obs.observe(doc.body, { childList: true, subtree: true, attributes: true, attributeFilter: ["src"] });
		this.plugin.register(() => { obs.disconnect(); this.docs.delete(doc); });
	}

	scanAll() {
		for (const d of this.docs) d.querySelectorAll("img").forEach((i) => this.handle(i));
	}

	private async handle(img: HTMLImageElement) {
		const src = img.getAttribute("src");
		if (!src || src.startsWith("blob:") || !this.plugin.ks) return;
		const file = this.getMap().get(stripQuery(src));
		if (!file) return;
		const cacheKey = `${file.path}@${file.stat.mtime}`;
		let url = this.blobs.get(cacheKey);
		if (!url) {
			try {
				const plain = await decryptFile(this.plugin, file);
				if (!plain) return;
				url = URL.createObjectURL(new Blob([plain], { type: MIME[file.extension.toLowerCase()] ?? "application/octet-stream" }));
				this.blobs.set(cacheKey, url);
			} catch (e) {
				console.error("Folder Lock: image decrypt failed", file.path, e);
				return;
			}
		}
		if (img.getAttribute("src") === src) img.setAttribute("src", url);
	}

	/** Forget every decrypted image (called on lock). */
	clear() {
		const ours = new Set(this.blobs.values());
		for (const d of this.docs) {
			// Blank only the images we decrypted; other plugins' blob images are left alone.
			d.querySelectorAll("img[src^='blob:']").forEach((i) => {
				if (ours.has(i.getAttribute("src") ?? "")) i.removeAttribute("src");
			});
		}
		for (const u of ours) URL.revokeObjectURL(u);
		this.blobs.clear();
		this.map = null;
	}
}

class AttachmentModal extends Modal {
	private url = "";
	constructor(private plugin: FolderLockPlugin, private file: TFile, private data: Bytes) {
		super(plugin.app);
	}
	onOpen() {
		this.modalEl.addClass("folder-lock-modal", "folder-lock-attachment");
		this.setTitle(this.file.name);
		const ext = this.file.extension.toLowerCase();
		const mime = MIME[ext] ?? "application/octet-stream";
		this.url = URL.createObjectURL(new Blob([this.data], { type: mime }));
		const el = this.contentEl;
		if (mime.startsWith("image/")) el.createEl("img", { attr: { src: this.url } });
		else if (mime.startsWith("audio/")) el.createEl("audio", { attr: { src: this.url, controls: "" } });
		else if (mime.startsWith("video/")) el.createEl("video", { attr: { src: this.url, controls: "" } });
		else if (mime === "application/pdf") el.createEl("iframe", { attr: { src: this.url } });
		else if (mime.startsWith("text/") || mime === "application/json") el.createEl("pre", { text: bytesToText(this.data) });
		else el.createEl("p", { text: "This kind of file can't be shown inside Obsidian without saving a decrypted copy, so it stays locked." });
	}
	onClose() {
		URL.revokeObjectURL(this.url);
		this.data.fill(0);
		this.contentEl.empty();
	}
}

export async function openAttachment(plugin: FolderLockPlugin, file: TFile) {
	if (!(await plugin.requestUnlock())) return;
	try {
		const data = await decryptFile(plugin, file);
		if (!data) { new Notice("This file isn't encrypted yet."); return; }
		new AttachmentModal(plugin, file, data).open();
	} catch (e) {
		new Notice(`Folder Lock: couldn't decrypt ${file.name}.`);
	}
}
