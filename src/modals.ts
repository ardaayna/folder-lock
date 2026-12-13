import { App, Modal, Notice, Setting } from "obsidian";
import { parseRecoveryKey } from "./crypto";
import { MIN_PASSWORD_LENGTH } from "./constants";

/** Plain, animation-free unlock dialog. Focuses the password box immediately; Enter unlocks. */
export class UnlockModal extends Modal {
	private resolved = false;
	private input!: HTMLInputElement;
	private errorEl!: HTMLElement;
	private busy = false;

	constructor(
		app: App,
		private opts: {
			reason?: string;
			tryPassword: (pw: string) => Promise<boolean>;
			passkey?: () => Promise<boolean>;
			touchId?: () => Promise<boolean>;
			autoTouchId?: boolean;
			onDone: (ok: boolean) => void;
		},
	) {
		super(app);
	}

	onOpen() {
		const { contentEl } = this;
		this.modalEl.addClass("folder-lock-modal");
		this.setTitle("Unlock private folders");
		if (this.opts.reason) contentEl.createEl("p", { text: this.opts.reason, cls: "folder-lock-muted" });
		const form = contentEl.createEl("form");
		this.input = form.createEl("input", {
			type: "password",
			cls: "folder-lock-input",
			attr: { placeholder: "Password or recovery key", autocomplete: "current-password", spellcheck: "false" },
		});
		this.errorEl = form.createDiv({ cls: "folder-lock-error" });
		const row = form.createDiv({ cls: "folder-lock-buttons" });
		if (this.opts.touchId) {
			row.createEl("button", { text: "Use Touch ID", attr: { type: "button" } }).onclick = () => this.run(this.opts.touchId!);
		}
		if (this.opts.passkey) {
			row.createEl("button", { text: "Use passkey", attr: { type: "button" } }).onclick = () => this.run(this.opts.passkey!);
		}
		row.createEl("button", { text: "Unlock", cls: "mod-cta", attr: { type: "submit" } });
		form.onsubmit = (e) => {
			e.preventDefault();
			const pw = this.input.value;
			if (!pw) return;
			this.run(() => this.opts.tryPassword(pw), "Wrong password or recovery key.");
		};
		this.input.focus();
		if (this.opts.touchId && this.opts.autoTouchId) this.run(this.opts.touchId);
	}

	private async run(fn: () => Promise<boolean>, failText = "") {
		if (this.busy) return;
		this.busy = true;
		this.errorEl.setText("Unlocking…");
		this.input.disabled = true;
		try {
			if (await fn()) {
				this.resolved = true;
				this.opts.onDone(true);
				this.close();
				return;
			}
			this.errorEl.setText(failText);
		} catch (e) {
			this.errorEl.setText(e instanceof Error ? e.message : String(e));
		} finally {
			this.busy = false;
			if (this.input) {
				this.input.disabled = false;
				this.input.select();
				this.input.focus();
			}
		}
	}

	onClose() {
		this.contentEl.empty();
		if (!this.resolved) this.opts.onDone(false);
	}
}

/** Generic form with password fields. Resolves with the values, or null if cancelled. */
export class PasswordFormModal extends Modal {
	private done = false;
	constructor(
		app: App,
		private title: string,
		private intro: string,
		private fields: { label: string; autocomplete?: string }[],
		private validate: (values: string[]) => string | null,
		private onResult: (values: string[] | null) => void,
		private submitText = "Continue",
	) {
		super(app);
	}

	onOpen() {
		this.modalEl.addClass("folder-lock-modal");
		this.setTitle(this.title);
		const { contentEl } = this;
		if (this.intro) contentEl.createEl("p", { text: this.intro, cls: "folder-lock-muted" });
		const form = contentEl.createEl("form");
		const inputs = this.fields.map((f) => {
			form.createEl("label", { text: f.label, cls: "folder-lock-label" });
			return form.createEl("input", {
				type: "password", cls: "folder-lock-input",
				attr: { autocomplete: f.autocomplete ?? "off", spellcheck: "false" },
			});
		});
		const err = form.createDiv({ cls: "folder-lock-error" });
		const row = form.createDiv({ cls: "folder-lock-buttons" });
		row.createEl("button", { text: "Cancel", attr: { type: "button" } }).onclick = () => this.close();
		row.createEl("button", { text: this.submitText, cls: "mod-cta", attr: { type: "submit" } });
		form.onsubmit = (e) => {
			e.preventDefault();
			const values = inputs.map((i) => i.value);
			const problem = this.validate(values);
			if (problem) {
				err.setText(problem);
				return;
			}
			this.done = true;
			this.onResult(values);
			this.close();
		};
		inputs[0]?.focus();
	}

	onClose() {
		this.contentEl.empty();
		if (!this.done) this.onResult(null);
	}
}

export function askPassword(app: App, title: string, intro: string): Promise<string | null> {
	return new Promise((resolve) =>
		new PasswordFormModal(app, title, intro, [{ label: "Password", autocomplete: "current-password" }],
			(v) => (v[0] ? null : "Enter your password."), (v) => resolve(v ? v[0] : null)).open(),
	);
}

export function askNewPassword(app: App, title: string, intro: string): Promise<string | null> {
	return new Promise((resolve) =>
		new PasswordFormModal(app, title, intro,
			[{ label: "New password", autocomplete: "new-password" }, { label: "Repeat it", autocomplete: "new-password" }],
			(v) => {
				if (v[0].length < MIN_PASSWORD_LENGTH) return `Use at least ${MIN_PASSWORD_LENGTH} characters.`;
				if (v[0] !== v[1]) return "The two passwords don't match.";
				return null;
			},
			(v) => resolve(v ? v[0] : null), "Save password").open(),
	);
}

export class InfoModal extends Modal {
	constructor(app: App, private title: string, private build: (el: HTMLElement) => void, private onClosed?: () => void, private doneText = "Done") {
		super(app);
	}
	onOpen() {
		this.modalEl.addClass("folder-lock-modal");
		this.setTitle(this.title);
		this.build(this.contentEl);
		new Setting(this.contentEl).addButton((b) => b.setButtonText(this.doneText).setCta().onClick(() => this.close()));
	}
	onClose() {
		this.contentEl.empty();
		this.onClosed?.();
	}
}

/** How long a copied recovery key stays on the clipboard before Folder Lock clears it. */
const CLIPBOARD_CLEAR_MS = 60_000;

async function clearClipboardIfStill(text: string) {
	try {
		if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText("");
	} catch { /* clipboard not readable here; leave it */ }
}

/** Shows the key with a Copy button. Resolves when the person presses Continue (or closes it). */
class RecoveryKeyModal extends Modal {
	constructor(app: App, private key: string, private onDone: () => void) {
		super(app);
	}
	onOpen() {
		this.modalEl.addClass("folder-lock-modal");
		this.setTitle("Your recovery key");
		const el = this.contentEl;
		el.createEl("p", { text: "If you forget your password, this key is the only other way to open your locked folders. Save it in your password manager or write it down. Next you'll type it once to confirm." });
		el.createEl("pre", { text: this.key, cls: "folder-lock-recovery" });
		const status = el.createDiv({ cls: "folder-lock-muted folder-lock-copy-status" });
		const row = el.createDiv({ cls: "folder-lock-buttons" });
		const copy = row.createEl("button", { text: "Copy" });
		copy.onclick = async () => {
			try {
				await navigator.clipboard.writeText(this.key);
				status.setText("Copied. Folder Lock clears it from your clipboard after a minute.");
				window.setTimeout(() => clearClipboardIfStill(this.key), CLIPBOARD_CLEAR_MS);
			} catch {
				status.setText("Couldn't copy here. Select the key and press Cmd+C or Ctrl+C instead.");
			}
		};
		const next = row.createEl("button", { text: "Continue", cls: "mod-cta" });
		next.onclick = () => this.close();
		next.focus();
	}
	onClose() {
		this.contentEl.empty();
		this.onDone();
	}
}

/** Asks for the key back. Resolves true when it matches, false for "Show it again" or closing. */
class ConfirmRecoveryKeyModal extends Modal {
	private matched = false;
	constructor(app: App, private key: string, private onDone: (matched: boolean) => void) {
		super(app);
	}
	onOpen() {
		this.modalEl.addClass("folder-lock-modal");
		this.setTitle("Confirm your recovery key");
		const el = this.contentEl;
		el.createEl("p", { text: "Type or paste the recovery key you just saved, so you know your copy is right.", cls: "folder-lock-muted" });
		const form = el.createEl("form");
		const input = form.createEl("input", {
			type: "text", cls: "folder-lock-input",
			attr: { autocomplete: "off", spellcheck: "false", placeholder: "RK-…" },
		});
		const err = form.createDiv({ cls: "folder-lock-error" });
		const row = form.createDiv({ cls: "folder-lock-buttons" });
		row.createEl("button", { text: "Show it again", attr: { type: "button" } }).onclick = () => this.close();
		row.createEl("button", { text: "Confirm", cls: "mod-cta", attr: { type: "submit" } });
		const want = parseRecoveryKey(this.key);
		form.onsubmit = (e) => {
			e.preventDefault();
			const got = parseRecoveryKey(input.value);
			if (!got || !want || got.length !== want.length || got.some((b, i) => b !== want[i])) {
				err.setText("That doesn't match. Check for a typo, or show the key again.");
				return;
			}
			this.matched = true;
			this.close();
		};
		input.focus();
	}
	onClose() {
		this.contentEl.empty();
		this.onDone(this.matched);
	}
}

/**
 * Shows a new recovery key, then asks for it back. Going back or closing the confirm step shows the key
 * again, so the only way out is a matching copy.
 */
export async function showRecoveryKey(app: App, key: string): Promise<void> {
	for (;;) {
		await new Promise<void>((resolve) => new RecoveryKeyModal(app, key, resolve).open());
		const ok = await new Promise<boolean>((resolve) => new ConfirmRecoveryKeyModal(app, key, resolve).open());
		if (ok) break;
	}
	await clearClipboardIfStill(key);
	new Notice("Recovery key confirmed.");
}

export function confirm(app: App, title: string, text: string, okText: string): Promise<boolean> {
	return new Promise((resolve) => {
		let ok = false;
		const m = new InfoModal(app, title, (el) => {
			el.createEl("p", { text });
			new Setting(el).addButton((b) => b.setButtonText(okText).setWarning().onClick(() => { ok = true; m.close(); }));
		}, () => resolve(ok), "Cancel");
		m.open();
	});
}

export interface ProgressStep {
	id: string;
	label: string;
	/** Optional second line under the label, e.g. how long the step usually takes. */
	hint?: string;
}

/**
 * A plain step list for work that takes a while (setting up or removing Touch ID). Each step shows
 * ○ waiting, … working (with seconds elapsed), ✓ done or ✗ failed. It can't be closed while the work runs,
 * so nobody is left wondering whether it's still going; when it ends it shows the result and a button.
 */
export class ProgressModal extends Modal {
	private rows = new Map<string, { icon: HTMLElement; time: HTMLElement; started: number }>();
	private order: string[] = [];
	private active: string | null = null;
	private timer: number | null = null;
	private busy = true;
	private messageEl!: HTMLElement;
	private footer!: HTMLElement;

	constructor(app: App, private title: string, private intro: string, private steps: ProgressStep[]) {
		super(app);
	}

	onOpen() {
		this.modalEl.addClass("folder-lock-modal");
		this.setTitle(this.title);
		this.setClosable(false);
		const { contentEl } = this;
		contentEl.createEl("p", { text: this.intro, cls: "folder-lock-muted" });
		const list = contentEl.createEl("ul", { cls: "folder-lock-steps" });
		for (const s of this.steps) {
			const li = list.createEl("li");
			const icon = li.createSpan({ cls: "folder-lock-step-icon", text: "○" });
			const body = li.createDiv({ cls: "folder-lock-step-body" });
			const line = body.createDiv();
			line.createSpan({ text: s.label });
			const time = line.createSpan({ cls: "folder-lock-muted folder-lock-step-time" });
			if (s.hint) body.createDiv({ cls: "folder-lock-muted folder-lock-step-hint", text: s.hint });
			this.rows.set(s.id, { icon, time, started: 0 });
			this.order.push(s.id);
		}
		this.messageEl = contentEl.createDiv({ cls: "folder-lock-step-message" });
		this.footer = contentEl.createDiv({ cls: "folder-lock-buttons" });
		this.footer.createSpan({ cls: "folder-lock-muted", text: "Please keep this window open until it finishes." });
	}

	/** Marks every earlier step done and `id` as the one in progress. */
	start(id: string) {
		const idx = this.order.indexOf(id);
		if (idx < 0) return;
		for (const prev of this.order.slice(0, idx)) this.mark(prev, "✓");
		this.active = id;
		const row = this.rows.get(id)!;
		row.started = Date.now();
		row.icon.setText("…");
		row.time.setText("");
		if (this.timer === null) {
			this.timer = window.setInterval(() => {
				if (!this.active) return;
				const r = this.rows.get(this.active)!;
				const s = Math.floor((Date.now() - r.started) / 1000);
				r.time.setText(s >= 2 ? ` (${s} s)` : "");
			}, 1000);
		}
	}

	finish(message: string) {
		for (const id of this.order) this.mark(id, "✓");
		this.end(message, false);
	}

	fail(message: string) {
		if (this.active) this.mark(this.active, "✗");
		this.end(message, true);
	}

	private mark(id: string, icon: "✓" | "✗") {
		const row = this.rows.get(id);
		if (!row) return;
		row.icon.setText(icon);
		if (icon === "✓") row.time.setText("");
	}

	private end(message: string, error: boolean) {
		this.active = null;
		if (this.timer !== null) { window.clearInterval(this.timer); this.timer = null; }
		this.busy = false;
		this.setClosable(true);
		this.messageEl.setText(message);
		this.messageEl.classList.toggle("folder-lock-error", error);
		this.footer.empty();
		const btn = this.footer.createEl("button", { text: error ? "Close" : "Done", cls: error ? "" : "mod-cta" });
		btn.onclick = () => this.close();
		btn.focus();
	}

	/** Escape, clicking outside and the × all call close(); ignore them while the work is running. */
	close() {
		if (this.busy) return;
		super.close();
	}

	private setClosable(on: boolean) {
		const x = this.modalEl.querySelector(".modal-close-button") as HTMLElement | null;
		if (x) x.style.display = on ? "" : "none";
	}

	onClose() {
		if (this.timer !== null) window.clearInterval(this.timer);
		this.contentEl.empty();
	}
}
