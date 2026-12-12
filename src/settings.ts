import type { Bytes } from "./crypto";
import { App, Notice, PluginSettingTab, Setting } from "obsidian";
import { askNewPassword, askPassword, confirm, showRecoveryKey } from "./modals";
import { changePassword, makePasskeySlot, regenerateRecovery } from "./keystore";
import { touchIdSupported } from "./touchid";
import { createPasskey, passkeyApiPresent } from "./webauthn";
import type FolderLockPlugin from "./main";

export class FolderLockSettingTab extends PluginSettingTab {
	constructor(app: App, private plugin: FolderLockPlugin) {
		super(app, plugin);
	}

	/** Ask for the password and hand the raw key to `fn` (wiped afterwards). */
	private async withRawKey(title: string, fn: (raw: Bytes) => Promise<void>) {
		const pw = await askPassword(this.app, title, "Enter your current password (or recovery key) to confirm.");
		if (!pw) { this.display(); return; }
		const raw = await this.plugin.rawKeyFromPassword(pw);
		if (!raw) { new Notice("Wrong password."); this.display(); return; }
		try { await fn(raw); } catch (e) { new Notice((e as Error).message); } finally { raw.fill(0); }
		this.display();
	}

	display(): void {
		const { containerEl } = this;
		const p = this.plugin;
		containerEl.empty();
		const ks = p.ks;

		new Setting(containerEl)
			.setName("Status")
			.setDesc(!ks ? "Nothing is locked yet. Right-click a folder in the file list and choose \"Lock folder\"." : p.key ? "Unlocked" : "Locked")
			.addButton((b) => {
				if (!ks) return b.setButtonText("No folders").setDisabled(true);
				return b.setButtonText(p.key ? "Lock now" : "Unlock").onClick(async () => {
					p.key ? await p.lock() : await p.requestUnlock();
					this.display();
				});
			});

		if (ks) {
			new Setting(containerEl).setName("Locked folders").setHeading();
			if (!ks.folders.length) containerEl.createEl("p", { text: "None.", cls: "setting-item-description" });
			for (const f of ks.folders) {
				new Setting(containerEl).setName(f).addButton((b) =>
					b.setButtonText("Remove lock").setWarning().onClick(async () => { await p.removeLock(f); this.display(); }));
			}

			new Setting(containerEl).setName("Ways to unlock").setHeading();
			new Setting(containerEl).setName("Password").setDesc("Works on every device. Changing it doesn't re-encrypt your files.")
				.addButton((b) => b.setButtonText("Change password").onClick(() => this.withRawKey("Change password", async (raw) => {
					const pw = await askNewPassword(this.app, "New password", "");
					if (!pw || !p.ks) return;
					p.ks = await changePassword(p.ks, raw, pw);
					await p.saveKeystore();
					new Notice("Password changed.");
				})));
			new Setting(containerEl).setName("Recovery key").setDesc("A one-time backup key for when you forget your password. Making a new one cancels the old one.")
				.addButton((b) => b.setButtonText("Make a new recovery key").onClick(() => this.withRawKey("New recovery key", async (raw) => {
					if (!p.ks) return;
					const r = await regenerateRecovery(p.ks, raw);
					p.ks = r.ks;
					await p.saveKeystore();
					await showRecoveryKey(this.app, r.recoveryKey);
				})));

			const passkeys = ks.slots.filter((s) => s.type === "passkey");
			new Setting(containerEl).setName("Passkeys")
				.setDesc(passkeyApiPresent()
					? "Adds a passkey as another way to unlock. Obsidian's app usually blocks passkeys, so this may say it isn't available; your password always works."
					: "Not available in Obsidian on this device. Your password always works.")
				.addButton((b) => b.setButtonText("Add passkey").setDisabled(!passkeyApiPresent()).onClick(() => this.withRawKey("Add a passkey", async (raw) => {
					if (!p.ks) return;
					const label = `${navigator.platform || "device"} ${new Date().toLocaleDateString()}`;
					const c = await createPasskey(label);
					p.ks.slots.push(await makePasskeySlot(p.ks, raw, c.prfOutput, c.prfSalt, c.credentialId, c.rpId, label));
					await p.saveKeystore();
					new Notice("Passkey added.");
				})));
			for (const s of passkeys) {
				new Setting(containerEl).setName(`Passkey: ${s.label}`).setDesc(`Made ${s.createdAt.slice(0, 10)}`)
					.addButton((b) => b.setButtonText("Remove").onClick(async () => {
						if (!p.ks || !(await confirm(this.app, "Remove passkey?", "It won't unlock your folders any more.", "Remove"))) return;
						p.ks.slots = p.ks.slots.filter((x) => x.id !== s.id);
						await p.saveKeystore();
						this.display();
					}));
			}

			if (touchIdSupported()) {
				const on = p.touchIdAvailable();
				new Setting(containerEl).setName("Touch ID on this Mac")
					.setDesc("Unlock with your fingerprint on this Mac only. Turning it on builds a small helper on this Mac (needs Apple's Xcode Command Line Tools); turning it off deletes it. Your key is held by the Mac's Secure Enclave and only released after a fingerprint check. Never synced.")
					.addToggle((t) => t.setValue(on).onChange(async (v) => {
						if (v) {
							await this.withRawKey("Turn on Touch ID", async (raw) => {
								const n = new Notice("Setting up Touch ID…", 0);
								try { await p.enableTouchId(raw); } finally { n.hide(); }
								new Notice("Touch ID is on.");
							});
						} else {
							await p.disableTouchId();
							this.display();
						}
					}));
				if (on) {
					new Setting(containerEl).setName("Ask for Touch ID right away").setDesc("Show the fingerprint prompt as soon as the unlock box opens.")
						.addToggle((t) => t.setValue(p.settings.autoTouchId).onChange(async (v) => { p.settings.autoTouchId = v; await p.saveSettings(); }));
				}
			}
		}

		new Setting(containerEl).setName("Behavior").setHeading();
		new Setting(containerEl).setName("Lock after inactivity (minutes)").setDesc("0 means only when you lock it or close Obsidian.")
			.addText((t) => t.setValue(String(p.settings.autoLockMinutes)).onChange(async (v) => {
				const n = Math.max(0, Math.floor(Number(v)));
				if (!Number.isFinite(n)) return;
				p.settings.autoLockMinutes = n;
				await p.saveSettings();
			}));
		new Setting(containerEl).setName("Lock when Obsidian is hidden").setDesc("Locks when you switch apps or minimize.")
			.addToggle((t) => t.setValue(p.settings.lockWhenHidden).onChange(async (v) => { p.settings.lockWhenHidden = v; await p.saveSettings(); }));
		new Setting(containerEl).setName("Encrypt attachments").setDesc("Also encrypt images, PDFs and other files in locked folders. Images still show inside your notes.")
			.addToggle((t) => t.setValue(p.settings.encryptAttachments).onChange(async (v) => { p.settings.encryptAttachments = v; await p.saveSettings(); }));
		new Setting(containerEl).setName("Never encrypt these file types").setDesc("Comma-separated extensions. Canvas and Bases files are left alone by default because Obsidian can't open them encrypted.")
			.addText((t) => t.setValue(p.settings.excludedExtensions.join(", ")).onChange(async (v) => {
				p.settings.excludedExtensions = v.split(",").map((x) => x.trim().replace(/^\./, "").toLowerCase()).filter(Boolean);
				await p.saveSettings();
			}));
		new Setting(containerEl).setName("Check for unencrypted files when unlocking").setDesc("Encrypts files that arrived in a locked folder as plain files, for example from sync.")
			.addToggle((t) => t.setValue(p.settings.sweepOnUnlock).onChange(async (v) => { p.settings.sweepOnUnlock = v; await p.saveSettings(); }));
		new Setting(containerEl).setName("Keystore file").setDesc("Where the synced keystore lives in your vault. Use the same path on every device. It must not start with a dot, because sync plugins like Fit skip hidden files.")
			.addText((t) => t.setValue(p.settings.keystorePath).onChange(async (v) => {
				const path = v.trim();
				if (!path || path.startsWith(".") || path.includes("/.")) return;
				p.settings.keystorePath = path;
				await p.saveSettings();
			}))
			.addButton((b) => b.setButtonText("Reload").onClick(async () => { await p.lock(); await p.loadKeystore(); this.display(); }));
	}
}
