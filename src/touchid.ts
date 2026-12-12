// Optional macOS Touch ID quick unlock for THIS device only (never synced).
// Uses Electron's systemPreferences.promptTouchID + safeStorage (OS keychain) if Obsidian exposes them to
// plugins. If they aren't reachable, the option is simply hidden.
import { Platform } from "obsidian";

interface ElectronBits {
	promptTouchID(reason: string): Promise<void>;
	encrypt(text: string): string; // returns base64
	decrypt(b64: string): string;
}

let cached: ElectronBits | null | undefined;

export function touchIdBackend(): ElectronBits | null {
	if (cached !== undefined) return cached;
	cached = null;
	try {
		if (!Platform.isDesktopApp || !Platform.isMacOS) return null;
		const req = (window as any).require;
		if (typeof req !== "function") return null;
		let remote: any = null;
		try { remote = req("electron")?.remote; } catch { /* ignore */ }
		if (!remote) { try { remote = req("@electron/remote"); } catch { /* ignore */ } }
		const sp = remote?.systemPreferences;
		const ss = remote?.safeStorage;
		if (!sp?.canPromptTouchID?.() || !ss?.isEncryptionAvailable?.()) return null;
		const NodeBuffer = req("buffer").Buffer;
		cached = {
			promptTouchID: (reason: string) => sp.promptTouchID(reason),
			encrypt: (text: string) => NodeBuffer.from(ss.encryptString(text)).toString("base64"),
			decrypt: (b64: string) => ss.decryptString(NodeBuffer.from(b64, "base64")),
		};
	} catch {
		cached = null;
	}
	return cached;
}
