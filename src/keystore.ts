import type { Bytes } from "./crypto";
// Synced keystore: a JSON file inside the vault that holds only WRAPPED (encrypted) copies of the
// vault key plus non-secret parameters (salts, passkey credential ids). Safe to sync; useless without
// a password, recovery key or passkey.
import { PBKDF2_ITERATIONS } from "./constants";
import {
	Wrapped, b64ToBytes, bytesToB64, bytesToB64Url, generateRecoveryKey, kekFromPassword, kekFromSecret,
	randomBytes, unwrapKey, wrapKey,
} from "./crypto";

export interface PasswordSlot {
	type: "password";
	id: string;
	kdf: { name: "PBKDF2"; hash: "SHA-256"; iterations: number; salt: string };
	wrap: Wrapped;
	createdAt: string;
}

export interface RecoverySlot {
	type: "recovery";
	id: string;
	salt: string;
	wrap: Wrapped;
	createdAt: string;
}

export interface PasskeySlot {
	type: "passkey";
	id: string;
	label: string;
	credentialId: string; // base64url
	rpId: string;
	prfSalt: string; // base64
	wrap: Wrapped;
	createdAt: string;
}

export type Slot = PasswordSlot | RecoverySlot | PasskeySlot;

export interface Keystore {
	format: "obsidian-folder-lock/keystore";
	version: 1;
	keyId: string;
	/** Vault-relative folder paths that are locked (no leading/trailing slash). Synced to every device. */
	folders: string[];
	slots: Slot[];
}

const now = () => new Date().toISOString();
const slotAad = (ks: { keyId: string }, slotId: string) => `ofl-slot:${ks.keyId}:${slotId}`;
const newId = () => bytesToB64Url(randomBytes(8));

export function parseKeystore(text: string): Keystore {
	const ks = JSON.parse(text);
	if (ks?.format !== "obsidian-folder-lock/keystore" || ks.version !== 1 || typeof ks.keyId !== "string"
		|| !Array.isArray(ks.slots) || !Array.isArray(ks.folders)) {
		throw new Error("Keystore file is not a valid Folder Lock keystore");
	}
	return ks as Keystore;
}

export function serializeKeystore(ks: Keystore): string {
	return JSON.stringify(ks, null, 2) + "\n";
}

export async function makePasswordSlot(ks: { keyId: string }, raw: Bytes, password: string, iterations = PBKDF2_ITERATIONS): Promise<PasswordSlot> {
	const id = newId();
	const salt = randomBytes(16);
	const kek = await kekFromPassword(password, salt, iterations);
	return {
		type: "password", id,
		kdf: { name: "PBKDF2", hash: "SHA-256", iterations, salt: bytesToB64(salt) },
		wrap: await wrapKey(kek, raw, slotAad(ks, id)),
		createdAt: now(),
	};
}

export async function makeRecoverySlot(ks: { keyId: string }, raw: Bytes): Promise<{ slot: RecoverySlot; display: string }> {
	const id = newId();
	const salt = randomBytes(16);
	const rk = generateRecoveryKey();
	const kek = await kekFromSecret(rk.secret, salt, "ofl-recovery-kek");
	return {
		display: rk.display,
		slot: { type: "recovery", id, salt: bytesToB64(salt), wrap: await wrapKey(kek, raw, slotAad(ks, id)), createdAt: now() },
	};
}

export async function makePasskeySlot(
	ks: { keyId: string }, raw: Bytes, prfOutput: Bytes, prfSalt: Bytes,
	credentialId: Bytes, rpId: string, label: string,
): Promise<PasskeySlot> {
	const id = newId();
	const kek = await kekFromSecret(prfOutput, prfSalt, "ofl-passkey-kek");
	return {
		type: "passkey", id, label, rpId,
		credentialId: bytesToB64Url(credentialId),
		prfSalt: bytesToB64(prfSalt),
		wrap: await wrapKey(kek, raw, slotAad(ks, id)),
		createdAt: now(),
	};
}

/** Create a brand-new keystore with a fresh random 256-bit vault key. */
export async function createKeystore(password: string, iterations = PBKDF2_ITERATIONS): Promise<{ ks: Keystore; raw: Bytes; recoveryKey: string }> {
	const raw = randomBytes(32);
	const ks: Keystore = {
		format: "obsidian-folder-lock/keystore", version: 1,
		keyId: bytesToB64Url(randomBytes(6)), folders: [], slots: [],
	};
	ks.slots.push(await makePasswordSlot(ks, raw, password, iterations));
	const rec = await makeRecoverySlot(ks, raw);
	ks.slots.push(rec.slot);
	return { ks, raw, recoveryKey: rec.display };
}

/** Try every password slot. Returns the raw vault key, or null if the password is wrong. */
export async function unlockWithPassword(ks: Keystore, password: string): Promise<Bytes | null> {
	for (const s of ks.slots) {
		if (s.type !== "password") continue;
		try {
			const kek = await kekFromPassword(password, b64ToBytes(s.kdf.salt), s.kdf.iterations);
			return await unwrapKey(kek, s.wrap, slotAad(ks, s.id));
		} catch { /* wrong password for this slot */ }
	}
	return null;
}

export async function unlockWithRecovery(ks: Keystore, secret: Bytes): Promise<Bytes | null> {
	for (const s of ks.slots) {
		if (s.type !== "recovery") continue;
		try {
			const kek = await kekFromSecret(secret, b64ToBytes(s.salt), "ofl-recovery-kek");
			return await unwrapKey(kek, s.wrap, slotAad(ks, s.id));
		} catch { /* not this slot */ }
	}
	return null;
}

export async function unlockWithPasskeyOutput(ks: Keystore, slot: PasskeySlot, prfOutput: Bytes): Promise<Bytes | null> {
	try {
		const kek = await kekFromSecret(prfOutput, b64ToBytes(slot.prfSalt), "ofl-passkey-kek");
		return await unwrapKey(kek, slot.wrap, slotAad(ks, slot.id));
	} catch {
		return null;
	}
}

/** Replace all password slots with one for the new password. Files are NOT re-encrypted (the vault key stays the same). */
export async function changePassword(ks: Keystore, raw: Bytes, newPassword: string): Promise<Keystore> {
	const slot = await makePasswordSlot(ks, raw, newPassword);
	return { ...ks, slots: [...ks.slots.filter(s => s.type !== "password"), slot] };
}

export async function regenerateRecovery(ks: Keystore, raw: Bytes): Promise<{ ks: Keystore; recoveryKey: string }> {
	const rec = await makeRecoverySlot(ks, raw);
	return { ks: { ...ks, slots: [...ks.slots.filter(s => s.type !== "recovery"), rec.slot] }, recoveryKey: rec.display };
}
