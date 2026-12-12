// Pure crypto helpers built on Web Crypto (available in Obsidian desktop and mobile, and in Node 22 for tests).
// No Obsidian imports here so it can be unit-tested outside the app.
import { MAGIC } from "./constants";

export type Bytes = Uint8Array<ArrayBuffer>;

const subtle = () => globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

export function randomBytes(n: number): Bytes {
	const b = new Uint8Array(n);
	globalThis.crypto.getRandomValues(b);
	return b;
}

export function bytesToB64(bytes: Bytes): string {
	let s = "";
	const CHUNK = 0x8000;
	for (let i = 0; i < bytes.length; i += CHUNK) {
		s += String.fromCharCode.apply(null, Array.from(bytes.subarray(i, i + CHUNK)));
	}
	return btoa(s);
}

export function b64ToBytes(b64: string): Bytes {
	const s = atob(b64);
	const out = new Uint8Array(s.length);
	for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
	return out;
}

export function bytesToB64Url(bytes: Bytes): string {
	return bytesToB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64UrlToBytes(s: string): Bytes {
	const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
	return b64ToBytes(b64 + "===".slice((b64.length + 3) % 4));
}

/** Key-encryption key from a password (PBKDF2-SHA256). */
export async function kekFromPassword(password: string, salt: Bytes, iterations: number): Promise<CryptoKey> {
	const base = await subtle().importKey("raw", enc.encode(password.normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
	return subtle().deriveKey(
		{ name: "PBKDF2", hash: "SHA-256", salt, iterations },
		base,
		{ name: "AES-GCM", length: 256 },
		false,
		["encrypt", "decrypt"],
	);
}

/** Key-encryption key from a high-entropy secret (passkey PRF output, recovery key) via HKDF-SHA256. */
export async function kekFromSecret(secret: Bytes, salt: Bytes, info: string): Promise<CryptoKey> {
	const base = await subtle().importKey("raw", secret, "HKDF", false, ["deriveKey"]);
	return subtle().deriveKey(
		{ name: "HKDF", hash: "SHA-256", salt, info: enc.encode(info) },
		base,
		{ name: "AES-GCM", length: 256 },
		false,
		["encrypt", "decrypt"],
	);
}

export interface Wrapped {
	iv: string;
	ct: string;
}

/** Encrypt the raw vault key with a key-encryption key. `aad` binds the result to its slot. */
export async function wrapKey(kek: CryptoKey, raw: Bytes, aad: string): Promise<Wrapped> {
	const iv = randomBytes(12);
	const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(aad) }, kek, raw));
	return { iv: bytesToB64(iv), ct: bytesToB64(ct) };
}

/** Throws if the key-encryption key is wrong (AES-GCM tag check fails). */
export async function unwrapKey(kek: CryptoKey, w: Wrapped, aad: string): Promise<Bytes> {
	const pt = await subtle().decrypt(
		{ name: "AES-GCM", iv: b64ToBytes(w.iv), additionalData: enc.encode(aad) },
		kek,
		b64ToBytes(w.ct),
	);
	return new Uint8Array(pt);
}

/** Import the raw vault key as a non-extractable AES-GCM key for file encryption. */
export async function importFileKey(raw: Bytes): Promise<CryptoKey> {
	return subtle().importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export function isCipherText(text: string): boolean {
	return text.startsWith(MAGIC);
}

const MAGIC_BYTES = enc.encode(MAGIC);
export function isCipherBytes(bytes: Bytes): boolean {
	if (bytes.length < MAGIC_BYTES.length) return false;
	for (let i = 0; i < MAGIC_BYTES.length; i++) if (bytes[i] !== MAGIC_BYTES[i]) return false;
	return true;
}

/**
 * File envelope (one line of ASCII text):
 *   OFLK1:<keyId>:<base64(iv[12] || ciphertext || tag[16])>
 * The header "OFLK1:<keyId>:" is authenticated as AES-GCM additional data.
 */
export async function encryptBytes(key: CryptoKey, keyId: string, plain: Bytes): Promise<string> {
	const header = `${MAGIC}${keyId}:`;
	const iv = randomBytes(12);
	const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(header) }, key, plain));
	const blob = new Uint8Array(iv.length + ct.length);
	blob.set(iv, 0);
	blob.set(ct, iv.length);
	return header + bytesToB64(blob);
}

export class WrongKeyError extends Error {}

export function envelopeKeyId(envelope: string): string | null {
	if (!isCipherText(envelope)) return null;
	const end = envelope.indexOf(":", MAGIC.length);
	return end < 0 ? null : envelope.slice(MAGIC.length, end);
}

export async function decryptBytes(key: CryptoKey, keyId: string, envelope: string): Promise<Bytes> {
	const trimmed = envelope.trim();
	const id = envelopeKeyId(trimmed);
	if (id === null) throw new Error("Not an encrypted Folder Lock file");
	if (id !== keyId) throw new WrongKeyError("This file was encrypted with a different keystore");
	const header = `${MAGIC}${id}:`;
	const blob = b64ToBytes(trimmed.slice(header.length));
	const pt = await subtle().decrypt(
		{ name: "AES-GCM", iv: blob.subarray(0, 12), additionalData: enc.encode(header) },
		key,
		blob.subarray(12),
	);
	return new Uint8Array(pt);
}

export async function encryptText(key: CryptoKey, keyId: string, text: string): Promise<string> {
	return encryptBytes(key, keyId, enc.encode(text));
}

export async function decryptText(key: CryptoKey, keyId: string, envelope: string): Promise<string> {
	return dec.decode(await decryptBytes(key, keyId, envelope));
}

export function textToBytes(t: string): Bytes {
	return enc.encode(t);
}
export function bytesToText(b: Bytes): string {
	return dec.decode(b);
}

// Recovery key: 20 random bytes shown as RK-XXXX-XXXX-... (Crockford base32, no ambiguous letters).
const B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export function generateRecoveryKey(): { display: string; secret: Bytes } {
	const secret = randomBytes(20);
	let bits = 0, value = 0, out = "";
	for (const byte of secret) {
		value = (value << 8) | byte;
		bits += 8;
		while (bits >= 5) {
			out += B32[(value >>> (bits - 5)) & 31];
			bits -= 5;
		}
	}
	return { display: "RK-" + out.match(/.{1,4}/g)!.join("-"), secret };
}

export function parseRecoveryKey(input: string): Bytes | null {
	const s = input.trim().toUpperCase().replace(/^RK-?/, "").replace(/[\s-]/g, "")
		.replace(/O/g, "0").replace(/[IL]/g, "1");
	if (s.length !== 32 || /[^0-9A-HJKMNP-TV-Z]/.test(s)) return null;
	const out = new Uint8Array(20);
	let bits = 0, value = 0, idx = 0;
	for (const ch of s) {
		value = (value << 5) | B32.indexOf(ch);
		bits += 5;
		if (bits >= 8) {
			out[idx++] = (value >>> (bits - 8)) & 255;
			bits -= 8;
		}
	}
	return out;
}

export function looksLikeRecoveryKey(input: string): boolean {
	return /^\s*RK-/i.test(input);
}
