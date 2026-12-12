import type { Bytes } from "./crypto";
// Passkey support via WebAuthn + the PRF extension (the passkey yields a secret that unwraps the vault key).
// IMPORTANT: Obsidian desktop runs on the custom origin app://obsidian.md, and Chromium only allows WebAuthn
// on https/localhost origins, so this usually fails there today. Mobile webviews also tend to lack WebAuthn.
// The code feature-detects and reports clearly; it starts working automatically wherever the platform allows it.
import { PASSKEY_RP_NAME } from "./constants";
import { b64ToBytes, b64UrlToBytes, bytesToB64Url, randomBytes } from "./crypto";
import { Keystore, PasskeySlot } from "./keystore";

export class PasskeyUnavailableError extends Error {}

function explain(e: unknown): Error {
	const name = (e as any)?.name ?? "";
	if (name === "NotAllowedError") return new Error("The passkey prompt was cancelled or not allowed.");
	if (name === "SecurityError" || name === "NotSupportedError" || name === "TypeError") {
		return new PasskeyUnavailableError(
			"Passkeys aren't available inside Obsidian on this device (the app's built-in browser doesn't allow them). Use your password instead.",
		);
	}
	return e instanceof Error ? e : new Error(String(e));
}

export function passkeyApiPresent(): boolean {
	return typeof window !== "undefined" && !!(window as any).PublicKeyCredential && !!navigator.credentials;
}

function rpId(): string {
	return window.location.hostname || "obsidian.md";
}

/** Create a passkey and return its PRF secret. Throws PasskeyUnavailableError if the platform can't do it. */
export async function createPasskey(label: string): Promise<{ credentialId: Bytes; prfSalt: Bytes; prfOutput: Bytes; rpId: string }> {
	if (!passkeyApiPresent()) throw new PasskeyUnavailableError("Passkeys aren't available inside Obsidian on this device. Use your password instead.");
	const prfSalt = randomBytes(32);
	let cred: PublicKeyCredential;
	try {
		cred = (await navigator.credentials.create({
			publicKey: {
				rp: { name: PASSKEY_RP_NAME, id: rpId() },
				user: { id: randomBytes(16), name: `folder-lock-${label}`, displayName: `${PASSKEY_RP_NAME} (${label})` },
				challenge: randomBytes(32),
				pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
				authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
				timeout: 120_000,
				extensions: { prf: { eval: { first: prfSalt } } } as any,
			},
		})) as PublicKeyCredential;
	} catch (e) {
		throw explain(e);
	}
	const ext = (cred.getClientExtensionResults() as any).prf;
	if (!ext || ext.enabled === false) {
		throw new PasskeyUnavailableError("This passkey provider doesn't support the PRF extension needed to unlock files. Use your password instead.");
	}
	const credentialId = new Uint8Array(cred.rawId);
	let out: ArrayBuffer | undefined = ext.results?.first;
	if (!out) out = (await evaluate([{ credentialId: bytesToB64Url(credentialId), prfSalt }]))?.output;
	if (!out) throw new PasskeyUnavailableError("The passkey was created but didn't return a secret. Use your password instead.");
	return { credentialId, prfSalt, prfOutput: new Uint8Array(out), rpId: rpId() };
}

async function evaluate(creds: { credentialId: string; prfSalt: Bytes }[]): Promise<{ credentialId: string; output: ArrayBuffer } | null> {
	const byCred: Record<string, { first: Bytes }> = {};
	for (const c of creds) byCred[c.credentialId] = { first: c.prfSalt };
	let assertion: PublicKeyCredential;
	try {
		assertion = (await navigator.credentials.get({
			publicKey: {
				challenge: randomBytes(32),
				rpId: rpId(),
				allowCredentials: creds.map(c => ({ type: "public-key" as const, id: b64UrlToBytes(c.credentialId) })),
				userVerification: "required",
				timeout: 120_000,
				extensions: { prf: { evalByCredential: byCred } } as any,
			},
		})) as PublicKeyCredential;
	} catch (e) {
		throw explain(e);
	}
	const output = (assertion.getClientExtensionResults() as any).prf?.results?.first;
	if (!output) return null;
	return { credentialId: bytesToB64Url(new Uint8Array(assertion.rawId)), output };
}

/** Ask for any registered passkey. Returns the matching slot and its PRF secret. */
export async function getPasskeySecret(ks: Keystore): Promise<{ slot: PasskeySlot; prfOutput: Bytes }> {
	if (!passkeyApiPresent()) throw new PasskeyUnavailableError("Passkeys aren't available inside Obsidian on this device. Use your password instead.");
	const slots = ks.slots.filter((s): s is PasskeySlot => s.type === "passkey" && s.rpId === rpId());
	if (!slots.length) throw new PasskeyUnavailableError("None of your passkeys were made for this kind of device. Use your password instead.");
	const res = await evaluate(slots.map(s => ({ credentialId: s.credentialId, prfSalt: b64ToBytes(s.prfSalt) })));
	if (!res) throw new PasskeyUnavailableError("The passkey didn't return a secret. Use your password instead.");
	const slot = slots.find(s => s.credentialId === res.credentialId);
	if (!slot) throw new Error("That passkey isn't registered with this vault.");
	return { slot, prfOutput: new Uint8Array(res.output) };
}

export function hasPasskeysForThisDevice(ks: Keystore | null): boolean {
	return !!ks && passkeyApiPresent() && ks.slots.some(s => s.type === "passkey" && s.rpId === rpId());
}
