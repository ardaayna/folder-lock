// Optional Touch ID unlock for THIS Mac only (never synced).
//
// Nothing here runs unless the user turns on "Touch ID on this Mac". Turning it on compiles a small Swift
// helper (native/FolderLockTouchID.swift, bundled into main.js as text) with Apple's Xcode Command Line
// Tools, signs it ad hoc, and keeps it outside the vault so sync never copies it. Turning it off deletes it.
//
// The helper keeps a key in the Mac's Secure Enclave that only works after a fingerprint check. The plugin
// wraps the vault key with an ECDH secret that only that Secure Enclave key can recompute, so the vault key
// can't be recovered on this Mac without Touch ID (or the password / recovery key).
import { Platform } from "obsidian";
import SWIFT_SOURCE from "../native/FolderLockTouchID.swift";
import {
	Bytes, Wrapped, b64ToBytes, bytesToB64, kekFromSecret, randomBytes, unwrapKey, wrapKey,
} from "./crypto";

/** Bump when the Swift source changes so existing installs rebuild. */
export const HELPER_VERSION = 1;
/** Name shown by macOS in the Touch ID prompt ("Folder Lock is trying to …"). */
const HELPER_NAME = "Folder Lock";
const HKDF_INFO = "folder-lock/touch-id/v2";
const BUILD_TIMEOUT_MS = 180_000;
const PROMPT_TIMEOUT_MS = 120_000;
const QUICK_TIMEOUT_MS = 15_000;

/** What this Mac stores in Obsidian's device-only local storage. Contains no secret on its own. */
export interface TouchIdRecord {
	v: 2;
	keyId: string;
	/** Opaque Secure Enclave key blob; only usable by this Mac's Secure Enclave, after Touch ID. */
	handle: string;
	/** Plugin-side ECDH public key (raw P-256 point). */
	peer: string;
	salt: string;
	wrapped: Wrapped;
	/** SHA-256 of the compiled helper, checked before every run. */
	helperHash: string;
	helperVersion: number;
}

export class TouchIdError extends Error {
	constructor(message: string, readonly code = "error") { super(message); }
}

/** Touch ID can only work in the desktop app on macOS, where Node is available. */
export function touchIdSupported(): boolean {
	return Platform.isDesktopApp && Platform.isMacOS && typeof (window as any).require === "function";
}

function node() {
	const req = (window as any).require;
	return {
		// Node built-ins, only reachable in the desktop app. Typed loosely to keep Node types out of the build.
		fs: req("fs") as any,
		path: req("path") as any,
		os: req("os") as any,
		cp: req("child_process") as any,
		crypto: req("crypto") as any,
	};
}

function aad(keyId: string) {
	return `ofl-touchid:${keyId}`;
}

export class TouchIdHelper {
	/** `vaultTag` keeps each vault's helper separate, so turning it off in one vault doesn't affect another. */
	constructor(private vaultTag: string) {}

	/** The helper folder with the home folder shown as ~, for showing to people. */
	displayDir(): string {
		return this.dir().replace(node().os.homedir(), "~");
	}

	dir(): string {
		const { path, os, crypto } = node();
		const tag = crypto.createHash("sha256").update(this.vaultTag).digest("hex").slice(0, 16);
		return path.join(os.homedir(), "Library", "Application Support", "Obsidian Folder Lock", tag);
	}

	binPath(): string {
		return node().path.join(this.dir(), HELPER_NAME);
	}

	exists(): boolean {
		try { return node().fs.existsSync(this.binPath()); } catch { return false; }
	}

	hashOfBinary(): string {
		const { fs, crypto } = node();
		return crypto.createHash("sha256").update(fs.readFileSync(this.binPath())).digest("hex");
	}

	private exec(file: string, args: string[], input: string | null, timeout: number): Promise<{ code: number; stdout: string; stderr: string }> {
		const { cp } = node();
		return new Promise((resolve) => {
			const child = cp.execFile(file, args, { timeout, maxBuffer: 1024 * 1024 }, (err: any, stdout: string, stderr: string) => {
				const code = err ? (typeof err.code === "number" ? err.code : -1) : 0;
				resolve({ code, stdout: String(stdout), stderr: String(stderr) });
			});
			child.stdin?.end(input ?? undefined);
		});
	}

	/** Compiles and signs the helper. Returns its SHA-256. Throws a friendly error if the tools are missing. */
	async build(onStep?: (id: string) => void): Promise<string> {
		const { fs, path } = node();
		onStep?.("tools");
		// `xcode-select -p` fails when no developer tools are installed. Check first, because running
		// `xcrun swiftc` without them pops up Apple's installer instead of failing cleanly.
		const tools = await this.exec("/usr/bin/xcode-select", ["-p"], null, QUICK_TIMEOUT_MS);
		if (tools.code !== 0) {
			throw new TouchIdError(
				"Touch ID needs Apple's Xcode Command Line Tools. Run `xcode-select --install` in Terminal, then turn Touch ID on again.",
				"no-tools",
			);
		}
		const dir = this.dir();
		fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
		const src = path.join(dir, "FolderLockTouchID.swift");
		fs.writeFileSync(src, SWIFT_SOURCE, { mode: 0o600 });
		const bin = this.binPath();
		onStep?.("build");
		const compiled = await this.exec("/usr/bin/xcrun", ["swiftc", "-O", "-o", bin, src], null, BUILD_TIMEOUT_MS);
		try { fs.unlinkSync(src); } catch { /* ignore */ }
		if (compiled.code !== 0 || !fs.existsSync(bin)) {
			await this.remove();
			throw new TouchIdError(`Couldn't build the Touch ID helper: ${compiled.stderr.trim().split("\n").slice(-3).join(" ")}`, "build-failed");
		}
		onStep?.("sign");
		// An ad-hoc signature is enough for macOS to show the Touch ID prompt.
		const signed = await this.exec("/usr/bin/codesign", ["--force", "--sign", "-", bin], null, QUICK_TIMEOUT_MS);
		if (signed.code !== 0) {
			await this.remove();
			throw new TouchIdError(`Couldn't sign the Touch ID helper: ${signed.stderr.trim()}`, "sign-failed");
		}
		fs.chmodSync(bin, 0o700);
		return this.hashOfBinary();
	}

	/** Runs a helper command. If `expectedHash` is given, refuses to run a helper that has been changed. */
	async run(command: string, input: object | null, expectedHash: string | null, timeout = QUICK_TIMEOUT_MS): Promise<any> {
		if (!this.exists()) throw new TouchIdError("The Touch ID helper is missing on this Mac. Turn Touch ID off and on again.", "missing");
		if (expectedHash && this.hashOfBinary() !== expectedHash) {
			throw new TouchIdError("The Touch ID helper on this Mac was changed. Turn Touch ID off and on again.", "tampered");
		}
		const r = await this.exec(this.binPath(), [command], input ? JSON.stringify(input) : null, timeout);
		let out: any;
		try { out = JSON.parse(r.stdout); } catch { throw new TouchIdError(`The Touch ID helper failed: ${r.stderr.trim() || "no output"}`); }
		if (!out?.ok) throw new TouchIdError(out?.error ?? "The Touch ID helper failed.", out?.code ?? "error");
		return out;
	}

	async remove(): Promise<void> {
		const { fs } = node();
		try { fs.rmSync(this.dir(), { recursive: true, force: true }); } catch { /* ignore */ }
	}
}

/** The steps enrollTouchId reports through onStep (plus "save", which the caller does), in order. */
export const TOUCH_ID_SETUP_STEPS = [
	{ id: "tools", label: "Check for Apple's Xcode Command Line Tools" },
	{ id: "build", label: "Build the Touch ID helper on this Mac", hint: "Usually 10 to 60 seconds the first time." },
	{ id: "sign", label: "Sign the helper so macOS will run it" },
	{ id: "check", label: "Check that Touch ID and the Secure Enclave are available" },
	{ id: "key", label: "Create a Secure Enclave key and protect your vault key with it" },
	{ id: "save", label: "Save the protected key on this Mac" },
] as const;

/** The parts of TouchIdHelper the enroll/unlock flow needs (lets tests swap in a fake). */
export type TouchIdRunner = Pick<TouchIdHelper, "build" | "run" | "remove">;

const subtle = () => globalThis.crypto.subtle;

/** Builds the helper, creates the Secure Enclave key and wraps `raw` with it. Needs no fingerprint. */
export async function enrollTouchId(
	helper: TouchIdRunner, keyId: string, raw: Bytes, onStep?: (id: string) => void,
): Promise<TouchIdRecord> {
	const helperHash = await helper.build(onStep);
	try {
		onStep?.("check");
		const av = await helper.run("available", null, helperHash);
		if (!av.secureEnclave) throw new TouchIdError("This Mac has no Secure Enclave, so Touch ID unlock isn't possible.", "no-secure-enclave");
		if (!av.biometrics) throw new TouchIdError("Touch ID isn't set up on this Mac. Add a fingerprint in System Settings → Touch ID & Password first.", "unavailable");
		onStep?.("key");
		const created = await helper.run("create", null, helperHash);
		const sePublic = await subtle().importKey("raw", b64ToBytes(created.publicKey), { name: "ECDH", namedCurve: "P-256" }, false, []);
		const eph = (await subtle().generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])) as CryptoKeyPair;
		const shared = new Uint8Array(await subtle().deriveBits({ name: "ECDH", public: sePublic }, eph.privateKey, 256));
		const peer = new Uint8Array(await subtle().exportKey("raw", eph.publicKey));
		const salt = randomBytes(16);
		const kek = await kekFromSecret(shared, salt, HKDF_INFO);
		shared.fill(0);
		const wrapped = await wrapKey(kek, raw, aad(keyId));
		return {
			v: 2, keyId, handle: created.handle, peer: bytesToB64(peer), salt: bytesToB64(salt), wrapped,
			helperHash, helperVersion: HELPER_VERSION,
		};
	} catch (e) {
		await helper.remove();
		throw e;
	}
}

/** Asks for Touch ID and returns the raw vault key. Returns null if the user cancelled. */
export async function unlockWithTouchId(helper: TouchIdRunner, rec: TouchIdRecord, reason: string): Promise<Bytes | null> {
	let out: any;
	try {
		out = await helper.run("derive", { handle: rec.handle, peer: rec.peer, reason }, rec.helperHash, PROMPT_TIMEOUT_MS);
	} catch (e) {
		if (e instanceof TouchIdError && e.code === "cancelled") return null;
		throw e;
	}
	const shared = b64ToBytes(out.secret);
	const kek = await kekFromSecret(shared, b64ToBytes(rec.salt), HKDF_INFO);
	shared.fill(0);
	try {
		return await unwrapKey(kek, rec.wrapped, aad(rec.keyId));
	} catch {
		throw new TouchIdError("Touch ID data on this Mac doesn't match. Turn Touch ID off and on again.", "mismatch");
	}
}

export function isTouchIdRecord(x: any): x is TouchIdRecord {
	return !!x && x.v === 2 && typeof x.handle === "string" && typeof x.peer === "string" && typeof x.helperHash === "string";
}
