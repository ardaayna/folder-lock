// Touch ID enroll/unlock flow, with the macOS helper replaced by a fake that does the same ECDH math
// as the Secure Enclave helper (P-256, raw x-coordinate shared secret). The Swift helper itself can only
// be tested on a real Mac; see the README.
import "./setup-dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { build } from "esbuild";
import path from "node:path";
import { createECDH, randomBytes } from "node:crypto";

const fakePath = path.resolve("test/fake-obsidian.mjs");
const out = await build({
	entryPoints: ["src/touchid.ts"], bundle: true, format: "esm", write: false, platform: "node", loader: { ".swift": "text" },
	plugins: [{ name: "fake-obsidian", setup(b) { b.onResolve({ filter: /^obsidian$/ }, () => ({ path: "file://" + fakePath, external: true })); } }],
});
const T = await import("data:text/javascript;base64," + Buffer.from(out.outputFiles[0].text).toString("base64"));

function fakeHelper({ cancel = false, biometrics = true } = {}) {
	const calls = { removed: 0, derive: 0 };
	return {
		calls,
		async build(onStep) { for (const id of ["tools", "build", "sign"]) onStep?.(id); return "hash-1"; },
		async remove() { calls.removed++; },
		async run(cmd, input, expectedHash) {
			assert.equal(expectedHash, "hash-1", "every run must pass the helper's hash");
			if (cmd === "available") return { ok: true, biometrics, secureEnclave: true };
			if (cmd === "create") {
				const ec = createECDH("prime256v1");
				ec.generateKeys();
				return { ok: true, handle: ec.getPrivateKey().toString("base64"), publicKey: ec.getPublicKey().toString("base64") };
			}
			if (cmd === "derive") {
				calls.derive++;
				if (cancel) throw new T.TouchIdError("Touch ID was cancelled.", "cancelled");
				const ec = createECDH("prime256v1");
				ec.setPrivateKey(Buffer.from(input.handle, "base64"));
				return { ok: true, secret: ec.computeSecret(Buffer.from(input.peer, "base64")).toString("base64") };
			}
			throw new Error("unknown command " + cmd);
		},
	};
}

test("touch id: enroll then unlock returns the same vault key", async () => {
	const raw = new Uint8Array(randomBytes(32));
	const h = fakeHelper();
	const rec = await T.enrollTouchId(h, "key-1", raw);
	assert.ok(T.isTouchIdRecord(rec));
	assert.equal(h.calls.derive, 0, "turning it on must not need a fingerprint");
	const json = JSON.stringify(rec);
	assert.ok(!json.includes(Buffer.from(raw).toString("base64")), "record must not contain the raw key");
	const back = await T.unlockWithTouchId(h, rec, "test");
	assert.deepEqual(Buffer.from(back), Buffer.from(raw));
});

test("touch id: cancelling returns null, a different Secure Enclave key fails", async () => {
	const raw = new Uint8Array(randomBytes(32));
	const rec = await T.enrollTouchId(fakeHelper(), "key-1", raw);
	assert.equal(await T.unlockWithTouchId(fakeHelper({ cancel: true }), rec, "test"), null);
	const other = await T.enrollTouchId(fakeHelper(), "key-1", raw);
	await assert.rejects(T.unlockWithTouchId(fakeHelper(), { ...rec, handle: other.handle }, "test"), /doesn't match/);
	await assert.rejects(T.unlockWithTouchId(fakeHelper(), { ...rec, keyId: "key-2" }, "test"), /doesn't match/);
});

test("touch id: failed setup removes the helper", async () => {
	const h = fakeHelper({ biometrics: false });
	await assert.rejects(T.enrollTouchId(h, "key-1", new Uint8Array(32)), /isn't set up/);
	assert.equal(h.calls.removed, 1);
});

test("touch id: hidden outside macOS desktop", () => {
	assert.equal(T.touchIdSupported(), false);
});

test("setup reports its steps in the order the progress window lists them", async () => {
	const seen = [];
	await T.enrollTouchId(fakeHelper(), "k1", new Uint8Array(32).fill(7), (id) => seen.push(id));
	const listed = T.TOUCH_ID_SETUP_STEPS.map((s) => s.id).filter((id) => id !== "save");
	assert.deepEqual(seen, listed);
});
