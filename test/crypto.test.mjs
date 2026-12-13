import { test } from "node:test";
import assert from "node:assert/strict";
import { build } from "esbuild";

const out = await build({
	stdin: { contents: 'export * from "./src/crypto"; export * from "./src/keystore";', resolveDir: process.cwd(), loader: "ts" },
	bundle: true, format: "esm", write: false, platform: "neutral",
});
const m = await import("data:text/javascript;base64," + Buffer.from(out.outputFiles[0].text).toString("base64"));
const ITER = 1000; // fast for tests; real slots use 600k

test("password slot round trip and wrong password", async () => {
	const { ks, raw, recoveryKey } = await m.createKeystore("correct horse", ITER);
	const json = m.serializeKeystore(ks);
	assert.ok(!json.includes(m.bytesToB64(raw)), "raw key must not appear in keystore");
	const ks2 = m.parseKeystore(json);
	assert.deepEqual(await m.unlockWithPassword(ks2, "correct horse"), raw);
	assert.equal(await m.unlockWithPassword(ks2, "wrong"), null);
	assert.match(recoveryKey, /^RK-(\w{4}-){7}\w{4}$/);
	assert.deepEqual(await m.unlockWithRecovery(ks2, m.parseRecoveryKey(recoveryKey.toLowerCase())), raw);
	assert.equal(m.parseRecoveryKey("RK-nope"), null);
});

test("change password keeps the same vault key", async () => {
	const { ks, raw } = await m.createKeystore("old password", ITER);
	const ks2 = await m.changePassword(ks, raw, "new password");
	assert.equal(await m.unlockWithPassword(ks2, "old password"), null);
	assert.deepEqual(await m.unlockWithPassword(ks2, "new password"), raw);
});

test("passkey slot unwraps with the PRF output only", async () => {
	const { ks, raw } = await m.createKeystore("pw123456", ITER);
	const prf = m.randomBytes(32), salt = m.randomBytes(32);
	const slot = await m.makePasskeySlot(ks, raw, prf, salt, m.randomBytes(16), "obsidian.md", "test");
	assert.deepEqual(await m.unlockWithPasskeyOutput(ks, slot, prf), raw);
	assert.equal(await m.unlockWithPasskeyOutput(ks, slot, m.randomBytes(32)), null);
});

test("file envelope: round trip, tamper detection, key id check", async () => {
	const raw = m.randomBytes(32);
	const key = await m.importFileKey(raw);
	const env = await m.encryptText(key, "kid", "secret note ✓");
	assert.ok(m.isCipherText(env));
	assert.ok(!env.includes("secret"));
	assert.equal(await m.decryptText(key, "kid", env), "secret note ✓");
	assert.notEqual(env, await m.encryptText(key, "kid", "secret note ✓"), "random IV each time");
	// Flip a character well inside the base64 payload (the last characters can be padding bits the decoder ignores).
	const i = env.length - 12;
	const flipped = env.slice(0, i) + (env[i] === "A" ? "Q" : "A") + env.slice(i + 1);
	await assert.rejects(m.decryptText(key, "kid", flipped));
	await assert.rejects(m.decryptText(key, "other", env), m.WrongKeyError);
	const swappedHeader = env.replace("OFLK1:kid:", "OFLK1:kix:");
	await assert.rejects(m.decryptText(key, "kix", swappedHeader), "header is authenticated");
	const wrong = await m.importFileKey(m.randomBytes(32));
	await assert.rejects(m.decryptText(wrong, "kid", env));
});

test("binary round trip incl. large file", async () => {
	const key = await m.importFileKey(m.randomBytes(32));
	const big = new Uint8Array(3_000_001);
	for (let i = 0; i < big.length; i += 65536) globalThis.crypto.getRandomValues(big.subarray(i, i + 65536));
	const env = await m.encryptBytes(key, "k", big);
	assert.ok(m.isCipherBytes(m.textToBytes(env)));
	assert.deepEqual(await m.decryptBytes(key, "k", env), big);
});

test("real PBKDF2 cost (600k) stays under 2s here", async () => {
	const t = performance.now();
	await m.kekFromPassword("pw", m.randomBytes(16), 600_000);
	const ms = performance.now() - t;
	console.log(`PBKDF2 600k: ${ms.toFixed(0)} ms`);
	assert.ok(ms < 2000);
});
