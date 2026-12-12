// The Touch ID progress window: shows each step, can't be closed while working, closes once finished.
import "./setup-dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { build } from "esbuild";
import path from "node:path";

const fakePath = path.resolve("test/fake-obsidian.mjs");
const out = await build({
	entryPoints: ["src/modals.ts"], bundle: true, format: "esm", write: false, platform: "node",
	plugins: [{ name: "fake-obsidian", setup(b) { b.onResolve({ filter: /^obsidian$/ }, () => ({ path: "file://" + fakePath, external: true })); } }],
});
const fake = await import("file://" + fakePath);
const M = await import("data:text/javascript;base64," + Buffer.from(out.outputFiles[0].text).toString("base64"));

const steps = [{ id: "a", label: "First" }, { id: "b", label: "Second", hint: "slow" }, { id: "c", label: "Third" }];
const icons = (m) => [...m.contentEl.querySelectorAll(".folder-lock-step-icon")].map((e) => e.textContent);

test("progress window marks steps and can't be closed until it finishes", () => {
	const m = new M.ProgressModal({}, "Setting up", "intro", steps);
	m.open();
	assert.deepEqual(icons(m), ["○", "○", "○"]);
	m.start("b");
	assert.deepEqual(icons(m), ["✓", "…", "○"]);
	m.close();
	assert.ok(fake.state.modals.includes(m), "close while working is ignored");
	m.finish("All done.");
	assert.deepEqual(icons(m), ["✓", "✓", "✓"]);
	assert.match(m.contentEl.textContent, /All done\./);
	const btn = [...m.contentEl.querySelectorAll("button")].find((b) => b.textContent === "Done");
	btn.onclick();
	assert.ok(!fake.state.modals.includes(m));
});

test("progress window shows a failure on the step that failed", () => {
	const m = new M.ProgressModal({}, "Setting up", "intro", steps);
	m.open();
	m.start("a");
	m.start("b");
	m.fail("Couldn't build.");
	assert.deepEqual(icons(m), ["✓", "✗", "○"]);
	assert.ok(m.contentEl.querySelector(".folder-lock-error"));
	m.close();
	assert.ok(!fake.state.modals.includes(m));
});
