import { JSDOM } from "jsdom";
const dom = new JSDOM("<!doctype html><html><head></head><body></body></html>");
for (const k of ["window", "document", "HTMLElement", "HTMLImageElement", "MutationObserver", "Node", "CSS"]) {
	globalThis[k] = k === "window" ? dom.window : dom.window[k];
}
globalThis.CSS ??= { escape: (s) => s.replace(/"/g, '\\"') };
if (!globalThis.CSS.escape) globalThis.CSS.escape = (s) => s.replace(/"/g, '\\"');
const P = dom.window.HTMLElement.prototype;
P.createEl = function (tag, o = {}) {
	const el = this.ownerDocument.createElement(tag);
	if (o.text) el.textContent = o.text;
	if (o.cls) el.className = o.cls;
	if (o.type) el.setAttribute("type", o.type);
	for (const [k, v] of Object.entries(o.attr ?? {})) el.setAttribute(k, v);
	this.appendChild(el);
	return el;
};
P.createDiv = function (o = {}) { return this.createEl("div", typeof o === "string" ? { cls: o } : o); };
P.createSpan = function (o = {}) { return this.createEl("span", o); };
P.empty = function () { this.replaceChildren(); };
P.setText = function (t) { this.textContent = t; };
P.addClass = function (...c) { this.classList.add(...c); };
P.setAttr = function (k, v) { this.setAttribute(k, v); };
dom.window.HTMLInputElement.prototype.focus = function () {};
