import assert from "node:assert/strict";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { chromiumExecutable, renderPublicHtml } from "../src/render-document.ts";
import { MAX_STATIC_ASSET_REQUESTS } from "../src/static-assets.ts";

test("renders runtime CDN scripts, styles, and images without allowing fetch, frames, or non-static paths", {
	skip: chromiumExecutable() ? false : "Requires Chromium (CHROMIUM_BIN)",
	timeout: 15_000,
}, async () => {
	const url = new URL("http://8.8.8.8:8080/report");
	const requested: string[] = [];
	const scripts: Record<string, string> = {
		"/ui/app.js": `
			import { title } from './title.js';
			const cdn = 'https://cdn.example';
			const scriptUrl = cdn + '/ui/panel.js?v=2';
			const api = await Promise.all(['/other', scriptUrl].map(url => fetch(url).then(() => false, () => true)));
			function script(url) {
				const { promise, resolve } = Promise.withResolvers();
				const node = document.createElement('script');
				node.src = url;
				node.onload = () => resolve(true);
				node.onerror = () => resolve(false);
				document.head.append(node);
				return promise;
			}
			await script(scriptUrl);
			const rejected = await script(cdn + '/api/config');
			const frame = document.createElement('iframe');
			frame.src = cdn + '/ui/panel.js';
			document.body.append(frame);
			const style = document.createElement('link');
			const loaded = Promise.withResolvers();
			style.rel = 'stylesheet';
			style.href = 'https://styles.example/ui/panel.css?rev=2';
			style.onload = () => loaded.resolve('styles loaded');
			style.onerror = () => loaded.resolve('styles blocked');
			document.head.append(style);
			const stylesheet = await loaded.promise;
			const image = new Image();
			const decoded = Promise.withResolvers();
			image.onload = () => decoded.resolve(image.naturalWidth);
			image.onerror = () => decoded.resolve(0);
			image.src = cdn + '/public/icon.svg';
			const width = await decoded.promise;
			const app = document.querySelector('#app');
			app.replaceChildren();
			const report = document.createElement('p');
			report.textContent = title + ' ' + window.panel + ' ' + stylesheet + ' icon ' + width +
				(api.every(Boolean) && !rejected ? ' non-static requests blocked' : ' unexpected access');
			app.append(report);
			const form = document.createElement('form');
			form.setAttribute('aria-label', 'AI Chat');
			form.innerHTML = '<label for="chat">Question for the assistant</label>' +
				'<textarea id="chat">private draft</textarea>' +
				'<input type="file" aria-label="Attach document">' +
				'<button>Send to AI Chat</button>';
			app.append(form);
			const hidden = document.createElement('p');
			hidden.className = 'hidden';
			hidden.textContent = 'hidden evidence';
			document.body.append(hidden);
		`,
		"/ui/title.js": `export const title = 'Rendered report';`,
		"/ui/panel.js": "window.panel = 'CDN panel';",
	};
	const { evidence, mainReadable } = await renderPublicHtml({
		url,
		html: `<title>Not body evidence</title>
			<script type="module" src="/ui/app.js"></script>
			<nav><a href="https://other.example/private-link">AI Product</a></nav>
			<main id="app"><div><span>Loading…</span></div></main>`,
		contentSecurityPolicy: undefined,
		maxChars: 500,
		async loadAsset(assetUrl, kind) {
			requested.push(assetUrl.href);
			if (kind === "stylesheet") {
				assert.equal(assetUrl.href, "https://styles.example/ui/panel.css?rev=2");
				return { body: Buffer.from(".hidden { display: none }"), contentType: "text/css" };
			}
			if (kind === "image") {
				assert.equal(assetUrl.href, "https://cdn.example/public/icon.svg");
				return { body: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" width="2" height="1"><rect width="2" height="1"/></svg>'),
					contentType: "image/svg+xml" };
			}
			assert.ok(Object.hasOwn(scripts, assetUrl.pathname), assetUrl.href);
			return { body: Buffer.from(scripts[assetUrl.pathname]), contentType: "text/javascript" };
		},
	}, AbortSignal.timeout(12_000));
	assert.equal(mainReadable, true);
	assert.ok(evidence.some((entry) => entry.text === "Rendered report CDN panel styles loaded icon 2 non-static requests blocked"));
	const link = evidence.find((entry) => entry.kind === "link");
	assert.ok(link?.kind === "link" && link.scope === "external");
	assert.equal(link.region, "navigation");
	assert.equal(link.group, undefined);
	const message = evidence.find((entry) => entry.kind === "control" && entry.control === "text_input");
	assert.equal(message?.text, "Question for the assistant");
	assert.match(message?.group ?? "", /^G[1-9]\d*$/u);
	assert.equal(evidence.find((entry) => entry.text === "Attach document")?.group, message?.group);
	assert.doesNotMatch(JSON.stringify(evidence), /hidden evidence|private-link|private draft|Not body evidence|Loading/u);
	assert.deepEqual(requested.sort(), [
		`${url.origin}/ui/app.js`, `${url.origin}/ui/title.js`, "https://cdn.example/public/icon.svg", "https://cdn.example/ui/panel.js?v=2",
		"https://styles.example/ui/panel.css?rev=2",
	]);
});

test("keeps observing an idle shell until a delayed CDN module renders the main input", {
	skip: chromiumExecutable() ? false : "Requires Chromium (CHROMIUM_BIN)",
	timeout: 22_000,
}, async () => {
	const url = new URL("https://inventory.example/");
	// The gap must exceed Chromium's real idle period and the old four-second observation window.
	const deadline = AbortSignal.timeout(18_000);
	const { evidence, pending } = await renderPublicHtml({
		url,
		html: `<script>
			window.addEventListener("load", () => setTimeout(() => {
				const script = document.createElement("script");
				script.src = "https://cdn.example/composer.js";
				document.head.append(script);
			}, 5500));
		</script><main aria-busy="true">Loading…</main>`,
		contentSecurityPolicy: undefined,
		maxChars: 500,
		async loadAsset() {
			return {
				body: Buffer.from(`document.querySelector("main").innerHTML = '<textarea aria-label="Ask the AI assistant"></textarea>';`),
				contentType: "text/javascript",
			};
		},
	}, deadline);
	assert.ok(evidence.some((entry) => entry.kind === "control" && entry.control === "text_input" &&
		entry.text === "Ask the AI assistant" && entry.region === "main"));
	assert.equal(pending, true);
	assert.equal(deadline.aborted, false);
});

test("does not settle readable text while a script still has to mount the conversation input", {
	skip: chromiumExecutable() ? false : "Requires Chromium (CHROMIUM_BIN)",
	timeout: 15_000,
}, async (t) => {
	const now = Date.now.bind(Date);
	let offset = 0;
	t.mock.method(Date, "now", () => now() + offset);
	const { evidence } = await renderPublicHtml({
		url: new URL("https://inventory.example/"),
		html: '<main><p>Public assistant landing page</p></main><script src="/composer.js" defer></script>',
		contentSecurityPolicy: undefined,
		maxChars: 500,
		async loadAsset() {
			// Cross the old settle threshold without making the Chromium fixture wait 30 seconds.
			offset = 31_000;
			await delay(1_500);
			return {
				body: Buffer.from(`document.querySelector("main").innerHTML = '<textarea aria-label="Ask the AI assistant"></textarea>';`),
				contentType: "text/javascript",
			};
		},
	}, AbortSignal.timeout(12_000));
	assert.ok(evidence.some((entry) => entry.kind === "control" && entry.control === "text_input" &&
		entry.region === "main" && entry.text === "Ask the AI assistant"));
});

test("the task deadline preserves rendered evidence while the main shell is still loading", {
	skip: chromiumExecutable() ? false : "Requires Chromium (CHROMIUM_BIN)",
	timeout: 16_000,
}, async () => {
	// Abort a real Chromium observation: a mocked clock cannot exercise the browser shutdown race.
	const deadline = AbortSignal.timeout(12_000);
	const { evidence, mainReadable, pending } = await renderPublicHtml({
		url: new URL("https://inventory.example/"),
		html: '<script defer src="/nav.js"></script><nav></nav><main>Loading…</main>',
		contentSecurityPolicy: undefined,
		maxChars: 500,
		async loadAsset() {
			return {
				body: Buffer.from(`document.querySelector("nav").innerHTML = '<a href="/help">Public help</a>';`),
				contentType: "text/javascript",
			};
		},
	}, deadline);
	assert.equal(deadline.aborted, true);
	assert.equal(mainReadable, false);
	assert.equal(pending, true);
	assert.ok(evidence.some((entry) => entry.kind === "link" && entry.region === "navigation" && entry.text === "Public help"));
});

test("an empty shell reports when static requests reach the renderer limit", {
	skip: chromiumExecutable() ? false : "Requires Chromium (CHROMIUM_BIN)",
	timeout: 15_000,
}, async () => {
	const styles = Array.from({ length: MAX_STATIC_ASSET_REQUESTS + 1 }, (_, i) => `<link rel="stylesheet" href="/style/${i}.css">`).join("");
	let requested = 0;
	await assert.rejects(renderPublicHtml({
		url: new URL("https://inventory.example/"),
		html: `${styles}<main></main>`,
		contentSecurityPolicy: undefined,
		maxChars: 500,
		async loadAsset() {
			requested++;
			return { body: Buffer.from("main { min-height: 1rem }"), contentType: "text/css" };
		},
	}, AbortSignal.timeout(12_000)), /静态资源请求达到/u);
	assert.equal(requested, MAX_STATIC_ASSET_REQUESTS);
});

test("lets Chromium resolve a scoped import map across CDNs without prefetching unused aliases", {
	skip: chromiumExecutable() ? false : "Requires Chromium (CHROMIUM_BIN)",
	timeout: 15_000,
}, async () => {
	const url = new URL("https://inventory.example/");
	const { evidence } = await renderPublicHtml({
		url,
		html: `<script type="importmap">{"imports":{"app/":"https://static.example/unused/"},
			"scopes":{"https://shell.example/esm/":{"app/":"https://static.example/published/"}}}</script>
			<script type="module" src="https://shell.example/esm/app.js"></script><main>Loading…</main>`,
		contentSecurityPolicy: undefined,
		maxChars: 500,
		async loadAsset(asset) {
			const body = asset.href === "https://shell.example/esm/app.js" ? `
				import { label } from "app/chat.js";
				document.querySelector('main').innerHTML = '<textarea aria-label="' + label + '"></textarea>';
				` : "export const label = 'Ask the AI assistant';";
			assert.ok(asset.href === "https://shell.example/esm/app.js" || asset.href === "https://static.example/published/chat.js", asset.href);
			return { body: Buffer.from(body), contentType: "text/javascript", accessControlAllowOrigin: url.origin };
		},
	}, AbortSignal.timeout(12_000));
	assert.ok(evidence.some((entry) => entry.kind === "control" && entry.control === "text_input" && entry.text === "Ask the AI assistant"));
});

test("renders a site whose startup exceeds the previous 256-resource budget", {
	skip: chromiumExecutable() ? false : "Requires Chromium (CHROMIUM_BIN)",
	timeout: 15_000,
}, async () => {
	const imports = Array.from({ length: 256 }, (_, i) => `import "./chunk-${i}.js";`).join("\n");
	const entry = `${imports}
		document.querySelector("main").innerHTML = '<textarea aria-label="Ask the AI assistant"></textarea>';`;
	const { evidence, pending } = await renderPublicHtml({
		url: new URL("https://inventory.example/"),
		html: `<script type="module" src="https://cdn.example/assets/app.js"></script><main>Loading…</main>`,
		contentSecurityPolicy: undefined,
		maxChars: 500,
		async loadAsset(asset) {
			return {
				body: Buffer.from(asset.pathname.endsWith("/app.js") ? entry : "export {};"),
				contentType: "text/javascript",
				accessControlAllowOrigin: "https://inventory.example",
			};
		},
	}, AbortSignal.timeout(12_000));
	assert.equal(pending, false);
	assert.ok(evidence.some((entry) => entry.kind === "control" && entry.control === "text_input" &&
		entry.text === "Ask the AI assistant" && entry.region === "main"));
});

test("a refused navigation does not produce page evidence", {
	skip: chromiumExecutable() ? false : "Requires Chromium (CHROMIUM_BIN)",
	timeout: 15_000,
}, async () => {
	await assert.rejects(renderPublicHtml({
		url: new URL("https://inventory.example/report"),
		html: `<script>window.addEventListener("load", () => location.replace("/unapproved"))</script><main></main>`,
		contentSecurityPolicy: undefined,
		maxChars: 500,
		async loadAsset() { throw new Error("This page has no declared resources."); },
	}, AbortSignal.timeout(12_000)), /未取得正文/u);
});

test("an internal asset loader failure cannot become ordinary document unavailability", {
	skip: chromiumExecutable() ? false : "Requires Chromium (CHROMIUM_BIN)",
	timeout: 15_000,
}, async () => {
	const unexpected = new Error("Fixture asset loader failure");
	await assert.rejects(renderPublicHtml({
		url: new URL("https://inventory.example/report"),
		html: `<script src="/app.js"></script><main></main>`,
		contentSecurityPolicy: undefined,
		maxChars: 500,
		async loadAsset() { throw unexpected; },
	}, AbortSignal.timeout(12_000)), (error: unknown) => error === unexpected);
});
