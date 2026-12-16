import assert from "node:assert/strict";
import { Resolver } from "node:dns/promises";
import { once } from "node:events";
import { Agent as HttpAgent, type ClientRequestArgs, createServer, type RequestListener } from "node:http";
import { Agent as HttpsAgent, type RequestOptions } from "node:https";
import { createConnection, Socket } from "node:net";
import { test, type TestContext } from "node:test";
import { brotliCompressSync, deflateSync, gzipSync } from "node:zlib";
import { Check } from "typebox/value";
import { DestinationPolicyError, DocumentBodyReadError, DocumentReadError, HttpError } from "../src/contract.ts";
import { ObservationSchema } from "../src/entry-contract.ts";
import type { PageTransaction } from "../src/surface-contract.ts";
import { assembleEntryResult } from "../src/entry-result.ts";
import { approvedDocuments, authorizeDocument, htmlEvidence, isPublicIpv4, readPublicDocument } from "../src/public-document.ts";
import { chromiumExecutable } from "../src/render-document.ts";

test("authorizes one normalized public address, not related paths, ports or protocols", () => {
	const approved = approvedDocuments("8.8.8.8, http://8.8.8.8:8080/assistant https://inventory.example/ai");
	assert.equal(authorizeDocument(" 8.8.8.8 ", approved).href, "http://8.8.8.8/");
	assert.equal(authorizeDocument("http://8.8.8.8:80/", approved).href, "http://8.8.8.8/");
	assert.equal(authorizeDocument("http://8.8.8.8:8080/assistant", approved).href, "http://8.8.8.8:8080/assistant");
	assert.equal(authorizeDocument("https://INVENTORY.example:443/ai", approved).href, "https://inventory.example/ai");
	const explicitTls = "https://8.8.8.8:8443/assistant";
	assert.equal(authorizeDocument(explicitTls, approvedDocuments(explicitTls)).href, explicitTls);
	for (const url of ["https://8.8.8.8/", "http://8.8.8.8:8080/other", "http://8.8.8.8:8000/assistant", "https://inventory.example/other", "https://other.example/ai"]) {
		assert.throws(() => authorizeDocument(url, approved), { status: 403 }, url);
	}
	for (const url of [
		"127.0.0.1",
		"https://192.0.2.1/ai",
		"https://[2001:4860:4860::8888]/",
		"http://inventory.example/ai",
		"https://inventory.example:444/ai",
		"http://8.8.8.8:0/ai",
		"http://8.8.8.8:65536/ai",
		"http://8.8.8.8:/ai",
		"https://user:password@inventory.example/ai",
		"https://@inventory.example/ai",
		"https://inventory.example/ai?",
		"http://8.8.8.8/ai#",
		"http://8.8.8.8/ai?operation=read",
		"http://8.8.2056/",
		"http://134744072/",
		"http://0x08080808/",
		"http://010.010.010.010/",
		"http://%38.8.8.8/",
		"http://8.8.8.8./",
		"http://８.８.８.８/",
		"8.8.8.8/assistant",
	]) {
		assert.throws(() => authorizeDocument(url, approved), (err: unknown) => err instanceof HttpError && err.status === 400, url);
	}
});

test("document DNS results exclude non-public network destinations", () => {
	for (const address of ["127.0.0.1", "10.4.3.2", "169.254.169.254", "172.16.5.1", "192.168.0.5", "100.64.2.1", "192.0.2.1", "::1", "::ffff:127.0.0.1"]) {
		assert.equal(isPublicIpv4(address), false, address);
	}
	assert.equal(isPublicIpv4("8.8.8.8"), true);
});

function configureDoh(t: TestContext, url?: string): void {
	const previous = process.env.PI_ASSET_DOH_URL;
	if (url === undefined) delete process.env.PI_ASSET_DOH_URL;
	else process.env.PI_ASSET_DOH_URL = url;
	t.after(() => {
		if (previous === undefined) delete process.env.PI_ASSET_DOH_URL;
		else process.env.PI_ASSET_DOH_URL = previous;
	});
}

test("a private A result among public results denies the document before any connection", async (t) => {
	configureDoh(t);
	t.mock.method(Resolver.prototype, "resolve4", async () => ["8.8.8.8", "10.4.3.2"]);
	t.mock.method(HttpsAgent.prototype, "createConnection", () => assert.fail("Destination was not approved by DNS policy"));
	const target = "https://inventory.example/ai";
	const approved = approvedDocuments(target);
	await assert.rejects(readPublicDocument(authorizeDocument(target, approved)), DestinationPolicyError);
});

test("a configured HTTPS resolver cannot authorize a Fake-IP destination", async (t) => {
	configureDoh(t, "https://dns.example/resolve");
	t.mock.method(Resolver.prototype, "resolve4", async () => ["198.18.0.129"]);
	const requests: string[] = [];
	const server = createServer((req, res) => {
		requests.push(`${req.method} ${req.url}`);
		assert.equal(req.headers.accept, "application/dns-json");
		assert.equal(req.headers["accept-encoding"], "identity");
		res.writeHead(200, { "Content-Type": "application/json" })
			.end(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: "198.18.0.129" }] }));
	});
	server.listen(0, "127.0.0.1");
	await once(server, "listening");
	t.after(async () => {
		const closed = once(server, "close");
		server.close();
		await closed;
	});
	const listener = server.address();
	assert.ok(listener && typeof listener !== "string");
	t.mock.method(HttpsAgent.prototype, "createConnection", (options: RequestOptions) => {
		assert.equal(options.servername, "dns.example", "Fake-IP destination must not be connected");
		return createConnection({ host: "127.0.0.1", port: listener.port });
	});
	const target = "https://inventory.example/ai";
	const approved = approvedDocuments(target);
	await assert.rejects(readPublicDocument(authorizeDocument(target, approved)), DestinationPolicyError);
	assert.deepEqual(requests, ["GET /resolve?name=inventory.example&type=A"]);
});

test("a configured HTTPS resolver is skipped when local DNS returns public addresses", async (t) => {
	configureDoh(t, "https://dns.example/resolve");
	t.mock.method(Resolver.prototype, "resolve4", async () => ["8.8.8.8"]);
	await serveHttpFixture(t, (_req, res) => {
		res.writeHead(200, { "Content-Type": "text/html" }).end("<main>Public page</main>");
	}, (options) => {
		assert.equal(options.servername, "inventory.example");
		assert.ok(options.lookup);
		options.lookup("inventory.example", { family: 4 }, (error, address, family) => {
			assert.ifError(error);
			assert.equal(address, "8.8.8.8");
			assert.equal(family, 4);
		});
	});
	const target = "https://inventory.example/ai";
	const approved = approvedDocuments(target);
	const result = await readPublicDocument(authorizeDocument(target, approved));
	assert.equal(result.coverage, "checked");
	assert.deepEqual(result.evidence.map((entry) => entry.text), ["Public page"]);
});

test("unavailable DNS is distinct from policy denial and does not mask internal failures", async (t) => {
	configureDoh(t);
	const unexpected = new Error("Internal resolver failure");
	const resolver = t.mock.method(Resolver.prototype, "resolve4", async () => { throw unexpected; });
	resolver.mock.mockImplementationOnce(async () => []);
	const approved = approvedDocuments("https://inventory.example/");
	const target = authorizeDocument("https://inventory.example/", approved);
	await assert.rejects(readPublicDocument(target), (error: unknown) => error instanceof DocumentReadError && !(error instanceof DestinationPolicyError));
	await assert.rejects(readPublicDocument(target), (error: unknown) => error === unexpected);
});

test("HTTPS pins verified A results without disabling TLS or falling back to HTTP", async (t) => {
	configureDoh(t);
	t.mock.method(Resolver.prototype, "resolve4", async () => ["8.8.8.8"]);
	t.mock.method(HttpAgent.prototype, "createConnection", () => assert.fail("An HTTPS failure must not fall back to HTTP"));
	t.mock.method(HttpsAgent.prototype, "createConnection", (options: RequestOptions) => {
		assert.equal(options.servername, "inventory.example");
		assert.equal(options.rejectUnauthorized, true);
		assert.ok(options.lookup);
		options.lookup("inventory.example", { family: 4 }, (error, address, family) => {
			assert.ifError(error);
			assert.equal(address, "8.8.8.8");
			assert.equal(family, 4);
		});
		const socket = new Socket();
		setImmediate(() => socket.destroy(new Error("Fixture TLS failure")));
		return socket;
	});
	const target = "https://inventory.example/ai";
	const approved = approvedDocuments(target);
	await assert.rejects(readPublicDocument(authorizeDocument(target, approved)), /HTTPS 请求失败/u);
});

test("HTTP reads the approved path and refuses unsupported redirects", async (t) => {
	const pages: Record<string, string> = {
		"/ai": "<main><p>Public entry inventory</p></main>",
		"/partial": "<nav><a href='/ai'>AI Assistant</a></nav><main id='app'><div>Loading...</div></main>",
		"/truncated": `<main><button>Open AI Assistant</button><p>${"x".repeat(512 * 1024)}</p></main>`,
		"/login": "<nav><a href='/'>Home</a></nav><main><h1>Sign in</h1><form><label>Password <input type='password'></label><button>Sign in</button></form></main>",
		"/empty": "<title>Not public body evidence</title><main></main>",
	};
	const requests: string[] = [];
	await serveHttpFixture(t, (req, res) => {
		requests.push(`${req.method} ${req.headers.host}${req.url}`);
		if (req.url === "/redirect") {
			res.writeHead(303, { Location: "/unapproved" }).end();
			return;
		}
		if (req.url === "/redirect-login") {
			res.writeHead(302, { Location: "/login" }).end();
			return;
		}
		res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
		res.end(pages[req.url ?? ""]);
	});
	t.mock.method(Resolver.prototype, "resolve4", () => assert.fail("A canonical IPv4 literal should not require DNS"));
	const paths = ["/ai", "/partial", "/truncated", "/login", "/empty", "/redirect", "/redirect-login"];
	const read = fixtureReader(paths);
	const checked = await read("/ai");
	assert.equal(checked.coverage, "checked");
	assert.equal(checked.method, "static");
	assert.equal(checked.evidence[0]?.text, "Public entry inventory");
	const partial = await read("/partial");
	assert.equal(partial.coverage, "partial");
	assert.ok(partial.evidence.some((entry) => entry.kind === "link" && entry.text === "AI Assistant"));
	const truncated = await read("/truncated");
	assert.equal(truncated.coverage, "partial");
	assert.match(truncated.note, /截断/u);
	assert.ok(truncated.evidence.some((entry) => entry.kind === "control" && entry.text === "Open AI Assistant"));
	await assert.rejects(read("/login"), /只显示登录界面/u);
	await assert.rejects(read("/empty"), DocumentReadError);
	await assert.rejects(read("/redirect"), /HTTP 303/u);
	await assert.rejects(read("/redirect-login"), (error: unknown) => error instanceof DocumentReadError &&
		error.message.includes(`第 2 跳（${FIXTURE_ORIGIN}/login）`) && error.message.includes("只显示登录界面"));
	assert.deepEqual(requests, [...paths, "/login"].map((path) => `GET 8.8.8.8:8080${path}`));
});

test("follows relative and cross-origin 301, 302, 307, and 308 with GET and attributes evidence to the final page", async (t) => {
	configureDoh(t);
	const dns: Record<string, string | undefined> = { "inventory.example": "8.8.8.8", "assistant.example": "1.1.1.1" };
	const hosts: string[] = [];
	t.mock.method(Resolver.prototype, "resolve4", async (host: string) => {
		hosts.push(host);
		const address = dns[host];
		assert.ok(address, host);
		return [address];
	});
	const initial = "https://inventory.example/path/start";
	const final = "https://assistant.example/entry/";
	const downgrade = "https://assistant.example/downgrade";
	const requests: string[] = [];
	await serveHttpFixture(t, (req, res) => {
		requests.push(`${req.method} ${req.headers.host}${req.url}`);
		switch (req.url) {
			case "/path/start":
				res.writeHead(302, { Location: "next", "Content-Type": "application/octet-stream", "Content-Encoding": "unsupported" })
					.end("<main>Not evidence from the redirect body</main>");
				break;
			case "/path/next":
				res.writeHead(307, { Location: "https://assistant.example/moved" }).end();
				break;
			case "/moved":
				res.writeHead(308, { Location: "//assistant.example/canonical" }).end();
				break;
			case "/canonical":
				res.writeHead(301, { Location: "/entry/" }).end();
				break;
			case "/entry/":
				res.writeHead(200, { "Content-Type": "text/html" })
					.end('<main><p>Public assistant entry</p><a href="https://assistant.example/help">AI help</a></main>');
				break;
			case "/downgrade":
				res.writeHead(307, { Location: `${FIXTURE_ORIGIN}/plain` }).end();
				break;
			default:
				res.writeHead(404).end();
		}
	}, (options) => {
		const host = options.servername;
		assert.ok(host && dns[host]);
		assert.equal(options.rejectUnauthorized, true);
		assert.ok(options.lookup);
		options.lookup(host, { family: 4 }, (error, address, family) => {
			assert.ifError(error);
			assert.equal(address, dns[host]);
			assert.equal(family, 4);
		});
	});
	const approved = approvedDocuments(`${initial} ${downgrade}`);
	const result = await readPublicDocument(authorizeDocument(initial, approved));
	assert.equal(result.coverage, "checked");
	assert.equal(result.sourceUrl, final);
	assert.match(result.note, /4 次 HTTP 跳转/u);
	assert.ok(result.evidence.some((entry) => entry.text.includes("Public assistant entry")));
	assert.ok(!result.evidence.some((entry) => entry.text.includes("Not evidence")));
	const link = result.evidence.find((entry) => entry.kind === "link" && entry.text === "AI help");
	assert.equal(link?.kind === "link" && link.scope, "same_origin");
	await assert.rejects(readPublicDocument(authorizeDocument(downgrade, approved)), /HTTP 307.*HTTPS 降级到 HTTP/u);
	assert.deepEqual(hosts, [
		"inventory.example", "inventory.example", "assistant.example", "assistant.example", "assistant.example", "assistant.example",
	]);
	assert.deepEqual(requests, [
		"GET inventory.example/path/start", "GET inventory.example/path/next", "GET assistant.example/moved",
		"GET assistant.example/canonical", "GET assistant.example/entry/", "GET assistant.example/downgrade",
	]);
});

test("a public 302 is not followed into a hostname with any non-public address", async (t) => {
	configureDoh(t);
	t.mock.method(Resolver.prototype, "resolve4", async (hostname: string) => {
		assert.equal(hostname, "assistant.example");
		return ["1.1.1.1", "10.0.0.1"];
	});
	await serveHttpFixture(t, (_req, res) => {
		res.writeHead(302, { Location: "https://assistant.example/entry" }).end();
	});
	await assert.rejects(fixtureReader(["/start"])("/start"), (error: unknown) => error instanceof DestinationPolicyError &&
		error.message.includes("第 2 跳（https://assistant.example/entry）") && error.message.includes("非公网"));
});

test("stops redirects with bad headers, unsafe destinations, cycles or too many hops across status codes", async (t) => {
	const malformed = new Map<string, string | string[] | undefined>([
		["/missing", undefined],
		["/duplicate", ["/next", "/loop"]],
		["/query", "/next?q=value"],
		["/disguised", "http://0x08080808:8080/next"],
		["/credentials", "http://secret@8.8.8.8:8080/next"],
		["/private", "http://10.0.0.1:8080/next"],
		["/loopback", "http://127.0.0.1:8080/next"],
	]);
	const steps = Array.from({ length: 7 }, (_, i) => `/step/${i}`);
	const requests: string[] = [];
	await serveHttpFixture(t, (req, res) => {
		const path = req.url ?? "";
		requests.push(path);
		const step = steps.indexOf(path);
		const location = malformed.has(path) ? malformed.get(path)
			: path === "/loop" ? "/back"
			: path === "/back" ? "/loop"
			: steps[step + 1];
		if (location !== undefined) res.setHeader("Location", location);
		res.writeHead(path === "/duplicate" || step % 2 === 1 ? 308 : 302).end();
	});
	const read = fixtureReader([...malformed.keys(), "/loop", steps[0]]);
	await assert.rejects(read("/missing"), /HTTP 302.*没有唯一有效的 Location/u);
	await assert.rejects(read("/duplicate"), /HTTP 308.*没有唯一有效的 Location/u);
	for (const path of ["/query", "/disguised", "/credentials", "/private", "/loopback"]) {
		await assert.rejects(read(path), (error: unknown) => error instanceof DocumentReadError &&
			error.message.includes("Location 不符合地址规则") && !error.message.includes("secret"));
	}
	await assert.rejects(read("/loop"), /跳转循环/u);
	await assert.rejects(read(steps[0]), /跳转超过 5 次/u);
	assert.deepEqual(requests, [...malformed.keys(), "/loop", "/back", ...steps.slice(0, 6)]);
});

test("captures bounded, redacted main-page transactions without reading arbitrary headers or bodies", async (t) => {
	const start = `${FIXTURE_ORIGIN}/session/private-entry`;
	await serveHttpFixture(t, (req, res) => {
		if (req.url === "/session/private-entry") {
			res.writeHead(302, { Location: "/agent", "Content-Type": "text/html" }).end();
		} else if (req.url === "/agent") {
			res.writeHead(200, {
				"Content-Type": "text/html; charset=utf-8", Server: "nginx/2.0.1", "Set-Cookie": "private=secret",
			}).end("<main>Public assistant</main>");
		} else res.writeHead(404).end();
	});
	const transactions: PageTransaction[] = [];
	const result = await readPublicDocument(authorizeDocument(start, approvedDocuments(start)), undefined, transactions);
	assert.equal(result.coverage, "checked");
	assert.deepEqual(transactions.map(({ hop, path, outcome }) => [
		hop, path, outcome.kind, outcome.kind === "received" ? outcome.status : null,
	]), [[1, "/session/{已脱敏}", "received", 302], [2, "/agent", "received", 200]]);
	const redirect = transactions[0].outcome;
	assert.ok(redirect.kind === "received");
	assert.equal(redirect.body, "not_captured");
	assert.ok(redirect.headers.includes("Location"));
	const final = transactions[1].outcome;
	assert.ok(final.kind === "received");
	assert.equal(final.serverVersion, "2.0.1");
	assert.equal(final.contentType, "text/html");
	assert.equal(final.body, "omitted");
	assert.ok(final.headers.includes("Server"));
	assert.ok(!JSON.stringify(final.headers).includes("Set-Cookie"));
	assert.doesNotMatch(JSON.stringify(transactions), /private-entry|private=secret|Public assistant/u);
	assert.equal(Check(ObservationSchema, { kind: "observed", url: start, ...result, transactions }), true);
});

test("records an unanswered main-page attempt without inventing an HTTP response", async (t) => {
	configureDoh(t);
	t.mock.method(Resolver.prototype, "resolve4", async () => ["8.8.8.8"]);
	t.mock.method(HttpsAgent.prototype, "createConnection", () => {
		const socket = new Socket();
		setImmediate(() => socket.destroy(new Error("Fixture TLS failure")));
		return socket;
	});
	const target = "https://inventory.example/";
	const transactions: PageTransaction[] = [];
	await assert.rejects(readPublicDocument(authorizeDocument(target, approvedDocuments(target)), undefined, transactions),
		/HTTPS 请求失败/u);
	assert.equal(transactions.length, 1);
	assert.equal(transactions[0].path, "/");
	assert.deepEqual(transactions[0].outcome, { kind: "unanswered" });
	assert.equal(Check(ObservationSchema, { kind: "unavailable", url: target, reason: "读取失败。", transactions }), true);
});

test("a final 304, 403, 404 or 500 reports the stopping address and reason without retries", async (t) => {
	const cases = [
		[304, /没有可用的缓存正文/u],
		[403, /目标服务器拒绝访问/u],
		[404, /核对网址/u],
		[500, /稍后重试/u],
	] as const;
	const requests: (string | undefined)[] = [];
	await serveHttpFixture(t, (req, res) => {
		requests.push(req.url);
		const path = req.url ?? "";
		if (path.startsWith("/start/")) {
			res.writeHead(302, { Location: `/stop/${path.slice("/start/".length)}` }).end();
		} else if (path.startsWith("/stop/")) {
			res.writeHead(Number(path.slice("/stop/".length)), { Location: "/not-fetched", "Content-Type": "text/html" })
				.end("<main>Not evidence from the error body</main>");
		} else {
			res.writeHead(404).end();
		}
	});
	const read = fixtureReader(cases.map(([status]) => `/start/${status}`));
	for (const [status, reason] of cases) {
		await assert.rejects(read(`/start/${status}`), (error: unknown) => {
			assert.ok(error instanceof DocumentReadError && !(error instanceof DestinationPolicyError));
			assert.ok(error.message.includes(`第 2 跳（${FIXTURE_ORIGIN}/stop/${status}）`));
			assert.ok(error.message.includes(`HTTP ${status}`));
			assert.match(error.message, reason);
			return true;
		});
	}
	assert.deepEqual(requests, cases.flatMap(([status]) => [`/start/${status}`, `/stop/${status}`]));
});

test("reads gzip, Brotli and deflate and recognizes HTML behind a generic content type", async (t) => {
	const fixtures: Record<string, FixturePage> = {
		"/gzip": { type: "text/html; charset=utf-8", encoding: "GZip", body: gzipSync("<main>Gzip assistant</main>") },
		"/br": { type: "application/xhtml+xml", encoding: "br", body: brotliCompressSync("<html><body><main>Brotli assistant</main></body></html>") },
		"/deflate": { type: "application/octet-stream", encoding: "deflate", body: deflateSync("<!doctype html><html><body><main>Deflate assistant</main></body></html>") },
		"/untyped": { body: "\uFEFF  <html><body><main>Untyped assistant</main></body></html>" },
	};
	await servePages(t, fixtures);
	const read = fixtureReader(Object.keys(fixtures));
	for (const [path, text] of [["/gzip", "Gzip assistant"], ["/br", "Brotli assistant"], ["/deflate", "Deflate assistant"], ["/untyped", "Untyped assistant"]] as const) {
		const result = await read(path);
		assert.equal(result.coverage, "checked");
		assert.deepEqual(result.evidence.map((item) => item.text), [text]);
	}
});

test("caps both wire bytes and inflated bytes and diagnoses unsupported or corrupt responses", async (t) => {
	const limit = 512 * 1024;
	const fixtures: Record<string, FixturePage> = {
		"/expanded": { type: "text/html", encoding: "gzip", body: gzipSync(`<main><button>AI assistant</button><p>${"a".repeat(limit * 2)}</p></main>`) },
		"/wire-limit": { type: "text/html", encoding: "gzip", body: gzipSync("a".repeat(limit - 1), { level: 0 }) },
		"/corrupt": { type: "text/html", encoding: "br", body: "not Brotli" },
		"/stacked": { type: "text/html", encoding: "gzip, br", body: "" },
		"/binary": { type: "application/octet-stream", body: Buffer.from([0, 1, 2, 3]) },
		"/json": { type: "application/json", body: '{"message":"not a page"}' },
	};
	await servePages(t, fixtures);
	const read = fixtureReader(Object.keys(fixtures));
	const result = await read("/expanded");
	assert.equal(result.coverage, "partial");
	assert.match(result.note, /长度限制而截断/u);
	assert.ok(result.evidence.some((item) => item.kind === "control" && item.text === "AI assistant"));
	await assert.rejects(read("/wire-limit"), /主页面的压缩响应超出读取大小限制/u);
	await assert.rejects(read("/corrupt"), (error: unknown) => {
		assert.ok(error instanceof DocumentBodyReadError);
		assert.match(error.message, /主页面读取或解压失败（br）/u);
		assert.equal(error.diagnostic.encoding, "br");
		assert.equal(error.diagnostic.complete, true);
		assert.equal(error.diagnostic.wireBytes, Buffer.byteLength("not Brotli"));
		assert.doesNotMatch(error.diagnostic.code, /^(?:ECONNRESET|ERR_STREAM_PREMATURE_CLOSE)$/u);
		assert.ok(error.diagnostic.message);
		return true;
	});
	await assert.rejects(read("/stacked"), /主页面的 Content-Encoding 不受支持：gzip, br/u);
	await assert.rejects(read("/binary"), /正文没有明确的 HTML 起始标记/u);
	await assert.rejects(read("/json"), /主页面的 Content-Type 不受支持：application\/json/u);
});

test("a stalled Brotli body retries the same document once with gzip", { timeout: 5_000 }, async (t) => {
	shortenRequestIdle(t);
	const encodings: string[] = [];
	const html = "<main><p>Public assistant page recovered after fallback</p></main>";
	await serveHttpFixture(t, (req, res) => {
		assert.equal(req.url, "/chat");
		const encoding = req.headers["accept-encoding"] ?? "";
		encodings.push(encoding);
		if (/\bbr\b/u.test(encoding)) {
			res.writeHead(200, { "Content-Type": "text/html", "Content-Encoding": "br" })
				.write(brotliCompressSync(html).subarray(0, 1));
			return;
		}
		res.writeHead(200, { "Content-Type": "text/html", "Content-Encoding": "gzip" }).end(gzipSync(html));
	});
	const url = `${FIXTURE_ORIGIN}/chat`;
	const result = await readPublicDocument(authorizeDocument(url, approvedDocuments(url)), t.signal);
	assert.equal(result.coverage, "checked");
	assert.ok(result.evidence.some(({ text }) => text === "Public assistant page recovered after fallback"));
	assert.equal(encodings.length, 2);
	assert.match(encodings[0], /\bbr\b/u);
	assert.match(encodings[1], /\bgzip\b/u);
	assert.doesNotMatch(encodings[1], /\bbr\b/u);
});

test("a truncated HTTP response preserves the transport error and the received byte count", async (t) => {
	const body = brotliCompressSync("<main>Public assistant</main>");
	await serveHttpFixture(t, (_req, res) => {
		res.writeHead(200, {
			Connection: "close",
			"Content-Type": "text/html",
			"Content-Encoding": "br",
			"Content-Length": body.length,
		}).end(body.subarray(0, -1));
	});
	await assert.rejects(fixtureReader(["/cut"])("/cut"), (error: unknown) => {
		assert.ok(error instanceof DocumentBodyReadError);
		assert.match(error.diagnostic.code, /^(?:ECONNRESET|ERR_STREAM_PREMATURE_CLOSE)$/u);
		assert.equal(error.diagnostic.complete, false);
		assert.equal(error.diagnostic.wireBytes, body.length - 1);
		assert.equal(error.diagnostic.contentLength, String(body.length));
		return true;
	});
});

test("renders relative assets from a compressed page above 512 KiB without following asset redirects", {
	skip: chromiumExecutable() ? false : "Requires Chromium (CHROMIUM_BIN)",
	timeout: 15_000,
}, async (t) => {
	shortenRequestIdle(t);
	const requests: (string | undefined)[] = [];
	let scriptAttempts = 0;
	await serveHttpFixture(t, (req, res) => {
		requests.push(req.url);
		switch (req.url) {
			case "/":
				res.writeHead(301, { Location: "/app/" }).end();
				break;
			case "/app/":
				res.writeHead(200, { "Content-Type": "text/html", "Content-Encoding": "gzip" })
					.end(gzipSync(`<!--${" ".repeat(512 * 1024)}--><link rel="stylesheet" href="ui.css"><script defer src="ui.js"></script><script defer src="redirect.js"></script><script defer src="temporary.js"></script><main>Loading...</main>`));
				break;
			case "/app/ui.js":
				if (++scriptAttempts === 1) {
					res.writeHead(200, { "Content-Type": "application/x-javascript" }).write("void 0;");
					break;
				}
				res.writeHead(200, { "Content-Type": "application/x-javascript", "Content-Encoding": "gzip" })
					.end(gzipSync(`document.querySelector("main").innerHTML = '<button>Open AI Assistant</button><p class="hidden">Hidden block</p>';`));
				break;
			case "/app/ui.css":
				res.writeHead(200, { "Content-Type": "text/css", "Content-Encoding": "br" })
					.end(brotliCompressSync(".hidden { display: none }"));
				break;
			case "/app/redirect.js":
				res.writeHead(301, { Location: "/app/no-run.js" }).end();
				break;
			case "/app/temporary.js":
				res.writeHead(302, { Location: "/app/no-run.js" }).end();
				break;
			default:
				res.writeHead(404).end();
		}
	});
	const result = await fixtureReader(["/"])("/");
	assert.equal(result.method, "rendered");
	assert.equal(result.sourceUrl, `${FIXTURE_ORIGIN}/app/`);
	assert.equal(result.coverage, "partial");
	assert.ok(result.evidence.some((item) => item.kind === "control" && item.text === "Open AI Assistant"));
	assert.ok(!result.evidence.some((item) => item.text.includes("Hidden block")));
	assert.deepEqual(requests.slice(0, 2), ["/", "/app/"]);
	assert.deepEqual(requests.slice(2).sort(), ["/app/redirect.js", "/app/temporary.js", "/app/ui.css", "/app/ui.js", "/app/ui.js"]);
});

test("a pending image does not delay a partial result when startup calls a blocked API", {
	skip: chromiumExecutable() ? false : "Requires Chromium (CHROMIUM_BIN)",
	timeout: 12_000,
}, async (t) => {
	let imageRequested = false;
	await serveHttpFixture(t, (req, res) => {
		if (req.url === "/pending.png") {
			imageRequested = true;
			res.writeHead(200, { "Content-Type": "image/png" }).flushHeaders();
			return;
		}
		assert.equal(req.url, "/");
		res.writeHead(200, { "Content-Type": "text/html" }).end(`<img src="/pending.png"><main><p>Loading…</p></main><script>
			fetch('/bootstrap').catch(() => { document.querySelector('p').textContent = 'Public assistant landing page'; });
		</script>`);
	});
	const url = `${FIXTURE_ORIGIN}/`;
	const result = await readPublicDocument(authorizeDocument(url, approvedDocuments(url)), t.signal);
	assert.ok(imageRequested);
	assert.equal(result.method, "rendered");
	assert.ok(result.evidence.some(({ text }) => text === "Public assistant landing page"));
	assert.equal(result.coverage, "partial");
	assert.match(result.note, /接口请求被拦截/u);
	const report = assembleEntryResult(result.sourceUrl, { kind: "observed", url: result.sourceUrl, ...result }, { findings: [] });
	assert.equal(report.row[1], "待确认");
});

test("the page's main conversation laid out in a footer supports a T1 finding", {
	skip: chromiumExecutable() ? false : "Requires Chromium (CHROMIUM_BIN)",
	timeout: 15_000,
}, async (t) => {
	await servePages(t, {
		"/": {
			type: "text/html",
			body: `<style>
				main { min-height: 80vh }
				.overlaid { position: fixed; inset: 32vh 0 auto }
				#composer { width: 70%; margin-inline: auto }
				#side { position: absolute; right: 0; width: 18% }
			</style>
			<script defer src="/layout.js"></script>
			<main><h1>Ask Atlas</h1><p>Atlas is an AI assistant that can answer questions.</p></main>
			<footer>
				<form id="composer">
					<textarea aria-label="Chat with Atlas"></textarea>
					<input type="file" aria-label="Attach to conversation">
				</form>
				<form id="side"><textarea aria-label="Chat with a guide"></textarea></form>
				<dialog open aria-label="AI Customer Support">
					<form><textarea aria-label="Chat with support"></textarea></form>
				</dialog>
				<form><input type="email" aria-label="Newsletter email"></form>
				<a href="/privacy">Privacy policy</a>
			</footer>`,
		},
		"/layout.js": { type: "text/javascript", body: `document.querySelector("footer").classList.add("overlaid");` },
	});
	const result = await fixtureReader(["/"])("/");
	assert.equal(result.method, "rendered");
	const find = (name: string) => result.evidence.find((entry) => entry.text === name);
	const composer = find("Chat with Atlas");
	assert.ok(composer?.kind === "control" && composer.control === "text_input");
	assert.equal(composer.region, "main");
	assert.ok(composer.group && composer.group === find("Attach to conversation")?.group);
	assert.equal(find("Chat with a guide")?.region, "other");
	assert.equal(find("Chat with support")?.region, "customer_service");
	assert.equal(find("Newsletter email")?.region, "other");
	assert.equal(find("Privacy policy")?.region, "other");

	const report = assembleEntryResult(result.sourceUrl, { kind: "observed", url: result.sourceUrl, ...result }, {
		findings: [{ type: "T1", kind: "explicit", evidenceIds: [composer.id], reason: "The page's primary form is an AI chat." }],
	});
	assert.equal(report.verdict, "found");
	assert.deepEqual(report.attackSurface.surfaces.map(({ category }) => category), ["对话与记忆", "文件与执行隔离"]);
});

test("runtime assets from unfamiliar CDNs use their own DNS pins and an anonymous bounded transport", {
	skip: chromiumExecutable() ? false : "Requires Chromium (CHROMIUM_BIN)",
	timeout: 15_000,
}, async (t) => {
	configureDoh(t);
	const target = "https://inventory.example/";
	const origin = new URL(target).origin;
	const cdn = "https://cdn.example";
	const styles = "https://styles.example";
	const dns: Record<string, string | undefined> = {
		"inventory.example": "9.9.9.9", "cdn.example": "1.1.1.1", "styles.example": "1.0.0.1",
	};
	const lookups: string[] = [];
	t.mock.method(Resolver.prototype, "resolve4", async (host: string) => {
		lookups.push(host);
		const address = dns[host];
		assert.ok(address, host);
		return [address];
	});
	const html = `<script type="module" src="${cdn}/app.js"></script>
		<script src="https://127.0.0.1/blocked.js"></script><main>Loading...</main>`;
	const chunks = Array.from({ length: 24 }, (_, i) => `chunk-${i}.js`);
	const assets: Record<string, FixturePage> = {
		"cdn.example/app.js": { type: "text/javascript", body: `
			const entry = new URL('entry.js?v=2', import.meta.url);
			const { label } = await import(entry.href);
			const applied = Promise.withResolvers();
			const style = document.createElement('link');
			style.rel = 'stylesheet';
			style.crossOrigin = 'anonymous';
			style.href = '${styles}/app.css';
			style.onload = applied.resolve;
			style.onerror = applied.reject;
			document.head.append(style);
			await applied.promise;
			const refused = await Promise.all(['/api', entry.href].map(async (target) => {
				try { await fetch(target); return false; } catch { return true; }
			}));
			const main = document.querySelector('main');
			main.innerHTML = '<form><textarea aria-label="' + label + '"></textarea></form><p class="hidden">Hidden block</p>';
			const report = document.createElement('p');
			report.textContent = refused.every(Boolean) ? 'API requests blocked' : 'Unexpected API access';
			main.append(report);
		` },
		"cdn.example/entry.js?v=2": { type: "text/javascript", body: `
			${chunks.map((chunk) => `import './${chunk}';`).join("\n")}
			export const label = 'Ask the AI assistant';` },
		"styles.example/app.css": { type: "text/css", body: ".hidden { display: none }" },
	};
	// Startup spans more decoded data than the previous 16 MiB limit.
	const chunkBody = gzipSync(`/*${" ".repeat(768 * 1024)}*/ export {};`);
	for (const chunk of chunks) assets[`cdn.example/${chunk}`] = { type: "text/javascript", encoding: "gzip", body: chunkBody };
	const cdnConnections = new Set<Socket>();
	const { promise: firstWave, resolve: releaseFirstWave } = Promise.withResolvers<void>();
	let chunkRequests = 0;
	const requests: string[] = [];
	const fixture = await serveHttpFixture(t, (req, res) => {
		requests.push(`${req.headers.host}${req.url}`);
		assert.equal(req.method, "GET");
		assert.equal(req.headers.cookie, undefined);
		assert.equal(req.headers.authorization, undefined);
		if (req.url === "/" && req.headers.host === "inventory.example") {
			res.writeHead(200, { "Content-Type": "text/html", "Set-Cookie": "fixture=private; Secure" }).end(html);
			return;
		}
		const asset = assets[`${req.headers.host}${req.url}`];
		if (asset) {
			cdnConnections.add(req.socket);
			if (cdnConnections.size > 32) {
				res.destroy();
				return;
			}
			assert.equal(req.headers.origin, origin);
			if (asset.encoding) res.setHeader("Content-Encoding", asset.encoding);
			res.writeHead(200, {
				"Content-Type": asset.type ?? "",
				"Access-Control-Allow-Origin": origin,
				"Set-Cookie": "fixture=private; Secure",
			});
			if (req.url?.startsWith("/chunk-")) {
				// Fill the first CDN's eight connections before a different CDN is needed for CSS.
				if (++chunkRequests === 8) releaseFirstWave();
				void firstWave.then(() => res.end(asset.body));
			} else res.end(asset.body);
		} else {
			res.writeHead(404).end();
		}
	}, (options) => {
		const host = options.servername;
		assert.ok(host && dns[host]);
		assert.equal(options.rejectUnauthorized, true);
		assert.ok(options.lookup);
		options.lookup(host, { family: 4 }, (error, address) => {
			assert.ifError(error);
			assert.equal(address, dns[host]);
		});
	});
	// The next CDN must not have to wait for the first CDN to close connections.
	fixture.keepAliveTimeout = 60_000;

	const result = await readPublicDocument(authorizeDocument(target, approvedDocuments(target)), t.signal);
	assert.equal(result.method, "rendered");
	assert.ok(result.evidence.some((entry) => entry.kind === "control" && entry.control === "text_input" &&
		entry.text === "Ask the AI assistant" && entry.region === "main"));
	assert.ok(result.evidence.some((entry) => entry.text === "API requests blocked"));
	assert.ok(!result.evidence.some((entry) => entry.text === "Hidden block" || entry.text === "Unexpected API access"));
	assert.deepEqual(lookups, ["inventory.example", "cdn.example", "styles.example"]);
	assert.deepEqual(requests.sort(), ["inventory.example/", ...Object.keys(assets)].sort());
});

test("a runtime CDN request cannot connect using a non-public DNS answer", {
	skip: chromiumExecutable() ? false : "Requires Chromium (CHROMIUM_BIN)",
	timeout: 15_000,
}, async (t) => {
	configureDoh(t);
	const lookups: string[] = [];
	t.mock.method(Resolver.prototype, "resolve4", async (host: string) => {
		lookups.push(host);
		return host === "inventory.example" ? ["8.8.8.8"] : ["1.1.1.1", "10.0.0.1"];
	});
	await serveHttpFixture(t, (_req, res) => {
		res.writeHead(200, { "Content-Type": "text/html" })
			.end(`<script>
				const node = document.createElement("script");
				node.src = "https://cdn.example/" + "app.js";
				document.head.append(node);
			</script><main>Loading...</main>`);
	}, (options) => {
		assert.equal(options.servername, "inventory.example", "The CDN must not connect after policy denial");
	});
	const target = "https://inventory.example/";
	await assert.rejects(readPublicDocument(authorizeDocument(target, approvedDocuments(target))), DestinationPolicyError);
	assert.deepEqual(lookups, ["inventory.example", "cdn.example"]);
});

const FIXTURE_ORIGIN = "http://8.8.8.8:8080";

function shortenRequestIdle(t: TestContext): void {
	const setTimeout = Socket.prototype.setTimeout;
	// Exercise the real socket idle event without waiting out the production timeout.
	t.mock.method(Socket.prototype, "setTimeout", function (this: Socket, ms: number, callback?: () => void) {
		return setTimeout.call(this, ms === 15_000 ? 250 : ms, callback);
	});
}

function fixtureReader(paths: readonly string[]) {
	const approved = approvedDocuments(paths.map((path) => FIXTURE_ORIGIN + path).join(" "));
	return (path: string) => readPublicDocument(authorizeDocument(FIXTURE_ORIGIN + path, approved));
}

type FixturePage = { type?: string; encoding?: string; body: string | Buffer };

async function servePages(t: TestContext, pages: Readonly<Record<string, FixturePage>>): Promise<void> {
	await serveHttpFixture(t, (req, res) => {
		const page = pages[req.url ?? ""];
		if (!page) {
			res.writeHead(404).end();
			return;
		}
		if (page.type) res.setHeader("Content-Type", page.type);
		if (page.encoding) res.setHeader("Content-Encoding", page.encoding);
		res.end(page.body);
	});
}

async function serveHttpFixture(t: TestContext, handle: RequestListener, checkHttps?: (options: RequestOptions) => void) {
	const server = createServer(handle);
	server.listen(0, "127.0.0.1");
	await once(server, "listening");
	t.after(async () => {
		const closed = once(server, "close");
		server.close();
		await closed;
	});
	const listener = server.address();
	assert.ok(listener && typeof listener !== "string");
	// Substitute only the socket. The production validation and response handling still run.
	t.mock.method(HttpAgent.prototype, "createConnection", (options: ClientRequestArgs) => {
		assert.equal(options.host, "8.8.8.8");
		assert.equal(Number(options.port), 8080);
		return createConnection({ host: "127.0.0.1", port: listener.port });
	});
	t.mock.method(HttpsAgent.prototype, "createConnection", (options: RequestOptions) => {
		if (!checkHttps) assert.fail("Unexpected HTTPS connection");
		checkHttps(options);
		return createConnection({ host: "127.0.0.1", port: listener.port });
	});
	return server;
}

test("static evidence preserves link placement and specific control ownership without paths or payloads", () => {
	const { evidence, mainReadable } = htmlEvidence(`
		<title>Not body evidence</title>
		<meta name="ai-component" content="AI chat widget">
		<meta name="ai-component" content="https://private.example/widget">
		<script type="application/json">{"secret":"private config payload"}</script>
		<nav aria-label="Products">
			<a href="https://other.example/private-navigation">AI Copilot</a>
			<a href="/private-catalog">Catalog</a>
			<input type="file" aria-label="Unrelated navigation upload">
		</nav>
		<main>
			<article><p>News mentioned <a href="/private-news">AI Copilot in the news</a>.</p></article>
			<form aria-label="AI Assistant">
				<label for="question">Ask the assistant</label>
				<textarea id="question">hidden textarea value</textarea>
				<input type="file" aria-label="Attach document" value="secret-file.txt">
				<button>Send to AI Assistant</button>
			</form>
			<form aria-label="Applications"><input type="file" aria-label="Upload application"></form>
			<div hidden><button>hidden button</button></div>
			<div style="display:none !important"><a href="/invisible">hidden link</a></div>
			<details><summary>Show more</summary><p>closed disclosure</p></details>
			<div aria-hidden="true"><label id="hidden-label">unrelated hidden label</label></div>
			<button aria-labelledby="hidden-label">Visible label</button>
			<p>We provide a public <strong>MCP</strong> server at https://inventory.example/private-endpoint</p>
		</main>`, new URL("https://inventory.example/ai"));
	assert.equal(mainReadable, true);
	const named = (text: string) => evidence.find((entry) => entry.text === text);
	const external = named("AI Copilot");
	assert.ok(external?.kind === "link");
	assert.equal(external.scope, "external");
	assert.equal(external.region, "product");
	assert.equal(external.group, undefined);
	assert.equal(named("Unrelated navigation upload")?.group, undefined);
	const catalog = named("Catalog");
	assert.ok(catalog?.kind === "link" && catalog.scope === "same_origin");
	assert.equal(named("AI Copilot in the news")?.region, "main");
	const input = evidence.find((entry) => entry.kind === "control" && entry.control === "text_input");
	assert.equal(input?.text, "Ask the assistant");
	assert.match(input?.group ?? "", /^G[1-9]\d*$/u);
	assert.equal(input?.group, named("Attach document")?.group);
	assert.equal(input?.group, named("Send to AI Assistant")?.group);
	assert.notEqual(input?.group, named("Upload application")?.group);
	assert.ok(named("Visible label")?.kind === "control");
	assert.deepEqual(evidence.filter((entry) => entry.kind === "resource").map((entry) => entry.text), ["站方元数据声明：AI 对话组件"]);
	assert.ok(evidence.some((entry) => entry.kind === "declaration" && entry.text.includes("public MCP server")));
	assert.doesNotMatch(JSON.stringify(evidence), /private-|other\.example|textarea value|secret-file|private config|hidden (?:button|link|label)|closed disclosure|Not body evidence/u);
});

test("navigation and a title do not make an empty script shell readable", () => {
	const target = new URL("https://inventory.example/");
	const { mainReadable, evidence } = htmlEvidence(`
		<title>Not body evidence</title>
		<nav><a href="/assistant">AI Assistant</a></nav>
		<main id="app"><div>Loading...</div></main>`, target);
	assert.equal(mainReadable, false);
	assert.equal(evidence.find((entry) => entry.kind === "link")?.region, "navigation");
	assert.doesNotMatch(JSON.stringify(evidence), /Not body evidence|Loading|\b\/assistant\b/u);
});
