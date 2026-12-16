import assert from "node:assert/strict";
import { on, once } from "node:events";
import { watch } from "node:fs";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { text as readText } from "node:stream/consumers";
import { setTimeout as delay } from "node:timers/promises";
import type { BatchView } from "../src/batch-runs.ts";
import { isRecord } from "../src/contract.ts";
import { FINDINGS_FILE, OBSERVATION_FILE, WORKBOOK_NAME, WORKBOOK_TYPE } from "../src/entry-contract.ts";
import { approvedDocuments } from "../src/public-document.ts";
import { createReportServer } from "../src/server.ts";
import type { RunView } from "../src/run.ts";

const TARGET = "https://inventory.example/agent";
const KEY = "fixture-model-key";
const AUTHORIZED_URLS = "/api/config/authorized-urls";
const BATCHES = "/api/batches";
const BATCH_PREVIEW = `${BATCHES}/preview`;
const BATCH_WORKBOOK = "ai-entry-batch-report.xlsx";

async function origin(server: Server): Promise<string> {
	server.listen(0, "127.0.0.1");
	await once(server, "listening");
	const address = server.address();
	assert.ok(address && typeof address !== "string");
	return `http://127.0.0.1:${address.port}`;
}

async function closeServer(server: Server): Promise<void> {
	const closed = once(server, "close");
	server.close();
	server.closeAllConnections();
	await closed;
}

function reply(response: ServerResponse, model: unknown, delta: object, reason: string): void {
	const common = { id: "chatcmpl-fixture", model, object: "chat.completion.chunk", created: 1 };
	response.writeHead(200, { "Content-Type": "text/event-stream" });
	for (const choices of [[{ index: 0, delta, finish_reason: null }], [{ index: 0, delta: {}, finish_reason: reason }]]) {
		response.write(`data: ${JSON.stringify({ ...common, choices })}\n\n`);
	}
	response.end("data: [DONE]\n\n");
}

function hasMessageText(message: unknown, role: string, text: string): boolean {
	if (!isRecord(message) || message.role !== role) return false;
	const content = message.content;
	return typeof content === "string" ? content.includes(text) : Array.isArray(content) && content.some(
		(part: unknown) => isRecord(part) && part.type === "text" && typeof part.text === "string" && part.text.includes(text),
	);
}

test("Pi reads only its fixed page and exports an unavailable result after authorization is revoked", { timeout: 15_000 }, async (t) => {
	const directory = await mkdtemp(join(tmpdir(), "pi-asset-server-test-"));
	const calls: Record<string, unknown>[] = [];
	const allowAnalysis = Promise.withResolvers<void>();
	const gateway = createServer(async (req, res) => {
		try {
			if (req.url !== "/v1/chat/completions" || req.headers.authorization !== `Bearer ${KEY}`) {
				res.writeHead(401, { "Content-Type": "application/json" }).end('{"error":{"message":"fixture rejected request"}}');
				return;
			}
			const input: unknown = JSON.parse(await readText(req));
			if (!isRecord(input) || !Array.isArray(input.messages)) throw new Error("Unexpected fixture request");
			calls.push(input);
			if (Array.isArray(input.tools) && input.tools.length > 0 && !input.messages.some((entry: unknown) => isRecord(entry) && entry.role === "tool")) {
				await allowAnalysis.promise;
				reply(res, input.model, { role: "assistant", tool_calls: [
					{ index: 0, id: "read_denied", type: "function", function: { name: "read_public_page", arguments: '{"url":"https://different.example/"}' } },
					{ index: 1, id: "read_approved", type: "function", function: { name: "read_public_page", arguments: "{}" } },
					{ index: 2, id: "write_denied", type: "function", function: { name: "write", arguments: JSON.stringify({ path: OBSERVATION_FILE, content: "{}" }) } },
					{ index: 3, id: "write_without_evidence", type: "function", function: { name: "write", arguments: JSON.stringify({ path: FINDINGS_FILE, content: '{"findings":[]}' }) } },
				] }, "tool_calls");
				return;
			}
			reply(res, input.model, { role: "assistant", content: Array.isArray(input.tools) && input.tools.length ? "本次页面证据获取失败，未生成分类文件。" : "Connected" }, "stop");
		} catch {
			res.writeHead(500).end();
		}
	});
	const modelOrigin = await origin(gateway);
	// The trusted resolver fixture answers on plain HTTP, so HTTPS resolution fails locally without reaching the target.
	const oldResolver = process.env.PI_ASSET_DOH_URL;
	process.env.PI_ASSET_DOH_URL = `${modelOrigin.replace("http:", "https:")}/dns-query`;
	let app: Server | undefined;
	t.after(async () => {
		if (oldResolver === undefined) delete process.env.PI_ASSET_DOH_URL;
		else process.env.PI_ASSET_DOH_URL = oldResolver;
		allowAnalysis.resolve();
		await Promise.all((app ? [app, gateway] : [gateway]).map(closeServer));
		await rm(directory, { recursive: true, force: true });
	});
	const token = "fixture-browser-access";
	app = await createReportServer({ stateDir: directory, accessToken: token, approved: approvedDocuments("") });
	const appOrigin = await origin(app);
	const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
	const submit = (path: string, value: object) => fetch(`${appOrigin}${path}`, { method: "POST", headers, body: JSON.stringify(value) });
	assert.equal((await fetch(`${appOrigin}/api/config`)).status, 401);
	assert.equal((await submit("/api/runs", { url: "https://different.example/agent" })).status, 403);
	assert.equal((await submit(AUTHORIZED_URLS, { url: TARGET })).status, 200);
	assert.equal((await submit("/api/runs", { url: TARGET })).status, 409);

	const saved = await submit("/api/config/custom", { baseUrl: `${modelOrigin}/v1`, modelId: "fixture-model", apiKey: KEY });
	const config = await saved.text();
	assert.equal(saved.status, 200, config);
	assert.doesNotMatch(config, /fixture-model-key/u);
	assert.ok(!JSON.stringify(calls[0]).includes(TARGET), "connection test contains no business data");

	const began = await submit("/api/runs", { url: TARGET });
	assert.equal(began.status, 202);
	// This response and subsequent polling records come from the app under test.
	let run = (await began.json()) as RunView;
	assert.equal(run.status, "running");
	const runUrl = `${appOrigin}/api/runs/${run.id}`;
	const download = `${runUrl}/${WORKBOOK_NAME}`;
	assert.equal((await fetch(download, { headers })).status, 409);
	assert.equal((await submit(BATCHES, { addresses: [TARGET] })).status, 409);
	const removed = await fetch(`${appOrigin}${AUTHORIZED_URLS}`, { method: "DELETE", headers, body: JSON.stringify({ url: TARGET }) });
	assert.equal(removed.status, 200);
	assert.equal((await submit("/api/runs", { url: TARGET })).status, 403);
	const active = await fetch(runUrl, { headers });
	const activeRun = await active.json();
	assert.ok(isRecord(activeRun));
	assert.equal(activeRun.status, "running");
	const taskDir = join(directory, "entry-runs", run.id);
	const watcher = watch(taskDir);
	allowAnalysis.resolve();
	try {
		while (run.status === "running") {
			const changed = once(watcher, "change");
			const current = await fetch(runUrl, { headers });
			assert.equal(current.status, 200);
			run = (await current.json()) as RunView;
			if (run.status === "running") await changed;
		}
	} finally {
		watcher.close();
	}
	assert.ok(run.status === "completed", run.status === "failed" ? run.error : "run did not settle");
	assert.equal(run.result.coverage, "no_evidence");
	assert.deepEqual(run.result.row.slice(0, 2), [TARGET, "待确认"]);
	assert.match(run.result.row[2], /无法连接 HTTPS DNS 服务/u);
	assert.match(run.result.coverageNote, /无法连接 HTTPS DNS 服务/u);
	assert.match(run.result.presentation?.summary ?? "", /未取得页面证据/u);
	assert.deepEqual(run.result.attackSurface.surfaces, []);
	assert.equal(run.result.attackSurface.unassessed.length, 7);
	assert.equal((await fetch(download)).status, 401);
	const file = await fetch(download, { headers });
	assert.equal(file.status, 200);
	assert.equal(file.headers.get("content-type"), WORKBOOK_TYPE);
	assert.match(file.headers.get("content-disposition") ?? "", /attachment; filename="ai-entry-report\.xlsx"/u);
	assert.equal(Buffer.from(await file.arrayBuffer()).readUInt32LE(0), 0x04034b50);
	const analysis = calls.find((call) => Array.isArray(call.tools) && call.tools.length > 0);
	assert.ok(analysis, "report runner registered scoped tools");
	assert.ok(Array.isArray(analysis.tools));
	assert.deepEqual(analysis.tools.map((entry: { function: { name: string } }) => entry.function.name).sort(), ["read_public_page", "write"]);
	assert.ok(Array.isArray(analysis.messages) && analysis.messages.some(
		(message: unknown) => hasMessageText(message, "user", "单页 AI／智能体入口识别"),
	), "the native CLI uses the independent entry prompt");
	assert.ok(calls.some((call) => Array.isArray(call.messages) && call.messages.some(
		(message: unknown) => hasMessageText(message, "tool", 'Validation failed for tool "read_public_page"'),
	)), "the model cannot substitute another URL");
	const observation: unknown = JSON.parse(await readFile(join(taskDir, OBSERVATION_FILE), "utf8"));
	assert.ok(isRecord(observation));
	assert.equal(observation.kind, "unavailable");
	assert.equal(observation.url, TARGET);
	await assert.rejects(readFile(join(taskDir, FINDINGS_FILE)), { code: "ENOENT" });
	assert.equal((await fetch(`${appOrigin}/api/runs/${run.id}/artifacts/attack-surface-report.md`, { headers })).status, 404);
});

test("authorization changes persist and cannot replace startup grants", { timeout: 10_000 }, async (t) => {
	const directory = await mkdtemp(join(tmpdir(), "pi-asset-urls-test-"));
	const options = { stateDir: directory, accessToken: "fixture-url-settings", approved: approvedDocuments(TARGET) };
	let app: Server | undefined;
	t.after(async () => {
		if (app?.listening) await closeServer(app);
		await rm(directory, { recursive: true, force: true });
	});
	const reopen = async () => {
		if (app) await closeServer(app);
		app = await createReportServer(options);
		return origin(app);
	};
	let appOrigin = await reopen();
	const headers = { Authorization: `Bearer ${options.accessToken}`, "Content-Type": "application/json" };
	const request = (path: string, method = "GET", url?: string) => fetch(`${appOrigin}${path}`, {
		method, headers, body: url === undefined ? undefined : JSON.stringify({ url }),
	});
	const docs = "https://inventory.example/docs";
	const guide = "http://8.8.8.8:8080/guide";
	assert.equal((await fetch(`${appOrigin}${AUTHORIZED_URLS}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: docs }) })).status, 401);
	assert.equal((await fetch(`${appOrigin}${AUTHORIZED_URLS}`, { method: "POST", headers: { ...headers, Origin: "https://other.example" }, body: JSON.stringify({ url: docs }) })).status, 403);
	assert.equal((await request(AUTHORIZED_URLS, "POST", "https://127.0.0.1/")).status, 400);
	assert.equal((await request(AUTHORIZED_URLS, "DELETE", TARGET)).status, 409);
	assert.equal((await request("/api/runs", "POST", docs)).status, 403);
	assert.equal((await request(AUTHORIZED_URLS, "POST", "8.8.4.4")).status, 200);
	assert.equal((await request("/api/runs", "POST", "http://8.8.8.8:8081/guide")).status, 403);

	const added = await Promise.all([request(AUTHORIZED_URLS, "POST", docs), request(AUTHORIZED_URLS, "POST", guide)]);
	assert.deepEqual(added.map((response) => response.status), [200, 200]);
	assert.equal((await request(AUTHORIZED_URLS, "POST", docs)).status, 409);
	const live = await request("/api/runs", "POST", docs);
	assert.equal(live.status, 409);
	const rejection = await live.json();
	assert.ok(isRecord(rejection) && typeof rejection.error === "string");
	assert.match(rejection.error, /选择可用模型/u);
	assert.equal((await request("/api/runs", "POST", `${docs}/other`)).status, 403);

	appOrigin = await reopen();
	const restored = await (await request(AUTHORIZED_URLS)).json();
	assert.ok(Array.isArray(restored));
	assert.deepEqual(new Set(restored), new Set([
		{ url: TARGET, source: "startup" },
		{ url: docs, source: "saved" },
		{ url: "http://8.8.4.4/", source: "saved" },
		{ url: guide, source: "saved" },
	]));
	assert.equal((await request(AUTHORIZED_URLS, "DELETE", docs)).status, 200);
	appOrigin = await reopen();
	assert.equal((await request("/api/runs", "POST", docs)).status, 403);
	assert.deepEqual(await (await request(AUTHORIZED_URLS)).json(), [
		{ url: TARGET, source: "startup" },
		{ url: "http://8.8.4.4/", source: "saved" },
		{ url: guide, source: "saved" },
	]);
});

test("batch preview preserves line positions and checks canonical addresses without a model or saved grants", { timeout: 10_000 }, async (t) => {
	const directory = await mkdtemp(join(tmpdir(), "pi-asset-batch-preview-"));
	const token = "fixture-batch-preview";
	let app: Server | undefined;
	t.after(async () => {
		if (app?.listening) await closeServer(app);
		await rm(directory, { recursive: true, force: true });
	});
	app = await createReportServer({ stateDir: directory, accessToken: token, approved: approvedDocuments("") });
	const appOrigin = await origin(app);
	const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
	const submit = (path: string, value: object) => fetch(`${appOrigin}${path}`, { method: "POST", headers, body: JSON.stringify(value) });
	const input = { addresses: [
		" \t ",
		" 8.8.4.4 ",
		"http://8.8.4.4:80",
		"",
		"http://8.8.4.4/agent",
		"http://8.8.4.4:8080/",
		"not an address",
		"https://[2606:4700:4700::1111]/",
		"http://10.0.0.5/",
		"  https://INVENTORY.example/agent  ",
		TARGET,
	] };
	assert.equal((await submit("/api/runs", { url: TARGET })).status, 403);
	const preview = await submit(BATCH_PREVIEW, input);
	assert.equal(preview.status, 200);
	const view: unknown = await preview.json();
	assert.ok(isRecord(view) && Array.isArray(view.rows));
	const rows = view.rows.map((row: unknown) => {
		assert.ok(isRecord(row));
		if (row.status !== "invalid") return row;
		assert.ok(typeof row.error === "string" && row.error.trim());
		return { status: row.status };
	});
	assert.deepEqual(rows, [
		{ status: "empty" },
		{ status: "ready", url: "http://8.8.4.4/" },
		{ status: "duplicate", firstLine: 2 },
		{ status: "empty" },
		{ status: "ready", url: "http://8.8.4.4/agent" },
		{ status: "ready", url: "http://8.8.4.4:8080/" },
		{ status: "invalid" },
		{ status: "invalid" },
		{ status: "invalid" },
		{ status: "ready", url: TARGET },
		{ status: "duplicate", firstLine: 10 },
	]);

	const atLimit = { addresses: Array<string>(100).fill("") };
	assert.equal((await submit(BATCH_PREVIEW, atLimit)).status, 200);
	const tooMany = { addresses: [...atLimit.addresses, ""] };
	for (const path of [BATCH_PREVIEW, BATCHES]) {
		const unauthorized = await fetch(`${appOrigin}${path}`, {
			method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(input),
		});
		assert.equal(unauthorized.status, 401, path);
		assert.equal((await fetch(`${appOrigin}${path}`, { method: "POST", headers, body: "{" })).status, 400, path);
		assert.equal((await submit(path, { addresses: TARGET })).status, 400, path);
		assert.equal((await submit(path, { addresses: [TARGET, null] })).status, 400, path);
		assert.equal((await submit(path, tooMany)).status, 413, path);
	}
	assert.equal((await submit(BATCHES, { addresses: ["", "not an address"] })).status, 400);
	assert.equal((await submit(BATCHES, { addresses: [TARGET] })).status, 409);
});

test("an approved batch uses the shared worker in order, continues after failure, and exports only when settled", { timeout: 15_000 }, async (t) => {
	const directory = await mkdtemp(join(tmpdir(), "pi-asset-batch-server-"));
	const holdTurn = (fail = false) => ({ fail, arrived: Promise.withResolvers<void>(), respond: Promise.withResolvers<void>() });
	const first = holdTurn();
	const broken = holdTurn(true);
	const last = holdTurn();
	const turns = [first, broken, last];
	let configured = false;
	let turnIndex = 0;
	const gateway = createServer(async (req, res) => {
		try {
			if (req.url !== "/v1/chat/completions" || req.headers.authorization !== `Bearer ${KEY}`) {
				res.writeHead(401, { "Content-Type": "application/json" }).end('{"error":{"message":"fixture rejected request"}}');
				return;
			}
			const input: unknown = JSON.parse(await readText(req));
			if (!isRecord(input)) throw new Error("Unexpected fixture request");
			if (!configured) {
				reply(res, input.model, { role: "assistant", content: "Connected" }, "stop");
				return;
			}
			const turn = turns[turnIndex++];
			if (!turn) throw new Error("Unexpected extra analysis");
			turn.arrived.resolve();
			await turn.respond.promise;
			if (turn.fail) {
				res.writeHead(401, { "Content-Type": "application/json" }).end('{"error":{"message":"fixture rejected analysis"}}');
				return;
			}
			reply(res, input.model, { role: "assistant", content: "未取得页面证据。" }, "stop");
		} catch {
			res.writeHead(500).end();
		}
	});
	let app: Server | undefined;
	t.after(async () => {
		for (const turn of turns) turn.respond.resolve();
		await Promise.all([app, gateway].map((server) => server?.listening ? closeServer(server) : undefined));
		await rm(directory, { recursive: true, force: true });
	});
	const modelOrigin = await origin(gateway);
	const token = "fixture-batch-access";
	app = await createReportServer({ stateDir: directory, accessToken: token, approved: approvedDocuments("") });
	const appOrigin = await origin(app);
	const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
	const submit = (path: string, value: object) => fetch(`${appOrigin}${path}`, { method: "POST", headers, body: JSON.stringify(value) });
	const get = (path: string) => fetch(`${appOrigin}${path}`, { headers });
	const firstUrl = "https://batch.example/z-first";
	const failedUrl = "https://batch.example/m-broken";
	const lastUrl = "https://batch.example/a-last";
	const duplicate = "https://BATCH.example:443/z-first";
	const invalid = "=1+1";
	const input = { addresses: [" \t", firstUrl, invalid, duplicate, failedUrl, "", lastUrl] };
	const savedGrants = [{ url: TARGET, source: "saved" }];

	assert.equal((await submit(AUTHORIZED_URLS, { url: TARGET })).status, 200);
	assert.deepEqual(await (await get(AUTHORIZED_URLS)).json(), savedGrants);
	assert.equal((await submit("/api/runs", { url: firstUrl })).status, 403);
	const saved = await submit("/api/config/custom", { baseUrl: `${modelOrigin}/v1`, modelId: "fixture-model", apiKey: KEY });
	assert.equal(saved.status, 200, await saved.text());
	configured = true;

	// Submit the raw list without previewing it first.
	const began = await submit(BATCHES, input);
	assert.equal(began.status, 202);
	const batch = (await began.json()) as BatchView;
	assert.equal(batch.status, "running");
	const batchPath = `${BATCHES}/${batch.id}`;
	const download = `${batchPath}/${BATCH_WORKBOOK}`;
	const lookup = async () => {
		const response = await get(batchPath);
		assert.equal(response.status, 200);
		const view = (await response.json()) as BatchView;
		assert.equal(view.id, batch.id);
		return view;
	};
	const expectRunning = async (statuses: readonly BatchView["rows"][number]["status"][]) => {
		const view = await lookup();
		assert.equal(view.status, "running");
		assert.deepEqual(view.rows.map((row) => row.status), statuses);
	};

	assert.equal((await fetch(`${appOrigin}${batchPath}`)).status, 401);
	assert.equal((await fetch(`${appOrigin}${download}`)).status, 401);
	await first.arrived.promise;
	await expectRunning(["running", "skipped", "skipped", "queued", "queued"]);
	assert.equal((await submit("/api/runs", { url: TARGET })).status, 409);
	assert.equal((await submit(BATCHES, { addresses: [lastUrl] })).status, 409);
	assert.deepEqual(await (await get(AUTHORIZED_URLS)).json(), savedGrants);

	first.respond.resolve();
	await broken.arrived.promise;
	await expectRunning(["completed", "skipped", "skipped", "running", "queued"]);
	broken.respond.resolve();
	await last.arrived.promise;
	await expectRunning(["completed", "skipped", "skipped", "failed", "running"]);
	assert.equal((await get(download)).status, 409);

	const watcher = watch(join(directory, "entry-batches"));
	let settled: BatchView | undefined;
	try {
		const changes = on(watcher, "change", { signal: t.signal });
		last.respond.resolve();
		for await (const _ of changes) {
			const current = await lookup();
			if (current.rows.every((row) => row.status !== "running" && row.status !== "queued")) {
				settled = current;
				break;
			}
		}
	} finally {
		watcher.close();
	}
	assert.ok(settled);
	// The row checkpoint can be visible just before the terminal checkpoint releases the worker.
	while (settled.status === "running") {
		await delay(10, undefined, { signal: t.signal });
		settled = await lookup();
	}
	assert.deepEqual(settled.rows.map(({ line, input, status }) => [line, input, status]), [
		[2, firstUrl, "completed"],
		[3, invalid, "skipped"],
		[4, duplicate, "skipped"],
		[5, failedUrl, "failed"],
		[7, lastUrl, "completed"],
	]);
	const file = await get(download);
	assert.equal(file.status, 200);
	assert.equal(file.headers.get("content-type"), WORKBOOK_TYPE);
	assert.equal(file.headers.get("content-disposition"), `attachment; filename="${BATCH_WORKBOOK}"`);
	assert.equal(Buffer.from(await file.arrayBuffer()).readUInt32LE(0), 0x04034b50);

	for (const row of settled.rows) {
		if (row.status === "completed") {
			assert.equal(row.url, row.input);
			assert.equal(row.result.verdict, "uncertain");
			assert.equal(row.result.mark, "待确认");
			assert.equal(row.result.coverage, "no_evidence");
			const response = await get(`/api/runs/${row.runId}`);
			assert.equal(response.status, 200);
			const run = (await response.json()) as RunView;
			assert.ok(run.status === "completed");
			assert.equal(run.url, row.url);
			assert.deepEqual(run.result.row.slice(0, 2), [row.url, "待确认"]);
			assert.equal(run.result.coverage, row.result.coverage);
			assert.deepEqual(run.result.attackSurface.surfaces, []);
		} else {
			assert.ok(row.status === "skipped" || row.status === "failed");
			if (row.status === "failed") assert.equal(row.url, failedUrl);
			assert.ok(row.error.trim());
			assert.ok(!("result" in row) && !("runId" in row), "skipped and failed rows have no report result");
		}
	}
	assert.deepEqual(await (await get(AUTHORIZED_URLS)).json(), savedGrants);
	for (const url of [firstUrl, failedUrl, lastUrl]) {
		assert.equal((await submit("/api/runs", { url })).status, 403, url);
	}
});
