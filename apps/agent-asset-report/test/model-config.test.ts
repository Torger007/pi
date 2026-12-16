import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { HttpError, isRecord } from "../src/contract.ts";
import { ModelConfig } from "../src/model-config.ts";

const BAD_REQUEST = { status: 400 };

test("a custom gateway only becomes the next model after a successful completion", async (t) => {
	const dir = await mkdtemp(join(tmpdir(), "pi-asset-report-models-"));
	t.after(() => rm(dir, { recursive: true, force: true }));
	const authPath = join(dir, "auth.json");
	const unrelated = { type: "api_key", key: "existing-anthropic-fixture" };
	await writeFile(authPath, JSON.stringify({ anthropic: unrelated }), { mode: 0o600 });

	const requests: { path: string | undefined; auth: string | undefined }[] = [];
	const server = createServer((req, res) => {
		requests.push({ path: req.url, auth: req.headers.authorization });
		req.resume();
		res.writeHead(200, { "content-type": "text/event-stream" });
		const content = req.url?.startsWith("/empty/") ? "" : "OK";
		const chunk = {
			id: "chat-test",
			object: "chat.completion.chunk",
			created: 1,
			model: "fixture",
			choices: [{ index: 0, delta: { role: "assistant", content }, finish_reason: "stop" }],
		};
		res.end(`data: ${JSON.stringify(chunk)}\n\ndata: [DONE]\n\n`);
	});
	t.after(() => {
		server.closeAllConnections();
		server.close();
	});
	const listening = once(server, "listening");
	server.listen(0, "127.0.0.1");
	await listening;
	const address = server.address();
	assert.ok(address && typeof address !== "string");
	const base = `http://127.0.0.1:${address.port}`;
	const config = await ModelConfig.open(dir);
	const baseUrl = `${base}/healthy/v1`;
	const first = await config.saveCustom({ baseUrl, modelId: "fixture-a", apiKey: "gateway-first-fixture" });
	assert.ok(first.custom);
	const provider = first.custom.provider;
	assert.deepEqual(first.selection, { provider, modelId: "fixture-a", thinking: "off" });
	assert.ok(!JSON.stringify(first).includes("gateway-first-fixture"));
	await assert.rejects(config.select({ provider, modelId: "fixture-a", thinking: "high" }), BAD_REQUEST);

	const next = await config.saveCustom({ baseUrl: `${baseUrl}/`, modelId: "fixture-b", apiKey: "" });
	assert.deepEqual(next.selection, { provider, modelId: "fixture-b", thinking: "off" });
	const newBase = `${base}/empty/v1`;
	for (const invalid of [`${newBase}?`, `${newBase}#`, newBase.replace("://", "://fixture@"), "http://example.invalid/v1"]) {
		await assert.rejects(config.saveCustom({ baseUrl: invalid, modelId: "fixture-c", apiKey: "unused-fixture" }), BAD_REQUEST);
	}
	await assert.rejects(config.saveCustom({ baseUrl: newBase, modelId: "fixture-c", apiKey: "" }), BAD_REQUEST);
	await assert.rejects(config.saveCustom({ baseUrl: newBase, modelId: "fixture-c", apiKey: "$ENV_KEY" }), BAD_REQUEST);
	const authBeforeFailure = await readFile(authPath, "utf8");
	const auth: unknown = JSON.parse(authBeforeFailure);
	assert.ok(isRecord(auth));
	assert.deepEqual(auth.anthropic, unrelated);
	await assert.rejects(
		config.saveCustom({ baseUrl: newBase, modelId: "fixture-c", apiKey: "gateway-replacement-fixture" }),
		{ status: 502 },
	);
	assert.deepEqual(requests, [
		{ path: "/healthy/v1/chat/completions", auth: "Bearer gateway-first-fixture" },
		{ path: "/healthy/v1/chat/completions", auth: "Bearer gateway-first-fixture" },
		{ path: "/empty/v1/chat/completions", auth: "Bearer gateway-replacement-fixture" },
	]);
	assert.equal(await readFile(authPath, "utf8"), authBeforeFailure);
	const reopened = await ModelConfig.open(dir);
	assert.deepEqual(await reopened.current(), next.selection);
	assert.deepEqual((await reopened.view()).custom, next.custom);
});

test("native API key prompts reject indirection and stale answers after cancellation", async (t) => {
	const dir = await mkdtemp(join(tmpdir(), "pi-asset-report-login-"));
	t.after(() => rm(dir, { recursive: true, force: true }));
	const config = await ModelConfig.open(dir);
	const login = config.startLogin({ provider: "anthropic", method: "api_key" });
	try {
		await setImmediate();
		const prompt = config.getLogin(login.id).prompt;
		assert.equal(prompt?.type, "secret");
		assert.ok(prompt);
		for (const answer of ["!whoami", "before-${ANTHROPIC_API_KEY}"]) {
			assert.throws(() => config.answerLogin(login.id, { promptId: prompt.id, answer }), BAD_REQUEST);
		}
		assert.equal(config.getLogin(login.id).prompt?.id, prompt.id);
		const cancelled = config.cancelLogin(login.id);
		assert.equal(cancelled.state, "failed");
		assert.equal(cancelled.prompt, undefined);
		assert.throws(
			() => config.answerLogin(login.id, { promptId: prompt.id, answer: "ignored-fixture" }),
			(error: unknown) => error instanceof HttpError && error.status === 409,
		);
	} finally {
		config.cancelLogin(login.id);
		await setImmediate();
	}
});
