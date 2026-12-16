import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, symlink, truncate, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { MAX_ARTIFACT_BYTES } from "../src/contract.ts";
import { type EntryFindings, type EvidenceEntry, FINDINGS_FILE, FindingsSchema, type Observation } from "../src/entry-contract.ts";
import { readEntryFile } from "../src/entry-files.ts";
import { assembleEntryResult } from "../src/entry-result.ts";

const target = "https://inventory.example/agent";
const observedAt = "2026-12-01T12:00:00.000Z";
const scope = "仅查看指定页面，未交互。";

function observation(evidence: EvidenceEntry[], coverage: "checked" | "partial" = "checked", sourceUrl = target): Observation {
	return { kind: "observed", url: target, sourceUrl, observedAt, method: "static", coverage, note: scope, evidence };
}

function finding(type: EntryFindings["findings"][number]["type"], kind: "explicit" | "clue", ...evidenceIds: string[]): EntryFindings {
	return { findings: [{ type, kind, evidenceIds, reason: "分类理由不是页面引文。" }] };
}

test("classifies an observed AI conversation and attributes only controls in that widget", () => {
	const page = observation([
		{ id: "E1", kind: "control", control: "text_input", region: "main", group: "G1", text: "向 AI 助手提问" },
		{ id: "E2", kind: "control", control: "file_input", region: "main", group: "G1", text: "上传附件" },
		{ id: "E3", kind: "control", control: "password_input", region: "main", group: "G2", text: "站点后台密码" },
	], "partial");
	const result = assembleEntryResult(target, page, finding("T1", "explicit", "E1"));
	assert.deepEqual(result.row.slice(0, 2), [target, "✓"]);
	assert.match(result.row[2], /向 AI 助手提问[\s\S]+上传附件/u);
	assert.match(result.row[2], /2026-12-01T12:00:00\.000Z/u);
	assert.doesNotMatch(result.row[2], /站点后台密码|分类理由/u);
	assert.match(result.row[3], /仅取得部分页面证据/u);
	assert.deepEqual(result.attackSurface.surfaces.map(({ category, evidenceIds }) => [category, evidenceIds]), [
		["对话与记忆", ["E1"]], ["文件与执行隔离", ["E2"]],
	]);
	assert.deepEqual(result.attackSurface.surfaces.map((surface) => surface.details.map(({ title }) => title)), [
		["输入与指令隔离"], ["对象归属", "文件解析隔离"],
	]);
	assert.ok(result.attackSurface.unassessed.includes("身份与对象权限"));
	assert.doesNotMatch(JSON.stringify(result.attackSurface), /站点后台密码/u);
});

test("the web preview explains an explicit input instead of a preceding weak clue or a long placeholder", () => {
	const placeholder = "可输入 IP、域名、Hash、CVE 或任何想问的问题，也可附文件。";
	const page = observation([
		{ id: "E1", kind: "resource", region: "other", text: "声明 AI 对话组件" },
		{ id: "E8", kind: "text", region: "main", text: "让 AI 帮你做研判" },
		{ id: "E10", kind: "control", control: "text_input", region: "main", text: placeholder },
		{ id: "E14", kind: "control", control: "button", region: "main", text: "发送 (Enter)" },
	]);
	const result = assembleEntryResult(target, page, {
		findings: [
			...finding("T6", "clue", "E1").findings,
			...finding("T1", "explicit", "E8", "E10", "E14").findings,
		],
	});

	assert.ok(result.presentation);
	assert.match(result.presentation.summary, /让 AI 帮你做研判.*输入框.*发送 \(Enter\)/u);
	assert.doesNotMatch(result.presentation.summary, /对话组件|可附文件|分类理由|采集时间/u);
	assert.deepEqual(result.presentation.evidenceIds, ["E8", "E10", "E14"]);
	assert.ok(result.row[2].includes(placeholder));
	assert.match(result.row[2], /来源：.*\n采集时间：/u);
	assert.deepEqual(result.attackSurface.surfaces.map(({ category }) => category), ["对话与记忆"]);
});

test("a report keeps the submitted URL and identifies the final page as its evidence source", () => {
	const final = "https://assistant.example/";
	const result = assembleEntryResult(target, observation([
		{ id: "E1", kind: "link", scope: "same_origin", region: "navigation", text: "AI Assistant" },
	], "checked", final), finding("T3", "explicit", "E1"));
	assert.deepEqual(result.row.slice(0, 2), [target, "✓"]);
	assert.ok(result.row[2].includes(`来源：${final}`));
	assert.ok(!result.row[2].includes(target));
	assert.equal(result.attackSurface.surfaces.length, 1);
	assert.match(result.attackSurface.surfaces[0].status, /关联来源/u);
	assert.match(result.attackSurface.surfaces[0].owner, /关联来源/u);
});

for (const [type, evidence] of [
	["T2", { id: "E1", kind: "control", control: "button", region: "search", text: "打开 AI 搜索模式" }],
	["T3", { id: "E1", kind: "link", scope: "external", region: "navigation", text: "AI 助手 Copilot" }],
	["T4", { id: "E1", kind: "control", control: "button", region: "customer_service", text: "打开 AI 客服" }],
	["T5", { id: "E1", kind: "declaration", region: "main", text: "本服务公开提供 MCP 入口" }],
] as const) {
	test(`keeps grounded ${type} findings on a single row`, () => {
		const result = assembleEntryResult(target, observation([evidence]), finding(type, "explicit", "E1"));
		assert.equal(result.row[1], "✓");
		assert.match(result.row[3], new RegExp(type, "u"));
		if (type === "T3") assert.match(result.row[3], /外链.*未访问/u);
		if (type === "T5") assert.match(result.row[3], /未验证可用性/u);
		assert.equal(result.attackSurface.surfaces.length, 1);
		const [surface] = result.attackSurface.surfaces;
		if (type === "T3") {
			assert.match(surface.status, /关联来源/u);
			assert.match(surface.owner, /第三方外链/u);
			assert.deepEqual(surface.details, []);
		} else if (type === "T5") {
			assert.match(surface.status, /页面声明；能力未验证/u);
			assert.equal(surface.category, "外部集成");
		} else {
			assert.match(surface.status, /入口已观察；防护未验证/u);
		}
	});
}

test("checked, partial, absent, and weak evidence are distinct", () => {
	const news: EvidenceEntry = { id: "E1", kind: "text", region: "main", text: "新闻报道提到 Copilot 和人工服务。" };
	const resource: EvidenceEntry = { id: "E2", kind: "resource", region: "other", text: "页面声明 AI 对话组件" };
	const support: EvidenceEntry = { id: "E3", kind: "control", control: "button", region: "customer_service", text: "在线客服" };
	const noFindings = { findings: [] };
	const negative = assembleEntryResult(target, observation([news]), noFindings);
	assert.equal(negative.row[1], "✗");
	assert.match(negative.row[2], /查看范围内未发现/u);
	assert.equal(assembleEntryResult(target, observation([news], "partial"), noFindings).row[1], "待确认");
	assert.equal(assembleEntryResult(target, observation([resource]), finding("T6", "clue", "E2")).row[1], "待确认");
	assert.equal(assembleEntryResult(target, observation([support]), finding("T4", "clue", "E3")).row[1], "待确认");
	const inaccessible = assembleEntryResult(target, {
		kind: "unavailable", url: target, reason: "第 2 跳（https://assistant.example/chat）：主页面返回 HTTP 404，未找到页面，请核对网址。",
	});
	assert.deepEqual(inaccessible.row.slice(0, 2), [target, "待确认"]);
	assert.equal(inaccessible.coverage, "no_evidence");
	assert.match(inaccessible.row[2], /assistant\.example\/chat.*HTTP 404/u);
	assert.match(inaccessible.coverageNote, /第 2 跳.*核对网址/u);
	assert.deepEqual(inaccessible.presentation?.evidenceIds, []);
	assert.deepEqual(inaccessible.attackSurface.surfaces, []);
	assert.equal(inaccessible.attackSurface.unassessed.length, 7);
	assert.equal(assembleEntryResult(target, undefined).row[1], "待确认");
	assert.equal(assembleEntryResult(target, undefined).attackSurface.unassessed.length, 7);
});

test("fabricated, unrelated, or forbidden references cannot create a verdict", () => {
	const page = observation([
		{ id: "E1", kind: "text", region: "main", text: "AI 助手新闻" },
		{ id: "E2", kind: "resource", region: "other", text: "页面声明 AI 对话组件" },
	]);
	assert.throws(() => assembleEntryResult(target, page, finding("T3", "explicit", "E4")), /不属于本次取证/u);
	assert.throws(() => assembleEntryResult(target, page, finding("T3", "explicit", "E1")), /入口类型不匹配/u);
	assert.throws(() => assembleEntryResult(target, page, finding("T6", "explicit", "E2")), /入口类型不匹配/u);
	assert.throws(() => assembleEntryResult(target, page), /未保存有效/u);
	assert.throws(() => assembleEntryResult(target, { kind: "denied", url: target, reason: "DNS 返回非公网地址。" }), /非公网/u);
});

test("a capability declaration must cite this finding's own entry evidence", () => {
	const page = observation([
		{ id: "E1", kind: "control", control: "text_input", region: "main", group: "G1", text: "向 AI 助手提问" },
		{ id: "E2", kind: "text", region: "main", group: "G2", text: "另一处功能支持附件" },
	]);
	assert.throws(() => assembleEntryResult(target, page, {
		findings: [{ type: "T1", kind: "explicit", evidenceIds: ["E1", "E2"], reason: "主区有 AI 对话入口。",
			declaredSurfaces: [{ category: "attachment", evidenceId: "E2" }] }],
	}), /页面能力声明缺少同一入口的证据/u);
});

test("draws qualified risk details from recorded main-page transactions and keeps failures as failures", () => {
	const page: Observation = {
		kind: "observed", url: target, sourceUrl: target, observedAt, method: "static", coverage: "checked", note: scope,
		evidence: [{ id: "E1", kind: "text", region: "main", text: "Public page" }],
		transactions: [
			{
				hop: 1, origin: "https://inventory.example", path: "/session/{已脱敏}", recordedAt: observedAt, method: "GET",
				accept: "text/html", acceptEncoding: "identity",
				outcome: {
					kind: "received", status: 302, protocol: "1.1", contentType: "text/html",
					headers: ["Content-Type", "Location"], body: "not_captured",
				},
			},
			{
				hop: 2, origin: "https://inventory.example", path: "/agent", recordedAt: observedAt, method: "GET",
				accept: "text/html", acceptEncoding: "identity",
				outcome: {
					kind: "received", status: 200, protocol: "1.1", contentType: "text/html", serverVersion: "2.0.1",
					headers: ["Content-Type", "Server"], body: "omitted",
				},
			},
		],
	};
	const result = assembleEntryResult(target, page, { findings: [] });
	assert.equal(result.coverage, "checked");
	const redirect = result.attackSurface.evidence.find(({ source }) => source.endsWith("/session/{已脱敏}"));
	assert.ok(redirect);
	assert.equal(redirect.kind, "measured");
	assert.ok(redirect.response);
	assert.match(redirect.response, /HTTP\/1\.1 302[\s\S]*Location: \[地址未保留\][\s\S]*正文未采集/u);
	const final = result.attackSurface.surfaces.find(({ object }) => object === "GET /agent");
	assert.ok(final);
	assert.deepEqual(final.details.map(({ title }) => title), ["组件版本可见", "浏览器响应策略"]);
	assert.equal(final.details[0].status, "已观察到版本暴露");
	assert.equal(final.details[1].status, "待复核");
	const finalEvidence = result.attackSurface.evidence.find(({ source }) => source.endsWith("/agent"));
	assert.ok(finalEvidence);
	assert.ok(finalEvidence.response);
	assert.match(finalEvidence.response, /Server: \[组件名未保留\]\/2\.0\.1[\s\S]*已读取正文；未留存原文/u);
	assert.ok(!result.attackSurface.unassessed.includes("配额与运维"));
	const failed: Observation = {
		kind: "unavailable", url: target, reason: "主页面读取超时。",
		transactions: [{
			hop: 1, origin: "https://inventory.example", path: "/agent", recordedAt: observedAt, method: "GET",
			accept: "text/html", acceptEncoding: "identity", outcome: { kind: "unanswered" },
		}],
	};
	const unavailable = assembleEntryResult(target, failed);
	assert.equal(unavailable.coverage, "no_evidence");
	assert.equal(unavailable.attackSurface.surfaces[0].object, "GET /agent");
	assert.match(unavailable.attackSurface.evidence[0].operation, /未收到 HTTP 响应/u);
	assert.equal(unavailable.attackSurface.evidence[0].response, undefined);
});

test("candidate reads refuse malformed, linked, and oversized files", async (t) => {
	const dir = await mkdtemp(join(tmpdir(), "asset-entry-files-"));
	t.after(() => rm(dir, { recursive: true, force: true }));
	const file = join(dir, FINDINGS_FILE);
	const outside = join(dir, "other.json");
	await writeFile(outside, '{"findings":[]}');
	await symlink(outside, file);
	assert.equal((await readEntryFile(dir, FINDINGS_FILE, FindingsSchema)).kind, "invalid");
	await rm(file);
	await mkdir(file);
	assert.equal((await readEntryFile(dir, FINDINGS_FILE, FindingsSchema)).kind, "invalid");
	await rm(file, { recursive: true });
	await writeFile(file, '{"findings":[],"verdict":"found"}');
	assert.equal((await readEntryFile(dir, FINDINGS_FILE, FindingsSchema)).kind, "invalid");
	await truncate(file, MAX_ARTIFACT_BYTES + 1);
	assert.equal((await readEntryFile(dir, FINDINGS_FILE, FindingsSchema)).kind, "invalid");
});
